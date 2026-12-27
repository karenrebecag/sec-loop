import { createHash } from 'node:crypto'
import { existsSync, lstatSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, normalize, sep } from 'node:path'
import { runOracle } from './oracle.mjs'
import { resolveInside } from './paths.mjs'

// Checks a verification record: the written-down answer to "is this finding real?". The phases,
// the six gates and the devil's-advocate questions follow Trail of Bits' fp-check. What is added
// here is that the record is checked by code instead of by another prompt: every statement about
// the code has to quote the line it is about, and the quote is compared with the file. A verdict
// built on a line that does not say what the record claims is the commonest way a model talks
// itself into, or out of, a vulnerability.

export const VERIFICATIONS_DIR = '.sec-loop/verifications'
export const GATES = ['process', 'reachability', 'real_impact', 'poc_validation', 'math_bounds', 'environment']
// Three verdicts, because "not proved" and "disproved" are different results. FALSE_POSITIVE is
// an affirmative refutation: a gate fails and cites the line that makes it fail. UNVERIFIED is
// what the evidence or the environment could not settle: a proof that would not run, a target
// that was unreachable, a phase with no concrete evidence. Folding those into FALSE_POSITIVE
// would dismiss real bugs on the strength of a test that never worked.
export const VERDICTS = ['TRUE_POSITIVE', 'FALSE_POSITIVE', 'UNVERIFIED']
// What a gate's pass may hold besides true and false: the gate could not be decided.
export const BLOCKED = 'blocked'
// What an UNVERIFIED record owes its reader: what stopped the check, and the test that settles it.
export const UNVERIFIED_FIELDS = ['constraint', 'next']
export const BUG_CLASSES = ['memory_corruption', 'logic', 'race_condition', 'integer', 'crypto', 'injection', 'information_disclosure', 'denial_of_service', 'deserialization', 'other']
// How many devil's-advocate questions each route has to answer.
export const QUESTIONS = { standard: 7, deep: 13 }

const CLAIM_FIELDS = ['statement', 'root_cause', 'trigger', 'impact', 'threat_model']
const CONTROL_LEVELS = ['full', 'partial', 'none']
const ENVIRONMENT_EFFECTS = ['prevents', 'raises_bar', 'none']

const filled = (value) => typeof value === 'string' && value.trim().length > 0
const squash = (text) => text.replace(/\s+/g, ' ').trim()

function checkCitation(root, citation, where, cache) {
  if (!citation || typeof citation !== 'object') return [`${where}: needs a citation with file, line and quote`]
  const { file, line, quote } = citation
  if (!filled(file) || !Number.isInteger(line) || line < 1 || !filled(quote)) return [`${where}: a citation needs file, a line number and the quoted text`]
  const resolved = resolveInside(root, file)
  if (!resolved || !existsSync(resolved.abs) || !statSync(resolved.abs).isFile()) return [`${where}: ${file} is not a file in this repository`]
  if (!cache.has(resolved.abs)) cache.set(resolved.abs, readFileSync(resolved.abs, 'utf8').split('\n'))
  const actual = cache.get(resolved.abs)[line - 1]
  if (actual === undefined) return [`${where}: ${file} has no line ${line}`]
  // The quote may be part of the line, so long lines can be cited by their relevant part.
  if (squash(quote).length < 4 || !squash(actual).includes(squash(quote))) return [`${where}: ${file}:${line} does not contain the quoted text`]
  return []
}

function checkClaim(claim) {
  if (!claim || typeof claim !== 'object') return ['claim: missing']
  return [
    ...CLAIM_FIELDS.filter((field) => !filled(claim[field])).map((field) => `claim.${field}: missing`),
    ...(BUG_CLASSES.includes(claim.bug_class) ? [] : [`claim.bug_class: must be one of ${BUG_CLASSES.join(', ')}`]),
  ]
}

function checkDataFlow(root, flow, cache) {
  if (!flow || typeof flow !== 'object') return ['phases.data_flow: missing']
  const errors = []
  if (!flow.source || !['trusted', 'untrusted'].includes(flow.source.trust)) errors.push('phases.data_flow.source.trust: must be trusted or untrusted')
  errors.push(...checkCitation(root, flow.source && flow.source.at, 'phases.data_flow.source.at', cache))
  errors.push(...checkCitation(root, flow.sink && flow.sink.at, 'phases.data_flow.sink.at', cache))
  if (!Array.isArray(flow.validation_points)) errors.push('phases.data_flow.validation_points: must be an array, empty when the path has none')
  else {
    flow.validation_points.forEach((point, index) => {
      const where = `phases.data_flow.validation_points[${index}]`
      if (!filled(point.condition) || !['holds', 'fails', 'bypassed'].includes(point.result)) errors.push(`${where}: needs condition and result (holds, fails or bypassed)`)
      errors.push(...checkCitation(root, point.at, `${where}.at`, cache))
    })
  }
  if (!Array.isArray(flow.environment)) errors.push('phases.data_flow.environment: must be an array, empty when nothing applies')
  else if (flow.environment.some((item) => !filled(item.protection) || !ENVIRONMENT_EFFECTS.includes(item.effect))) {
    errors.push(`phases.data_flow.environment: each entry needs protection and effect (${ENVIRONMENT_EFFECTS.join(', ')})`)
  }
  for (const field of ['api_contracts', 'cross_references', 'conclusion']) if (!filled(flow[field])) errors.push(`phases.data_flow.${field}: missing`)
  return errors
}

// A part that does not apply has to say so, with the reason, instead of being left out.
function checkOptionalPart(part, where, field) {
  if (!part || typeof part.applicable !== 'boolean') return [`${where}: needs applicable (true or false)`]
  return filled(part[part.applicable ? field : 'reason']) ? [] : [`${where}: needs ${part.applicable ? field : 'the reason it does not apply'}`]
}

function checkExploitability(phase) {
  if (!phase || typeof phase !== 'object') return ['phases.exploitability: missing']
  const control = phase.attacker_control || {}
  return [
    ...(CONTROL_LEVELS.includes(control.level) && filled(control.evidence) ? [] : [`phases.exploitability.attacker_control: needs level (${CONTROL_LEVELS.join(', ')}) and evidence`]),
    ...checkOptionalPart(phase.bounds, 'phases.exploitability.bounds', 'proof'),
    ...checkOptionalPart(phase.race, 'phases.exploitability.race', 'analysis'),
    ...['adversarial', 'conclusion'].filter((field) => !filled(phase[field])).map((field) => `phases.exploitability.${field}: missing`),
  ]
}

function checkPoc(poc) {
  if (!poc || typeof poc !== 'object') return ['phases.poc: missing']
  const errors = ['pseudocode', 'negative', 'verification'].filter((field) => !filled(poc[field])).map((field) => `phases.poc.${field}: missing`)
  for (const field of ['executable', 'unit_test']) {
    const item = poc[field]
    if (!item || !(filled(item.path) || filled(item.skipped))) errors.push(`phases.poc.${field}: needs path, or skipped with the reason`)
  }
  return errors
}

function checkDevilsAdvocate(answers, route) {
  const needed = QUESTIONS[route]
  if (!Array.isArray(answers)) return ['phases.devils_advocate: missing']
  const answered = new Set(answers.filter((item) => filled(item.answer)).map((item) => item.question))
  const missing = Array.from({ length: needed }, (_, index) => index + 1).filter((number) => !answered.has(number))
  return missing.length > 0 ? [`phases.devils_advocate: questions ${missing.join(', ')} are not answered`] : []
}

function checkGates(root, record, cache) {
  const gates = record.gates
  if (!gates || typeof gates !== 'object') return ['gates: missing']
  const errors = []
  for (const name of GATES) {
    const gate = gates[name]
    const notApplicable = name === 'math_bounds' && gate && gate.pass === 'n/a'
    if (!gate || !(typeof gate.pass === 'boolean' || gate.pass === BLOCKED || notApplicable) || !filled(gate.evidence)) {
      errors.push(`gates.${name}: needs pass (true, false or "${BLOCKED}"${name === 'math_bounds' ? ', or "n/a"' : ''}) and evidence`)
      continue
    }
    // Rejecting a finding is a claim about the code too: the gate that fails has to point at
    // the line that makes it fail, so a mitigation that was only imagined cannot dismiss a bug.
    if (gate.pass === false && name !== 'process') errors.push(...checkCitation(root, gate.at, `gates.${name}.at`, cache))
  }
  return errors
}

function checkCoherence(record) {
  const errors = []
  const { phases, gates } = record
  const control = phases.exploitability?.attacker_control?.level
  if (gates.reachability?.pass === true && control === 'none') errors.push('gates.reachability passes but attacker_control.level is none')
  if (gates.reachability?.pass === true && phases.data_flow?.source?.trust === 'trusted') errors.push('gates.reachability passes but the source is trusted')
  const blocked = (phases.data_flow?.environment || []).some((item) => item.effect === 'prevents')
  if (gates.environment?.pass === true && blocked) errors.push('gates.environment passes but a protection is recorded as preventing exploitation')
  if (gates.math_bounds?.pass === 'n/a' && phases.exploitability?.bounds?.applicable === true) errors.push('gates.math_bounds is n/a but a bounds proof is recorded as applicable')
  if (!VERDICTS.includes(record.verdict)) return [...errors, `verdict: must be ${VERDICTS.join(', ')}`]
  const { expected, reason } = verdictFromGates(gates)
  if (record.verdict !== expected) {
    errors.push(expected === 'UNVERIFIED' ? `verdict is ${record.verdict} but should be UNVERIFIED: ${reason}` : `verdict is ${record.verdict} but the gates give ${expected} (${reason})`)
  }
  if (record.verdict === 'UNVERIFIED') {
    const missing = UNVERIFIED_FIELDS.filter((field) => !filled(record[field]))
    if (missing.length > 0) errors.push(`verdict UNVERIFIED: needs constraint (what blocked the check) and next (the discriminating test that would settle it); missing: ${missing.join(', ')}`)
  }
  return errors
}

// A refutation is a gate that fails and has to cite code for it (checkGates). `process` is left
// out: it has no line to cite, and failing it says the evidence is missing, which settles
// nothing. One refutation decides the finding even when other gates stayed open.
function verdictFromGates(gates) {
  const refuted = GATES.filter((name) => name !== 'process' && gates[name]?.pass === false)
  if (refuted.length > 0) return { expected: 'FALSE_POSITIVE', reason: `refuted by: ${refuted.join(', ')}` }
  const open = GATES.filter((name) => gates[name]?.pass === BLOCKED || (name === 'process' && gates[name]?.pass === false))
  if (open.length > 0) return { expected: 'UNVERIFIED', reason: `no gate refutes the finding with a cited line, and these were not settled: ${open.join(', ')}` }
  return { expected: 'TRUE_POSITIVE', reason: 'every gate passes; FALSE_POSITIVE needs a gate that fails with a citation, UNVERIFIED a gate that is blocked' }
}

// A proof that fails to discriminate has shown nothing either way. Without this pointer the
// easy exit from a rejected TRUE_POSITIVE is to flip it to FALSE_POSITIVE, which it is not.
const ORACLE_WAY_OUT = `; if the proof cannot be made discriminating, set gates.poc_validation.pass to "${BLOCKED}" and the verdict to UNVERIFIED, not FALSE_POSITIVE`

// The gates are filled in by the model that argues the finding, so a TRUE_POSITIVE also has to
// survive a check the model cannot talk its way through: the recorded proof must tell the bug
// apart from its absence. Rejecting a finding or leaving it open claims no proof, so neither
// needs an oracle.
async function checkOracle(root, record, { oracleTimeoutMs } = {}) {
  if (record.verdict !== 'TRUE_POSITIVE') return []
  const where = 'phases.poc.oracle: TRUE_POSITIVE needs a discriminating oracle'
  const spec = record.phases?.poc?.oracle
  if (spec === undefined || spec === null) return [`${where}: no oracle is recorded${ORACLE_WAY_OUT}`]
  try {
    const { verdict, reason } = await runOracle(root, spec, oracleTimeoutMs === undefined ? {} : { timeoutMs: oracleTimeoutMs })
    return verdict === 'discriminating' ? [] : [`${where}: the oracle is ${verdict} (${reason})${ORACLE_WAY_OUT}`]
  } catch (error) {
    // Every failure counts against the record, an unreadable output as much as a bad pattern:
    // a proof that could not be judged must not pass.
    return [`${where}: ${error.message}${ORACLE_WAY_OUT}`]
  }
}

// Returns the list of problems; empty means the record is complete, its verdict follows from
// its gates, a TRUE_POSITIVE has a discriminating proof and an UNVERIFIED says what blocked it. It says nothing about
// whether the reasoning is right.
export async function checkVerification(root, record, options = {}) {
  if (!record || typeof record !== 'object') return ['the record must be a JSON object']
  const cache = new Map()
  const phases = record.phases && typeof record.phases === 'object' ? record.phases : {}
  const route = record.route in QUESTIONS ? record.route : null
  const impact = phases.impact || {}
  const errors = [
    ...(filled(record.finding_id) ? [] : ['finding_id: missing']),
    ...(route ? [] : ['route: must be standard or deep']),
    ...checkClaim(record.claim),
    ...checkDataFlow(root, phases.data_flow, cache),
    ...checkExploitability(phases.exploitability),
    ...(filled(impact.real_impact) && ['primary', 'defense_in_depth'].includes(impact.control) ? [] : ['phases.impact: needs real_impact and control (primary or defense_in_depth)']),
    ...checkPoc(phases.poc),
    ...(route ? checkDevilsAdvocate(phases.devils_advocate, route) : []),
    ...checkGates(root, record, cache),
  ]
  const coherence = record.gates && typeof record.gates === 'object' ? checkCoherence({ ...record, phases }) : []
  return [...errors, ...coherence, ...(await checkOracle(root, { ...record, phases }, options))]
}

// A verdict is an authorization to act on a finding, and it was granted for particular bytes:
// the finding as written, the files it cites, and the claim it settles. The binding records
// their hashes at sealing time so that a verdict outliving an edit to any of them stops
// counting (OWASP LLM03: an ALLOW is re-verified against what it was granted for).
export const FINDINGS_DIR = '.sec-loop/findings'
export const BINDING_ALGO = 'sha256'
// Stands in for the hash of a file that is not there, so a binding over a missing file can
// never compare equal to one over an empty file.
export const ABSENT = 'absent'

// Something the binding refuses to hash, as opposed to something that changed.
export class BindingError extends Error {}

const SEALED_CLAIM_FIELDS = ['statement', 'root_cause', 'trigger', 'impact']
const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex')
const hex = (value) => (typeof value === 'string' ? value.trim().toLowerCase() : '')
const refused = (code, reason) => ({ ok: false, code, reason })

// JSON.stringify keeps insertion order, so the same record written by two tools would hash
// differently. Keys are sorted by code unit, which does not depend on the locale.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`
  }
  return JSON.stringify(value) ?? 'null'
}

function onDisk(path) {
  try {
    return lstatSync(path, { throwIfNoEntry: false }) !== undefined
  } catch {
    // What cannot be inspected is not assumed to be merely missing.
    return true
  }
}

function hashInside(root, file, where) {
  if (typeof file !== 'string' || file === '') throw new BindingError(`${where}: needs a file path`)
  const resolved = resolveInside(root, file)
  if (resolved) {
    if (!statSync(resolved.abs).isFile()) throw new BindingError(`${where}: ${file} is not a regular file`)
    return { file: resolved.rel, sha256: sha256Hex(readFileSync(resolved.abs)) }
  }
  // resolveInside answers null for a missing file and for an escaping one alike. Only a path
  // that stays inside by its own text and has nothing on disk is treated as deleted.
  const escapes = isAbsolute(file) || file.split(/[\\/]/).includes('..')
  if (escapes || onDisk(join(root, file))) throw new BindingError(`${where}: ${file} is not a path inside this repository`)
  return { file: normalize(file).split(sep).join('/'), sha256: ABSENT }
}

function citations(record) {
  const flow = record.phases?.data_flow ?? {}
  const points = Array.isArray(flow.validation_points) ? flow.validation_points : []
  const gates = record.gates && typeof record.gates === 'object' ? record.gates : {}
  return [
    ['phases.data_flow.source.at', flow.source?.at],
    ['phases.data_flow.sink.at', flow.sink?.at],
    ...points.map((point, index) => [`phases.data_flow.validation_points[${index}].at`, point?.at]),
    ...GATES.map((name) => [`gates.${name}.at`, gates[name]?.at]),
  ].filter(([, at]) => at !== undefined && at !== null)
}

function verdictDigest(record) {
  const claim = record.claim && typeof record.claim === 'object' ? record.claim : {}
  const gates = record.gates && typeof record.gates === 'object' ? record.gates : {}
  return sha256Hex(canonical({
    finding_id: record.finding_id,
    verdict: record.verdict,
    claim: Object.fromEntries(SEALED_CLAIM_FIELDS.map((field) => [field, claim[field]])),
    gates: Object.fromEntries(GATES.map((name) => [name, gates[name]?.pass])),
  }))
}

// Throws BindingError for what must not be hashed (a path outside the repository, a citation
// without a file); a file that is simply gone is reported as ABSENT in the result.
export function computeBinding(root, record) {
  if (!record || typeof record !== 'object') throw new BindingError('the record must be a JSON object')
  if (!filled(record.finding_id)) throw new BindingError('finding_id: missing')
  const finding = hashInside(root, `${FINDINGS_DIR}/${record.finding_id}.md`, 'finding file')
  const byFile = new Map(citations(record).map(([where, at]) => hashInside(root, at.file, where)).map((source) => [source.file, source]))
  const sources = [...byFile.values()].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0))
  return { algo: BINDING_ALGO, finding: finding.sha256, sources, verdict_digest: verdictDigest(record) }
}

export const missingParts = (binding) => [
  ...(binding.finding === ABSENT ? ['finding file'] : []),
  ...binding.sources.filter((source) => source.sha256 === ABSENT).map((source) => `source ${source.file}`),
]

// One short id for the whole seal, for a person to compare two runs by eye.
export const bindingId = (binding) => sha256Hex(canonical(binding))

function staleParts(stored, current) {
  if (!stored || typeof stored !== 'object') return ['binding (malformed)']
  const sealed = Array.isArray(stored.sources) ? stored.sources : []
  const sealedByFile = new Map(sealed.map((source) => [source?.file, hex(source?.sha256)]))
  const cited = new Set(current.sources.map((source) => source.file))
  return [
    ...(stored.algo === BINDING_ALGO ? [] : ['algo']),
    ...(hex(stored.finding) === current.finding ? [] : ['finding file']),
    ...(hex(stored.verdict_digest) === current.verdict_digest ? [] : ['verdict_digest']),
    ...(Array.isArray(stored.sources) && sealedByFile.size === sealed.length ? [] : ['sources (malformed)']),
    ...current.sources.filter((source) => sealedByFile.get(source.file) !== source.sha256).map((source) => `source ${source.file}`),
    ...[...sealedByFile.keys()].filter((file) => !cited.has(file)).map((file) => `source ${file} (sealed but no longer cited)`),
  ]
}

// Never throws: whatever cannot be checked is refused, since a binding that failed to verify
// must not read as one that held.
export function verdictBindingDecision(root, record) {
  try {
    if (!record || typeof record !== 'object') return refused('UNVERIFIABLE', 'the record must be a JSON object')
    if (record.binding === undefined) return refused('UNSEALED', 'the record carries no binding; seal it with `sec-loop.mjs seal`')
    const current = computeBinding(root, record)
    const missing = missingParts(current)
    if (missing.length > 0) return refused('MISSING', `no longer on disk, so the seal cannot be verified: ${missing.join(', ')}`)
    const stale = staleParts(record.binding, current)
    if (stale.length > 0) return refused('STALE', `changed since the verdict was sealed: ${stale.join(', ')}`)
    return { ok: true, code: 'SEALED', reason: '' }
  } catch (error) {
    if (error instanceof BindingError) return refused('UNBINDABLE', error.message)
    return refused('UNVERIFIABLE', `the binding could not be checked (${error?.code || error?.name || 'error'})`)
  }
}

export const sealBinding = (record, binding) => ({ ...record, binding })
