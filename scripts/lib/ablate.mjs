import { existsSync, lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { EXIT } from './assess.mjs'
import { observeCheck } from './execute.mjs'
import { MARKER_KINDS, PlanError, SCHEMA_VERSION, resolveForwardedEnv, validatePlan } from './plan.mjs'
import { createCheckouts, git, verifyPins } from './revisions.mjs'
import { lintTest } from './testlint.mjs'
import { ABLATIONS, nextOutputDir, snapshotPlanDir } from './validate.mjs'

// Answers the question the two-revision run cannot: does the test depend on the fix, or does it
// only happen to be red before and green after? Each part of the patch is taken out of the
// patched tree on its own and the exploit and variant checks run again. A check that goes red
// with a part removed observes that part. This is extreme mutation testing (Niedermayr et al.,
// Descartes) with the patch's own hunks as the mutants: code that tests execute but whose
// removal no test notices is pseudo-tested.

const MAX_HUNK_UNITS = 60
const CODE_EXTENSIONS = /\.(?:[cm]?[jt]sx?|py|go|rb|rs|java|kt|php|cs|swift)$/
const TEST_PATH = /(?:^|[\/._-])(?:tests?|specs?|__tests__)(?:[\/._-]|$)/i

// Only code is ablated. Removing a test proves nothing about the fix, and a lockfile or a
// document is not something an exploit check could notice missing.
function roleOf(unit, isPlanTest) {
  if (!unit.supported) return 'unsupported'
  if (unit.paths.every((path) => isPlanTest(path) || TEST_PATH.test(path))) return 'test'
  return unit.paths.some((path) => CODE_EXTENSIONS.test(path)) ? 'code' : 'other'
}

// Splits a git patch into units that reverse-apply on their own: one per hunk, or the whole
// file when the change is not a set of text hunks (new, deleted, renamed, binary, mode only).
export function splitPatch(patch) {
  const text = patch.toString('latin1')
  const sections = text.split(/^(?=diff --git )/m).filter((section) => section.startsWith('diff --git '))
  return sections.flatMap((section) => {
    const firstHunk = section.search(/^@@ /m)
    const header = firstHunk === -1 ? section : section.slice(0, firstHunk)
    const named = [...header.matchAll(/^(?:--- a\/|\+\+\+ b\/|rename from |rename to )(.+)$/gm)].map((match) => match[1])
    const fallback = /^diff --git a\/(.+) b\/\1$/m.exec(header)
    const paths = [...new Set(named.length > 0 ? named : fallback ? [fallback[1]] : [])]
    // git quotes a path with unusual bytes; such a section is listed but never applied.
    const supported = paths.length > 0 && !/^(?:---|\+\+\+) "/m.test(header)
    const whole = firstHunk === -1 || /^(?:new file mode|deleted file mode|rename from|GIT binary patch)/m.test(header)
    if (!supported || whole) return [{ paths, hunk: null, supported, patch: Buffer.from(section, 'latin1') }]
    const hunks = section.slice(firstHunk).split(/^(?=@@ )/m)
    return hunks.map((hunk) => ({ paths, hunk: hunk.slice(0, hunk.indexOf('\n')), supported, patch: Buffer.from(header + hunk, 'latin1') }))
  })
}

// Past the limit a hunk-by-hunk pass costs more runs than it is worth: fall back to one unit
// per file.
function unitsOf(patch) {
  const hunks = splitPatch(patch)
  if (hunks.length <= MAX_HUNK_UNITS) return { granularity: 'hunk', units: hunks }
  const byFile = new Map()
  for (const unit of hunks) {
    const key = unit.paths.join('\0')
    const previous = byFile.get(key)
    // The file header is the same on every hunk of a file, so the hunks concatenate after it.
    byFile.set(key, previous ? { ...previous, hunk: null, patch: Buffer.concat([previous.patch, unit.patch.subarray(unit.patch.indexOf('\n@@ ') + 1)]) } : unit)
  }
  return { granularity: 'file', units: [...byFile.values()] }
}

function snapshot(checkout, paths) {
  return paths.map((path) => {
    const file = join(checkout, path)
    return { file, bytes: existsSync(file) && lstatSync(file).isFile() ? readFileSync(file) : null }
  })
}

function restore(saved) {
  for (const { file, bytes } of saved) {
    if (bytes === null) rmSync(file, { force: true })
    else {
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, bytes)
    }
  }
}

// 'broken' is a run that never reached the assertion: red or green, it proves nothing.
function colorOf(run) {
  if (run.status !== 'completed' || run.marker !== true) return 'broken'
  return run.matched ? 'green' : 'red'
}

const OUTCOME = { green: 'unobserved', red: 'required', broken: 'broken' }

function verdictOf(reference, outcomes) {
  if (reference !== 'green') return 'inconclusive'
  if (outcomes.includes('required')) return 'anchored'
  // A part the harness cannot run without may be the very one the check depends on.
  return outcomes.includes('unobserved') && !outcomes.includes('broken') ? 'unanchored' : 'inconclusive'
}

function report(result) {
  const unit = (id) => result.units.find((candidate) => candidate.id === id)
  const where = (item) => `\`${item.file}\`${item.hunk ? ` ${item.hunk}` : ''}`
  return [
    `# Ablation of ${result.case_id}`,
    '',
    `Each part of the patch (${result.granularity} units) was taken out of the patched tree on its own, and the exploit and variant checks ran again.`,
    '',
    '| Check | Verdict | Required | Unobserved | Broken |',
    '|---|---|---|---|---|',
    ...result.checks.map((check) => {
      const count = (outcome) => Object.values(check.units).filter((value) => value === outcome).length
      return `| \`${check.id}\` | ${check.verdict} | ${count('required')} | ${count('unobserved')} | ${count('broken')} |`
    }),
    '',
    '## Parts of the fix no check observes',
    '',
    ...(result.unobserved_units.length > 0 ? result.unobserved_units.map((id) => `- ${id}: ${where(unit(id))}`) : ['None.']),
    '',
    '## Test warnings',
    '',
    ...(result.test_warnings.length > 0 ? result.test_warnings.map((warning) => `- \`${warning.file}:${warning.line}\` ${warning.rule}: ${warning.message}`) : ['None.']),
    '',
    '`anchored`: removing at least one part turns the check red, so it exercises the fix. `unanchored`: the check stays green whichever single part is removed; either the fix has layers that each suffice, or the check does not go through it. `inconclusive`: the check is not green on the whole patch, or no part turns it red and at least one is `broken`: without that part the check no longer reaches its assertion, so it may be calling code the fix added instead of the entry point that existed before. Only code is ablated; tests, documents and lockfiles are listed and left in place. An unobserved part is not wrong by itself: it is the part of the fix nothing in this plan would notice missing.',
    '',
  ].join('\n')
}

// Runs the ablation and returns { exitCode, output, result }. Throws PlanError when the plan
// is invalid or its pinned inputs changed.
export async function runAblation({ root, planPath, allowEnv = [] }) {
  const planDir = dirname(planPath)
  let raw
  try {
    raw = JSON.parse(readFileSync(planPath, 'utf8'))
  } catch (error) {
    throw new PlanError(`cannot read the plan: ${error.message}`)
  }
  const plan = validatePlan(raw)
  const checks = plan.checks.filter((check) => MARKER_KINDS.has(check.kind))
  if (checks.length === 0) throw new PlanError('the plan has no exploit or variant check to ablate')
  const forwardedEnv = resolveForwardedEnv(allowEnv)
  const pins = verifyPins(root, planDir, plan)
  const planArtifacts = snapshotPlanDir(planDir, planPath)

  const tests = new Set(plan.overlay.map((entry) => entry.path))
  const named = (path) => checks.some((check) => check.argv.some((argument) => argument === path || argument.endsWith(`/${path}`)))
  const { granularity, units: split } = unitsOf(pins.patch)
  const units = split.map((unit, index) => ({
    ...unit,
    id: `u${String(index + 1).padStart(2, '0')}`,
    role: roleOf(unit, (path) => tests.has(path) || named(path)),
  }))

  const output = nextOutputDir(planDir, ABLATIONS)
  const context = { evidence: output, planArtifacts, forwardedEnv, caseId: plan.case_id, fixture: plan.fixture ?? null }
  const checkouts = createCheckouts(root, plan, pins)
  const outcomes = new Map(checks.map((check) => [check.id, { reference: null, units: {} }]))
  let sequence = 0
  let cleanupErrors
  try {
    for (const check of checks) {
      outcomes.get(check.id).reference = colorOf(await observeCheck(check, 'patched', checkouts.patched, context, (sequence += 1)))
    }
    for (const unit of units.filter((candidate) => candidate.role === 'code')) {
      const saved = snapshot(checkouts.patched, unit.paths)
      try {
        git(checkouts.patched, ['apply', '-R', '--whitespace=nowarn', '-'], { input: unit.patch, stdio: ['pipe', 'pipe', 'pipe'] })
        for (const check of checks) {
          // A check that is not green on the whole patch has nothing to lose by ablation.
          if (outcomes.get(check.id).reference !== 'green') continue
          outcomes.get(check.id).units[unit.id] = OUTCOME[colorOf(await observeCheck(check, 'patched', checkouts.patched, context, (sequence += 1)))]
        }
      } catch (error) {
        if (!error.stderr) throw error
        for (const check of checks) outcomes.get(check.id).units[unit.id] = 'broken'
      } finally {
        restore(saved)
      }
    }
  } finally {
    cleanupErrors = checkouts.cleanup()
  }

  const changedCode = [...new Set(units.filter((unit) => unit.role === 'code').flatMap((unit) => unit.paths))]
  const lintable = [
    ...plan.overlay.map((entry) => ({ path: entry.path, text: readFileSync(join(root, entry.path), 'utf8') })),
    ...planArtifacts.filter((artifact) => CODE_EXTENSIONS.test(artifact.path)).map((artifact) => ({ path: artifact.path, text: artifact.bytes.toString('utf8') })),
  ]
  const assessed = checks.map((check) => {
    const { reference, units: perUnit } = outcomes.get(check.id)
    return { id: check.id, kind: check.kind, reference, units: perUnit, verdict: verdictOf(reference, Object.values(perUnit)) }
  })
  const codeUnits = units.filter((unit) => unit.role === 'code')
  const result = {
    schema_version: SCHEMA_VERSION,
    case_id: plan.case_id,
    base_commit: pins.base,
    patch_sha256: plan.expected_patch_sha256,
    granularity,
    units: units.map((unit) => ({ id: unit.id, file: unit.paths.join(' -> '), hunk: unit.hunk, role: unit.role })),
    checks: assessed,
    unobserved_units: codeUnits.filter((unit) => !assessed.some((check) => check.units[unit.id] === 'required')).map((unit) => unit.id),
    test_warnings: lintable.flatMap((file) => lintTest(file.path, file.text, changedCode)),
    cleanup_errors: cleanupErrors,
    status: assessed.some((check) => check.verdict === 'inconclusive') || cleanupErrors.length > 0 ? 'incomplete' : assessed.every((check) => check.verdict === 'anchored') ? 'anchored' : 'unanchored',
    human_review_required: true,
  }
  writeFileSync(join(output, 'ablation.json'), `${JSON.stringify(result, null, 2)}\n`)
  writeFileSync(join(output, 'report.md'), report(result))
  const exitCode = result.status === 'incomplete' ? EXIT.incomplete : result.status === 'anchored' ? EXIT.clean : EXIT.findings
  return { exitCode, output, result }
}
