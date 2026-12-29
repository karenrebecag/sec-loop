import { randomInt } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, relative, sep } from 'node:path'
import { assessChecks, exitCodeFor, needsSuiteBaseline } from './assess.mjs'
import { observeCheck } from './execute.mjs'
import { hashFile, readLock } from './lock.mjs'
import { MARKER_KINDS, PlanError, SCHEMA_VERSION, SIDES_BY_KIND, resolveForwardedEnv, validatePlan } from './plan.mjs'
import { createCheckouts, defaultBase, refPatch, resolveCommit, sha256, verifyPins, workingTreePatch } from './revisions.mjs'

export const PLANS_DIR = '.sec-loop/plans'
const RESULTS = 'results'
export const ABLATIONS = 'ablation'
const MAX_PLAN_ARTIFACT_BYTES = 64 * 1024 * 1024

function* walk(dir, skip = () => false) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (skip(full, entry)) continue
    if (entry.isDirectory()) yield* walk(full, skip)
    else if (entry.isFile()) yield full
  }
}

// The helper files of a plan, read once before anything runs. Every check gets a fresh copy
// of this snapshot, so a check cannot change a helper for the checks after it. The plan itself
// is left out because it names the revisions.
export function snapshotPlanDir(planDir, planPath) {
  const artifacts = []
  let total = 0
  const skip = (full, entry) => entry.isSymbolicLink() || full === planPath || (entry.isDirectory() && (entry.name === RESULTS || entry.name === ABLATIONS))
  for (const file of walk(planDir, skip)) {
    const bytes = readFileSync(file)
    total += bytes.length
    if (total > MAX_PLAN_ARTIFACT_BYTES) throw new PlanError('the plan directory is too large to snapshot')
    artifacts.push({ path: relative(planDir, file), bytes, mode: statSync(file).mode & 0o777 })
  }
  return artifacts
}

export function nextOutputDir(planDir, kind = RESULTS) {
  const parent = join(planDir, kind)
  mkdirSync(parent, { recursive: true })
  const taken = readdirSync(parent).filter((name) => /^\d{3}$/.test(name)).map(Number)
  const dir = join(parent, String(Math.max(0, ...taken) + 1).padStart(3, '0'))
  mkdirSync(join(dir, 'scratch'), { recursive: true })
  return dir
}

async function runCheck(check, checkouts, context, sequenceOf) {
  const runs = {}
  const sides = [...SIDES_BY_KIND[check.kind]]
  // Exploit and variant sides run in random order so the order itself says nothing.
  if (MARKER_KINDS.has(check.kind) && randomInt(2) === 1) sides.reverse()
  for (const side of sides) runs[side] = await observeCheck(check, side, checkouts[side], context, sequenceOf(check, side))
  const observed = { ...check, runs }
  if (needsSuiteBaseline(observed)) runs.base = await observeCheck(check, 'base', checkouts.base, context, sequenceOf(check, 'base'))
  if (check.kind !== 'behavior' || !runs.base.stdout || !runs.patched.stdout) return observed
  const content = (run) => {
    const read = (name) => readFileSync(join(context.evidence, name))
    if (check.compare_stream === 'stdout') return read(run.stdout)
    if (check.compare_stream === 'stderr') return read(run.stderr)
    return Buffer.concat([read(run.stdout), read(run.stderr)])
  }
  const base = content(runs.base)
  const patched = content(runs.patched)
  return { ...observed, comparison: { stream: check.compare_stream, matched: base.equals(patched), base_sha256: sha256(base), patched_sha256: sha256(patched) } }
}

const LEVELS = {
  source: 'source or patch invariants, without compiling or executing target behavior',
  build: 'target compilation or analysis, without executing the reported behavior',
  runtime: 'execution of the reported behavior and its safety assertions',
}

function report(result) {
  const { assessment } = result
  const headline = assessment.status === 'incomplete'
    ? 'The validation is incomplete: the gaps below have to be resolved before drawing a conclusion.'
    : assessment.findings.length > 0
      ? 'The patch needs repair: the findings below are supported by the recorded runs.'
      : 'All supplied checks passed. Human review is still required.'
  const observation = (run) => (run ? `${run.status}, exit ${run.exit_code}${run.marker === null ? '' : `, marker ${run.marker ? 'seen' : 'missing'}`}` : 'not run')
  return [
    `# Validation of ${result.finding.id}`,
    '',
    result.finding.summary,
    '',
    headline,
    '',
    `- Evidence level: \`${result.evidence_level}\` (${LEVELS[result.evidence_level]})`,
    `- Baseline: \`${result.base_commit}\``,
    `- Patch: ${result.patched_commit ? `\`${result.patched_commit}\`` : `\`${result.patch_file}\``} (sha256 \`${result.patch_sha256}\`)`,
    '',
    '## Findings',
    '',
    ...(assessment.findings.length > 0 ? assessment.findings.map((f) => `- \`${f.check_id}\` (${f.kind}): ${f.message}`) : ['None.']),
    '',
    '## Gaps',
    '',
    ...(assessment.gaps.length > 0 ? assessment.gaps.map((g) => `- ${g.check_id ? `\`${g.check_id}\`: ` : ''}${g.reason}`) : ['None.']),
    '',
    '## Checks',
    '',
    '| Check | Kind | Baseline | Patched |',
    '|---|---|---|---|',
    ...result.checks.map((c) => `| \`${c.id}\` | ${c.kind} | ${observation(c.runs.base)} | ${observation(c.runs.patched)} |`),
    '',
    'A passing check proves only what its assertion asserts. Read the archived helpers and the raw output before relying on this result.',
    '',
  ].join('\n')
}

function writeArtifacts(output, result, plan, patch) {
  writeFileSync(join(output, 'plan.snapshot.json'), `${JSON.stringify(plan, null, 2)}\n`)
  writeFileSync(join(output, 'patch.diff'), patch)
  writeFileSync(join(output, 'result.json'), `${JSON.stringify(result, null, 2)}\n`)
  writeFileSync(join(output, 'report.md'), report(result))
  const files = [...walk(output, (full, entry) => entry.isSymbolicLink())].map((file) => ({ path: relative(output, file).split(sep).join('/'), sha256: hashFile(file) }))
  writeFileSync(join(output, 'artifact-manifest.json'), `${JSON.stringify({ schema_version: SCHEMA_VERSION, files: files.toSorted((a, b) => (a.path < b.path ? -1 : 1)) }, null, 2)}\n`)
}

// Runs a plan and returns { exitCode, output, result }. Throws PlanError for a plan that is
// invalid or whose pinned inputs changed; nothing has run in that case.
export async function runPlan({ root, planPath, allowEnv = [] }) {
  const planDir = dirname(planPath)
  let raw
  try {
    raw = JSON.parse(readFileSync(planPath, 'utf8'))
  } catch (error) {
    throw new PlanError(`cannot read the plan: ${error.message}`)
  }
  const plan = validatePlan(raw)
  const forwardedEnv = resolveForwardedEnv(allowEnv)
  const pins = verifyPins(root, planDir, plan)
  const planArtifacts = snapshotPlanDir(planDir, planPath)
  const output = nextOutputDir(planDir)
  const context = { evidence: output, planArtifacts, forwardedEnv, caseId: plan.case_id, fixture: plan.fixture ?? null }
  // Evidence file names follow plan order, whatever order the runs actually happened in.
  const slots = plan.checks.flatMap((check) => ['base', 'patched'].map((side) => `${check.id}/${side}`))
  const sequenceOf = (check, side) => slots.indexOf(`${check.id}/${side}`) + 1

  const checkouts = createCheckouts(root, plan, pins)
  const checks = []
  let cleanupErrors
  try {
    for (const check of plan.checks) checks.push(await runCheck(check, checkouts, context, sequenceOf))
  } finally {
    cleanupErrors = checkouts.cleanup()
  }
  const assessment = assessChecks(checks, cleanupErrors)
  const result = {
    schema_version: SCHEMA_VERSION,
    case_id: plan.case_id,
    finding: plan.finding,
    evidence_level: plan.evidence_level,
    base_commit: pins.base,
    ...(pins.patched ? { patched_commit: pins.patched } : { patch_file: plan.patch_file }),
    patch_sha256: plan.expected_patch_sha256,
    changed_files: plan.changed_files,
    overlay: plan.overlay,
    links: plan.links,
    forwarded_env: forwardedEnv,
    checks,
    assessment,
  }
  writeArtifacts(output, result, plan, pins.patch)
  return { exitCode: exitCodeFor(assessment), output, result }
}

// Writes a plan with every input pinned and no checks yet. Without `patched`, the patch is
// the uncommitted work in the tree, saved next to the plan so the run does not depend on the
// tree staying as it is. A plan pins one patch: after the fix changes, refresh it.
export function scaffoldPlan({ root, caseId, summary, base, patched, refresh = false }) {
  const planDir = join(root, PLANS_DIR, caseId)
  const planPath = join(planDir, 'plan.json')
  if (existsSync(planPath) && !refresh) throw new PlanError(`a plan already exists at ${relative(root, planPath)}: pass --refresh to pin it to the current patch and keep its checks`)
  const previous = existsSync(planPath) ? JSON.parse(readFileSync(planPath, 'utf8')) : {}
  const baseRef = base || defaultBase(root)
  const baseCommit = resolveCommit(root, baseRef)
  const patch = patched ? refPatch(root, baseCommit, resolveCommit(root, patched)) : workingTreePatch(root, baseCommit)
  if (patch.files.length === 0) throw new PlanError('there is no difference between the baseline and the patch')
  const locked = Object.entries(readLock(root).tests).filter(([path, entry]) => existsSync(join(root, path)) && hashFile(join(root, path)) === entry.sha256)
  const linkable = existsSync(join(root, 'node_modules')) && statSync(join(root, 'node_modules')).isDirectory()
  mkdirSync(planDir, { recursive: true })
  if (!patched) writeFileSync(join(planDir, 'patch.diff'), patch.bytes)
  const plan = {
    schema_version: SCHEMA_VERSION,
    case_id: caseId,
    evidence_level: previous.evidence_level || 'runtime',
    finding: { id: caseId, summary: summary || previous.finding?.summary },
    base_ref: baseRef,
    expected_base_commit: baseCommit,
    ...(patched ? { patched_ref: patched, expected_patched_commit: resolveCommit(root, patched) } : { patch_file: 'patch.diff' }),
    expected_patch_sha256: sha256(patch.bytes),
    changed_files: patch.files,
    overlay: locked.map(([path, entry]) => ({ path, sha256: entry.sha256 })),
    links: linkable ? ['node_modules'] : [],
    ...(previous.fixture ? { fixture: previous.fixture } : {}),
    checks: previous.checks || [],
  }
  validatePlan(plan)
  writeFileSync(planPath, `${JSON.stringify(plan, null, 2)}\n`)
  return { planPath, plan }
}
