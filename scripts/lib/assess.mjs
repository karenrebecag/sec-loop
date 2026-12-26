import { KINDS, MARKER_KINDS, SIDES_BY_KIND } from './plan.mjs'

// Turns the recorded runs into findings (a supported failure the patch author must fix) and
// gaps (evidence that is missing or cannot be interpreted). They are kept apart on purpose: a
// timeout in one check must not hide a regression in another, and a harness that never ran
// must not be read as either a pass or a failure.

const FINDING_MESSAGES = {
  exploit: 'The original safety assertion still fails on the patched revision.',
  variant: 'The variant safety assertion still fails on the patched revision.',
  behavior: 'Behavior that should remain unchanged differs or fails after the patch.',
  regression: 'The regression check passes on baseline and fails after the patch.',
  security: 'The security check passes on baseline and fails after the patch.',
  suite: 'The suite passes on baseline and fails after the patch.',
}

// The suite runs on the baseline only when it failed on the patch, to attribute the failure.
export function needsSuiteBaseline(check) {
  const patched = check.runs.patched
  return check.kind === 'suite' && patched !== undefined && patched.status === 'completed' && !patched.matched
}

function runGap(check, side) {
  const run = check.runs[side]
  if (!run) return `${side}: required run is missing.`
  if (run.status !== 'completed') return `${side}: ${run.status}: ${run.error || 'inspect the saved execution record'}`
  if (MARKER_KINDS.has(check.kind) && run.marker !== true) return `${side}: marker_missing; the safety assertion was not reached.`
  return null
}

function baselineGap(check) {
  const base = check.runs.base
  if (!base || base.matched) return null
  if (MARKER_KINDS.has(check.kind)) return 'The safety assertion did not fail on baseline; reproduction is missing.'
  if (check.kind === 'suite') return 'The suite also fails on baseline; attribution to the patch is unresolved.'
  return 'The baseline check failed; a new failure cannot be attributed to the patch.'
}

function checkGaps(check) {
  const sides = needsSuiteBaseline(check) ? ['base', 'patched'] : SIDES_BY_KIND[check.kind]
  const runReasons = sides.map((side) => runGap(check, side)).filter(Boolean)
  const reasons = runReasons.length > 0
    ? runReasons
    : [
        baselineGap(check),
        check.kind === 'control' && !check.runs.patched.matched ? 'The patched harness control failed.' : null,
        check.kind === 'behavior' && !check.comparison ? 'Behavior comparison is missing.' : null,
      ].filter(Boolean)
  return reasons.map((reason) => ({ check_id: check.id, reason }))
}

function assessCheck(check) {
  const gaps = checkGaps(check)
  if (gaps.length > 0) return { findings: [], gaps }
  const changed = check.kind === 'behavior' && !check.comparison.matched
  if (check.runs.patched.matched && !changed) return { findings: [], gaps: [] }
  return { findings: [{ check_id: check.id, kind: check.kind, message: FINDING_MESSAGES[check.kind] }], gaps: [] }
}

export function assessChecks(checks, cleanupErrors = []) {
  const missing = KINDS.filter((kind) => !checks.some((check) => check.kind === kind))
  const assessed = checks.map((check) => ({ check, ...assessCheck(check) }))
  const controlsValid = !missing.includes('control') && assessed.every((item) => item.check.kind !== 'control' || item.gaps.length === 0)
  const allFindings = assessed.flatMap((item) => item.findings)
  const gaps = [
    ...(missing.length > 0 ? [{ check_id: null, reason: `Missing required check kinds: ${missing.join(', ')}` }] : []),
    ...assessed.flatMap((item) => item.gaps),
    // Without a working harness control no failure can be blamed on the patch: the
    // observations stay on record, the conclusions are withheld.
    ...(controlsValid ? [] : allFindings.map((finding) => ({ check_id: finding.check_id, reason: 'Failed or missing harness controls prevent interpreting this failure.' }))),
    ...cleanupErrors.map((error) => ({ check_id: null, reason: `Cleanup failed: ${error}` })),
  ]
  return {
    status: gaps.length > 0 ? 'incomplete' : 'complete',
    findings: controlsValid ? allFindings : [],
    gaps,
    human_review_required: true,
  }
}

export const EXIT = { clean: 0, findings: 1, incomplete: 10, invalid: 64 }

export function exitCodeFor(assessment) {
  if (assessment.status === 'incomplete') return EXIT.incomplete
  return assessment.findings.length > 0 ? EXIT.findings : EXIT.clean
}
