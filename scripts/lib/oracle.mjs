import { readFileSync, statSync } from 'node:fs'
import { resolveInside } from './paths.mjs'

// Decides whether a proof of concept tells the bug apart from its absence. A success pattern that
// also shows up when the attack is not made proves nothing, and a control that never ran looks
// exactly like a control that came out clean, so both runs have to leave their own signal. The
// three conditions follow Decepticon's validate_evidence. Two of its habits are left out on
// purpose: the exit code is never read, because an exploit that works may still exit non-zero,
// and a pattern that does not compile is an error instead of being retried as a plain substring.

export class OracleError extends Error {}

export const ORACLE_VERDICTS = ['discriminating', 'non_discriminating', 'inconclusive']
export const ORACLE_REASONS = { noise: 'noise_match', positive: 'positive_no_match', control: 'control_no_baseline' }

// HACK: outputs are read whole and capped at 1 MiB. Stream them when a real proof needs more.
const MAX_OUTPUT_BYTES = 1024 * 1024

function compile(patterns, label) {
  if (!Array.isArray(patterns) || patterns.length === 0) throw new OracleError(`${label}: needs at least one pattern`)
  return patterns.map((source, index) => {
    if (typeof source !== 'string' || source === '') throw new OracleError(`${label}[${index}]: must be a non-empty regular expression`)
    let regex
    try {
      regex = new RegExp(source, 'm')
    } catch (error) {
      throw new OracleError(`${label}[${index}]: invalid regular expression (${error.message})`)
    }
    // A pattern that matches nothing at all would "find" its signal in a run that printed nothing.
    if (regex.test('')) throw new OracleError(`${label}[${index}]: matches empty output, so it cannot show that a run produced anything`)
    return { source, regex }
  })
}

const hits = (compiled, text) => compiled.filter(({ regex }) => regex.test(text)).map(({ source }) => source)

export function evaluateOracle({ positiveOutput, controlOutput, successPatterns, baselinePatterns }) {
  if (typeof positiveOutput !== 'string' || typeof controlOutput !== 'string') throw new OracleError('the positive and control outputs must be text')
  const success = compile(successPatterns, 'success_patterns')
  const baseline = compile(baselinePatterns, 'baseline_patterns')
  const matched = { success: hits(success, positiveOutput), baseline: hits(baseline, controlOutput) }
  const noiseMatches = hits(success, controlOutput)
  // Noise is reported first: once the success pattern fires on the control, the other two
  // conditions cannot rescue the proof.
  if (noiseMatches.length > 0) return { verdict: 'non_discriminating', matched, noiseMatches, reason: ORACLE_REASONS.noise }
  if (matched.success.length === 0) return { verdict: 'inconclusive', matched, noiseMatches, reason: ORACLE_REASONS.positive }
  if (matched.baseline.length === 0) return { verdict: 'inconclusive', matched, noiseMatches, reason: ORACLE_REASONS.control }
  return { verdict: 'discriminating', matched, noiseMatches, reason: null }
}

function loadOutput(root, part, label) {
  if (!part || typeof part !== 'object') throw new OracleError(`${label}: missing`)
  const resolved = resolveInside(root, part.output_path)
  if (!resolved) throw new OracleError(`${label}.output_path: must be an existing file inside the workspace, given relative to it`)
  const stat = statSync(resolved.abs)
  if (!stat.isFile()) throw new OracleError(`${label}.output_path: ${part.output_path} is not a file`)
  if (stat.size > MAX_OUTPUT_BYTES) throw new OracleError(`${label}.output_path: ${part.output_path} is larger than ${MAX_OUTPUT_BYTES} bytes`)
  return { rel: resolved.rel, inode: `${stat.dev}:${stat.ino}`, text: readFileSync(resolved.abs, 'utf8') }
}

// Reads the two recorded outputs and judges them. `spec` is the `oracle` object of a verification
// record: { positive: { output_path, success_patterns }, negative_control: { output_path,
// baseline_patterns } }. Anything else in it, a command or an exit code, is not read.
export function runOracle(root, spec) {
  if (!spec || typeof spec !== 'object') throw new OracleError('oracle: needs positive and negative_control')
  const positive = loadOutput(root, spec.positive, 'positive')
  const control = loadOutput(root, spec.negative_control, 'negative_control')
  // Compared after resolving, so a symlink or a hard link to the positive output cannot pass
  // for a control run.
  if (positive.rel === control.rel || positive.inode === control.inode) {
    throw new OracleError('positive and negative_control must be two distinct output files')
  }
  const result = evaluateOracle({
    positiveOutput: positive.text,
    controlOutput: control.text,
    successPatterns: spec.positive.success_patterns,
    baselinePatterns: spec.negative_control.baseline_patterns,
  })
  return { ...result, positivePath: positive.rel, controlPath: control.rel }
}
