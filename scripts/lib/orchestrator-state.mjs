import { join } from 'node:path'
import { STATE_DIR } from './scope.mjs'
import { readPlain, replaceAtomic, stateDir } from './state-files.mjs'
import { bindingId as contentHash } from './verification.mjs'

// The step log of an orchestrated run, and the breakers that end it (OWASP agentic guidance:
// a guardian check at every step, hard limits on how long an agent runs by itself). Every step
// is chained to the one before by hash, so a step edited or removed afterwards breaks the chain
// and the run is void.
export const ORCHESTRATOR_DIR = `${STATE_DIR}/orchestrator`
export const STATE_FILE = `${ORCHESTRATOR_DIR}/state.json`

// 50 steps: one finding costs about a dozen recorded gates (scope, recon, verify, judge, test,
// lock, fix, variants, plan, validate, ablate, audit) and the loop allows three validation
// rounds, so 50 is two or three findings before the owner looks again.
// Depth 5: orchestrate (0) -> loop (1) -> verify or variants (2) -> a delegated agent (3) is the
// deepest real nesting; anything past 5 is a delegation loop, not work.
//
// There is no cost breaker. A plugin script cannot read what a session has spent in tokens or
// dollars: that number lives in the session or the Agent SDK, which this plugin does not use.
// Steps and depth are what can be counted here, so they are the limits.
export const DEFAULT_LIMITS = Object.freeze({ maxSteps: 50, maxDepth: 5 })

const GENESIS = '0'.repeat(64)
const refused = (code, reason) => ({ ok: false, code, reason })
const isText = (value, max) => typeof value === 'string' && value.trim() !== '' && value.length <= max
const errorName = (error) => error?.code || error?.name || 'error'

export const emptyState = () => ({ version: 1, step_count: 0, max_depth: 0, head: GENESIS, steps: [] })

const linkHash = (prev, step) => contentHash({ prev, step })

function isStep(step) {
  return typeof step === 'object' && step !== null && isText(step.kind, 64) && isText(step.ref, 500) && Number.isInteger(step.depth) && step.depth >= 0 && isText(step.at, 40)
}

// Pure: the state with one more step.
export function appendStep(state, step) {
  const entry = { seq: state.step_count + 1, step, prev: state.head, hash: linkHash(state.head, step) }
  return { ...state, step_count: entry.seq, max_depth: Math.max(state.max_depth, step.depth), head: entry.hash, steps: [...state.steps, entry] }
}

// HACK: the chain has no key, so it catches a step edited, reordered or dropped in place, and
// not a whole log rewritten from the first step by something that can write the file. The
// write gate is what keeps the session from doing that. Anchor the head outside the project
// (a signed tag, the owner's keychain) if the log ever has to stand as evidence by itself.
export function verifyChain(state) {
  try {
    if (typeof state !== 'object' || state === null || !Array.isArray(state.steps)) return refused('CHAIN_BROKEN', 'the step log is not a step log')
    let head = GENESIS
    let depth = 0
    for (const [index, entry] of state.steps.entries()) {
      if (!isStep(entry?.step) || entry.seq !== index + 1 || entry.prev !== head || entry.hash !== linkHash(head, entry.step)) {
        return refused('CHAIN_BROKEN', `step ${index + 1} does not follow from the step before it`)
      }
      head = entry.hash
      depth = Math.max(depth, entry.step.depth)
    }
    if (state.head !== head || state.step_count !== state.steps.length || state.max_depth !== depth) return refused('CHAIN_BROKEN', 'the totals do not match the steps')
    return { ok: true, code: 'CHAIN_OK', reason: '' }
  } catch {
    return refused('CHAIN_BROKEN', 'the step log could not be checked')
  }
}

// A tripped breaker is a stop, never a warning. Limits that are not numbers trip it too.
export function checkBreakers(state, limits = DEFAULT_LIMITS) {
  const { maxSteps, maxDepth } = limits ?? {}
  if (!(state?.step_count <= maxSteps)) return { tripped: true, code: 'MAX_STEPS', reason: `${state?.step_count} steps, the limit is ${maxSteps}` }
  if (!(state?.max_depth <= maxDepth)) return { tripped: true, code: 'MAX_DEPTH', reason: `depth ${state?.max_depth}, the limit is ${maxDepth}` }
  return { tripped: false, code: 'WITHIN_LIMITS', reason: '' }
}

// No file yet is a run that has not started. A file that cannot be read is a broken one.
export function loadState(root) {
  try {
    const file = readPlain(join(root, STATE_FILE))
    if (file.problem === 'missing') return { ok: true, code: 'NO_STATE', reason: '', state: emptyState() }
    if (!file.bytes || !stateDir(root, ORCHESTRATOR_DIR)) return refused('STATE_UNREADABLE', `${STATE_FILE} is not a regular file inside the project`)
    return { ok: true, code: 'STATE', reason: '', state: JSON.parse(file.bytes.toString('utf8')) }
  } catch (error) {
    return refused('STATE_UNREADABLE', `${STATE_FILE} could not be read (${errorName(error)})`)
  }
}

// What stands between the run and its next step: a log that cannot be trusted, or a limit.
export function runDecision(root, limits = DEFAULT_LIMITS) {
  const loaded = loadState(root)
  if (!loaded.ok) return loaded
  const chain = verifyChain(loaded.state)
  if (!chain.ok) return chain
  const breaker = checkBreakers(loaded.state, limits)
  if (breaker.tripped) return { ...refused(breaker.code, breaker.reason), state: loaded.state }
  return { ok: true, code: 'CONTINUE', reason: '', state: loaded.state }
}

// HACK: read, append, rename, with no lock: two sessions recording at once can lose a step.
// One session drives a run; take a lock file when a run is ever shared between sessions.
export function recordStep(root, step, limits = DEFAULT_LIMITS) {
  try {
    if (!isStep(step)) return refused('INVALID_STEP', 'a step needs a kind, a ref, a depth of 0 or more and a time')
    // A run that already stopped records nothing more, so the log cannot grow past its limit.
    const before = runDecision(root, limits)
    if (!before.ok) return before
    const dir = stateDir(root, ORCHESTRATOR_DIR, { create: true })
    if (!dir) return refused('STATE_UNREADABLE', `${ORCHESTRATOR_DIR} is not a directory inside the project`)
    const state = appendStep(before.state, { kind: step.kind, ref: step.ref, depth: step.depth, at: step.at })
    replaceAtomic(join(root, STATE_FILE), `${JSON.stringify(state, null, 2)}\n`)
    const breaker = checkBreakers(state, limits)
    return breaker.tripped ? { ...refused(breaker.code, breaker.reason), state } : { ok: true, code: 'RECORDED', reason: '', state }
  } catch (error) {
    return refused('STATE_UNREADABLE', `the step could not be recorded (${errorName(error)})`)
  }
}
