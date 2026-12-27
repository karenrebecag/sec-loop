import { join } from 'node:path'
import { pendingEscalations } from './escalation.mjs'
import { DEFAULT_LIMITS, ORCHESTRATOR_DIR, STATE_FILE, loadState, runDecision } from './orchestrator-state.mjs'
import { ownCliCall } from './shell-words.mjs'
import { readPlain, replaceAtomic, stateDir } from './state-files.mjs'

// The action gate. The step breaker and the pause for the owner were kept by the session itself
// (`sec-loop.mjs step`, and prose telling it to stop), and the Stop hook only speaks once the
// session has already stopped. Here the hook keeps both, on every Write, Edit and Bash.

export const TALLY_FILE = `${ORCHESTRATOR_DIR}/tool-calls.json`

// Ten Write, Edit or Bash calls for each of the 50 steps the chain allows. A step is one gate:
// a CLI command, a few edits, a test run. Ten per step is an estimate, not a measurement: it is
// meant to sit well above an honest run, so that the step breaker trips first, and to end a run
// that keeps working without recording steps. Tune it from real runs.
export const MAX_TOOL_CALLS = DEFAULT_LIMITS.maxSteps * 10

const GATED_TOOLS = new Set(['Write', 'Edit', 'Bash'])
// What still runs while the owner is being waited for. `escalate` files another request for
// the same owner, `escalation` reads a request's state, `step` records the pause in the chain:
// none of them acts on a target or changes the code. `resume` is not here: it is the owner's,
// from their own terminal, where this hook does not run.
const WHILE_PAUSED = new Set(['escalate', 'escalation', 'step'])

const allow = { deny: false, reason: '' }
const denyWith = (reason) => ({ deny: true, reason })
const OWNER_RESETS = `The owner reviews it and removes ${STATE_FILE} to start a new run.`

// The run a tally belongs to: its first step's hash, which no other run shares (the step
// carries its time). A new run, after the owner removed the old state, starts a new count.
const runId = (state) => state.steps[0]?.hash ?? state.head

// HACK: the tally is a plain file next to the chain, kept from the session only by the write
// gate (state-guard.mjs refuses its tool calls on this directory), the chain's own ceiling: it
// has no key, and the hook runs as the same OS user as the session. Read, add one, rename, with
// no lock, so two calls checked at once can count as one. Keep the count in a process the
// session cannot signal or write to (a second OS user, the sandbox's supervisor) when a run is
// left unattended.
function countCall(root, state) {
  if (!stateDir(root, ORCHESTRATOR_DIR)) throw new Error(`${ORCHESTRATOR_DIR} is not a directory inside the project`)
  const path = join(root, TALLY_FILE)
  const file = readPlain(path)
  if (file.problem && file.problem !== 'missing') throw new Error(`${TALLY_FILE} is not a regular file`)
  const tally = file.bytes ? JSON.parse(file.bytes.toString('utf8')) : { run: runId(state), count: 0 }
  // A count that cannot be read is not a count of zero.
  if (typeof tally !== 'object' || tally === null || typeof tally.run !== 'string' || !Number.isInteger(tally.count) || tally.count < 0) {
    throw new Error(`${TALLY_FILE} does not hold a count`)
  }
  const count = (tally.run === runId(state) ? tally.count : 0) + 1
  replaceAtomic(path, `${JSON.stringify({ version: 1, run: runId(state), count })}\n`)
  return count
}

function breakerDecision(root) {
  // A run exists once its first step is recorded: state.json is the only trace a run leaves,
  // and the owner removing it is what ends one. Without it this is a plain session, and
  // nothing is counted or capped.
  const loaded = loadState(root)
  if (loaded.ok && loaded.code === 'NO_STATE') return allow
  const run = runDecision(root)
  if (!run.ok) return denyWith(`sec-loop: the orchestrated run stopped: ${run.code} (${run.reason}). Stop here and report it. ${OWNER_RESETS}`)
  const count = countCall(root, run.state)
  if (count > MAX_TOOL_CALLS) {
    return denyWith(`sec-loop: this orchestrated run has made ${count} Write, Edit and Bash calls, the limit is ${MAX_TOOL_CALLS}. Stop here and report what is done and what is not. ${OWNER_RESETS}`)
  }
  return allow
}

function pauseDecision(toolName, toolInput, root, nowMs) {
  const pending = pendingEscalations(root, nowMs)
  if (pending.length === 0) return allow
  if (toolName === 'Bash' && WHILE_PAUSED.has(ownCliCall(toolInput?.command, root)?.subcommand)) return allow
  const waiting = pending.map((entry) => `${entry.id.slice(0, 12)} (${entry.action} on ${entry.target})`).join(', ')
  return denyWith(`sec-loop: a request is waiting for the owner: ${waiting}. Stop here and wait: the owner confirms it with \`sec-loop.mjs resume\` from their own terminal. Until then only \`sec-loop.mjs escalate\`, \`escalation\` and \`step\` run, each as a single plain command.`)
}

// { deny, reason }. Never throws: a gate that cannot be checked refuses.
export function actionDecision({ toolName, toolInput, root, nowMs } = {}) {
  try {
    if (!GATED_TOOLS.has(toolName) || typeof root !== 'string' || root === '') return allow
    const breaker = breakerDecision(root)
    return breaker.deny ? breaker : pauseDecision(toolName, toolInput, root, nowMs)
  } catch (error) {
    return denyWith(`sec-loop could not check this run's limits (${error?.message || 'error'}), so this call is refused rather than let past uncounted. The owner inspects ${ORCHESTRATOR_DIR}.`)
  }
}
