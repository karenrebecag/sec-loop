#!/usr/bin/env node
// Stop hook. It never keeps the session going: it emits no `decision: "block"` in any case, so
// this plugin cannot push a run past the point where it tried to stop. When the run has to wait
// for the owner (a pending escalation) or is over (a tripped breaker, a broken step chain) it
// ends the turn with the reason, which also overrides another hook that would continue it:
// `continue: false` takes precedence on Stop (code.claude.com/docs/en/hooks). Input that cannot
// be read ends in silence, which lets the stop happen.

import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { pendingEscalations } from './lib/escalation.mjs'
import { runDecision } from './lib/orchestrator-state.mjs'

export function stopReasons(root, nowMs) {
  const pending = pendingEscalations(root, nowMs).map((entry) => `escalation ${entry.id.slice(0, 12)} (${entry.action} on ${entry.target}) is waiting for the owner, who confirms it with \`sec-loop.mjs resume\` from their own terminal`)
  const run = runDecision(root)
  return run.ok ? pending : [...pending, `the orchestrated run stopped: ${run.code} (${run.reason}). The owner reviews it and removes .sec-loop/orchestrator/state.json to start a new run`]
}

function main() {
  let input
  try {
    input = JSON.parse(readFileSync(0, 'utf8'))
  } catch {
    return
  }
  if (typeof input !== 'object' || input === null) return
  const roots = [...new Set([process.env.CLAUDE_PROJECT_DIR, input.cwd].filter((dir) => typeof dir === 'string' && dir !== ''))]
  const reasons = [...new Set(roots.flatMap((root) => stopReasons(root, Date.now())))]
  if (reasons.length === 0) return
  process.stdout.write(JSON.stringify({ continue: false, stopReason: `sec-loop: ${reasons.join('; ')}.` }))
}

function isEntrypoint() {
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
  } catch {
    return false
  }
}

if (isEntrypoint()) {
  try {
    main()
  } catch {
    // An error here must not turn into a blocked stop.
  }
}
