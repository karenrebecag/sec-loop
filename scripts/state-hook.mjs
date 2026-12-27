#!/usr/bin/env node
// SessionStart and UserPromptSubmit hook. It reads the shared .sec-loop state and surfaces, as
// non-blocking context, the findings sec-loop is in the middle of closing, with the next command
// for each. It never blocks a prompt and never asks Claude to continue: the owner starts every
// turn of the loop. On anything unexpected it stays silent (exit 0, no output), because a hook
// that breaks a prompt is worse than one that says nothing.
//
// The companion break-loop state hook covers the offensive side (handed-off findings a defensive
// run has not picked up yet); this one reports only what has entered verification or later, so the
// two halves do not print the same thing.

import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { findRoot } from './lib/root.mjs'
import { openFindings, readLoopState } from './lib/state.mjs'

const NEXT = {
  rejected: 'verified FALSE_POSITIVE: the loop stops here; record it as not a bug, or decide otherwise yourself',
  handed_off: 'verify it: run the sec-loop:verify skill, then sec-loop:judge',
  verified: 'plan it: SL plan <id> --summary "<one line>"',
  planned: 'validate it: SL validate .sec-loop/plans/<id>/plan.json',
  validated: 'ablate and record: SL ablate .sec-loop/plans/<id>/plan.json, then the vector-reviewer agent',
}

export function render(state) {
  if (!state.present) return null
  const inClose = openFindings(state).filter((f) => f.stage !== 'handed_off')
  if (inClose.length === 0) return null
  const lines = inClose.map((f) => `  - ${f.id} (${f.stage}): ${NEXT[f.stage] ?? 'continue /sec-loop:loop'}`)
  return [
    `sec-loop: ${inClose.length} finding(s) mid-close in .sec-loop/. Continue with /sec-loop:loop when you choose.`,
    ...lines,
  ].join('\n')
}

function main() {
  let input
  try {
    input = JSON.parse(readFileSync(0, 'utf8'))
  } catch {
    process.exit(0)
  }
  let context
  try {
    context = render(readLoopState(findRoot(input.cwd || process.cwd())?.root ?? null))
  } catch {
    process.exit(0)
  }
  if (!context) process.exit(0)
  const event = input.hook_event_name === 'SessionStart' ? 'SessionStart' : 'UserPromptSubmit'
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: event, additionalContext: context } }))
}

function isEntrypoint() {
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
  } catch {
    return false
  }
}

if (isEntrypoint()) main()
