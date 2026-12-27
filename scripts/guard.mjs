#!/usr/bin/env node
// PreToolUse hook on Write, Edit and Bash. The session that runs the loop must not be able to
// authorize itself or quietly weaken the evidence. A write to the scope file is denied in every
// permission mode: the agent drafts a candidate and the owner imports it out of band. So is a
// write to the escalation tokens or the step chain, and a `resume` run by the session: the
// owner's confirmation is not something the session can produce. Edits to the lock file and to
// any locked test stop at a prompt the owner answers.
//
// Known limits, stated so nobody mistakes this for a sandbox:
//  - Where a person can answer, it asks, so the owner can approve a legitimate change. In
//    modes that answer prompts on their own it denies instead: several open reports
//    (anthropics/claude-code #89561, #83766, #77212) show a hook's "ask" being approved there
//    with nobody looking.
//  - A shell command is only checked for a write to the scope file, and only by its text (see
//    scope-guard.mjs). `validate` still catches a changed test by its hash.
//  - A network command is checked against the scope, the run is counted and capped, and a
//    request waiting for the owner pauses the session, all by reading the call's text and the
//    state on disk (see egress-guard.mjs and action-guard.mjs for what that does not see).
//  - Hook input that cannot be parsed is denied. Claude Code always sends valid JSON, so this
//    never fires on a real call, and an unreadable call can no longer slip past unchecked.

import { readFileSync, realpathSync } from 'node:fs'
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { LOCK_FILE, readLock } from './lib/lock.mjs'
import { findRoot } from './lib/root.mjs'
import { SCOPE_FILE } from './lib/scope.mjs'
import { actionDecision } from './lib/action-guard.mjs'
import { egressDecision } from './lib/egress-guard.mjs'
import { scopeWriteDecision } from './lib/scope-guard.mjs'
import { stateWriteDecision } from './lib/state-guard.mjs'

// `cwd` is not the repository root, so the root is found from the file being edited, not from
// where the session happens to run. The scope file is protected even before `.sec-loop` exists
// (hasState false), so the owner's first authorization cannot be written by the loop itself.
function fileRoot(filePath) {
  if (typeof filePath !== 'string' || filePath === '') return null
  const abs = isAbsolute(filePath) ? filePath : resolve(filePath)
  const found = findRoot(dirname(abs))
  return found ? { ...found, abs } : null
}

export function decide(filePath) {
  const found = fileRoot(filePath)
  if (!found) return null
  const { root, hasState, abs } = found
  const rel = relative(root, abs).split(sep).join('/')
  if (rel === SCOPE_FILE) {
    return 'This is the sec-loop authorization file. Only the owner of the code decides what is in scope.'
  }
  if (!hasState) return null
  if (rel === LOCK_FILE) {
    return 'This file holds the hashes of locked regression tests. Change it with `sec-loop.mjs lock`, after a new red run.'
  }
  if (readLock(root).tests[rel]) {
    return 'This regression test is locked: it already proved the bug. Editing it means proving red again on the baseline.'
  }
  return null
}

const UNATTENDED_MODES = new Set(['auto', 'bypassPermissions', 'dontAsk'])

export function decisionFor(permissionMode) {
  return UNATTENDED_MODES.has(permissionMode) ? 'deny' : 'ask'
}

function emit(permissionDecision, permissionDecisionReason) {
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } }))
}

// The session can `cd` below the project or run above it, so the project directory and the
// repository of the file being written are checked as well as cwd.
function scopeRoots(input) {
  const edited = fileRoot(input.tool_input && input.tool_input.file_path)
  return [...new Set([process.env.CLAUDE_PROJECT_DIR, input.cwd, process.cwd(), edited && edited.root].filter((dir) => typeof dir === 'string' && dir !== ''))]
}

// One directory spelled two ways (/tmp and /private/tmp) is one run: counted once per call.
function runRoots(input) {
  return [
    ...new Set(
      scopeRoots(input).map((dir) => {
        try {
          return realpathSync(dir)
        } catch {
          return dir
        }
      }),
    ),
  ]
}

function main() {
  let input
  try {
    input = JSON.parse(readFileSync(0, 'utf8'))
  } catch {
    input = null
  }
  if (typeof input !== 'object' || input === null) {
    emit('deny', 'sec-loop could not read this tool call, so it cannot tell whether it touches a protected file. Retry the call.')
    return
  }
  const ownerOnly = scopeRoots(input)
    .flatMap((root) => [scopeWriteDecision, stateWriteDecision].map((decision) => decision({ toolName: input.tool_name, toolInput: input.tool_input, root })))
    .find((decision) => decision.deny)
  if (ownerOnly) {
    emit('deny', ownerOnly.reason)
    return
  }
  // Only a call the file gates let through is counted against the run, and only then is its
  // text read for hosts.
  const call = { toolName: input.tool_name, toolInput: input.tool_input, nowMs: Date.now() }
  const roots = runRoots(input)
  const stopped = roots.map((root) => actionDecision({ ...call, root })).find((decision) => decision.deny)
  if (stopped) {
    emit('deny', stopped.reason)
    return
  }
  const egress = roots.map((root) => egressDecision({ ...call, root }))
  const forbidden = egress.find((decision) => decision.deny)
  if (forbidden) {
    emit('deny', forbidden.reason)
    return
  }
  const unlisted = egress.find((decision) => decision.ask)
  if (unlisted) {
    emit(decisionFor(input.permission_mode), unlisted.reason)
    return
  }
  const reason = decide(input.tool_input && input.tool_input.file_path)
  if (!reason) process.exit(0)
  const decision = decisionFor(input.permission_mode)
  emit(decision, decision === 'deny' ? `${reason} Ask the owner to make this change.` : reason)
}

function isEntrypoint() {
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
  } catch {
    return false
  }
}

if (isEntrypoint()) main()
