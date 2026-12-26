#!/usr/bin/env node
// PreToolUse hook on Write and Edit. The session that runs the loop must not be able to
// authorize itself or quietly weaken the evidence, so edits to the scope file, the lock file
// and any locked test stop at a prompt the owner answers.
//
// Known limits, stated so nobody mistakes this for a sandbox:
//  - It asks, it does not block: the owner can approve a legitimate change.
//  - A file changed through the shell is not seen here. `verify` still catches a changed test
//    by its hash, and a changed scope shows up in `git diff`.
//  - If the hook input cannot be parsed, no decision is returned and the edit proceeds.

import { existsSync, readFileSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { LOCK_FILE, STATE_DIR, readLock } from './lib/lock.mjs'
import { SCOPE_FILE } from './lib/scope.mjs'

export function decide(root, filePath) {
  if (typeof filePath !== 'string' || filePath === '') return null
  if (!existsSync(join(root, STATE_DIR))) return null
  const rel = relative(root, isAbsolute(filePath) ? filePath : join(root, filePath)).split(sep).join('/')
  if (rel === SCOPE_FILE) {
    return 'This is the sec-loop authorization file. Only the owner of the code decides what is in scope.'
  }
  if (rel === LOCK_FILE) {
    return 'This file holds the hashes of locked regression tests. Change it with `sec-loop.mjs lock`, after a new red run.'
  }
  if (readLock(root).tests[rel]) {
    return 'This regression test is locked: it already proved the bug. Editing it means proving red again on the baseline.'
  }
  return null
}

function main() {
  let input
  try {
    input = JSON.parse(readFileSync(0, 'utf8'))
  } catch {
    process.exit(0)
  }
  const reason = decide(input.cwd || process.cwd(), input.tool_input && input.tool_input.file_path)
  if (!reason) process.exit(0)
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'ask',
        permissionDecisionReason: reason,
      },
    }),
  )
}

function isEntrypoint() {
  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)
  } catch {
    return false
  }
}

if (isEntrypoint()) main()
