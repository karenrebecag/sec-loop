import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { STATE_DIR } from './lock.mjs'

// The hook and the CLI are handed a current directory that can sit above or below the target's
// repository (a worktree subfolder, or a parent that holds several repos). cwd is therefore not
// the root, and no field or env var gives the git root, so it is found by walking up: the first
// ancestor that already holds .sec-loop defines the root, otherwise the nearest .git does. The
// .git fallback is what lets the owner's first scope.json be protected before .sec-loop exists.
export function findRoot(start) {
  let dir = start
  let gitRoot = null
  while (true) {
    if (existsSync(join(dir, STATE_DIR))) return { root: dir, hasState: true }
    if (gitRoot === null && existsSync(join(dir, '.git'))) gitRoot = dir
    const parent = dirname(dir)
    if (parent === dir) break
    dir = parent
  }
  return gitRoot ? { root: gitRoot, hasState: false } : null
}
