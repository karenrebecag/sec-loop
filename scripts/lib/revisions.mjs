import { execFileSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { devNull, tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { hashFile } from './lock.mjs'
import { PlanError } from './plan.mjs'

// Everything that touches git: resolving and pinning the two revisions, and building the
// isolated checkouts the checks run in. Hooks are disabled on every call so that validating a
// patch never runs code the repository configured for other purposes.

const LOCK_REASON = 'sec-loop:'
const STATE_EXCLUDE = ':(exclude).sec-loop'

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex')

export function git(cwd, args, options = {}) {
  return execFileSync('git', ['-c', `core.hooksPath=${devNull}`, ...args], {
    cwd,
    maxBuffer: 256 * 1024 * 1024,
    stdio: ['ignore', 'pipe', 'pipe'],
    ...options,
  })
}

const text = (cwd, args, options) => git(cwd, args, options).toString('utf8').trim()

function stateIsIgnored(root) {
  try {
    git(root, ['check-ignore', '-q', '.sec-loop'])
    return true
  } catch {
    return false
  }
}

export function resolveCommit(root, ref) {
  try {
    return text(root, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  } catch {
    throw new PlanError(`cannot resolve "${ref}" to a commit`)
  }
}

// The baseline is the tree with none of the branch's fixes: the merge-base with the default
// branch, or HEAD itself when the fix is still uncommitted on that branch.
export function defaultBase(root) {
  for (const ref of ['origin/HEAD', 'origin/main', 'origin/master', 'main', 'master']) {
    try {
      return text(root, ['merge-base', 'HEAD', ref])
    } catch {
      // ref absent in this repository: try the next one
    }
  }
  return resolveCommit(root, 'HEAD')
}

export function refPatch(root, base, patched) {
  const range = [base, patched, '--', '.', STATE_EXCLUDE]
  return {
    bytes: git(root, ['diff', '--binary', '--no-ext-diff', ...range]),
    files: text(root, ['diff', '--name-only', '--no-ext-diff', ...range]).split('\n').filter(Boolean),
  }
}

// The uncommitted fix as a patch against the baseline. A throwaway index is used so that new,
// untracked files are included without touching the index the user is working with.
export function workingTreePatch(root, base) {
  const scratch = mkdtempSync(join(tmpdir(), 'sec-loop-index-'))
  const env = { ...process.env, GIT_INDEX_FILE: join(scratch, 'index') }
  try {
    git(root, ['read-tree', 'HEAD'], { env })
    // git refuses an exclude pathspec that names an ignored path, and a project that ignores the
    // state directory is the normal case. An ignored directory is not added anyway.
    git(root, ['add', '-A', '--', '.', ...(stateIsIgnored(root) ? [] : [STATE_EXCLUDE])], { env })
    const range = ['--cached', base, '--', '.', STATE_EXCLUDE]
    return {
      bytes: git(root, ['diff', '--binary', '--no-ext-diff', ...range], { env }),
      files: text(root, ['diff', '--name-only', '--no-ext-diff', ...range], { env }).split('\n').filter(Boolean),
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

// Fails with PlanError when any input is no longer what the plan was written against.
export function verifyPins(root, planDir, plan) {
  const base = resolveCommit(root, plan.base_ref)
  if (base !== plan.expected_base_commit) throw new PlanError(`base_ref now resolves to ${base}, not the pinned ${plan.expected_base_commit}`)
  let patched = null
  let patch
  if (plan.patched_ref !== undefined) {
    patched = resolveCommit(root, plan.patched_ref)
    if (patched !== plan.expected_patched_commit) throw new PlanError(`patched_ref now resolves to ${patched}, not the pinned ${plan.expected_patched_commit}`)
    patch = refPatch(root, base, patched).bytes
  } else {
    const file = join(planDir, plan.patch_file)
    if (!existsSync(file)) throw new PlanError(`patch_file does not exist: ${plan.patch_file}`)
    patch = readFileSync(file)
  }
  if (sha256(patch) !== plan.expected_patch_sha256) throw new PlanError('the patch no longer matches expected_patch_sha256: scaffold the plan again')
  if (text(root, ['ls-tree', '-r', base]).split('\n').some((line) => line.startsWith('160000 '))) {
    throw new PlanError('the repository has submodules, which this runner does not check out')
  }
  for (const entry of plan.overlay) {
    const file = join(root, entry.path)
    if (!existsSync(file) || hashFile(file) !== entry.sha256) throw new PlanError(`overlay file changed since it was pinned: ${entry.path}`)
  }
  return { base, patched, patch }
}

function processAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    return error.code === 'EPERM'
  }
}

// A run that was killed leaves its locked worktrees behind; they are removed once the process
// that owned them is gone, and never while it is still running.
export function removeStaleCheckouts(root) {
  const blocks = text(root, ['worktree', 'list', '--porcelain']).split('\n\n')
  for (const block of blocks) {
    const path = /^worktree (.+)$/m.exec(block)
    const owner = new RegExp(`^locked ${LOCK_REASON}(\\d+)$`, 'm').exec(block)
    if (!path || !owner || processAlive(Number(owner[1]))) continue
    try {
      git(root, ['worktree', 'unlock', path[1]])
      git(root, ['worktree', 'remove', '--force', path[1]])
    } catch {
      // already gone on disk: prune below clears the record
    }
  }
  git(root, ['worktree', 'prune'])
}

function addCheckout(root, parent, commit) {
  // A random name, so a check cannot learn which revision it is on from its own path.
  const dir = join(parent, randomBytes(6).toString('hex'))
  git(root, ['worktree', 'add', '--detach', '--lock', '--reason', `${LOCK_REASON}${process.pid}`, dir, commit])
  return dir
}

function overlayAndLink(root, checkout, plan) {
  for (const entry of plan.overlay) {
    mkdirSync(dirname(join(checkout, entry.path)), { recursive: true })
    cpSync(join(root, entry.path), join(checkout, entry.path))
  }
  for (const link of plan.links) {
    if (existsSync(join(root, link)) && !existsSync(join(checkout, link))) symlinkSync(join(root, link), join(checkout, link))
  }
}

// Returns { base, patched, cleanup }. cleanup() returns the errors it could not recover from.
export function createCheckouts(root, plan, pins) {
  removeStaleCheckouts(root)
  const parent = mkdtempSync(join(tmpdir(), 'sec-loop-'))
  const made = []
  const cleanup = () => {
    const errors = []
    for (const dir of made) {
      try {
        git(root, ['worktree', 'unlock', dir])
        git(root, ['worktree', 'remove', '--force', dir])
      } catch (error) {
        errors.push(`could not remove a checkout: ${error.message.split('\n')[0]}`)
      }
    }
    rmSync(parent, { recursive: true, force: true })
    return errors
  }
  try {
    const base = addCheckout(root, parent, pins.base)
    made.push(base)
    const patched = addCheckout(root, parent, pins.patched || pins.base)
    made.push(patched)
    if (!pins.patched) {
      try {
        git(patched, ['apply', '--whitespace=nowarn', '-'], { input: pins.patch, stdio: ['pipe', 'pipe', 'pipe'] })
      } catch (error) {
        throw new PlanError(`the patch does not apply to the baseline: ${error.stderr ? error.stderr.toString().split('\n')[0] : error.message}`)
      }
    }
    overlayAndLink(root, base, plan)
    overlayAndLink(root, patched, plan)
    return { base, patched, cleanup }
  } catch (error) {
    cleanup()
    throw error
  }
}
