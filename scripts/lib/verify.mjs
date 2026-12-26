import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { lockState } from './lock.mjs'
import { resolveInside } from './paths.mjs'

const RUN_TIMEOUT_MS = 120_000
const NOT_LOADED = 3

function git(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }).trim()
}

// The baseline is the tree with none of the branch's fixes: the merge-base with the default
// branch, or HEAD itself when the fix is still uncommitted on that branch.
export function baseRef(cwd) {
  for (const ref of ['origin/HEAD', 'origin/main', 'origin/master', 'main', 'master']) {
    try {
      return git(cwd, ['merge-base', 'HEAD', ref])
    } catch {
      // ref absent in this repository: try the next one
    }
  }
  return git(cwd, ['rev-parse', 'HEAD'])
}

// Default runner: import the test file in a child process. node:test exits 1 when an assertion
// fails, and the catch turns "the module graph does not load" into its own code, so a test that
// is red because a file is missing is not mistaken for one that reproduces the bug.
function runDefault(cwd, rel) {
  const url = pathToFileURL(join(cwd, rel)).href
  const script = `import(${JSON.stringify(url)}).catch(() => { process.exitCode = ${NOT_LOADED} })`
  return spawnSync(process.execPath, ['-e', script], { cwd, encoding: 'utf8', timeout: RUN_TIMEOUT_MS, env: runnerEnv() })
}

// A runner started from inside another node:test run inherits NODE_TEST_CONTEXT and then
// reports to its parent instead of setting its own exit code, which would read as "passed".
function runnerEnv() {
  const { NODE_TEST_CONTEXT: _inherited, ...env } = process.env
  return env
}

function runCommand(cwd, rel, command) {
  const [bin, ...args] = command.map((part) => part.replaceAll('{test}', rel))
  return spawnSync(bin, args, { cwd, encoding: 'utf8', timeout: RUN_TIMEOUT_MS, env: runnerEnv() })
}

function run(cwd, rel, command) {
  const result = command ? runCommand(cwd, rel, command) : runDefault(cwd, rel)
  return { code: result.status, output: `${result.stdout || ''}${result.stderr || ''}` }
}

function unverified(reason, extra = {}) {
  return { status: 'unverified', reason, ...extra }
}

function classifyBaseline(baseline, { command, expect }) {
  if (baseline.code === null) return 'the test timed out or was killed on the baseline'
  if (baseline.code === 0) return 'the test passes on the baseline: the vector did not reproduce'
  if (!command && baseline.code === NOT_LOADED) {
    return 'the test does not load on the baseline, so its failure proves nothing about the bug'
  }
  if (expect && !expect.test(baseline.output)) {
    return 'the baseline failed, but not with the expected message'
  }
  return null
}

// closed = the locked test fails on the baseline for the stated reason and passes on the
// patched tree. Every doubt resolves to unverified: a false "fixed" is the costly mistake.
export function verifyFix(root, testPath, options = {}) {
  const { base, command, expect } = options
  const resolved = resolveInside(root, testPath)
  if (!resolved) return unverified(`invalid test path or outside the repository: ${testPath}`)
  const { abs, rel } = resolved

  const lock = lockState(root, rel, abs)
  if (lock === 'unlocked') return unverified('the test was never locked: lock it right after its first red run')
  if (lock === 'changed') return unverified('the test changed after it was locked')
  if (command && !expect) {
    return unverified('a custom command needs --expect, the message that shows the baseline is red for the right reason')
  }

  let baseSha
  try {
    baseSha = base ? git(root, ['rev-parse', '--verify', `${base}^{commit}`]) : baseRef(root)
  } catch (error) {
    return unverified(`cannot resolve the baseline: ${error.message.split('\n')[0]}`)
  }

  const patched = run(root, rel, command)
  if (patched.code !== 0) return unverified(`the test does not pass on the patched tree (exit ${patched.code})`, { base: baseSha })

  const tmp = mkdtempSync(join(tmpdir(), 'sec-loop-'))
  const worktree = join(tmp, 'baseline')
  try {
    git(root, ['worktree', 'add', '--detach', '--quiet', worktree, baseSha])
    mkdirSync(dirname(join(worktree, rel)), { recursive: true })
    cpSync(abs, join(worktree, rel))
    // Dependencies are not tracked, so the baseline borrows the installed ones.
    if (existsSync(join(root, 'node_modules')) && !existsSync(join(worktree, 'node_modules'))) {
      symlinkSync(join(root, 'node_modules'), join(worktree, 'node_modules'), 'dir')
    }
    const baseline = run(worktree, rel, command)
    const problem = classifyBaseline(baseline, { command, expect })
    if (problem) return unverified(problem, { base: baseSha, baseline_exit: baseline.code })
    return { status: 'closed', reason: '', base: baseSha, baseline_exit: baseline.code, patched_exit: 0 }
  } catch (error) {
    return unverified(`could not rebuild the baseline: ${error.message.split('\n')[0]}`, { base: baseSha })
  } finally {
    try {
      git(root, ['worktree', 'remove', '--force', worktree])
    } catch {
      // the worktree was never created or git failed: removing the temp dir below is enough
    }
    rmSync(tmp, { recursive: true, force: true })
    try {
      git(root, ['worktree', 'prune'])
    } catch {
      // pruning is housekeeping; the verdict does not depend on it
    }
  }
}
