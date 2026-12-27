import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { STATE_DIR } from './scope.mjs'

export { STATE_DIR }
export const LOCK_FILE = `${STATE_DIR}/lock.json`

export function hashFile(abs) {
  return createHash('sha256').update(readFileSync(abs)).digest('hex')
}

export function readLock(root) {
  try {
    const parsed = JSON.parse(readFileSync(join(root, LOCK_FILE), 'utf8'))
    return parsed && typeof parsed.tests === 'object' && parsed.tests !== null ? parsed : { tests: {} }
  } catch {
    return { tests: {} }
  }
}

// The lock is taken right after the test is first seen red. From then on only production code
// may change, so a fix cannot be made to "pass" by weakening the test that proves the bug.
export function lockTest(root, rel, abs, now = new Date()) {
  const current = readLock(root)
  const entry = { sha256: hashFile(abs), locked_at: now.toISOString() }
  const next = { ...current, tests: { ...current.tests, [rel]: entry } }
  const target = join(root, LOCK_FILE)
  mkdirSync(dirname(target), { recursive: true })
  writeFileSync(target, JSON.stringify(next, null, 2) + '\n')
  return entry
}

export function lockState(root, rel, abs) {
  const entry = readLock(root).tests[rel]
  if (!entry) return 'unlocked'
  return entry.sha256 === hashFile(abs) ? 'match' : 'changed'
}
