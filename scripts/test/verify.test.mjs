import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { lockTest } from '../lib/lock.mjs'
import { verifyFix } from '../lib/verify.mjs'

const VULNERABLE = `export function getNote(store, userId, noteId) {
  return store.get(noteId) ?? null
}
`
const FIXED = `export function getNote(store, userId, noteId) {
  const note = store.get(noteId)
  return note && note.owner === userId ? note : null
}
`
const REGRESSION = `import assert from 'node:assert/strict'
import { test } from 'node:test'
import { getNote } from '../src/notes.mjs'

test('a user cannot read a note owned by someone else', () => {
  const store = new Map([['n1', { owner: 'alice', body: 'private' }]])
  assert.equal(getNote(store, 'mallory', 'n1'), null)
})
`
const TEST = 'test/idor.test.mjs'

function git(cwd, ...args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8' })
}

// A repository whose only commit is the vulnerable code, with the test present but uncommitted.
function repo(t) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-verify-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  git(root, 'init', '--quiet', '--initial-branch=main')
  git(root, 'config', 'user.email', 'test@example.invalid')
  git(root, 'config', 'user.name', 'test')
  git(root, 'config', 'commit.gpgsign', 'false')
  mkdirSync(join(root, 'src'))
  mkdirSync(join(root, 'test'))
  writeFileSync(join(root, 'src/notes.mjs'), VULNERABLE)
  git(root, 'add', '.')
  git(root, 'commit', '--quiet', '--no-verify', '-m', 'vulnerable baseline')
  writeFileSync(join(root, TEST), REGRESSION)
  return root
}

function lock(root) {
  lockTest(root, TEST, join(root, TEST))
}

test('verify: closed when the locked test is red on the baseline and green on the patched tree', (t) => {
  const root = repo(t)
  lock(root)
  writeFileSync(join(root, 'src/notes.mjs'), FIXED)

  const result = verifyFix(root, TEST)
  assert.equal(result.status, 'closed', result.reason)
  assert.equal(git(root, 'worktree', 'list').trim().split('\n').length, 1, 'the baseline worktree is removed')
})

test('verify: unverified while the fix is missing', (t) => {
  const root = repo(t)
  lock(root)
  const result = verifyFix(root, TEST)
  assert.equal(result.status, 'unverified')
  assert.match(result.reason, /patched tree/)
})

test('verify: unverified when the test was weakened after the lock', (t) => {
  const root = repo(t)
  lock(root)
  writeFileSync(join(root, 'src/notes.mjs'), FIXED)
  writeFileSync(join(root, TEST), REGRESSION.replace("'mallory'", "'alice'").replace('null', "store.get('n1')"))

  const result = verifyFix(root, TEST)
  assert.equal(result.status, 'unverified')
  assert.match(result.reason, /changed after it was locked/)
})

test('verify: unverified when the test never proved the bug', (t) => {
  const root = repo(t)
  writeFileSync(join(root, TEST), REGRESSION.replace("'mallory'", "'nobody'").replace(", null)", ", getNote(store, 'nobody', 'n1'))"))
  lock(root)
  writeFileSync(join(root, 'src/notes.mjs'), FIXED)

  const result = verifyFix(root, TEST)
  assert.equal(result.status, 'unverified')
  assert.match(result.reason, /did not reproduce/)
})

test('verify: unverified when the test cannot load on the baseline', (t) => {
  const root = repo(t)
  writeFileSync(join(root, TEST), REGRESSION.replace('../src/notes.mjs', '../src/added-by-the-fix.mjs'))
  writeFileSync(join(root, 'src/added-by-the-fix.mjs'), FIXED)
  lock(root)

  const result = verifyFix(root, TEST)
  assert.equal(result.status, 'unverified')
  assert.match(result.reason, /does not load/)
})

test('verify: an unlocked test is never accepted', (t) => {
  const root = repo(t)
  writeFileSync(join(root, 'src/notes.mjs'), FIXED)
  assert.match(verifyFix(root, TEST).reason, /never locked/)
})

test('verify: a custom runner must name the failure it expects', (t) => {
  const root = repo(t)
  lock(root)
  writeFileSync(join(root, 'src/notes.mjs'), FIXED)
  const command = [process.execPath, '--test', '{test}']

  assert.match(verifyFix(root, TEST, { command }).reason, /--expect/)
  assert.equal(verifyFix(root, TEST, { command, expect: /cannot read a note owned by someone else/ }).status, 'closed')
  assert.match(verifyFix(root, TEST, { command, expect: /some other failure/ }).reason, /not with the expected message/)
})
