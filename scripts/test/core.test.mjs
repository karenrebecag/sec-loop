import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { decide } from '../guard.mjs'
import { lockState, lockTest } from '../lib/lock.mjs'
import { resolveInside } from '../lib/paths.mjs'
import { scanText } from '../lib/scan.mjs'

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'sec-loop-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('scan: reports the rule and line of a secret, never its text', () => {
  // Built at runtime so this file holds no string that looks like a real credential.
  const key = 'AKIA' + 'Q'.repeat(16)
  const hits = scanText(`claim: IDOR in notes\naws = ${key}\n`)
  assert.deepEqual(hits, [{ line: 2, rule: 'aws-access-key' }])
  assert.equal(JSON.stringify(hits).includes(key), false)
})

test('scan: a connection string with a password is a hit, ordinary code is not', () => {
  const url = ['postgres://app', 'hunter2hunter2@db.internal/main'].join(':')
  assert.equal(scanText(url)[0].rule, 'connection-string')
  assert.deepEqual(scanText('const note = store.get(noteId)\nif (!note) return null'), [])
})

test('paths: traversal, absolute paths, option-like names and escaping symlinks are refused', (t) => {
  const root = tempDir(t)
  const outside = tempDir(t)
  writeFileSync(join(root, 'ok.test.mjs'), '')
  writeFileSync(join(outside, 'secret.mjs'), '')
  symlinkSync(join(outside, 'secret.mjs'), join(root, 'link.test.mjs'))

  assert.equal(resolveInside(root, 'ok.test.mjs').rel, 'ok.test.mjs')
  assert.equal(resolveInside(root, '../ok.test.mjs'), null)
  assert.equal(resolveInside(root, join(root, 'ok.test.mjs')), null)
  assert.equal(resolveInside(root, '--upload-pack=x'), null)
  assert.equal(resolveInside(root, 'link.test.mjs'), null)
})

test('lock: an edited test no longer matches its lock', (t) => {
  const root = tempDir(t)
  const abs = join(root, 'idor.test.mjs')
  writeFileSync(abs, 'assert.equal(a, b)\n')
  assert.equal(lockState(root, 'idor.test.mjs', abs), 'unlocked')
  lockTest(root, 'idor.test.mjs', abs)
  assert.equal(lockState(root, 'idor.test.mjs', abs), 'match')
  writeFileSync(abs, '// assertion removed\n')
  assert.equal(lockState(root, 'idor.test.mjs', abs), 'changed')
})

test('guard: asks before edits to the scope, the lock and a locked test, and nothing else', (t) => {
  const root = tempDir(t)
  // A directory that is neither a repository nor a target has nothing to protect.
  assert.equal(decide(join(root, '.sec-loop/scope.json')), null, 'inactive outside a repository')

  mkdirSync(join(root, 'test'))
  const abs = join(root, 'test/idor.test.mjs')
  writeFileSync(abs, 'x\n')
  lockTest(root, 'test/idor.test.mjs', abs)

  assert.match(decide(join(root, '.sec-loop/scope.json')), /authorization/)
  assert.match(decide(join(root, '.sec-loop/lock.json')), /hashes/)
  assert.match(decide(abs), /locked/)
  assert.equal(decide(join(root, 'src/notes.mjs')), null)
})

test('guard: protects the first scope.json at a repo root before .sec-loop exists', (t) => {
  const root = tempDir(t)
  mkdirSync(join(root, '.git'))
  // No .sec-loop yet: the owner's first authorization still cannot be written by the loop itself.
  assert.match(decide(join(root, '.sec-loop/scope.json')), /authorization/)
  // The lock and arbitrary files are not protected until a real .sec-loop state exists.
  assert.equal(decide(join(root, '.sec-loop/lock.json')), null)
  assert.equal(decide(join(root, 'src/notes.mjs')), null)
})
