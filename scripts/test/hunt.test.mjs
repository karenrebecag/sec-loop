import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { HuntError, runHunt } from '../lib/hunt.mjs'

const NOTES = `export const getNote = (store, user, id) => store.get(id) ?? null
export const deleteNote = (store, user, id) => store.delete(id)
export const listNotes = (store, user) => [...store.values()].filter((n) => n.owner === user)
`
const TAGS = 'export const getTag = (tags, user, id) => tags.get(id) ?? null\nexport const cache = new Map()\nexport const peek = () => cache.get("x")\n'
const FIXED = NOTES.replace('store.get(id) ?? null', 'owned(store.get(id), user)')

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

function withRepo(run) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-hunt-'))
  try {
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'config', 'user.email', 'test@example.invalid')
    git(root, 'config', 'user.name', 'test')
    mkdirSync(join(root, 'src'))
    writeFileSync(join(root, 'src', 'notes.mjs'), NOTES)
    writeFileSync(join(root, 'src', 'tags.mjs'), TAGS)
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'vulnerable')
    writeFileSync(join(root, 'src', 'notes.mjs'), FIXED)
    return run(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const hunt = (overrides = {}) => ({
  finding_id: 'F-001',
  root_cause: 'a record is fetched by id without comparing its owner to the caller',
  base: 'HEAD',
  known: { file: 'src/notes.mjs', line: 1 },
  axes: [{
    id: 'by-id-access',
    description: 'reads and writes of a keyed collection by a caller-supplied id',
    rungs: [
      { pattern: 'store\\.get\\(id\\) \\?\\? null' },
      { pattern: '\\w+\\.get\\(id\\) \\?\\? null', change: 'the collection name' },
      { pattern: '\\w+\\.(get|delete)\\(id\\)', change: 'the operation' },
    ],
  }],
  ...overrides,
})

test('hunt: the ladder finds the variants and names the one the fix did not reach', () => {
  withRepo((root) => {
    const triage = [
      { file: 'src/tags.mjs', line: 1, verdict: 'confirmed', reason: 'same missing owner check on tags' },
      { file: 'src/notes.mjs', line: 2, verdict: 'confirmed', reason: 'delete by id with no owner check' },
    ]
    const result = runHunt(root, hunt({ triage }))
    assert.equal(result.complete, true)
    assert.deepEqual(result.axes[0].rungs.map((rung) => rung.added), [0, 1, 1])
    assert.deepEqual(result.open_after_fix.map((c) => `${c.file}:${c.line}`), ['src/tags.mjs:1', 'src/notes.mjs:2'])
    assert.deepEqual(result.warnings, [])
  })
})

test('hunt: a rung that no longer matches the known instance is a problem', () => {
  withRepo((root) => {
    const drifted = hunt()
    drifted.axes[0].rungs[2] = { pattern: '\\w+\\.delete\\(id\\)', change: 'the operation' }
    const result = runHunt(root, drifted)
    assert.equal(result.complete, false)
    assert.match(result.problems.join('\n'), /rung 2: the pattern does not match the known instance/)
  })
})

test('hunt: a candidate nobody triaged keeps the hunt incomplete', () => {
  withRepo((root) => {
    const result = runHunt(root, hunt())
    assert.equal(result.complete, false)
    assert.match(result.problems.join('\n'), /2 candidate\(s\) have no triage entry/)
  })
})

test('hunt: a rung whose additions are mostly rejected is flagged as one step too far', () => {
  withRepo((root) => {
    const wide = hunt()
    wide.axes[0].rungs.push({ pattern: '\\w+\\.(get|delete)\\(', change: 'the argument' })
    wide.triage = [
      { file: 'src/tags.mjs', line: 1, verdict: 'confirmed', reason: 'same bug' },
      { file: 'src/notes.mjs', line: 2, verdict: 'confirmed', reason: 'same bug' },
      { file: 'src/tags.mjs', line: 3, verdict: 'rejected', reason: 'a constant key on a module cache, no caller input' },
    ]
    assert.match(runHunt(root, wide).warnings.join('\n'), /rung 3: 100% of what this rung added was rejected/)
  })
})

test('hunt: a pattern that still matches the known line after the fix is flagged', () => {
  withRepo((root) => {
    writeFileSync(join(root, 'src', 'notes.mjs'), NOTES)
    const triage = [
      { file: 'src/tags.mjs', line: 1, verdict: 'confirmed', reason: 'same bug' },
      { file: 'src/notes.mjs', line: 2, verdict: 'confirmed', reason: 'same bug' },
    ]
    assert.match(runHunt(root, hunt({ triage })).warnings.join('\n'), /still matches the known instance after the fix/)
  })
})

test('hunt: a rung past the first must say which one element it generalizes', () => {
  withRepo((root) => {
    const silent = hunt()
    delete silent.axes[0].rungs[1].change
    assert.throws(() => runHunt(root, silent), HuntError)
  })
})
