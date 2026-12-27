import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { openFindings, readLoopState } from '../lib/state.mjs'
import { render } from '../state-hook.mjs'

function repo(t) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-state-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

function write(root, rel, body = '') {
  const abs = join(root, rel)
  mkdirSync(join(abs, '..'), { recursive: true })
  writeFileSync(abs, body)
}

test('state: a repo with no .sec-loop reports nothing and renders silent', (t) => {
  const root = repo(t)
  const state = readLoopState(root)
  assert.equal(state.present, false)
  assert.equal(render(state), null)
})

test('state: each finding is classified by its furthest artifact', (t) => {
  const root = repo(t)
  write(root, '.sec-loop/findings/F-001.md', 'claim\n')
  write(root, '.sec-loop/findings/F-002.md', 'claim\n')
  write(root, '.sec-loop/verifications/F-002.json', '{}')
  write(root, '.sec-loop/findings/F-003.md', 'claim\n')
  write(root, '.sec-loop/plans/F-003/plan.json', '{}')
  write(root, '.sec-loop/findings/F-004.md', 'claim\n')
  write(root, '.sec-loop/plans/F-004/plan.json', '{}')
  write(root, '.sec-loop/plans/F-004/result.json', '{}')
  write(root, '.sec-loop/findings/F-005.md', 'claim\nStatus: Closed\n')

  const byId = Object.fromEntries(readLoopState(root).findings.map((f) => [f.id, f.stage]))
  assert.deepEqual(byId, {
    'F-001': 'handed_off',
    'F-002': 'verified',
    'F-003': 'planned',
    'F-004': 'validated',
    'F-005': 'closed',
  })
})

test('state: the sec-loop hook reports only findings in verification or later, never closed or handed-off', (t) => {
  const root = repo(t)
  write(root, '.sec-loop/findings/F-001.md', 'claim\n') // handed_off -> break-loop's concern
  write(root, '.sec-loop/findings/F-002.md', 'claim\n')
  write(root, '.sec-loop/verifications/F-002.json', '{}') // verified -> shown
  write(root, '.sec-loop/findings/F-003.md', 'claim\nStatus: Closed\n') // closed -> silent

  const text = render(readLoopState(root))
  assert.match(text, /F-002 \(verified\)/)
  assert.doesNotMatch(text, /F-001/)
  assert.doesNotMatch(text, /F-003/)
  assert.equal(openFindings(readLoopState(root)).length, 2)
})

test('state: all findings closed renders silent', (t) => {
  const root = repo(t)
  write(root, '.sec-loop/findings/F-001.md', 'claim\nStatus: Closed\n')
  assert.equal(render(readLoopState(root)), null)
})

test('state: a FALSE_POSITIVE verification is reported as stopped, never as ready to plan', (t) => {
  const root = repo(t)
  write(root, '.sec-loop/findings/F-001.md', 'claim\n')
  write(root, '.sec-loop/verifications/F-001.json', JSON.stringify({ verdict: 'FALSE_POSITIVE' }))
  const text = render(readLoopState(root))
  assert.match(text, /F-001 \(rejected\)/)
  assert.doesNotMatch(text, /plan it/)
})

test('state: a finding recorded as not a bug is settled and renders silent', (t) => {
  const root = repo(t)
  write(root, '.sec-loop/findings/F-001.md', 'claim\nStatus: Not a bug\n')
  write(root, '.sec-loop/verifications/F-001.json', JSON.stringify({ verdict: 'FALSE_POSITIVE' }))
  assert.equal(render(readLoopState(root)), null)
})
