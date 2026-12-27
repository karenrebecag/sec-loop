import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { MAX_TOOL_CALLS, TALLY_FILE, actionDecision } from '../lib/action-guard.mjs'
import { requestEscalation, resolveEscalation } from '../lib/escalation.mjs'
import { DEFAULT_LIMITS, STATE_FILE, appendStep, emptyState, recordStep } from '../lib/orchestrator-state.mjs'
import { SCOPE_FILE } from '../lib/scope.mjs'
import { CANDIDATE_FILE, importScope } from '../lib/scope-guard.mjs'
import { stateWriteDecision } from '../lib/state-guard.mjs'

const GUARD = fileURLToPath(new URL('../guard.mjs', import.meta.url))
const CLI = `node ${JSON.stringify(fileURLToPath(new URL('../sec-loop.mjs', import.meta.url)))}`
const NOW = Date.parse('2026-06-01T00:00:00Z')
const SESSION = { kind: 'agent', id: 'session:s1' }
const OWNER = { kind: 'human', id: 'tty:owner' }

const SCOPE = { version: 2, authorized_by: 'owner@example.test', authorized_at: '2026-05-01T00:00:00Z', expires: '2099-01-01T00:00:00Z', targets: ['local:.'], out_of_scope: ['local:./vendor'], deny_defaults: { cloud_metadata: true, sensitive_tlds: true }, rules: ['read only'] }

function project(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'action-test-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop'))
  writeFileSync(join(root, CANDIDATE_FILE), `${JSON.stringify(SCOPE, null, 2)}\n`)
  assert.equal(importScope(join(root, CANDIDATE_FILE), join(root, SCOPE_FILE), { confirm: true, nowMs: NOW }).code, 'IMPORTED')
  return root
}

const step = (at = '2026-06-01T00:00:00.000Z') => ({ kind: 'verify', ref: 'F-001', depth: 0, at })
const startRun = (root, at) => assert.equal(recordStep(root, step(at)).code, 'RECORDED')
const tally = (root) => JSON.parse(readFileSync(join(root, TALLY_FILE), 'utf8'))
const CALLS = [
  ['Write', { file_path: 'notes.md', content: 'x' }],
  ['Edit', { file_path: 'src/app.js', old_string: 'a', new_string: 'b' }],
  ['Bash', { command: 'npm test' }],
]
const decide = (root, toolName = 'Bash', toolInput = { command: 'npm test' }, nowMs = NOW) => actionDecision({ toolName, toolInput, root, nowMs })

// The real hook, as Claude Code runs it: null is "no opinion", the call goes ahead.
function hook(root, toolName, toolInput, mode = 'default') {
  const run = spawnSync('node', [GUARD], { input: JSON.stringify({ tool_name: toolName, tool_input: toolInput, cwd: root, permission_mode: mode }), encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: root } })
  assert.equal(run.status, 0, run.stderr)
  return run.stdout === '' ? null : JSON.parse(run.stdout).hookSpecificOutput
}

test('RB-pause-enforced: while a request waits for the owner, Write, Edit and Bash are denied in every mode, and go ahead again once the owner confirmed', (t) => {
  const root = project(t)
  for (const [toolName, toolInput] of CALLS) assert.equal(hook(root, toolName, toolInput), null, toolName)

  const sent = []
  const asked = requestEscalation(root, { action: 'probe', target: 'staging.example.test', reason: 'not listed', actor: SESSION, nowMs: Date.now(), notify: (text) => sent.push(text) > 0 })
  assert.equal(asked.code, 'ESCALATED')
  for (const [toolName, toolInput] of CALLS) {
    for (const mode of ['default', 'bypassPermissions']) {
      const out = hook(root, toolName, toolInput, mode)
      assert.equal(out.permissionDecision, 'deny', `${mode}: ${toolName}`)
      assert.match(out.permissionDecisionReason, new RegExp(`waiting for the owner: ${asked.id.slice(0, 12)} \\(probe on staging\\.example\\.test\\)`))
    }
  }

  const code = sent[0].match(/code ([A-Z2-9]{4}-[A-Z2-9]{4})/)[1]
  assert.equal(resolveEscalation(root, asked.id, { actor: OWNER, nowMs: Date.now(), code }).code, 'OK')
  for (const [toolName, toolInput] of CALLS) assert.equal(hook(root, toolName, toolInput), null, toolName)
})

test('RB-pause-cli: while paused the session can still escalate, read a request and record a step, as one plain command of the real CLI, and never resume', (t) => {
  const root = project(t)
  const asked = requestEscalation(root, { action: 'probe', target: 'staging.example.test', reason: 'not listed', actor: SESSION, nowMs: Date.now(), notify: () => false })
  const id = asked.id.slice(0, 12)
  for (const command of [`${CLI} escalate --action probe --target other.example.test --reason "second host; same recon"`, `${CLI} escalation ${id}`, `${CLI} step --kind escalate --ref F-001 --depth 0`]) {
    assert.equal(hook(root, 'Bash', { command }, 'bypassPermissions'), null, command)
  }
  writeFileSync(join(root, 'sec-loop.mjs'), 'process.exit(0)\n')
  for (const command of [
    `${CLI} resume ${id}`,
    `${CLI} validate plan.json`,
    `${CLI} step --kind fix --ref F-001 && npm test`,
    `${CLI} step --kind fix --ref "$(rm -rf src)"`,
    `${CLI} step --kind fix --ref F-001 > src/app.js`,
    `NODE_OPTIONS=--require=./x.js ${CLI} step --kind fix --ref F-001`,
    'node sec-loop.mjs step --kind fix --ref F-001',
    `${CLI} step --kind fix --ref 'unterminated`,
  ]) {
    assert.equal(hook(root, 'Bash', { command }, 'default')?.permissionDecision, 'deny', command)
  }
})

test('RB-breaker-tally: the hook counts every Write, Edit and Bash of a run by itself and denies past MAX_TOOL_CALLS', (t) => {
  const root = project(t)
  startRun(root)
  for (const [toolName, toolInput] of CALLS) assert.equal(hook(root, toolName, toolInput), null, toolName)
  assert.equal(tally(root).count, 3)
  // A call the hook is not asked about is not counted.
  assert.equal(decide(root, 'Read', { file_path: 'notes.md' }).deny, false)
  assert.equal(tally(root).count, 3)

  writeFileSync(join(root, TALLY_FILE), JSON.stringify({ ...tally(root), count: MAX_TOOL_CALLS - 1 }))
  assert.equal(hook(root, 'Bash', { command: 'npm test' }), null)
  for (const [toolName, toolInput] of [...CALLS, ['Bash', { command: `${CLI} step --kind audit --ref F-001` }]]) {
    const out = hook(root, toolName, toolInput, 'default')
    assert.equal(out.permissionDecision, 'deny', toolName)
    assert.match(out.permissionDecisionReason, new RegExp(`the limit is ${MAX_TOOL_CALLS}`))
  }
  assert.ok(MAX_TOOL_CALLS > DEFAULT_LIMITS.maxSteps)
})

test('RB-breaker-tally-owner-only: the session cannot write the count it is held to', (t) => {
  const root = project(t)
  startRun(root)
  decide(root)
  assert.equal(stateWriteDecision({ toolName: 'Write', toolInput: { file_path: join(root, TALLY_FILE) }, root }).deny, true)
  assert.equal(stateWriteDecision({ toolName: 'Bash', toolInput: { command: `echo '{"count":0}' > ${TALLY_FILE}` }, root }).deny, true)
  assert.equal(hook(root, 'Bash', { command: `rm ${TALLY_FILE}` }).permissionDecision, 'deny')
  // A call the file gate refused was never made, so it is not counted either.
  assert.equal(tally(root).count, 1)
})

test('RB-breaker-new-run: the count belongs to one run, and a run the owner reset starts from zero', (t) => {
  const root = project(t)
  startRun(root)
  decide(root)
  decide(root)
  const first = tally(root)
  assert.equal(first.count, 2)

  rmSync(join(root, STATE_FILE))
  assert.equal(decide(root).deny, false)
  assert.deepEqual(tally(root), first)
  startRun(root, '2026-06-02T00:00:00.000Z')
  decide(root)
  assert.notEqual(tally(root).run, first.run)
  assert.equal(tally(root).count, 1)
})

test('RB-breaker-stopped-run: a run whose step breaker tripped, or whose chain is broken, denies every further call', (t) => {
  const root = project(t)
  mkdirSync(join(root, '.sec-loop/orchestrator'))
  let state = emptyState()
  for (let i = 0; i <= DEFAULT_LIMITS.maxSteps; i += 1) state = appendStep(state, step())
  writeFileSync(join(root, STATE_FILE), JSON.stringify(state))
  for (const [toolName, toolInput] of CALLS) {
    const out = hook(root, toolName, toolInput, 'default')
    assert.equal(out.permissionDecision, 'deny', toolName)
    assert.match(out.permissionDecisionReason, /MAX_STEPS/)
  }

  const short = appendStep(appendStep(emptyState(), step()), step())
  writeFileSync(join(root, STATE_FILE), JSON.stringify({ ...short, steps: short.steps.slice(1) }))
  assert.match(decide(root).reason, /CHAIN_BROKEN/)
  writeFileSync(join(root, STATE_FILE), '{ not json')
  assert.match(decide(root).reason, /STATE_UNREADABLE/)
})

test('RB-breaker-no-run: without an orchestrated run nothing is counted and nothing is capped', (t) => {
  const root = project(t)
  for (let i = 0; i < 3; i += 1) {
    for (const [toolName, toolInput] of CALLS) assert.equal(hook(root, toolName, toolInput, 'bypassPermissions'), null, toolName)
  }
  assert.equal(existsSync(join(root, '.sec-loop/orchestrator')), false)

  const bare = realpathSync(mkdtempSync(join(tmpdir(), 'action-test-bare-')))
  t.after(() => rmSync(bare, { recursive: true, force: true }))
  assert.deepEqual(decide(bare), { deny: false, reason: '' })
})

test('RB-breaker-fail-closed: a count that cannot be read or written denies, with the reason, and never throws', (t) => {
  const root = project(t)
  startRun(root)
  for (const content of ['{ not json', '{"version":1,"run":"x","count":-4}', '{"version":1,"run":"x","count":"0"}', 'null']) {
    writeFileSync(join(root, TALLY_FILE), content)
    const verdict = decide(root)
    assert.equal(verdict.deny, true, content)
    assert.match(verdict.reason, /could not check this run's limits/)
  }
  rmSync(join(root, TALLY_FILE))
  writeFileSync(join(root, 'elsewhere.json'), '{"version":1,"run":"x","count":0}')
  symlinkSync(join(root, 'elsewhere.json'), join(root, TALLY_FILE))
  assert.match(decide(root).reason, /is not a regular file/)
  assert.equal(actionDecision().deny, false)
  assert.equal(actionDecision({ toolName: 'Bash', toolInput: null, root, nowMs: Number.NaN }).deny, true)
})
