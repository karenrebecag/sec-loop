import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { APPROVAL_TTL_MS, DEFAULT_TTL_MS, ESCALATIONS_DIR, approvedTargets, detectActor, escalationStatus, notifyOwner, pendingEscalations, requestEscalation, resolveEscalation } from '../lib/escalation.mjs'
import { DEFAULT_LIMITS, STATE_FILE, appendStep, checkBreakers, emptyState, loadState, recordStep, runDecision, verifyChain } from '../lib/orchestrator-state.mjs'
import { SCOPE_FILE } from '../lib/scope.mjs'
import { CANDIDATE_FILE, HASH_FILE, importScope } from '../lib/scope-guard.mjs'
import { stateWriteDecision } from '../lib/state-guard.mjs'

const GUARD = fileURLToPath(new URL('../guard.mjs', import.meta.url))
const STOP_GUARD = fileURLToPath(new URL('../stop-guard.mjs', import.meta.url))
const CLI = fileURLToPath(new URL('../sec-loop.mjs', import.meta.url))
const NOW = Date.parse('2026-06-01T00:00:00Z')

const scopeJson = (targets) => `${JSON.stringify({ version: 2, authorized_by: 'owner@example.test', authorized_at: '2026-05-01T00:00:00Z', expires: '2099-01-01T00:00:00Z', targets, out_of_scope: ['local:./vendor'], deny_defaults: { cloud_metadata: true, sensitive_tlds: true }, rules: ['read only'] }, null, 2)}\n`

function seal(root, targets) {
  rmSync(join(root, SCOPE_FILE), { force: true })
  rmSync(join(root, HASH_FILE), { force: true })
  writeFileSync(join(root, CANDIDATE_FILE), scopeJson(targets))
  assert.equal(importScope(join(root, CANDIDATE_FILE), join(root, SCOPE_FILE), { confirm: true, nowMs: NOW }).code, 'IMPORTED')
}

function project(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'orchestrator-test-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop'))
  seal(root, ['local:.'])
  return root
}

const SESSION = { kind: 'agent', id: 'session:s1' }
const OWNER = { kind: 'human', id: 'tty:owner' }
const UNLISTED = 'staging.example.test'

// Stands in for the notification: the code reaches the test the way it reaches the owner.
function ask(root, extra = {}) {
  const sent = []
  const result = requestEscalation(root, { action: 'probe', target: UNLISTED, reason: 'found in recon, not listed', actor: SESSION, nowMs: NOW, notify: (text) => sent.push(text) > 0, ...extra })
  return { ...result, sent, secret: sent.at(-1)?.match(/code ([A-Z2-9]{4}-[A-Z2-9]{4})/)?.[1] }
}

const confirm = (root, asked, extra = {}) => resolveEscalation(root, asked.id, { actor: OWNER, nowMs: NOW + 1000, code: asked.secret, ...extra })
const tokenFile = (root, id) => join(root, ESCALATIONS_DIR, `${id}.json`)
const step = (depth = 0) => ({ kind: 'verify', ref: 'F-001', depth, at: '2026-06-01T00:00:00.000Z' })

test('RB-escalation-single-use: the owner confirms a request once, a second confirmation is refused', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.equal(asked.ok, true)
  assert.equal(escalationStatus(root, asked.id, NOW).code, 'PENDING')
  assert.equal(confirm(root, asked).code, 'OK')
  assert.equal(escalationStatus(root, asked.id, NOW + 2000).code, 'APPROVED')
  assert.equal(confirm(root, asked).code, 'ALREADY_USED')
  // Putting the status back by hand does not bring the confirmation back: the receipt stays.
  const token = JSON.parse(readFileSync(tokenFile(root, asked.id), 'utf8'))
  writeFileSync(tokenFile(root, asked.id), JSON.stringify({ ...token, status: 'pending' }))
  assert.equal(confirm(root, asked).code, 'ALREADY_USED')
})

test('RB-escalation-actor-bound: the session that asked, or any session, cannot confirm; the owner still can', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.equal(confirm(root, asked, { actor: SESSION }).code, 'ACTOR_MISMATCH')
  assert.equal(confirm(root, asked, { actor: { kind: 'agent', id: 'session:other' } }).code, 'ACTOR_MISMATCH')
  assert.equal(confirm(root, asked, { actor: { kind: 'unknown', id: 'no-terminal' } }).code, 'ACTOR_MISMATCH')
  assert.equal(confirm(root, asked, { actor: undefined }).code, 'ACTOR_MISMATCH')
  assert.equal(confirm(root, asked).code, 'OK')
  // A person who asked for it themselves is the requester too.
  const own = ask(root, { actor: OWNER, target: 'other.example.test' })
  assert.equal(confirm(root, own).code, 'ACTOR_MISMATCH')
})

test('RB-escalation-actor-signals: a Claude Code process is an agent, a bare terminal is a person, neither is unknown', () => {
  assert.deepEqual(detectActor({ env: { CLAUDECODE: '1', CLAUDE_CODE_SESSION_ID: 'abc' }, stdinIsTTY: true, stdoutIsTTY: true }), { kind: 'agent', id: 'session:abc' })
  assert.equal(detectActor({ env: { AI_AGENT: 'x' }, stdinIsTTY: true, stdoutIsTTY: true }).kind, 'agent')
  assert.equal(detectActor({ env: {}, stdinIsTTY: true, stdoutIsTTY: true }).kind, 'human')
  assert.equal(detectActor({ env: {}, stdinIsTTY: undefined, stdoutIsTTY: true }).kind, 'unknown')
})

test('RB-escalation-scope-bound: a request made under one scope is not confirmed under another', (t) => {
  const root = project(t)
  const reimported = ask(root)
  seal(root, ['local:.', 'staging.example.test'])
  assert.equal(confirm(root, reimported).code, 'SCOPE_CHANGED')

  const edited = ask(root, { target: 'other.example.test' })
  writeFileSync(join(root, SCOPE_FILE), scopeJson(['local:.', 'other.example.test']))
  assert.equal(confirm(root, edited).code, 'SCOPE_CHANGED')
})

test('RB-escalation-scope-bound: an approval stops counting when the scope changes after it', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.equal(confirm(root, asked).code, 'OK')
  seal(root, ['local:./src'])
  assert.equal(escalationStatus(root, asked.id, NOW + 2000).code, 'STALE')
})

test('RB-escalation-approval-window: an approval counts for a bounded time after the owner confirmed, then reads EXPIRED', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.equal(confirm(root, asked).code, 'OK')
  const confirmedAt = NOW + 1000
  assert.equal(escalationStatus(root, asked.id, confirmedAt + APPROVAL_TTL_MS).code, 'APPROVED')
  assert.deepEqual([escalationStatus(root, asked.id, confirmedAt + APPROVAL_TTL_MS + 1).ok, escalationStatus(root, asked.id, confirmedAt + APPROVAL_TTL_MS + 1).code], [false, 'EXPIRED'])
  assert.equal(escalationStatus(root, asked.id, confirmedAt + 5001, { approvalTtlMs: 5000 }).code, 'EXPIRED')
  assert.equal(escalationStatus(root, asked.id, confirmedAt + 5000, { approvalTtlMs: Number.NaN }).code, 'EXPIRED')
  // The receipt carries the instant: one that disagrees with the token is not a confirmation.
  const receipt = join(root, ESCALATIONS_DIR, `${asked.id}.used`)
  writeFileSync(receipt, JSON.stringify({ ...JSON.parse(readFileSync(receipt, 'utf8')), resolved_at: new Date(confirmedAt + APPROVAL_TTL_MS).toISOString() }))
  assert.equal(escalationStatus(root, asked.id, confirmedAt + APPROVAL_TTL_MS + 1).code, 'TAMPERED')
})

test('RB-escalation-approved-targets: only a confirmed, unexpired request for a target the scope does not list is an approved target', (t) => {
  const root = project(t)
  assert.deepEqual(approvedTargets(root, NOW), [])
  const asked = ask(root)
  ask(root, { target: 'other.example.test' })
  const fix = ask(root, { action: 'apply-fix', target: './src/app.js' })
  assert.deepEqual(approvedTargets(root, NOW + 2000), [])
  assert.equal(confirm(root, asked).code, 'OK')
  assert.equal(confirm(root, fix).code, 'OK')
  assert.deepEqual(approvedTargets(root, NOW + 2000), [UNLISTED])
  assert.deepEqual(approvedTargets(root, NOW + 1000 + APPROVAL_TTL_MS + 1), [])
  assert.deepEqual(approvedTargets(root, NOW + 7000, { approvalTtlMs: 5000 }), [])
  assert.deepEqual(approvedTargets(join(root, 'missing'), NOW), [])
})

test('RB-escalation-creation-only: a token is never overwritten, and asking twice does not ask the owner twice', (t) => {
  const root = project(t)
  const fixed = { nonce: 'ab'.repeat(16), code: 'ABCDEFGH' }
  const first = ask(root, fixed)
  const again = ask(root, fixed)
  assert.deepEqual([again.ok, again.id, again.sent.length], [true, first.id, 0])
  assert.equal(readdirSync(join(root, ESCALATIONS_DIR)).length, 1)

  assert.equal(confirm(root, first).code, 'OK')
  const used = readFileSync(tokenFile(root, first.id), 'utf8')
  // Same content, same id: the spent token is in the way and stays as it is.
  const replay = requestEscalation(root, { action: 'probe', target: UNLISTED, reason: 'found in recon, not listed', actor: SESSION, nowMs: NOW, notify: () => true, ...fixed })
  assert.deepEqual([replay.ok, replay.code], [false, 'EXISTS'])
  assert.equal(readFileSync(tokenFile(root, first.id), 'utf8'), used)
  assert.equal(confirm(root, first).code, 'ALREADY_USED')
})

test('RB-escalation-expiry: a request older than its TTL is refused', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.equal(confirm(root, asked, { nowMs: NOW + DEFAULT_TTL_MS + 1 }).code, 'EXPIRED')
  assert.equal(escalationStatus(root, asked.id, NOW + DEFAULT_TTL_MS + 1).code, 'EXPIRED')
  assert.deepEqual(pendingEscalations(root, NOW + DEFAULT_TTL_MS + 1), [])
  assert.equal(confirm(root, asked, { nowMs: NOW + DEFAULT_TTL_MS }).code, 'OK')
})

test('RB-escalation-code: the code from the notification is required, never stored, and a wrong one spends nothing', (t) => {
  const root = project(t)
  const asked = ask(root)
  assert.match(asked.secret, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/)
  const bare = asked.secret.replace('-', '')
  // Not in the token, and not in what the command gets back to print: only in the notification.
  assert.equal(readFileSync(tokenFile(root, asked.id), 'utf8').includes(bare), false)
  const { sent, secret, ...returned } = asked
  assert.equal(JSON.stringify(returned).includes(bare), false)
  assert.match(asked.sent[0], new RegExp(`Request ${asked.id.slice(0, 12)}, code`))
  assert.equal(confirm(root, asked, { code: undefined }).code, 'CODE_MISMATCH')
  assert.equal(confirm(root, asked, { code: 'AAAA-AAAA' }).code, 'CODE_MISMATCH')
  assert.equal(confirm(root, asked, { code: asked.secret.toLowerCase().replace('-', ' ') }).code, 'OK')

  // No notification delivered: nobody holds a code, the token says so, the actor check remains.
  const silent = ask(root, { target: 'other.example.test', notify: () => false })
  assert.equal(JSON.parse(readFileSync(tokenFile(root, silent.id), 'utf8')).channel, 'none')
  assert.equal(confirm(root, silent, { actor: SESSION, code: undefined }).code, 'ACTOR_MISMATCH')
  assert.equal(confirm(root, silent, { code: undefined }).code, 'OK')
})

test('RB-escalation-forbidden: what the scope forbids is refused, never turned into a request', (t) => {
  const root = project(t)
  for (const target of ['./vendor/lib.js', '169.254.169.254', 'not a target']) {
    const asked = ask(root, { target })
    assert.deepEqual([asked.ok, asked.code, asked.sent.length], [false, 'FORBIDDEN', 0], target)
  }
  assert.equal(existsSync(join(root, ESCALATIONS_DIR)), false)
  // An in-scope target can still be escalated: an irreversible action is the owner's call too.
  assert.equal(ask(root, { action: 'apply-fix', target: './src/app.js' }).code, 'ESCALATED')

  writeFileSync(join(root, SCOPE_FILE), scopeJson(['local:.', 'staging.example.test']))
  assert.equal(ask(root).code, 'SCOPE_INVALID')
})

test('RB-escalation-tamper: a token edited after it was created authorizes nothing', (t) => {
  const root = project(t)
  const asked = ask(root)
  const token = JSON.parse(readFileSync(tokenFile(root, asked.id), 'utf8'))
  writeFileSync(tokenFile(root, asked.id), JSON.stringify({ ...token, requester: { kind: 'agent', id: 'session:someone-else' }, confirmation: null }))
  assert.equal(confirm(root, asked).code, 'TAMPERED')
  assert.equal(escalationStatus(root, asked.id, NOW).code, 'TAMPERED')
  // Unreadable still counts as waiting, so the run does not go on past it.
  assert.equal(pendingEscalations(root, NOW).length, 1)
  assert.equal(resolveEscalation(root, 'f'.repeat(64), { actor: OWNER, nowMs: NOW }).code, 'NOT_FOUND')
  assert.equal(resolveEscalation(root, '../scope', { actor: OWNER, nowMs: NOW }).code, 'NOT_FOUND')
})

test('RB-escalation-confined: a linked escalations directory is not used', (t) => {
  const root = project(t)
  const outside = realpathSync(mkdtempSync(join(tmpdir(), 'orchestrator-outside-')))
  t.after(() => rmSync(outside, { recursive: true, force: true }))
  symlinkSync(outside, join(root, ESCALATIONS_DIR))
  assert.deepEqual([ask(root).ok, ask(root).code], [false, 'ESCALATION_ERROR'])
  assert.deepEqual(readdirSync(outside), [])
})

test('RB-notify: notifyOwner never throws, and the text is an argument, never script source', () => {
  const missing = () => {
    throw Object.assign(new Error('spawnSync osascript ENOENT'), { code: 'ENOENT' })
  }
  assert.equal(notifyOwner('anything', { exec: missing }), false)
  assert.equal(notifyOwner(undefined, { exec: missing }), false)

  const calls = []
  const hostile = '" & (do shell script "id") & "\nsecond line'
  assert.equal(notifyOwner(hostile, { exec: (file, args, options) => calls.push({ file, args, options }) }), true)
  const [{ file, args, options }] = calls
  assert.equal(file, '/usr/bin/osascript')
  assert.equal(options.shell, undefined)
  const source = args.filter((_, index) => args[index - 1] === '-e')
  assert.deepEqual(source, ['on run argv', 'display notification (item 1 of argv) with title (item 2 of argv)', 'end run'])
  assert.equal(args.at(-2), 'sec-loop: " & (do shell script "id") & " second line')
})

test('RB-breaker-steps: the run stops at MAX_STEPS and records nothing after', (t) => {
  const root = project(t)
  const limits = { maxSteps: 3, maxDepth: 5 }
  for (let i = 0; i < 3; i += 1) assert.equal(recordStep(root, step(), limits).code, 'RECORDED')
  const over = recordStep(root, step(), limits)
  assert.deepEqual([over.ok, over.code, over.state.step_count], [false, 'MAX_STEPS', 4])
  assert.equal(recordStep(root, step(), limits).code, 'MAX_STEPS')
  assert.equal(loadState(root).state.step_count, 4)
  assert.equal(runDecision(root, limits).code, 'MAX_STEPS')

  let state = emptyState()
  for (let i = 0; i < DEFAULT_LIMITS.maxSteps; i += 1) state = appendStep(state, step())
  assert.equal(checkBreakers(state).tripped, false)
  assert.equal(checkBreakers(appendStep(state, step())).code, 'MAX_STEPS')
  assert.equal(checkBreakers(state, {}).tripped, true)
})

test('RB-breaker-depth: the run stops when a step nests deeper than MAX_DEPTH', (t) => {
  const root = project(t)
  assert.equal(recordStep(root, step(DEFAULT_LIMITS.maxDepth)).code, 'RECORDED')
  assert.equal(recordStep(root, step(DEFAULT_LIMITS.maxDepth + 1)).code, 'MAX_DEPTH')
  assert.equal(recordStep(root, step(0)).code, 'MAX_DEPTH')
  assert.equal(recordStep(root, { ...step(), depth: -1 }).code, 'INVALID_STEP')
})

test('RB-chain: a step changed, dropped or reordered after the fact voids the run', (t) => {
  const root = project(t)
  for (const ref of ['F-001', 'F-002', 'F-003']) assert.equal(recordStep(root, { ...step(), ref }).ok, true)
  const { state } = loadState(root)
  assert.equal(verifyChain(state).ok, true)

  const edited = structuredClone(state)
  edited.steps[1].step.ref = 'F-999'
  const dropped = { ...state, steps: [state.steps[0], state.steps[2]], step_count: 2 }
  const reordered = { ...state, steps: [state.steps[1], state.steps[0], state.steps[2]] }
  const shortened = { ...state, steps: state.steps.slice(0, 2) }
  for (const tampered of [edited, dropped, reordered, shortened, { ...state, max_depth: 0, step_count: 0 }, null, { steps: 'no' }]) {
    assert.equal(verifyChain(tampered).code, 'CHAIN_BROKEN')
  }

  writeFileSync(join(root, STATE_FILE), JSON.stringify(edited))
  assert.equal(runDecision(root).code, 'CHAIN_BROKEN')
  assert.equal(recordStep(root, step()).code, 'CHAIN_BROKEN')
  writeFileSync(join(root, STATE_FILE), '{ not json')
  assert.equal(recordStep(root, step()).code, 'STATE_UNREADABLE')
})

test('RB-state-owner-only: the session cannot write tokens or the step chain, nor run resume', (t) => {
  const root = project(t)
  const file = (toolName, filePath) => stateWriteDecision({ toolName, toolInput: { file_path: filePath }, root }).deny
  const bash = (command) => stateWriteDecision({ toolName: 'Bash', toolInput: { command }, root }).deny
  const id = 'a'.repeat(64)

  for (const toolName of ['Write', 'Edit']) {
    for (const path of [`${ESCALATIONS_DIR}/${id}.json`, join(root, ESCALATIONS_DIR, `${id}.used`), join(root, STATE_FILE), join(root, 'src/../.sec-loop/ORCHESTRATOR/state.json'), `/elsewhere/${STATE_FILE}`]) {
      assert.equal(file(toolName, path), true, `${toolName} ${path}`)
    }
  }
  mkdirSync(join(root, ESCALATIONS_DIR))
  symlinkSync(join(root, ESCALATIONS_DIR), join(root, 'drafts'))
  assert.equal(file('Write', join(root, 'drafts', `${id}.json`)), true)
  assert.equal(file('Write', join(root, '.sec-loop/findings/F-001.md')), false)
  assert.equal(file('Write', join(root, 'scripts/lib/orchestrator-state.mjs')), false)

  for (const command of [
    `echo '{}' > .sec-loop/escalations/${id}.json`,
    `rm .sec-loop/escalations/${id}.used`,
    'cd .sec-loop && rm -rf orchestrator',
    'sed -i "" s/used/pending/ ".sec-loop/escalations"/x.json',
    'node "/plugins/sec-loop/scripts/sec-loop.mjs" resume abcdef012345 --code ABCD-EFGH',
    "node scripts/sec-loop.mjs 'resume' abcdef012345",
  ]) {
    assert.equal(bash(command), true, command)
  }
  for (const command of [
    'node "/plugins/sec-loop/scripts/sec-loop.mjs" escalate --action probe --target staging.example.test --reason "not listed"',
    'node scripts/sec-loop.mjs step --kind verify --ref F-001',
    'node scripts/sec-loop.mjs escalation abcdef012345',
    'node --test scripts/test/orchestrator.test.mjs',
    'cat .sec-loop/findings/F-001.md',
  ]) {
    assert.equal(bash(command), false, command)
  }

  const hook = (toolName, toolInput) => {
    const run = spawnSync('node', [GUARD], { input: JSON.stringify({ tool_name: toolName, tool_input: toolInput, cwd: root, permission_mode: 'default' }), encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: root } })
    return run.stdout === '' ? null : JSON.parse(run.stdout).hookSpecificOutput.permissionDecision
  }
  assert.equal(hook('Write', { file_path: join(root, STATE_FILE) }), 'deny')
  assert.equal(hook('Bash', { command: 'node scripts/sec-loop.mjs resume abcdef012345' }), 'deny')
  assert.equal(hook('Bash', { command: 'node scripts/sec-loop.mjs step --kind verify --ref F-001' }), null)
})

test('RB-stop-hook: it ends the turn for a pending request or a stopped run, and never blocks a stop', (t) => {
  const root = project(t)
  const stop = (input) => spawnSync('node', [STOP_GUARD], { input, encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: root } })
  const event = JSON.stringify({ hook_event_name: 'Stop', cwd: root, stop_hook_active: false })

  assert.deepEqual([stop(event).stdout, stop(event).status], ['', 0])
  assert.deepEqual([stop('{ not json').stdout, stop('{ not json').status], ['', 0])

  requestEscalation(root, { action: 'probe', target: UNLISTED, reason: 'not listed', actor: SESSION, nowMs: Date.now(), notify: () => false })
  const pending = JSON.parse(stop(event).stdout)
  assert.equal(pending.continue, false)
  assert.match(pending.stopReason, /waiting for the owner/)
  assert.equal(pending.decision, undefined)

  rmSync(join(root, ESCALATIONS_DIR), { recursive: true })
  mkdirSync(join(root, '.sec-loop/orchestrator'))
  let state = emptyState()
  for (let i = 0; i <= DEFAULT_LIMITS.maxSteps; i += 1) state = appendStep(state, step())
  writeFileSync(join(root, STATE_FILE), JSON.stringify(state))
  const tripped = JSON.parse(stop(event).stdout)
  assert.deepEqual([tripped.continue, tripped.decision], [false, undefined])
  assert.match(tripped.stopReason, /MAX_STEPS/)
})

test('RB-cli-gate: the commands refuse with their code and exit non-zero, and a run from a session cannot resume', (t) => {
  const root = project(t)
  const cli = (...args) => spawnSync('node', [CLI, ...args], { cwd: root, encoding: 'utf8', env: { ...process.env, CLAUDECODE: '1' } })

  const forbidden = cli('escalate', '--action', 'probe', '--target', '169.254.169.254', '--reason', 'metadata')
  assert.match(forbidden.stdout, /^ESCALATION REFUSED \(FORBIDDEN: /)
  assert.equal(forbidden.status, 1)

  const routed = ['./src/app.js', UNLISTED, './vendor/lib.js'].map((target) => cli('target', target))
  assert.deepEqual(routed.map((run) => run.status), [0, 10, 1])
  assert.deepEqual(routed.map((run) => run.stdout.match(/^TARGET: (\w+)/)[1]), ['IN_SCOPE', 'ESCALATE', 'FORBIDDEN'])

  const asked = ask(root, { nowMs: Date.now() })
  const resumed = cli('resume', asked.id.slice(0, 12), '--code', asked.secret)
  assert.match(resumed.stdout, /^RESUME REFUSED \(ACTOR_MISMATCH: /)
  assert.equal(resumed.status, 1)
  const waiting = cli('escalation', asked.id.slice(0, 12))
  assert.match(waiting.stdout, /^ESCALATION PENDING probe on staging\.example\.test/)
  assert.equal(waiting.status, 75)

  const recorded = cli('step', '--kind', 'verify', '--ref', 'F-001', '--depth', '1')
  assert.match(recorded.stdout, /^STEP 1\/50 depth 1\/5 head=[0-9a-f]{12}\n$/)
  assert.equal(recorded.status, 0)
  assert.match(cli('step', '--kind', 'verify', '--ref', 'F-001', '--depth', '9').stdout, /^ORCHESTRATOR: STOP \(MAX_DEPTH: /)
  assert.equal(cli('step', '--kind', 'verify', '--ref', 'F-001').status, 1)
})
