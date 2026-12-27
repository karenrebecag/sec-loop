import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { SCOPE_FILE, loadScope } from '../lib/scope.mjs'
import { CANDIDATE_FILE, importScope, scopeWriteDecision } from '../lib/scope-guard.mjs'

const GUARD = fileURLToPath(new URL('../guard.mjs', import.meta.url))
const NOW = Date.parse('2026-06-01T00:00:00Z')

// Indented on purpose: the import must keep these bytes, not a re-serialized copy.
const VALID = `{
    "version": 2,
    "authorized_by": "owner@example.test",
    "authorized_at": "2026-05-01T00:00:00Z",
    "expires": "2099-01-01T00:00:00Z",
    "targets": ["local:."],
    "out_of_scope": ["local:./vendor"],
    "deny_defaults": { "cloud_metadata": true, "sensitive_tlds": true },
    "rules": ["read only"]
}
`

function project(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'scope-guard-test-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop'))
  return root
}

const fileTool = (root, toolName, filePath) => scopeWriteDecision({ toolName, toolInput: { file_path: filePath }, root })
const bash = (root, command) => scopeWriteDecision({ toolName: 'Bash', toolInput: { command }, root })

test('RB-scope-owner-only: Write and Edit to scope.json are denied with an escalation, the candidate is allowed', (t) => {
  const root = project(t)
  for (const toolName of ['Write', 'Edit']) {
    for (const path of [join(root, SCOPE_FILE), SCOPE_FILE, join(root, 'src/../.sec-loop/scope.json'), join(root, '.sec-loop/SCOPE.JSON')]) {
      const decision = fileTool(root, toolName, path)
      assert.equal(decision.deny, true, `${toolName} ${path}`)
      assert.match(decision.reason, /scope\.candidate\.json/)
      assert.match(decision.reason, /scope import --confirm/)
    }
  }
  assert.equal(fileTool(root, 'Write', join(root, CANDIDATE_FILE)).deny, false)
  assert.equal(fileTool(root, 'Edit', CANDIDATE_FILE).deny, false)
  assert.equal(fileTool(root, 'Write', join(root, 'src/notes.mjs')).deny, false)
  assert.equal(scopeWriteDecision({ toolName: 'Write', root }).deny, false)
})

test('RB-scope-owner-only: the scope file is protected before the state directory exists', (t) => {
  const root = project(t)
  rmSync(join(root, '.sec-loop'), { recursive: true })
  assert.equal(fileTool(root, 'Write', join(root, SCOPE_FILE)).deny, true)
})

test('RB-scope-owner-only: a symlinked path to scope.json is denied, also when the link is the candidate', (t) => {
  const root = project(t)
  writeFileSync(join(root, SCOPE_FILE), VALID)
  symlinkSync(join(root, SCOPE_FILE), join(root, 'notes.json'))
  symlinkSync(join(root, '.sec-loop'), join(root, 'state'))
  assert.equal(fileTool(root, 'Write', join(root, 'notes.json')).deny, true)
  assert.equal(fileTool(root, 'Edit', join(root, 'state/scope.json')).deny, true)

  symlinkSync(join(root, SCOPE_FILE), join(root, CANDIDATE_FILE))
  assert.equal(fileTool(root, 'Write', join(root, CANDIDATE_FILE)).deny, true)
})

test('RB-scope-owner-only: a shell command that writes scope.json is denied', (t) => {
  const root = project(t)
  const writes = [
    'echo x > .sec-loop/scope.json',
    'echo x >> .sec-loop/scope.json',
    'echo x >| ".sec-loop/scope.json"',
    `cat draft.json > '${join(root, SCOPE_FILE)}'`,
    'cat draft.json | tee .sec-loop/scope.json',
    'mv draft.json .sec-loop/scope.json',
    'cp draft.json .sec-loop/scope.json',
    'sudo cp draft.json .sec-loop/sco"pe".json',
    'ln -sf draft.json .sec-loop/scope.json',
    'install -m 600 draft.json .sec-loop/scope.json',
    'dd if=draft.json of=.sec-loop/scope.json',
    'truncate -s 0 .sec-loop/scope.json',
    "sed -i '' 's/a/b/' .sec-loop/scope.json",
    'rm .sec-loop/scope.json',
    'true && rm -f .sec-loop/scope.json',
    'cd .sec-loop && echo x > scope.json',
    'cp "a;b" .sec-loop/scope.json',
    'mv staged .sec-loop',
    `node -e "fs.writeFileSync('.sec-loop/scope.json', '{}')"`,
    `bash -c 'echo x > .sec-loop/scope.json'`,
    'cat > .sec-loop/scope.json <<EOF\n{"note": "owner\'s"}\nEOF',
  ]
  for (const command of writes) {
    const decision = bash(root, command)
    assert.equal(decision.deny, true, command)
    assert.match(decision.reason, /scope import --confirm/, command)
  }
})

test('RB-scope-owner-only: reading scope.json and writing the candidate from the shell are allowed', (t) => {
  const root = project(t)
  const harmless = [
    'cat .sec-loop/scope.json',
    'less .sec-loop/scope.json',
    'grep -n expires .sec-loop/scope.json | head -5',
    'tail -n 3 .sec-loop/scope.json',
    'shasum -a 256 .sec-loop/scope.json',
    'cat .sec-loop/scope.json > /tmp/copy.txt',
    'cat .sec-loop/scope.json | tee /tmp/copy.txt',
    'cat .sec-loop/scope.json && rm /tmp/copy.txt',
    'echo x > .sec-loop/scope.candidate.json',
    'cp draft.json .sec-loop/scope.candidate.json',
    'cat > .sec-loop/scope.candidate.json <<EOF\n{"note": "owner\'s"}\nEOF',
    'rm .sec-loop/plans/f1/evidence.json',
    'node scripts/sec-loop.mjs scope',
    'npm test',
  ]
  for (const command of harmless) assert.equal(bash(root, command).deny, false, command)
  assert.equal(scopeWriteDecision({ toolName: 'Bash', toolInput: {}, root }).deny, false)
})

test('RB-scope-owner-only: the agent cannot run the import itself, and an oversized command is denied', (t) => {
  const root = project(t)
  assert.equal(bash(root, 'node scripts/sec-loop.mjs scope import --confirm').deny, true)
  assert.equal(bash(root, `echo ${'a'.repeat(20001)}`).deny, true)
})

function runGuard(stdin, cwd) {
  const { stdout, status } = spawnSync(process.execPath, [GUARD], { input: stdin, cwd, encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: '' } })
  return { status, output: stdout === '' ? null : JSON.parse(stdout).hookSpecificOutput }
}

test('RB-scope-owner-only: the hook denies a scope write in attended modes too, and from the shell', (t) => {
  const root = project(t)
  for (const permissionMode of ['default', 'acceptEdits', 'plan', 'auto', 'bypassPermissions']) {
    const input = { cwd: root, permission_mode: permissionMode, tool_name: 'Write', tool_input: { file_path: join(root, SCOPE_FILE), content: '{}' } }
    const { output } = runGuard(JSON.stringify(input), root)
    assert.equal(output.permissionDecision, 'deny', permissionMode)
    assert.match(output.permissionDecisionReason, /scope import --confirm/)
  }
  const shell = { cwd: root, permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'echo {} > .sec-loop/scope.json' } }
  assert.equal(runGuard(JSON.stringify(shell), root).output.permissionDecision, 'deny')

  const fromSubdir = { cwd: join(root, '.sec-loop'), permission_mode: 'default', tool_name: 'Write', tool_input: { file_path: join(root, SCOPE_FILE) } }
  const { stdout } = spawnSync(process.execPath, [GUARD], { input: JSON.stringify(fromSubdir), cwd: root, encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: root } })
  assert.equal(JSON.parse(stdout).hookSpecificOutput.permissionDecision, 'deny', 'cwd below the project')
})

test('RB-guard-lock: the lock file still asks where a person can answer, and other calls pass untouched', (t) => {
  const root = project(t)
  const lock = { cwd: root, permission_mode: 'default', tool_name: 'Edit', tool_input: { file_path: join(root, '.sec-loop/lock.json') } }
  assert.equal(runGuard(JSON.stringify(lock), root).output.permissionDecision, 'ask')
  assert.equal(runGuard(JSON.stringify({ ...lock, permission_mode: 'auto' }), root).output.permissionDecision, 'deny')

  const candidate = { cwd: root, permission_mode: 'default', tool_name: 'Write', tool_input: { file_path: join(root, CANDIDATE_FILE) } }
  assert.deepEqual(runGuard(JSON.stringify(candidate), root), { status: 0, output: null })
  const shell = { cwd: root, permission_mode: 'default', tool_name: 'Bash', tool_input: { command: 'cat .sec-loop/scope.json' } }
  assert.deepEqual(runGuard(JSON.stringify(shell), root), { status: 0, output: null })
})

test('RB-guard-fail-closed: hook input that cannot be parsed is denied', (t) => {
  const root = project(t)
  for (const stdin of ['', '{not json', 'null']) {
    assert.equal(runGuard(stdin, root).output.permissionDecision, 'deny', JSON.stringify(stdin))
  }
})

test('RB-scope-import: nothing is imported without confirmation, over an existing authorization, or through a symlink', (t) => {
  const root = project(t)
  const candidate = join(root, CANDIDATE_FILE)
  const dest = join(root, SCOPE_FILE)
  writeFileSync(candidate, VALID)

  assert.equal(importScope(candidate, dest, { nowMs: NOW }).code, 'NOT_CONFIRMED')
  assert.equal(importScope(candidate, dest, { confirm: 'yes', nowMs: NOW }).code, 'NOT_CONFIRMED')
  assert.equal(existsSync(dest), false)

  writeFileSync(dest, '{"old": true}\n')
  assert.equal(importScope(candidate, dest, { confirm: true, nowMs: NOW }).code, 'DEST_EXISTS')
  assert.equal(readFileSync(dest, 'utf8'), '{"old": true}\n')
  rmSync(dest)

  const real = join(root, 'elsewhere.json')
  writeFileSync(real, VALID)
  const linked = join(root, '.sec-loop/linked.candidate.json')
  symlinkSync(real, linked)
  assert.equal(importScope(linked, dest, { confirm: true, nowMs: NOW }).code, 'SYMLINK')

  symlinkSync(join(root, 'dangling.json'), dest)
  assert.equal(importScope(candidate, dest, { confirm: true, nowMs: NOW }).code, 'SYMLINK')
  rmSync(dest)

  mkdirSync(join(root, 'other'))
  symlinkSync(join(root, 'other'), join(root, 'linkdir'))
  assert.equal(importScope(candidate, join(root, 'linkdir/scope.json'), { confirm: true, nowMs: NOW }).code, 'SYMLINK')
  assert.equal(existsSync(join(root, 'other/scope.json')), false)

  assert.equal(importScope(join(root, 'absent.json'), dest, { confirm: true, nowMs: NOW }).ok, false)
  assert.equal(existsSync(dest), false)
})

test('RB-scope-import: a candidate the loader refuses is not imported and reports the loader code', (t) => {
  const root = project(t)
  const candidate = join(root, CANDIDATE_FILE)
  const dest = join(root, SCOPE_FILE)
  const cases = [
    ['{not json', 'SCOPE_PARSE'],
    [VALID.replace('"version": 2', '"version": 1'), 'SCOPE_VERSION'],
    [VALID.replace('2099-01-01T00:00:00Z', '2026-01-01T00:00:00Z'), 'SCOPE_EXPIRED'],
    [VALID.replace('"rules": ["read only"]', '"rules": []'), 'SCOPE_FIELD'],
  ]
  for (const [text, code] of cases) {
    writeFileSync(candidate, text)
    const result = importScope(candidate, dest, { confirm: true, nowMs: NOW })
    assert.deepEqual([result.ok, result.code], [false, code])
    assert.notEqual(result.reason, '')
    assert.equal(existsSync(dest), false)
  }
})

test('RB-scope-import: a valid candidate is imported byte for byte and then loads', (t) => {
  const root = project(t)
  const candidate = join(root, CANDIDATE_FILE)
  const dest = join(root, SCOPE_FILE)
  writeFileSync(candidate, VALID)

  assert.deepEqual(importScope(candidate, dest, { confirm: true, nowMs: NOW }), { ok: true, code: 'IMPORTED', reason: '' })
  assert.equal(readFileSync(dest).equals(Buffer.from(VALID)), true)
  assert.equal(loadScope(root, NOW).ok, true)
  assert.deepEqual(readdirSync(join(root, '.sec-loop')).sort(), ['scope.candidate.json', 'scope.json'])
  assert.equal(importScope(candidate, dest, { confirm: true, nowMs: NOW }).code, 'DEST_EXISTS')
})

test('RB-scope-import: the CLI refuses without --confirm and imports with it', (t) => {
  const root = project(t)
  writeFileSync(join(root, CANDIDATE_FILE), VALID)
  const cli = fileURLToPath(new URL('../sec-loop.mjs', import.meta.url))
  const run = (...args) => spawnSync(process.execPath, [cli, 'scope', 'import', ...args], { cwd: root, encoding: 'utf8' })

  const refused = run()
  assert.equal(refused.status, 1)
  assert.match(refused.stdout, /^IMPORT FAILED \(NOT_CONFIRMED: /)
  assert.equal(existsSync(join(root, SCOPE_FILE)), false)

  const imported = run('--confirm')
  assert.deepEqual([imported.status, imported.stdout], [0, 'IMPORTED\n'])
  assert.equal(readFileSync(join(root, SCOPE_FILE), 'utf8'), VALID)
})
