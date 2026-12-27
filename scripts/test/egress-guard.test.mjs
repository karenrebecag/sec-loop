import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { egressDecision, egressTargets } from '../lib/egress-guard.mjs'
import { APPROVAL_TTL_MS, ESCALATIONS_DIR, approvedTargets, escalationStatus, requestEscalation, resolveEscalation } from '../lib/escalation.mjs'
import { SCOPE_FILE } from '../lib/scope.mjs'
import { CANDIDATE_FILE, HASH_FILE, importScope } from '../lib/scope-guard.mjs'
import { bindingId } from '../lib/verification.mjs'

const GUARD = fileURLToPath(new URL('../guard.mjs', import.meta.url))
const CLI = fileURLToPath(new URL('../sec-loop.mjs', import.meta.url))
const NOW = Date.parse('2026-06-01T00:00:00Z')
const UNATTENDED = ['auto', 'bypassPermissions', 'dontAsk']

const SCOPE = {
  version: 2,
  authorized_by: 'owner@example.test',
  authorized_at: '2026-05-01T00:00:00Z',
  expires: '2099-01-01T00:00:00Z',
  targets: ['local:.', 'app.example.test', 'https://api.example.test/v1', '10.0.0.0/29', '*.lab.example.test'],
  out_of_scope: ['local:./vendor', 'admin.example.test', '10.0.0.5', 'https://partner.example.test/private'],
  deny_defaults: { cloud_metadata: true, sensitive_tlds: true },
  rules: ['read only'],
}

function project(t, { scope = true } = {}) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'egress-test-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop'))
  if (scope) {
    writeFileSync(join(root, CANDIDATE_FILE), `${JSON.stringify(SCOPE, null, 2)}\n`)
    assert.equal(importScope(join(root, CANDIDATE_FILE), join(root, SCOPE_FILE), { confirm: true, nowMs: NOW }).code, 'IMPORTED')
  }
  return root
}

// The real hook, as Claude Code runs it: null is "no opinion", the call goes ahead.
function hook(root, command, mode = 'default') {
  const run = spawnSync('node', [GUARD], { input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: root, permission_mode: mode }), encoding: 'utf8', env: { ...process.env, CLAUDE_PROJECT_DIR: root } })
  assert.equal(run.status, 0, run.stderr)
  if (run.stdout === '') return { decision: null, reason: '' }
  const { permissionDecision, permissionDecisionReason } = JSON.parse(run.stdout).hookSpecificOutput
  return { decision: permissionDecision, reason: permissionDecisionReason }
}

const decide = (root, command, nowMs = NOW) => egressDecision({ toolName: 'Bash', toolInput: { command }, root, nowMs })

const SESSION = { kind: 'agent', id: 'session:s1' }
const OWNER = { kind: 'human', id: 'tty:owner' }
const APPROVED_AT = NOW + 1000
const HOST = 'neverlisted.example.test'
const ALLOW = { deny: false, ask: false, reason: '' }
const level = ({ deny, ask }) => (deny ? 'deny' : ask ? 'ask' : 'allow')

// The real path: the session asks, the owner confirms. Returns the id of the spent token.
function approve(root, target, at = NOW) {
  const asked = requestEscalation(root, { action: 'probe', target, reason: 'found in recon, not listed', actor: SESSION, nowMs: at, notify: () => false })
  assert.equal(asked.code, 'ESCALATED', target)
  assert.equal(resolveEscalation(root, asked.id, { actor: OWNER, nowMs: at + 1000 }).code, 'OK')
  return asked.id
}

// What a session that got past the write hook could leave behind: a spent token and its receipt,
// consistent with each other, naming a target that could never have been requested.
function plant(root, fromId, target) {
  const dir = join(root, ESCALATIONS_DIR)
  const { status, resolved_at, confirmer, ...sealed } = JSON.parse(readFileSync(join(dir, `${fromId}.json`), 'utf8'))
  const id = bindingId({ ...sealed, target })
  writeFileSync(join(dir, `${id}.json`), JSON.stringify({ ...sealed, target, status, resolved_at, confirmer }))
  writeFileSync(join(dir, `${id}.used`), JSON.stringify({ id, resolved_at, confirmer }))
  return id
}

test('RB-egress-forbidden: an excluded host, a cloud metadata address and a sensitive domain are denied in every permission mode', (t) => {
  const root = project(t)
  for (const command of [
    'curl -s http://169.254.169.254/latest/meta-data/',
    'curl 2852039166',
    'curl --resolve app.example.test:80:169.254.169.254 http://app.example.test/',
    'ssh deploy@admin.example.test uptime',
    'nc -vz 10.0.0.5 443',
    'wget -qO- https://portal.agency.gov/login',
    'bash -c "dig @metadata.google.internal example.test"',
  ]) {
    for (const mode of ['default', 'acceptEdits', ...UNATTENDED]) {
      assert.equal(hook(root, command, mode).decision, 'deny', `${mode}: ${command}`)
    }
  }
  assert.match(hook(root, 'ping -c 1 admin.example.test').reason, /out of scope \(admin\.example\.test\).*every permission mode/)
})

test('RB-egress-unlisted: a host nobody listed stops at a prompt where a person answers, is denied where nobody does, and points to escalate', (t) => {
  const root = project(t)
  for (const command of ['curl https://staging.example.test/health', 'nmap -sV staging.example.test', 'node -e "fetch(\'https://staging.example.test\')"']) {
    assert.equal(hook(root, command, 'default').decision, 'ask', command)
    for (const mode of UNATTENDED) assert.equal(hook(root, command, mode).decision, 'deny', `${mode}: ${command}`)
  }
  assert.match(hook(root, 'curl https://staging.example.test/health').reason, /not listed in the scope targets.*sec-loop\.mjs escalate --action <action> --target https:\/\/staging\.example\.test\/health/)
  // One forbidden target outweighs an unlisted one: there is nothing to ask.
  assert.equal(hook(root, 'curl https://staging.example.test && curl http://169.254.169.254', 'default').decision, 'deny')
})

test('RB-egress-in-scope: a command whose every target is listed goes ahead', (t) => {
  const root = project(t)
  for (const command of [
    'curl -sS -H "Accept: application/json" -o out.json https://api.example.test/v1/users',
    'curl app.example.test:8080/health',
    'ssh -p 2222 deploy@app.example.test "systemctl status app"',
    'scp ./build.tgz deploy@app.example.test:/srv/app/',
    'nmap -sS -p 1-1024 10.0.0.0/30',
    'openssl s_client -connect db.lab.example.test:5432 -servername db.lab.example.test',
    'dig @10.0.0.1 app.example.test A +short',
  ]) {
    assert.equal(hook(root, command, 'bypassPermissions').decision, null, command)
  }
})

test('RB-egress-block: an allowed address block that holds an excluded address is refused, address by address', (t) => {
  const root = project(t)
  assert.deepEqual([decide(root, 'nmap 10.0.0.0/30').deny, decide(root, 'nmap 10.0.0.0/29').deny], [false, true])
  assert.match(decide(root, 'nmap 10.0.0.0/29').reason, /10\.0\.0\.5 is out of scope/)
  // A block too large to enumerate is one candidate, and one candidate that cannot be checked.
  assert.equal(decide(root, 'nmap 10.0.0.0/16').deny, true)
})

test('RB-egress-approved: a host the owner confirmed an escalation for goes ahead, and no other unlisted host does', (t) => {
  const root = project(t)
  const commands = [`curl https://${HOST}/health`, `nmap -sV ${HOST}`, `ssh deploy@${HOST} uptime`]
  for (const command of commands) assert.equal(level(decide(root, command, APPROVED_AT)), 'ask', command)
  approve(root, HOST)
  assert.deepEqual(approvedTargets(root, APPROVED_AT), [HOST])
  for (const command of commands) assert.deepEqual(decide(root, command, APPROVED_AT), ALLOW, command)
  assert.equal(level(decide(root, 'curl https://staging.example.test/health', APPROVED_AT)), 'ask')
  assert.equal(level(decide(root, `curl https://${HOST}/ https://staging.example.test/`, APPROVED_AT)), 'ask')
  // A request still waiting for the owner opens nothing.
  requestEscalation(root, { action: 'probe', target: 'staging.example.test', reason: 'not listed', actor: SESSION, nowMs: NOW, notify: () => false })
  assert.equal(level(decide(root, 'curl https://staging.example.test/health', APPROVED_AT)), 'ask')
})

test('RB-egress-approved-hook: the hook itself lets an approved host through where nobody answers a prompt', (t) => {
  const root = project(t)
  assert.equal(hook(root, `curl https://${HOST}/health`, 'bypassPermissions').decision, 'deny')
  approve(root, HOST, Date.now() - 1000)
  assert.equal(hook(root, `curl https://${HOST}/health`, 'bypassPermissions').decision, null)
  assert.equal(hook(root, 'curl https://staging.example.test/health', 'bypassPermissions').decision, 'deny')
})

test('RB-egress-approved-url: an approval for a URL opens that path and nothing beside it on the same host', (t) => {
  const root = project(t)
  approve(root, `https://${HOST}/health`)
  assert.deepEqual(decide(root, `curl https://${HOST}/health/live`, APPROVED_AT), ALLOW)
  for (const command of [`curl https://${HOST}/admin`, `curl http://${HOST}/health`, `curl https://${HOST}:8443/health`, `nmap ${HOST}`]) {
    assert.equal(level(decide(root, command, APPROVED_AT)), 'ask', command)
  }
})

test('RB-egress-approval-window: an approval stops opening its host once the approval window has passed', (t) => {
  const root = project(t)
  approve(root, HOST)
  assert.deepEqual(decide(root, `curl https://${HOST}/`, APPROVED_AT + APPROVAL_TTL_MS), ALLOW)
  assert.equal(level(decide(root, `curl https://${HOST}/`, APPROVED_AT + APPROVAL_TTL_MS + 1)), 'ask')
  // A confirmation dated ahead of the clock is not one yet.
  assert.equal(level(decide(root, `curl https://${HOST}/`, APPROVED_AT - 1)), 'ask')
})

test('RB-egress-approval-scope: an approval stops opening its host when the scope is sealed again after it', (t) => {
  const root = project(t)
  approve(root, HOST)
  assert.deepEqual(decide(root, `curl https://${HOST}/`, APPROVED_AT), ALLOW)
  rmSync(join(root, SCOPE_FILE))
  rmSync(join(root, HASH_FILE))
  writeFileSync(join(root, CANDIDATE_FILE), `${JSON.stringify({ ...SCOPE, rules: ['read only', 'no writes'] }, null, 2)}\n`)
  assert.equal(importScope(join(root, CANDIDATE_FILE), join(root, SCOPE_FILE), { confirm: true, nowMs: NOW }).code, 'IMPORTED')
  assert.deepEqual(approvedTargets(root, APPROVED_AT), [])
  assert.equal(level(decide(root, `curl https://${HOST}/`, APPROVED_AT)), 'ask')
})

test('RB-egress-approval-forbidden: no approval opens what the scope forbids, not even a planted one that reads APPROVED', (t) => {
  const root = project(t)
  const real = approve(root, HOST)
  for (const [target, command] of [
    ['169.254.169.254', 'curl -s http://169.254.169.254/latest/meta-data/'],
    ['admin.example.test', 'ssh deploy@admin.example.test uptime'],
    ['portal.agency.gov', 'wget -qO- https://portal.agency.gov/login'],
    ['10.0.0.5', 'nc -vz 10.0.0.5 443'],
    ['$TARGET', 'curl "https://$TARGET/health"'],
    ['*.example.test', 'curl https://staging.example.test/'],
    ['0.0.0.0/0', 'curl http://198.51.100.7/'],
  ]) {
    const planted = plant(root, real, target)
    assert.equal(escalationStatus(root, planted, APPROVED_AT).code, 'APPROVED', target)
    assert.notDeepEqual(decide(root, command, APPROVED_AT), ALLOW, command)
  }
  assert.deepEqual(approvedTargets(root, APPROVED_AT), [HOST])
  for (const command of ['curl -s http://169.254.169.254/latest/meta-data/', 'ssh deploy@admin.example.test uptime', 'wget -qO- https://portal.agency.gov/login', 'nc -vz 10.0.0.5 443', 'curl "https://$TARGET/health"']) {
    assert.equal(decide(root, command, APPROVED_AT).deny, true, command)
  }
  // An exclusion inside a host the owner did approve still wins over the approval.
  approve(root, 'partner.example.test')
  assert.deepEqual(decide(root, 'curl https://partner.example.test/public', APPROVED_AT), ALLOW)
  assert.equal(decide(root, 'curl https://partner.example.test/private/keys', APPROVED_AT).deny, true)
  assert.equal(decide(root, `curl https://${HOST}/ && curl http://169.254.169.254/`, APPROVED_AT).deny, true)
})

test('RB-egress-approval-lookalike: an approval opens its host as the scope would match it, not a name that contains or resembles it', (t) => {
  const root = project(t)
  approve(root, HOST)
  for (const host of [`${HOST}.evil.com`, 'neverlistedXexample.test', `evil-${HOST}`, `sub.${HOST}`, 'neverlisted.example.tes', `${HOST}@evil.com`, `evil.com/${HOST}`, `evil.com?h=${HOST}`, `evil.com#${HOST}`]) {
    assert.equal(level(decide(root, `curl https://${host}/`, APPROVED_AT)), 'ask', host)
  }
  assert.deepEqual(decide(root, `curl https://${HOST.toUpperCase()}./`, APPROVED_AT), ALLOW)
})

test('RB-egress-url-path: a URL entry authorizes its path and nothing beside it on the same host', (t) => {
  const root = project(t)
  assert.equal(hook(root, 'curl https://api.example.test/v1/users').decision, null)
  assert.equal(hook(root, 'curl https://api.example.test/admin').decision, 'ask')
})

test('RB-egress-no-scope: without a scope file the gate has no opinion, whatever the command reaches', (t) => {
  const root = project(t, { scope: false })
  for (const command of ['curl http://169.254.169.254/', 'curl https://staging.example.test', "curl 'unterminated"]) {
    assert.equal(hook(root, command, 'bypassPermissions').decision, null, command)
  }
})

test('RB-egress-no-target: a command that names no host goes ahead', (t) => {
  const root = project(t)
  for (const command of [
    'npm test -- --watch=false',
    'git status && git diff --stat > /tmp/diff.txt 2>&1',
    'grep -rn host config/ | head -5',
    'nc -lvp 4444',
    'node --test scripts/test/*.test.mjs # ping the owner later',
    'git commit -m "$(cat <<\'EOF\'\nfix: don\'t ping the host twice\nEOF\n)"',
  ]) {
    assert.equal(hook(root, command, 'bypassPermissions').decision, null, command)
  }
  assert.deepEqual(egressDecision({ toolName: 'Write', toolInput: { file_path: 'notes.md', content: 'curl http://169.254.169.254' }, root, nowMs: NOW }), { deny: false, ask: false, reason: '' })
})

test('RB-egress-unreadable: a command that cannot be read, or a host that is not written out, is denied instead of let past', (t) => {
  const root = project(t)
  for (const command of ["curl 'https://app.example.test", 'echo "$(curl app.example.test', 'curl "https://$TARGET/health"', 'nc $(cat hosts.txt) 443', 'ping `cat host`']) {
    for (const mode of ['default', 'bypassPermissions']) assert.equal(hook(root, command, mode).decision, 'deny', `${mode}: ${command}`)
  }
  assert.match(hook(root, "curl 'https://app.example.test").reason, /could not read this command \(unterminated quote\)/)
  assert.match(hook(root, 'curl "https://$TARGET/health"').reason, /not written out/)
})

test('RB-egress-unsealed-scope: with a scope that is expired or was edited after the owner sealed it, no host is reachable', (t) => {
  const root = project(t)
  assert.equal(egressDecision({ toolName: 'Bash', toolInput: { command: 'curl https://app.example.test' }, root, nowMs: Date.parse('2099-06-01T00:00:00Z') }).deny, true)
  appendFileSync(join(root, SCOPE_FILE), '\n')
  const edited = hook(root, 'curl https://app.example.test', 'default')
  assert.equal(edited.decision, 'deny')
  assert.match(edited.reason, /no valid scope/)
  assert.equal(hook(root, 'npm test', 'default').decision, null)
})

test('RB-egress-own-cli: asking about a host through sec-loop.mjs is not reaching it, but only as a single plain command', (t) => {
  const root = project(t)
  const cli = `node ${JSON.stringify(CLI)}`
  for (const command of [`${cli} target https://staging.example.test`, `${cli} escalate --action probe --target https://staging.example.test --reason "found in recon; not listed"`]) {
    assert.equal(hook(root, command, 'bypassPermissions').decision, null, command)
  }
  writeFileSync(join(root, 'sec-loop.mjs'), '')
  for (const command of [`${cli} target https://staging.example.test; curl https://staging.example.test`, `${cli} target "$(curl https://staging.example.test)"`, 'node sec-loop.mjs target https://staging.example.test']) {
    assert.equal(hook(root, command, 'bypassPermissions').decision, 'deny', command)
  }
})

test('RB-egress-extraction: each listed tool gives up the host it reaches, and not its options, ports or files', () => {
  const cases = [
    ['curl -sSLo out.json -X POST -d @body.json https://a.test/x', ['https://a.test/x']],
    ['curl --retry 3 -x proxy.test:3128 a.test/path', ['proxy.test:3128', 'http://a.test/path']],
    ['wget -q -O page.html --header "X-A: b" a.test', ['http://a.test']],
    ['http --auth u:p POST :3000/items name=x', ['http://localhost:3000/items']],
    ['https a.test/items', ['https://a.test/items']],
    ['sudo -u bob timeout 5 nc -w 3 10.0.0.9 80', ['10.0.0.9']],
    ['ncat --listen 8080', []],
    ['ssh -i key -J jump.test,ops@jump2.test user@h.test ls /tmp', ['jump.test', 'jump2.test', 'h.test']],
    ['scp -P 2222 ./a.txt user@h.test:/tmp/ other.test:b.txt', ['h.test', 'other.test']],
    ['sftp user@h.test:/srv', ['h.test']],
    ['telnet h.test 25', ['h.test']],
    ['nmap -sS -Pn -p 80,443 -oN scan.txt 10.0.0.1 h.test', ['10.0.0.1', 'h.test']],
    ['dig -x 10.0.0.7 @ns.test h.test MX +short', ['10.0.0.7', 'ns.test', 'h.test']],
    ['nslookup -type=mx h.test ns.test', ['h.test', 'ns.test']],
    ['host -t txt h.test ns.test', ['h.test', 'ns.test']],
    ['ping -c 3 -i 0.2 h.test', ['h.test']],
    ['openssl s_client -connect h.test:443 -CAfile ./ca.pem', ['h.test:443']],
    ['openssl x509 -in cert.pem -noout', []],
    ['FOO=1 /usr/bin/curl "a.test"; if ! host b.test; then echo down; fi', ['http://a.test', 'b.test']],
    ['diff <(curl a.test) <(curl b.test) | xargs -n1 ping -c1', ['http://a.test', 'http://b.test']],
    ['python3 -c "import urllib.request as u; u.urlopen(\'http://a.test/x\')"', ['http://a.test/x']],
  ]
  for (const [command, expected] of cases) {
    assert.deepEqual(egressTargets(command).map((target) => target.candidate), expected, command)
  }
})
