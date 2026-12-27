import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { SCOPE_FILE, loadScope, matchTarget } from '../lib/scope.mjs'

const DAY = 24 * 60 * 60 * 1000
const NOW = Date.parse('2027-01-10T00:00:00Z')

const VALID = {
  version: 2,
  authorized_by: 'owner',
  authorized_at: '2027-01-09',
  expires: new Date(NOW + DAY).toISOString(),
  targets: [
    'local:./',
    '*.example.com',
    'app.test',
    '10.0.0.0/8',
    '192.0.2.7',
    { target: 'https://shop.test/api', type: 'url' },
    'metadata.google.internal',
    '169.254.0.0/16',
    'portal.gov',
  ],
  out_of_scope: ['local:./secrets', 'admin.example.com', '10.9.0.0/16'],
  deny_defaults: { cloud_metadata: true, sensitive_tlds: true },
  rules: ['local code and tests only'],
}

function tempRoot(t) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-scope-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop'))
  return root
}

// `content` is written as given when it is a string, so broken JSON can be a fixture too.
function load(t, content, now = NOW) {
  const root = tempRoot(t)
  writeFileSync(join(root, SCOPE_FILE), typeof content === 'string' ? content : JSON.stringify(content))
  return loadScope(root, now)
}

const without = (field) => Object.fromEntries(Object.entries(VALID).filter(([key]) => key !== field))

test('scope: a complete, unexpired v2 authorization is valid', (t) => {
  const decision = load(t, VALID)
  assert.deepEqual({ configured: decision.configured, ok: decision.ok, code: decision.code, reason: decision.reason }, { configured: true, ok: true, code: 'SCOPE_OK', reason: '' })
  assert.deepEqual(decision.scope.targets[1], { target: '*.example.com', type: 'domain-glob' })
  assert.deepEqual(decision.scope.targets.map((entry) => entry.type), ['local', 'domain-glob', 'host', 'cidr', 'ip', 'url', 'host', 'cidr', 'host'])
})

test('scope: a missing file is SCOPE_MISSING, and a candidate draft is never read in its place', (t) => {
  const root = tempRoot(t)
  writeFileSync(join(root, '.sec-loop/scope.candidate.json'), JSON.stringify(VALID))
  const decision = loadScope(root, NOW)
  assert.deepEqual([decision.configured, decision.ok, decision.code], [false, false, 'SCOPE_MISSING'])
})

test('scope: a file that cannot be read is SCOPE_UNREADABLE', (t) => {
  const root = tempRoot(t)
  mkdirSync(join(root, SCOPE_FILE))
  const decision = loadScope(root, NOW)
  assert.deepEqual([decision.configured, decision.ok, decision.code], [false, false, 'SCOPE_UNREADABLE'])
  assert.equal(loadScope(undefined, NOW).ok, false, 'a bad root is a deny, not a throw')
})

test('scope: broken JSON is SCOPE_PARSE and a root that is not an object is SCOPE_TYPE', (t) => {
  assert.equal(load(t, '{ "version": 2,').code, 'SCOPE_PARSE')
  for (const root of ['[]', 'null', '"scope"', '2']) {
    const decision = load(t, root)
    assert.deepEqual([decision.configured, decision.ok, decision.code], [false, false, 'SCOPE_TYPE'], root)
  }
})

test('scope: a v1 file, or any version other than 2, is SCOPE_VERSION and never an allow', (t) => {
  const v1 = { authorized_by: 'owner', targets: ['local:./'], expires: VALID.expires }
  for (const scope of [v1, without('version'), { ...VALID, version: 1 }, { ...VALID, version: '2' }, { ...VALID, version: 3 }]) {
    const decision = load(t, scope)
    assert.deepEqual([decision.configured, decision.ok, decision.code], [false, false, 'SCOPE_VERSION'])
  }
})

test('scope: a required field that is absent, empty or mistyped is SCOPE_FIELD', (t) => {
  const cases = [
    ...['authorized_by', 'authorized_at', 'expires', 'targets', 'out_of_scope', 'deny_defaults', 'rules'].map(without),
    { ...VALID, authorized_by: ' ' },
    { ...VALID, authorized_by: 7 },
    { ...VALID, authorized_at: '' },
    { ...VALID, expires: 1_800_000_000_000 },
    { ...VALID, targets: [] },
    { ...VALID, targets: 'local:./' },
    { ...VALID, out_of_scope: [] },
    { ...VALID, out_of_scope: null },
    { ...VALID, rules: [] },
    { ...VALID, rules: ['ok', ''] },
    { ...VALID, rules: ['ok', 3] },
  ]
  for (const scope of cases) {
    const decision = load(t, scope)
    assert.deepEqual([decision.configured, decision.ok, decision.code], [true, false, 'SCOPE_FIELD'], JSON.stringify(scope))
  }
})

test('scope: one malformed entry denies the whole scope instead of being dropped', (t) => {
  const badEntries = [
    7,
    null,
    '',
    ['app.test'],
    { target: 'app.test' },
    { target: 'app.test', type: 'hostname' },
    { target: 'app.test', type: 'host', note: 'x' },
    { target: 'app.test', type: 'ip' },
    { target: '10.0.0.0/40', type: 'cidr' },
    { target: 'exa mple.com', type: 'host' },
    'any deployed or shared environment',
    '*.exa[mple.com',
    '*..example.com',
    'local:',
    'ht!tp://bad',
  ]
  for (const bad of badEntries) {
    for (const field of ['targets', 'out_of_scope']) {
      const decision = load(t, { ...VALID, [field]: [...VALID[field], bad] })
      assert.equal(decision.code, 'SCOPE_FIELD', `${field}: ${JSON.stringify(bad)}`)
      assert.equal(matchTarget(decision, 'app.test').ok, false)
    }
  }
})

test('scope: deny_defaults must be present with two booleans', (t) => {
  const cases = [
    {},
    null,
    'on',
    { cloud_metadata: true },
    { sensitive_tlds: true },
    { cloud_metadata: 'true', sensitive_tlds: true },
    { cloud_metadata: true, sensitive_tlds: 0 },
    { cloud_metadata: null, sensitive_tlds: false },
  ]
  for (const deny_defaults of cases) {
    assert.equal(load(t, { ...VALID, deny_defaults }).code, 'SCOPE_FIELD', JSON.stringify(deny_defaults))
  }
  assert.equal(load(t, { ...VALID, deny_defaults: { cloud_metadata: false, sensitive_tlds: false } }).code, 'SCOPE_OK')
})

test('scope: an expiry without an explicit offset, or one that does not parse, is SCOPE_TIME', (t) => {
  for (const expires of ['2999-01-01', '2999-01-01T00:00:00', '2999-01-01 00:00:00Z', 'next year', '2999-13-45T00:00:00Z']) {
    const decision = load(t, { ...VALID, expires })
    assert.deepEqual([decision.configured, decision.ok, decision.code], [true, false, 'SCOPE_TIME'], expires)
  }
  assert.equal(load(t, VALID, Number.NaN).code, 'SCOPE_TIME')
  assert.equal(load(t, VALID, null).code, 'SCOPE_TIME')
})

test('scope: a past expiry is SCOPE_EXPIRED, a future one with an offset is valid', (t) => {
  const expired = load(t, { ...VALID, expires: new Date(NOW - DAY).toISOString() })
  assert.deepEqual([expired.configured, expired.ok, expired.code], [true, false, 'SCOPE_EXPIRED'])
  assert.match(expired.reason, /expired/)
  assert.equal(load(t, { ...VALID, expires: new Date(NOW).toISOString() }).code, 'SCOPE_EXPIRED')
  // 00:30+02:00 on the 10th is 22:30Z on the 9th: the offset decides, not the calendar date.
  assert.equal(load(t, { ...VALID, expires: '2027-01-10T00:30:00+02:00' }).code, 'SCOPE_EXPIRED')
  assert.equal(load(t, { ...VALID, expires: '2027-01-10T00:30:00-02:00' }).code, 'SCOPE_OK')
})

test('match: a denied scope denies every candidate, with its own code and no escalation', (t) => {
  const missing = loadScope(tempRoot(t), NOW)
  assert.deepEqual(matchTarget(missing, 'app.test'), { ok: false, code: 'SCOPE_MISSING', reason: missing.reason, escalatable: false })
  const expired = load(t, { ...VALID, expires: new Date(NOW - DAY).toISOString() })
  assert.deepEqual(matchTarget(expired, 'app.test'), { ok: false, code: 'SCOPE_EXPIRED', reason: expired.reason, escalatable: false })
  for (const forged of [undefined, null, {}, { configured: true, ok: true }, { configured: true, ok: true, scope: {}, root: '/' }]) {
    const result = matchTarget(forged, 'app.test')
    assert.deepEqual([result.ok, result.escalatable], [false, false])
  }
})

test('match: listed targets are allowed, by type', (t) => {
  const decision = load(t, VALID)
  const allowed = [
    'app.test',
    'APP.Test',
    'app.test.',
    'app.test:8443',
    'https://app.test/login?next=/',
    'api.example.com',
    'http://api.example.com/x',
    '10.1.2.3',
    'http://10.1.2.3:8080/',
    '192.0.2.7',
    '::ffff:192.0.2.7',
    'https://shop.test/api',
    'https://shop.test/api/v1/items',
    'local:./src/notes.mjs',
    './src/notes.mjs',
    join(decision.root, 'test/idor.test.mjs'),
  ]
  for (const candidate of allowed) {
    assert.deepEqual(matchTarget(decision, candidate), { ok: true, code: 'SCOPE_OK', reason: '', escalatable: false }, candidate)
  }
})

test('match: a candidate nobody listed is UNAUTHORIZED and may be escalated to the owner', (t) => {
  const decision = load(t, VALID)
  const unlisted = [
    'other.test',
    '192.0.2.8',
    '11.0.0.1',
    'https://shop.test/apiary',
    'https://shop.test/',
    'https://shop.test/api/../admin',
    'http://shop.test/api',
    'https://shop.test:8443/api',
    'local:../elsewhere',
    '/etc/passwd',
  ]
  for (const candidate of unlisted) {
    const result = matchTarget(decision, candidate)
    assert.deepEqual([result.ok, result.code, result.escalatable], [false, 'SCOPE_DENY_UNAUTHORIZED', true], candidate)
  }
})

test('match: a glob wildcard covers exactly one label', (t) => {
  const decision = load(t, VALID)
  assert.equal(matchTarget(decision, 'api.example.com').ok, true)
  for (const candidate of ['example.com', 'a.b.example.com', 'api.example.com.evil.test', 'evilexample.com', 'api.example.comx']) {
    assert.equal(matchTarget(decision, candidate).code, 'SCOPE_DENY_UNAUTHORIZED', candidate)
  }
  const single = load(t, { ...VALID, targets: ['db?.example.com'] })
  assert.equal(matchTarget(single, 'db1.example.com').ok, true)
  assert.equal(matchTarget(single, 'db12.example.com').ok, false)
  assert.equal(matchTarget(single, 'db..example.com').ok, false)
})

test('match: out_of_scope is FORBIDDEN and wins over a matching target', (t) => {
  const decision = load(t, VALID)
  // Each of these also matches a target: *.example.com, 10.0.0.0/8 and local:./
  for (const candidate of ['admin.example.com', 'https://ADMIN.example.com./x', '10.9.4.4', '::ffff:10.9.4.4', 'local:./secrets/prod.key', './secrets']) {
    const result = matchTarget(decision, candidate)
    assert.deepEqual([result.ok, result.code, result.escalatable], [false, 'SCOPE_DENY_FORBIDDEN', false], candidate)
  }
  assert.equal(matchTarget(decision, 'local:./secrets-notes.md').ok, true, 'a sibling that only shares the prefix is not excluded')
})

test('match: cloud metadata endpoints are FORBIDDEN in every spelling, even when listed as targets', (t) => {
  const decision = load(t, VALID)
  const spellings = [
    '169.254.169.254',
    'http://169.254.169.254/latest/meta-data/',
    '2852039166',
    'http://0xa9fea9fe/',
    '::ffff:169.254.169.254',
    'http://[::ffff:a9fe:a9fe]/',
    'fd00:ec2::254',
    'http://[fd00:ec2::254]/',
    'FD00:EC2:0:0:0:0:0:254',
    '100.100.100.200',
    'metadata.google.internal',
    'metadata.google.internal.',
    'http://Metadata.Google.Internal./computeMetadata/v1/',
    'metadata.azure.com',
  ]
  for (const candidate of spellings) {
    const result = matchTarget(decision, candidate)
    assert.deepEqual([result.ok, result.code, result.escalatable], [false, 'SCOPE_DENY_FORBIDDEN', false], candidate)
  }
})

test('match: sensitive TLDs are FORBIDDEN, even when listed as targets', (t) => {
  const decision = load(t, VALID)
  for (const candidate of ['portal.gov', 'portal.gov.', 'https://www.army.mil/', 'cs.school.edu', 'who.int', 'PORTAL.GOV']) {
    const result = matchTarget(decision, candidate)
    assert.deepEqual([result.ok, result.code, result.escalatable], [false, 'SCOPE_DENY_FORBIDDEN', false], candidate)
  }
  assert.equal(matchTarget(decision, 'government.test').code, 'SCOPE_DENY_UNAUTHORIZED', 'a suffix match needs the dot')
})

test('match: a deny default is lifted only by an explicit false, one flag at a time', (t) => {
  const noMetadata = load(t, { ...VALID, deny_defaults: { cloud_metadata: false, sensitive_tlds: true } })
  assert.equal(matchTarget(noMetadata, 'metadata.google.internal').ok, true)
  assert.equal(matchTarget(noMetadata, '169.254.169.254').ok, true)
  assert.equal(matchTarget(noMetadata, 'portal.gov').code, 'SCOPE_DENY_FORBIDDEN')

  const noTlds = load(t, { ...VALID, deny_defaults: { cloud_metadata: true, sensitive_tlds: false } })
  assert.equal(matchTarget(noTlds, 'portal.gov').ok, true)
  assert.equal(matchTarget(noTlds, '169.254.169.254').code, 'SCOPE_DENY_FORBIDDEN')

  // A decision built by hand without the flags still gets the defaults.
  const stripped = { ...noTlds, scope: { ...noTlds.scope, deny_defaults: {} } }
  assert.equal(matchTarget(stripped, 'portal.gov').code, 'SCOPE_DENY_FORBIDDEN')
  assert.equal(matchTarget(stripped, '169.254.169.254').code, 'SCOPE_DENY_FORBIDDEN')
})

test('match: a candidate that cannot be read as a target is refused without escalation', (t) => {
  const decision = load(t, VALID)
  for (const candidate of [undefined, null, 7, '', '  ', 'app.test..', 'user@app.test', 'http://', 'app.test/path', 'local:']) {
    const result = matchTarget(decision, candidate)
    assert.deepEqual([result.ok, result.escalatable], [false, false], String(candidate))
  }
})

test('match: every redirect hop is its own candidate', (t) => {
  const decision = load(t, VALID)
  const hops = ['https://app.test/go', 'https://api.example.com/next', 'http://169.254.169.254/latest/meta-data/', 'https://other.test/']
  assert.deepEqual(
    hops.map((hop) => matchTarget(decision, hop).code),
    ['SCOPE_OK', 'SCOPE_OK', 'SCOPE_DENY_FORBIDDEN', 'SCOPE_DENY_UNAUTHORIZED'],
  )
})

test('scope: loading and matching leave their inputs untouched', (t) => {
  const decision = load(t, VALID)
  const before = JSON.stringify(decision)
  matchTarget(decision, 'admin.example.com')
  matchTarget(decision, 'api.example.com')
  assert.equal(JSON.stringify(decision), before)
})
