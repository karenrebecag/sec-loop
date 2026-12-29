import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { assessChecks, exitCodeFor } from '../lib/assess.mjs'
import { markerPresent } from '../lib/execute.mjs'
import { PlanError, parseFixtureEnv, resolveForwardedEnv, validatePlan } from '../lib/plan.mjs'
import { runPlan, scaffoldPlan } from '../lib/validate.mjs'

const VULNERABLE = 'export const getNote = (store, user, id) => store.get(id) ?? null\n'
const FIXED = 'export const getNote = (store, user, id) => { const n = store.get(id); return n && n.owner === user ? n : null }\n'
const HELPER_HEAD = `import { pathToFileURL } from 'node:url'
const lib = await import(pathToFileURL(process.env.SEC_LOOP_CHECKOUT + '/lib.mjs').href)
const store = new Map([['n1', { owner: 'alice', text: 'private' }]])
`
const HELPERS = {
  'control.mjs': 'process.exit(0)\n',
  'exploit.mjs': `${HELPER_HEAD}const leaked = lib.getNote(store, 'bob', 'n1')\nconsole.log(process.env.SEC_LOOP_REACHED_MARKER)\nprocess.exit(leaked === null ? 0 : 1)\n`,
  'variant.mjs': `${HELPER_HEAD}const leaked = lib.getNote(store, '', 'n1')\nconsole.log(process.env.SEC_LOOP_REACHED_MARKER)\nprocess.exit(leaked === null ? 0 : 1)\n`,
  'behavior.mjs': `${HELPER_HEAD}console.log(JSON.stringify(lib.getNote(store, 'alice', 'n1')))\n`,
  'owner.mjs': `${HELPER_HEAD}process.exit(lib.getNote(store, 'alice', 'n1') ? 0 : 1)\n`,
  'missing.mjs': `${HELPER_HEAD}process.exit(lib.getNote(store, 'alice', 'nope') === null ? 0 : 1)\n`,
}
const check = (id, kind, helper, extra = {}) => ({ id, kind, rationale: 'test', covers: ['lib.mjs'], argv: [process.execPath, `{plan_dir}/${helper}`], timeout_seconds: 60, ...extra })
const FULL = [
  check('a-control', 'control', 'control.mjs'),
  check('b-exploit', 'exploit', 'exploit.mjs'),
  check('c-variant', 'variant', 'variant.mjs'),
  check('d-behavior', 'behavior', 'behavior.mjs', { compare_stream: 'stdout' }),
  check('e-regression', 'regression', 'owner.mjs'),
  check('f-security', 'security', 'missing.mjs'),
  check('g-suite', 'suite', 'owner.mjs'),
]

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

// A repository whose only commit is vulnerable, with `fix` left uncommitted in the tree.
function project(fix = FIXED, helpers = HELPERS) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-validate-'))
  git(root, 'init', '-q', '-b', 'main')
  git(root, 'config', 'user.email', 'test@example.invalid')
  git(root, 'config', 'user.name', 'test')
  writeFileSync(join(root, 'lib.mjs'), VULNERABLE)
  git(root, 'add', '-A')
  git(root, 'commit', '-q', '-m', 'vulnerable')
  writeFileSync(join(root, 'lib.mjs'), fix)
  const { planPath, plan } = scaffoldPlan({ root, caseId: 'F-001', summary: 'getNote returns any note', base: 'HEAD' })
  for (const [name, source] of Object.entries(helpers)) writeFileSync(join(root, '.sec-loop', 'plans', 'F-001', name), source)
  return { root, planPath, plan }
}

function writeChecks(planPath, plan, checks) {
  writeFileSync(planPath, JSON.stringify({ ...plan, checks }))
}

async function validate(checks, options = {}) {
  const { root, planPath, plan } = project(options.fix, options.helpers)
  try {
    writeChecks(planPath, plan, checks)
    return await runPlan({ root, planPath })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('validate: a fix whose seven kinds of check all hold is complete, with no findings', async () => {
  const { exitCode, result } = await validate(FULL)
  assert.deepEqual(result.assessment, { status: 'complete', findings: [], gaps: [], human_review_required: true })
  assert.equal(exitCode, 0)
})

test('validate: an exploit check that crashes before its assertion on the baseline is a gap, not a reproduction', async () => {
  const helpers = { ...HELPERS, 'exploit.mjs': `import { renamedLater } from 'node:fs'\n${HELPERS['exploit.mjs']}` }
  const { exitCode, result } = await validate(FULL, { helpers })
  assert.equal(exitCode, 10)
  assert.ok(result.assessment.gaps.some((gap) => gap.check_id === 'b-exploit' && gap.reason.includes('marker_missing')))
})

test('validate: a fix that leaves a variant open is reported as a finding', async () => {
  const partial = 'export const getNote = (store, user, id) => { const n = store.get(id); return n && (n.owner === user || user === "") ? n : null }\n'
  const { exitCode, result } = await validate(FULL, { fix: partial })
  assert.equal(exitCode, 1)
  assert.deepEqual(result.assessment.findings.map((finding) => finding.check_id), ['c-variant'])
})

test('validate: a fix that changes what the legitimate caller gets is reported as a finding', async () => {
  const overreach = 'export const getNote = () => null\n'
  const { result } = await validate(FULL, { fix: overreach })
  const kinds = result.assessment.findings.map((finding) => finding.kind)
  assert.ok(kinds.includes('behavior') && kinds.includes('regression') && kinds.includes('suite'))
})

test('validate: a check that outlives its time limit is a gap', async () => {
  const helpers = { ...HELPERS, 'owner.mjs': 'setInterval(() => {}, 1000)\n' }
  const checks = FULL.map((item) => (item.id === 'e-regression' ? { ...item, timeout_seconds: 1 } : item))
  const { result } = await validate(checks, { helpers })
  assert.ok(result.assessment.gaps.some((gap) => gap.check_id === 'e-regression' && gap.reason.includes('timeout')))
})

test('validate: a plan whose patch changed after it was pinned does not run', async () => {
  const { root, planPath, plan } = project()
  try {
    writeChecks(planPath, plan, FULL)
    writeFileSync(join(root, '.sec-loop', 'plans', 'F-001', 'patch.diff'), 'tampered\n')
    await assert.rejects(runPlan({ root, planPath }), PlanError)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('scaffold: the patch includes untracked files and leaves the index alone', () => {
  const { root, plan } = project()
  try {
    mkdirSync(join(root, 'test'))
    writeFileSync(join(root, 'test', 'new.test.mjs'), '// new\n')
    const again = scaffoldPlan({ root, caseId: 'F-001', refresh: true })
    assert.deepEqual(again.plan.changed_files, ['lib.mjs', 'test/new.test.mjs'])
    assert.notEqual(again.plan.expected_patch_sha256, plan.expected_patch_sha256)
    assert.equal(git(root, 'diff', '--cached', '--name-only'), '')
    assert.match(readFileSync(join(root, '.sec-loop', 'plans', 'F-001', 'patch.diff'), 'utf8'), /new\.test\.mjs/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

const PLAN = {
  schema_version: '1.0', case_id: 'F-1', evidence_level: 'runtime', finding: { id: 'F-1', summary: 's' }, base_ref: 'main',
  expected_base_commit: 'a'.repeat(40), patch_file: 'patch.diff', expected_patch_sha256: 'b'.repeat(64), changed_files: ['lib.mjs'], checks: [],
}

test('plan: a shell command string is refused', () => {
  const shell = { ...check('x', 'control', 'c.mjs'), argv: ['bash', '-lc', 'node test.mjs'] }
  assert.throws(() => validatePlan({ ...PLAN, checks: [shell] }), /shell command string/)
})

test('plan: an exploit check may not know which revision it runs on', () => {
  const aware = { ...check('x', 'exploit', 'e.mjs'), env: { WHICH: '{side}' } }
  assert.throws(() => validatePlan({ ...PLAN, checks: [aware] }), /may not reference the revision/)
})

test('plan: a variable that reads as a credential is not forwarded into checks', () => {
  assert.throws(() => resolveForwardedEnv(['GITHUB_TOKEN'], { GITHUB_TOKEN: 'x' }), /reads as a credential/)
  assert.throws(() => resolveForwardedEnv(['NODE_OPTIONS'], { NODE_OPTIONS: 'x' }), /changes which code runs/)
  assert.deepEqual(resolveForwardedEnv(['CI'], { CI: '1' }), { CI: '1' })
})

test('execute: the marker counts only as a whole line of stdout', () => {
  assert.ok(markerPresent(Buffer.from('setup\n  SEC_LOOP_REACHED  \nassert\n')))
  assert.ok(!markerPresent(Buffer.from('console.log("SEC_LOOP_REACHED")\n')))
})

const run = (matched, extra = {}) => ({ status: 'completed', matched, marker: null, ...extra })
const both = (base, patched) => ({ base: run(base), patched: run(patched) })
const KINDS_OK = ['exploit', 'variant'].map((kind) => ({ id: kind, kind, runs: { base: run(true, { marker: true }), patched: run(true, { marker: true }) } }))
  .concat(['regression', 'security'].map((kind) => ({ id: kind, kind, runs: both(true, true) })))
  .concat([{ id: 'behavior', kind: 'behavior', runs: both(true, true), comparison: { matched: true } }])

test('assess: a suite that fails on both revisions is a gap, because the patch cannot be blamed', () => {
  const checks = [...KINDS_OK, { id: 'control', kind: 'control', runs: both(true, true) }, { id: 'suite', kind: 'suite', runs: both(false, false) }]
  const assessment = assessChecks(checks)
  assert.deepEqual(assessment.findings, [])
  assert.match(assessment.gaps[0].reason, /also fails on baseline/)
  assert.equal(exitCodeFor(assessment), 10)
})

test('assess: with a failed harness control, failures are withheld instead of blamed on the patch', () => {
  const checks = [
    ...KINDS_OK.filter((item) => item.kind !== 'regression'),
    { id: 'control', kind: 'control', runs: both(true, false) },
    { id: 'regression', kind: 'regression', runs: both(true, false) },
    { id: 'suite', kind: 'suite', runs: { patched: run(true) } },
  ]
  const assessment = assessChecks(checks)
  assert.deepEqual(assessment.findings, [])
  assert.ok(assessment.gaps.some((gap) => gap.check_id === 'regression' && gap.reason.includes('harness controls')))
})

// Assembled at run time: a literal here would be a secret-shaped line in a tracked file, which the repository's own scan refuses.
const SECRET = ['s3cret', 'fixture', 'value'].join('-')
const filesUnder = (dir) => readdirSync(dir, { withFileTypes: true, recursive: true }).filter((entry) => entry.isFile()).map((entry) => join(entry.parentPath, entry.name))

function fixturePlan(setupSource, torn) {
  // By length, not by value: the helper is archived as evidence and must not carry the secret itself.
  const needsToken = `if ((process.env.FIXTURE_TOKEN ?? '').length !== ${SECRET.length}) process.exit(3)\n`
  const helpers = {
    ...HELPERS,
    'exploit.mjs': HELPERS['exploit.mjs'].replace('const leaked', `${needsToken}const leaked`),
    'setup.mjs': setupSource,
    'teardown.mjs': `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(torn)}, process.env.FIXTURE_TOKEN + '\\n')\n`,
  }
  const fixture = { setup: [process.execPath, '{plan_dir}/setup.mjs'], teardown: [process.execPath, '{plan_dir}/teardown.mjs'], timeout_seconds: 60 }
  return { helpers, fixture }
}

test('RB-fixture: a check gets what the setup prints, per run, and the values never reach the evidence', async () => {
  const torn = join(mkdtempSync(join(tmpdir(), 'sec-loop-torn-')), 'log')
  const { helpers, fixture } = fixturePlan(`console.log('FIXTURE_TOKEN=' + ${JSON.stringify(SECRET.split('-'))}.join('-'))\n`, torn)
  const { root, planPath, plan } = project(FIXED, helpers)
  try {
    writeFileSync(planPath, JSON.stringify({ ...plan, fixture, checks: FULL.map((c) => (c.id === 'b-exploit' ? { ...c, fixture: true } : c)) }))
    const { exitCode, output, result } = await runPlan({ root, planPath })
    assert.equal(exitCode, 0)
    const exploit = result.checks.find((c) => c.id === 'b-exploit')
    assert.deepEqual(exploit.runs.base.fixture_env, ['FIXTURE_TOKEN'])
    assert.match(exploit.runs.base.fixture_setup_sha256, /^[0-9a-f]{64}$/)
    assert.equal(exploit.runs.base.marker, true)
    assert.equal(result.checks.find((c) => c.id === 'a-control').runs.base.fixture_env, undefined)
    // One setup and one teardown per revision, and teardown received what setup handed over.
    assert.deepEqual(readFileSync(torn, 'utf8').trim().split('\n'), [SECRET, SECRET])
    const leaks = filesUnder(output).filter((file) => readFileSync(file).includes(SECRET))
    assert.deepEqual(leaks, [])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('RB-fixture: a setup that fails is a gap, and its output is not kept', async () => {
  const torn = join(mkdtempSync(join(tmpdir(), 'sec-loop-torn-')), 'log')
  const { helpers, fixture } = fixturePlan(`console.error(${JSON.stringify(SECRET.split('-'))}.join('-'))\nprocess.exit(2)\n`, torn)
  const { root, planPath, plan } = project(FIXED, helpers)
  try {
    writeFileSync(planPath, JSON.stringify({ ...plan, fixture, checks: FULL.map((c) => (c.id === 'b-exploit' ? { ...c, fixture: true } : c)) }))
    const { exitCode, output, result } = await runPlan({ root, planPath })
    assert.equal(exitCode, 10)
    assert.match(result.assessment.gaps.map((g) => g.reason).join(' '), /fixture setup failed/)
    assert.deepEqual(filesUnder(output).filter((file) => readFileSync(file).includes(SECRET)), [])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('RB-fixture: the plan refuses a check that asks for a fixture nobody defined, and a setup that knows its revision', () => {
  const { root, plan } = project()
  try {
    assert.throws(() => validatePlan({ ...plan, checks: [{ ...FULL[0], fixture: true }] }), /defines none/)
    assert.throws(() => validatePlan({ ...plan, fixture: { setup: ['sh', '-c', 'echo A=1'] }, checks: [] }), /shell command string/)
    assert.throws(() => validatePlan({ ...plan, fixture: { setup: ['node', 'x.mjs', '{side}'] }, checks: [] }), /revision it runs on/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('RB-fixture: what a setup prints may not take over the runner or change which code runs', () => {
  const url = ['postgres:/', 'u:p@h', 'db?a=b'].join('/')
  assert.deepEqual(parseFixtureEnv(Buffer.from(`DATABASE_URL=${url}\n\nX=\n`)), { DATABASE_URL: url, X: '' })
  assert.throws(() => parseFixtureEnv(Buffer.from('SEC_LOOP_SIDE=base\n')), /reserves/)
  assert.throws(() => parseFixtureEnv(Buffer.from('NODE_OPTIONS=--require ./x\n')), /changes which code runs/)
  assert.throws(() => parseFixtureEnv(Buffer.from('creating database...\n')), /not NAME=value/)
})

test('scaffold: a project that ignores the state directory can still be planned', () => {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-validate-'))
  try {
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'config', 'user.email', 'test@example.invalid')
    git(root, 'config', 'user.name', 'test')
    writeFileSync(join(root, 'lib.mjs'), VULNERABLE)
    writeFileSync(join(root, '.gitignore'), '.sec-loop/\n')
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'vulnerable')
    mkdirSync(join(root, '.sec-loop'), { recursive: true })
    writeFileSync(join(root, '.sec-loop', 'note'), 'state\n')
    writeFileSync(join(root, 'lib.mjs'), FIXED)
    const { plan } = scaffoldPlan({ root, caseId: 'F-001', summary: 'getNote returns any note', base: 'HEAD' })
    assert.deepEqual(plan.changed_files, ['lib.mjs'])
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
