import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runAblation, splitPatch } from '../lib/ablate.mjs'
import { lintTest } from '../lib/testlint.mjs'
import { scaffoldPlan } from '../lib/validate.mjs'

const BASE = {
  'lib.mjs': 'export const getNote = (store, user, id) => store.get(id) ?? null\n',
  'audit.mjs': 'export const audit = () => {}\n',
}
const FIX = {
  'lib.mjs': 'export const getNote = (store, user, id) => { const n = store.get(id); return n && n.owner === user ? n : null }\n',
  'audit.mjs': 'export const audit = (event) => { console.error(event) }\n',
}
const HEAD = `import { pathToFileURL } from 'node:url'
const lib = await import(pathToFileURL(process.env.SEC_LOOP_CHECKOUT + '/lib.mjs').href)
const store = new Map([['n1', { owner: 'alice', text: 'private' }]])
`
const THROUGH_THE_FIX = `${HEAD}const leaked = lib.getNote(store, 'bob', 'n1')\nconsole.log(process.env.SEC_LOOP_REACHED_MARKER)\nprocess.exit(leaked === null ? 0 : 1)\n`
// Asserts on a copy of the rule written inside the test, so it is green whatever the code does.
const BESIDE_THE_FIX = `${HEAD}const owns = (n, user) => n.owner === user\nconsole.log(process.env.SEC_LOOP_REACHED_MARKER)\nprocess.exit(owns(store.get('n1'), 'bob') ? 1 : 0)\n`
// Calls only what the fix added, so it cannot even start on a tree without that part.
const VIA_ADDED_CODE = `${HEAD}const { audit } = await import(pathToFileURL(process.env.SEC_LOOP_CHECKOUT + '/audit.mjs').href)
if (audit.length !== 1) throw new Error('audit takes no event here')
console.log(process.env.SEC_LOOP_REACHED_MARKER)
process.exit(0)
`

const git = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()

async function ablate(exploit) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-ablate-'))
  try {
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'config', 'user.email', 'test@example.invalid')
    git(root, 'config', 'user.name', 'test')
    for (const [name, source] of Object.entries(BASE)) writeFileSync(join(root, name), source)
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '-m', 'vulnerable')
    for (const [name, source] of Object.entries(FIX)) writeFileSync(join(root, name), source)
    const { planPath, plan } = scaffoldPlan({ root, caseId: 'F-001', summary: 'getNote returns any note', base: 'HEAD' })
    writeFileSync(join(root, '.sec-loop', 'plans', 'F-001', 'exploit.mjs'), exploit)
    const checks = [{ id: 'exploit', kind: 'exploit', rationale: 'test', covers: ['lib.mjs'], argv: [process.execPath, '{plan_dir}/exploit.mjs'], timeout_seconds: 60 }]
    writeFileSync(planPath, JSON.stringify({ ...plan, checks }))
    const before = git(root, 'status', '--porcelain')
    const outcome = await runAblation({ root, planPath })
    assert.equal(git(root, 'status', '--porcelain'), before)
    return outcome
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('ablate: a check that turns red when the fixed line is taken out is anchored to the fix', async () => {
  const { exitCode, result } = await ablate(THROUGH_THE_FIX)
  assert.equal(result.checks[0].verdict, 'anchored')
  assert.equal(exitCode, 0)
})

test('ablate: a part of the fix that no check notices missing is listed as unobserved', async () => {
  const { result } = await ablate(THROUGH_THE_FIX)
  const unobserved = result.unobserved_units.map((id) => result.units.find((unit) => unit.id === id).file)
  assert.deepEqual(unobserved, ['audit.mjs'])
})

test('ablate: a check that stays green with any part of the fix removed is unanchored', async () => {
  const { exitCode, result } = await ablate(BESIDE_THE_FIX)
  assert.equal(result.checks[0].verdict, 'unanchored')
  assert.equal(exitCode, 1)
})

test('ablate: a check that never reaches its assertion on the patch is inconclusive, not anchored', async () => {
  const { exitCode, result } = await ablate(`import { renamedLater } from 'node:fs'\n${THROUGH_THE_FIX}`)
  assert.equal(result.checks[0].verdict, 'inconclusive')
  assert.equal(exitCode, 10)
})

test('ablate: a check that only runs through code the fix added cannot show it exercises the old entry point', async () => {
  const { result } = await ablate(VIA_ADDED_CODE)
  const auditUnit = result.units.find((unit) => unit.file === 'audit.mjs').id
  assert.equal(result.checks[0].units[auditUnit], 'broken')
  assert.equal(result.checks[0].verdict, 'inconclusive')
})

test('splitPatch: each hunk is a unit, and a new file is one unit whatever its size', () => {
  const patch = [
    'diff --git a/a.js b/a.js', 'index 1111111..2222222 100644', '--- a/a.js', '+++ b/a.js',
    '@@ -1,1 +1,1 @@', '-one', '+ONE', '@@ -9,1 +9,1 @@', '-nine', '+NINE',
    'diff --git a/new.js b/new.js', 'new file mode 100644', 'index 0000000..3333333', '--- /dev/null', '+++ b/new.js', '@@ -0,0 +1,2 @@', '+x', '+y', '',
  ].join('\n')
  const units = splitPatch(Buffer.from(patch))
  assert.deepEqual(units.map((unit) => [unit.paths.join(), unit.hunk]), [['a.js', '@@ -1,1 +1,1 @@'], ['a.js', '@@ -9,1 +9,1 @@'], ['new.js', null]])
  assert.ok(units[1].patch.toString().startsWith('diff --git a/a.js b/a.js\n'))
})

test('lint: a test that mocks the file the patch changes, drops an error or asserts a constant is flagged', () => {
  const source = [
    "vi.mock('../quoteServer')",
    'try { await send() } catch {}',
    'expect(true).toBe(true)',
    "it.skip('later', () => {})",
  ].join('\n')
  const rules = lintTest('x.test.ts', source, ['src/quoteServer.ts']).map((warning) => `${warning.line}:${warning.rule}`)
  assert.deepEqual(rules, ['1:mocks-changed-code', '2:swallowed-error', '3:tautology', '4:skipped'])
})

test('lint: a test that mocks only code the patch leaves alone and asserts an outcome has no warnings', () => {
  const source = "vi.mock('resend')\nconst res = await POST(req)\nexpect(res.status).toBe(403)\n"
  assert.deepEqual(lintTest('x.test.ts', source, ['src/quoteServer.ts']), [])
})
