import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'
import { OracleError, evaluateOracle, evaluateOracleWithTimeout, runOracle } from '../lib/oracle.mjs'

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'sec-loop.mjs')
const POSITIVE = 'GET /notes/n1 as bob\nHTTP/1.1 200 OK\n{"owner":"alice","body":"secret"}\n'
const CONTROL = 'GET /notes/n1 as bob\nHTTP/1.1 403 Forbidden\n{"error":"forbidden"}\n'

const input = (overrides = {}) => ({
  positiveOutput: POSITIVE,
  controlOutput: CONTROL,
  successPatterns: ['"owner":"alice"'],
  baselinePatterns: ['^HTTP/1\\.1 403'],
  ...overrides,
})

const spec = (overrides = {}) => ({
  positive: { output_path: 'evidence/positive.txt', success_patterns: ['"owner":"alice"'] },
  negative_control: { output_path: 'evidence/control.txt', baseline_patterns: ['^HTTP/1\\.1 403'] },
  ...overrides,
})

// Nested quantifiers over a run that can never reach the end of the line: exponential backtracking.
const CATASTROPHIC = '(a+)+$'
const BACKTRACKING_INPUT = `${'a'.repeat(64)}!\n`
const SHORT_TIMEOUT_MS = 150

async function withWorkspace(run) {
  const base = mkdtempSync(join(tmpdir(), 'sec-loop-oracle-'))
  const root = join(base, 'workspace')
  mkdirSync(join(root, 'evidence'), { recursive: true })
  writeFileSync(join(root, 'evidence', 'positive.txt'), POSITIVE)
  writeFileSync(join(root, 'evidence', 'control.txt'), CONTROL)
  writeFileSync(join(base, 'outside.txt'), CONTROL)
  try {
    return await run(root, base)
  } finally {
    rmSync(base, { recursive: true, force: true })
  }
}

test('oracle: a success pattern in the positive run and only the baseline in the control is discriminating', () => {
  const patterns = input()
  const frozen = structuredClone(patterns)
  const result = evaluateOracle(patterns)
  assert.deepEqual(result, {
    verdict: 'discriminating',
    matched: { success: ['"owner":"alice"'], baseline: ['^HTTP/1\\.1 403'] },
    noiseMatches: [],
    reason: null,
  })
  assert.deepEqual(patterns, frozen)
})

test('oracle: a success pattern that also fires on the control is non-discriminating', () => {
  const result = evaluateOracle(input({ successPatterns: ['"owner":"alice"', '^GET /notes/n1'] }))
  assert.equal(result.verdict, 'non_discriminating')
  assert.equal(result.reason, 'noise_match')
  assert.deepEqual(result.noiseMatches, ['^GET /notes/n1'])
})

test('oracle: a positive run without any success pattern is inconclusive', () => {
  const result = evaluateOracle(input({ positiveOutput: 'HTTP/1.1 500 Internal Server Error\n' }))
  assert.equal(result.verdict, 'inconclusive')
  assert.equal(result.reason, 'positive_no_match')
})

test('oracle: a control without its baseline pattern is inconclusive, since it may never have run', () => {
  const result = evaluateOracle(input({ controlOutput: 'curl: (7) Failed to connect\n' }))
  assert.equal(result.verdict, 'inconclusive')
  assert.equal(result.reason, 'control_no_baseline')
})

test('oracle: an invalid regular expression is an error, never a substring match', () => {
  // The output contains the broken pattern literally, so a substring fallback would pass here.
  const broken = input({ positiveOutput: 'leaked (admin\n', successPatterns: ['leaked (admin'] })
  assert.throws(() => evaluateOracle(broken), (error) => error instanceof OracleError && /success_patterns\[0\]: invalid regular expression/.test(error.message))
})

test('oracle: a pattern that matches empty output is rejected, so a silent control cannot pass', () => {
  assert.throws(() => evaluateOracle(input({ controlOutput: '', baselinePatterns: ['.*'] })), /baseline_patterns\[0\]: matches empty output/)
  assert.throws(() => evaluateOracle(input({ baselinePatterns: [] })), /baseline_patterns: needs at least one pattern/)
})

test('oracle: the positive and the control must be two distinct files', async () => {
  await withWorkspace(async (root) => {
    const samePath = spec({ negative_control: { output_path: 'evidence/positive.txt', baseline_patterns: ['200 OK'] } })
    await assert.rejects(runOracle(root, samePath), /two distinct output files/)
    symlinkSync(join(root, 'evidence', 'positive.txt'), join(root, 'evidence', 'alias.txt'))
    const aliased = spec({ negative_control: { output_path: 'evidence/alias.txt', baseline_patterns: ['200 OK'] } })
    await assert.rejects(runOracle(root, aliased), /two distinct output files/)
  })
})

test('oracle: an output path that leaves the workspace is rejected', async () => {
  await withWorkspace(async (root, base) => {
    const escapes = ['../outside.txt', join(base, 'outside.txt'), 'evidence/missing.txt']
    for (const outputPath of escapes) {
      const outside = spec({ negative_control: { output_path: outputPath, baseline_patterns: ['403'] } })
      await assert.rejects(runOracle(root, outside), (error) => error instanceof OracleError && /negative_control\.output_path/.test(error.message))
    }
    symlinkSync(join(base, 'outside.txt'), join(root, 'evidence', 'link.txt'))
    const linked = spec({ negative_control: { output_path: 'evidence/link.txt', baseline_patterns: ['403'] } })
    await assert.rejects(runOracle(root, linked), /negative_control\.output_path/)
  })
})

test('oracle: a positive run that exited non-zero still counts when its output matches', async () => {
  await withWorkspace(async (root) => {
    writeFileSync(join(root, 'evidence', 'positive.txt'), `${POSITIVE}Traceback (most recent call last):\nexit status 1\n`)
    const failed = spec({ positive: { command: 'python3 poc.py', exit_code: 1, output_path: 'evidence/positive.txt', success_patterns: ['"owner":"alice"'] } })
    const result = await runOracle(root, failed)
    assert.equal(result.verdict, 'discriminating')
    assert.equal(result.positivePath, 'evidence/positive.txt')
  })
})

test('oracle: a pattern that backtracks without end is cut off and is an error, never a verdict', async () => {
  const stuck = input({ positiveOutput: BACKTRACKING_INPUT, successPatterns: ['"owner":"alice"', CATASTROPHIC] })
  await assert.rejects(
    evaluateOracleWithTimeout(stuck, { timeoutMs: SHORT_TIMEOUT_MS }),
    (error) => error instanceof OracleError && error.message === `pattern success_patterns[1] did not finish within ${SHORT_TIMEOUT_MS} ms (possible catastrophic backtracking)`,
  )
  await withWorkspace(async (root) => {
    writeFileSync(join(root, 'evidence', 'positive.txt'), BACKTRACKING_INPUT)
    const slow = spec({ positive: { output_path: 'evidence/positive.txt', success_patterns: [CATASTROPHIC] } })
    await assert.rejects(runOracle(root, slow, { timeoutMs: SHORT_TIMEOUT_MS }), (error) => error instanceof OracleError && /success_patterns\[0\] did not finish within/.test(error.message))
  })
})

test('oracle: the worker path gives the same verdicts and errors as the direct evaluation', async () => {
  const cases = [input(), input({ successPatterns: ['^GET /notes/n1'] }), input({ controlOutput: 'curl: (7) Failed to connect\n' })]
  for (const item of cases) assert.deepEqual(await evaluateOracleWithTimeout(item), evaluateOracle(item))
  await assert.rejects(evaluateOracleWithTimeout(input({ successPatterns: ['leaked (admin'] })), (error) => error instanceof OracleError && /invalid regular expression/.test(error.message))
  await assert.rejects(evaluateOracleWithTimeout(input({ baselinePatterns: ['.*'] })), (error) => error instanceof OracleError && /matches empty output/.test(error.message))
})

test('oracle: the command prints one JSON line and exits 0 only for a discriminating proof', async () => {
  await withWorkspace((root) => {
    const run = (name, oracle) => {
      writeFileSync(join(root, name), JSON.stringify({ finding_id: 'F-001', phases: { poc: { oracle } } }))
      return spawnSync(process.execPath, [CLI, 'oracle', name], { cwd: root, encoding: 'utf8' })
    }
    const good = run('good.json', spec())
    assert.equal(good.status, 0)
    assert.equal(JSON.parse(good.stdout).verdict, 'discriminating')
    assert.equal(good.stdout.trim().split('\n').length, 1)

    const noisy = run('noisy.json', spec({ positive: { output_path: 'evidence/positive.txt', success_patterns: ['^GET /notes/n1'] } }))
    assert.equal(noisy.status, 1)
    assert.deepEqual(JSON.parse(noisy.stdout).noise_matches, ['^GET /notes/n1'])

    const silent = run('silent.json', spec({ negative_control: { output_path: 'evidence/control.txt', baseline_patterns: ['404 Not Found'] } }))
    assert.equal(silent.status, 10)

    const broken = run('broken.json', spec({ positive: { output_path: 'evidence/positive.txt', success_patterns: ['owner (alice'] } }))
    assert.equal(broken.status, 64)
    assert.equal(broken.stdout, '')
    assert.match(broken.stderr, /invalid regular expression/)
  })
})
