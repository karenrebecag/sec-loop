import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkVerification } from '../lib/verification.mjs'

const SOURCE = `export function getNote(store, userId, noteId) {
  return store.get(noteId) ?? null
}
export function handler(req) {
  return getNote(store, req.session.userId, req.params.id)
}
`
const POSITIVE = 'GET /notes/n1 as bob\nHTTP/1.1 200 OK\n{"owner":"alice","body":"secret"}\n'
const CONTROL = 'GET /notes/n1 as bob\nHTTP/1.1 403 Forbidden\n{"error":"forbidden"}\n'
const oracle = (successPatterns = ['"owner":"alice"']) => ({
  positive: { output_path: 'evidence/positive.txt', success_patterns: successPatterns },
  negative_control: { output_path: 'evidence/control.txt', baseline_patterns: ['^HTTP/1\\.1 403'] },
})
const NEEDS_ORACLE = 'phases.poc.oracle: TRUE_POSITIVE needs a discriminating oracle'
const WAY_OUT = '; if the proof cannot be made discriminating, set gates.poc_validation.pass to "blocked" and the verdict to UNVERIFIED, not FALSE_POSITIVE'
const at = (line, quote) => ({ file: 'notes.mjs', line, quote })
const gate = (pass, extra = {}) => ({ pass, evidence: 'see the data flow phase', ...extra })

function record(overrides = {}) {
  return {
    finding_id: 'F-001',
    route: 'standard',
    claim: {
      statement: 'getNote returns a note without comparing its owner to the caller',
      root_cause: 'no owner check before the read',
      trigger: 'GET /notes/:id with another user\'s id',
      impact: 'any signed-in user reads any note',
      threat_model: 'authenticated user, no special privilege',
      bug_class: 'logic',
    },
    phases: {
      data_flow: {
        source: { trust: 'untrusted', at: at(5, 'req.params.id') },
        sink: { at: at(2, 'return store.get(noteId) ?? null') },
        validation_points: [],
        environment: [],
        api_contracts: 'Map.get returns the stored value for any key',
        cross_references: 'no other caller adds a check',
        conclusion: 'the id reaches the read unchecked',
      },
      exploitability: {
        attacker_control: { level: 'full', evidence: 'the id is a path parameter' },
        bounds: { applicable: false, reason: 'not a bounds issue' },
        race: { applicable: false, reason: 'single synchronous read' },
        adversarial: 'no other path validates ownership',
        conclusion: 'exploitable by any signed-in user',
      },
      impact: { real_impact: 'information disclosure of other users\' notes', control: 'primary' },
      poc: {
        pseudocode: 'as bob: GET /notes/n1 where n1 belongs to alice -> 200 with the note',
        executable: { skipped: 'covered by the unit test' },
        unit_test: { path: 'test/idor.test.mjs' },
        negative: 'as alice the same request is the legitimate case',
        verification: 'the unit test fails on the current code',
        oracle: oracle(),
      },
      devils_advocate: Array.from({ length: 7 }, (_, index) => ({ question: index + 1, answer: 'checked against the code' })),
    },
    gates: {
      process: gate(true), reachability: gate(true), real_impact: gate(true),
      poc_validation: gate(true), math_bounds: gate('n/a'), environment: gate(true),
    },
    verdict: 'TRUE_POSITIVE',
    ...overrides,
  }
}

async function withRepo(run) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-verification-'))
  writeFileSync(join(root, 'notes.mjs'), SOURCE)
  mkdirSync(join(root, 'evidence'))
  writeFileSync(join(root, 'evidence', 'positive.txt'), POSITIVE)
  writeFileSync(join(root, 'evidence', 'control.txt'), CONTROL)
  try {
    return await run(root)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

test('verification: a complete record whose citations match the code is accepted', async () => {
  await withRepo(async (root) => assert.deepEqual(await checkVerification(root, record()), []))
})

test('verification: a citation whose quote is not on that line is rejected', async () => {
  await withRepo(async (root) => {
    const wrong = record()
    wrong.phases.data_flow.sink.at = at(2, 'if (note.ownerId !== userId) return null')
    assert.match((await checkVerification(root, wrong)).join('\n'), /notes\.mjs:2 does not contain the quoted text/)
  })
})

test('verification: a verdict that does not follow from the gates is rejected', async () => {
  await withRepo(async (root) => {
    const gates = { ...record().gates, real_impact: gate(false, { at: at(2, 'store.get(noteId)') }) }
    assert.match((await checkVerification(root, record({ gates }))).join('\n'), /verdict is TRUE_POSITIVE but the gates give FALSE_POSITIVE/)
  })
})

test('verification: a finding cannot be dismissed by a gate that points at no code', async () => {
  await withRepo(async (root) => {
    const gates = { ...record().gates, environment: gate(false) }
    const problems = await checkVerification(root, record({ gates, verdict: 'FALSE_POSITIVE' }))
    assert.deepEqual(problems, ['gates.environment.at: needs a citation with file, line and quote'])
  })
})

test('verification: gates that contradict the recorded phases are rejected', async () => {
  await withRepo(async (root) => {
    const contradictory = record()
    contradictory.phases.exploitability.attacker_control = { level: 'none', evidence: 'the id comes from the session' }
    contradictory.phases.data_flow.environment = [{ protection: 'row level security', effect: 'prevents' }]
    const problems = (await checkVerification(root, contradictory)).join('\n')
    assert.match(problems, /reachability passes but attacker_control.level is none/)
    assert.match(problems, /environment passes but a protection is recorded as preventing/)
  })
})

test('verification: a deep route with unanswered devil\'s-advocate questions is incomplete', async () => {
  await withRepo(async (root) => {
    assert.deepEqual(await checkVerification(root, record({ route: 'deep' })), ['phases.devils_advocate: questions 8, 9, 10, 11, 12, 13 are not answered'])
  })
})

test('verification: a part that does not apply must say why instead of being left out', async () => {
  await withRepo(async (root) => {
    const silent = record()
    silent.phases.exploitability.race = { applicable: false }
    delete silent.phases.poc.executable
    const problems = (await checkVerification(root, silent)).join('\n')
    assert.match(problems, /race: needs the reason it does not apply/)
    assert.match(problems, /poc.executable: needs path, or skipped with the reason/)
  })
})

const withOracle = (value) => {
  const changed = record()
  return { ...changed, phases: { ...changed.phases, poc: { ...changed.phases.poc, oracle: value } } }
}

test('verification: a TRUE_POSITIVE without an oracle is rejected', async () => {
  await withRepo(async (root) => {
    assert.deepEqual(await checkVerification(root, withOracle(undefined)), [`${NEEDS_ORACLE}: no oracle is recorded${WAY_OUT}`])
  })
})

test('verification: a TRUE_POSITIVE whose oracle does not discriminate is rejected', async () => {
  await withRepo(async (root) => {
    assert.deepEqual(await checkVerification(root, withOracle(oracle(['^GET /notes/n1']))), [`${NEEDS_ORACLE}: the oracle is non_discriminating (noise_match)${WAY_OUT}`])
    assert.deepEqual(await checkVerification(root, withOracle(oracle(['404 Not Found']))), [`${NEEDS_ORACLE}: the oracle is inconclusive (positive_no_match)${WAY_OUT}`])
    assert.deepEqual(await checkVerification(root, withOracle(oracle(['owner (alice']))).then((problems) => problems.length), 1)
  })
})

test('verification: a TRUE_POSITIVE whose oracle pattern never finishes is rejected', async () => {
  await withRepo(async (root) => {
    writeFileSync(join(root, 'evidence', 'positive.txt'), `${'a'.repeat(64)}!\n`)
    const problems = await checkVerification(root, withOracle(oracle(['(a+)+$'])), { oracleTimeoutMs: 150 })
    assert.deepEqual(problems, [`${NEEDS_ORACLE}: pattern success_patterns[0] did not finish within 150 ms (possible catastrophic backtracking)${WAY_OUT}`])
  })
})

test('verification: a FALSE_POSITIVE needs no oracle', async () => {
  await withRepo(async (root) => {
    const gates = { ...record().gates, environment: gate(false, { at: at(2, 'store.get(noteId)') }) }
    assert.deepEqual(await checkVerification(root, { ...withOracle(undefined), gates, verdict: 'FALSE_POSITIVE' }), [])
  })
})

const blockedGates = () => ({ ...record().gates, poc_validation: gate('blocked', { evidence: 'the staging host refused the connection' }) })
const UNSETTLED = { constraint: 'the staging host was unreachable, so the proof never ran', next: 'run the proof as bob and as alice against a reachable instance and compare the two outputs' }

test('verification: a blocked check that claims FALSE_POSITIVE is rejected as UNVERIFIED', async () => {
  await withRepo(async (root) => {
    const problems = await checkVerification(root, record({ gates: blockedGates(), verdict: 'FALSE_POSITIVE' }))
    assert.deepEqual(problems, ['verdict is FALSE_POSITIVE but should be UNVERIFIED: no gate refutes the finding with a cited line, and these were not settled: poc_validation'])
  })
})

test('verification: missing evidence alone does not refute a finding', async () => {
  await withRepo(async (root) => {
    const gates = { ...record().gates, process: gate(false) }
    assert.match((await checkVerification(root, record({ gates, verdict: 'FALSE_POSITIVE' }))).join('\n'), /should be UNVERIFIED: .*not settled: process/)
  })
})

test('verification: a blocked check cannot be claimed as TRUE_POSITIVE', async () => {
  await withRepo(async (root) => {
    assert.match((await checkVerification(root, record({ gates: blockedGates() }))).join('\n'), /verdict is TRUE_POSITIVE but should be UNVERIFIED/)
  })
})

test('verification: an UNVERIFIED record that says what blocked it and what settles it is accepted', async () => {
  await withRepo(async (root) => {
    assert.deepEqual(await checkVerification(root, { ...withOracle(undefined), gates: blockedGates(), verdict: 'UNVERIFIED', ...UNSETTLED }), [])
  })
})

test('verification: an UNVERIFIED record without constraint and next is rejected', async () => {
  await withRepo(async (root) => {
    const bare = record({ gates: blockedGates(), verdict: 'UNVERIFIED' })
    assert.deepEqual(await checkVerification(root, bare), ['verdict UNVERIFIED: needs constraint (what blocked the check) and next (the discriminating test that would settle it); missing: constraint, next'])
    assert.match((await checkVerification(root, { ...bare, constraint: UNSETTLED.constraint })).join('\n'), /missing: next$/)
  })
})

test('verification: UNVERIFIED is not a way around gates that all pass', async () => {
  await withRepo(async (root) => {
    assert.match((await checkVerification(root, record({ verdict: 'UNVERIFIED', ...UNSETTLED }))).join('\n'), /verdict is UNVERIFIED but the gates give TRUE_POSITIVE/)
  })
})

test('verification: one cited refutation decides FALSE_POSITIVE even with another gate blocked', async () => {
  await withRepo(async (root) => {
    const gates = { ...blockedGates(), environment: gate(false, { at: at(2, 'store.get(noteId)') }) }
    assert.deepEqual(await checkVerification(root, record({ gates, verdict: 'FALSE_POSITIVE' })), [])
    assert.match((await checkVerification(root, record({ gates, verdict: 'UNVERIFIED', ...UNSETTLED }))).join('\n'), /verdict is UNVERIFIED but the gates give FALSE_POSITIVE \(refuted by: environment\)/)
  })
})
