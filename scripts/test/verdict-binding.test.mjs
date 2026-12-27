import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { ABSENT, BindingError, computeBinding, sealBinding, verdictBindingDecision } from '../lib/verification.mjs'

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'sec-loop.mjs')
const SOURCE = `export function getNote(store, userId, noteId) {
  return store.get(noteId) ?? null
}
export function handler(req) {
  return getNote(store, req.session.userId, req.params.id)
}
`
const ROUTER = 'router.get("/notes/:id", handler)\n'
const FINDING = '# F-001\ngetNote returns a note without comparing its owner to the caller.\n'
const FINDING_FILE = '.sec-loop/findings/F-001.md'
const RECORD_FILE = '.sec-loop/verifications/F-001.json'
const at = (line, quote, file = 'notes.mjs') => ({ file, line, quote })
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
        source: { trust: 'untrusted', at: at(1, 'router.get("/notes/:id", handler)', 'router.mjs') },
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
        oracle: {
          positive: { output_path: 'evidence/positive.txt', success_patterns: ['"owner":"alice"'] },
          negative_control: { output_path: 'evidence/control.txt', baseline_patterns: ['^HTTP/1\\.1 403'] },
        },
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
  const base = mkdtempSync(join(tmpdir(), 'sec-loop-binding-'))
  const root = join(base, 'repo')
  for (const dir of ['evidence', '.sec-loop/findings', '.sec-loop/verifications']) mkdirSync(join(root, dir), { recursive: true })
  writeFileSync(join(root, 'notes.mjs'), SOURCE)
  writeFileSync(join(root, 'router.mjs'), ROUTER)
  writeFileSync(join(root, FINDING_FILE), FINDING)
  writeFileSync(join(root, 'evidence', 'positive.txt'), 'GET /notes/n1 as bob\nHTTP/1.1 200 OK\n{"owner":"alice","body":"secret"}\n')
  writeFileSync(join(root, 'evidence', 'control.txt'), 'GET /notes/n1 as bob\nHTTP/1.1 403 Forbidden\n{"error":"forbidden"}\n')
  try {
    return await run(root, base)
  } finally {
    rmSync(base, { recursive: true, force: true })
  }
}

const sealed = (root, base = record()) => sealBinding(base, computeBinding(root, base))
const cli = (root, ...args) => spawnSync(process.execPath, [CLI, ...args], { cwd: root, encoding: 'utf8' })
const writeRecord = (root, value) => writeFileSync(join(root, RECORD_FILE), JSON.stringify(value))
const readRecord = (root) => JSON.parse(readFileSync(join(root, RECORD_FILE), 'utf8'))

test('binding: the same record gives the same hashes, whatever the order of its citations and keys', async () => {
  await withRepo(async (root) => {
    const first = computeBinding(root, record())
    assert.deepEqual(computeBinding(root, record()), first)
    assert.deepEqual(first.sources.map((source) => source.file), ['notes.mjs', 'router.mjs'])
    assert.match(first.finding, /^[0-9a-f]{64}$/)

    const swapped = record()
    swapped.phases.data_flow.source.at = at(2, 'return store.get(noteId) ?? null')
    swapped.phases.data_flow.sink.at = at(1, 'router.get("/notes/:id", handler)', './router.mjs')
    swapped.phases.data_flow.validation_points = [{ condition: 'none', result: 'fails', at: at(5, 'req.params.id') }]
    assert.deepEqual(computeBinding(root, swapped).sources, first.sources)

    const reordered = record()
    const rekeyed = { ...reordered, claim: Object.fromEntries(Object.entries(reordered.claim).reverse()), gates: Object.fromEntries(Object.entries(reordered.gates).reverse()) }
    assert.equal(computeBinding(root, rekeyed).verdict_digest, first.verdict_digest)
  })
})

test('binding: an untouched sealed record is SEALED, and the compare ignores case and padding', async () => {
  await withRepo(async (root) => {
    const untouched = sealed(root)
    assert.deepEqual(verdictBindingDecision(root, untouched), { ok: true, code: 'SEALED', reason: '' })
    const shouted = { ...untouched, binding: { ...untouched.binding, finding: ` ${untouched.binding.finding.toUpperCase()}\n` } }
    assert.equal(verdictBindingDecision(root, shouted).code, 'SEALED')
  })
})

test('binding: a byte changed in a cited file makes the seal STALE and names the file', async () => {
  await withRepo(async (root) => {
    const before = sealed(root)
    appendFileSync(join(root, 'notes.mjs'), '// owner check added later\n')
    const decision = verdictBindingDecision(root, before)
    assert.equal(decision.code, 'STALE')
    assert.match(decision.reason, /source notes\.mjs$/)
  })
})

test('binding: a flipped verdict or an edited claim makes the seal STALE', async () => {
  await withRepo(async (root) => {
    const before = sealed(root)
    const flipped = verdictBindingDecision(root, { ...before, verdict: 'FALSE_POSITIVE' })
    assert.deepEqual([flipped.ok, flipped.code], [false, 'STALE'])
    assert.match(flipped.reason, /verdict_digest$/)
    const softened = { ...before, claim: { ...before.claim, impact: 'none in practice' } }
    assert.equal(verdictBindingDecision(root, softened).code, 'STALE')
    const regated = { ...before, gates: { ...before.gates, environment: gate('blocked') } }
    assert.equal(verdictBindingDecision(root, regated).code, 'STALE')
  })
})

test('binding: a changed finding file makes the seal STALE', async () => {
  await withRepo(async (root) => {
    const before = sealed(root)
    appendFileSync(join(root, FINDING_FILE), 'Scope widened after the verdict.\n')
    const decision = verdictBindingDecision(root, before)
    assert.equal(decision.code, 'STALE')
    assert.match(decision.reason, /finding file$/)
  })
})

test('binding: a citation moved to another file makes the seal STALE', async () => {
  await withRepo(async (root) => {
    const before = sealed(root)
    writeFileSync(join(root, 'other.mjs'), ROUTER)
    const moved = structuredClone(before)
    moved.phases.data_flow.source.at = at(1, 'router.get("/notes/:id", handler)', 'other.mjs')
    const decision = verdictBindingDecision(root, moved)
    assert.equal(decision.code, 'STALE')
    assert.match(decision.reason, /source other\.mjs/)
    assert.match(decision.reason, /source router\.mjs \(sealed but no longer cited\)/)
  })
})

test('binding: a deleted cited file or finding file is MISSING, never an empty match', async () => {
  await withRepo(async (root) => {
    const before = sealed(root)
    rmSync(join(root, 'router.mjs'))
    assert.equal(computeBinding(root, before).sources[1].sha256, ABSENT)
    const decision = verdictBindingDecision(root, before)
    assert.equal(decision.code, 'MISSING')
    assert.match(decision.reason, /source router\.mjs$/)
    // A stored seal that itself claims the file was absent must not turn that into a match.
    const forged = { ...before, binding: computeBinding(root, before) }
    assert.equal(verdictBindingDecision(root, forged).code, 'MISSING')
  })
  await withRepo(async (root) => {
    const before = sealed(root)
    rmSync(join(root, FINDING_FILE))
    assert.equal(verdictBindingDecision(root, before).code, 'MISSING')
  })
})

test('binding: a record without a binding is UNSEALED', async () => {
  await withRepo(async (root) => {
    assert.deepEqual([verdictBindingDecision(root, record()).ok, verdictBindingDecision(root, record()).code], [false, 'UNSEALED'])
  })
})

test('binding: a citation outside the repository is refused, not skipped', async () => {
  await withRepo(async (root, base) => {
    writeFileSync(join(base, 'outside.mjs'), ROUTER)
    symlinkSync(join(base, 'outside.mjs'), join(root, 'link.mjs'))
    const before = sealed(root)
    for (const file of ['../outside.mjs', join(base, 'outside.mjs'), 'link.mjs']) {
      const escaping = structuredClone(before)
      escaping.gates.environment.at = at(1, 'router.get', file)
      assert.throws(() => computeBinding(root, escaping), BindingError, file)
      const decision = verdictBindingDecision(root, escaping)
      assert.deepEqual([decision.ok, decision.code], [false, 'UNBINDABLE'], file)
    }
  })
})

test('binding: the decision never throws on a malformed record or binding', async () => {
  await withRepo(async (root) => {
    assert.equal(verdictBindingDecision(root, null).code, 'UNVERIFIABLE')
    assert.equal(verdictBindingDecision(undefined, sealed(root)).code, 'UNVERIFIABLE')
    assert.equal(verdictBindingDecision(root, { ...record(), binding: null }).code, 'STALE')
    assert.equal(verdictBindingDecision(root, { ...record(), binding: { sources: 'x' } }).code, 'STALE')
    assert.equal(verdictBindingDecision(root, { binding: {} }).code, 'UNBINDABLE')
  })
})

test('binding: sealing returns a new record and leaves the original alone', async () => {
  await withRepo(async (root) => {
    const original = record()
    const result = sealBinding(original, computeBinding(root, original))
    assert.equal('binding' in original, false)
    assert.notEqual(result, original)
    assert.equal(result.binding.algo, 'sha256')
  })
})

test('seal: an INCOMPLETE record is refused and left unsealed', async () => {
  await withRepo(async (root) => {
    writeRecord(root, record({ verdict: 'FALSE_POSITIVE' }))
    const { status, stdout } = cli(root, 'seal', RECORD_FILE)
    assert.equal(status, 1)
    assert.match(stdout, /SEAL REFUSED: VERIFICATION INCOMPLETE \(1\)/)
    assert.equal('binding' in readRecord(root), false)
  })
})

test('seal: a record whose finding file is absent is refused', async () => {
  await withRepo(async (root) => {
    rmSync(join(root, FINDING_FILE))
    writeRecord(root, record())
    const { status, stdout } = cli(root, 'seal', RECORD_FILE)
    assert.equal(status, 1)
    assert.match(stdout, /SEAL REFUSED: not on disk: finding file/)
    assert.equal('binding' in readRecord(root), false)
  })
})

test('check: a sealed record passes untouched and fails once a cited file changes', async () => {
  await withRepo(async (root) => {
    writeRecord(root, record())
    const seal = cli(root, 'seal', RECORD_FILE)
    assert.equal(seal.status, 0, seal.stdout + seal.stderr)
    assert.match(seal.stdout, /^SEALED [0-9a-f]{12}\n$/)

    const untouched = cli(root, 'check', RECORD_FILE)
    assert.deepEqual([untouched.status, untouched.stdout], [0, 'VERIFICATION: OK TRUE_POSITIVE SEALED\n'])

    // Appended below the cited lines, so the quotes still match and only the seal can notice.
    appendFileSync(join(root, 'notes.mjs'), '// owner check added later\n')
    const tampered = cli(root, 'check', RECORD_FILE)
    assert.equal(tampered.status, 1)
    assert.equal(tampered.stdout, '- binding STALE: changed since the verdict was sealed: source notes.mjs\nVERIFICATION: BINDING STALE\n')
  })
})

test('check: a valid record without a binding still passes', async () => {
  await withRepo(async (root) => {
    writeRecord(root, record())
    const { status, stdout } = cli(root, 'check', RECORD_FILE)
    assert.deepEqual([status, stdout], [0, 'VERIFICATION: OK TRUE_POSITIVE\n'])
  })
})
