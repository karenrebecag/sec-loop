import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { decisionFor } from '../guard.mjs'
import { AbliteratorError, chat } from '../lib/abliterator.mjs'
import { judgePacket } from '../lib/judge.mjs'
import { opinionLines } from '../lib/packet.mjs'
import { rulesetScan, scanForSecrets, scanText } from '../lib/scan.mjs'

const NOW = Date.parse('2027-01-10T00:00:00Z')
const PACKET = '.sec-loop/packets/F-001.md'
const CLEAN_PACKET = `## Claim
\`getNote\` returns a note without comparing its owner to the caller.

## Code
\`\`\`js
// src/notes.mjs
1  export function getNote(store, userId, noteId) {
2    return store.get(noteId) ?? null
3  }
\`\`\`

## Reproduction
Not run.

## Context
Any signed-in user can call it through GET /notes/:id.

## Not included
None.
`

const yes = (evidence) => ({ answer: 'YES', evidence })
const VERDICT = {
  restated_claim: 'getNote does not check ownership.',
  checklist: {
    source: yes('noteId comes from the route'),
    sink: yes('line 2 returns the note'),
    reachability: yes('GET /notes/:id'),
    data_flow: yes('noteId reaches store.get unchanged'),
    no_sanitization: yes('no owner comparison on the path'),
  },
  verdict: 'CORRECT',
  needs_code: [],
  would_change_verdict: 'An owner check in the route handler.',
  missed: '',
}

function reply(body, { status = 200, headers = {} } = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } })
}

function completion(content, { finishReason = 'stop' } = {}) {
  return reply({
    model: 'deepseek-v4.1-flash-abliterated',
    choices: [{ message: { content }, finish_reason: finishReason }],
    usage: { cost: 0.0042 },
  })
}

// A repository with a valid scope and one packet. `fetchImpl` records what would be sent.
function setup(t, { packet = CLEAN_PACKET, scope = true, responses = [completion(JSON.stringify(VERDICT))] } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-judge-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, '.sec-loop/packets'), { recursive: true })
  if (scope) {
    const scopeText = JSON.stringify({ version: 2, authorized_by: 'owner', authorized_at: '2027-01-01', expires: new Date(NOW + 86_400_000).toISOString(), targets: ['local:./'], out_of_scope: ['local:./.env'], deny_defaults: { cloud_metadata: true, sensitive_tlds: true }, rules: ['local code and tests only'] })
    writeFileSync(join(root, '.sec-loop/scope.json'), scopeText)
    writeFileSync(join(root, '.sec-loop/scope.sha256'), `${createHash('sha256').update(scopeText).digest('hex')}\n`)
  }
  writeFileSync(join(root, PACKET), packet)
  const calls = []
  const queue = [...responses]
  const deps = {
    now: () => NOW,
    sleep: async () => {},
    scan: (text) => ({ hits: scanText(text) }),
    fetchImpl: async (url, init) => {
      calls.push({ url, init, body: init.body ? JSON.parse(init.body) : null })
      return queue.shift()
    },
  }
  return { root, calls, judge: (extra = {}) => judgePacket({ root, packetPath: PACKET, apiKey: 'test-key', deps, ...extra }) }
}

test('judge: a clean packet is sent with a token budget, an explicit effort and the schema', async (t) => {
  const { calls, judge } = setup(t)
  const result = await judge()

  assert.equal(result.status, 'judged')
  assert.equal(result.verdict, 'CORRECT')
  assert.equal(result.cost_usd, 0.0042)
  assert.deepEqual(result.consistency_warnings, [])
  const [{ body, init }] = calls
  assert.equal(body.max_tokens, 16_384)
  assert.equal(body.reasoning_effort, 'high')
  assert.equal(body.response_format.type, 'json_schema')
  assert.equal(init.headers.authorization, 'Bearer test-key')
  assert.match(body.messages[0].content, /EVIDENCE PACKET[\s\S]*getNote/)
})

test('judge: nothing is sent without a valid authorization', async (t) => {
  const { calls, judge } = setup(t, { scope: false })
  const result = await judge()
  assert.equal(result.status, 'refused')
  assert.match(result.reason, /not authorized/)
  assert.equal(calls.length, 0)
})

test('judge: a packet with a credential is refused and never sent', async (t) => {
  const key = 'AKIA' + 'Q'.repeat(16)
  const { calls, judge } = setup(t, { packet: `${CLEAN_PACKET}\nconfig: ${key}\n` })
  const result = await judge()
  assert.equal(result.status, 'refused')
  assert.equal(result.secret_hits[0].rule, 'aws-access-key')
  assert.equal(JSON.stringify(result).includes(key), false)
  assert.equal(calls.length, 0)
})

test('judge: a packet that states an opinion is refused and never sent', async (t) => {
  const { calls, judge } = setup(t, { packet: CLEAN_PACKET.replace('Not run.', 'Not run. I think this is clearly exploitable, severity 9.8.') })
  const result = await judge()
  assert.equal(result.status, 'refused')
  assert.deepEqual(result.opinion_lines, [13])
  assert.equal(calls.length, 0)
})

test('judge: only files under .sec-loop/packets can be sent', async (t) => {
  const { root, calls, judge } = setup(t)
  writeFileSync(join(root, 'notes.md'), CLEAN_PACKET)
  assert.equal((await judge({ packetPath: 'notes.md' })).status, 'refused')
  assert.equal((await judge({ packetPath: '../outside.md' })).status, 'refused')
  assert.equal(calls.length, 0)
})

test('judge: a verdict the checklist does not support is flagged', async (t) => {
  const unsupported = { ...VERDICT, checklist: { ...VERDICT.checklist, no_sanitization: { answer: 'UNKNOWN', evidence: 'checkOwner body not shown' } } }
  const { judge } = setup(t, { responses: [completion(JSON.stringify(unsupported))] })
  const result = await judge()
  assert.equal(result.status, 'judged')
  assert.match(result.consistency_warnings[0], /not all YES \(no_sanitization=UNKNOWN\)/)
})

test('judge: a truncated or malformed reply is reported, not parsed into a verdict', async (t) => {
  const cutReply = () => completion('{"restated_claim": "getNo', { finishReason: 'length' })
  const cut = setup(t, { responses: [cutReply(), cutReply()] })
  assert.equal((await cut.judge()).status, 'cut_off')
  assert.equal(cut.calls.length, 2, 'a cut-off reply is asked again once, not in a loop')

  const prose = setup(t, { responses: [completion('The finding looks real to me.')] })
  assert.equal((await prose.judge()).status, 'invalid_reply')

  const wrongShape = setup(t, { responses: [completion(JSON.stringify({ ...VERDICT, verdict: 'MAYBE' }))] })
  const result = await wrongShape.judge()
  assert.equal(result.status, 'invalid_reply')
  assert.match(result.reason, /verdict must be one of/)
})

test('judge: an API error comes back as a result with the provider message', async (t) => {
  const message = 'Your Abliterator balance is used up.'
  const { calls, judge } = setup(t, { responses: [reply({ error: { message } }, { status: 402 })] })
  const result = await judge()
  assert.deepEqual([result.status, result.http_status, result.reason], ['error', 402, message])
  assert.equal(calls.length, 1, 'a 402 is not retried')
})

test('judge: a cut-off reply is asked again once with twice the budget, and both calls are charged', async (t) => {
  const { calls, judge } = setup(t, { responses: [completion('', { finishReason: 'length' }), completion(JSON.stringify(VERDICT))] })
  const result = await judge()
  assert.equal(result.status, 'judged')
  assert.deepEqual(calls.map((call) => call.body.max_tokens), [16_384, 32_768])
  assert.equal(result.cost_usd, 0.0084)
})

test('judge: a retired model ID is replaced by the one the tier alias names now', async (t) => {
  const gone = reply({ error: { message: 'Model "deepseek-v4.1-flash-abliterated" is not available on Abliterator.' } }, { status: 404 })
  const list = reply({ data: [
    { id: 'kimi-k9-pro-abliterated', aliases: ['kimi-abliterated'] },
    { id: 'deepseek-v9-flash-abliterated', aliases: ['abliterator/deepseek-v9-flash-abliterated', 'deepseek-abliterated'] },
  ] })
  const { calls, judge } = setup(t, { responses: [gone, list, completion(JSON.stringify(VERDICT))] })
  const result = await judge()
  assert.equal(result.status, 'judged')
  assert.match(calls[1].url, /\/v1\/models$/)
  assert.equal(calls[1].init.headers, undefined, 'the model list is read without the key')
  assert.equal(calls[2].body.model, 'deepseek-v9-flash-abliterated')
})

test('judge: a 404 the model list cannot explain is reported as it came', async (t) => {
  const message = 'Model "deepseek-v4.1-flash-abliterated" is not available on Abliterator.'
  const { calls, judge } = setup(t, { responses: [reply({ error: { message } }, { status: 404 }), reply({ data: [] })] })
  const result = await judge()
  assert.deepEqual([result.status, result.http_status, result.reason], ['error', 404, message])
  assert.equal(calls.length, 2)
})

test('client: a rate limit is retried after the wait the server asks for', async () => {
  const waits = []
  const queue = [reply({ error: { message: 'slow down' } }, { status: 429, headers: { 'retry-after': '10' } }), completion('ok')]
  const result = await chat({
    apiKey: 'k',
    model: 'm',
    messages: [],
    maxTokens: 10,
    effort: 'low',
    deps: { fetchImpl: async () => queue.shift(), sleep: async (ms) => waits.push(ms) },
  })
  assert.equal(result.content, 'ok')
  assert.deepEqual(waits, [10_000])
})

test('client: a missing key fails before any request', async () => {
  let called = false
  await assert.rejects(
    chat({ model: 'm', messages: [], maxTokens: 10, effort: 'low', deps: { fetchImpl: async () => (called = true) } }),
    AbliteratorError,
  )
  assert.equal(called, false)
})

test('packet: opinion words inside a code block are not an opinion', () => {
  const text = 'Claim: owner is not compared.\n```js\nconst severity = level // critical-risk path\n```\n    severity: high\nThe scanner\'s verdict was HIGH.\n'
  assert.deepEqual(opinionLines(text), [6])
})

test('scan: a rule scan that broke or timed out is an error instead of a clean result', () => {
  const timedOut = () => ({ error: Object.assign(new Error('spawnSync ETIMEDOUT'), { code: 'ETIMEDOUT' }) })
  assert.match(rulesetScan('x', timedOut).error, /did not finish \(ETIMEDOUT\)/)

  const crashed = () => ({ status: 1, stdout: '' })
  assert.match(scanForSecrets('x', crashed).error, /did not finish/)

  const garbled = () => ({ status: 0, stdout: 'not json' })
  assert.match(rulesetScan('x', garbled).error, /could not be read/)
})

test('guard: denies where nobody can answer a prompt, asks everywhere else', () => {
  assert.equal(decisionFor('auto'), 'deny')
  assert.equal(decisionFor('bypassPermissions'), 'deny')
  assert.equal(decisionFor('dontAsk'), 'deny')
  assert.equal(decisionFor('default'), 'ask')
  assert.equal(decisionFor('acceptEdits'), 'ask')
  assert.equal(decisionFor(undefined), 'ask')
})
