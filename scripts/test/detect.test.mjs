import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decode } from '../lib/codec.mjs'
import { detect, shannonEntropy } from '../lib/detect.mjs'
import { GoRegexError, compile, translate } from '../lib/goregex.mjs'
import { scanForSecrets } from '../lib/scan.mjs'

// Assembled at run time so no scanner, ours included, sees a credential in this file.
const AWS = ['AKIA', 'IOSFODNN7ZXAMPQR'].join('')
const GITHUB = ['ghp', 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'].join('_')
const STRIPE = ['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_')
const rules = (text, options) => detect(text, options).map((finding) => `${finding.line}:${finding.rule}`)

test('goregex: an inline (?i) reaches the rest of its group and stops at the closing parenthesis', () => {
  const re = compile('a(?:b(?i)c|d)e')
  assert.ok(re.test('abCe'))
  assert.ok(re.test('aDe'))
  assert.ok(!re.test('aBce'))
  assert.ok(!re.test('adE'))
})

test('goregex: \\s, dot and repeat counts mean what they mean in Go', () => {
  assert.ok(!compile('a\\sb').test('a\u00a0b'))
  assert.ok(!compile('a\\sb').test('a\vb'))
  assert.ok(compile('a.b').test('a\rb'))
  assert.ok(!compile('a.b').test('a\nb'))
  assert.ok(compile('(?s)a.b').test('a\nb'))
  assert.ok(compile('^.{2}$').test('\u{1f600}\u{1f600}'))
  assert.ok(compile('^[^\\S\\n]$').test('\t'))
})

test('goregex: a construct it cannot translate exactly is refused', () => {
  assert.throws(() => translate('(?m)^a'), GoRegexError)
  assert.throws(() => translate('a(?=b)'), GoRegexError)
  assert.throws(() => translate('\\pL'), GoRegexError)
})

test('detect: reports the rule and the line, and nothing for ordinary code', () => {
  assert.deepEqual(rules(`one\nkey = "${AWS}"\nthree\ntoken ${GITHUB}\n`), ['2:aws-access-token', '4:github-pat'])
  assert.deepEqual(rules('const note = store.get(noteId)\nif (!note) return null\n'), [])
})

test('detect: a match below the entropy threshold of its rule is dropped', () => {
  const flat = `AKIA${'Q'.repeat(16)}`
  assert.ok(shannonEntropy(flat) <= 3)
  assert.deepEqual(rules(`key = "${flat}"`), [])
})

test('detect: an allowlisted secret and a line marked gitleaks:allow are skipped', () => {
  assert.deepEqual(rules('key = "AKIAIOSFODNN7EXAMPLE"'), [])
  assert.deepEqual(rules(`key = "${AWS}" # gitleaks:allow`), [])
})

test('detect: a credential hidden in base64 is found and reported on its original line', () => {
  const encoded = Buffer.from(`password = "${STRIPE}"`).toString('base64')
  assert.deepEqual(rules(`first\nsecond\nblob: ${encoded}\n`), ['3:stripe-access-token'])
  assert.deepEqual(rules(`blob: ${encoded}\n`, { maxDecodeDepth: 0 }), [])
})

test('detect: a generic hit on text a specific rule already reported is dropped', () => {
  const found = rules(`api_key = "${GITHUB}"`)
  assert.deepEqual(found, ['1:github-pat'])
})

test('detect: a rule tied to a file path only runs on that kind of file', () => {
  const text = 'variable "db" {\n  administrator_login_password = "tr0ub4dor-horse"\n}\n'
  assert.ok(rules(text, { path: 'main.tf' }).includes('2:hashicorp-tf-password'))
  assert.ok(!rules(text).includes('2:hashicorp-tf-password'))
})

test('codec: decodes nested encodings and keeps the position of the original text', () => {
  const inner = Buffer.from('user=admin&pass=hunter2-hunter2').toString('base64')
  const outer = Buffer.from(inner, 'latin1').toString('hex')
  const [once, first] = decode(`x ${outer} y`, [])
  const [twice, second] = decode(once, first)
  assert.equal(twice, 'x user=admin&pass=hunter2-hunter2 y')
  assert.deepEqual(second[0].original, { start: 2, end: 2 + outer.length })
  assert.equal(second[0].depth, 2)
})

test('scan: the real worker stops a packet that carries a credential', () => {
  const result = scanForSecrets(`## Code\nconst token = "${GITHUB}"\n`)
  assert.equal(result.error, undefined)
  assert.ok(result.hits.some((hit) => hit.rule === 'gitleaks:github-pat' && hit.line === 2))
})
