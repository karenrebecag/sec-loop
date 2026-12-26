#!/usr/bin/env node
// Differential check of the detection port against the gitleaks binary it was ported from.
// Not part of the test suite because it needs that binary on PATH:
//
//   node scripts/build/parity.mjs <dir>...
//
// Prints positions and rule ids only, never the matched text.
import { spawnSync } from 'node:child_process'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { defaultRules, detect } from '../lib/detect.mjs'

const MAX_BYTES = 200_000

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue
    const full = join(dir, entry.name)
    if (entry.isDirectory()) yield* walk(full)
    else if (entry.isFile()) yield full
  }
}

function reference(text) {
  const result = spawnSync('gitleaks', ['stdin', '--no-banner', '--log-level', 'error', '--report-format', 'json', '--report-path', '-', '--exit-code', '0'], { input: text, encoding: 'utf8', maxBuffer: 1 << 28 })
  if (result.error || result.status !== 0) throw new Error(`gitleaks failed: ${result.error ? result.error.message : result.stderr}`)
  return JSON.parse(result.stdout || '[]').map((f) => `${f.StartLine}:${f.RuleID}:${f.Secret}`)
}

const version = spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).stdout.trim()
if (`v${version.replace(/^v/, '')}` !== defaultRules().version) {
  console.error(`the binary is ${version} but the rules are pinned to ${defaultRules().version}`)
  process.exit(2)
}

let files = 0
let agreed = 0
let findings = 0
const mismatches = []
for (const dir of process.argv.slice(2)) {
  for (const file of walk(dir)) {
    if (statSync(file).size > MAX_BYTES) continue
    const buffer = readFileSync(file)
    if (buffer.includes(0)) continue
    const text = buffer.toString('utf8')
    // Invalid UTF-8 is replaced on read, which would change the text one side sees.
    if (!Buffer.from(text, 'utf8').equals(buffer)) continue
    files += 1
    const theirs = new Set(reference(text))
    const ours = new Set(detect(text).map((f) => `${f.line}:${f.rule}:${f.secret}`))
    findings += theirs.size
    const missed = [...theirs].filter((key) => !ours.has(key))
    const extra = [...ours].filter((key) => !theirs.has(key))
    if (missed.length === 0 && extra.length === 0) agreed += 1
    else {
      const position = (key) => key.split(':').slice(0, 2).join(':')
      mismatches.push({ file, missed: missed.map(position), extra: extra.map(position) })
    }
  }
}
console.log(`${files} files, ${findings} reference findings, ${agreed} files agree, ${mismatches.length} differ`)
for (const m of mismatches.slice(0, 40)) console.log(`${m.file}\n  missed: ${m.missed.slice(0, 8).join(' ')}\n  extra:  ${m.extra.slice(0, 8).join(' ')}`)
process.exit(mismatches.length === 0 ? 0 : 1)
