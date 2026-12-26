#!/usr/bin/env node
// Regenerates scripts/lib/rules/gitleaks.json from a gitleaks release. Run it only when bumping
// the pinned version:
//
//   python3 -I -c 'import tomllib,json,sys; json.dump(tomllib.load(open(sys.argv[1],"rb")), sys.stdout)' \
//     path/to/gitleaks/config/gitleaks.toml | node scripts/build/gitleaks-rules.mjs v8.30.1
//
// TOML is parsed by Python's standard library so that no parser has to ship with the plugin.
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { translate } from '../lib/goregex.mjs'

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'lib', 'rules', 'gitleaks.json')

// gitleaks joins a list into one expression, so an inline flag in one entry reaches the entries
// after it. Translating the joined form keeps that behaviour.
function joined(patterns) {
  return patterns && patterns.length > 0 ? translate(`(?:${patterns.join('|')})`) : null
}

function allowlist(raw) {
  if (raw.commits && raw.commits.length > 0) throw new Error('commit allowlists are not supported')
  return {
    condition: (raw.condition || 'OR').toUpperCase(),
    regexTarget: raw.regexTarget || 'secret',
    paths: joined(raw.paths),
    regexes: joined(raw.regexes),
    stopwords: [...new Set((raw.stopwords || []).map((word) => word.toLowerCase()))],
  }
}

function rule(raw) {
  if (raw.required || raw.skipReport) throw new Error('multi-part rules are not supported')
  return {
    id: raw.id,
    regex: raw.regex ? translate(raw.regex) : null,
    path: raw.path ? translate(raw.path) : null,
    secretGroup: raw.secretGroup || 0,
    entropy: raw.entropy || 0,
    keywords: (raw.keywords || []).map((keyword) => keyword.toLowerCase()),
    allowlists: [...(raw.allowlist ? [raw.allowlist] : []), ...(raw.allowlists || [])].map(allowlist),
  }
}

const version = process.argv[2]
if (!version) {
  console.error('usage: gitleaks-rules.mjs <gitleaks version> < config.json')
  process.exit(2)
}
const config = JSON.parse(readFileSync(0, 'utf8'))
const rules = []
const dropped = []
for (const raw of config.rules) {
  try {
    const built = rule(raw)
    for (const source of [built.regex, built.path, ...built.allowlists.flatMap((a) => [a.paths, a.regexes])]) {
      if (source) new RegExp(source, 'u')
    }
    rules.push(built)
  } catch (error) {
    dropped.push({ id: raw.id, reason: error.message })
  }
}
const allowlists = [...(config.allowlist ? [config.allowlist] : []), ...(config.allowlists || [])].map(allowlist)

writeFileSync(OUT, `${JSON.stringify({ source: 'https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml', version, allowlists, rules, dropped }, null, 1)}\n`)
console.log(`${rules.length} rules written, ${dropped.length} dropped`)
for (const item of dropped) console.log(`dropped ${item.id}: ${item.reason}`)
