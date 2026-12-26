import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Evidence packets leave the machine for another model, so this runs before every send.
// The idea of a fail-closed scan that reports positions and never the matched text comes from
// model-crosscheck (scan.sh).
export const RULES = [
  { id: 'private-key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { id: 'aws-access-key', re: /(?<![A-Za-z0-9])A[KS]IA[0-9A-Z]{16}(?![A-Za-z0-9])/ },
  { id: 'github-token', re: /\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{40,}/ },
  { id: 'gitlab-token', re: /\bglpat-[A-Za-z0-9_-]{20,}/ },
  { id: 'slack-token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/ },
  { id: 'api-key-sk', re: /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}/ },
  { id: 'stripe-live-key', re: /\b[sr]k_live_[A-Za-z0-9]{16,}/ },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}/ },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\./ },
  { id: 'connection-string', re: /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?):\/\/[^\s:/@]+:[^\s/@]+@/i },
  { id: 'assigned-secret', re: /(?:api[_-]?key|secret|token|passw(?:or)?d)[A-Za-z0-9_-]*["']?\s*[:=]\s*["']?[A-Za-z0-9/+_-]{20,}/i },
]

export function scanText(text) {
  return text.split('\n').flatMap((line, index) =>
    RULES.filter((rule) => rule.re.test(line)).map((rule) => ({ line: index + 1, rule: rule.id })),
  )
}

// Returns { hits, errors }. An unreadable file is an error, never a clean result.
export function scanFiles(files) {
  return files.reduce(
    (acc, file) => {
      try {
        const result = scanForSecrets(readFileSync(file, 'utf8'))
        const hits = result.hits.map((hit) => ({ file, ...hit }))
        const errors = result.error ? [...acc.errors, `${file}: ${result.error}`] : acc.errors
        return { hits: [...acc.hits, ...hits], errors }
      } catch (error) {
        return { ...acc, errors: [...acc.errors, `${file}: ${error.code || error.message}`] }
      }
    },
    { hits: [], errors: [] },
  )
}

const WORKER = join(dirname(fileURLToPath(import.meta.url)), 'detect-worker.mjs')
export const SCAN_TIMEOUT_MS = 20_000

// The gitleaks rule set, run by the port in detect.mjs. It runs in a child process with a
// deadline because those rules were written for Go's linear-time engine and JavaScript
// backtracks: a pathological input must end as a failed scan, never as a hung one.
export function rulesetScan(text, run = spawnSync) {
  const result = run(process.execPath, [WORKER], { input: text, encoding: 'utf8', timeout: SCAN_TIMEOUT_MS, maxBuffer: 1 << 26 })
  if (result.error || result.status !== 0) {
    const cause = result.error ? result.error.code || result.error.message : `exit ${result.status}`
    return { hits: [], error: `the rule scan did not finish (${cause})` }
  }
  try {
    return { hits: JSON.parse(result.stdout).map((hit) => ({ line: hit.line, rule: `gitleaks:${hit.rule}` })) }
  } catch {
    return { hits: [], error: 'the rule scan printed a result that could not be read' }
  }
}

// Returns { hits, error? }. Fails closed: a scan that broke is an error, never a clean result.
// The built-in rules stay because they have no entropy filter: for text about to leave the
// machine, a key-shaped string that looks like a placeholder is still worth stopping on.
export function scanForSecrets(text, run = spawnSync) {
  const ruleset = rulesetScan(text, run)
  const hits = [...scanText(text), ...ruleset.hits]
  return ruleset.error ? { hits, error: ruleset.error } : { hits }
}
