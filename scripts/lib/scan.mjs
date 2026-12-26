import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'

// Evidence packets leave the machine for another model, so this runs before every send.
// The idea of a fail-closed scan that reports positions and never the matched text comes from
// model-crosscheck (scan.sh); the rule set follows the well-known token formats gitleaks covers.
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

// gitleaks carries a far larger, maintained rule set than the built-in list, so it is used
// whenever it is installed. It filters low-entropy matches, which the built-in rules do not,
// so the two are combined instead of one replacing the other.
export function gitleaksScan(text, run = spawnSync) {
  const result = run('gitleaks', ['stdin', '--no-banner', '--log-level', 'error', '--redact', '--report-format', 'json', '--report-path', '-', '--exit-code', '0'], {
    input: text,
    encoding: 'utf8',
    timeout: 30_000,
  })
  if (result.error && result.error.code === 'ENOENT') return { available: false, hits: [] }
  if (result.error || result.status !== 0) {
    return { available: true, hits: [], error: `gitleaks failed: ${result.error ? result.error.message : `exit ${result.status}`}` }
  }
  try {
    const findings = JSON.parse(result.stdout || '[]')
    return { available: true, hits: findings.map((finding) => ({ line: finding.StartLine, rule: `gitleaks:${finding.RuleID}` })) }
  } catch {
    return { available: true, hits: [], error: 'gitleaks printed a report that could not be read' }
  }
}

// Returns { hits, error?, engines }. Fails closed: a scanner that is present but broke is an
// error, never a clean result.
export function scanForSecrets(text, run = spawnSync) {
  const external = gitleaksScan(text, run)
  const hits = [...scanText(text), ...external.hits]
  const engines = external.available ? ['built-in', 'gitleaks'] : ['built-in']
  return external.error ? { hits, engines, error: external.error } : { hits, engines }
}
