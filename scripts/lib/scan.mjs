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
        const hits = scanText(readFileSync(file, 'utf8')).map((hit) => ({ file, ...hit }))
        return { ...acc, hits: [...acc.hits, ...hits] }
      } catch (error) {
        return { ...acc, errors: [...acc.errors, `${file}: ${error.code || error.message}`] }
      }
    },
    { hits: [], errors: [] },
  )
}
