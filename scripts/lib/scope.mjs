import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { STATE_DIR } from './lock.mjs'

export const SCOPE_FILE = `${STATE_DIR}/scope.json`

export function readScope(root) {
  try {
    return JSON.parse(readFileSync(join(root, SCOPE_FILE), 'utf8'))
  } catch {
    return null
  }
}

// An expiry is required, not optional: an authorization with no end date is the one nobody
// remembers to withdraw.
export function evaluateScope(scope, nowMs) {
  if (!scope || typeof scope !== 'object') {
    return { ok: false, reason: `no ${SCOPE_FILE}: the owner has not authorized this repository` }
  }
  if (typeof scope.authorized_by !== 'string' || scope.authorized_by.trim() === '') {
    return { ok: false, reason: 'scope has no authorized_by' }
  }
  if (!Array.isArray(scope.targets) || scope.targets.length === 0) {
    return { ok: false, reason: 'scope lists no targets' }
  }
  const expires = Date.parse(scope.expires)
  if (Number.isNaN(expires)) return { ok: false, reason: 'scope has no valid expires date' }
  if (expires < nowMs) return { ok: false, reason: `scope expired on ${scope.expires}` }
  return { ok: true, reason: '' }
}
