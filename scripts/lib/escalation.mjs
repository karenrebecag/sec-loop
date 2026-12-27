import { execFileSync } from 'node:child_process'
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto'
import { readdirSync } from 'node:fs'
import { userInfo } from 'node:os'
import { join } from 'node:path'
import { STATE_DIR, loadScope, matchTarget } from './scope.mjs'
import { HASH_FILE, scopeBindingDecision } from './scope-guard.mjs'
import { createOnly, readPlain, replaceAtomic, stateDir } from './state-files.mjs'
import { bindingId as contentHash } from './verification.mjs'

// The human gate (OWASP LLM03, excessive agency). An action the scope does not cover is neither
// taken nor dropped: the session asks, the run pauses, and only the owner, outside the session,
// lets it go on. A token is one request, bound to the scope it was asked under, good for one
// confirmation, and never rewritten once created.
export const ESCALATIONS_DIR = `${STATE_DIR}/escalations`

// One hour: an attended run, so the owner is expected back within a working session, and a
// request older than that is confirmed from memory instead of from what the run is doing now.
// NIST SP 800-63B gives out-of-band secrets ten minutes; that bound is for a login in progress.
// Here a late confirmation is also caught by the scope binding, and the code is not guessable
// offline within the hour (scrypt, 40 bits).
export const DEFAULT_TTL_MS = 60 * 60 * 1000

// How long a confirmation keeps counting, from the moment the owner gave it. The confirmation
// itself is single-use; what it authorizes is a piece of work (a probe is many packets and many
// commands), so it is bounded in time instead of spent by the first call, and never open-ended:
// past the window the owner is asked again. Thirty minutes is the inactivity bound NIST SP
// 800-63B sets before a session at AAL2 must reauthenticate, and half the life of a request.
export const APPROVAL_TTL_MS = 30 * 60 * 1000

const TOKEN_FILE = /^[0-9a-f]{64}\.json$/
const MIN_PREFIX = 12
// No 0/O or 1/I: the owner reads the code off a notification and types it.
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const CODE_LENGTH = 8
const OSASCRIPT = '/usr/bin/osascript'
const SEALED_FIELDS = ['version', 'action', 'target', 'reason', 'requester', 'created_at', 'expires_at', 'nonce', 'scope_sha256', 'scope_decision', 'channel', 'confirmation']

const refused = (code, reason) => ({ ok: false, code, reason })
const isText = (value, max) => typeof value === 'string' && value.trim() !== '' && value.length <= max && !value.includes('\0')
const isActor = (actor) => typeof actor === 'object' && actor !== null && isText(actor.kind, 32) && isText(actor.id, 256)
const sealed = (token) => Object.fromEntries(SEALED_FIELDS.map((field) => [field, token[field]]))
const tokenId = (token) => contentHash(sealed(token))
const errorName = (error) => error?.code || error?.name || 'error'

// Who is running this process, from signals the process did not choose: Claude Code sets
// CLAUDECODE=1 in everything it spawns (code.claude.com/docs/en/env-vars), and its Bash tool
// has no terminal. A person is someone at a terminal with none of those markers.
//
// HACK: these are signals, not an identity. A process run by the session can unset the
// variable and allocate a pseudo-terminal, and the session runs as the same OS user as the
// owner. The confirmation code and the hook's deny of `resume` are the other two layers; a
// real identity needs a second OS user or a hardware-backed prompt (Touch ID, a signing key
// the session cannot read). Move there if a run is ever left unattended.
export function detectActor({ env = process.env, stdinIsTTY = process.stdin.isTTY, stdoutIsTTY = process.stdout.isTTY } = {}) {
  const session = env.CLAUDE_CODE_SESSION_ID
  if (env.CLAUDECODE || env.AI_AGENT || session) return { kind: 'agent', id: `session:${session || 'unknown'}` }
  if (stdinIsTTY === true && stdoutIsTTY === true) {
    let user = 'unknown'
    try {
      user = userInfo().username
    } catch {
      // The kind is what the gate reads; the name is for the record.
    }
    return { kind: 'human', id: `tty:${user}` }
  }
  return { kind: 'unknown', id: 'no-terminal' }
}

// The text travels as an argument of the script, never inside its source, so nothing in it can
// become AppleScript. No shell is involved, and the absolute path keeps a planted `osascript`
// earlier in PATH from receiving the code.
export function notifyOwner(text, { exec = execFileSync, title = 'sec-loop needs the owner' } = {}) {
  try {
    const printable = String(text).replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, 400)
    exec(OSASCRIPT, ['-e', 'on run argv', '-e', 'display notification (item 1 of argv) with title (item 2 of argv)', '-e', 'end run', `sec-loop: ${printable}`, title], { stdio: 'ignore', timeout: 5000 })
    return true
  } catch {
    return false
  }
}

function makeCode() {
  // 256 is a multiple of the alphabet size, so the modulo keeps every symbol equally likely.
  return Array.from(randomBytes(CODE_LENGTH), (byte) => CODE_ALPHABET[byte % CODE_ALPHABET.length]).join('')
}

const normalizeCode = (code) => (typeof code === 'string' ? code.replace(/[\s-]/g, '').toUpperCase() : '')
// scrypt, so the eight characters cannot be recovered offline from the stored hash.
const codeHash = (code, nonce) => scryptSync(normalizeCode(code), nonce, 32).toString('hex')

function codeMatches(token, code) {
  const expected = Buffer.from(String(token.confirmation?.hash), 'hex')
  const given = Buffer.from(codeHash(code, token.nonce), 'hex')
  return expected.length === given.length && timingSafeEqual(expected, given)
}

function sealedScope(root, nowMs) {
  const loaded = loadScope(root, nowMs)
  if (!loaded.ok) return { problem: loaded.reason }
  const binding = scopeBindingDecision(root)
  if (!binding.ok) return { problem: binding.reason }
  const recorded = readPlain(join(root, HASH_FILE))
  if (!recorded.bytes) return { problem: `${HASH_FILE} could not be read` }
  return { loaded, sha256: recorded.bytes.toString('utf8').trim().toLowerCase() }
}

function readToken(dir, id) {
  const file = readPlain(join(dir, `${id}.json`))
  if (!file.bytes) return { problem: file.problem }
  try {
    const token = JSON.parse(file.bytes.toString('utf8'))
    if (typeof token !== 'object' || token === null || tokenId(token) !== id) return { problem: 'tampered' }
    return { token }
  } catch {
    return { problem: 'tampered' }
  }
}

const tokenIds = (dir) => readdirSync(dir).filter((name) => TOKEN_FILE.test(name)).map((name) => name.slice(0, -'.json'.length))
const isSpent = (dir, id, token) => token.status !== 'pending' || readPlain(join(dir, `${id}.used`)).problem !== 'missing'
const isExpired = (token, nowMs) => !(nowMs <= Date.parse(token.expires_at))

function findToken(root, idOrPrefix) {
  const dir = stateDir(root, ESCALATIONS_DIR)
  const prefix = typeof idOrPrefix === 'string' ? idOrPrefix.trim().toLowerCase() : ''
  if (!dir || !/^[0-9a-f]+$/.test(prefix) || prefix.length < MIN_PREFIX) return { problem: `no escalation ${idOrPrefix} (give at least ${MIN_PREFIX} characters of the id)` }
  const matches = tokenIds(dir).filter((id) => id.startsWith(prefix))
  if (matches.length !== 1) return { problem: matches.length === 0 ? `no escalation ${prefix}` : `${prefix} matches ${matches.length} escalations` }
  return { dir, id: matches[0] }
}

// Every token that still waits for the owner. A token that cannot be read counts as waiting:
// the run must not go on past a request nobody can account for.
export function pendingEscalations(root, nowMs) {
  try {
    const dir = stateDir(root, ESCALATIONS_DIR)
    if (!dir) return []
    return tokenIds(dir).flatMap((id) => {
      const { token } = readToken(dir, id)
      if (!token) return [{ id, action: 'unreadable', target: 'unreadable' }]
      return isSpent(dir, id, token) || isExpired(token, nowMs) ? [] : [{ id, action: token.action, target: token.target, scope_sha256: token.scope_sha256 }]
    })
  } catch {
    return [{ id: 'unknown', action: 'unreadable', target: 'unreadable' }]
  }
}

// Creation only. `nonce`, `code` and `notify` are injected by tests; a caller never passes them.
export function requestEscalation(root, { action, target, reason, actor, nowMs, ttlMs = DEFAULT_TTL_MS, notify = notifyOwner, nonce, code } = {}) {
  try {
    if (!isText(action, 64) || !isText(target, 2048) || !isText(reason, 500)) return refused('INVALID_REQUEST', 'action, target and reason are required')
    if (!isActor(actor) || !Number.isFinite(nowMs) || !(ttlMs > 0)) return refused('INVALID_REQUEST', 'the requesting actor and the time are required')
    const scope = sealedScope(root, nowMs)
    if (scope.problem) return refused('SCOPE_INVALID', `nothing can be escalated without a valid, sealed scope (${scope.problem})`)
    // What the owner excluded is never asked again: only "not listed yet" and in-scope actions
    // that need a decision reach the owner.
    const match = matchTarget(scope.loaded, target)
    if (!match.ok && !match.escalatable) return refused('FORBIDDEN', `${match.reason}; this is refused, not escalated`)

    const dir = stateDir(root, ESCALATIONS_DIR, { create: true })
    if (!dir) return refused('ESCALATION_ERROR', `${ESCALATIONS_DIR} is not a directory inside the project`)
    const waiting = pendingEscalations(root, nowMs).find((entry) => entry.action === action && entry.target === target && entry.scope_sha256 === scope.sha256)
    if (waiting) return { ok: true, code: 'ALREADY_PENDING', reason: 'the owner was already asked', id: waiting.id, path: `${ESCALATIONS_DIR}/${waiting.id}.json`, notified: false }

    const secret = code ?? makeCode()
    const body = {
      version: 1,
      action,
      target,
      reason,
      requester: { kind: actor.kind, id: actor.id },
      created_at: new Date(nowMs).toISOString(),
      expires_at: new Date(nowMs + ttlMs).toISOString(),
      nonce: nonce ?? randomBytes(16).toString('hex'),
      scope_sha256: scope.sha256,
      scope_decision: match.code,
    }
    // The id covers the code's hash, so the notification names the token as it will exist if
    // the notification is delivered. The code leaves this function only through `notify`.
    const withCode = { ...body, channel: 'notification', confirmation: { kdf: 'scrypt', hash: codeHash(secret, body.nonce) }, status: 'pending' }
    const notified = notify(`${action} on ${target} needs your decision. Request ${tokenId(withCode).slice(0, MIN_PREFIX)}, code ${secret.slice(0, 4)}-${secret.slice(4)}. ${reason}`) === true
    // Without a delivered notification nobody holds the code, so it is not required and the
    // confirmation rests on the actor check alone. The token says which case it is.
    const token = notified ? withCode : { ...body, channel: 'none', confirmation: null, status: 'pending' }
    const id = tokenId(token)
    if (!createOnly(join(dir, `${id}.json`), `${JSON.stringify(token, null, 2)}\n`)) return refused('EXISTS', `escalation ${id.slice(0, MIN_PREFIX)} already exists and is never overwritten`)
    return { ok: true, code: 'ESCALATED', reason: '', id, path: `${ESCALATIONS_DIR}/${id}.json`, notified }
  } catch (error) {
    return refused('ESCALATION_ERROR', `the escalation could not be recorded (${errorName(error)})`)
  }
}

function confirmationProblem(root, token, { actor, nowMs, code }) {
  // The owner confirming must not be the session that asked, nor any session at all.
  if (!isActor(actor) || actor.kind !== 'human' || (actor.kind === token.requester?.kind && actor.id === token.requester?.id)) {
    return refused('ACTOR_MISMATCH', 'only the owner confirms, from their own terminal outside the agent session; the requester cannot confirm its own request')
  }
  const scope = sealedScope(root, nowMs)
  if (scope.problem || scope.sha256 !== token.scope_sha256) return refused('SCOPE_CHANGED', 'the scope changed since this was requested; run `scope` again and escalate again if it is still needed')
  if (isExpired(token, nowMs)) return refused('EXPIRED', `this request expired at ${token.expires_at}; escalate again`)
  if (token.confirmation && !codeMatches(token, code)) return refused('CODE_MISMATCH', 'the confirmation code from the notification is missing or wrong')
  return null
}

export function resolveEscalation(root, idOrPrefix, { actor, nowMs, code } = {}) {
  try {
    const found = findToken(root, idOrPrefix)
    if (found.problem) return refused('NOT_FOUND', found.problem)
    const { dir, id } = found
    const { token, problem } = readToken(dir, id)
    if (!token) return refused(problem === 'tampered' ? 'TAMPERED' : 'NOT_FOUND', `escalation ${id.slice(0, MIN_PREFIX)} is ${problem}; it authorizes nothing`)
    if (isSpent(dir, id, token)) return refused('ALREADY_USED', 'this escalation was already confirmed once; a confirmation is never reused')
    const blocked = confirmationProblem(root, token, { actor, nowMs, code })
    if (blocked) return blocked
    const receipt = { id, resolved_at: new Date(nowMs).toISOString(), confirmer: { kind: actor.kind, id: actor.id } }
    // The receipt is the single use: of two confirmations racing, only one can create it.
    if (!createOnly(join(dir, `${id}.used`), `${JSON.stringify(receipt, null, 2)}\n`)) return refused('ALREADY_USED', 'this escalation was already confirmed once; a confirmation is never reused')
    replaceAtomic(join(dir, `${id}.json`), `${JSON.stringify({ ...token, status: 'used', resolved_at: receipt.resolved_at, confirmer: receipt.confirmer }, null, 2)}\n`)
    return { ok: true, code: 'OK', reason: '', id, action: token.action, target: token.target }
  } catch (error) {
    return refused('RESOLVE_ERROR', `the escalation could not be confirmed (${errorName(error)})`)
  }
}

// When the owner confirmed, read from both halves of the confirmation. null unless the receipt
// is this token's and the two agree on the instant.
function confirmedAt(id, token, receiptBytes) {
  try {
    const receipt = JSON.parse(receiptBytes.toString('utf8'))
    if (receipt?.id !== id || typeof receipt.resolved_at !== 'string' || receipt.resolved_at !== token.resolved_at) return null
    const at = Date.parse(receipt.resolved_at)
    return Number.isFinite(at) ? at : null
  } catch {
    return null
  }
}

// What the session reads before it continues: APPROVED only while the scope is still the one
// the owner confirmed under, and only inside the approval window.
export function escalationStatus(root, idOrPrefix, nowMs, { approvalTtlMs = APPROVAL_TTL_MS } = {}) {
  try {
    const found = findToken(root, idOrPrefix)
    if (found.problem) return refused('NOT_FOUND', found.problem)
    const { dir, id } = found
    const { token, problem } = readToken(dir, id)
    if (!token) return refused(problem === 'tampered' ? 'TAMPERED' : 'NOT_FOUND', `escalation ${id.slice(0, MIN_PREFIX)} is ${problem}; it authorizes nothing`)
    const about = { id, action: token.action, target: token.target }
    const receipt = readPlain(join(dir, `${id}.used`))
    if (token.status === 'pending' && receipt.problem === 'missing') {
      return isExpired(token, nowMs) ? { ...refused('EXPIRED', `expired at ${token.expires_at}`), ...about } : { ...refused('PENDING', 'waiting for the owner'), ...about }
    }
    // Both halves of a confirmation must be there: the receipt alone, or the status alone, is a
    // half-written or hand-edited one.
    const resolvedAt = token.status === 'used' && receipt.bytes ? confirmedAt(id, token, receipt.bytes) : null
    if (resolvedAt === null) return { ...refused('TAMPERED', 'the token and its receipt disagree; it authorizes nothing'), ...about }
    const scope = sealedScope(root, nowMs)
    if (scope.problem || scope.sha256 !== token.scope_sha256) return { ...refused('STALE', 'the scope changed since the owner confirmed this'), ...about }
    // Written so that a time that is not a number, or a confirmation dated ahead of the clock,
    // falls outside the window.
    const age = nowMs - resolvedAt
    if (!(age >= 0 && age <= approvalTtlMs)) return { ...refused('EXPIRED', `the owner confirmed this at ${token.resolved_at} and a confirmation counts for ${Math.round(approvalTtlMs / 60000)} minutes; escalate again if it is still needed`), ...about }
    return { ok: true, code: 'APPROVED', reason: '', ...about }
  } catch (error) {
    return refused('STATUS_ERROR', `the escalation could not be read (${errorName(error)})`)
  }
}

// The targets an approval opens right now: those of the tokens `escalationStatus` rates APPROVED
// whose target the current scope still reads as "not listed". A token naming something the
// scope forbids opens nothing however it came to exist, and one naming something already in
// scope has nothing to open. Never throws; anything unreadable yields no target.
export function approvedTargets(root, nowMs, { approvalTtlMs = APPROVAL_TTL_MS } = {}) {
  try {
    const dir = stateDir(root, ESCALATIONS_DIR)
    if (!dir) return []
    const scope = sealedScope(root, nowMs)
    if (scope.problem) return []
    const targets = tokenIds(dir).flatMap((id) => {
      const status = escalationStatus(root, id, nowMs, { approvalTtlMs })
      if (status.code !== 'APPROVED' || status.id !== id || typeof status.target !== 'string') return []
      const match = matchTarget(scope.loaded, status.target)
      return !match.ok && match.escalatable === true ? [status.target] : []
    })
    return [...new Set(targets)]
  } catch {
    return []
  }
}
