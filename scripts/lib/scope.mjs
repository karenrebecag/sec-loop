import { readFileSync } from 'node:fs'
import { isIP } from 'node:net'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

// Single source of the state-dir name: this file is copied byte-identical across the three loop repos.
export const STATE_DIR = '.sec-loop'
export const SCOPE_FILE = `${STATE_DIR}/scope.json`

const SCOPE_VERSION = 2
const ENTRY_TYPES = ['local', 'host', 'ip', 'cidr', 'domain-glob', 'url']
const LOCAL_PREFIX = 'local:'
const CLOUD_METADATA_IPS = ['169.254.169.254', 'fd00:ec2::254', '100.100.100.200']
const CLOUD_METADATA_HOSTS = ['metadata.google.internal', 'metadata.azure.com']
const SENSITIVE_TLDS = ['.gov', '.mil', '.edu', '.int']

// A timestamp with no offset means a different instant on every machine, so an authorization
// could outlive its end date just by being read somewhere else.
const TZ_AWARE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/
const HOST_LABEL = '[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?'
const HOST = new RegExp(`^${HOST_LABEL}(\\.${HOST_LABEL})*$`)
const GLOB_LABEL = '[a-z0-9_*?]([a-z0-9_*?-]*[a-z0-9_*?])?'
const GLOB = new RegExp(`^${GLOB_LABEL}(\\.${GLOB_LABEL})*$`)
const NOT_A_HOST = /[\s/@?#\\:]/

const isNonEmptyString = (value) => typeof value === 'string' && value.trim() !== ''
const isPlainObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value)
const stripDot = (text) => (text.endsWith('.') ? text.slice(0, -1) : text)
const stripBrackets = (text) => text.replace(/^\[(.*)\]$/, '$1')

function parseIpv6(text) {
  if (text.includes('%')) return null
  const cut = text.lastIndexOf(':') + 1
  const tail = text.includes('.') ? parseIp(text.slice(cut)) : null
  const hex = tail ? `${text.slice(0, cut)}${(tail.value >> 16n).toString(16)}:${(tail.value & 0xffffn).toString(16)}` : text
  const [left, right] = hex.split('::')
  const head = left ? left.split(':') : []
  const rest = right ? right.split(':') : []
  const zeros = right === undefined ? [] : Array(8 - head.length - rest.length).fill('0')
  const value = [...head, ...zeros, ...rest].reduce((acc, group) => (acc << 16n) | BigInt(`0x${group}`), 0n)
  // An IPv4-mapped address reaches the same machine as its IPv4 form, so it must hit the same rules.
  return value >> 32n === 0xffffn ? { version: 4, value: value & 0xffffffffn } : { version: 6, value }
}

function parseIp(text) {
  const version = isIP(text)
  if (version === 4) return { version, value: text.split('.').reduce((acc, part) => (acc << 8n) | BigInt(part), 0n) }
  return version === 6 ? parseIpv6(text) : null
}

function parseCidr(text) {
  const match = /^(.+)\/(\d{1,3})$/.exec(text)
  const ip = match ? parseIp(stripBrackets(match[1])) : null
  if (!ip) return null
  const bits = ip.version === 4 ? 32 : 128
  const prefix = Number(match[2])
  return prefix > bits ? null : { version: ip.version, value: ip.value, shift: BigInt(bits - prefix) }
}

// One canonical form for every way of writing a host. The URL parser is what the HTTP client
// will use, so 0xa9fea9fe, 2852039166 and an IDN all compare as the address they resolve to.
function canonicalHost(raw) {
  const bare = stripBrackets(stripDot(raw.trim().toLowerCase()))
  const direct = parseIp(bare)
  if (direct) return { ip: direct }
  if (bare === '' || NOT_A_HOST.test(bare)) return null
  let hostname
  try {
    hostname = new URL(`http://${bare}`).hostname
  } catch {
    return null
  }
  const ip = parseIp(hostname)
  if (ip) return { ip }
  return HOST.test(hostname) ? { host: hostname } : null
}

const hostKey = (parsed) => (parsed.ip ? `ip${parsed.ip.version}:${parsed.ip.value}` : `host:${parsed.host}`)

function isUnder(child, parent) {
  const rel = relative(parent, child)
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

function isPathLike(text) {
  return text.startsWith(LOCAL_PREFIX) || text === '.' || text === '..' || /^(\/|\.\/|\.\.\/)/.test(text)
}

function parseCandidate(candidate, root) {
  if (!isNonEmptyString(candidate)) return null
  const text = candidate.trim()
  if (isPathLike(text)) {
    const path = text.startsWith(LOCAL_PREFIX) ? text.slice(LOCAL_PREFIX.length) : text
    return path === '' ? null : { path: resolve(root, path) }
  }
  if (text.includes('://')) {
    try {
      const url = new URL(text)
      const host = canonicalHost(url.hostname)
      return host ? { url, ...host } : null
    } catch {
      return null
    }
  }
  return canonicalHost(text) ?? canonicalHost(text.replace(/:\d+$/, ''))
}

function detectType(text) {
  if (text.startsWith(LOCAL_PREFIX)) return 'local'
  if (text.includes('://')) return 'url'
  if (parseCidr(text)) return 'cidr'
  if (parseIp(stripBrackets(text))) return 'ip'
  return /[*?]/.test(text) ? 'domain-glob' : 'host'
}

function normalizeEntry(raw) {
  if (isNonEmptyString(raw)) return { target: raw.trim(), type: detectType(raw.trim()) }
  if (!isPlainObject(raw)) return null
  const known = Object.keys(raw).every((key) => key === 'target' || key === 'type')
  if (!known || !isNonEmptyString(raw.target) || !ENTRY_TYPES.includes(raw.type)) return null
  return { target: raw.target.trim(), type: raw.type }
}

function compileGlob(target) {
  const pattern = stripDot(target.toLowerCase())
  if (!/[*?]/.test(pattern) || !GLOB.test(pattern)) return null
  // `*` stops at the dot: a wildcard that crossed labels would let api.example.com.evil.test in.
  const source = pattern.replace(/[.*?]/g, (char) => ({ '.': '\\.', '*': '[^.]+', '?': '[^.]' })[char])
  try {
    const regex = new RegExp(`^${source}$`)
    return (candidate) => candidate.host !== undefined && regex.test(candidate.host)
  } catch {
    return null
  }
}

function compileUrl(target) {
  let base
  try {
    base = new URL(target)
  } catch {
    return null
  }
  const host = canonicalHost(base.hostname)
  if (!host) return null
  const prefix = base.pathname.replace(/\/+$/, '')
  return ({ url, ...candidate }) =>
    url !== undefined &&
    url.protocol === base.protocol &&
    url.port === base.port &&
    hostKey(candidate) === hostKey(host) &&
    (url.pathname === prefix || url.pathname.startsWith(`${prefix}/`))
}

// Returns null for an entry that cannot be compiled. The caller turns that into a deny for the
// whole scope: skipping one bad entry would quietly drop an exclusion the owner wrote.
function compileEntry({ target, type }, root) {
  if (type === 'local') {
    const path = target.startsWith(LOCAL_PREFIX) ? target.slice(LOCAL_PREFIX.length) : target
    if (path.trim() === '') return null
    const base = resolve(root, path)
    return (candidate) => candidate.path !== undefined && isUnder(candidate.path, base)
  }
  if (type === 'host') {
    const host = canonicalHost(target)
    return host?.host ? (candidate) => candidate.host === host.host : null
  }
  if (type === 'ip') {
    const ip = parseIp(stripBrackets(target))
    return ip ? (candidate) => candidate.ip?.version === ip.version && candidate.ip.value === ip.value : null
  }
  if (type === 'cidr') {
    const net = parseCidr(target)
    if (!net) return null
    return (candidate) => candidate.ip?.version === net.version && candidate.ip.value >> net.shift === net.value >> net.shift
  }
  if (type === 'domain-glob') return compileGlob(target)
  return type === 'url' ? compileUrl(target) : null
}

function entriesProblem(list, field, root) {
  if (!Array.isArray(list) || list.length === 0) return `${field} must be a non-empty list`
  const bad = list.findIndex((raw) => {
    const entry = normalizeEntry(raw)
    return !entry || !compileEntry(entry, root)
  })
  return bad === -1 ? null : `${field}[${bad}] is not a valid target entry`
}

function fieldProblem(raw, root) {
  if (!isNonEmptyString(raw.authorized_by)) return 'authorized_by must be a non-empty string'
  if (!isNonEmptyString(raw.authorized_at)) return 'authorized_at must be a non-empty string'
  if (!isNonEmptyString(raw.expires)) return 'expires must be a non-empty string'
  const entries = entriesProblem(raw.targets, 'targets', root) || entriesProblem(raw.out_of_scope, 'out_of_scope', root)
  if (entries) return entries
  const defaults = raw.deny_defaults
  if (!isPlainObject(defaults) || typeof defaults.cloud_metadata !== 'boolean' || typeof defaults.sensitive_tlds !== 'boolean') {
    return 'deny_defaults must set cloud_metadata and sensitive_tlds to true or false'
  }
  if (!Array.isArray(raw.rules) || raw.rules.length === 0 || !raw.rules.every(isNonEmptyString)) {
    return 'rules must be a non-empty list of non-empty strings'
  }
  return null
}

function normalizeScope(raw) {
  return {
    version: SCOPE_VERSION,
    authorized_by: raw.authorized_by,
    authorized_at: raw.authorized_at,
    expires: raw.expires,
    targets: raw.targets.map(normalizeEntry),
    out_of_scope: raw.out_of_scope.map(normalizeEntry),
    deny_defaults: { cloud_metadata: raw.deny_defaults.cloud_metadata, sensitive_tlds: raw.deny_defaults.sensitive_tlds },
    rules: [...raw.rules],
  }
}

const unconfigured = (code, reason) => ({ configured: false, ok: false, code, reason })

function readRaw(root) {
  let text
  try {
    text = readFileSync(join(root, SCOPE_FILE), 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') {
      return { denied: unconfigured('SCOPE_MISSING', `no ${SCOPE_FILE}: the owner has not authorized this repository`) }
    }
    return { denied: unconfigured('SCOPE_UNREADABLE', `${SCOPE_FILE} cannot be read (${error?.code || 'error'})`) }
  }
  try {
    return { raw: JSON.parse(text) }
  } catch {
    return { denied: unconfigured('SCOPE_PARSE', `${SCOPE_FILE} is not valid JSON`) }
  }
}

function decide(root, nowMs) {
  const { raw, denied } = readRaw(root)
  if (denied) return denied
  if (!isPlainObject(raw)) return unconfigured('SCOPE_TYPE', `${SCOPE_FILE} must hold a JSON object`)
  // A v1 file has no exclusions and no deny defaults, so reading it as an allow would grant
  // more than its author ever reviewed.
  if (raw.version !== SCOPE_VERSION) {
    return unconfigured('SCOPE_VERSION', `${SCOPE_FILE} must declare "version": ${SCOPE_VERSION}; rewrite it from the template`)
  }
  const base = resolve(root)
  const problem = fieldProblem(raw, base)
  if (problem) return { configured: true, ok: false, code: 'SCOPE_FIELD', reason: `scope: ${problem}`, scope: raw, root: base }

  const denyWith = (code, reason) => ({ configured: true, ok: false, code, reason, scope: normalizeScope(raw), root: base })
  const expires = TZ_AWARE.test(raw.expires.trim()) ? Date.parse(raw.expires.trim()) : Number.NaN
  if (Number.isNaN(expires)) return denyWith('SCOPE_TIME', 'scope expires must be an ISO-8601 date and time with an explicit offset (Z or +hh:mm)')
  if (!Number.isFinite(nowMs)) return denyWith('SCOPE_TIME', 'the current time is not known, so the expiry cannot be checked')
  if (expires <= nowMs) return denyWith('SCOPE_EXPIRED', `scope expired on ${raw.expires}`)
  return { configured: true, ok: true, code: 'SCOPE_OK', reason: '', scope: normalizeScope(raw), root: base }
}

// The only reader of the authorization. It reads scope.json and nothing else: a draft the loop
// wrote for the owner to review (scope.candidate.json) must never count as an authorization.
export function loadScope(root, nowMs) {
  try {
    return decide(root, nowMs)
  } catch (error) {
    return unconfigured('SCOPE_UNREADABLE', `${SCOPE_FILE} could not be loaded (${error?.code || error?.name || 'error'})`)
  }
}

const METADATA_IP_KEYS = CLOUD_METADATA_IPS.map((ip) => hostKey({ ip: parseIp(ip) }))

function denyDefaultReason(candidate, defaults) {
  if (candidate.path !== undefined) return null
  if (defaults?.cloud_metadata !== false) {
    const hit = candidate.ip ? METADATA_IP_KEYS.includes(hostKey(candidate)) : CLOUD_METADATA_HOSTS.includes(candidate.host)
    if (hit) return 'it is a cloud metadata endpoint'
  }
  if (defaults?.sensitive_tlds !== false && candidate.host !== undefined) {
    const tld = SENSITIVE_TLDS.find((suffix) => candidate.host.endsWith(suffix))
    if (tld) return `${tld} domains are never tested without an explicit opt-out`
  }
  return null
}

const verdict = (ok, code, reason, escalatable = false) => ({ ok, code, reason, escalatable })

function compileAll(entries, root) {
  if (!Array.isArray(entries) || entries.length === 0) return null
  const matchers = entries.map((entry) => (isPlainObject(entry) && ENTRY_TYPES.includes(entry.type) && isNonEmptyString(entry.target) ? compileEntry(entry, root) : null))
  return matchers.every(Boolean) ? matchers : null
}

// Decides ONE candidate. A request that redirects is several candidates: the caller runs this
// again for every hop, because a host that is in scope can redirect to one that is not.
//
// Only "nobody listed this yet" is escalatable. What the owner excluded, and what the deny
// defaults cover, is refused without asking: an agent that could ask its way past an exclusion
// would turn every exclusion into a prompt.
export function matchTarget(decision, candidate) {
  try {
    if (!isPlainObject(decision) || decision.configured !== true || decision.ok !== true) {
      return verdict(false, decision?.code || 'SCOPE_MISSING', decision?.reason || 'there is no valid scope')
    }
    const { scope, root } = decision
    const forbidden = isPlainObject(scope) && typeof root === 'string' ? compileAll(scope.out_of_scope, root) : null
    const allowed = forbidden ? compileAll(scope.targets, root) : null
    if (!forbidden || !allowed) return verdict(false, 'SCOPE_FIELD', 'the scope decision is malformed')

    const parsed = parseCandidate(candidate, root)
    if (!parsed) return verdict(false, 'SCOPE_DENY_FORBIDDEN', 'the candidate is not a path, host, address or URL that can be checked')
    const excluded = forbidden.findIndex((matches) => matches(parsed))
    if (excluded !== -1) {
      return verdict(false, 'SCOPE_DENY_FORBIDDEN', `${candidate} is out of scope (${scope.out_of_scope[excluded].target})`)
    }
    const byDefault = denyDefaultReason(parsed, scope.deny_defaults)
    if (byDefault) return verdict(false, 'SCOPE_DENY_FORBIDDEN', `${candidate} is refused: ${byDefault}`)
    if (allowed.some((matches) => matches(parsed))) return verdict(true, 'SCOPE_OK', '')
    return verdict(false, 'SCOPE_DENY_UNAUTHORIZED', `${candidate} is not listed in the scope targets`, true)
  } catch {
    return verdict(false, 'SCOPE_DENY_FORBIDDEN', 'the candidate could not be checked')
  }
}
