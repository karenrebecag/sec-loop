import { lstatSync } from 'node:fs'
import { basename, join } from 'node:path'
import { approvedTargets } from './escalation.mjs'
import { SCOPE_FILE, loadScope, matchTarget } from './scope.mjs'
import { scopeBindingDecision } from './scope-guard.mjs'
import { ownCliCall, readCommand } from './shell-words.mjs'

// The egress gate. `sec-loop.mjs target` answers whether a host is in scope, but only when the
// session chooses to ask. This runs on every Bash call instead, so a network command reaches a
// host only after the scope was read for it.
//
// HACK: text extraction, the same ceiling as state-guard.mjs. It sees a URL written in the
// command and a host given as an argument to a tool in TOOLS. It does not see a host held in a
// variable set elsewhere, built from base64 or printf, read from a file (`nmap -iL`, a script,
// a here document fed to a shell), reached through a redirect (`curl -L`), an ssh forward or
// config, or any tool that is not listed (git, npm, pip, python, rsync). It also cannot tell a
// URL that is fetched from one that is only mentioned, so a URL in a commit message is checked
// like any other. Move to an OS egress sandbox with a per-connection policy (what OpenShell
// does in the reference repo) once a run is left unattended against anything but local code:
// only there is the connection itself what gets checked.

const URL_IN_TEXT = /\b(?:https?|wss?|ftps?|sftp|scp|ssh|telnet):\/\/[^\s'"<>`|;&)\\]+/gi
const ASSIGNMENT = /^[A-Za-z_]\w*=/
const KEYWORDS = new Set(['if', 'then', 'else', 'elif', 'do', 'while', 'until', '!', '{', 'time'])
const WRAPPERS = new Set(['sudo', 'doas', 'env', 'command', 'exec', 'builtin', 'nohup', 'nice', 'timeout', 'stdbuf', 'caffeinate', 'xargs', 'watch'])
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'eval'])
const DNS_WORDS = new Set(['a', 'aaaa', 'any', 'axfr', 'ixfr', 'caa', 'cname', 'dnskey', 'ds', 'hinfo', 'https', 'mx', 'naptr', 'ns', 'nsec', 'ptr', 'soa', 'srv', 'svcb', 'tlsa', 'txt', 'in', 'ch', 'hs'])
const MAX_NESTING = 4
const NONE = new Set()

const isNumber = (word) => /^\d+(-\d+)?$/.test(word)
const withScheme = (scheme) => (word) => (word.includes('://') ? word : `${scheme}://${word}`)
// [user@]host, [user@]host:path and [user@][v6]:path, down to the host.
const bareHost = (spec) => {
  const rest = spec.replace(/^[^@/]*@/, '')
  return rest.startsWith('[') ? rest.slice(1).split(']')[0] : rest
}
// The same, for the tools that put a path after a colon (scp, sftp).
const remoteHost = (spec) => {
  const rest = spec.replace(/^[^@/]*@/, '')
  return rest.startsWith('[') ? rest.slice(1).split(']')[0] : rest.split(':')[0]
}
const firstHost = ({ positionals }) => positionals.slice(0, 1).map(bareHost)
// host [port]: the first word is the host even when it is a number (2852039166 is an address);
// a later word is checked too unless it can only be a port.
const hostThenPorts = ({ positionals }) => positionals.filter((word, index) => index === 0 || !isNumber(word)).map(bareHost)

// For each tool: `values` are the options that take the next word (so it is not a host), `hosts`
// the options whose value is itself a target, `cluster` whether single-dash options combine the
// getopt way (-sSLo out), and `pick` what the remaining arguments name. An option missing from
// `values` only costs a prompt: its value is then checked as if it were a host.
const TOOLS = {
  curl: {
    cluster: true,
    values: new Set([...'AbcCdDeEFHKmoPQrtTuUwXyYz'].map((letter) => `-${letter}`).concat(['--data', '--data-raw', '--data-binary', '--data-urlencode', '--json', '--header', '--output', '--output-dir', '--request', '--user', '--user-agent', '--referer', '--cookie', '--cookie-jar', '--form', '--max-time', '--connect-timeout', '--retry', '--retry-delay', '--retry-max-time', '--max-redirs', '--limit-rate', '--write-out', '--cacert', '--cert', '--key', '--upload-file', '--range', '--config', '--interface', '--proto'])),
    hosts: new Set(['-x', '--proxy', '--preproxy', '--socks4', '--socks4a', '--socks5', '--socks5-hostname', '--url', '--resolve', '--connect-to']),
    pick: ({ positionals }) => positionals.map(withScheme('http')),
  },
  wget: {
    cluster: true,
    values: new Set([...'aoOPtTwQUeiBDARIXl'].map((letter) => `-${letter}`).concat(['--output-document', '--output-file', '--directory-prefix', '--tries', '--timeout', '--wait', '--user-agent', '--header', '--post-data', '--post-file', '--user', '--password', '--input-file', '--method', '--body-data'])),
    pick: ({ positionals }) => positionals.map(withScheme('http')),
  },
  http: { cluster: true, values: new Set(['-a', '--auth', '-A', '--auth-type', '-o', '--output', '-p', '--print', '-s', '--style', '--session', '--session-read-only', '--proxy', '--verify', '--cert', '--cert-key', '--timeout', '--max-redirects']), pick: httpieUrl('http') },
  https: { cluster: true, values: new Set(['-a', '--auth', '-A', '--auth-type', '-o', '--output', '-p', '--print', '-s', '--style', '--session', '--session-read-only', '--proxy', '--verify', '--cert', '--cert-key', '--timeout', '--max-redirects']), pick: httpieUrl('https') },
  nc: { cluster: true, values: new Set([...'bGHIiJKLOPpqsTVwXeMm'].map((letter) => `-${letter}`)), hosts: new Set(['-x', '--proxy']), pick: netcatHost },
  ssh: { cluster: true, values: new Set([...'BbcDEeFIiLlmOoPpQRSw'].map((letter) => `-${letter}`)), hosts: new Set(['-J', '-W']), pick: firstHost },
  scp: {
    cluster: true,
    values: new Set([...'cDFilPoSX'].map((letter) => `-${letter}`)),
    hosts: new Set(['-J']),
    pick: ({ positionals }) => positionals.filter((word) => word.includes('://') || /^(?:[^@/:]+@)?(?:\[[^\]]+\]|[^/:]+):/.test(word)).map((word) => (word.includes('://') ? word : remoteHost(word))),
  },
  sftp: { cluster: true, values: new Set([...'BbcDFiJlPoRSsX'].map((letter) => `-${letter}`)), pick: ({ positionals }) => positionals.slice(0, 1).map((word) => (word.includes('://') ? word : remoteHost(word))) },
  telnet: { cluster: true, values: new Set([...'SXbeklns'].map((letter) => `-${letter}`)), pick: hostThenPorts },
  nmap: {
    cluster: false,
    values: new Set(['-p', '-e', '-S', '-g', '-D', '-iL', '-iR', '-oN', '-oX', '-oG', '-oA', '-oS', '-oM', '--script', '--script-args', '--script-args-file', '--top-ports', '--max-rate', '--min-rate', '--exclude', '--excludefile', '--dns-servers', '--source-port', '--data-length', '--ttl', '--host-timeout', '--max-retries', '--min-parallelism', '--max-parallelism', '--scan-delay', '--max-scan-delay', '--version-intensity', '--proxies', '--datadir', '--stylesheet', '--mtu']),
    pick: ({ positionals }) => positionals,
  },
  dig: {
    cluster: true,
    values: new Set([...'bcfkpty'].map((letter) => `-${letter}`)),
    hosts: new Set(['-q', '-x']),
    pick: ({ positionals }) => positionals.filter((word) => !word.startsWith('+') && !DNS_WORDS.has(word.toLowerCase())).map((word) => word.replace(/^@/, '')),
  },
  nslookup: { cluster: false, pick: ({ positionals }) => positionals.filter((word) => word !== '-') },
  host: { cluster: true, values: new Set([...'cNRtWm'].map((letter) => `-${letter}`)), pick: ({ positionals }) => positionals },
  // What ping's options take differs between systems, so when one of them swallowed the host
  // the last word stands in for it.
  ping: { cluster: true, values: new Set([...'cGgiIklMmPpQSsTtWwz'].map((letter) => `-${letter}`)), pick: ({ positionals, args }) => (positionals.length > 0 ? positionals : args.slice(-1).filter((word) => !word.startsWith('-'))) },
  openssl: { cluster: false, when: (args) => args[0] === 's_client', hosts: new Set(['-connect', '-proxy', '-host']), pick: () => [] },
}
TOOLS.httpie = TOOLS.http
TOOLS.ncat = TOOLS.nc
TOOLS.netcat = TOOLS.nc
TOOLS.ping6 = TOOLS.ping

function httpieUrl(scheme) {
  return ({ positionals }) =>
    positionals
      .filter((word) => !/^[A-Z]+$/.test(word))
      .slice(0, 1)
      .map((word) => withScheme(scheme)(word.startsWith(':') ? `localhost${word}` : word))
}

// A listener reaches nobody.
function netcatHost(parsed) {
  return parsed.args.some((arg) => arg === '--listen' || /^-[A-Za-z]*l/.test(arg)) ? [] : hostThenPorts(parsed)
}

// `--resolve host:port:addr` sends the request to addr; `--connect-to h1:p1:h2:p2` sends it to h2.
function flaggedTargets(flag, value) {
  if (flag === '--resolve') return value.replace(/^[^:]*:[^:]*:/, '').split(',').map((addr) => addr.replace(/^\[(.*)\]$/, '$1'))
  if (flag === '--connect-to') return [value.split(':')[2] ?? '']
  if (flag === '-J') return value.split(',').map(bareHost)
  return [bareHost(value)]
}

function parseArgs(args, { values = NONE, hosts = NONE, cluster }) {
  const positionals = []
  const flagged = []
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    if (arg === '--') return { args, flagged, positionals: [...positionals, ...args.slice(i + 1)] }
    if (!arg.startsWith('-') || arg === '-') {
      positionals.push(arg)
      continue
    }
    const equals = arg.startsWith('--') ? arg.indexOf('=') : -1
    const flag = equals === -1 ? arg : arg.slice(0, equals)
    if (hosts.has(flag)) flagged.push(...flaggedTargets(flag, equals === -1 ? (args[(i += 1)] ?? '') : arg.slice(equals + 1)))
    else if (values.has(flag)) i += equals === -1 ? 1 : 0
    else if (cluster && !arg.startsWith('--')) {
      // -sSLo out: the first letter that takes a value takes the rest of the word, or the next one.
      const at = [...arg].findIndex((letter, index) => index > 0 && (values.has(`-${letter}`) || hosts.has(`-${letter}`)))
      if (at === -1) continue
      const value = arg.slice(at + 1) || (args[(i += 1)] ?? '')
      if (hosts.has(`-${arg[at]}`)) flagged.push(...flaggedTargets(`-${arg[at]}`, value))
    }
  }
  return { args, flagged, positionals }
}

function segmentTargets(words, depth) {
  const start = words.findIndex((word) => !KEYWORDS.has(word) && !ASSIGNMENT.test(word))
  if (start === -1) return []
  const known = (word) => Object.hasOwn(TOOLS, basename(word)) || SHELLS.has(basename(word))
  // Behind a wrapper (sudo -u bob curl ...) the tool is the first known name that follows.
  const at = WRAPPERS.has(basename(words[start])) ? words.findIndex((word, index) => index > start && known(word)) : start
  if (at === -1) return []
  const name = basename(words[at])
  const args = words.slice(at + 1)
  if (SHELLS.has(name)) return args.filter((arg) => !arg.startsWith('-')).flatMap((arg) => commandTargets(arg, depth + 1))
  const tool = Object.hasOwn(TOOLS, name) ? TOOLS[name] : null
  if (!tool || (tool.when && !tool.when(args))) return []
  const parsed = parseArgs(args, tool)
  return [...parsed.flagged, ...tool.pick(parsed)].filter((candidate) => candidate !== '').map((candidate) => ({ tool: name, candidate }))
}

function commandTargets(command, depth = 0) {
  if (depth > MAX_NESTING) throw new Error('the command nests too deep to read')
  const { segments, nested } = readCommand(command)
  return [...segments.flatMap((words) => segmentTargets(words, depth)), ...nested.flatMap((body) => commandTargets(body, depth + 1))]
}

// Every target the command names: [{ tool, candidate }]. Throws on text it cannot read.
export function egressTargets(command) {
  const urls = (command.match(URL_IN_TEXT) ?? []).map((url) => ({ tool: 'url', candidate: url.replace(/[.,]+$/, '') }))
  const seen = new Set()
  return [...urls, ...commandTargets(command)].filter(({ candidate }) => !seen.has(candidate) && seen.add(candidate))
}

// A small IPv4 block is checked address by address: matchTarget decides one candidate, and one
// excluded address inside an allowed block must still refuse the scan. Larger blocks and
// ranges stay one candidate, which matchTarget refuses as not checkable.
function addresses(candidate) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(2[4-9]|3[0-2])$/.exec(candidate)
  const octets = match ? match.slice(1, 5).map(Number) : []
  if (!match || octets.some((octet) => octet > 255)) return [candidate]
  const size = 2 ** (32 - Number(match[5]))
  const base = octets[3] - (octets[3] % size)
  return Array.from({ length: size }, (_, offset) => `${octets[0]}.${octets[1]}.${octets[2]}.${base + offset}`)
}

const FORBIDDEN_TAIL = 'This is refused in every permission mode. Leave that target alone and do not look for another way to reach it.'
const escalateTail = (candidate) => `Do not proceed and do not reach it another way: ask the owner with \`sec-loop.mjs escalate --action <action> --target ${candidate} --reason "<why>"\` and stop until they have confirmed.`

// A request names one host, one address or one URL: a block or a wildcard is refused when it is
// asked for, so no approval is ever read as one.
const APPROVABLE_TYPES = ['host', 'ip', 'url']

// Whether an approval the owner confirmed opens this candidate. The comparison is matchTarget's
// own: the real scope decision with its targets replaced by the one approved target, so the
// exclusions and the deny defaults still decide first and an approval can only stand in for a
// missing entry. The tokens are read on the first unlisted candidate, not before.
function approvalCheck(loaded, root, nowMs) {
  let decisions
  return (candidate) => {
    decisions ??= approvedTargets(root, nowMs).flatMap((target) =>
      APPROVABLE_TYPES.map((type) => ({ ...loaded, scope: { ...loaded.scope, targets: [{ target, type }] } }))
        // Kept only when the entry opens the very target the owner read and confirmed.
        .filter((decision) => matchTarget(decision, target).ok === true),
    )
    return decisions.some((decision) => matchTarget(decision, candidate).ok === true)
  }
}

function verdictFor(loaded, sealed, isApproved, { tool, candidate }) {
  // A variable or a substitution in the host's place is a host this gate cannot read.
  if (/[$`]/.test(candidate)) {
    return { level: 'forbidden', reason: `sec-loop cannot check \`${candidate}\` (${tool}) against the scope: it is not written out. Write the host or URL literally. ${FORBIDDEN_TAIL}` }
  }
  if (!sealed.ok) return { level: 'forbidden', reason: `sec-loop: there is no valid scope (${sealed.reason}), so ${candidate} cannot be reached. ${FORBIDDEN_TAIL}` }
  const refusals = addresses(candidate)
    .map((address) => ({ address, match: matchTarget(loaded, address) }))
    .filter(({ match }) => !match.ok)
  // What the scope forbids is settled before any approval is looked at.
  const forbidden = refusals.find(({ match }) => match.escalatable !== true)
  if (forbidden) return { level: 'forbidden', reason: `sec-loop: ${forbidden.match.reason}. ${FORBIDDEN_TAIL}` }
  const unlisted = refusals.find(({ address }) => !isApproved(address))
  return unlisted ? { level: 'unauthorized', reason: `sec-loop: ${unlisted.match.reason}. ${escalateTail(candidate)}` } : { level: 'allowed', reason: '' }
}

const allow = { deny: false, ask: false, reason: '' }

// { deny, ask, reason }. `deny` is a target the scope forbids (excluded, cloud metadata, a
// sensitive domain, or not checkable) and holds in every permission mode. `ask` is a target
// nobody listed yet: the hook asks where a person answers and denies where nobody does, unless
// the owner confirmed an escalation for it under this scope and the approval window is open.
export function egressDecision({ toolName, toolInput, root, nowMs } = {}) {
  try {
    if (toolName !== 'Bash' || typeof root !== 'string' || root === '') return allow
    // No scope file: this repository is not under sec-loop's authorization, so nothing is gated.
    if (!lstatSync(join(root, SCOPE_FILE), { throwIfNoEntry: false })) return allow
    const command = typeof toolInput === 'object' && toolInput !== null ? toolInput.command : undefined
    if (typeof command !== 'string') return allow
    // `sec-loop.mjs target <host>` and `escalate --target <host>` name a host to ask about it.
    if (ownCliCall(command, root)) return allow
    const targets = egressTargets(command)
    if (targets.length === 0) return allow
    const loaded = loadScope(root, nowMs)
    const sealed = loaded.ok ? scopeBindingDecision(root) : loaded
    const isApproved = approvalCheck(loaded, root, nowMs)
    const verdicts = targets.map((target) => verdictFor(loaded, sealed, isApproved, target))
    const forbidden = verdicts.find((verdict) => verdict.level === 'forbidden')
    if (forbidden) return { deny: true, ask: false, reason: forbidden.reason }
    const unauthorized = verdicts.find((verdict) => verdict.level === 'unauthorized')
    return unauthorized ? { deny: false, ask: true, reason: unauthorized.reason } : allow
  } catch (error) {
    return { deny: true, ask: false, reason: `sec-loop could not read this command (${error?.message || 'error'}), so it cannot tell which hosts it reaches. It is refused rather than let past unchecked: rewrite it as plain commands.` }
  }
}
