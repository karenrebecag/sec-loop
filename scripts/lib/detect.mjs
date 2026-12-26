import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { adjustMatchIndex, currentLine, decode, segmentsWithDecodedOverlap } from './codec.mjs'

// A port of gitleaks' detection loop (detect/detect.go) over its pinned default rules. The order
// of the steps is theirs and matters: keyword prefilter, regex, secret group, entropy, global
// allowlists, rule allowlists, then the generic-rule dedupe. scripts/build/parity.mjs checks the
// result against the gitleaks binary.

const RULES_FILE = join(dirname(fileURLToPath(import.meta.url)), 'rules', 'gitleaks.json')
const ALLOW_SIGNATURE = 'gitleaks:allow'
export const MAX_DECODE_DEPTH = 5

const compileOne = (source, flags = 'u') => (source ? new RegExp(source, flags) : null)

function compileAllowlist(raw) {
  return { ...raw, paths: compileOne(raw.paths), regexes: compileOne(raw.regexes) }
}

export function loadRules(file = RULES_FILE) {
  const data = JSON.parse(readFileSync(file, 'utf8'))
  return {
    version: data.version,
    allowlists: data.allowlists.map(compileAllowlist),
    rules: data.rules.map((rule) => ({
      ...rule,
      regex: compileOne(rule.regex),
      regexAll: compileOne(rule.regex, 'gu'),
      path: compileOne(rule.path),
      allowlists: rule.allowlists.map(compileAllowlist),
    })),
  }
}

// gitleaks divides by the byte length while counting characters; the two only differ outside
// ASCII, and the quirk is kept so thresholds mean the same thing here.
export function shannonEntropy(data) {
  if (data === '') return 0
  const counts = new Map()
  for (const char of data) counts.set(char, (counts.get(char) || 0) + 1)
  const inverse = 1 / Buffer.byteLength(data)
  let entropy = 0
  for (const count of counts.values()) {
    const frequency = count * inverse
    entropy -= frequency * Math.log2(frequency)
  }
  return entropy
}

function newlineIndices(raw) {
  const indices = []
  for (let i = raw.indexOf('\n'); i !== -1; i = raw.indexOf('\n', i + 1)) indices.push(i)
  return indices
}

// Mirrors detect/location.go, including that a match starting on a newline belongs to the next
// line and that the line text keeps its leading newline.
function locate(newlines, raw, start, end) {
  const loc = { startLine: 0, startLineIndex: 0, endLineIndex: 0 }
  const stops = newlines.length > 0 ? newlines : [raw.length]
  let previous = 0
  let lineSet = false
  stops.forEach((stop, lineNumber) => {
    if (previous <= start && start < stop) {
      lineSet = true
      loc.startLine = lineNumber
      loc.startLineIndex = previous
      loc.endLineIndex = stop
    }
    if (previous < end && end <= stop) loc.endLineIndex = stop
    previous = stop
  })
  if (!lineSet) {
    loc.startLine = stops.length
    let i = 0
    while (end + i < raw.length && raw[end + i] !== '\n' && raw[end + i] !== '\r') i += 1
    loc.endLineIndex = end + i
  }
  return loc
}

const pathAllowed = (allowlist, path) => path !== '' && allowlist.paths !== null && allowlist.paths.test(path)

function fileAllowed(allowlists, path) {
  if (path === '') return false
  return allowlists.some((a) => {
    if (a.condition !== 'AND') return pathAllowed(a, path)
    // Content checks need a finding, so an allowlist that has them is decided later.
    if (a.regexes !== null || a.stopwords.length > 0) return false
    return a.paths === null || pathAllowed(a, path)
  })
}

function findingAllowed(allowlists, finding, path, line) {
  return allowlists.some((a) => {
    const target = a.regexTarget === 'match' ? finding.match : a.regexTarget === 'line' ? line : finding.secret
    const regexAllowed = target !== '' && a.regexes !== null && a.regexes.test(target)
    const secret = finding.secret.toLowerCase()
    const stopword = secret !== '' && a.stopwords.some((word) => secret.includes(word))
    if (a.condition !== 'AND') return regexAllowed || stopword
    const checks = [
      ...(a.paths !== null ? [pathAllowed(a, path)] : []),
      ...(a.regexes !== null ? [regexAllowed] : []),
      ...(a.stopwords.length > 0 ? [stopword] : []),
    ]
    return checks.every(Boolean)
  })
}

function trimNewlines(text) {
  return text.replace(/^\n+/, '').replace(/\n+$/, '')
}

function extractSecret(rule, match) {
  const groups = rule.regex.exec(match)
  if (!groups || groups.length < 2) return match
  if (rule.secretGroup > 0) return groups.length <= rule.secretGroup ? null : groups[rule.secretGroup] || ''
  return groups.slice(1).find((group) => group) || match
}

function detectRule(config, rule, raw, current, segments, path, newlines) {
  if (fileAllowed(rule.allowlists, path)) return []
  if (rule.path !== null) {
    const matchesPath = rule.path.test(path)
    if (rule.regex === null && segments.length === 0) {
      return matchesPath ? [{ rule: rule.id, line: 0, match: `file detected: ${path}`, secret: '' }] : []
    }
    if (!matchesPath) return []
  }
  if (rule.regex === null) return []

  const findings = []
  for (const found of current.matchAll(rule.regexAll)) {
    const match = trimNewlines(found[0])
    let start = found.index
    let end = found.index + found[0].length
    let decodedLine = ''
    let tags = []
    if (segments.length > 0) {
      const touched = segmentsWithDecodedOverlap(segments, start, end)
      // No decoded text in the match means an earlier pass already reported it.
      if (touched.length === 0) continue
      ;[start, end] = adjustMatchIndex(touched, start, end)
      decodedLine = currentLine(touched, current)
      tags = ['decoded']
    } else {
      end = start + match.length
    }
    const loc = locate(newlines, raw, start, end)
    const line = raw.slice(loc.startLineIndex, Math.max(loc.endLineIndex, end))
    if (line.includes(ALLOW_SIGNATURE)) continue

    const secret = extractSecret(rule, match)
    if (secret === null) continue
    const entropy = shannonEntropy(secret)
    if (rule.entropy !== 0 && entropy <= rule.entropy) continue

    const finding = { rule: rule.id, line: loc.startLine + 1, match, secret, entropy, tags }
    const allowlistLine = decodedLine === '' ? line : decodedLine
    if (findingAllowed(config.allowlists, finding, path, allowlistLine)) continue
    if (findingAllowed(rule.allowlists, finding, path, allowlistLine)) continue
    findings.push(finding)
  }
  return findings
}

const isGeneric = (finding) => finding.rule.toLowerCase().includes('generic')

// A generic rule often fires on the same text as a specific one; the specific one wins.
function dropShadowedGenerics(findings) {
  return findings.filter((f) => !isGeneric(f) || !findings.some((other) =>
    other.line === f.line && other.rule !== f.rule && other.secret.includes(f.secret) && !isGeneric(other)))
}

let cached
export function defaultRules() {
  cached ??= loadRules()
  return cached
}

// Returns findings as { rule, line, match, secret, entropy, tags }. `path` is the file the text
// came from; leave it empty for text with no file, which is how gitleaks treats stdin.
export function detect(raw, { path = '', config = defaultRules(), maxDecodeDepth = MAX_DECODE_DEPTH } = {}) {
  if (fileAllowed(config.allowlists, path)) return []
  const newlines = newlineIndices(raw)
  const findings = []
  let current = raw
  let segments = []
  for (let depth = 0; ; ) {
    const lowered = current.toLowerCase()
    for (const rule of config.rules) {
      if (rule.keywords.length > 0 && !rule.keywords.some((keyword) => lowered.includes(keyword))) continue
      findings.push(...detectRule(config, rule, raw, current, segments, path, newlines))
    }
    depth += 1
    if (depth > maxDecodeDepth) break
    ;[current, segments] = decode(current, segments)
    if (segments.length === 0) break
  }
  return dropShadowedGenerics(findings)
}
