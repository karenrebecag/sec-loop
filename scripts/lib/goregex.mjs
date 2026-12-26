// Translates a Go (RE2 syntax) regular expression into the source of a JavaScript RegExp that
// must be compiled with the `u` flag and no others. gitleaks rules are written for Go, and three
// things differ enough to change what a rule matches: `(?i)` can appear mid-pattern and Node 22
// has no inline modifiers, `\s` and `.` cover different characters, and Go counts code points.
// Anything this cannot translate exactly throws, so a rule is dropped loudly instead of silently
// meaning something else.

export class GoRegexError extends Error {}

const GO_SPACE = [[0x09, 0x0a], [0x0c, 0x0d], [0x20, 0x20]]
const WORD = [[0x30, 0x39], [0x41, 0x5a], [0x5f, 0x5f], [0x61, 0x7a]]
const DIGIT = [[0x30, 0x39]]
// Go folds case with Unicode simple folding, which pulls these two into `k` and `s`.
const KELVIN = 0x212a
const LONG_S = 0x17f

const POSIX = {
  alnum: [[0x30, 0x39], [0x41, 0x5a], [0x61, 0x7a]],
  alpha: [[0x41, 0x5a], [0x61, 0x7a]],
  ascii: [[0x00, 0x7f]],
  blank: [[0x09, 0x09], [0x20, 0x20]],
  cntrl: [[0x00, 0x1f], [0x7f, 0x7f]],
  digit: DIGIT,
  graph: [[0x21, 0x7e]],
  lower: [[0x61, 0x7a]],
  print: [[0x20, 0x7e]],
  punct: [[0x21, 0x2f], [0x3a, 0x40], [0x5b, 0x60], [0x7b, 0x7e]],
  space: [[0x09, 0x0d], [0x20, 0x20]],
  upper: [[0x41, 0x5a]],
  word: WORD,
  xdigit: [[0x30, 0x39], [0x41, 0x46], [0x61, 0x66]],
}

const MAX_CODE_POINT = 0x10ffff

function complement(ranges) {
  const out = []
  let next = 0
  for (const [lo, hi] of ranges) {
    if (lo > next) out.push([next, lo - 1])
    next = hi + 1
  }
  return next <= MAX_CODE_POINT ? [...out, [next, MAX_CODE_POINT]] : out
}

const SIMPLE_ESCAPES = { n: 0x0a, r: 0x0d, t: 0x09, f: 0x0c, v: 0x0b, a: 0x07 }

function emitChar(cp) {
  const ch = String.fromCodePoint(cp)
  return /^[A-Za-z0-9_]$/.test(ch) ? ch : `\\u{${cp.toString(16)}}`
}

function emitRanges(ranges, negated) {
  const body = ranges.map(([lo, hi]) => (lo === hi ? emitChar(lo) : `${emitChar(lo)}-${emitChar(hi)}`)).join('')
  return `[${negated ? '^' : ''}${body}]`
}

function overlap([lo, hi], from, to) {
  const start = Math.max(lo, from)
  const end = Math.min(hi, to)
  return start <= end ? [start, end] : null
}

function foldRanges(ranges) {
  const extra = []
  for (const range of ranges) {
    const lower = overlap(range, 0x61, 0x7a)
    const upper = overlap(range, 0x41, 0x5a)
    if (lower) extra.push([lower[0] - 32, lower[1] - 32])
    if (upper) extra.push([upper[0] + 32, upper[1] + 32])
    const has = (cp) => range[0] <= cp && cp <= range[1]
    if (has(0x6b) || has(0x4b) || has(KELVIN)) extra.push([0x6b, 0x6b], [0x4b, 0x4b], [KELVIN, KELVIN])
    if (has(0x73) || has(0x53) || has(LONG_S)) extra.push([0x73, 0x73], [0x53, 0x53], [LONG_S, LONG_S])
    const foldPoint = range[0] === range[1] && (range[0] === KELVIN || range[0] === LONG_S)
    // A range that runs to the end of Unicode already holds every case variant above ASCII.
    if (range[1] > 0x7f && range[1] !== MAX_CODE_POINT && !foldPoint) {
      throw new GoRegexError('case-insensitive match on non-ASCII text')
    }
  }
  return [...ranges, ...extra]
}

function classFor(ranges, scope, negated = false) {
  return emitRanges(scope.i ? foldRanges(ranges) : ranges, negated)
}

function readHex(src, pos) {
  if (src[pos] === '{') {
    const end = src.indexOf('}', pos)
    const digits = src.slice(pos + 1, end)
    if (end === -1 || !/^[0-9A-Fa-f]{1,6}$/.test(digits)) throw new GoRegexError('bad \\x{...} escape')
    return { cp: parseInt(digits, 16), next: end + 1 }
  }
  const digits = src.slice(pos, pos + 2)
  if (!/^[0-9A-Fa-f]{2}$/.test(digits)) throw new GoRegexError('bad \\x escape')
  return { cp: parseInt(digits, 16), next: pos + 2 }
}

// Returns { ranges, next } for an escape that names characters, or throws.
function readEscape(src, pos) {
  const c = src[pos]
  if (c === undefined) throw new GoRegexError('trailing backslash')
  if (c === 'd') return { ranges: DIGIT, next: pos + 1 }
  if (c === 'w') return { ranges: WORD, next: pos + 1 }
  if (c === 's') return { ranges: GO_SPACE, next: pos + 1 }
  if (c === 'D') return { ranges: complement(DIGIT), next: pos + 1 }
  if (c === 'W') return { ranges: complement(WORD), next: pos + 1 }
  if (c === 'S') return { ranges: complement(GO_SPACE), next: pos + 1 }
  if (c === 'x') {
    const { cp, next } = readHex(src, pos + 1)
    return { ranges: [[cp, cp]], next }
  }
  if (c in SIMPLE_ESCAPES) return { ranges: [[SIMPLE_ESCAPES[c], SIMPLE_ESCAPES[c]]], next: pos + 1 }
  if (/[A-Za-z0-9]/.test(c)) throw new GoRegexError(`unsupported escape \\${c}`)
  const cp = src.codePointAt(pos)
  return { ranges: [[cp, cp]], next: pos + String.fromCodePoint(cp).length }
}

function readClass(src, start, scope) {
  let pos = start + 1
  const negated = src[pos] === '^'
  if (negated) pos += 1
  const ranges = []
  let first = true
  while (true) {
    const c = src[pos]
    if (c === undefined) throw new GoRegexError('unterminated character class')
    if (c === ']' && !first) break
    first = false
    if (c === '[' && src[pos + 1] === ':') {
      const end = src.indexOf(':]', pos)
      const name = src.slice(pos + 2, end)
      if (end === -1 || !POSIX[name]) throw new GoRegexError(`unsupported POSIX class ${name}`)
      ranges.push(...POSIX[name])
      pos = end + 2
      continue
    }
    let item
    if (c === '\\') {
      item = readEscape(src, pos + 1)
    } else {
      const cp = src.codePointAt(pos)
      item = { ranges: [[cp, cp]], next: pos + String.fromCodePoint(cp).length }
    }
    const single = item.ranges.length === 1 && item.ranges[0][0] === item.ranges[0][1]
    if (single && src[item.next] === '-' && src[item.next + 1] !== ']' && src[item.next + 1] !== undefined) {
      const hiStart = item.next + 1
      const hi = src[hiStart] === '\\'
        ? readEscape(src, hiStart + 1)
        : { ranges: [[src.codePointAt(hiStart), src.codePointAt(hiStart)]], next: hiStart + String.fromCodePoint(src.codePointAt(hiStart)).length }
      const hiSingle = hi.ranges.length === 1 && hi.ranges[0][0] === hi.ranges[0][1]
      if (!hiSingle || hi.ranges[0][0] < item.ranges[0][0]) throw new GoRegexError('bad character range')
      ranges.push([item.ranges[0][0], hi.ranges[0][0]])
      pos = hi.next
      continue
    }
    ranges.push(...item.ranges)
    pos = item.next
  }
  return { out: classFor(ranges, scope, negated), next: pos + 1 }
}

function readGroupOpen(src, pos, scope) {
  if (src[pos + 1] !== '?') return { out: '(', next: pos + 1, push: { ...scope } }
  const named = /^\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>/.exec(src.slice(pos))
  if (named) return { out: `(?<${named[1]}>`, next: pos + named[0].length, push: { ...scope } }
  const flags = /^\(\?([imsU]*)(?:-([imsU]+))?([:)])/.exec(src.slice(pos))
  if (!flags) throw new GoRegexError('unsupported group syntax')
  const [whole, on, off = '', close] = flags
  if (/[mU]/.test(on + off)) throw new GoRegexError('multiline and ungreedy flags are not supported')
  const changed = {
    i: off.includes('i') ? false : on.includes('i') ? true : scope.i,
    s: off.includes('s') ? false : on.includes('s') ? true : scope.s,
  }
  return close === ':'
    ? { out: '(?:', next: pos + whole.length, push: changed }
    : { out: '', next: pos + whole.length, replace: changed }
}

export function translate(src) {
  const scopes = [{ i: false, s: false }]
  let out = ''
  let pos = 0
  while (pos < src.length) {
    const scope = scopes[scopes.length - 1]
    const c = src[pos]
    if (c === '\\') {
      const e = src[pos + 1]
      if (e === 'b' || e === 'B') out += `\\${e}`
      else if (e === 'A') out += '^'
      else if (e === 'z') out += '$'
      else if (e === 'W') out += classFor(WORD, scope, true)
      else {
        const escape = readEscape(src, pos + 1)
        out += classOrChar(escape.ranges, scope)
        pos = escape.next
        continue
      }
      pos += 2
    } else if (c === '[') {
      const cls = readClass(src, pos, scope)
      out += cls.out
      pos = cls.next
    } else if (c === '(') {
      const group = readGroupOpen(src, pos, scope)
      out += group.out
      pos = group.next
      if (group.push) scopes.push(group.push)
      else scopes[scopes.length - 1] = group.replace
    } else if (c === ')') {
      if (scopes.length === 1) throw new GoRegexError('unbalanced parenthesis')
      scopes.pop()
      out += ')'
      pos += 1
    } else if (c === '.') {
      out += scope.s ? '[^]' : '[^\\n]'
      pos += 1
    } else if ('^$|*+?'.includes(c)) {
      out += c
      pos += 1
    } else if (c === '{') {
      const repeat = /^\{\d+(?:,\d*)?\}/.exec(src.slice(pos))
      out += repeat ? repeat[0] : emitChar(0x7b)
      pos += repeat ? repeat[0].length : 1
    } else {
      const cp = src.codePointAt(pos)
      out += classOrChar([[cp, cp]], scope)
      pos += String.fromCodePoint(cp).length
    }
  }
  if (scopes.length !== 1) throw new GoRegexError('unbalanced parenthesis')
  return out
}

function classOrChar(ranges, scope) {
  const folded = scope.i ? foldRanges(ranges) : ranges
  return folded.length === 1 && folded[0][0] === folded[0][1] ? emitChar(folded[0][0]) : emitRanges(folded, false)
}

export function compile(src) {
  return new RegExp(translate(src), 'u')
}
