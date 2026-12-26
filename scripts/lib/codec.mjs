import { translate } from './goregex.mjs'

// A port of gitleaks' detect/codec: a credential pasted as base64, hex, percent-encoding or
// unicode escapes is still a credential, so the text is decoded and scanned again. Segments keep
// the position each decoded piece had in the original text, which is how a hit found three
// decodings deep is still reported on the right line.

const ENCODINGS = [
  { kind: 1, name: 'percent', pattern: '%[0-9A-Fa-f]{2}(?:.*%[0-9A-Fa-f]{2})?', decode: decodePercent },
  { kind: 2, name: 'unicode', pattern: '(?:(?:U\\+[a-fA-F0-9]{4}(?:\\s|$))+|(?i)(?:\\\\{1,2}u[a-fA-F0-9]{4})+)', decode: decodeUnicode },
  { kind: 4, name: 'hex', pattern: '[0-9A-Fa-f]{32,}', decode: decodeHex },
  { kind: 8, name: 'base64', pattern: '[\\w\\/+-]{16,}={0,2}', decode: decodeBase64 },
].map((encoding, index, all) => ({ ...encoding, precedence: all.length - index }))

const ENCODINGS_RE = new RegExp(translate(ENCODINGS.map((e) => `(?P<${e.name}>${e.pattern})`).join('|')), 'dgu')

const CODE_POINT = new RegExp(translate('U\\+([a-fA-F0-9]{4}).?'), 'dgu')
const MULTI_CODE_POINT = new RegExp(translate('(?:U\\+[a-fA-F0-9]{4}(?:\\s|$))+'), 'gu')
const ESCAPE = new RegExp(translate('(?i)\\\\{1,2}u([a-fA-F0-9]{4})'), 'dgu')
const MULTI_ESCAPE = new RegExp(translate('(?i)(?:\\\\{1,2}u[a-fA-F0-9]{4})+'), 'gu')

const span = (start, end) => ({ start, end })
const overlaps = (a, b) => b.start <= a.end && b.end >= a.start
const contains = (a, b) => a.start <= b.start && b.end <= a.end
const merge = (a, b) => span(Math.min(a.start, b.start), Math.max(a.end, b.end))
const add = (a, b) => span(a.start + b.start, a.end + b.end)
const overflow = (a, b) => {
  const merged = merge(a, b)
  return span(merged.start - a.start, merged.end - a.end)
}

const isPrintable = (byte) => byte > 0x08 && byte < 0x7f
const hexValue = (ch) => (/^[0-9A-Fa-f]$/.test(ch) ? parseInt(ch, 16) : -1)

function decodePercent(encoded) {
  let out = ''
  let index = 0
  while (index < encoded.length) {
    if (encoded[index] === '%' && index + 2 < encoded.length) {
      const high = hexValue(encoded[index + 1])
      const low = hexValue(encoded[index + 2])
      if (high !== -1 && low !== -1) {
        const byte = (high << 4) | low
        if (!isPrintable(byte)) return ''
        out += String.fromCharCode(byte)
        index += 3
        continue
      }
    }
    out += encoded[index]
    index += 1
  }
  return out
}

function decodeHex(encoded) {
  if (encoded.length % 2 !== 0 || !/[0-9]/.test(encoded)) return ''
  let out = ''
  for (let index = 0; index < encoded.length; index += 2) {
    const byte = (hexValue(encoded[index]) << 4) | hexValue(encoded[index + 1])
    if (!isPrintable(byte)) return ''
    out += String.fromCharCode(byte)
  }
  return out
}

const STD_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const RAW_URL_BASE64 = /^[A-Za-z0-9_-]*$/

function decodeBase64(encoded) {
  if (!/[0-9+/\-_]/.test(encoded)) return ''
  const valid = STD_BASE64.test(encoded) || (RAW_URL_BASE64.test(encoded) && encoded.length % 4 !== 1)
  if (!valid) return ''
  const bytes = Buffer.from(encoded, 'base64')
  return bytes.every(isPrintable) ? bytes.toString('latin1') : ''
}

function rune(hex) {
  const cp = parseInt(hex, 16)
  return cp >= 0xd800 && cp <= 0xdfff ? '\ufffd' : String.fromCodePoint(cp)
}

function replaceSequences(encoded, pattern, decodeSequence) {
  const matches = encoded.match(pattern)
  if (!matches) return null
  let out = encoded
  for (const match of matches) {
    const decoded = decodeSequence(match)
    // A function replacement, so `$` in the decoded text is not read as a substitution pattern.
    if (decoded !== '' && decoded !== match) out = out.replace(match, () => decoded)
  }
  return out
}

function decodeMultiCodePoint(sequence) {
  const runes = sequence.split(/\s+/).filter((field) => field.startsWith('U+') && field.length >= 6).map((field) => rune(field.slice(2)))
  return runes.length > 0 ? runes.join('') : sequence
}

function decodeMultiEscape(sequence) {
  const runes = [...sequence.matchAll(ESCAPE)].map((match) => rune(match[1]))
  return runes.length > 0 ? runes.join('') : sequence
}

function decodeIndividual(input, pattern, endOf) {
  const matches = [...input.matchAll(pattern)].reverse()
  return matches.reduce((text, match) => text.slice(0, match.indices[0][0]) + rune(match[1]) + text.slice(endOf(match, text)), input)
}

function decodeUnicode(encoded) {
  const codePoints = replaceSequences(encoded, MULTI_CODE_POINT, decodeMultiCodePoint)
  if (codePoints !== null) return codePoints
  const escapes = replaceSequences(encoded, MULTI_ESCAPE, decodeMultiEscape)
  if (escapes !== null) return escapes

  let result = ''
  if (encoded.search(CODE_POINT) !== -1) {
    result = decodeIndividual(encoded, CODE_POINT, (match, text) => {
      const [, end] = match.indices[0]
      const hexEnd = match.indices[1][1]
      return end !== hexEnd && end < text.length && text[end - 1] === ' ' ? end - 1 : end
    })
  }
  if (result === '' || encoded.search(ESCAPE) !== -1) {
    result = decodeIndividual(result === '' ? encoded : result, ESCAPE, (match) => match.indices[1][1])
  }
  return result === '' ? encoded : result
}

function findEncodingMatches(data) {
  const all = []
  for (const match of data.matchAll(ENCODINGS_RE)) {
    for (const encoding of ENCODINGS) {
      const indices = match.indices.groups[encoding.name]
      if (indices) all.push({ encoding, start: indices[0], end: indices[1] })
    }
  }
  if (all.length === 1) return all
  return all.filter((m, index) => {
    const beaten = (other) => other && overlaps(m, other) && other.encoding.precedence > m.encoding.precedence
    return !beaten(all[index - 1]) && !beaten(all[index + 1])
  })
}

function toOriginal(predecessors, decoded) {
  if (predecessors.length === 0) return decoded
  let encoded = span(0, 0)
  for (const p of predecessors) {
    if (!overlaps(p.decoded, decoded)) continue
    if (contains(p.decoded, decoded)) return p.original
    const shifted = add(p.encoded, overflow(p.decoded, decoded))
    encoded = encoded.end === 0 ? shifted : merge(encoded, shifted)
  }
  return encoded.end === 0 ? decoded : toOriginal(predecessors[0].predecessors, encoded)
}

// Returns [decodedText, segments]. No segments means there was nothing left to decode.
export function decode(data, predecessors) {
  const segments = []
  let shift = 0
  for (const m of data.length === 0 ? [] : findEncodingMatches(data)) {
    const decodedValue = m.encoding.decode(data.slice(m.start, m.end))
    if (decodedValue.length === 0) continue
    const encoded = span(m.start, m.end)
    const inherited = predecessors.filter((p) => overlaps(encoded, p.decoded)).reduce((kinds, p) => kinds | p.encodings, 0)
    segments.push({
      predecessors,
      original: toOriginal(predecessors, encoded),
      encoded,
      decoded: span(m.start + shift, m.start + shift + decodedValue.length),
      decodedValue,
      encodings: m.encoding.kind | inherited,
      depth: predecessors.length > 0 ? 1 + predecessors[0].depth : 1,
    })
    shift += decodedValue.length - (m.end - m.start)
  }
  if (segments.length === 0) return [data, segments]
  let out = ''
  let cursor = 0
  for (const segment of segments) {
    out += data.slice(cursor, segment.encoded.start) + segment.decodedValue
    cursor = segment.encoded.end
  }
  return [out + data.slice(cursor), segments]
}

export function segmentsWithDecodedOverlap(segments, start, end) {
  return segments.filter((segment) => overlaps(segment.decoded, span(start, end)))
}

export function adjustMatchIndex(segments, start, end) {
  const adjusted = toOriginal(segments, span(start, end))
  return [adjusted.start, adjusted.end]
}

export function currentLine(segments, currentRaw) {
  const decoded = segments.map((segment) => segment.decoded).reduce(merge)
  let start = 0
  let end = currentRaw.length
  for (let i = decoded.start; i > -1; i -= 1) {
    if (currentRaw[i] === '\n') {
      start = i
      break
    }
  }
  for (let i = decoded.end; i < end; i += 1) {
    if (currentRaw[i] === '\n') {
      end = i
      break
    }
  }
  return currentRaw.slice(start, end)
}
