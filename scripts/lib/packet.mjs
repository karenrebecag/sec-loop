export const PACKET_DIR = '.sec-loop/packets'
export const MAX_PACKET_BYTES = 200_000

// Words that carry an opinion about the finding. A verdict or a severity stated in the prompt
// moves the judge's own verdict (arXiv:2606.30587), so a packet that contains one is refused
// instead of sent. Code blocks are skipped: an identifier named `severity` is not an opinion.
const OPINION = [
  /\bseverity\b/i,
  /\bcvss\b/i,
  /\b(critical|high|medium|low)[- ](risk|severity|impact)\b/i,
  /\b(is|it'?s|looks|seems|clearly|definitely|obviously|probably|likely)\s+(a\s+)?(real|exploitable|vulnerable|critical|a false positive|safe|confirmed)\b/i,
  /\bfalse positive\b/i,
  /\b(my|our|the reviewer'?s?|the scanner'?s?)\s+(verdict|assessment|opinion|conclusion)\b/i,
  /\bI\s+(think|believe|am sure|suspect|confirmed)\b/,
  /\bwe\s+(think|believe|confirmed|suspect)\b/i,
]

export function opinionLines(text) {
  let inCode = false
  return text.split('\n').flatMap((line, index) => {
    if (/^\s*(```|~~~)/.test(line)) {
      inCode = !inCode
      return []
    }
    if (inCode || /^( {4}|\t)/.test(line)) return []
    return OPINION.some((pattern) => pattern.test(line)) ? [index + 1] : []
  })
}

export function isPacketPath(rel) {
  return rel.startsWith(`${PACKET_DIR}/`) && rel.endsWith('.md')
}
