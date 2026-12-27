import { realpathSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// What the PreToolUse hook reads out of a Bash command's text: its simple commands as words,
// and whether the whole command is one plain call of this plugin's own CLI.
//
// HACK: a reader, not a shell. It follows quotes, backslashes, comments, redirections, here
// documents and `$( )` / backtick substitutions, and nothing else: no expansion, no aliases, no
// functions, no `case` arms. Text it cannot follow throws, and every caller treats that as a
// deny. Replace it with a real parser if a command it refuses ever has to be let through.

const SEPARATORS = new Set([';', '|', '&', '\n', '(', ')'])
const BLANK = new Set([' ', '\t', '\r'])
// A here document is data for the command it feeds, so its body is not read as commands.
const HEREDOC = /<<-?[ \t]*(["']?)([A-Za-z_][\w.-]*)\1[^\n]*\n[\s\S]*?\n[ \t]*\2(?=[\s)]|$)/g

const unterminated = (what) => new Error(`unterminated ${what}`)

function quoteEnd(text, from, quote) {
  for (let i = from; i < text.length; i += 1) {
    if (text[i] === '\\' && quote !== "'") i += 1
    else if (text[i] === quote) return i
  }
  throw unterminated('quote')
}

// `from` is the first character after `$(`. Returns the index of the matching `)`.
function substitutionEnd(text, from) {
  let depth = 1
  for (let i = from; i < text.length; i += 1) {
    const char = text[i]
    if (char === '\\') i += 1
    else if (char === "'" || char === '"') i = quoteEnd(text, i + 1, char)
    else if (char === '(') depth += 1
    else if (char === ')' && (depth -= 1) === 0) return i
  }
  throw unterminated('substitution')
}

// Returns { segments, nested, redirects }: the words of each simple command with the quoting
// removed, the bodies of the substitutions found (each one a command of its own), and how many
// redirections there were. A substitution stays in its word verbatim, so a caller can tell a
// word that is not literal by its `$` or backtick.
export function readCommand(command) {
  if (typeof command !== 'string') throw new Error('the command is not text')
  const text = command.replace(HEREDOC, ' ')
  const segments = []
  const nested = []
  let words = []
  let word = null
  let skipWord = false
  let redirects = 0
  const endWord = () => {
    if (word !== null && !skipWord) words.push(word)
    if (word !== null) skipWord = false
    word = null
  }
  const endSegment = () => {
    endWord()
    if (words.length > 0) segments.push(words)
    words = []
    skipWord = false
  }
  // Appends the substitution that starts at `i` to the current word and returns its last index.
  const substitution = (i) => {
    const end = text[i] === '`' ? quoteEnd(text, i + 1, '`') : substitutionEnd(text, i + 2)
    nested.push(text.slice(text[i] === '`' ? i + 1 : i + 2, end))
    word = (word ?? '') + text.slice(i, end + 1)
    return end
  }
  const startsSubstitution = (i) => text[i] === '`' || (text[i] === '$' && text[i + 1] === '(')

  for (let i = 0; i < text.length; i += 1) {
    const char = text[i]
    if (char === '\\') {
      if (text[i + 1] !== '\n') word = (word ?? '') + (text[i + 1] ?? '')
      i += 1
    } else if (char === "'") {
      const end = quoteEnd(text, i + 1, "'")
      word = (word ?? '') + text.slice(i + 1, end)
      i = end
    } else if (char === '"') {
      const end = quoteEnd(text, i + 1, '"')
      word ??= ''
      for (let j = i + 1; j < end; j += 1) {
        if (text[j] === '\\') word += text[(j += 1)]
        else if (startsSubstitution(j)) j = substitution(j)
        else word += text[j]
      }
      i = end
    } else if (startsSubstitution(i)) {
      i = substitution(i)
    } else if (char === '#' && word === null) {
      while (i + 1 < text.length && text[i + 1] !== '\n') i += 1
    } else if (char === '<' || char === '>') {
      // A number glued to the operator is a file descriptor, not an argument.
      if (word !== null && /^\d+$/.test(word)) word = null
      endWord()
      redirects += 1
      while (text[i + 1] === '<' || text[i + 1] === '>') i += 1
      const duplicate = /^&(\d+|-)/.exec(text.slice(i + 1))
      if (duplicate) i += duplicate[0].length
      // `<(cmd)` runs a command; anything else names a file, which is not an argument either.
      else if (text[i + 1] !== '(') skipWord = true
    } else if (BLANK.has(char)) {
      endWord()
    } else if (SEPARATORS.has(char)) {
      endSegment()
    } else {
      word = (word ?? '') + char
    }
  }
  endSegment()
  return { segments, nested, redirects }
}

const PLUGIN_ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))))
const OWN_CLI = realpathSync(resolve(PLUGIN_ROOT, 'scripts/sec-loop.mjs'))
const PLUGIN_ROOT_VAR = /^\$(\{CLAUDE_PLUGIN_ROOT\}|CLAUDE_PLUGIN_ROOT(?=\/))/

// The subcommand and arguments when the command is exactly `node <this plugin's sec-loop.mjs>
// <subcommand> ...` and nothing else: no second command, no substitution, no redirection, no
// variable assignment in front. The script is compared by its real path, so a file that is
// merely named sec-loop.mjs does not pass. Anything else, or text that cannot be read, is null.
export function ownCliCall(command, root) {
  try {
    const { segments, nested, redirects } = readCommand(command)
    if (segments.length !== 1 || nested.length !== 0 || redirects !== 0) return null
    const [node, script, subcommand, ...args] = segments[0]
    if (node !== 'node' || typeof script !== 'string' || typeof subcommand !== 'string') return null
    const path = resolve(typeof root === 'string' ? root : '.', script.replace(PLUGIN_ROOT_VAR, PLUGIN_ROOT))
    return realpathSync(path) === OWN_CLI ? { subcommand, args } : null
  } catch {
    return null
  }
}
