import { createHash, randomBytes } from 'node:crypto'
import { closeSync, constants, fstatSync, linkSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { SCOPE_FILE, STATE_DIR, loadScope } from './scope.mjs'

// The authorization is stored where the agent cannot write it and changes only when the owner
// confirms it directly (OWASP LLM03). The agent drafts the candidate; `importScope` is the
// owner's step. This file is copied byte-identical across the three loop repos.
export const CANDIDATE_FILE = `${STATE_DIR}/scope.candidate.json`
// The hash of the bytes the owner authorized, recorded at import and compared at every gate, so
// a scope file changed by a write the gate below did not see stops being an authorization.
export const HASH_FILE = `${STATE_DIR}/scope.sha256`

const MAX_COMMAND_CHARS = 20000
const ESCALATION = `The authorization file ${SCOPE_FILE} is owner-only. Draft ${CANDIDATE_FILE} instead and ask the owner to run \`sec-loop.mjs scope import --confirm\`.`
const IMPORT_ESCALATION = `Only the owner turns a draft into an authorization. Leave ${CANDIDATE_FILE} in place and ask the owner to run \`sec-loop.mjs scope import --confirm\` themselves.`
const TOO_LONG = `This command is longer than ${MAX_COMMAND_CHARS} characters, too long to check for a write to ${SCOPE_FILE}. Split it, or put it in a script the owner can read.`

const allow = { deny: false, reason: '' }
const denyWith = (reason) => ({ deny: true, reason })

const escaped = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
// The recorded hash is owner-only like the scope: an agent that could write it could re-seal a
// scope it changed.
const OWNER_ONLY_FILES = [SCOPE_FILE, HASH_FILE]
const OWNER_ONLY_NAMES = `(?:${OWNER_ONLY_FILES.map((file) => escaped(basename(file))).join('|')})`
// `scope.candidate.json`, `myscope.json` and `scope.json.bak` are other files.
const SCOPE_WORD = new RegExp(`(^|[^\\w.-])${OWNER_ONLY_NAMES}$`, 'i')
const SCOPE_ANYWHERE = new RegExp(`(^|[^\\w.-])${OWNER_ONLY_NAMES}(?![\\w.-])`, 'i')
const STATE_DIR_WORD = new RegExp(`(^|[^\\w.-])${escaped(STATE_DIR)}/*$`, 'i')
const STATE_DIR_GLOB = new RegExp(`${escaped(STATE_DIR)}/+[^/]*[*?[{]`, 'i')
const SCRIPT_TEXT = /[\s;|&<>()'"=]/

const WRITERS = new Set(['tee', 'mv', 'cp', 'ln', 'install', 'dd', 'truncate', 'rm', 'rsync', 'unlink'])
const IN_PLACE_EDITORS = new Set(['sed', 'gsed', 'perl'])
const INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'eval', 'node', 'deno', 'bun', 'python', 'python3', 'perl', 'ruby', 'php', 'osascript', 'awk'])

// Resolves symlinks in whatever part of the path already exists, so a link to the scope file,
// or a linked directory above it, compares equal to the real one before the file is created.
function canonical(path) {
  try {
    return realpathSync(path)
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
    const parent = dirname(path)
    return parent === path ? path : join(canonical(parent), basename(path))
  }
}

// macOS and Windows volumes fold case by default, so SCOPE.JSON is the same file there.
const sameFile = (a, b) => a.toLowerCase() === b.toLowerCase()

function fileWriteDecision(filePath, root) {
  if (typeof filePath !== 'string' || filePath === '') return allow
  const scopeLike = SCOPE_ANYWHERE.test(filePath)
  if (typeof root !== 'string' || root === '') return scopeLike ? denyWith(ESCALATION) : allow
  try {
    const target = resolve(root, filePath)
    const ownerOnly = OWNER_ONLY_FILES.map((file) => resolve(root, file))
    if (ownerOnly.some((file) => sameFile(target, file) || sameFile(canonical(target), canonical(file)))) return denyWith(ESCALATION)
    return allow
  } catch {
    return scopeLike ? denyWith(ESCALATION) : allow
  }
}

// Splits a command into simple commands, each with its words and its redirection targets, with
// quotes and escapes removed. Returns null when a quote never closes.
function parseCommand(command) {
  const segments = []
  let words = []
  let targets = []
  let current = ''
  let hasWord = false
  let nextIsTarget = false
  const endWord = () => {
    if (hasWord) {
      ;(nextIsTarget ? targets : words).push(current)
      nextIsTarget = false
    }
    current = ''
    hasWord = false
  }
  const endSegment = () => {
    endWord()
    if (words.length > 0 || targets.length > 0) segments.push({ words, targets })
    words = []
    targets = []
  }
  for (let i = 0; i < command.length; i += 1) {
    const char = command[i]
    if (char === "'") {
      const close = command.indexOf("'", i + 1)
      if (close === -1) return null
      current += command.slice(i + 1, close)
      hasWord = true
      i = close
    } else if (char === '"') {
      hasWord = true
      i += 1
      for (; i < command.length && command[i] !== '"'; i += 1) {
        if (command[i] === '\\' && i + 1 < command.length) i += 1
        current += command[i]
      }
      if (i >= command.length) return null
    } else if (char === '\\') {
      i += 1
      if (i < command.length && command[i] !== '\n') {
        current += command[i]
        hasWord = true
      }
    } else if (char === '>') {
      endWord()
      while ('>|&'.includes(command[i + 1] ?? ' ')) i += 1
      nextIsTarget = true
    } else if (char === '<' || /\s/.test(char)) {
      if (char === '\n') endSegment()
      else endWord()
    } else if (';|&()`'.includes(char)) endSegment()
    else {
      current += char
      hasWord = true
    }
  }
  endSegment()
  return segments
}

const isScopeWord = (word) => SCOPE_WORD.test(word) || STATE_DIR_WORD.test(word) || STATE_DIR_GLOB.test(word)
const commandName = (word) => basename(word).toLowerCase()

function hasWriter(words) {
  const names = words.map(commandName)
  if (names.some((name) => WRITERS.has(name))) return true
  return names.some((name) => IN_PLACE_EDITORS.has(name)) && words.some((word) => /^-[^-]*i/.test(word) || word.startsWith('--in-place'))
}

function segmentDecision({ words, targets }) {
  if (targets.some(isScopeWord)) return denyWith(ESCALATION)
  if (words.some(isScopeWord) && hasWriter(words)) return denyWith(ESCALATION)
  // An inline script that names the file cannot be told apart from one that writes it.
  if (words.some((word) => INTERPRETERS.has(commandName(word))) && words.some((word) => SCOPE_ANYWHERE.test(word) && SCRIPT_TEXT.test(word))) {
    return denyWith(ESCALATION)
  }
  const scopeAt = words.findIndex((word) => word.toLowerCase() === 'scope')
  if (scopeAt !== -1 && words[scopeAt + 1]?.toLowerCase() === 'import') return denyWith(IMPORT_ESCALATION)
  return null
}

// HACK: this reads the command text only. A write that reaches scope.json through a variable,
// a script file, an encoded command, a `cd` into the state directory or a tool outside the
// writer list is not seen here. The per-gate scope-hash re-check is the backstop; move to a
// real shell parser or an OS sandbox if that re-check ever stops running at every gate.
function bashWriteDecision(command) {
  if (typeof command !== 'string') return allow
  if (command.length > MAX_COMMAND_CHARS) return denyWith(TOO_LONG)
  const unquoted = command.replace(/['"\\]/g, '').toLowerCase()
  const namesScope = SCOPE_ANYWHERE.test(unquoted)
  const runsImport = /\bscope\s+import\b/.test(unquoted)
  if (!namesScope && !runsImport && !unquoted.includes(STATE_DIR)) return allow
  const segments = parseCommand(command)
  // An unclosed quote is usually a heredoc body; one that only drafts the candidate still passes.
  if (!segments) return namesScope ? denyWith(ESCALATION) : runsImport ? denyWith(IMPORT_ESCALATION) : allow
  return segments.map(segmentDecision).find(Boolean) ?? allow
}

export function scopeWriteDecision({ toolName, toolInput, root } = {}) {
  try {
    const input = typeof toolInput === 'object' && toolInput !== null ? toolInput : {}
    if (toolName === 'Bash') return bashWriteDecision(input.command)
    return fileWriteDecision(input.file_path, root)
  } catch {
    return denyWith(ESCALATION)
  }
}

const refused = (code, reason) => ({ ok: false, code, reason })

function lstatOrNull(path) {
  try {
    return lstatSync(path)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

function readPlainFile(path) {
  const stat = lstatOrNull(path)
  if (!stat) return { problem: 'missing' }
  if (stat.isSymbolicLink()) return { problem: 'symlink' }
  if (!stat.isFile()) return { problem: 'irregular' }
  // O_NOFOLLOW closes the gap between the check above and the read.
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  try {
    if (!fstatSync(fd).isFile()) return { problem: 'irregular' }
    return { bytes: readFileSync(fd) }
  } finally {
    closeSync(fd)
  }
}

function readCandidate(candidatePath) {
  const file = readPlainFile(candidatePath)
  if (file.problem === 'missing') return refused('CANDIDATE_MISSING', `no candidate at ${candidatePath}`)
  if (file.problem === 'symlink') return refused('SYMLINK', `${candidatePath} is a symbolic link`)
  if (file.problem) return refused('CANDIDATE_UNREADABLE', `${candidatePath} is not a regular file`)
  return file
}

function destProblem(destPath) {
  const dest = lstatOrNull(destPath)
  if (dest?.isSymbolicLink()) return refused('SYMLINK', `${destPath} is a symbolic link`)
  if (dest) return refused('DEST_EXISTS', `${destPath} already exists: an authorization is never overwritten; the owner removes it first`)
  const parent = lstatOrNull(dirname(destPath))
  if (parent?.isSymbolicLink()) return refused('SYMLINK', `${dirname(destPath)} is a symbolic link`)
  if (parent && !parent.isDirectory()) return refused('DEST_DIR', `${dirname(destPath)} is not a directory`)
  return null
}

// The real loader decides validity, so an imported file is exactly one that will load.
function validate(bytes, nowMs) {
  const sandbox = mkdtempSync(join(tmpdir(), 'scope-import-'))
  try {
    mkdirSync(join(sandbox, STATE_DIR))
    writeFileSync(join(sandbox, SCOPE_FILE), bytes)
    return loadScope(sandbox, nowMs)
  } finally {
    rmSync(sandbox, { recursive: true, force: true })
  }
}

function placeAtomically(bytes, destPath) {
  const dir = dirname(destPath)
  if (!lstatOrNull(dir)) mkdirSync(dir)
  const staged = join(dir, `.${basename(destPath)}.${randomBytes(8).toString('hex')}.tmp`)
  writeFileSync(staged, bytes, { flag: 'wx' })
  try {
    // A hard link fails if the destination appeared meanwhile; a rename would replace it.
    linkSync(staged, destPath)
  } catch (error) {
    if (error?.code === 'EEXIST') return refused('DEST_EXISTS', `${destPath} already exists: an authorization is never overwritten`)
    // Volumes without hard links: fall back to a rename after one more look.
    if (lstatOrNull(destPath)) return refused('DEST_EXISTS', `${destPath} already exists: an authorization is never overwritten`)
    renameSync(staged, destPath)
    return null
  } finally {
    if (lstatOrNull(staged)) unlinkSync(staged)
  }
  return null
}

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex')

// Overwrites on purpose: the hash is derived from the bytes that were just authorized, so an
// older one left behind by a removed scope must not outlive it.
function recordHash(bytes, destPath) {
  const dir = dirname(destPath)
  const name = basename(HASH_FILE)
  const staged = join(dir, `.${name}.${randomBytes(8).toString('hex')}.tmp`)
  writeFileSync(staged, `${sha256Hex(bytes)}\n`, { flag: 'wx' })
  try {
    renameSync(staged, join(dir, name))
  } finally {
    if (lstatOrNull(staged)) unlinkSync(staged)
  }
}

// A scope without its hash can never pass a gate and would block the next import, so the file
// this import just created is taken back.
function sealOrUndo(bytes, destPath) {
  try {
    recordHash(bytes, destPath)
    return null
  } catch (error) {
    try {
      unlinkSync(destPath)
    } catch {
      // Left in place it stays unsealed, which every gate refuses.
    }
    return refused('IMPORT_ERROR', `the authorized hash could not be recorded (${error?.code || error?.name || 'error'}), so nothing was imported`)
  }
}

export function importScope(candidatePath, destPath, { confirm, nowMs } = {}) {
  if (confirm !== true) return refused('NOT_CONFIRMED', 'pass --confirm to authorize')
  try {
    const blocked = destProblem(destPath)
    if (blocked) return blocked
    const candidate = readCandidate(candidatePath)
    if (!candidate.bytes) return candidate
    const decision = validate(candidate.bytes, nowMs)
    if (!decision.ok) return refused(decision.code, decision.reason)
    return placeAtomically(candidate.bytes, destPath) ?? sealOrUndo(candidate.bytes, destPath) ?? { ok: true, code: 'IMPORTED', reason: '' }
  } catch (error) {
    if (error?.code === 'ELOOP') return refused('SYMLINK', `${candidatePath} is a symbolic link`)
    return refused('IMPORT_ERROR', `the import could not be completed (${error?.code || error?.name || 'error'})`)
  }
}

const UNSEALED = 'scope.json was not sealed by `scope import`; import it so its authorized hash is recorded'
const TAMPERED = 'scope.json changed since it was authorized; re-import it with `scope import --confirm`'

// Run at every gate next to the loader: the loader says the file is a valid scope, this says it
// is still the one the owner imported.
export function scopeBindingDecision(root) {
  try {
    if (typeof root !== 'string' || root === '') return refused('SCOPE_MISSING', `no ${SCOPE_FILE}`)
    // A linked state directory would let both files be read from outside the project.
    if (lstatOrNull(join(root, STATE_DIR))?.isSymbolicLink()) return refused('SCOPE_SYMLINK', `${STATE_DIR} is a symbolic link`)
    const scope = readPlainFile(join(root, SCOPE_FILE))
    if (scope.problem === 'missing') return refused('SCOPE_MISSING', `no ${SCOPE_FILE}`)
    if (scope.problem === 'symlink') return refused('SCOPE_SYMLINK', `${SCOPE_FILE} is a symbolic link`)
    if (scope.problem) return refused('SCOPE_UNSEALED', `${SCOPE_FILE} is not a regular file`)
    const recorded = readPlainFile(join(root, HASH_FILE))
    if (recorded.problem === 'missing') return refused('SCOPE_UNSEALED', UNSEALED)
    if (recorded.problem === 'symlink') return refused('SCOPE_SYMLINK', `${HASH_FILE} is a symbolic link`)
    if (recorded.problem) return refused('SCOPE_UNSEALED', `${HASH_FILE} is not a regular file`)
    if (recorded.bytes.toString('utf8').trim().toLowerCase() !== sha256Hex(scope.bytes)) return refused('SCOPE_TAMPERED', TAMPERED)
    return { ok: true, code: 'SCOPE_SEALED', reason: '' }
  } catch (error) {
    if (error?.code === 'ELOOP') return refused('SCOPE_SYMLINK', `${SCOPE_FILE} or ${HASH_FILE} is a symbolic link`)
    return refused('SCOPE_UNSEALED', `the authorized hash of ${SCOPE_FILE} could not be checked (${error?.code || error?.name || 'error'})`)
  }
}
