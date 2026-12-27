import { realpathSync } from 'node:fs'
import { basename, dirname, join, normalize, resolve, sep } from 'node:path'
import { ESCALATIONS_DIR } from './escalation.mjs'
import { ORCHESTRATOR_DIR } from './orchestrator-state.mjs'
import { STATE_DIR } from './scope.mjs'

// The write gate for the orchestrator's state, next to the one for scope.json. The session must
// not be able to forge an escalation token, mark one confirmed, or edit the step chain: those
// directories change only through `sec-loop.mjs`, and `resume` only when the owner runs it.
// It lives here and not in scope-guard.mjs because that file is hash-pinned across three
// plugins; the hook runs both.
export const OWNER_ONLY_DIRS = [ESCALATIONS_DIR, ORCHESTRATOR_DIR]

const NAMES = OWNER_ONLY_DIRS.map((dir) => basename(dir)).join('|')
const DIR_IN_PATH = new RegExp(`(^|/)${STATE_DIR.replace('.', '\\.')}/(${NAMES})(/|$)`, 'i')
const DIR_NAME = new RegExp(`(^|[^\\w-])(${NAMES})(?![\\w.-])`, 'i')
const RESUME = /sec-loop\.mjs\s+resume(?![\w-])/

const DIR_REASON = `${OWNER_ONLY_DIRS.join(' and ')} hold the escalation tokens and the step chain. They change only through \`sec-loop.mjs escalate\` and \`sec-loop.mjs step\`; a token is confirmed only by the owner.`
const RESUME_REASON = 'Only the owner confirms an escalation, from their own terminal. Leave the request pending, tell the owner its id, and stop until they have run `sec-loop.mjs resume` themselves.'

const allow = { deny: false, reason: '' }
const denyWith = (reason) => ({ deny: true, reason })

// Resolves symlinks in whatever part of the path already exists, so a link into a protected
// directory compares equal to it before the file is created.
function canonical(path) {
  try {
    return realpathSync(path)
  } catch (error) {
    if (error?.code !== 'ENOENT' && error?.code !== 'ENOTDIR') throw error
    const parent = dirname(path)
    return parent === path ? path : join(canonical(parent), basename(path))
  }
}

// macOS and Windows volumes fold case by default.
const isInside = (path, dir) => {
  const [a, b] = [path.toLowerCase(), dir.toLowerCase()]
  return a === b || a.startsWith(b + sep)
}

function fileDecision(filePath, root) {
  if (typeof filePath !== 'string' || filePath === '') return allow
  if (DIR_IN_PATH.test(normalize(filePath).split(sep).join('/'))) return denyWith(DIR_REASON)
  if (typeof root !== 'string' || root === '') return allow
  const target = resolve(root, filePath)
  const hit = OWNER_ONLY_DIRS.map((dir) => resolve(root, dir)).some((dir) => isInside(target, dir) || isInside(canonical(target), canonical(dir)))
  return hit ? denyWith(DIR_REASON) : allow
}

// HACK: text only, like the scope gate. It refuses any command that names a protected
// directory, reads included (the Read tool still works), because telling a read from a write
// needs a shell parser. A script file or a variable that hides the path is not seen here; the
// token's content hash, its single-use receipt, the actor check in `resume` and the chain are
// what is left then. Move to an OS sandbox when the session and the owner are separate users.
function bashDecision(command) {
  if (typeof command !== 'string') return allow
  const text = command.replace(/['"\\]/g, '').toLowerCase()
  if (RESUME.test(text)) return denyWith(RESUME_REASON)
  if (text.includes(STATE_DIR) && DIR_NAME.test(text)) return denyWith(DIR_REASON)
  return allow
}

export function stateWriteDecision({ toolName, toolInput, root } = {}) {
  try {
    const input = typeof toolInput === 'object' && toolInput !== null ? toolInput : {}
    return toolName === 'Bash' ? bashDecision(input.command) : fileDecision(input.file_path, root)
  } catch {
    return denyWith(DIR_REASON)
  }
}
