import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { STATE_DIR } from './lock.mjs'
import { loadScope } from './scope.mjs'

// Where the loop stands, read from the shared .sec-loop directory, so a session that did not run
// the loop itself can still see what is open. Pure and defensive: any unreadable path is skipped,
// never thrown, because this feeds a hook that must not break a prompt.

const STAGE_ORDER = ['handed_off', 'rejected', 'verified', 'planned', 'validated', 'closed']

function ids(dir, pick) {
  try {
    return readdirSync(dir).flatMap((name) => {
      const id = pick(name, join(dir, name))
      return id ? [id] : []
    })
  } catch {
    return []
  }
}

function isClosed(file) {
  try {
    return /^\s*Status:\s*(Closed|Not a bug)\b/im.test(readFileSync(file, 'utf8'))
  } catch {
    return false
  }
}

function verdictOf(file) {
  try {
    return JSON.parse(readFileSync(file, 'utf8')).verdict
  } catch {
    return null
  }
}

// A finding's stage is the furthest artifact it has reached.
function stageOf(root, id) {
  const sec = join(root, STATE_DIR)
  if (isClosed(join(sec, 'findings', `${id}.md`))) return 'closed'
  if (existsSync(join(sec, 'plans', id, 'result.json'))) return 'validated'
  if (existsSync(join(sec, 'plans', id, 'plan.json'))) return 'planned'
  const verification = join(sec, 'verifications', `${id}.json`)
  // A record that ends in FALSE_POSITIVE stops the loop: offering to plan a fix for it would
  // invite patching something the verification just said is not a bug.
  if (existsSync(verification)) return verdictOf(verification) === 'FALSE_POSITIVE' ? 'rejected' : 'verified'
  return 'handed_off'
}

export function readLoopState(root) {
  const sec = join(root, STATE_DIR)
  if (!root || !existsSync(sec)) return { present: false, scope: null, findings: [] }

  const { ok, code, reason } = loadScope(root, Date.now())
  const scope = { ok, code, reason }
  const found = new Set([
    ...ids(join(sec, 'findings'), (name) => (name.endsWith('.md') ? name.slice(0, -3) : null)),
    ...ids(join(sec, 'verifications'), (name) => (name.endsWith('.json') ? name.slice(0, -5) : null)),
    ...ids(join(sec, 'plans'), (name, abs) => {
      try {
        return statSync(abs).isDirectory() ? name : null
      } catch {
        return null
      }
    }),
  ])

  const findings = [...found]
    .map((id) => ({ id, stage: stageOf(root, id) }))
    .sort((a, b) => a.id.localeCompare(b.id, 'en'))
  return { present: true, scope, findings }
}

export function openFindings(state) {
  return state.findings.filter((f) => f.stage !== 'closed')
}

export { STAGE_ORDER }
