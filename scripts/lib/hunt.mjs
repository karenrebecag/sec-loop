import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { git, resolveCommit } from './revisions.mjs'

// Runs a variant hunt's search ladder and holds it to its own rules. The method (name the root
// cause, match exactly the known instance first, then widen one element at a time and stop when
// most matches are noise) is Trail of Bits' variant-analysis. Two things are enforced here in
// code: every rung must still find the instance that started the hunt, so a pattern cannot
// drift into matching something else, and the pattern is tested against the fix as well, since
// a pattern that still fires on the fixed line describes the shape of the code and not the flaw.

export const HUNTS_DIR = '.sec-loop/hunts'
const MAX_FILE_BYTES = 1024 * 1024
const MAX_LINE_LENGTH = 2000
const NOISE_LIMIT = 0.5
const TRIAGE_VERDICTS = ['confirmed', 'rejected', 'needs_review']

export class HuntError extends Error {}

const filled = (value) => typeof value === 'string' && value.trim().length > 0
const key = (match) => `${match.file}:${match.line}`
// Line numbers move when a fix lands, so the same code is recognized by its file and text.
const sameCode = (match) => `${match.file}\n${match.text}`

// Every text file of a commit, read through one git process.
function filesAtCommit(root, commit) {
  const names = git(root, ['ls-tree', '-r', '-z', '--name-only', commit]).toString('utf8').split('\0').filter(Boolean)
  const batch = spawnSync('git', ['cat-file', '--batch'], { cwd: root, input: names.map((name) => `${commit}:${name}\n`).join(''), maxBuffer: 1 << 30 })
  if (batch.status !== 0) throw new HuntError('could not read the files of the baseline commit')
  const files = []
  let offset = 0
  for (const name of names) {
    const headerEnd = batch.stdout.indexOf(0x0a, offset)
    const [, type, size] = batch.stdout.subarray(offset, headerEnd).toString('utf8').split(' ')
    const start = headerEnd + 1
    const bytes = type === 'blob' ? batch.stdout.subarray(start, start + Number(size)) : Buffer.alloc(0)
    offset = type === 'missing' ? headerEnd + 1 : start + Number(size) + 1
    if (type === 'blob' && bytes.length <= MAX_FILE_BYTES && !bytes.includes(0)) files.push({ file: name, text: bytes.toString('utf8') })
  }
  return files
}

function filesInTree(root) {
  const names = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], { cwd: root, maxBuffer: 1 << 28 }).toString('utf8').split('\0').filter(Boolean)
  const files = []
  for (const name of names) {
    if (name.startsWith('.sec-loop/')) continue
    try {
      const bytes = readFileSync(join(root, name))
      if (bytes.length <= MAX_FILE_BYTES && !bytes.includes(0)) files.push({ file: name, text: bytes.toString('utf8') })
    } catch {
      // deleted in the working tree but still in the index
    }
  }
  return files
}

function globToRegExp(glob) {
  const escaped = glob.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*\*\/?/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\u0000/g, '.*')
  return new RegExp(`^${escaped}$`)
}

function search(files, rung) {
  const pattern = new RegExp(rung.pattern, rung.flags || '')
  const excluded = (rung.exclude || []).map(globToRegExp)
  const matches = []
  for (const { file, text } of files) {
    if (excluded.some((glob) => glob.test(file))) continue
    text.split('\n').forEach((line, index) => {
      if (line.length <= MAX_LINE_LENGTH && pattern.test(line)) matches.push({ file, line: index + 1, text: line.trim().slice(0, 200) })
    })
  }
  return matches
}

function validate(hunt) {
  if (!hunt || typeof hunt !== 'object') throw new HuntError('the hunt must be a JSON object')
  for (const field of ['finding_id', 'root_cause', 'base']) if (!filled(hunt[field])) throw new HuntError(`${field}: missing`)
  if (!hunt.known || !filled(hunt.known.file) || !Number.isInteger(hunt.known.line)) throw new HuntError('known: needs the file and line of the instance that started the hunt')
  if (!Array.isArray(hunt.axes) || hunt.axes.length === 0) throw new HuntError('axes: at least one search axis is needed')
  hunt.axes.forEach((axis, a) => {
    if (!filled(axis.id) || !filled(axis.description)) throw new HuntError(`axes[${a}]: needs id and description`)
    if (!Array.isArray(axis.rungs) || axis.rungs.length === 0) throw new HuntError(`axes[${a}].rungs: needs at least the exact match`)
    axis.rungs.forEach((rung, r) => {
      const where = `axes[${a}].rungs[${r}]`
      if (!filled(rung.pattern)) throw new HuntError(`${where}.pattern: missing`)
      if (rung.flags !== undefined && !/^[imsu]*$/.test(rung.flags)) throw new HuntError(`${where}.flags: only i, m, s and u are allowed`)
      try {
        new RegExp(rung.pattern, rung.flags || '')
      } catch (error) {
        throw new HuntError(`${where}.pattern is not a valid regular expression: ${error.message}`)
      }
      // One change per rung is what lets noise be traced to the change that caused it.
      if (r > 0 && !filled(rung.change)) throw new HuntError(`${where}.change: say which one element this rung generalizes`)
    })
  })
  for (const [index, entry] of (hunt.triage || []).entries()) {
    if (!filled(entry.file) || !Number.isInteger(entry.line) || !TRIAGE_VERDICTS.includes(entry.verdict) || !filled(entry.reason)) {
      throw new HuntError(`triage[${index}]: needs file, line, verdict (${TRIAGE_VERDICTS.join(', ')}) and reason`)
    }
  }
}

function runAxis(axis, baseFiles, fixedFiles, hunt, triage) {
  const known = key(hunt.known)
  const problems = []
  const warnings = []
  let previous = new Set()
  const rungs = axis.rungs.map((rung, index) => {
    const matches = search(baseFiles, rung)
    const keys = new Set(matches.map(key))
    if (!keys.has(known)) problems.push(`${axis.id} rung ${index}: the pattern does not match the known instance at ${known}`)
    if (index === 0 && matches.length > 1) warnings.push(`${axis.id} rung 0: the exact match also hits ${matches.length - 1} other place(s); read them, they may be copies of the bug`)
    const added = matches.filter((match) => !previous.has(key(match)) && key(match) !== known)
    const judged = added.map((match) => triage.get(key(match))).filter(Boolean)
    const noise = judged.length > 0 ? judged.filter((entry) => entry.verdict === 'rejected').length / judged.length : null
    if (noise !== null && noise > NOISE_LIMIT) warnings.push(`${axis.id} rung ${index}: ${Math.round(noise * 100)}% of what this rung added was rejected; go back one rung and generalize something else`)
    previous = keys
    return { pattern: rung.pattern, change: rung.change || 'exact match', matches: matches.length, added, noise }
  })
  const last = axis.rungs[axis.rungs.length - 1]
  const afterFix = fixedFiles ? search(fixedFiles, last) : null
  const knownMatch = search(baseFiles, last).find((match) => key(match) === known)
  if (afterFix && knownMatch && afterFix.some((match) => sameCode(match) === sameCode(knownMatch))) {
    warnings.push(`${axis.id}: the widest pattern still matches the known instance after the fix; either the fix is incomplete or the pattern describes the code's shape and not the flaw`)
  }
  return { id: axis.id, description: axis.description, rungs, after_fix: afterFix, problems, warnings }
}

// Returns the hunt's result. `complete` is true only when the ladder is calibrated and every
// candidate it produced has been triaged.
export function runHunt(root, hunt) {
  validate(hunt)
  const base = resolveCommit(root, hunt.base)
  const baseFiles = filesAtCommit(root, base)
  const fixedFiles = hunt.fixed === undefined ? filesInTree(root) : hunt.fixed === null ? null : filesAtCommit(root, resolveCommit(root, hunt.fixed))
  if (!baseFiles.some((entry) => entry.file === hunt.known.file)) throw new HuntError(`known.file is not in the baseline commit: ${hunt.known.file}`)
  const triage = new Map((hunt.triage || []).map((entry) => [key(entry), entry]))
  const axes = hunt.axes.map((axis) => runAxis(axis, baseFiles, fixedFiles, hunt, triage))

  const candidates = new Map()
  for (const axis of axes) for (const rung of axis.rungs) for (const match of rung.added) if (!candidates.has(key(match))) candidates.set(key(match), { ...match, axis: axis.id })
  const stillOpen = new Set(axes.flatMap((axis) => (axis.after_fix || []).map(sameCode)))
  const listed = [...candidates.values()].map((candidate) => ({
    ...candidate,
    verdict: triage.get(key(candidate))?.verdict ?? 'untriaged',
    reason: triage.get(key(candidate))?.reason,
    matches_after_fix: fixedFiles ? stillOpen.has(sameCode(candidate)) : null,
  }))
  const untriaged = listed.filter((candidate) => candidate.verdict === 'untriaged')
  const problems = [
    ...axes.flatMap((axis) => axis.problems),
    ...(untriaged.length > 0 ? [`${untriaged.length} candidate(s) have no triage entry`] : []),
  ]
  return {
    finding_id: hunt.finding_id,
    root_cause: hunt.root_cause,
    base,
    files_searched: baseFiles.length,
    axes: axes.map(({ id, description, rungs }) => ({ id, description, rungs: rungs.map(({ pattern, change, matches, added, noise }) => ({ pattern, change, matches, added: added.length, noise })) })),
    candidates: listed,
    confirmed: listed.filter((candidate) => candidate.verdict === 'confirmed'),
    // A confirmed variant the widest pattern still finds after the fix is one the fix missed.
    open_after_fix: listed.filter((candidate) => candidate.verdict === 'confirmed' && candidate.matches_after_fix === true),
    warnings: axes.flatMap((axis) => axis.warnings),
    problems,
    complete: problems.length === 0,
  }
}
