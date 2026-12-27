import { randomBytes } from 'node:crypto'
import { closeSync, constants, fstatSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { resolveInside } from './paths.mjs'
import { STATE_DIR } from './scope.mjs'

// File primitives for the owner-only state the orchestrator keeps under .sec-loop: escalation
// tokens and the step chain. They follow scope-guard.mjs (no symlinks, no overwrite of a
// record, staged writes) without importing its private helpers: that file is hash-pinned.

function lstatOrNull(path) {
  try {
    return lstatSync(path)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

export function readPlain(path) {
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

// Returns the directory's absolute path, creating it when asked, or null when it is missing or
// is not a real directory inside the project: a linked state directory would let a token or a
// step log be read from, or written, outside it.
export function stateDir(root, dir, { create = false } = {}) {
  if (typeof root !== 'string' || root === '') return null
  for (const rel of [STATE_DIR, dir]) {
    const stat = lstatOrNull(join(root, rel))
    if (stat ? !stat.isDirectory() : !create) return null
    if (!stat) mkdirSync(join(root, rel))
  }
  return resolveInside(root, dir)?.abs ?? null
}

const staged = (path) => join(dirname(path), `.${basename(path)}.${randomBytes(8).toString('hex')}.tmp`)

// False when the file already exists: a hard link fails where a rename would replace.
export function createOnly(path, text) {
  const tmp = staged(path)
  writeFileSync(tmp, text, { flag: 'wx' })
  try {
    linkSync(tmp, path)
    return true
  } catch (error) {
    if (error?.code === 'EEXIST') return false
    throw error
  } finally {
    if (lstatOrNull(tmp)) unlinkSync(tmp)
  }
}

export function replaceAtomic(path, text) {
  const tmp = staged(path)
  writeFileSync(tmp, text, { flag: 'wx' })
  try {
    renameSync(tmp, path)
  } finally {
    if (lstatOrNull(tmp)) unlinkSync(tmp)
  }
}
