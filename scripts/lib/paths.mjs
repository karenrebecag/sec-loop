import { realpathSync } from 'node:fs'
import { isAbsolute, join, relative, sep } from 'node:path'

// Paths arrive from reports and model output, so they are treated as hostile: a leading dash
// would be read as an option by git, and a symlink could move execution outside the repository.
export function resolveInside(root, candidate) {
  if (typeof candidate !== 'string' || candidate === '') return null
  if (candidate.startsWith('-') || candidate.includes('\0')) return null
  if (isAbsolute(candidate)) return null
  if (candidate.split(/[\\/]/).includes('..')) return null
  try {
    const realRoot = realpathSync(root)
    const real = realpathSync(join(root, candidate))
    if (real !== realRoot && !real.startsWith(realRoot + sep)) return null
    return { abs: join(root, candidate), rel: relative(realRoot, real).split(sep).join('/') }
  } catch {
    return null
  }
}
