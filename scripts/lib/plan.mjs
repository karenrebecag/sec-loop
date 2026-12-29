import { basename } from 'node:path'

// The validation plan: which checks prove a patch, pinned to exact revisions. The model of
// seven check kinds, each with a fixed expectation per revision, is the one from Trail of Bits'
// post-patch-validation. A plan holds argv arrays and never a shell string, so what ran is
// exactly what the plan says.

export const SCHEMA_VERSION = '1.0'
export const KINDS = ['control', 'exploit', 'variant', 'behavior', 'regression', 'security', 'suite']
export const EVIDENCE_LEVELS = ['source', 'build', 'runtime']
export const REACHED_MARKER = 'SEC_LOOP_REACHED'

// A crashed or never-built harness also exits nonzero, so these kinds have to prove they reached
// the assertion by printing the marker just before it.
export const MARKER_KINDS = new Set(['exploit', 'variant'])
export const SIDES_BY_KIND = Object.fromEntries(KINDS.map((kind) => [kind, kind === 'suite' ? ['patched'] : ['base', 'patched']]))

export function expectedExit(kind, side) {
  return MARKER_KINDS.has(kind) && side === 'base' ? 'nonzero' : 'zero'
}

export class PlanError extends Error {}

const ID = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/
const COMMIT = /^[0-9a-f]{40,64}$/
const SHA256 = /^[0-9a-f]{64}$/
const SHELLS = new Set(['ash', 'bash', 'cmd', 'cmd.exe', 'csh', 'dash', 'fish', 'ksh', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe', 'script', 'sh', 'tcsh', 'zsh'])
// bash accepts -xc, -lc and any other bundle of single-letter flags that contains c.
const SHELL_COMMAND_FLAG = /^-[a-z]*c[a-z]*$/

// Variables that change which code runs: forwarding one would undo the isolation.
export const FORBIDDEN_ENV = new Set(['BASH_ENV', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH', 'ENV', 'GIT_SSH_COMMAND', 'LD_AUDIT', 'LD_PRELOAD', 'NODE_OPTIONS', 'PERL5OPT', 'PYTHONSTARTUP', 'RUBYOPT'])
// Forwarded values are written into the result, so a name that reads as a secret is refused.
export const CREDENTIAL_ENV = /(SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|API_KEY|ACCESS_KEY|SESSION|COOKIE|SIGNING_KEY|(?:^|_)AUTH(?:_|$)|(?:^|_)KEY(?:_|$)|(?:^|_)PAT(?:_|$)|(?:^|_)PASS(?:_|$))/

function requireString(value, path) {
  if (typeof value !== 'string' || value.trim() === '') throw new PlanError(`${path} must be a non-empty string`)
  return value
}

function requireRelative(value, path) {
  const text = requireString(value, path)
  if (text.startsWith('/') || text.startsWith('-') || text.includes('\0') || text.split(/[\\/]/).includes('..')) {
    throw new PlanError(`${path} must be a relative path inside the repository`)
  }
  return text
}

function rejectShellString(argv, path) {
  argv.forEach((argument, index) => {
    const name = basename(argument).toLowerCase()
    const rest = argv.slice(index + 1).map((candidate) => candidate.toLowerCase())
    if (name === 'env' && rest.some((flag) => flag === '-s' || flag === '--split-string' || flag.startsWith('--split-string='))) {
      throw new PlanError(`${path} may not use env --split-string; use a script file`)
    }
    if (SHELLS.has(name) && rest.some((flag) => flag === '-command' || flag === '/c' || SHELL_COMMAND_FLAG.test(flag))) {
      throw new PlanError(`${path} may not invoke a shell command string; use a script file`)
    }
  })
}

function validateEnv(raw, path) {
  if (raw === undefined) return {}
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new PlanError(`${path} must be a string map`)
  for (const [key, value] of Object.entries(raw)) {
    if (!ENV_NAME.test(key)) throw new PlanError(`${path} has an invalid variable name: ${key}`)
    if (typeof value !== 'string') throw new PlanError(`${path}.${key} must be a string`)
  }
  return { ...raw }
}

function validateCheck(raw, index) {
  const path = `checks[${index}]`
  if (!raw || typeof raw !== 'object') throw new PlanError(`${path} must be an object`)
  const id = requireString(raw.id, `${path}.id`)
  if (!ID.test(id)) throw new PlanError(`${path}.id is not a valid id`)
  if (!KINDS.includes(raw.kind)) throw new PlanError(`${path}.kind must be one of ${KINDS.join(', ')}`)
  if (!Array.isArray(raw.covers) || raw.covers.length === 0) throw new PlanError(`${path}.covers must be a non-empty string array`)
  if (!Array.isArray(raw.argv) || raw.argv.length === 0) throw new PlanError(`${path}.argv must be a non-empty argv array; shell strings are forbidden`)
  const argv = raw.argv.map((item) => requireString(item, `${path}.argv`))
  rejectShellString(argv, `${path}.argv`)
  const env = validateEnv(raw.env, `${path}.env`)
  const timeout = raw.timeout_seconds ?? 300
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 3600) throw new PlanError(`${path}.timeout_seconds must be an integer from 1 to 3600`)
  // A check that can tell which revision it runs on can assert on that instead of on the code.
  if (MARKER_KINDS.has(raw.kind) && [...argv, ...Object.values(env)].some((value) => value.includes('{side}') || value.includes('SEC_LOOP_SIDE'))) {
    throw new PlanError(`${path} is a ${raw.kind} check and may not reference the revision it runs on`)
  }
  if (raw.fixture !== undefined && typeof raw.fixture !== 'boolean') throw new PlanError(`${path}.fixture must be true or false`)
  const compare = raw.compare_stream
  if (raw.kind === 'behavior' && !['stdout', 'stderr', 'combined'].includes(compare)) throw new PlanError(`${path}.compare_stream is required for behavior checks`)
  if (raw.kind !== 'behavior' && compare !== undefined) throw new PlanError(`${path}.compare_stream is only valid for behavior checks`)
  return {
    id,
    kind: raw.kind,
    rationale: requireString(raw.rationale, `${path}.rationale`),
    covers: raw.covers.map((item) => requireString(item, `${path}.covers`)),
    argv,
    cwd: raw.cwd === undefined ? '.' : requireRelative(raw.cwd, `${path}.cwd`),
    env,
    timeout_seconds: timeout,
    ...(compare ? { compare_stream: compare } : {}),
    ...(raw.fixture === true ? { fixture: true } : {}),
  }
}

// A fixture is what a check needs that a clean checkout does not have: a database of its own, an
// environment file. The project supplies the commands; the runner only decides when they run
// (once per check and per revision) and what happens to what they print.
function validateFixture(raw) {
  if (raw === undefined) return null
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new PlanError('fixture must be an object')
  const command = (value, path) => {
    if (!Array.isArray(value) || value.length === 0) throw new PlanError(`${path} must be a non-empty argv array; shell strings are forbidden`)
    const argv = value.map((item) => requireString(item, path))
    rejectShellString(argv, path)
    // The same rule as an exploit check: a setup that knows the revision can prepare a different world for each.
    if (argv.some((item) => item.includes('{side}') || item.includes('SEC_LOOP_SIDE'))) throw new PlanError(`${path} may not reference the revision it runs on`)
    return argv
  }
  const timeout = raw.timeout_seconds ?? 300
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 3600) throw new PlanError('fixture.timeout_seconds must be an integer from 1 to 3600')
  return {
    setup: command(raw.setup, 'fixture.setup'),
    ...(raw.teardown === undefined ? {} : { teardown: command(raw.teardown, 'fixture.teardown') }),
    timeout_seconds: timeout,
  }
}

// What a fixture's setup hands to its check: NAME=value lines on stdout. The values are usually
// credentials of a throwaway database, so they are parsed here and written nowhere.
export function parseFixtureEnv(stdout) {
  const variables = {}
  for (const line of stdout.toString('utf8').split('\n')) {
    if (line.trim() === '') continue
    const at = line.indexOf('=')
    const name = at === -1 ? line : line.slice(0, at)
    if (at === -1 || !ENV_NAME.test(name)) throw new PlanError('the fixture setup printed a line that is not NAME=value')
    const upper = name.toUpperCase()
    if (upper.startsWith('SEC_LOOP_')) throw new PlanError(`the fixture setup may not set ${name}: the runner reserves that variable`)
    if (FORBIDDEN_ENV.has(upper)) throw new PlanError(`the fixture setup may not set ${name}: it changes which code runs`)
    variables[name] = line.slice(at + 1)
  }
  return variables
}

function validateOverlay(raw) {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) throw new PlanError('overlay must be an array')
  return raw.map((entry, index) => {
    const path = requireRelative(entry && entry.path, `overlay[${index}].path`)
    if (!SHA256.test(entry.sha256 || '')) throw new PlanError(`overlay[${index}].sha256 must be a SHA-256 digest`)
    return { path, sha256: entry.sha256 }
  })
}

// Returns the normalized plan or throws PlanError. Check kinds a plan leaves out are not an
// error here: the assessment reports them as a gap, so partial evidence is still recorded.
export function validatePlan(raw) {
  if (!raw || typeof raw !== 'object') throw new PlanError('the plan must be a JSON object')
  if (raw.schema_version !== SCHEMA_VERSION) throw new PlanError(`schema_version must be "${SCHEMA_VERSION}"`)
  if (!ID.test(raw.case_id || '')) throw new PlanError('case_id is not a valid id')
  if (!EVIDENCE_LEVELS.includes(raw.evidence_level)) throw new PlanError(`evidence_level must be one of ${EVIDENCE_LEVELS.join(', ')}`)
  if (!raw.finding || typeof raw.finding !== 'object') throw new PlanError('finding must be an object')
  if (!COMMIT.test(raw.expected_base_commit || '')) throw new PlanError('expected_base_commit must be a full commit id')
  if (!SHA256.test(raw.expected_patch_sha256 || '')) throw new PlanError('expected_patch_sha256 must be a SHA-256 digest')
  const byRef = raw.patched_ref !== undefined
  if (byRef === (raw.patch_file !== undefined)) throw new PlanError('give exactly one of patched_ref or patch_file')
  if (byRef && !COMMIT.test(raw.expected_patched_commit || '')) throw new PlanError('expected_patched_commit must be a full commit id')
  if (!Array.isArray(raw.changed_files) || raw.changed_files.length === 0) throw new PlanError('changed_files must be a non-empty array')
  if (!Array.isArray(raw.checks)) throw new PlanError('checks must be an array')
  const checks = raw.checks.map(validateCheck)
  const fixture = validateFixture(raw.fixture)
  const orphan = checks.find((check) => check.fixture)
  if (orphan && !fixture) throw new PlanError(`check ${orphan.id} asks for the fixture, and the plan defines none`)
  const ids = checks.map((check) => check.id)
  if (new Set(ids).size !== ids.length) throw new PlanError('check ids must be unique')
  return {
    schema_version: SCHEMA_VERSION,
    case_id: raw.case_id,
    evidence_level: raw.evidence_level,
    finding: { id: requireString(raw.finding.id, 'finding.id'), summary: requireString(raw.finding.summary, 'finding.summary') },
    base_ref: requireString(raw.base_ref, 'base_ref'),
    expected_base_commit: raw.expected_base_commit,
    ...(byRef
      ? { patched_ref: requireString(raw.patched_ref, 'patched_ref'), expected_patched_commit: raw.expected_patched_commit }
      : { patch_file: requireRelative(raw.patch_file, 'patch_file') }),
    expected_patch_sha256: raw.expected_patch_sha256,
    changed_files: raw.changed_files.map((file, index) => requireRelative(file, `changed_files[${index}]`)),
    overlay: validateOverlay(raw.overlay),
    links: (raw.links || []).map((link, index) => requireRelative(link, `links[${index}]`)),
    ...(fixture ? { fixture } : {}),
    checks: checks.toSorted((a, b) => (a.id < b.id ? -1 : 1)),
  }
}

// Names the caller asked to forward from its own environment into every check.
export function resolveForwardedEnv(names, environment = process.env) {
  const forwarded = {}
  for (const name of names) {
    const upper = name.toUpperCase()
    if (!ENV_NAME.test(name)) throw new PlanError(`--allow-env name is not a valid variable name: ${name}`)
    if (upper.startsWith('SEC_LOOP_')) throw new PlanError(`--allow-env refuses ${name}: the runner reserves that variable`)
    if (FORBIDDEN_ENV.has(upper)) throw new PlanError(`--allow-env refuses ${name}: it changes which code runs`)
    if (CREDENTIAL_ENV.test(upper)) throw new PlanError(`--allow-env refuses ${name}: forwarded values are recorded in the result, and it reads as a credential`)
    if (!(name in environment)) throw new PlanError(`--allow-env requested ${name}, which is not set`)
    forwarded[name] = environment[name]
  }
  return forwarded
}
