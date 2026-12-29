import { spawn } from 'node:child_process'
import { closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { constants, tmpdir } from 'node:os'
import { delimiter, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { MARKER_KINDS, PlanError, REACHED_MARKER, expectedExit, parseFixtureEnv } from './plan.mjs'
import { sha256 } from './revisions.mjs'

// Runs one check on one revision and records what happened. Each run gets its own scratch
// directory and its own copy of the plan's helper files, and its output is captured under a
// random name: the two revisions must have no shared place to leave each other a note, and an
// exploit check must have no way to learn which revision it is running on.

const BASE_ENV_KEYS = ['COMSPEC', 'HOME', 'LOGNAME', 'PATH', 'PATHEXT', 'SHELL', 'SYSTEMROOT', 'USER', 'WINDIR', 'XDG_CACHE_HOME']
const FIXED_ENV = { LANG: 'C', LC_ALL: 'C', TZ: 'UTC', NO_COLOR: '1', TERM: 'dumb', PYTHONHASHSEED: '0' }
const MAX_ARCHIVED_BYTES = 16 * 1024 * 1024

function isInside(parent, child) {
  const rel = relative(parent, child)
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
}

function expand(value, paths, side) {
  const expanded = value.replaceAll('{checkout}', paths.checkout).replaceAll('{scratch}', paths.scratch).replaceAll('{plan_dir}', paths.planDir)
  return side === null ? expanded : expanded.replaceAll('{side}', side)
}

function buildEnv(check, paths, side, context, fixtureEnv = {}) {
  const inherited = Object.fromEntries(BASE_ENV_KEYS.filter((key) => key in process.env).map((key) => [key, process.env[key]]))
  const own = Object.fromEntries(Object.entries(check.env).map(([key, value]) => [key, expand(value, paths, side)]))
  return {
    ...inherited,
    ...context.forwardedEnv,
    ...fixtureEnv,
    ...own,
    SEC_LOOP_CHECKOUT: paths.checkout,
    SEC_LOOP_SCRATCH: paths.scratch,
    SEC_LOOP_PLAN_DIR: paths.planDir,
    SEC_LOOP_CASE_ID: context.caseId,
    SEC_LOOP_REACHED_MARKER: REACHED_MARKER,
    TEMP: paths.scratch,
    TMP: paths.scratch,
    TMPDIR: paths.scratch,
    ...(side === null ? {} : { SEC_LOOP_SIDE: side }),
    ...FIXED_ENV,
  }
}

function resolveExecutable(argv0, cwd, env) {
  if (argv0.includes('/')) return resolve(cwd, argv0)
  for (const dir of (env.PATH || '').split(delimiter).filter(Boolean)) {
    if (existsSync(join(dir, argv0))) return join(dir, argv0)
  }
  return null
}

// Records a digest of every file named on the command line, and keeps a copy of the ones that
// live in the checkout or the plan directory, so a reviewer can read exactly what ran. Files
// elsewhere are hashed but never copied: a data-file argument must not pull a host credential
// into the evidence.
function archiveArgvFiles(argv, original, cwd, env, evidence, roots) {
  const records = []
  argv.forEach((argument, index) => {
    const candidate = index === 0 ? resolveExecutable(argument, cwd, env) : resolve(cwd, argument)
    if (!candidate || !existsSync(candidate) || !statSync(candidate).isFile()) return
    const real = realpathSync(candidate)
    const bytes = readFileSync(real)
    const digest = sha256(bytes)
    const record = { index, argument: original[index], sha256: digest, archived: null }
    if (!roots.some((root) => isInside(realpathSync(root), real))) record.unarchived_reason = 'outside the checkout and the plan directory'
    else if (bytes.length > MAX_ARCHIVED_BYTES) record.unarchived_reason = 'larger than the archive limit'
    else {
      mkdirSync(join(evidence, 'helpers'), { recursive: true })
      writeFileSync(join(evidence, 'helpers', digest), bytes)
      record.archived = `helpers/${digest}`
    }
    records.push(record)
  })
  return records
}

// Resolves with { status, exitCode, error }. The child leads its own process group so a
// timeout can take down whatever it spawned, not just the runner at the top.
function runProcess(argv, { cwd, env, stdout, stderr, timeoutSeconds }) {
  return new Promise((done) => {
    let child
    try {
      child = spawn(argv[0], argv.slice(1), { cwd, env, stdio: ['ignore', stdout, stderr], detached: process.platform !== 'win32' })
    } catch (error) {
      done({ status: 'execution_error', exitCode: null, error: error.message })
      return
    }
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      try {
        if (process.platform === 'win32') child.kill('SIGKILL')
        else process.kill(-child.pid, 'SIGKILL')
      } catch {
        // already exited between the timer firing and the kill
      }
    }, timeoutSeconds * 1000)
    child.on('error', (error) => {
      clearTimeout(timer)
      done({ status: 'execution_error', exitCode: null, error: error.message })
    })
    child.on('close', (code, signal) => {
      clearTimeout(timer)
      // A crash is an outcome like any other exit, so a signal is recorded as a negative code.
      const exitCode = code ?? -(constants.signals[signal] || 1)
      if (timedOut) done({ status: 'timeout', exitCode, error: `exceeded ${timeoutSeconds} seconds` })
      else done({ status: 'completed', exitCode, error: null })
    })
  })
}

// The marker counts only as a whole line on stdout. A stack trace echoes the source line that
// failed, so the same token on stderr or inside a longer line proves nothing ran.
export function markerPresent(stdout) {
  return stdout.toString('utf8').split('\n').some((line) => line.trim() === REACHED_MARKER)
}

function materializePlanDir(artifacts, target) {
  mkdirSync(target, { recursive: true })
  for (const artifact of artifacts) {
    mkdirSync(dirname(join(target, artifact.path)), { recursive: true })
    writeFileSync(join(target, artifact.path), artifact.bytes, { mode: artifact.mode })
  }
}

// The temporary directories of a run. A test runner can leave a child that is still writing its
// cache when the check exits, and a single pass then fails with ENOTEMPTY and loses the run.
const removeTree = (dir) => rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 })

// Runs the plan's fixture setup for one check on one revision. Its output goes to a private
// directory that is deleted, never to the evidence: what it prints is the access to whatever it
// created. Only the names of the variables and the exit codes are recorded.
async function setUpFixture(fixture, check, paths, context, capture) {
  const env = { ...buildEnv({ ...check, env: {} }, paths, null, context), SEC_LOOP_FIXTURE_DIR: paths.fixtureDir }
  const argv = fixture.setup.map((argument) => expand(argument, paths, null))
  // The script is evidence even though its output is not: a reviewer has to see what prepared the run.
  const files = archiveArgvFiles(argv, fixture.setup, paths.checkout, env, context.evidence, [paths.checkout, paths.planDir])
  const out = openSync(join(capture, 'fixture-out'), 'w')
  const err = openSync(join(capture, 'fixture-err'), 'w')
  const outcome = await runProcess(argv, { cwd: paths.checkout, env, stdout: out, stderr: err, timeoutSeconds: fixture.timeout_seconds })
  closeSync(out)
  closeSync(err)
  if (outcome.status !== 'completed' || outcome.exitCode !== 0) {
    throw new PlanError(`fixture setup failed for ${check.id} (${outcome.status}, exit ${outcome.exitCode}); its output is not kept, run it by hand to read it`)
  }
  return { variables: parseFixtureEnv(readFileSync(join(capture, 'fixture-out'))), env, sha256: files.find((record) => record.index !== 0 && record.archived)?.sha256 ?? files[0]?.sha256 ?? null }
}

async function tearDownFixture(fixture, paths, env, capture) {
  if (!fixture.teardown) return null
  const argv = fixture.teardown.map((argument) => expand(argument, paths, null))
  const sink = openSync(join(capture, 'fixture-teardown'), 'w')
  try {
    return (await runProcess(argv, { cwd: paths.checkout, env, stdout: sink, stderr: sink, timeoutSeconds: fixture.timeout_seconds })).exitCode
  } finally {
    closeSync(sink)
  }
}

export async function executeCheck(check, side, checkout, context, sequence) {
  const cwd = resolve(checkout, check.cwd)
  if (!isInside(checkout, cwd)) throw new PlanError(`check ${check.id} cwd escaped its checkout`)
  if (!existsSync(cwd) || !statSync(cwd).isDirectory()) throw new PlanError(`check ${check.id} cwd does not exist on ${side}: ${check.cwd}`)

  const stem = `${String(sequence).padStart(3, '0')}-${check.id}-${side}`
  const needsMarker = MARKER_KINDS.has(check.kind)
  const visibleSide = needsMarker ? null : side
  const scratch = mkdtempSync(join(tmpdir(), 'sec-loop-check-'))
  const planRoot = mkdtempSync(join(tmpdir(), 'sec-loop-plan-'))
  const capture = mkdtempSync(join(tmpdir(), 'sec-loop-out-'))
  const fixtureDir = mkdtempSync(join(tmpdir(), 'sec-loop-fixture-'))
  const paths = { checkout, scratch, planDir: join(planRoot, 'plan'), fixtureDir }
  const fixture = check.fixture ? context.fixture : null
  let prepared = null
  try {
    materializePlanDir(context.planArtifacts, paths.planDir)
    if (fixture) prepared = await setUpFixture(fixture, check, paths, context, capture)
    const argv = check.argv.map((argument) => expand(argument, paths, visibleSide))
    const env = buildEnv(check, paths, visibleSide, context, prepared?.variables)
    const argvFiles = archiveArgvFiles(argv, check.argv, cwd, env, context.evidence, [checkout, paths.planDir])

    const stdoutFd = openSync(join(capture, 'out'), 'w')
    const stderrFd = openSync(join(capture, 'err'), 'w')
    const outcome = await runProcess(argv, { cwd, env, stdout: stdoutFd, stderr: stderrFd, timeoutSeconds: check.timeout_seconds })
    closeSync(stdoutFd)
    closeSync(stderrFd)

    const stdout = readFileSync(join(capture, 'out'))
    const stderr = readFileSync(join(capture, 'err'))
    writeFileSync(join(context.evidence, `${stem}.stdout`), stdout)
    writeFileSync(join(context.evidence, `${stem}.stderr`), stderr)
    cpSync(scratch, join(context.evidence, 'scratch', stem), { recursive: true })

    const expected = expectedExit(check.kind, side)
    const exitMatches = outcome.exitCode !== null && (expected === 'zero' ? outcome.exitCode === 0 : outcome.exitCode !== 0)
    return {
      side,
      argv: check.argv,
      argv0_sha256: argvFiles.find((record) => record.index === 0)?.sha256 ?? null,
      argv_files: argvFiles,
      cwd: check.cwd,
      scratch: `scratch/${stem}`,
      status: outcome.status,
      exit_code: outcome.exitCode,
      expected,
      matched: outcome.status === 'completed' && exitMatches,
      marker: needsMarker ? markerPresent(stdout) : null,
      stdout: `${stem}.stdout`,
      stdout_sha256: sha256(stdout),
      stderr: `${stem}.stderr`,
      stderr_sha256: sha256(stderr),
      error: outcome.error,
      ...(prepared ? { fixture_env: Object.keys(prepared.variables).toSorted(), fixture_setup_sha256: prepared.sha256 } : {}),
    }
  } finally {
    // Teardown runs even when the check threw, with what setup handed over: it has to find what to remove.
    if (prepared) await tearDownFixture(fixture, paths, { ...prepared.env, ...prepared.variables }, capture).catch(() => null)
    for (const dir of [scratch, planRoot, capture, fixtureDir]) removeTree(dir)
  }
}

export async function observeCheck(check, side, checkout, context, sequence) {
  try {
    return await executeCheck(check, side, checkout, context, sequence)
  } catch (error) {
    if (!(error instanceof PlanError) && !error.code) throw error
    return {
      side, argv: check.argv, cwd: check.cwd, status: 'execution_error', exit_code: null,
      expected: expectedExit(check.kind, side), matched: false, marker: null, error: error.message,
      argv_files: [], stdout: null, stderr: null,
    }
  }
}
