#!/usr/bin/env node
import { mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { judgePacket } from './lib/judge.mjs'
import { lockTest } from './lib/lock.mjs'
import { resolveInside } from './lib/paths.mjs'
import { scanFiles } from './lib/scan.mjs'
import { SCOPE_FILE, STATE_DIR, loadScope, matchTarget } from './lib/scope.mjs'
import { AuditError, DEFAULT_ROLES, DEFAULT_SCHEMAS, assessCatalog, runAudit, summarize } from './lib/dbaudit.mjs'
import { CANDIDATE_FILE, importScope, scopeBindingDecision } from './lib/scope-guard.mjs'
import { EXIT } from './lib/assess.mjs'
import { PlanError } from './lib/plan.mjs'
import { runPlan, scaffoldPlan } from './lib/validate.mjs'
import { runAblation } from './lib/ablate.mjs'
import { HuntError, runHunt } from './lib/hunt.mjs'
import { BindingError, FINDINGS_DIR, bindingId, checkVerification, computeBinding, missingParts, sealBinding, verdictBindingDecision } from './lib/verification.mjs'
import { OracleError, runOracle } from './lib/oracle.mjs'
import { detectActor, escalationStatus, requestEscalation, resolveEscalation } from './lib/escalation.mjs'
import { DEFAULT_LIMITS, recordStep } from './lib/orchestrator-state.mjs'
import { findRoot } from './lib/root.mjs'

const USAGE = `Usage: sec-loop.mjs <command>

  scope                       check .sec-loop/scope.json (exit 0 valid, 1 not)
  scope import [candidate] --confirm
                              owner only: turn a reviewed draft (default
                              .sec-loop/scope.candidate.json) into .sec-loop/scope.json. It
                              must load as a valid scope, and an existing authorization is
                              never overwritten (exit 0 imported, 1 not)
  scan <file>...              look for secrets before a file leaves the machine
                              (exit 0 clean, 1 hit, 2 error; prints file:line:rule only)
  lock <test>                 record the test's hash after its first red run
  check <record.json>         check a verification record: every phase present, every cited
                              line quoted as it is in the file, a verdict that follows from
                              the gates, and for a TRUE_POSITIVE a discriminating oracle
                              (exit 0 ok, 1 problems listed). A sealed record must also
                              still match its seal: the finding file, every cited file and
                              the verdict are unchanged since \`seal\`
  seal <record.json>          bind a complete verification record to the bytes it judged:
                              writes the hashes of the finding file, of every cited file and
                              of the verdict into the record (exit 0 sealed, 1 refused)
  oracle <record.json>        judge the proof of a verification record from its two recorded
                              outputs: the positive run must show a success pattern, the
                              negative control must show a baseline pattern, and no success
                              pattern may appear in the control (prints one JSON line;
                              exit 0 discriminating, 1 non-discriminating, 10 inconclusive,
                              64 invalid oracle)
  hunt <hunt.json>            run a variant hunt's search ladder on the baseline and on the
                              fix: every rung must still match the known instance, and
                              every candidate must be triaged (prints JSON; exit 0 complete,
                              1 not, 64 invalid hunt)
  plan <finding id> [options]  write .sec-loop/plans/<id>/plan.json with the baseline, the
                              patch and the locked tests pinned, ready for checks
      --summary <text>        one line describing the finding (required the first time)
      --base <ref>            baseline (default: merge-base with the default branch)
      --patched <ref>         patched commit (default: the uncommitted work in the tree)
      --refresh               pin an existing plan to the current patch, keeping its checks
  validate <plan.json> [--allow-env NAME]...
                              run every check of the plan on isolated checkouts of both
                              revisions and write the evidence next to the plan
                              (exit 0 complete, no findings; 1 findings; 10 incomplete;
                              64 invalid plan or changed inputs)
  ablate <plan.json> [--allow-env NAME]...
                              take each part of the patch out of the patched tree on its
                              own and run the exploit and variant checks again: a check that
                              stays green whichever part is missing does not exercise the fix
                              (exit 0 every check anchored; 1 one is not; 10 incomplete;
                              64 invalid plan or changed inputs)
  judge <packet> [--pro]      send an evidence packet to the judge model, after the scope,
                              secret and opinion checks (prints one JSON object;
                              exit 0 judged, 1 otherwise; key from SEC_LOOP_ABLITERATOR_KEY)
  target <candidate>          decide one path, host, address or URL against the sealed scope
                              (exit 0 IN_SCOPE, 10 ESCALATE: not listed, ask the owner;
                              1 FORBIDDEN or no valid scope: never ask)
  dbaudit --target <host> [--schema <s>]... [--role <r>]... -- <client argv>
                              read a Postgres catalog through the owner's own client (it
                              reads a script on stdin and prints bare rows: psql -At) and
                              list who can reach what: tables without row level security,
                              grants and default privileges for outsider roles, functions
                              and views that run as their owner, publications, public
                              buckets. Read only; the host must be in the sealed scope.
                              Writes .sec-loop/dbaudit/NNN.json (exit 0 ran, 1 refused by
                              the scope, 64 the client failed)
  escalate --action <a> --target <t> --reason <r>
                              ask the owner for a decision the scope does not cover: records
                              a pending request under .sec-loop/escalations, notifies the
                              owner, and pauses the run. A target the scope forbids is
                              refused, never escalated (exit 75 paused, 1 refused)
  resume <id> [--code <code>] owner only, from a terminal outside the agent session: confirm
                              one pending request, once, with the code from the notification.
                              Refused when the scope changed since the request, when it
                              expired, or when the requester tries to confirm its own
                              request (exit 0 resumed, 1 refused)
  escalation <id>             read a request's state (exit 0 APPROVED and the scope is still
                              the one it was confirmed under, 75 PENDING, 1 otherwise)
  step --kind <k> --ref <r> [--depth <n>]
                              record one step of an orchestrated run in the hash-chained log
                              and check the breakers (exit 0 recorded, 1 stop: a limit was
                              reached or the log was changed)

Run from the repository root.`

// EX_TEMPFAIL: nothing failed, the run waits for the owner.
const PAUSED = 75

function fail(message, code = 2) {
  process.stderr.write(`sec-loop: ${message}\n`)
  process.exit(code)
}

function commandScope(root) {
  const loaded = loadScope(root, Date.now())
  const result = loaded.ok ? scopeBindingDecision(root) : loaded
  process.stdout.write(result.ok ? 'SCOPE: VALID\n' : `SCOPE: INVALID (${result.reason})\n`)
  process.exit(result.ok ? 0 : 1)
}

function commandScopeImport(root, args) {
  const options = parseOptions(args, [], ['--confirm'])
  const candidate = resolve(root, options._[0] ?? CANDIDATE_FILE)
  const result = importScope(candidate, join(root, SCOPE_FILE), { confirm: options.confirm === true, nowMs: Date.now() })
  process.stdout.write(result.ok ? 'IMPORTED\n' : `IMPORT FAILED (${result.code}: ${result.reason})\n`)
  process.exit(result.ok ? 0 : 1)
}

function commandScan(files) {
  if (files.length === 0) fail('scan needs at least one file')
  const { hits, errors } = scanFiles(files)
  hits.forEach((hit) => process.stdout.write(`${hit.file}:${hit.line}:${hit.rule}\n`))
  errors.forEach((error) => process.stdout.write(`scan-error: ${error}\n`))
  if (errors.length > 0) {
    process.stdout.write('SCAN: ERROR\n')
    process.exit(2)
  }
  process.stdout.write(hits.length > 0 ? 'SCAN: HIT\n' : `SCAN: CLEAN (${files.length} files)\n`)
  process.exit(hits.length > 0 ? 1 : 0)
}

function commandLock(root, testPath) {
  const resolved = resolveInside(root, testPath)
  if (!resolved) fail(`invalid test path or outside the repository: ${testPath}`)
  const entry = lockTest(root, resolved.rel, resolved.abs)
  process.stdout.write(`LOCKED ${resolved.rel} sha256=${entry.sha256.slice(0, 12)}\n`)
}

function parseOptions(args, valued, flags = []) {
  const options = { _: [] }
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    if (valued.includes(arg)) {
      if (args[i + 1] === undefined) fail(`${arg} needs a value`)
      const key = arg.slice(2)
      options[key] = key === 'allow-env' ? [...(options[key] || []), args[i + 1]] : args[i + 1]
      i += 1
    } else if (flags.includes(arg)) options[arg.slice(2)] = true
    else if (arg.startsWith('--')) fail(`unknown option: ${arg}`)
    else options._.push(arg)
  }
  return options
}

function readRecord(root, file, command) {
  if (!file) fail(`${command} needs the path of a verification record`)
  try {
    return JSON.parse(readFileSync(resolve(root, file), 'utf8'))
  } catch (error) {
    return fail(`cannot read the record: ${error.message}`)
  }
}

async function commandCheck(root, file) {
  const record = readRecord(root, file, 'check')
  const problems = await checkVerification(root, record)
  problems.forEach((problem) => process.stdout.write(`- ${problem}\n`))
  // Additive: records written before sealing existed carry no binding and are judged as before.
  const sealed = record !== null && typeof record === 'object' && record.binding !== undefined
  const binding = sealed ? verdictBindingDecision(root, record) : null
  if (binding && !binding.ok) process.stdout.write(`- binding ${binding.code}: ${binding.reason}\n`)
  if (problems.length > 0) process.stdout.write(`VERIFICATION: INCOMPLETE (${problems.length})\n`)
  else if (binding && !binding.ok) process.stdout.write(`VERIFICATION: BINDING ${binding.code}\n`)
  else process.stdout.write(`VERIFICATION: OK ${record.verdict}${binding ? ' SEALED' : ''}\n`)
  process.exit(problems.length > 0 || (binding && !binding.ok) ? 1 : 0)
}

function refuseSeal(reason) {
  process.stdout.write(`SEAL REFUSED: ${reason}\n`)
  process.exit(1)
}

async function commandSeal(root, file) {
  const record = readRecord(root, file, 'seal')
  // A seal over a record that does not hold would authorize nothing, and would look like it did.
  const problems = await checkVerification(root, record)
  problems.forEach((problem) => process.stdout.write(`- ${problem}\n`))
  if (problems.length > 0) refuseSeal(`VERIFICATION INCOMPLETE (${problems.length})`)
  let binding
  try {
    binding = computeBinding(root, record)
  } catch (error) {
    if (!(error instanceof BindingError)) throw error
    refuseSeal(error.message)
  }
  const missing = missingParts(binding)
  if (missing.length > 0) refuseSeal(`not on disk: ${missing.join(', ')} (the finding is expected at ${FINDINGS_DIR}/${record.finding_id}.md)`)
  const path = resolve(root, file)
  // Renamed into place so an interrupted write cannot leave half a record.
  writeFileSync(`${path}.tmp`, `${JSON.stringify(sealBinding(record, binding), null, 2)}\n`)
  renameSync(`${path}.tmp`, path)
  process.stdout.write(`SEALED ${bindingId(binding).slice(0, 12)}\n`)
}

async function commandOracle(root, file) {
  if (!file) fail('oracle needs the path of a verification record')
  try {
    const record = JSON.parse(readFileSync(resolve(root, file), 'utf8'))
    // A bare oracle object is accepted too, so the proof can be judged before the record is whole.
    const { verdict, reason, matched, noiseMatches, positivePath, controlPath } = await runOracle(root, record?.phases?.poc?.oracle ?? record)
    process.stdout.write(`${JSON.stringify({ verdict, reason, matched, noise_matches: noiseMatches, positive: positivePath, negative_control: controlPath })}\n`)
    process.exit(verdict === 'discriminating' ? EXIT.clean : verdict === 'non_discriminating' ? EXIT.findings : EXIT.incomplete)
  } catch (error) {
    if (error instanceof OracleError || error instanceof SyntaxError) fail(error.message, EXIT.invalid)
    fail(`cannot read the record: ${error.message}`, EXIT.invalid)
  }
}

function commandHunt(root, file) {
  if (!file) fail('hunt needs the path of a hunt file')
  try {
    const result = runHunt(root, JSON.parse(readFileSync(resolve(root, file), 'utf8')))
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`)
    process.exit(result.complete ? 0 : 1)
  } catch (error) {
    if (error instanceof HuntError || error instanceof PlanError || error instanceof SyntaxError) fail(error.message, EXIT.invalid)
    throw error
  }
}

function commandPlan(root, args) {
  const options = parseOptions(args, ['--summary', '--base', '--patched'], ['--refresh'])
  const caseId = options._[0]
  if (!caseId) fail('plan needs a finding id')
  if (!options.summary && !options.refresh) fail('plan needs --summary')
  try {
    const { planPath, plan } = scaffoldPlan({ root, caseId, summary: options.summary, base: options.base, patched: options.patched, refresh: options.refresh })
    process.stdout.write(`PLAN ${planPath}\nbase ${plan.expected_base_commit}\npatch sha256=${plan.expected_patch_sha256.slice(0, 12)} files=${plan.changed_files.length} overlay=${plan.overlay.length} checks=${plan.checks.length}\n`)
  } catch (error) {
    if (error instanceof PlanError) fail(error.message, EXIT.invalid)
    throw error
  }
}

async function commandValidate(root, args) {
  const options = parseOptions(args, ['--allow-env'])
  if (!options._[0]) fail('validate needs the path of a plan.json')
  try {
    const { exitCode, output, result } = await runPlan({ root, planPath: resolve(root, options._[0]), allowEnv: options['allow-env'] || [] })
    process.stdout.write(`${JSON.stringify({ ...result.assessment, evidence_level: result.evidence_level, output })}\n`)
    process.exit(exitCode)
  } catch (error) {
    if (error instanceof PlanError) fail(error.message, EXIT.invalid)
    throw error
  }
}

async function commandAblate(root, args) {
  const options = parseOptions(args, ['--allow-env'])
  if (!options._[0]) fail('ablate needs the path of a plan.json')
  try {
    const { exitCode, output, result } = await runAblation({ root, planPath: resolve(root, options._[0]), allowEnv: options['allow-env'] || [] })
    const { status, checks, unobserved_units, test_warnings } = result
    process.stdout.write(`${JSON.stringify({ status, checks: checks.map(({ id, verdict }) => ({ id, verdict })), unobserved_units, test_warnings: test_warnings.length, output })}\n`)
    process.exit(exitCode)
  } catch (error) {
    if (error instanceof PlanError) fail(error.message, EXIT.invalid)
    throw error
  }
}

function commandTarget(root, candidate) {
  if (!candidate) fail('target needs a path, host, address or URL')
  const loaded = loadScope(root, Date.now())
  const sealed = loaded.ok ? scopeBindingDecision(root) : loaded
  const match = sealed.ok ? matchTarget(loaded, candidate) : { ok: false, escalatable: false, reason: `no valid scope: ${sealed.reason}` }
  process.stdout.write(match.ok ? 'TARGET: IN_SCOPE\n' : `TARGET: ${match.escalatable ? 'ESCALATE' : 'FORBIDDEN'} (${match.reason})\n`)
  process.exit(match.ok ? EXIT.clean : match.escalatable ? EXIT.incomplete : EXIT.findings)
}

// The database is a target like any other: the catalog is read only after the sealed scope
// lists the host the client connects to. The command cannot see where the client really
// connects, so the owner names it and the record keeps what was claimed.
function commandDbaudit(root, args) {
  const split = args.indexOf('--')
  const client = split === -1 ? [] : args.slice(split + 1)
  const own = split === -1 ? args : args.slice(0, split)
  const options = { schema: [], role: [] }
  for (let i = 0; i < own.length; i += 2) {
    const key = own[i]?.slice(2)
    if (!['target', 'schema', 'role'].includes(key) || !own[i].startsWith('--') || own[i + 1] === undefined) fail(`dbaudit: unknown or incomplete option: ${own[i]}`)
    if (key === 'target') options.target = own[i + 1]
    else options[key].push(own[i + 1])
  }
  if (!options.target) fail('dbaudit needs --target <the host the client connects to>')
  const loaded = loadScope(root, Date.now())
  const sealed = loaded.ok ? scopeBindingDecision(root) : loaded
  const match = sealed.ok ? matchTarget(loaded, options.target) : { ok: false, reason: `no valid scope: ${sealed.reason}` }
  if (!match.ok) fail(`DBAUDIT REFUSED (${options.target}: ${match.reason})`, EXIT.findings)
  try {
    const settings = { schemas: options.schema.length ? options.schema : DEFAULT_SCHEMAS, roles: options.role.length ? options.role : DEFAULT_ROLES }
    const catalog = runAudit(client, settings)
    const surfaces = assessCatalog(catalog)
    const parent = join(root, STATE_DIR, 'dbaudit')
    mkdirSync(parent, { recursive: true })
    const taken = readdirSync(parent).map((name) => /^(\d{3})\.json$/.exec(name)?.[1]).filter(Boolean).map(Number)
    const output = join(parent, `${String(Math.max(0, ...taken) + 1).padStart(3, '0')}.json`)
    writeFileSync(output, `${JSON.stringify({ target: options.target, ...settings, client: client[0], surfaces, catalog }, null, 2)}\n`)
    for (const surface of surfaces.filter((candidate) => candidate.level === 'review')) process.stdout.write(`REVIEW ${surface.rule} ${surface.object}: ${surface.detail}\n`)
    process.stdout.write(`${JSON.stringify({ status: 'complete', ...summarize(surfaces), output })}\n`)
  } catch (error) {
    if (error instanceof AuditError) fail(`dbaudit: ${error.message}`, EXIT.invalid)
    throw error
  }
}

function commandEscalate(root, args) {
  const { action, target, reason } = parseOptions(args, ['--action', '--target', '--reason'])
  const result = requestEscalation(root, { action, target, reason, actor: detectActor(), nowMs: Date.now() })
  if (!result.ok) {
    process.stdout.write(`ESCALATION REFUSED (${result.code}: ${result.reason})\n`)
    process.exit(1)
  }
  const short = result.id.slice(0, 12)
  const notice = result.code === 'ALREADY_PENDING' ? 'already asked, not notified again' : result.notified ? 'notified, with the confirmation code' : 'NOT notified (no notification channel here): tell them the id'
  process.stdout.write(`ESCALATED ${result.id}\npending ${result.path}\nowner ${notice}\nPAUSED: stop here. The owner confirms from their own terminal with \`sec-loop.mjs resume ${short}${result.notified ? ' --code <code from the notification>' : ''}\`; then \`sec-loop.mjs escalation ${short}\` reads APPROVED.\n`)
  process.exit(PAUSED)
}

function commandResume(root, args) {
  const options = parseOptions(args, ['--code'])
  if (!options._[0]) fail('resume needs the id of an escalation')
  const result = resolveEscalation(root, options._[0], { actor: detectActor(), nowMs: Date.now(), code: options.code })
  process.stdout.write(result.ok ? `RESUMED ${result.id}\n${result.action} on ${result.target}: confirmed once\n` : `RESUME REFUSED (${result.code}: ${result.reason})\n`)
  process.exit(result.ok ? 0 : 1)
}

function commandEscalation(root, id) {
  if (!id) fail('escalation needs the id of an escalation')
  const result = escalationStatus(root, id, Date.now())
  const about = result.action ? ` ${result.action} on ${result.target}` : ''
  process.stdout.write(`ESCALATION ${result.code}${about}${result.reason ? ` (${result.reason})` : ''}\n`)
  process.exit(result.ok ? 0 : result.code === 'PENDING' ? PAUSED : 1)
}

function commandStep(root, args) {
  const options = parseOptions(args, ['--kind', '--ref', '--depth'])
  const depth = options.depth === undefined ? 0 : Number(options.depth)
  const result = recordStep(root, { kind: options.kind, ref: options.ref, depth, at: new Date().toISOString() })
  if (!result.ok) {
    process.stdout.write(`ORCHESTRATOR: STOP (${result.code}: ${result.reason})\n`)
    process.exit(1)
  }
  process.stdout.write(`STEP ${result.state.step_count}/${DEFAULT_LIMITS.maxSteps} depth ${result.state.max_depth}/${DEFAULT_LIMITS.maxDepth} head=${result.state.head.slice(0, 12)}\n`)
}

const [command, ...rest] = process.argv.slice(2)
// Run from anywhere inside the target: the root is the repository, not the current directory.
const root = findRoot(process.cwd())?.root ?? process.cwd()

if (command === 'scope' && rest[0] === 'import') commandScopeImport(root, rest.slice(1))
else if (command === 'scope') commandScope(root)
else if (command === 'scan') commandScan(rest)
else if (command === 'lock') commandLock(root, rest[0])
else if (command === 'check') await commandCheck(root, rest[0])
else if (command === 'seal') await commandSeal(root, rest[0])
else if (command === 'oracle') await commandOracle(root, rest[0])
else if (command === 'hunt') commandHunt(root, rest[0])
else if (command === 'plan') commandPlan(root, rest)
else if (command === 'validate') await commandValidate(root, rest)
else if (command === 'ablate') await commandAblate(root, rest)
else if (command === 'target') commandTarget(root, rest[0])
else if (command === 'dbaudit') commandDbaudit(root, rest)
else if (command === 'escalate') commandEscalate(root, rest)
else if (command === 'resume') commandResume(root, rest)
else if (command === 'escalation') commandEscalation(root, rest[0])
else if (command === 'step') commandStep(root, rest)
else if (command === 'judge') {
  const packetPath = rest.find((arg) => arg !== '--pro')
  if (!packetPath) fail('judge needs a packet path')
  const result = await judgePacket({
    root,
    packetPath,
    tier: rest.includes('--pro') ? 'pro' : 'flash',
    apiKey: process.env.SEC_LOOP_ABLITERATOR_KEY,
  })
  process.stdout.write(JSON.stringify(result, null, 2) + '\n')
  process.exit(result.status === 'judged' ? 0 : 1)
}
else {
  process.stdout.write(USAGE + '\n')
  process.exit(command === undefined || command === '--help' || command === '-h' ? 0 : 2)
}
