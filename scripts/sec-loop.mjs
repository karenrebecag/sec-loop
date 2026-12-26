#!/usr/bin/env node
import { judgePacket } from './lib/judge.mjs'
import { lockTest } from './lib/lock.mjs'
import { resolveInside } from './lib/paths.mjs'
import { scanFiles } from './lib/scan.mjs'
import { evaluateScope, readScope } from './lib/scope.mjs'
import { verifyFix } from './lib/verify.mjs'

const USAGE = `Usage: sec-loop.mjs <command>

  scope                       check .sec-loop/scope.json (exit 0 valid, 1 not)
  scan <file>...              look for secrets before a file leaves the machine
                              (exit 0 clean, 1 hit, 2 error; prints file:line:rule only)
  lock <test>                 record the test's hash after its first red run
  verify <test> [options] [-- <command>...]
                              prove the test is red on the baseline and green now
                              (prints one JSON line; exit 0 closed, 1 unverified)
      --base <ref>            baseline commit (default: merge-base with the default branch)
      --expect <regex>        message the baseline failure must contain
      -- <command>...         test runner, {test} is replaced by the test path
                              (default: node:test, loaded by import)
  judge <packet> [--pro]      send an evidence packet to the judge model, after the scope,
                              secret and opinion checks (prints one JSON object;
                              exit 0 judged, 1 otherwise; key from SEC_LOOP_ABLITERATOR_KEY)

Run from the repository root.`

function fail(message, code = 2) {
  process.stderr.write(`sec-loop: ${message}\n`)
  process.exit(code)
}

function commandScope(root) {
  const result = evaluateScope(readScope(root), Date.now())
  process.stdout.write(result.ok ? 'SCOPE: VALID\n' : `SCOPE: INVALID (${result.reason})\n`)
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

function parseVerify(args) {
  const split = args.indexOf('--')
  const own = split === -1 ? args : args.slice(0, split)
  const command = split === -1 ? undefined : args.slice(split + 1)
  const options = { command: command && command.length > 0 ? command : undefined }
  let testPath
  for (let i = 0; i < own.length; i += 1) {
    if (own[i] === '--base' || own[i] === '--expect') {
      const value = own[i + 1]
      if (value === undefined) fail(`${own[i]} needs a value`)
      if (own[i] === '--base') options.base = value
      else {
        try {
          options.expect = new RegExp(value)
        } catch {
          fail(`--expect is not a valid regular expression: ${value}`)
        }
      }
      i += 1
    } else if (testPath === undefined) testPath = own[i]
    else fail(`unexpected argument: ${own[i]}`)
  }
  if (testPath === undefined) fail('verify needs a test path')
  return { testPath, options }
}

function commandVerify(root, args) {
  const { testPath, options } = parseVerify(args)
  const result = verifyFix(root, testPath, options)
  process.stdout.write(JSON.stringify(result) + '\n')
  process.exit(result.status === 'closed' ? 0 : 1)
}

const [command, ...rest] = process.argv.slice(2)
const root = process.cwd()

if (command === 'scope') commandScope(root)
else if (command === 'scan') commandScan(rest)
else if (command === 'lock') commandLock(root, rest[0])
else if (command === 'verify') commandVerify(root, rest)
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
