import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { AuditError, assessCatalog, auditSql, runAudit, summarize } from '../lib/dbaudit.mjs'

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'sec-loop.mjs')
const table = (name, extra = {}) => ({ schema: 'public', name, rls: true, forced: false, policies: 1, grants: [], ...extra })
const rules = (catalog) => assessCatalog(catalog).map((surface) => `${surface.level}:${surface.rule}:${surface.object}`)

test('RB-dbaudit: a table an outsider role can reach without row level security is a surface to review', () => {
  const grants = [{ role: 'anon', privilege: 'SELECT' }, { role: 'anon', privilege: 'INSERT' }]
  assert.deepEqual(rules({ tables: [table('notes', { rls: false, grants })] }), ['review:rls-off-and-granted:public.notes'])
})

test('RB-dbaudit: a table kept out of reach by grants alone is a note, not a finding', () => {
  assert.deepEqual(rules({ tables: [table('notes', { rls: false })] }), ['note:rls-off:public.notes'])
  assert.deepEqual(rules({ tables: [table('notes')] }), [])
})

test('RB-dbaudit: a function that runs as its owner is reviewed when outsiders can call it or its search_path floats', () => {
  const fn = (extra) => ({ schema: 'public', name: 'f', arguments: 'uuid', definer: true, pinned_search_path: true, executable_by: [], ...extra })
  assert.deepEqual(rules({ functions: [fn({})] }), [])
  assert.deepEqual(rules({ functions: [fn({ executable_by: ['PUBLIC'] })] }), ['review:definer-function-exposed:public.f(uuid)'])
  assert.deepEqual(rules({ functions: [fn({ pinned_search_path: false })] }), ['note:definer-function-search-path:public.f(uuid)'])
  assert.deepEqual(rules({ functions: [fn({ definer: false, executable_by: ['PUBLIC'], pinned_search_path: false })] }), [])
})

test('RB-dbaudit: default privileges for an outsider role, and a view that runs as its owner, are reviewed', () => {
  const catalog = {
    default_privileges: [{ owner: 'supabase_admin', schema: 'public', object_type: 'r', role: 'anon', privileges: ['SELECT'] }],
    views: [{ schema: 'public', name: 'v', invoker: false, grants: [{ role: 'authenticated', privilege: 'SELECT' }] }, { schema: 'public', name: 'w', invoker: true, grants: [{ role: 'anon', privilege: 'SELECT' }] }],
  }
  assert.deepEqual(rules(catalog), ['review:view-runs-as-owner:public.v', 'review:default-privileges:supabase_admin in public (r)'])
  assert.deepEqual(summarize(assessCatalog(catalog)), { review: 2, note: 0, by_rule: { 'view-runs-as-owner': 1, 'default-privileges': 1 } })
})

test('RB-dbaudit: a schema or role name that is not a plain identifier never reaches the query', () => {
  assert.throws(() => auditSql({ schemas: ["public'); drop table x; --"] }), AuditError)
  assert.throws(() => auditSql({ roles: ['Anon'] }), AuditError)
  assert.throws(() => auditSql({ schemas: [] }), AuditError)
  assert.match(auditSql({ schemas: ['public', 'api'], roles: ['web_anon'] }), /array\['public','api'\]::text\[\]/)
})

test('RB-dbaudit: the query is sent on stdin, read only, and the row is found among what the client prints', () => {
  const calls = []
  const exec = (file, args, options) => {
    calls.push({ file, args, input: options.input })
    return 'SET\nsec_loop_dbaudit:{"tables": [], "views": []}\n'
  }
  assert.deepEqual(runAudit(['psql', '-At', 'postgres://example.invalid/db'], {}, { exec }), { tables: [], views: [] })
  assert.equal(calls[0].file, 'psql')
  assert.match(calls[0].input, /^set default_transaction_read_only = on;/)
  assert.throws(() => runAudit(['psql'], {}, { exec: () => ' schema | name \n--------\n' }), /unaligned/)
  assert.throws(() => runAudit([], {}, { exec }), /client command/)
  const failing = () => {
    throw Object.assign(new Error('exit 2'), { stderr: 'psql: error: connection refused\nmore' })
  }
  assert.throws(() => runAudit(['psql'], {}, { exec: failing }), /connection refused$/)
})

test('RB-dbaudit: without a sealed scope that lists the host, the client is never started', () => {
  const root = mkdtempSync(join(tmpdir(), 'sec-loop-dbaudit-'))
  try {
    execFileSync('git', ['init', '-q'], { cwd: root })
    const marker = join(root, 'ran')
    const run = spawnSync(process.execPath, [CLI, 'dbaudit', '--target', 'db.example.test', '--', 'touch', marker], { cwd: root, encoding: 'utf8' })
    assert.equal(run.status, 1)
    assert.match(run.stderr, /DBAUDIT REFUSED/)
    assert.equal(spawnSync('test', ['-e', marker]).status, 1)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
