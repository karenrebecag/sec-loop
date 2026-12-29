import { execFileSync } from 'node:child_process'

// A fixed, read-only look at who can reach what in a Postgres database. The questions are the
// ones a database's own advisors ask (row level security, grants, default privileges, functions
// that run as their owner); the answers come from the catalog, so the run is the same every
// time and costs no judgment. What it returns are surfaces to verify, never verdicts.

const IDENTIFIER = /^[a-z_][a-z0-9_]{0,62}$/
const MARK = 'sec_loop_dbaudit'
export const DEFAULT_SCHEMAS = ['public']
// The roles an anonymous or signed-in outsider arrives as on Supabase and PostgREST. PUBLIC is
// always checked; a role that does not exist in the database matches nothing.
export const DEFAULT_ROLES = ['anon', 'authenticated']

export class AuditError extends Error {}

function names(list, what) {
  if (!Array.isArray(list) || list.length === 0) throw new AuditError(`give at least one ${what}`)
  for (const name of list) if (!IDENTIFIER.test(name)) throw new AuditError(`${what} ${JSON.stringify(name)} is not a plain lowercase identifier`)
  return `array[${list.map((name) => `'${name}'`).join(',')}]::text[]`
}

// One statement, so the client prints one row; jsonb, because json_agg breaks its output into lines. Identifiers are checked against a strict pattern
// before they are placed in the text, since a catalog query cannot take bind parameters through
// a client that reads a script on stdin.
export function auditSql({ schemas = DEFAULT_SCHEMAS, roles = DEFAULT_ROLES } = {}) {
  const s = names(schemas, 'schema')
  const r = names(roles, 'role')
  const grantee = `case when a.grantee = 0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end`
  const outsider = `(a.grantee = 0 or pg_get_userbyid(a.grantee) = any(${r}))`
  const rows = (query) => `coalesce((select json_agg(t) from (${query}) t), '[]'::json)`
  return `set default_transaction_read_only = on;
select '${MARK}:' || (json_build_object(
  'tables', ${rows(`
    select n.nspname as schema, c.relname as name, c.relrowsecurity as rls, c.relforcerowsecurity as forced,
      (select count(*) from pg_policy p where p.polrelid = c.oid) as policies,
      coalesce((select json_agg(json_build_object('role', ${grantee}, 'privilege', a.privilege_type))
        from aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a where ${outsider}), '[]'::json) as grants
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = any(${s}) and c.relkind in ('r', 'p') order by 1, 2`)},
  'views', ${rows(`
    select n.nspname as schema, c.relname as name,
      coalesce(c.reloptions::text ~ 'security_invoker=(true|on|1)', false) as invoker,
      coalesce((select json_agg(json_build_object('role', ${grantee}, 'privilege', a.privilege_type))
        from aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a where ${outsider}), '[]'::json) as grants
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = any(${s}) and c.relkind in ('v', 'm') order by 1, 2`)},
  'functions', ${rows(`
    select n.nspname as schema, p.proname as name, pg_get_function_identity_arguments(p.oid) as arguments,
      p.prosecdef as definer,
      exists (select 1 from unnest(coalesce(p.proconfig, '{}')) setting where setting like 'search_path=%') as pinned_search_path,
      coalesce((select json_agg(distinct ${grantee})
        from aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
        where a.privilege_type = 'EXECUTE' and ${outsider}), '[]'::json) as executable_by
    from pg_proc p join pg_namespace n on n.oid = p.pronamespace
    where n.nspname = any(${s})
      and not exists (select 1 from pg_depend d where d.objid = p.oid and d.deptype = 'e') order by 1, 2, 3`)},
  'default_privileges', ${rows(`
    select pg_get_userbyid(d.defaclrole) as owner, coalesce(n.nspname, '*') as schema, d.defaclobjtype as object_type,
      ${grantee} as role, json_agg(a.privilege_type order by a.privilege_type) as privileges
    from pg_default_acl d left join pg_namespace n on n.oid = d.defaclnamespace, aclexplode(d.defaclacl) a
    where ${outsider} and (d.defaclnamespace = 0 or n.nspname = any(${s}))
    group by 1, 2, 3, 4 order by 1, 2, 3, 4`)},
  'publications', ${rows(`
    select pubname as publication, schemaname as schema, tablename as name
    from pg_publication_tables where schemaname = any(${s}) order by 1, 2, 3`)},
  'privileged_logins', ${rows(`
    select rolname as role, rolsuper as superuser, rolbypassrls as bypasses_rls
    from pg_roles where rolcanlogin and (rolsuper or rolbypassrls) and rolname !~ '^pg_' order by 1`)},
  'public_buckets', case when to_regclass('storage.buckets') is null then '[]'::json else coalesce((
    select json_agg(x::text) from unnest(xpath('/table/row[public="true"]/id/text()',
      query_to_xml('select id, public from storage.buckets order by id', false, false, ''))) x), '[]'::json) end
)::jsonb)::text;
`
}

// The client is whatever the owner already uses to reach the database (psql, or psql inside the
// database's container), given as an argv that reads a script on stdin and prints bare rows.
export function runAudit(client, options = {}, { exec = execFileSync } = {}) {
  if (!Array.isArray(client) || client.length === 0) throw new AuditError('give the client command after --, for example: -- psql -At "$DATABASE_URL"')
  let output
  try {
    output = exec(client[0], client.slice(1), { input: auditSql(options), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 60_000, stdio: ['pipe', 'pipe', 'pipe'] })
  } catch (error) {
    throw new AuditError(`the client failed: ${String(error.stderr || error.message).trim().split('\n')[0]}`)
  }
  const line = String(output).split('\n').find((candidate) => candidate.startsWith(`${MARK}:`))
  if (!line) throw new AuditError('the client did not print the audit row; it must print unaligned, tuples-only output (psql -At)')
  try {
    return JSON.parse(line.slice(MARK.length + 1))
  } catch {
    throw new AuditError('the audit row is not valid JSON; the client wrapped or truncated it')
  }
}

const REFERENCES = {
  rls: 'https://supabase.com/docs/guides/database/postgres/row-level-security',
  api: 'https://supabase.com/docs/guides/api/securing-your-api',
  definer: 'https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY',
  defaults: 'https://www.postgresql.org/docs/current/sql-alterdefaultprivileges.html',
  rolesDoc: 'https://www.postgresql.org/docs/current/role-attributes.html',
}

const rolesOf = (grants) => [...new Set(grants.map((grant) => grant.role))].toSorted()

// Two levels. `review`: an outsider role can reach the object, or new objects are born reachable.
// `note`: nothing reaches it today, and one layer is all that keeps it so.
export function assessCatalog(catalog) {
  const surfaces = []
  const add = (level, rule, object, detail, reference) => surfaces.push({ level, rule, object, detail, reference })
  for (const table of catalog.tables ?? []) {
    const object = `${table.schema}.${table.name}`
    const reach = rolesOf(table.grants ?? [])
    if (!table.rls && reach.length > 0) add('review', 'rls-off-and-granted', object, `row level security is off and ${reach.join(', ')} hold privileges: every row is reachable through those roles`, REFERENCES.rls)
    else if (!table.rls) add('note', 'rls-off', object, 'row level security is off; only the absence of grants keeps outsider roles out', REFERENCES.api)
    else if (Number(table.policies) === 0 && reach.length > 0) add('note', 'rls-without-policy', object, `row level security is on with no policy: ${reach.join(', ')} hold privileges and read no rows`, REFERENCES.rls)
  }
  for (const view of catalog.views ?? []) {
    const reach = rolesOf(view.grants ?? [])
    if (!view.invoker && reach.length > 0) add('review', 'view-runs-as-owner', `${view.schema}.${view.name}`, `${reach.join(', ')} can read it and it runs with its owner's rights, so the policies of the tables under it do not apply`, REFERENCES.rls)
  }
  for (const fn of catalog.functions ?? []) {
    if (!fn.definer) continue
    const object = `${fn.schema}.${fn.name}(${fn.arguments})`
    const reach = fn.executable_by ?? []
    if (reach.length > 0) add('review', 'definer-function-exposed', object, `runs as its owner and ${reach.join(', ')} can execute it`, REFERENCES.definer)
    if (!fn.pinned_search_path) add(reach.length > 0 ? 'review' : 'note', 'definer-function-search-path', object, 'runs as its owner without a fixed search_path', REFERENCES.definer)
  }
  for (const entry of catalog.default_privileges ?? []) {
    add('review', 'default-privileges', `${entry.owner} in ${entry.schema} (${entry.object_type})`, `objects ${entry.owner} creates are born with ${entry.privileges.join(', ')} for ${entry.role}`, REFERENCES.defaults)
  }
  for (const published of catalog.publications ?? []) add('note', 'published-table', `${published.schema}.${published.name}`, `changes are broadcast through publication ${published.publication}`, REFERENCES.api)
  for (const login of catalog.privileged_logins ?? []) add('note', 'privileged-login', login.role, `can log in and ${login.superuser ? 'is a superuser' : 'bypasses row level security'}: no application should connect as it`, REFERENCES.rolesDoc)
  for (const bucket of catalog.public_buckets ?? []) add('note', 'public-bucket', `storage bucket ${bucket}`, 'its objects are readable without authentication', REFERENCES.api)
  return surfaces
}

export function summarize(surfaces) {
  const byRule = {}
  for (const surface of surfaces) byRule[surface.rule] = (byRule[surface.rule] ?? 0) + 1
  return { review: surfaces.filter((surface) => surface.level === 'review').length, note: surfaces.filter((surface) => surface.level === 'note').length, by_rule: byRule }
}
