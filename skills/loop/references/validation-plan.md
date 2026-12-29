# Validation plan

`SL plan <id>` writes `.sec-loop/plans/<id>/plan.json` with everything pinned: the baseline commit, the patch and its hash, the files it changes, and the locked tests (`overlay`), which are copied into both checkouts so the same test runs on both. You add only `checks`. Every test file a check runs that the patch adds must be locked first, whatever its kind: a file that is not in `overlay` does not exist on the baseline checkout. Commands are the project's own test runner (`npx --no-install vitest run <file>`, `pytest <file>`), not only `node --test`. Do not edit the pinned fields; after the fix changes, run `SL plan <id> --refresh`.

## A check

```json
{
  "id": "b-exploit-idor",
  "kind": "exploit",
  "rationale": "The locked test reads another user's note, which the invariant forbids.",
  "covers": ["src/notes.mjs"],
  "argv": ["node", "--test", "test/idor.test.mjs"],
  "timeout_seconds": 120
}
```

- `id`: letters, digits, `.`, `_`, `-`. Checks run in id order.
- `kind`: `control`, `exploit`, `variant`, `behavior`, `regression`, `security`, or `suite`.
- `rationale`: why this check is evidence for this finding. A reviewer reads it.
- `covers`: the files or behaviors it exercises.
- `argv`: the command as an array. Shell strings (`sh -c "..."`) are refused: put anything that needs a shell in a script file and run the file.
- `cwd`: optional, relative to the checkout. `env`: optional string map. `timeout_seconds`: optional, 1 to 3600, default 300.
- `compare_stream`: `stdout`, `stderr`, or `combined`. Required for `behavior`, forbidden elsewhere.

Each check runs in a clean checkout of each revision, with a minimal environment and its own temporary directory. In `argv` and `env`, `{checkout}`, `{scratch}`, and `{plan_dir}` are replaced with real paths. The same values are in `SEC_LOOP_CHECKOUT`, `SEC_LOOP_SCRATCH`, and `SEC_LOOP_PLAN_DIR`. Files you put next to `plan.json` are helpers: each run gets a fresh copy of them at `{plan_dir}`.

## The reached marker

An `exploit` or `variant` check must print the value of `SEC_LOOP_REACHED_MARKER` as a line of its own on stdout, immediately before its assertion:

```js
const leaked = getNote(store, 'bob', 'n1')          // setup and the vulnerable call first
console.log(process.env.SEC_LOOP_REACHED_MARKER)    // then the marker
assert.equal(leaked, null)                          // then only assertions
```

A failing run without the marker is recorded as a gap, never as a reproduction: a missing import and a failed assertion both exit nonzero. These two kinds also may not use `{side}` or `SEC_LOOP_SIDE`, because the assertion has to be the same on both revisions.

## One of each kind

| Kind | Example `argv` |
|---|---|
| `control` | `["node", "--test", "test/unrelated.test.mjs"]`: a test that does not touch the changed code |
| `exploit` | `["node", "--test", "test/idor.test.mjs"]`: the locked regression test |
| `variant` | `["node", "--test", "test/idor-delete.test.mjs"]`: the same invariant through `deleteNote` |
| `behavior` | `["node", "{plan_dir}/owner-reads.mjs"]`: prints what the owner gets, with `"compare_stream": "stdout"` |
| `regression` | `["node", "--test", "test/notes.test.mjs"]`: the existing tests of the module |
| `security` | `["node", "--test", "test/auth.test.mjs"]`: a neighbouring check the fix must not weaken |
| `suite` | `["npm", "test"]` |

For `behavior`, print only deterministic output: no timestamps, random ids, absolute paths, or durations. With a test runner that prints timings on stdout, write the value to stderr and compare `stderr`.

## A fixture, when a check needs more than the checkout

A clean checkout has no database and no environment file, so a test that needs either fails there on both revisions and proves nothing. A plan can define one `fixture`, and a check asks for it with `"fixture": true`:

```json
"fixture": {
  "setup": ["sh", "{plan_dir}/fixture-up.sh"],
  "teardown": ["sh", "{plan_dir}/fixture-down.sh"],
  "timeout_seconds": 120
}
```

- `setup` runs before the check, once per check and per revision, in the checkout, and does not know which revision it is on. It creates what the check needs: a database cloned from an already migrated template, a container, a link to a local environment file.
- Every line it prints on stdout must be `NAME=value`. Those variables are given to the check and to `teardown`. Nothing else may be printed there.
- What `setup` prints is kept nowhere: not its stdout, not its stderr. The result records the names of the variables, the hash of the script, and nothing more. The script itself is archived, so do not write a credential into it; read it from where the project keeps it.
- `teardown` runs after the check, also when the check failed, and removes what `setup` created.
- A `setup` that fails makes the check a gap. Run it by hand to see why.
- Give each run its own database. Two revisions that share one leave each other data, and the second run stops being evidence. `SEC_LOOP_FIXTURE_DIR` is a private directory for the run, deleted afterwards.
- A file the scope lists under `out_of_scope` stays out of reach of a fixture too. If the tests need it, the owner changes the scope first.

A check still prints whatever its test prints. A test that logs its connection string writes it into the evidence: read the raw output before sharing a result.

## A finding in the database

When the invariant lives in the database (a grant, a row level security policy, a function that runs as its owner), write the test where the rule is enforced: in SQL, with the database's own test runner, and not through the application. The `exploit` and `variant` checks then run that runner as their `argv`, with the fixture supplying the database.

The reached marker still applies, and a SQL file cannot read an environment variable. Use a script file as the check: it runs the setup statements, prints the marker, then runs the file that holds only the assertions.

`SL dbaudit` gives the starting list for this kind of finding: it reads the catalog and prints which tables, views, functions and default privileges an outsider role can reach.

## Reading the result

`findings` are failures the recorded runs support: the patch needs repair. `gaps` are evidence that is missing or cannot be interpreted. They are separate on purpose, and one does not cancel the other. A failed `control` turns every finding into a gap, since a broken harness explains nothing. `suite` runs on the baseline only when it failed on the patch, to tell a regression from a suite that was already red.

`complete` with no findings means the supplied checks held. It does not mean the checks were the right ones: that is the reviewer's call, and `human_review_required` is always `true`.

## Ablation

`validate` shows that a check is red on one revision and green on the other. `ablate` shows why: it reverses one hunk of the patch at a time in the patched tree and runs the `exploit` and `variant` checks again. Tests, documents and lockfiles are left in place, and a patch of more than 60 hunks is ablated one file at a time.

| Per part | Meaning |
|---|---|
| `required` | The check reached its assertion and failed: it observes this part |
| `unobserved` | The check reached its assertion and passed: it would not notice this part missing |
| `broken` | The check did not reach its assertion: no conclusion |

A check is `anchored` with at least one `required` part, `unanchored` when every part is `unobserved`, and `inconclusive` when it is not green on the whole patch or when nothing is `required` and something is `broken`. `unobserved_units` lists the code parts no check requires. A part there is not wrong: the fix of another finding in the same patch lands there too. Deciding which is which is the `vector-reviewer` agent's job.

One limit: two parts that each close the bug alone are both `unobserved`, because one is removed at a time. A check on such a fix reads `unanchored` while being correct, and the reviewer has to say so.

`test_warnings` are text patterns in the test files (a skipped test, an assertion on a constant, an error caught and dropped, a retry, a mock of a file the patch changes). They are places to read, not verdicts.
