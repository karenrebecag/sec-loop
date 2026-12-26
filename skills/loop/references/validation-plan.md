# Validation plan

`SL plan <id>` writes `.sec-loop/plans/<id>/plan.json` with everything pinned: the baseline commit, the patch and its hash, the files it changes, and the locked tests (`overlay`), which are copied into both checkouts so the same test runs on both. You add only `checks`. Do not edit the pinned fields; after the fix changes, run `SL plan <id> --refresh`.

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

## Reading the result

`findings` are failures the recorded runs support: the patch needs repair. `gaps` are evidence that is missing or cannot be interpreted. They are separate on purpose, and one does not cancel the other. A failed `control` turns every finding into a gap, since a broken harness explains nothing. `suite` runs on the baseline only when it failed on the patch, to tell a regression from a suite that was already red.

`complete` with no findings means the supplied checks held. It does not mean the checks were the right ones: that is the reviewer's call, and `human_review_required` is always `true`.
