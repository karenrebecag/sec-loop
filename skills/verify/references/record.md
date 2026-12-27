# Verification record

One JSON file per finding, at `.sec-loop/verifications/<id>.json`. `sec-loop.mjs check` reads it.

A **citation** is `{ "file": "src/notes.mjs", "line": 12, "quote": "return store.get(noteId)" }`. The path is relative to the repository, and the quote must appear on that line as written (spacing aside; part of a long line is enough). Copy the quote from the file. If you are not sure what the line says, read it.

```json
{
  "finding_id": "F-001",
  "route": "standard",
  "claim": {
    "statement": "getNote returns a note without comparing its owner to the caller",
    "root_cause": "no owner check before the read",
    "trigger": "GET /notes/:id with another user's id",
    "impact": "any signed-in user reads any note",
    "threat_model": "authenticated user with no special privilege",
    "bug_class": "logic"
  },
  "phases": {
    "data_flow": {
      "source": { "trust": "untrusted", "at": { "file": "src/routes.mjs", "line": 8, "quote": "req.params.id" } },
      "validation_points": [
        { "condition": "session exists", "result": "holds", "at": { "file": "src/routes.mjs", "line": 6, "quote": "if (!req.session) return 401" } }
      ],
      "sink": { "at": { "file": "src/notes.mjs", "line": 2, "quote": "return store.get(noteId) ?? null" } },
      "api_contracts": "Map.get returns the value for any key",
      "environment": [{ "protection": "none found", "effect": "none" }],
      "cross_references": "listNotes filters by owner; getNote does not",
      "conclusion": "the id reaches the read with no ownership check"
    },
    "exploitability": {
      "attacker_control": { "level": "full", "evidence": "the id is a path parameter" },
      "bounds": { "applicable": false, "reason": "not a bounds issue" },
      "race": { "applicable": false, "reason": "one synchronous read" },
      "adversarial": "no other route adds the check",
      "conclusion": "any signed-in user can trigger it"
    },
    "impact": { "real_impact": "disclosure of other users' notes", "control": "primary" },
    "poc": {
      "pseudocode": "as bob: GET /notes/n1 (owned by alice) -> 200 with the note",
      "executable": { "skipped": "covered by the unit test" },
      "unit_test": { "path": "test/idor.test.mjs" },
      "negative": "the same request as alice is the legitimate case",
      "verification": "the test fails on the current code at the ownership assertion",
      "oracle": {
        "positive": {
          "command": "node --test test/idor.test.mjs",
          "output_path": ".sec-loop/verifications/F-001/positive.txt",
          "success_patterns": ["\"owner\":\"alice\""]
        },
        "negative_control": {
          "command": "node --test test/idor-owner.test.mjs",
          "output_path": ".sec-loop/verifications/F-001/control.txt",
          "baseline_patterns": ["^HTTP/1\\.1 403"]
        }
      }
    },
    "devils_advocate": [{ "question": 1, "answer": "..." }]
  },
  "gates": {
    "process": { "pass": true, "evidence": "all phases above" },
    "reachability": { "pass": true, "evidence": "path parameter to Map.get" },
    "real_impact": { "pass": true, "evidence": "another user's data is returned" },
    "poc_validation": { "pass": true, "evidence": "the unit test" },
    "math_bounds": { "pass": "n/a", "evidence": "not a bounds issue" },
    "environment": { "pass": true, "evidence": "nothing blocks it" }
  },
  "verdict": "TRUE_POSITIVE"
}
```

## Values

- `route`: `standard` (7 devil's-advocate answers) or `deep` (13).
- `claim.bug_class`: `memory_corruption`, `logic`, `race_condition`, `integer`, `crypto`, `injection`, `information_disclosure`, `denial_of_service`, `deserialization`, `other`.
- `source.trust`: `trusted` or `untrusted`.
- `validation_points[].result`: `holds`, `fails`, or `bypassed`. Use `[]` when the path has none.
- `environment[].effect`: `prevents` (blocks exploitation completely), `raises_bar` (makes it harder), or `none`.
- `attacker_control.level`: `full`, `partial`, `none`.
- `bounds`, `race`: `{ "applicable": true, "proof": "..." }` or `"analysis"` for race; or `{ "applicable": false, "reason": "..." }`.
- `impact.control`: `primary` or `defense_in_depth`.
- `poc.executable`, `poc.unit_test`: `{ "path": "..." }` or `{ "skipped": "why" }`.
- `poc.oracle.positive`: `output_path` (the saved output of the attack run) and `success_patterns` (regular expressions; one must match it). `command` is optional and only informs the reader.
- `poc.oracle.negative_control`: `output_path` (the saved output of the same run without the attack: the legitimate user, the benign input) and `baseline_patterns` (one must match it, which shows the control ran). `command` is optional.
- `gates.<name>.pass`: `true`, `false` (refuted: the gate cites the line that makes it fail), or `"blocked"` (it could not be decided: the proof did not run, the target was unreachable, the code was missing). `math_bounds` may be `"n/a"`.
- `verdict`: `TRUE_POSITIVE`, `FALSE_POSITIVE`, or `UNVERIFIED`.
- `constraint`, `next`: top-level strings, required when the verdict is `UNVERIFIED`. `constraint` is what blocked the check; `next` is the discriminating test that would settle it.

An `UNVERIFIED` record differs from the example above only in these fields:

```json
{
  "gates": { "poc_validation": { "pass": "blocked", "evidence": "the staging host refused the connection" } },
  "verdict": "UNVERIFIED",
  "constraint": "the staging host was unreachable, so the proof never ran",
  "next": "run the proof as bob and as alice against a reachable instance and compare the two outputs"
}
```

## What the check enforces

- Every phase and every gate is present, and nothing that does not apply is silently left out.
- Every citation matches its file.
- A gate that fails (other than `process`) carries `at`, a citation of the line that makes it fail.
- The gates agree with the phases: `reachability` cannot pass with `attacker_control.level` `none` or a `trusted` source, and `environment` cannot pass with a protection marked `prevents`.
- The verdict follows from the gates. `FALSE_POSITIVE` when a gate other than `process` is `false`: one cited refutation decides it, even if another gate is blocked. Otherwise `UNVERIFIED` when a gate is `"blocked"` or `process` is `false` (missing evidence refutes nothing). Otherwise `TRUE_POSITIVE`. A record that declares another verdict is listed as a problem, with the verdict it should carry.
- An `UNVERIFIED` record carries `constraint` and `next`.
- A `TRUE_POSITIVE` carries `phases.poc.oracle` and the oracle judges it `discriminating`. A missing, invalid, `non_discriminating` or `inconclusive` oracle is listed as a problem; if the proof cannot be made discriminating, set `poc_validation` to `"blocked"` and the verdict to `UNVERIFIED`. `FALSE_POSITIVE` and `UNVERIFIED` need no oracle.

## The oracle

`sec-loop.mjs oracle <record.json>` reads `phases.poc.oracle` and prints one JSON line. A `TRUE_POSITIVE` needs `"verdict": "discriminating"` (exit 0). `check` runs the same oracle and refuses a `TRUE_POSITIVE` without it; run `oracle` on its own to see why a proof fails.

| Verdict | Exit | Meaning |
|---|---|---|
| `discriminating` | 0 | A success pattern matches the positive output, a baseline pattern matches the control, and no success pattern matches the control |
| `non_discriminating` | 1 | A success pattern also matches the control (`reason: noise_match`, listed in `noise_matches`): the proof fires with or without the bug |
| `inconclusive` | 10 | The positive output has no success pattern (`positive_no_match`), or the control has no baseline pattern (`control_no_baseline`), so it may never have run |
| none | 64 | The oracle is invalid: a pattern that does not compile or that matches empty output, an output file that is missing, outside the repository, or larger than 1 MiB, the same file given twice, or a pattern that did not finish within 1000 ms |

- The two outputs are two different files inside the repository, with paths relative to it.
- Patterns are JavaScript regular expressions, matched per line (`^` and `$` anchor to a line). An invalid one is an error, never a substring match.
- Matching runs under a hard limit of 1000 ms. A pattern that backtracks past it is an error, never a verdict: rewrite it without nested quantifiers.
- The exit code of the proof is not read: an exploit may exit non-zero and still work. Only the patterns decide.
