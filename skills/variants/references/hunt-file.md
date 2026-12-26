# Hunt file

`.sec-loop/hunts/<id>.json`, read by `sec-loop.mjs hunt`.

```json
{
  "finding_id": "F-001",
  "root_cause": "a note is fetched by id without comparing its owner to the caller",
  "base": "HEAD",
  "known": { "file": "src/notes.mjs", "line": 12 },
  "axes": [
    {
      "id": "by-id-access",
      "description": "reads and writes of a keyed collection by a caller-supplied id",
      "rungs": [
        { "pattern": "store\\.get\\(noteId\\)" },
        { "pattern": "\\w+\\.get\\(noteId\\)", "change": "the collection name" },
        { "pattern": "\\w+\\.(get|delete)\\(\\w+Id\\)", "change": "the operation and the id name", "exclude": ["**/*.test.*"] }
      ]
    }
  ],
  "triage": [
    { "file": "src/notes.mjs", "line": 30, "verdict": "confirmed", "reason": "deleteNote has the same missing owner check" },
    { "file": "src/cache.mjs", "line": 4, "verdict": "rejected", "reason": "the key is a constant, no caller input reaches it" }
  ]
}
```

- `base`: the commit with the bug in it. With an uncommitted fix this is `HEAD`.
- `fixed`: leave it out to compare against the working tree, give a commit to compare against that, or `null` when there is no fix yet.
- `known`: the instance that started the hunt, as it is at `base`.
- `rungs[].pattern`: a JavaScript regular expression, tested against each line. `flags` may be any of `i`, `m`, `s`, `u`.
- `rungs[].change`: required from the second rung on. The one element this rung generalizes.
- `rungs[].exclude`: glob patterns of paths to skip, such as `**/*.test.*` or `vendor/**`.
- `triage[].verdict`: `confirmed`, `rejected`, or `needs_review`.

## What the script reports

- For each rung: how many lines it matches, how many it added over the rung before, and the share of those additions that were rejected.
- `candidates`: every line the ladders produced other than the known instance, with its verdict and whether the widest pattern still finds it after the fix.
- `open_after_fix`: confirmed variants still present in the fixed code.
- `problems`: a rung that does not match the known instance, and candidates with no triage entry. Any problem means `complete` is `false` and the exit code is 1.
- `warnings`: an exact match that hits more than one place, a rung that added mostly noise, and a pattern that still matches the known instance after the fix.

Files larger than 1 MB, binary files, and lines longer than 2000 characters are skipped.
