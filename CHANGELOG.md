# Changelog

## Unreleased

- A verdict can be bound to the bytes it judged. `sec-loop.mjs seal` writes into a complete record a `binding`: the sha256 of the finding file, of every distinct cited file, and of a canonical digest of the verdict and its core claim. `check` re-verifies a sealed record and refuses a verdict whose finding, cited code or claim changed since sealing (OWASP LLM03: an ALLOW is re-verified against what it was granted for). It is drift detection, not a tamper-proof grant — the seal lives in the record the agent can write, because a verdict is evidence and acting on it stays human-gated — and it is additive: a record with no binding is judged exactly as before.
- Verification has a third verdict, `UNVERIFIED`. `FALSE_POSITIVE` now means an affirmative refutation (a gate that fails and cites the line), not a check that was merely blocked or missing evidence; those give `UNVERIFIED`, which must carry a `constraint` (what stopped the check) and a `next` (the discriminating test that would settle it). A gate's `pass` may be `"blocked"`, and a `TRUE_POSITIVE` whose oracle cannot be made discriminating is pushed to `UNVERIFIED`, never silently to `FALSE_POSITIVE`.
- The authorization file is owner-only. The hook now also sees Bash, and denies in every permission mode any Write, Edit or shell command that writes `.sec-loop/scope.json`. The agent drafts `.sec-loop/scope.candidate.json` and the owner runs `sec-loop.mjs scope import --confirm`, which is creation-only, refuses symbolic links, validates the draft with the real loader and places it atomically, byte for byte. Hook input that cannot be parsed is denied instead of let through.
- The authorization file is `scope.json` v2, read by a single fail-closed loader (`loadScope`/`matchTarget`) shared across the loop. Anything missing, unreadable, malformed, mistyped, or expired denies, a v1 file is refused rather than read as an allow, and the loader reads only `scope.json`, never a candidate draft. A denial is either forbidden (an explicit `out_of_scope` entry, a cloud-metadata endpoint, or a sensitive TLD) or not-yet-authorized, which the loop may escalate to the owner; a target may be a typed `local`, `host`, `ip`, `cidr`, `domain-glob` or `url`, and each redirect hop is checked on its own. `expires` must carry an explicit timezone offset.
- The repository is its own marketplace (`.claude-plugin/marketplace.json`), so it installs with one command once it has a remote.
- The loop, plan reference and test agent say what a full run on a TypeScript project had to guess: lock every test a check runs, use the project's test runner, write a variant check even when the hunt confirms none, and expect `undefined` for the marker outside `validate`. The judge skill states the measured cost.
- New eval case `judge-reply-reported`, with a mock of `judge_finding` built from the real tool schema, so the suite covers the path where the judge tool answers.
- The judge is an MCP tool, `judge_finding`. The Abliterator key is a plugin option kept in the keychain instead of an environment variable.
- The checks on what leaves the machine run in code inside that tool: scope, packet location and size, credentials, and opinions in the packet.
- The secret scan is a port of gitleaks 8.30.1: 222 rules, entropy thresholds, allowlists, and decoding of encoded text. The gitleaks binary is no longer used.
- New command `ablate` and agent `vector-reviewer`: each hunk of the fix is removed on its own and the exploit and variant checks run again, so a test that does not depend on the fix, and a part of the fix no test observes, are both reported.
- New skill `sec-loop:variants` and the command `hunt`: a search ladder calibrated on the known instance, run on the code before and after the fix, with every candidate triaged.
- New skill `sec-loop:verify` with the agents `data-flow-tracer` and `exploitability-checker`, and the command `check`: a finding is verified phase by phase into a record whose code citations are compared with the files. The loop runs it as the first verdict, before the blind judge.
- `verify` is replaced by `plan` and `validate`: a pinned plan with seven kinds of check, a reached marker for exploit and variant checks, revision-blind execution, and findings reported apart from gaps.
- The hook denies edits to protected files in permission modes that cannot prompt.
- Node.js 20 or later is required, and there is one dependency, `@modelcontextprotocol/server`.

## 0.1.0

First version.

- `/sec-loop:loop`: claim, blind verdict, locked regression test, fix, variant hunt, verify, record.
- `sec-loop:judge`: evidence packet with no opinion in it, secret scan before sending, four verdicts including `NEEDS CODE`.
- Agents: `blind-judge`, `regression-test`, `variant-hunter`.
- `scripts/sec-loop.mjs`: `scope`, `scan`, `lock`, `verify`.
- Hook that asks before edits to the scope file, the lock file, or a locked test.
