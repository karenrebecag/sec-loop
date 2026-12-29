# sec-loop

A Claude Code plugin that closes a security finding with evidence instead of a claim, and drives the whole security pass for you under a human gate.

You bring one finding in your own code. sec-loop gets a second opinion that cannot be swayed by the first, turns the finding into a test that fails, fixes the code, and then proves the test was red before the fix and is green after it. A finding is `Closed` only when a script that ran the checks says the evidence is complete, not when the model says so.

Or you hand it a target and let it run the loop end to end — recon, verify, fix, audit — without asking at every step. It stops by itself exactly where a decision is yours: a step the authorization does not cover is escalated to you and the run pauses, it is never taken and never silently dropped. Authorization lives in deterministic code, not in the model's judgment ([OWASP LLM03:2026, Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)).

```text
/sec-loop:loop getNote in src/notes.mjs returns any user's note by id
/sec-loop:orchestrate ./src        # run the whole pass over a target you own
```

## The loop

| Step | What happens | Who decides |
|---|---|---|
| 0. Scope | The repository must hold a sealed authorization you wrote, with an expiry | `sec-loop.mjs scope` |
| 1. Claim | The finding is restated as attacker, invariant, impact, and oracle | Claude, you review |
| 2. Two verdicts | Claude's own, written as a record whose code quotes are checked; then a second model's, which never sees the first | `sec-loop.mjs check`, the judge, then you |
| 3. Red test | A regression test fails on the oracle, then its hash is locked | `regression-test` agent, `sec-loop.mjs lock` |
| 4. Fix | The root cause is fixed in production code only | Claude |
| 5. Variants | The same root cause is searched for across the repository, before and after the fix | `sec-loop.mjs hunt` |
| 6. Validate | Seven kinds of check run on the baseline and on the patch, in isolated checkouts | `sec-loop.mjs validate` |
| 6b. Ablate | Each part of the fix is removed on its own to see whether the tests notice | `sec-loop.mjs ablate`, then the `vector-reviewer` agent |
| 7. Record | Verdicts, test path, and the validation result go into `.sec-loop/findings/` | Claude |

A verdict is one of three. `TRUE_POSITIVE` and `FALSE_POSITIVE` are both claims about the code: a false positive is an affirmative refutation, a gate that fails and cites the line that makes it safe, never a check that was merely blocked or short of evidence. Anything the evidence could not settle is `UNVERIFIED`, and it must carry what stopped the check and the discriminating test that would settle it. A real bug is never dismissed on the strength of a test that would not run.

## Autonomous runs

`/sec-loop:orchestrate <target>` runs the loop over a whole target without asking at each reversible, in-scope step. Its recon and its closing audit come from two companion plugins, break-loop and audit-loop, that are not published: without them the run maps the surface itself, skips the audit, and says so in its report. Everything else in this README needs only sec-loop. The autonomy is bounded by code, not by prompt:

- **In scope and reversible: it goes on.** Reading code, mapping a surface, writing a record, running a local test.
- **Not listed yet: it escalates and pauses.** It writes a single-use authorization request, notifies you out of band, and waits. It does not act on the target and does not drop the finding. Only you, from your own terminal and never the session that asked, confirm it — once, and only while the scope has not changed.
- **Forbidden: it stops that surface and reports it.** An `out_of_scope` entry, a cloud-metadata endpoint, or a sensitive TLD is a hard stop and never becomes a request.

These are not instructions the model is trusted to follow. The PreToolUse hook enforces them: a shell command's network targets are run through the scope and a forbidden one is denied in every permission mode; a confirmed request opens exactly its host, for thirty minutes, and nothing else; a per-run tally the session cannot write, and a rolling SHA-256 step chain, stop a runaway or a tampered run. The authorization file, the request tokens, and the step chain are owner-only, and the hook refuses the session's attempt to write any of them.

## Authorization

Everything above rests on `.sec-loop/scope.json`, a file **you** write and the agent never does. It is a fail-closed, version-2 document: anything missing, unreadable, malformed, mistyped, or expired denies; a version-1 file is refused rather than read as permission; `expires` must carry an explicit timezone. A target is typed (`local`, `host`, `ip`, `cidr`, `domain-glob`, or `url`), `out_of_scope` is evaluated before `targets`, and cloud-metadata endpoints and sensitive TLDs are denied by default.

The agent may draft a candidate, but only you install it:

```bash
node scripts/sec-loop.mjs scope import scope.candidate.json --confirm
```

`import` is creation-only, refuses symbolic links, validates the draft with the real loader, places it atomically, and writes a sidecar `scope.sha256`. From then on the seal is re-verified at every gate: edit the file out of band and the loop stops rather than trusts it. See [`skills/loop/references/scope.template.json`](skills/loop/references/scope.template.json).

## Install

From Claude Code, add the repository as a marketplace and install from it:

```text
/plugin marketplace add karenrebecag/sec-loop
/plugin install sec-loop@sec-loop
```

Or load it from a local checkout:

```bash
claude --plugin-dir /path/to/sec-loop
```

It needs Node.js 20 or later and git. Its one dependency is the official MCP server SDK. Claude Code installs it when the plugin comes from a marketplace; in a local checkout, run `npm ci --ignore-scripts` once.

To use an independent model as the judge, run `/plugin configure sec-loop` and enter an [Abliterator](https://abliterator.ai) API key. It is stored in your system keychain and only the judge tool receives it. Without a key the judge still works, through an agent on your session's model.

Before the first run, create `.sec-loop/scope.json` as above. Claude will not write it for you: that is the point of it.

## What you get

**`sec-loop:guide`** is where to start if you do not know the commands. It looks at where you are, explains the next step in plain words, helps you draft the authorization, and gives you the exact line to type. Ask "how do I start?" or type `/sec-loop:guide`.

**`/sec-loop:loop`** runs the whole loop on one finding. **`/sec-loop:orchestrate`** runs it over a whole target under the human gate above. Only you can start either.

**`sec-loop:verify`** answers "is this finding real?" on its own. It traces the data flow, checks exploitability and impact, writes a proof of concept, argues against itself with a fixed list of questions, and decides six gates. The answer is a JSON record, and `sec-loop.mjs check` accepts it only when every phase is there, every line of code it cites says what the record quotes, and the verdict follows from the gates. A `TRUE_POSITIVE` must also survive a discriminating oracle: its recorded proof has to tell the bug apart from its absence.

**`sec-loop:variants`** answers "where else is this bug, and is the fix complete?". It names the root cause, writes a search pattern that matches exactly the known instance, and widens it one element at a time. `sec-loop.mjs hunt` runs that ladder over the code before and after the fix: a wider pattern that no longer finds the original bug is refused, every candidate has to be triaged, and confirmed variants the fix did not reach are listed.

**`sec-loop:judge`** gives the blind second opinion on its own. It answers `CORRECT`, `FALSE POSITIVE`, `NUANCED`, or `NEEDS CODE`, with a five-item evidence checklist and the one thing that would change its mind. With an Abliterator key configured, it is the plugin's own `judge_finding` tool, which asks a model from a different family and returns validated JSON with the cost of the call; the tool refuses to send anything when the repository has no valid scope, when the packet holds a credential, or when the packet states an opinion about the finding. Without a key it is a fresh-context agent on your session's model, blind but not independent.

**`scripts/sec-loop.mjs`** is the part that does not depend on a model:

```bash
node scripts/sec-loop.mjs scope                 # is there a valid, sealed authorization?
node scripts/sec-loop.mjs scope import c.json --confirm   # install a scope you wrote (owner only)
node scripts/sec-loop.mjs target staging.example.test     # in scope, to escalate, or forbidden?
node scripts/sec-loop.mjs scan packet.md        # any secret in what is about to be sent?
node scripts/sec-loop.mjs check  .sec-loop/verifications/F-001.json   # is the verification complete, and its quotes real?
node scripts/sec-loop.mjs seal   .sec-loop/verifications/F-001.json   # bind the verdict to the bytes it judged
node scripts/sec-loop.mjs lock   test/idor.test.mjs
node scripts/sec-loop.mjs hunt   .sec-loop/hunts/F-001.json           # where else is it, and did the fix reach it?
node scripts/sec-loop.mjs plan   F-001 --summary "getNote returns any user's note"
node scripts/sec-loop.mjs validate .sec-loop/plans/F-001/plan.json
node scripts/sec-loop.mjs ablate   .sec-loop/plans/F-001/plan.json    # do the tests depend on the fix?
```

During an autonomous run, `escalate`, `resume`, `escalation`, and `step` drive the human gate and the circuit breakers; `resume` is the owner's, and the hook denies it to the session.

`dbaudit` reads a Postgres catalog through your own client and lists what an outsider role can reach; it is where a database finding usually starts. A check that needs a database gets one from the plan's `fixture`.

`plan` pins the baseline commit, the patch, and the locked tests. `validate` then runs every check of the plan in clean checkouts of both revisions and writes a report with the raw output of each run. A plan has seven kinds of check:

| Kind | Proves |
|---|---|
| `control` | The harness itself works on both revisions |
| `exploit` | The reported bug fails on the baseline and passes on the patch |
| `variant` | The same holds for the same root cause through another path |
| `behavior` | A legitimate input produces byte-identical output before and after |
| `regression` | Existing tests next to the change still pass |
| `security` | A neighbouring safety property was not weakened |
| `suite` | The project's own tests pass on the patch |

The result separates **findings**, which are failures the runs support, from **gaps**, which are evidence that is missing. A check that exits nonzero is not enough to count as reproducing a bug: `exploit` and `variant` checks must print a marker just before their assertion, so a test that died on an import is recorded as a gap and not as a red test.

`ablate` answers a question the two revisions cannot: whether a test that went from red to green depends on the fix. It reverses one hunk of the patch at a time in the patched tree and runs the exploit and variant checks again. A check that stays green whichever hunk is missing does not go through the fix. The `vector-reviewer` agent then reads the test against the finding and says whether it enters where the attacker does.

| Exit code | Meaning |
|---|---|
| 0 | Complete, no findings. Your review is still required |
| 1 | Complete, with findings: the patch needs repair |
| 10 | Incomplete: some evidence is missing |
| 64 | The plan is invalid, or the patch changed after it was pinned |

**A PreToolUse hook** denies, in every permission mode, any write to the scope file, to a request token, or to the step chain, and any `resume` run by the session. It denies a shell command that reaches a forbidden host, and the Write/Edit/Bash of a run that has tripped a breaker. Edits to the lock file and to a locked test stop at a prompt you answer, and are denied where nobody can.

## What leaves your machine

Only the evidence packet for the judge, and only when the judge is an external model: the claim, the code on the path, and the reproduction output. The packet is written to `.sec-loop/packets/` first, where you can read it, and is scanned for credentials before it is sent. Abliterator states that it does not store the text of prompts or replies for real-time requests.

The scan is a port of [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 that needs no binary: its 222 rules with their entropy thresholds and allowlists, and its decoding of base64, hex, percent and unicode escapes, so a credential pasted in encoded form is caught too. It does not know what is confidential to you, so read the packet when the code is sensitive.

## Limits

- **A complete validation proves what its checks assert, and nothing more.** A check that asserts the wrong thing still goes from red to green. The report keeps the plan, the helpers, and the raw output so you can judge the assertions yourself.
- **The human gate is defence in depth, not a sandbox.** On a single-user machine the session runs as the same OS user as you, so the actor binding — process signals, the hook's refusal of `resume`, and the out-of-band code — raises the bar but is not a wall. A run left unattended against anything but local code wants a second OS user or a hardware-backed prompt. The code says so where it matters.
- **The egress gate reads text, not a running shell.** A host held in a variable, built from `base64`, read from a file, or reached through a redirect is not seen. Move to an OS egress sandbox when a run is unattended.
- **The hook does not see edits made through the shell.** A changed test is still caught by its hash at `validate`; a changed scope stops the loop by its seal.
- **Both checkouts borrow your installed `node_modules`.** If the fix also changes dependencies, the baseline runs against the new ones.
- **Local code and tests only.** A finding that needs a deployed service to show cannot be closed here, and comes back incomplete instead of a false "fixed".
- **A blind judge still reads your wording.** Keep the claim neutral. The skill tells Claude to, and the eval suite checks it.

## Develop

```bash
node --test 'scripts/test/*.test.mjs'     # the deterministic core
claude plugin validate . --strict         # manifests, skills, agents
claude plugin eval .                      # behavior, costs model usage
node scripts/build/parity.mjs <dir>...    # the scan against the gitleaks binary
```

Continuous integration (`.github/workflows/security.yml`) runs the test suite, `npm audit`, Semgrep with the registry rulesets and repo-local command-injection rules, and the plugin's own secret scan over every tracked file, on every push and pull request. Every action is pinned to a commit SHA.

`parity.mjs` needs gitleaks 8.30.1 on the PATH. The eval cases need the tools they name: `claude plugin eval . --allow-tools Write Agent Bash`. A walkthrough target with one planted bug is in [`examples/notes-api`](examples/notes-api).

## Credits

sec-loop stands on other people's work. [CREDITS.md](CREDITS.md) lists every project and paper an idea came from, and what was taken from each.

MIT. See [LICENSE](LICENSE).
