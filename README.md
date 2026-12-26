# sec-loop

A Claude Code plugin that closes a security finding with evidence instead of a claim.

You bring one finding in your own code. sec-loop gets a second opinion that cannot be swayed by the first, turns the finding into a test that fails, fixes the code, and then proves the test was red before the fix and is green after it. A finding is `Closed` only when a script that ran the checks says the evidence is complete, not when the model says so.

```text
/sec-loop:loop getNote in src/notes.mjs returns any user's note by id
```

## The loop

| Step | What happens | Who decides |
|---|---|---|
| 0. Scope | The repository must hold an authorization you wrote, with an expiry | `sec-loop.mjs scope` |
| 1. Claim | The finding is restated as attacker, invariant, impact, and oracle | Claude, you review |
| 2. Two verdicts | Claude's own, written as a record whose code quotes are checked; then a second model's, which never sees the first | `sec-loop.mjs check`, the judge, then you |
| 3. Red test | A regression test fails on the oracle, then its hash is locked | `regression-test` agent, `sec-loop.mjs lock` |
| 4. Fix | The root cause is fixed in production code only | Claude |
| 5. Variants | The same root cause is searched for across the repository, before and after the fix | `sec-loop.mjs hunt` |
| 6. Validate | Seven kinds of check run on the baseline and on the patch, in isolated checkouts | `sec-loop.mjs validate` |
| 6b. Ablate | Each part of the fix is removed on its own to see whether the tests notice | `sec-loop.mjs ablate`, then the `vector-reviewer` agent |
| 7. Record | Verdicts, test path, and the validation result go into `.sec-loop/findings/` | Claude |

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

Before the first run, create `.sec-loop/scope.json` in your repository from [`skills/loop/references/scope.template.json`](skills/loop/references/scope.template.json). Claude will not write it for you: that is the point of it.

## What you get

**`/sec-loop:loop`** runs the whole loop on one finding. Only you can start it.

**`sec-loop:verify`** answers "is this finding real?" on its own. It traces the data flow, checks exploitability and impact, writes a proof of concept, argues against itself with a fixed list of questions, and decides six gates. The answer is a JSON record, and `sec-loop.mjs check` accepts it only when every phase is there, every line of code it cites says what the record quotes, and the verdict follows from the gates. A finding cannot be dismissed without pointing at the line that makes it safe.

**`sec-loop:variants`** answers "where else is this bug, and is the fix complete?". It names the root cause, writes a search pattern that matches exactly the known instance, and widens it one element at a time. `sec-loop.mjs hunt` runs that ladder over the code before and after the fix: a wider pattern that no longer finds the original bug is refused, every candidate has to be triaged, and confirmed variants the fix did not reach are listed. The hunt file doubles as a regression rule.

**`sec-loop:judge`** gives the blind second opinion on its own. Claude can call it when you ask whether a finding is real. It answers `CORRECT`, `FALSE POSITIVE`, `NUANCED`, or `NEEDS CODE`, with a five-item evidence checklist and the one thing that would change its mind.

With an Abliterator key configured, the judge is the plugin's own `judge_finding` tool, which asks a model from a different family and returns the verdict as validated JSON with the cost of the call. The tool refuses to send anything when the repository has no valid scope file, when the packet holds a credential, or when the packet states an opinion about the finding. Without a key the judge is a fresh-context agent on your session's model, and it says that the opinion is blind but not independent.

**`scripts/sec-loop.mjs`** is the part that does not depend on a model:

```bash
node scripts/sec-loop.mjs scope                 # is there a valid authorization?
node scripts/sec-loop.mjs scan packet.md        # any secret in what is about to be sent?
node scripts/sec-loop.mjs check .sec-loop/verifications/F-001.json   # is the verification complete, and are its quotes real?
node scripts/sec-loop.mjs lock test/idor.test.mjs
node scripts/sec-loop.mjs hunt .sec-loop/hunts/F-001.json            # where else is it, and did the fix reach it?
node scripts/sec-loop.mjs plan F-001 --summary "getNote returns any user's note"
node scripts/sec-loop.mjs validate .sec-loop/plans/F-001/plan.json
node scripts/sec-loop.mjs ablate .sec-loop/plans/F-001/plan.json      # do the tests depend on the fix?
```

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

The result separates **findings**, which are failures the runs support, from **gaps**, which are evidence that is missing. A check that exits nonzero is not enough to count as reproducing a bug: `exploit` and `variant` checks must print a marker just before their assertion, so a test that died on an import is recorded as a gap and not as a red test. Those checks also cannot find out which revision they are running on.

`ablate` answers a question the two revisions cannot: whether a test that went from red to green depends on the fix. It reverses one hunk of the patch at a time in the patched tree and runs the exploit and variant checks again. A check that stays green whichever hunk is missing does not go through the fix, and a hunk that no check turns red without is listed as unobserved: nothing in the plan would notice it missing. The `vector-reviewer` agent then reads the test against the finding and says whether it enters where the attacker does.

| Exit code | Meaning |
|---|---|
| 0 | Complete, no findings. Your review is still required |
| 1 | Complete, with findings: the patch needs repair |
| 10 | Incomplete: some evidence is missing |
| 64 | The plan is invalid, or the patch changed after it was pinned |

**A hook** asks you before Claude edits the scope file, the lock file, or a locked test. In permission modes where nobody is there to answer, it denies the edit instead.

## What leaves your machine

Only the evidence packet for the judge, and only when the judge is an external model: the claim, the code on the path, and the reproduction output. The packet is written to `.sec-loop/packets/` first, where you can read it, and is scanned for credentials before it is sent. Abliterator states that it does not store the text of prompts or replies for real-time requests.

The scan is a port of [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 that needs no binary: its 222 rules with their entropy thresholds and allowlists, and its decoding of base64, hex, percent and unicode escapes, so a credential pasted in encoded form is caught too. It does not know what is confidential to you, so read the packet when the code is sensitive.

## Limits

- **A complete validation proves what its checks assert, and nothing more.** A check that asserts the wrong thing still goes from red to green. The report keeps the plan, the helpers, and the raw output so you can judge the assertions yourself.
- **The hook does not see edits made through the shell.** A changed test is still caught by its hash at `validate`. A changed scope shows in `git diff`.
- **Both checkouts borrow your installed `node_modules`.** If the fix also changes dependencies, the baseline runs against the new ones.
- **Isolation is not a sandbox.** Checks run with your privileges. Repositories with submodules are refused.
- **Local code and tests only.** A finding that needs a deployed service to show cannot be closed here, and comes back incomplete instead of a false "fixed".
- **A blind judge still reads your wording.** Keep the claim neutral. The skill tells Claude to, and the eval suite checks it.

## Develop

```bash
node --test 'scripts/test/*.test.mjs'     # the deterministic core
claude plugin validate . --strict         # manifests, skills, agents
claude plugin eval .                      # behavior, costs model usage
node scripts/build/parity.mjs <dir>...    # the scan against the gitleaks binary
```

`parity.mjs` needs gitleaks 8.30.1 on the PATH. It runs both scanners over every text file in the directories and lists any finding only one of them reported. To move to a newer gitleaks, regenerate the rules with `scripts/build/gitleaks-rules.mjs` and run it again.

The eval cases need the tools they name, so grant them: `claude plugin eval . --allow-tools Write Agent Bash`.

A walkthrough target with one planted bug is in [`examples/notes-api`](examples/notes-api).

## Credits

sec-loop stands on other people's work. [CREDITS.md](CREDITS.md) lists every project and paper an idea came from, and what was taken from each.

MIT. See [LICENSE](LICENSE).
