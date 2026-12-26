# sec-loop

A Claude Code plugin that closes a security finding with evidence instead of a claim.

You bring one finding in your own code. sec-loop gets a second opinion that cannot be swayed by the first, turns the finding into a test that fails, fixes the code, and then proves the test was red before the fix and is green after it. A finding is `Closed` only when a script says so, not when the model says so.

```text
/sec-loop:loop getNote in src/notes.mjs returns any user's note by id
```

## The loop

| Step | What happens | Who decides |
|---|---|---|
| 0. Scope | The repository must hold an authorization you wrote, with an expiry | `sec-loop.mjs scope` |
| 1. Claim | The finding is restated as attacker, invariant, impact, and oracle | Claude, you review |
| 2. Blind verdict | A second model judges the evidence without seeing anyone's opinion | The judge, then you |
| 3. Red test | A regression test fails on the oracle, then its hash is locked | `regression-test` agent, `sec-loop.mjs lock` |
| 4. Fix | The root cause is fixed in production code only | Claude |
| 5. Variants | A separate agent looks for the same bug elsewhere and tries to get around the fix | `variant-hunter` agent |
| 6. Verify | The locked test must fail on the baseline commit and pass on the patched tree | `sec-loop.mjs verify` |
| 7. Record | Verdicts, test path, and the verify result go into `.sec-loop/findings/` | Claude |

## Install

sec-loop is not published yet. Load it from a local checkout:

```bash
claude --plugin-dir /path/to/sec-loop
```

It needs Node.js 20 or later and git. It has no dependencies.

Before the first run, create `.sec-loop/scope.json` in your repository from [`skills/loop/references/scope.template.json`](skills/loop/references/scope.template.json). Claude will not write it for you: that is the point of it.

## What you get

**`/sec-loop:loop`** runs the whole loop on one finding. Only you can start it.

**`sec-loop:judge`** gives the blind second opinion on its own. Claude can call it when you ask whether a finding is real. It answers `CORRECT`, `FALSE POSITIVE`, `NUANCED`, or `NEEDS CODE`, with a five-item evidence checklist and the one thing that would change its mind.

The judge uses a different model family when you have one set up, such as the [Abliterator plugin](https://github.com/yutatsukahara36/abliterator-plugin). Otherwise it uses a fresh-context agent on your session's model, and says that the opinion is blind but not independent.

**`scripts/sec-loop.mjs`** is the part that does not depend on a model:

```bash
node scripts/sec-loop.mjs scope                 # is there a valid authorization?
node scripts/sec-loop.mjs scan packet.md        # any secret in what is about to be sent?
node scripts/sec-loop.mjs lock test/idor.test.mjs
node scripts/sec-loop.mjs verify test/idor.test.mjs
```

`verify` prints one JSON line. `closed` means all of these held: the test is still the one that was locked, it passes now, and on a clean checkout of the baseline it loads and fails. Anything else is `unverified` with the reason. For runners other than `node:test`:

```bash
node scripts/sec-loop.mjs verify tests/test_idor.py \
  --expect "cannot read a note owned by someone else" -- pytest {test}
```

**A hook** asks you before Claude edits the scope file, the lock file, or a locked test.

## What leaves your machine

Only the evidence packet for the judge, and only when the judge is an external model: the claim, the code on the path, and the reproduction output. The packet is written to `.sec-loop/packets/` first, where you can read it, and is scanned for credentials before it is sent. The scan knows common token formats. It does not know what is confidential to you, so read the packet when the code is sensitive.

## Limits

- **`closed` means one test changed from red to green.** It does not mean the class of bug is gone. The variant hunter narrows that gap and lists what it did not search.
- **The hook asks, it does not block,** and it does not see edits made through the shell. A changed test is still caught by its hash at `verify`. A changed scope shows in `git diff`.
- **The baseline borrows your installed `node_modules`.** If the fix also changes dependencies, pass a runner that installs them, or expect `unverified`.
- **Local code and tests only.** A finding that needs a deployed service to show cannot be closed here, and comes back `unverified` instead of a false "fixed".
- **A blind judge still reads your wording.** Keep the claim neutral. The skill tells Claude to, and the eval suite checks it.

## Develop

```bash
node --test 'scripts/test/*.test.mjs'     # the deterministic core
claude plugin validate . --strict         # manifests, skills, agents
claude plugin eval .                      # behavior, costs model usage
```

The eval cases need the tools they name, so grant them: `claude plugin eval . --allow-tools Write Agent Bash`.

A walkthrough target with one planted bug is in [`examples/notes-api`](examples/notes-api).

## Credits

sec-loop stands on other people's work. [CREDITS.md](CREDITS.md) lists every project and paper an idea came from, and what was taken from each.

MIT. See [LICENSE](LICENSE).
