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

It needs Node.js 20 or later and git. Its one dependency is the official MCP server SDK. Claude Code installs it when the plugin comes from a marketplace; in a local checkout, run `npm ci --ignore-scripts` once.

To use an independent model as the judge, run `/plugin configure sec-loop` and enter an [Abliterator](https://abliterator.ai) API key. It is stored in your system keychain and only the judge tool receives it. Without a key the judge still works, through an agent on your session's model.

Before the first run, create `.sec-loop/scope.json` in your repository from [`skills/loop/references/scope.template.json`](skills/loop/references/scope.template.json). Claude will not write it for you: that is the point of it.

## What you get

**`/sec-loop:loop`** runs the whole loop on one finding. Only you can start it.

**`sec-loop:judge`** gives the blind second opinion on its own. Claude can call it when you ask whether a finding is real. It answers `CORRECT`, `FALSE POSITIVE`, `NUANCED`, or `NEEDS CODE`, with a five-item evidence checklist and the one thing that would change its mind.

With an Abliterator key configured, the judge is the plugin's own `judge_finding` tool, which asks a model from a different family and returns the verdict as validated JSON with the cost of the call. The tool refuses to send anything when the repository has no valid scope file, when the packet holds a credential, or when the packet states an opinion about the finding. Without a key the judge is a fresh-context agent on your session's model, and it says that the opinion is blind but not independent.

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

**A hook** asks you before Claude edits the scope file, the lock file, or a locked test. In permission modes where nobody is there to answer, it denies the edit instead.

## What leaves your machine

Only the evidence packet for the judge, and only when the judge is an external model: the claim, the code on the path, and the reproduction output. The packet is written to `.sec-loop/packets/` first, where you can read it, and is scanned for credentials before it is sent. Abliterator states that it does not store the text of prompts or replies for real-time requests.

The scan is a port of [gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 that needs no binary: its 222 rules with their entropy thresholds and allowlists, and its decoding of base64, hex, percent and unicode escapes, so a credential pasted in encoded form is caught too. It does not know what is confidential to you, so read the packet when the code is sensitive.

## Limits

- **`closed` means one test changed from red to green.** It does not mean the class of bug is gone. The variant hunter narrows that gap and lists what it did not search.
- **The hook does not see edits made through the shell.** A changed test is still caught by its hash at `verify`. A changed scope shows in `git diff`.
- **The baseline borrows your installed `node_modules`.** If the fix also changes dependencies, pass a runner that installs them, or expect `unverified`.
- **Local code and tests only.** A finding that needs a deployed service to show cannot be closed here, and comes back `unverified` instead of a false "fixed".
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
