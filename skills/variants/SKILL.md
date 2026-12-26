---
name: variants
description: Finds the other places where a bug that was already found also exists, and the ways around its fix. Works from the root cause, a search pattern calibrated on the known instance, and a ladder of wider patterns that a script runs on the code before and after the fix. Use right after a vulnerability or logic bug is confirmed, when the question becomes "where else is this?" or "is the fix complete?". Not for finding the first bug.
argument-hint: "[finding id or description, and the fix if there is one]"
allowed-tools: Bash(node "${CLAUDE_PLUGIN_ROOT}/scripts/sec-loop.mjs" *)
---

Bug to hunt variants of: $ARGUMENTS

One root cause usually shows up in several places, and rarely only in the module where it was first seen. The hunt is written into `.sec-loop/hunts/<id>.json` and run by:

```
node "${CLAUDE_PLUGIN_ROOT}/scripts/sec-loop.mjs" hunt .sec-loop/hunts/<id>.json
```

The script searches every text file of the baseline commit, and the fixed code too. It refuses a ladder whose rungs lose the known instance, and it does not call the hunt complete while any candidate is untriaged. Read `${CLAUDE_SKILL_DIR}/references/hunt-file.md` for the file's fields.

## 1. Root cause and axes

Say why the code is wrong, not what it does: "[untrusted data] reaches [dangerous operation] without [required protection]", or for a logic bug, the rule that is broken. Then list the independent directions a variant could hide in. Read `${CLAUDE_SKILL_DIR}/references/root-cause.md`.

Each direction is an axis: something concrete to search for, with names that exist in this codebase. Check that they exist before writing them down.

## 2. Exact match

For each axis, the first rung is a pattern that matches the known instance and, ideally, nothing else. Run the hunt. If the script says the pattern does not match the known instance, you have misread the bug: reread it before going on. If the exact pattern hits other lines, read them: an identical line elsewhere is usually the same bug copied.

## 3. Widen one element at a time

Add a rung that generalizes exactly one thing: a variable name, then a literal, then the operation, then the structure around it. Record that one thing in `change`. Run the hunt and read every line the new rung added before adding another. Read `${CLAUDE_SKILL_DIR}/references/ladder.md`.

Stop widening an axis when more than half of what a rung added is noise. The script flags it. Go back one rung and generalize something else.

Search the whole repository. A bug found in one module with its twin in another is the normal case. Exclude test trees only with `exclude`, so the exclusion is on record.

## 4. Triage every candidate

For each line the ladder produced, read the function around it, its callers, and the types involved, and look for what would make it safe. Read `${CLAUDE_SKILL_DIR}/references/triage.md`. Record `confirmed`, `rejected`, or `needs_review` with the reason. For a large hunt, give each axis to a `sec-loop:variant-hunter` agent and triage what they return yourself.

## 5. Check the fix

When a fix exists, the script also runs the widest pattern on the fixed code:

- `open_after_fix` lists confirmed variants the pattern still finds: the fix did not reach them.
- A warning that the pattern still matches the known instance means the fix is incomplete, or the pattern describes how the code looks and not what is wrong with it. Decide which, and narrow the pattern if it is the second.

Then try to get around the fix by hand: another path to the same data, and the input shapes the fix may not handle (missing, empty, wrong type, both sides null, a different case or encoding).

## Report

- **Root cause**: one sentence.
- **Confirmed variants**: file and line, the missing protection, and how a test would show it. Mark those still open after the fix.
- **Needs review**: what could not be settled, and what would settle it.
- **Rejected**: the reason for each, briefly. A reader should be able to disagree.
- **Patterns that did not work**: the rungs you reverted, and why.
- **Not searched**: generated code, binary files, other repositories. Never imply the rest is clean.
- **Keeping it fixed**: the hunt file is the regression rule. Running the same command later fails with an untriaged candidate when the pattern appears in new code.
