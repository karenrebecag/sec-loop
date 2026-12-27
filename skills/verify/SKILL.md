---
name: verify
description: Works out whether one suspected security bug is real, phase by phase, and ends in a TRUE POSITIVE, FALSE POSITIVE or UNVERIFIED verdict backed by a record whose code citations are checked against the files. Use when asked if a finding is real, exploitable, or a false positive, or when a scanner or another model reported something that needs checking before anyone acts on it. Not for hunting bugs or general code review.
argument-hint: "[finding: file, claim, and where it came from]"
allowed-tools: Bash(node "${CLAUDE_PLUGIN_ROOT}/scripts/sec-loop.mjs" *)
---

Finding to verify: $ARGUMENTS

You are biased toward seeing bugs and toward rating them high. This skill exists to work against that, in both directions: it stops a scary-looking pattern from becoming a finding, and it stops a real bug from being waved away by a mitigation nobody read.

The result is a record, `.sec-loop/verifications/<id>.json`, and one command decides whether it is complete:

```
node "${CLAUDE_PLUGIN_ROOT}/scripts/sec-loop.mjs" check .sec-loop/verifications/<id>.json
```

Report a verdict only after it prints `VERIFICATION: OK`, and a `TRUE_POSITIVE` only after `oracle` also reports `discriminating` (step 4). Read `${CLAUDE_SKILL_DIR}/references/record.md` for the record's fields before you start.

## Thoughts that mean you are about to skip a step

| If you think | Do this instead |
|---|---|
| "The pattern is dangerous, so it is a bug" | Trace the data from source to sink first |
| "The same code was vulnerable somewhere else" | Verify this instance: its callers and checks are its own |
| "This one is obviously critical" | Answer the devil's-advocate questions before saying so |
| "There is surely validation upstream" | Open the file and quote the line, or record that there is none |
| "I'll go faster on the remaining ones" | Every finding gets every phase |

## 0. Restate the claim

Write, in your own words: the exact claim, the root cause, the trigger, the impact, and the threat model (who the attacker is and what they can already do). Classify the bug and read its section in `${CLAUDE_SKILL_DIR}/references/bug-classes.md`. If you cannot restate the claim precisely, ask. Many false positives end here.

## Choose the route

**Standard** when all hold: the claim is specific, one component is involved, the bug class is well understood, nothing concurrent is in the trigger, and the data flow is straightforward. You work through the phases yourself.

**Deep** when any holds: the claim is ambiguous, the path crosses three or more modules or services, the trigger involves a race, it is a logic bug with no written rule to check against, or the user asks for it. Delegate phase 1 to the `sec-loop:data-flow-tracer` agent and phase 2 to the `sec-loop:exploitability-checker` agent, giving each the claim and what earlier phases found. Do phases 3 and 5 and the gates yourself: they weigh everything together.

Start with standard. Escalate to deep, keeping the evidence you have, if phase 1 finds three or more trust boundaries, callbacks or async control flow, or a validation chain you cannot resolve, or if a devil's-advocate question leaves a doubt you cannot settle.

## 1. Data flow

Trace the input from where the attacker controls it to where the damage is done. Record the source and its trust level, every validation on the way and whether it holds, the sink, the contracts of the APIs involved, the protections of the environment, and whether the same pattern elsewhere is handled safely. Each location is a citation: file, line, and the text of that line. Never analyze the sink alone: a condition upstream may make it unreachable.

## 2. Exploitability

- **Attacker control**: full, partial, or none, with evidence. Data written by a trusted component is not attacker-controlled.
- **Bounds**: for an integer or bounds claim, write the proof step by step from the validations to the conclusion. Otherwise record that it does not apply, and why.
- **Race**: for a concurrency claim, show that two things can really touch the data at once. Otherwise record that it does not apply, and why.
- **Adversarial**: other inputs, bypasses, timing, and state the attacker could use.

## 3. Impact

Say what an attacker gains: code execution, more privilege, or data they should not see. A crash or a failed cleanup with no such consequence is a robustness problem. Say whether the failing control is the primary one or a second layer behind one that still holds.

## 4. Proof of concept

Always write the attack as pseudocode with the data flow. Add an executable one or a unit test when it can be done locally, or record why not. Write the negative case too: what has to be true for the attack to work, and why it is not true in normal use. For a unit test, use the `sec-loop:regression-test` agent.

A `TRUE_POSITIVE` needs a discriminating oracle. Run the proof twice and save each output to its own file: the positive run (the attack) and a negative control (the same request without the attack). Record both under `phases.poc.oracle` with the patterns that tell them apart, then run:

```
node "${CLAUDE_PLUGIN_ROOT}/scripts/sec-loop.mjs" oracle .sec-loop/verifications/<id>.json
```

Only `"verdict": "discriminating"` (exit 0) counts: the control ran and the success pattern does not fire on it. `non_discriminating` means the pattern shows up with or without the bug; `inconclusive` means one of the runs did not leave its signal. Fix the proof or the run, never loosen a pattern until it passes. The exit code of the proof is not judged, only its output. A proof you cannot make discriminating proves nothing in either direction: that is `UNVERIFIED` (step 6), never `FALSE_POSITIVE`.

## 5. Devil's advocate

Answer the questions in `${CLAUDE_SKILL_DIR}/references/devils-advocate.md`: the first seven on the standard route, all thirteen on the deep one. They argue against the bug and, at the end, for it.

## 6. Gates and verdict

Apply `${CLAUDE_SKILL_DIR}/references/false-positive-checks.md`, then decide the six gates:

| Gate | Passes when |
|---|---|
| `process` | Every phase has concrete evidence |
| `reachability` | The attacker reaches and controls the data at the sink |
| `real_impact` | Exploiting it gives a real security consequence |
| `poc_validation` | The proof of concept shows control, trigger, and impact, and `oracle` reports `discriminating` |
| `math_bounds` | The proof shows the bad condition can happen (`"n/a"` when it is not a bounds issue) |
| `environment` | No protection blocks it completely |

Each gate is `true`, `false`, or `"blocked"`. `false` is a refutation: you found the line that makes the gate fail, and you cite it. `"blocked"` means you could not decide it: the proof would not run, the target was unreachable, the code you needed was not there. A test that failed or an environment that got in the way is `"blocked"`, not `false`.

| Verdict | When |
|---|---|
| `TRUE_POSITIVE` | Every gate passes and the oracle is `discriminating` |
| `FALSE_POSITIVE` | At least one gate other than `process` is `false` and cites the line that refutes the finding |
| `UNVERIFIED` | Nothing refutes it, and a gate is `"blocked"` or `process` is `false` |

An `UNVERIFIED` record carries `constraint` (what blocked the check) and `next` (the discriminating test that would settle it). It is the counterpart of the judge's `NEEDS CODE`: an open question with a named way to close it, not a dismissal. Finish every phase even after one gate fails, so the record is whole.

Run the check. Fix what it lists by going back to the code, never by rewording the record until it passes. If a citation does not match, the line does not say what you thought: read it again and reconsider.

## Several findings at once

Do step 0 for all of them first. Route each one separately, do the standard ones before the deep ones, and at the end look for chains: findings that each failed a gate may still combine into one attack.

## Report

For each finding: `F-001 TRUE POSITIVE: <what it is>`, `F-001 FALSE POSITIVE: <the gate that failed and why>`, or `F-001 UNVERIFIED: <what blocked it and the test that would settle it>`, with the record's path. Then the counts. Say that the check confirms the record is complete and its quotes are real, not that the reasoning is right.
