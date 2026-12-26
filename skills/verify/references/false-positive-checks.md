# False-positive checks

Run all of these against the claim before deciding the gates. A finding that fails one is not silently dropped: the gate it fails records the line that proves it.

## Checks

1. **Restate it.** Root cause, trigger, and impact in one sentence each. A claim that falls apart when restated was never a finding.
2. **Trace the whole path.** Follow the input from where the attacker controls it to where it does damage. Read every validation on the way, including the ones in callers and middleware.
3. **Open what you cannot see.** A helper named `sanitize` or `checkOwner` proves nothing by its name. Read its body. If you cannot, the honest state is "needs code", not "safe" and not "vulnerable".
4. **Check who the attacker is.** Environment variables, CLI flags, and server config are set by the operator. An attack that needs to control them is not one.
5. **Client or server.** A missing permission check in client-side code is not the bug. The server-side check is what counts.
6. **Framework defaults.** Auto-escaping templates, parameterized query builders, and typed routers often close the hole the pattern suggests. Confirm the code opts out of the default before reporting.
7. **Reachability is not impact.** "The function can be called" needs "and then this unauthorized read or change happens".
8. **Tests and fixtures.** Code that only runs in tests, and credentials marked as test data, are not production findings.

9. **Conditions that make it unreachable.** List what must be true for execution to arrive at the suspicious line. Those same conditions often guarantee the safe case: an index that looks out of range may only be reached when the length was already checked.
10. **A check is not a hole.** An assertion or a validation is defensive code. Reporting the check itself as the bug is a common mistake.
11. **Stored by us, or sent by them.** Values written by a trusted component at install or deploy time are not attacker input, even when they are read from a store at run time.
12. **The API's own guarantees.** Many calls cannot write past their buffer or return an invalid value, whatever they are given. Read the contract before blaming the caller.
13. **Check-then-use needs a way to change the value.** If nothing outside can modify it between the check and the use, there is no race. Concurrency has to be shown, not assumed.
14. **A second layer failing is not the first layer failing.** If the primary control still holds, a weak backup control is hardening work, not a vulnerability.
15. **All of them, every time.** Going through part of this list is how a false positive survives it.

## Signs you are looking at a false positive

- The "bug" is inside validation, error handling, or cleanup code.
- The claim depends on a value nobody showed the attacker can set.
- The dangerous-looking function is called with inputs that are bounded a few lines up.
- The size is fixed at compile time.
- The code runs only in tests, debug builds, or a trusted setup step.
- The language, runtime, or framework already rules the condition out.
- The arithmetic is claimed to overflow, with no numbers.
- The whole argument rests on a snippet, with no look at who calls it.

## Usually not findings on their own

Missing rate limits, missing hardening headers, denial of service by resource use, outdated dependencies (tracked elsewhere), log lines without secrets or personal data, and crashes with no security consequence.

## Sources

The restate-first step, the full-validation-chain discipline, checks 9 to 15, and the warning signs follow Trail of Bits' `fp-check` skill. The exclusion list is adapted from the precedents in Anthropic's `claude-code-security-review`. Check 3 follows "What the Model Cannot See" (arXiv:2612.00086). See `CREDITS.md`.
