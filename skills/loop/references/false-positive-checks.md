# False-positive checks

Run these against the claim before writing a test for it. A finding that fails one is not dismissed: it goes to the user as "likely false positive" with the reason.

## Checks

1. **Restate it.** Root cause, trigger, and impact in one sentence each. A claim that falls apart when restated was never a finding.
2. **Trace the whole path.** Follow the input from where the attacker controls it to where it does damage. Read every validation on the way, including the ones in callers and middleware.
3. **Open what you cannot see.** A helper named `sanitize` or `checkOwner` proves nothing by its name. Read its body. If you cannot, the honest state is "needs code", not "safe" and not "vulnerable".
4. **Check who the attacker is.** Environment variables, CLI flags, and server config are set by the operator. An attack that needs to control them is not one.
5. **Client or server.** A missing permission check in client-side code is not the bug. The server-side check is what counts.
6. **Framework defaults.** Auto-escaping templates, parameterized query builders, and typed routers often close the hole the pattern suggests. Confirm the code opts out of the default before reporting.
7. **Reachability is not impact.** "The function can be called" needs "and then this unauthorized read or change happens".
8. **Tests and fixtures.** Code that only runs in tests, and credentials marked as test data, are not production findings.

## Usually not findings on their own

Missing rate limits, missing hardening headers, denial of service by resource use, outdated dependencies (tracked elsewhere), log lines without secrets or personal data, and crashes with no security consequence.

## Sources

The restate-first step and the "trace the full validation chain" discipline follow Trail of Bits' `fp-check` skill. The exclusion list is adapted from the precedents in Anthropic's `claude-code-security-review`. Check 3 follows "What the Model Cannot See" (arXiv:2612.00086). See `CREDITS.md`.
