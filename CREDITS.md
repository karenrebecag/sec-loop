# Credits

sec-loop is built on ideas from open source projects and published research. Each behavior was written again for this plugin, and this file says where it came from. Two things are used as they are and not rewritten: the gitleaks rule set, which is converted by a script from their published configuration, and the MCP SDK, which is the plugin's one dependency. If you like a part of sec-loop, the project behind it deserves the star.

## Projects

| Project | What sec-loop took from it | Where it shows up |
|---|---|---|
| [abliterator-plugin](https://github.com/yutatsukahara36/abliterator-plugin) by Yuta Tsukahara | Withholding the first reviewer's verdict from the second model, asking "what would change the verdict", and showing both opinions side by side | `skills/judge` |
| [trailofbits/skills](https://github.com/trailofbits/skills): `fp-check` | Its verification method, written again: restating the claim, the standard and deep routes, the five phases, the bug-class requirements, the devil's-advocate questions, and the six gates. Their prompt hook that checks completeness became a command that also compares every quoted line with the file | `skills/verify`, `agents/data-flow-tracer.md`, `agents/exploitability-checker.md`, `scripts/lib/verification.mjs` |
| [trailofbits/skills](https://github.com/trailofbits/skills): `post-patch-validation` | Its whole evidence model, written again in Node: pinned inputs, seven kinds of check, the reached marker, revision-blind exploit checks, isolated scratch and helper copies per run, archived helpers, and findings kept apart from gaps | `scripts/lib/plan.mjs`, `execute.mjs`, `assess.mjs`, `validate.mjs`, `revisions.mjs` |
| [trailofbits/skills](https://github.com/trailofbits/skills): `variant-analysis` | Its method, written again: root cause and search axes, an exact match as calibration, a ladder that generalizes one element per rung, the noise limit, and triage that argues against each candidate. Their CodeQL and Semgrep templates are not included: the ladder here is regular expressions run by a script | `skills/variants`, `scripts/lib/hunt.mjs`, `agents/variant-hunter.md` |
| [STAMP-project/pitest-descartes](https://github.com/STAMP-project/pitest-descartes) | Extreme mutation: remove a whole unit of code and see whether any test fails. Here the units are the hunks of the fix instead of method bodies, and the tests are the finding's own | `scripts/lib/ablate.mjs` |
| [anthropics/claude-code-security-review](https://github.com/anthropics/claude-code-security-review) | The list of finding types that are usually noise, and the precedents for judging them | `skills/verify/references/false-positive-checks.md` |
| [SameerKhan/model-crosscheck](https://github.com/SameerKhan/model-crosscheck) | Scanning everything that leaves the machine, failing closed, and printing the position of a hit but never its text | `scripts/lib/scan.mjs`, `skills/judge` step 2 |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Its detection engine, ported step by step from `detect/detect.go` and `detect/codec`, and its default rule set at v8.30.1, converted from `config/gitleaks.toml` | `scripts/lib/detect.mjs`, `scripts/lib/codec.mjs`, `scripts/lib/rules/gitleaks.json` |
| [sandstream/kit](https://github.com/sandstream/kit) | Shipping gitleaks' rules as pinned data with a generator that refuses any expression it cannot translate exactly | `scripts/build/gitleaks-rules.mjs`, `scripts/lib/goregex.mjs` |
| [modelcontextprotocol/typescript-sdk](https://github.com/modelcontextprotocol/typescript-sdk) | The MCP server that exposes the judge, used as a dependency | `scripts/mcp-server.mjs` |
| [openai/codex-plugin-cc](https://github.com/openai/codex-plugin-cc) | A review prompt that demands grounding: no invented files or lines, and an honest "nothing found" | `skills/judge/references/judge-prompt.md` |
| [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) | A "needs validation" state instead of forcing every finding into real or not real, and a verifier that is independent of the finder | `NEEDS CODE` verdict, `unverified` status |
| [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon) | Requiring proof of impact, not just a reachable code path, before a finding counts | `skills/loop` step 1 (oracle) |
| [affaan-m/ECC](https://github.com/affaan-m/ECC) | The test-first agent pattern the regression agent descends from | `agents/regression-test.md` |

## Research

| Paper | Finding sec-loop relies on |
|---|---|
| [A Comprehensive Study of Pseudo-tested Methods](https://arxiv.org/abs/1807.05030) (arXiv:1807.05030) | Code can be executed by tests and still be removable without any test failing, and such code is the worst tested. This is why `ablate` removes each part of a fix and does not settle for the test running through it. |
| [Do AI-Generated Tests Verify Anything?](https://arxiv.org/abs/2612.22284) (arXiv:2612.22284) | Tests written with agents often assert only presence, a constant, or a mock of the logic under test. These are the patterns `ablate` flags in the test files. |
| [A Fix Is a Specification](https://arxiv.org/abs/2612.12464) (arXiv:2612.12464) | A detection rule should fire on the vulnerable code, stay silent on the fixed code, and rarely alert elsewhere. This is why `hunt` runs each ladder on the fix as well. |
| [VulnSAGE](https://arxiv.org/abs/2610.23035) (arXiv:2610.23035) | Tying a verdict to premises a program can check rejects most false alarms and keeps most real defects. This is why `check` compares every quoted line with the file. |
| [What the Model Cannot See](https://arxiv.org/abs/2612.00086) (arXiv:2612.00086) | Models dismiss real alerts when an unseen function has a reassuring name, and a "needs review" verdict recovers most of them. This is why `NEEDS CODE` exists and why the packet lists what it leaves out. |
| [Words Speak Louder Than Code](https://arxiv.org/abs/2606.30587) (arXiv:2606.30587) | Framing and a stated prior verdict move a model's security verdict without improving its accuracy. This is why the judge is blind. |
| [Prompting Strategies and Confidence Filtering in Agentic LLM Vulnerability Detection](https://arxiv.org/abs/2612.35982) (arXiv:2612.35982) | A checklist of concrete exploit evidence separates real findings from wrong ones better than the model's own confidence. This is the five-item checklist in the judge prompt. |

## Database audit

The questions `dbaudit` asks of a catalog (is row level security on, who holds grants, which functions and views run as their owner) are the ones Supabase's database advisors ask, documented in [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security) and [Securing your API](https://supabase.com/docs/guides/api/securing-your-api). The queries here were written from the PostgreSQL catalog documentation; none of the advisors' code is used. Testing a database rule in SQL follows the pgTAP approach Supabase documents in [Test Row Level Security policies with pgTAP](https://supabase.com/docs/guides/database/postgres/testing-row-level-security).

## Related tools

sec-loop starts from a finding you already have. These projects find them:

- [usestrix/strix](https://github.com/usestrix/strix) and [KeygraphHQ/shannon](https://github.com/KeygraphHQ/shannon): autonomous testing of your own applications.
- [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) and [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills): security methodology as skills.
- [Semgrep](https://github.com/semgrep/semgrep): static analysis whose alerts make good input for `/sec-loop:loop`.

## Origin

The loop itself (verdict, failing test, fix, same check again) comes from the `/pentest` workflow in [spec-driven-standards](https://github.com/karenrebecag/spec-driven-standards), and checking a fix against the commit before it started with its `release-verify`. Its `release-verifier` agent, which opens each test to confirm it drives the real vector, became `ablate` and the `vector-reviewer` agent.
