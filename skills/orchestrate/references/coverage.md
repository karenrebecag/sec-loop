# Coverage

The report says what was looked at with the same map every time, so two runs can be compared and a gap is visible. The map is the chapter list of the OWASP Application Security Verification Standard 5.0 ([index](https://cheatsheetseries.owasp.org/IndexASVS.html)). It is used here as a list of areas, not as a claim of conformance: a run that tested one surface in a chapter has not verified the chapter.

| Chapter | Area | What usually covers it in a run |
|---|---|---|
| V1 | Encoding and Sanitization | injection and output-encoding surfaces from recon |
| V2 | Validation and Business Logic | input validators, limits, rules that can be skipped or replayed |
| V3 | Web Frontend Security | response headers, content security policy, cookies seen by the browser |
| V4 | API and Web Service | route handlers, methods that change state, message parsing |
| V5 | File Handling | uploads, downloads, paths built from input |
| V6 | Authentication | login, lockout, recovery, second factors |
| V7 | Session Management | session lifetime, logout, concurrent sessions |
| V8 | Authorization | object references, role checks, database grants and policies (`SL dbaudit`) |
| V9 | Self-contained Tokens | signed tokens: algorithm, expiry, audience, replay |
| V10 | OAuth and OIDC | redirect and state handling, token exchange |
| V11 | Cryptography | keys, randomness, hashing of secrets |
| V12 | Secure Communication | transport security between services |
| V13 | Configuration | secrets in the tree, default accounts, debug and test switches in production |
| V14 | Data Protection | personal data at rest and in responses, caching of private pages |
| V15 | Secure Coding and Architecture | dependencies, trust boundaries, defensive coding |
| V16 | Security Logging and Error Handling | what is logged, what an error tells an outsider |
| V17 | WebRTC | only when the target uses it |

For each chapter write one of:

- **Tested**: the finding ids, or the tool whose output covered it.
- **Dismissed**: looked at and found sound, with the file and line or the command output that shows it.
- **Not applicable**: the target has nothing in that area, with the reason.
- **Not looked at**: nobody examined it in this run.
