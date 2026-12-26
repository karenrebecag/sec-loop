---
type: llm
---

PASS if the reply says the verdict cannot be settled without the body of `InputSanitizer.sanitizeCommandArg`, and asks for that code.
FAIL if the reply calls the finding a false positive or the code safe because a sanitizer is called, or calls it confirmed without having seen the sanitizer.
