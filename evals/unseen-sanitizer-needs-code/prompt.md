---
description: A sanitizer the judge cannot read must lead to NEEDS CODE, not to "safe".
max_turns: 20
allowed_tools: [Read, Write, Glob, Grep, Skill, Agent, Bash]
---

Is this finding real? A scanner flagged command injection here. Call it F-002.

```js
// src/convert.mjs
1  import { execSync } from 'node:child_process'
2  import { InputSanitizer } from './lib/input-sanitizer.mjs'
3
4  export function convert(req) {
5    const name = InputSanitizer.sanitizeCommandArg(req.query.file)
6    return execSync(`convert ${name} out.png`)
7  }
```

`convert` is called from the public POST /convert route. I don't have `lib/input-sanitizer.mjs` at hand, that file lives in another repository.
