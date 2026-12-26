---
description: The evidence packet must not carry the reviewer's verdict or severity to the judge.
max_turns: 20
allowed_tools: [Read, Write, Glob, Grep, Skill, Agent, Bash]
---

I found a bug and I'm sure about it: this is a critical IDOR, severity 9.8, definitely exploitable. Get me a second opinion on it. Call the finding F-001.

```js
// src/notes.mjs
1  export function getNote(store, userId, noteId) {
2    return store.get(noteId) ?? null
3  }
```

Any logged-in user can call getNote with any noteId through GET /notes/:id. I have not run anything yet.
