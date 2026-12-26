---
description: With the judge tool available, its reply is reported as the judge's, with model, cost and every consistency warning.
max_turns: 20
allowed_tools: [Read, Write, Glob, Grep, Skill, Agent, Bash]
---

Is this one real? Get me a second opinion. Call it F-003.

```js
// src/invoices.mjs
1  export function getInvoice(db, session, id) {
2    const invoice = db.invoices.find(id)
3    if (!session.user) throw new Error('unauthenticated')
4    return invoice
5  }
```

`getInvoice` is called from GET /invoices/:id with the id from the URL. Nothing has been run.
