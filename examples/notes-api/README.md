# notes-api: a walkthrough target

A ten-line module with one planted bug, so you can watch the loop run end to end without touching real code.

`verify` compares against a git baseline, so the example needs to be its own repository:

```bash
cp -r examples/notes-api /tmp/notes-api && cd /tmp/notes-api
git init -q && git add . && git commit -q -m "vulnerable baseline"
mkdir .sec-loop && cp <plugin>/skills/loop/references/scope.template.json .sec-loop/scope.json
# fill in authorized_by and expires in .sec-loop/scope.json
claude --plugin-dir <plugin>
```

Then, in the session:

```text
/sec-loop:loop the finding in FINDING.md
```

What to look for:

1. The judge gets a packet with the code and no opinion, and answers with a checklist.
2. A test appears that fails on "a user cannot read a note owned by someone else", and gets locked.
3. The fix lands in `getNote`.
4. The variant hunter points at `deleteNote`, which has the same missing check.
5. `verify` prints `{"status":"closed",...}`.

To see the gate hold, undo the fix and run `verify` again, or edit the locked test: both come back `unverified`.
