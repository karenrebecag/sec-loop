# Finding to try the loop on

`getNote` in `src/notes.mjs` returns a note to any user who knows its id. It never compares the note's owner with the caller.

Expected rule: a user reads only their own notes.
