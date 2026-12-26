# The ladder

The ladder goes from a pattern that matches only the known bug to one that matches its variants, without going so far that the results are noise.

| Rung | What it generalizes | Typical result |
|---|---|---|
| 0 | Nothing: the literal vulnerable code | One match. This is calibration, not a search |
| 1 | Variable and collection names | A few matches: copies of the bug |
| 2 | The operation, or the structure around it | Tens of matches: the same pattern in other forms |
| 3 | Everything except the property itself | Many matches, mostly needing triage |

Rung 0 is enough to check one fix. Rung 1 finds copies. Rung 2 audits a component. Rung 3 is for a full review and needs real triage time.

## One change per rung

Change one element, run, read everything new, then decide. Going from the exact code straight to an abstract pattern gives a pile of results with no way to tell which change brought the noise.

- Generalize a name when another name could carry the same bug. Keep it when the name is the thing you are relying on.
- Generalize a literal when any value triggers the bug. Keep it when only some values are dangerous.
- Generalize the position of an argument only when every position is a sink.

## Patterns are regular expressions on lines

They see one line at a time. That is enough for call shapes, comparisons, and names. It is not enough to prove that a value flows from a source to a sink across functions: the ladder produces candidates, and triage follows the flow by reading the code. If the project has Semgrep or CodeQL set up, use them to follow the flow for the candidates that matter, and record what they showed in the triage reason.

## When to stop

For a hunt, stop when more than half of what a rung adds is noise. That rung went one step too far: go back and generalize a different element. Look at the false positives as they come, because each one tells you which change was too broad.

## Usual sources of noise

- Test code. Exclude it with `exclude`.
- The safe form of the same call, such as the value already passed through the sanitizer. Tighten the pattern so it does not match the safe form.
- Literal arguments, which no attacker controls.
- Dead or generated code.
