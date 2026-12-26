# Root cause and axes

Everything after this step is measured against it, so a shallow root cause limits the whole hunt.

## Why the same bug repeats

- The same person writes similar code and repeats the mistake.
- A block is copied and the bug goes with it.
- An API is easy to misuse, and everyone misuses it the same way.
- A framework idiom produces the same weak shape wherever it is used.
- A fix was applied in one place and not in the others.

The reason predicts the location. A copied bug sits in sibling files. A misused API sits at every call to that API, anywhere in the code.

## Four questions

1. Which operation is dangerous?
2. Which data makes it dangerous?
3. What is missing: a check, an escape, a bound, a guard?
4. Which context lets it happen: a login state, an error path, a particular caller?

Write the answer as one sentence. For a logic bug with no data flow, state the rule that is broken: "this function must refuse callers who are not signed in, and it accepts them when both ids are empty".

## Directions to list before searching

- **Names that play the same role.** If the bug involves `userId`, then `ownerId`, `authorId`, and `creatorId` are in scope. If it involves `isAuthenticated`, so are `isAdmin` and `isVerified`. Search for each name first: an axis built on names that do not exist finds nothing and costs a full pass.
- **The same mistake in another shape.** An inverted condition, a default that allows on the path nobody thought about, an `or` where `and` was meant.
- **Edge values.** Null, undefined, empty string, zero, and an empty list, and above all the case where both sides of a comparison are empty at once.
- **Names that lie.** A function called `check`, `deny`, `restrict`, or `validate` whose return value means the opposite of what its name says. Every caller of such a function is a candidate.

## A good axis

- It names identifiers or constructs to search for, not a theme.
- It does not overlap another axis.
- Its leads exist in this codebase.

## Mistakes at this step

- Using only the exact attribute of the original bug, and missing the family around it.
- Chasing one form of the root cause and missing the others.
- Listing plausible names without checking they are there.
