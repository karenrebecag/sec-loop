# Triage

A candidate looks like the known bug. Triage decides whether it is one.

## Argue against it

The matching line is never enough. Read the function around it, its callers, and the type of each value, and look for what would make it safe:

- A guard earlier in the function, or in a decorator or middleware.
- A sanitizer, a validator, or a parameterized API between the source and the sink.
- A type that makes the dangerous value impossible.
- Callers that never pass input an attacker controls.

A candidate is confirmed only if you looked for these and did not find them. If you could not finish looking, it is `needs_review`, with what is missing.

Having no callers is not on that list. Code nothing reaches today is still unprotected, and a variant hunt is how it gets found before a caller arrives. Confirm it at lower severity and say what would make it reachable.

## For a confirmed candidate

- **Reachable**: is there a path from an entry point to this code?
- **Controllable**: can the attacker influence the value that makes it dangerous?
- **Unprotected**: is the protection named in the root cause really absent here?

Reachable and controllable, but protected some other way: rejected, with that protection as the reason.

## Cases that hide real bugs

- **Both sides empty.** `order.ownerId === user.id` is true when both are null, so a caller who owns nothing passes. Ask what each side can hold, whether both can be empty at once, and who can cause that.
- **A name that lies.** A function documented as returning true to deny, used by callers who read true as allow. Check the meaning of the return value against the name before trusting any use of it.
- **Callers that are not signed in.** Anonymous and guest paths.
- **Empty against missing.** Empty string versus null, zero versus null, an empty list versus none.

## Writing the reason

Say what you read and what you found: "the route applies `requireOwner` before this handler" or "no ownership check between the route and the delete". A reader must be able to go to the code and disagree.
