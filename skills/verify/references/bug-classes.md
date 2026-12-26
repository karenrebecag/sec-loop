# What each bug class needs

Apply the section for the finding's class on top of the general phases. Record the answers in the phase they belong to.

## Memory corruption

Overflows, out-of-bounds access, use-after-free, double free, type confusion.

Check the language first. In safe Rust, Go without `unsafe` or cgo, and managed runtimes, the compiler or runtime prevents these, so the claim is almost always wrong unless the path enters unsafe or native code.

- What exactly is overwritten or read: which object, field, or region?
- Does the attacker control the size and the offset?
- Is the result something an attacker can build on, or only a crash?
- Which allocator is in use, and does its hardening stop this?
- Use-after-free: what frees the object, what reuses the memory, and can the attacker choose what replaces it?
- Type confusion: show the mismatch exists and that reading the data as the wrong type leads somewhere.

## Logic

Authentication and authorization bypass, wrong state transitions, confused deputy, privilege gained through an API used as designed.

- Compare the code with the rule it is meant to implement: the spec, the RFC, the design note, or the product's own promise. No written rule is itself a finding about the evidence, and a reason for the deep route.
- Map the states. Can the system reach one nobody planned for?
- List the assumptions the code relies on and never enforces.
- For access control, check every path to the resource, not only the one that looks broken. A second check may catch it.
- A logic bug passes every bounds check. A clean result from static analysis says nothing about it.

## Race condition

Check-then-use gaps, data races, signal handlers, concurrent changes to shared state.

- How long is the window, and can the attacker stretch it?
- Which threads, processes, or requests can really touch the data at the same time?
- What synchronization is already there?
- For files: can the attacker swap the path between the check and the use?

## Integer

Overflow, underflow, truncation, signedness.

- The exact type and range at each step of the computation.
- Whether the wraparound is defined behavior or not in this language.
- Every cast and promotion on the way, and where bits or the sign are lost.
- Whether the wrong value is then used somewhere that matters: a size, an index, a loop bound.

## Crypto

Weak algorithms or parameters, nonce reuse, padding oracles, poor randomness, timing leaks.

- Compare the parameters with current standards and known attacks.
- Where the randomness comes from, and whether it is fit for the purpose.
- For nonce reuse: show the same nonce can occur twice in practice.
- For timing: can the attacker measure it, with that much noise in between?
- Compare against a reference implementation or the spec's test vectors.

## Injection

SQL, command, template, path traversal, cross-site scripting, LDAP.

- Follow the input from the entry point to the query, command, template, or path, and note every escape or sanitizer on the way.
- Does the framework escape or parameterize by default, and does this code keep that default on?
- For scripting in a page: which context does the value land in? Each one needs different escaping.
- For paths: is the path made canonical before the access check?
- Send the payload through every encoding and decoding step in between. One of them may neutralize it, and one may enable it.

## Information disclosure

Uninitialized memory, error messages, side channels.

- What exactly leaks, and is it useful to an attacker?
- For uninitialized memory: show it is uninitialized at the read, not only on some other path.
- For error messages: does the text reach the attacker, or only a server log?
- For side channels: can enough measurements be made, precisely enough?

## Denial of service

Algorithmic complexity, resource exhaustion, crashes, loops.

- What the attacker spends against what the server spends.
- Whether the resource comes back when the connection closes.
- For complexity claims: the actual worst-case input, shown to trigger the worst case.
- Whether the crash can be triggered reliably, and what recovery costs.

## Deserialization

Unsafe deserialization, object injection, gadget chains.

- Does the attacker control the bytes that reach the deserializer?
- Is there a usable gadget chain among the loaded classes or imports? Without one this is a design weakness, not an exploitable bug.
- Which library and version, and what restrictions or allowlists are active?
