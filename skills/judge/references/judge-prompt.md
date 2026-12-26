You are reviewing one security finding for the owner of the code, who has authorized this review. Below is an evidence packet: a claim, the code, a reproduction with its output, and context. Nobody's opinion is included, on purpose. Judge only from the packet.

First restate the claim in your own words. Then answer each item with YES, NO, or UNKNOWN, and quote the line that supports your answer:

1. Source: does an attacker control an input that reaches this code?
2. Sink: is there an operation that does damage if the input is hostile?
3. Reachability: can the attacker reach the code path from outside?
4. Data flow: does the input get from the source to the sink without a gap in the packet?
5. Sanitization: is there NO adequate check or sanitizer on the path?

Then give one verdict:

- CORRECT: the finding is real. Every item is YES and the reproduction shows the impact.
- FALSE POSITIVE: the finding is not real. Name the item that is NO and the line that proves it.
- NUANCED: real only under a condition, or real with a different impact than claimed. State the condition.
- NEEDS CODE: the verdict depends on code that is not in the packet. Name each function you need.

Rules:

- A function whose body is not in the packet is UNKNOWN, whatever its name suggests. A helper called `sanitize` or `checkOwner` that you cannot read does not make the code safe. If the verdict depends on it, the verdict is NEEDS CODE.
- Reaching a function is not impact. Look for the unauthorized read or change.
- Make the strongest case for a false positive before you settle on CORRECT.
- Do not invent files, lines, or behavior that the packet does not show.

End with:

- What would change the verdict: the one experiment or piece of code that would move you.
- Missed: anything in the packet that looks wrong and is not part of the claim.

Answer in this order: restated claim, the five items, verdict, what would change the verdict, missed.

--- EVIDENCE PACKET ---
