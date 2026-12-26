# Devil's advocate

Answer each question from the code, not from memory of it. An answer that amounts to "probably" is a reason to go to the deep route.

## Against the bug

1. Does this look like a bug because the pattern is alarming, or because I traced it?
2. Am I treating data as attacker-controlled when a trusted component wrote it?
3. Have I shown, step by step, that the bad condition can occur, or only that nothing obviously prevents it?
4. Is the control that fails the primary one, or a second layer behind a control that still holds?
5. Am I inventing this? Models see bugs everywhere and rate them high. Is there anything here beyond code that looks frightening?

## For the bug

6. Am I dismissing it because the exploit looks hard or unlikely? Difficulty is not safety.
7. Am I relying on validation or a mitigation I have not opened and read? Go back to the file after reaching the conclusion.

## Deep route only

8. What ordinary, non-security explanation does this code have?
9. How would the people who wrote it justify it?
10. What about the system around it might I be missing?
11. Even where validation looks thin, does it in fact stop the claimed condition?
12. Past "possible in theory", can someone do it in practice?
13. Which compiler, runtime, operating-system, or framework protection could stop it, and does it stop it completely or only make it harder?

Questions 1 to 5 and 8 to 13 guard against a false positive. Questions 6 and 7 guard against the opposite mistake, which costs more.
