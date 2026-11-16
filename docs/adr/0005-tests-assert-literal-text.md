# Tests assert literal text, never a wording constant

A test that checks what a user sees compares it with the text itself, not with a function or constant from `wording`.
A rewording then shows in the diff as exactly what the user sees, and a test cannot pass by building its expected text with the same code that built the output.

Evidence: `ly-app-sentences-4-log.md` found the record tests building expected text with `wording::counted`, which this decision rules out; they were left for a later job, since that job moved text and changed no expectation.
