# The lists ledger saves a failure's kind, not its sentence

The ledger is versioned, and writes each failed list as a `FailureKind`, so `wording` can reword it later; a ledger of the old form reads its failures as an unknown failure that is retried, since no released build wrote one.
Before, `Failure::recorded()` saved English into the ledger and read it back as a `Stored(Message)`, so a stored failure could never change its words, and the engine held a second wording of 27 failures beside the app's.

Evidence: the test `saves_a_failures_kind_and_not_its_sentence` failed before the fix with `ledger 2 ... the server answered 503` against `ledger 3 ... status` after it (`ly-ledger-kinds-log.md`); the engine's second wording of `ParseError` went too.
