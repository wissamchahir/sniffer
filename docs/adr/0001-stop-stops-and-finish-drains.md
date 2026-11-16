# Stop handles no command after it is asked, and finish drains the queue

A service has two endings: `stop` ends at once and handles no command after it is asked, and `finish` handles every command and event already queued, then ends.
The batch loop in `service.rs` used to drain every queued command before checking for a stop, so whether commands queued before `stop` ran depended on thread timing.
One function, `next_command`, now answers no command once the phase is stopping or draining, and both the top of the loop and the batch take commands only through it.

Evidence: `stops_at_once_however_many_commands_wait` failed 5 times before the fix; `ta-stop-rule-log.md` records the new letter-first test failing 0 of 20 runs before and passing 20 of 20 after, and `finish_handles_every_waiting_command_and_letter_before_it_ends` still passing.
The rule is in [architecture.md](../development/architecture.md), "The service model".
