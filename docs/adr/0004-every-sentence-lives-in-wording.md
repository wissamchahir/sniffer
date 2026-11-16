# Every sentence a user sees lives in the app's wording module

The engine returns types and never builds a sentence, and `crates/app/src/wording/` holds every sentence, heading and usage line, one file per topic.
A rewording is then one change in one place, and the engine's types can be worded again by a window front end.
The test `every_sentence_the_program_shows_comes_from_wording` reads every production file of the program and fails on a sentence literal outside `wording/`, so the rule holds without review.

Evidence: the check found 146 sentence literals outside `wording` when it was first written (`ly-wording-split-log.md`) and none after the last batch moved (`ly-app-sentences-4-log.md`).
A format word a file stores, such as a recording keyword, is not a sentence and stays where it is.
