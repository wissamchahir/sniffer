# The lists folder stays one module

`crates/engine/src/lists/` holds list refresh and the classification of addresses together, and was not split into two modules.
A split would only move code and make no test simpler: the 29 classification tests already cross one interface (`classify_on`, `located`, `maker`, `place`, `observe`), and classification reads each list's staleness and date, which is refresh state, so a separate type would copy one fact into two places.
Deleting `upkeep.rs` puts its `Memory`, `Every` and retry policy back into `state.rs` and `schedule.rs` unchanged, so it is not a pass-through.

Evidence: `pr-lists-split-log.md`, points 1 to 5.
The one real defect it found, two types named `Lists`, was fixed by renaming the notebook's type to `PeerLists`.
