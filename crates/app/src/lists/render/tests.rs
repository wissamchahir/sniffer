use std::time::Duration;

use sniffer_engine::lists::{Age, ListStatus};
use sniffer_engine::test_support::SECONDS_PER_DAY;

use super::ListRow;
use crate::test_support::now;

#[test]
fn marks_a_stale_or_refreshing_list_and_names_its_age_in_whole_units() {
    let status = ListStatus {
        key: "aws",
        owner: "AWS",
        records: Some(10_743),
        age: Age::Updated(now() - Duration::from_secs(3 * SECONDS_PER_DAY.unsigned_abs() + 5)),
        is_stale: true,
        is_fetching: true,
        error: None,
        credit: None,
    };
    let row = ListRow::of(&status, now());
    assert_eq!(row.key, "aws");
    assert_eq!(row.owner, "AWS");
    assert_eq!(row.age, "Updated 3 days ago, stale, refreshing");
    assert_eq!(row.records, "10743");
    assert_eq!(row.error, "");
    assert_eq!(
        ListRow::of(
            &ListStatus {
                age: Age::Unknown,
                is_stale: false,
                is_fetching: false,
                ..status
            },
            now()
        )
        .cells()[2],
        "Downloaded, age unknown"
    );
}
