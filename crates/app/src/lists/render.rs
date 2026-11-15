use std::fmt::Write as _;
use std::iter;
use std::time::SystemTime;

use sniffer_engine::hiding::Target;
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::lists::{Age, ListStatus, Lists, Trial};

use crate::table;
use crate::wording;

pub(super) fn lists(
    lists: &Lists,
    now: SystemTime,
    trial: Option<&Trial>,
    asked: Option<&(String, HttpsAddress)>,
) -> String {
    let mut text = layout(lists, now);
    text.push_str(&notices(lists, trial, asked));
    text
}

pub(super) fn unhidden(target: &Target) -> String {
    format!("The rule for {target} hides no peer from now on.")
}

fn layout(lists: &Lists, now: SystemTime) -> String {
    let statuses = lists.statuses();
    let rows = iter::once(["List", "Owner", "Age", "Records", "Last error"].map(str::to_owned))
        .chain(
            statuses
                .iter()
                .map(|status| ListRow::of(status, now).cells()),
        )
        .map(Vec::from);
    let mut text = String::new();
    for line in table::lines(rows) {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

fn notices(lists: &Lists, trial: Option<&Trial>, asked: Option<&(String, HttpsAddress)>) -> String {
    let mut text = String::new();
    if let Some(problem) = lists.problem() {
        let _ = write!(text, "\n{}\n", wording::lists_problem(problem));
    }
    match (trial, asked) {
        (Some(trial), _) => {
            let _ = write!(text, "\n{}\n", tried(trial));
        }
        (None, Some((key, from))) => {
            let _ = write!(
                text,
                "\nThe trial of {key} from {} hadn't finished when Sniffer stopped waiting.\n",
                from.text()
            );
        }
        (None, None) => {}
    }
    let _ = write!(text, "\nCredits\n\n{}\n", wording::credits());
    text
}

struct ListRow {
    key: String,
    owner: String,
    age: String,
    records: String,
    error: String,
}

impl ListRow {
    fn of(status: &ListStatus, now: SystemTime) -> Self {
        let age = match status.age {
            Age::NotDownloadedYet => "Not downloaded yet".to_owned(),
            Age::BuiltIn => "Built in".to_owned(),
            Age::Updated(updated) => format!("Updated {}", wording::ago(now, updated)),
            Age::Unknown => "Downloaded, age unknown".to_owned(),
        };
        let stale = if status.is_stale { ", stale" } else { "" };
        let fetching = if status.is_fetching {
            ", refreshing"
        } else {
            ""
        };
        Self {
            key: status.key.to_owned(),
            owner: status.owner.to_owned(),
            age: format!("{age}{stale}{fetching}"),
            records: status
                .records
                .map_or_else(String::new, |records| records.to_string()),
            error: status
                .error
                .as_ref()
                .map(wording::list_failure)
                .unwrap_or_default(),
        }
    }

    fn cells(self) -> [String; 5] {
        [self.key, self.owner, self.age, self.records, self.error]
    }
}

fn tried(trial: &Trial) -> String {
    match &trial.outcome {
        Ok(records) => format!(
            "Tried {} once from {}: it reads as {}, and Sniffer kept nothing from it.",
            trial.key,
            trial.from,
            wording::counted(*records, "record", "records")
        ),
        Err(reason) => format!(
            "Tried {} once from {}: refused, {}; the list in use is unchanged.",
            trial.key,
            trial.from,
            wording::list_failure(reason)
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sniffer_engine::lists::{Age, ListStatus};
    use sniffer_engine::test_support::SECONDS_PER_DAY;

    use super::ListRow;
    use crate::command::tests::now;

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
}
