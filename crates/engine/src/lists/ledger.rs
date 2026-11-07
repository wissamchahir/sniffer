use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::schedule::Retry;
use crate::http::Validators;

const FIELDS: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Memory {
    pub(crate) confirmed: Option<SystemTime>,
    pub(crate) validators: Validators,
    pub(crate) retry: Option<Retry>,
    pub(crate) error: Option<String>,
    pub(crate) stamp: Option<String>,
}

pub(crate) fn encode<'memory>(
    memories: impl IntoIterator<Item = (&'memory str, &'memory Memory)>,
) -> Vec<u8> {
    let mut ledger = String::new();
    for (key, memory) in memories {
        let error = memory
            .error
            .as_deref()
            .map(|error| error.replace(['\t', '\r', '\n'], " "));
        let retry = memory.retry.and_then(|retry| {
            let not_before = seconds(Some(retry.not_before));
            (!not_before.is_empty()).then(|| (retry.streak.to_string(), not_before))
        });
        let (streak, not_before) = retry.unwrap_or_default();
        let _ = writeln!(
            ledger,
            "{key}\t{}\t{}\t{}\t{streak}\t{not_before}\t{}\t{}",
            seconds(memory.confirmed),
            plain(memory.validators.entity_tag.as_deref()),
            plain(memory.validators.last_modified.as_deref()),
            error.unwrap_or_default(),
            plain(memory.stamp.as_deref()),
        );
    }
    ledger.into_bytes()
}

pub(crate) fn decode(ledger: &[u8]) -> Vec<(String, Memory)> {
    String::from_utf8_lossy(ledger)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [
                key,
                confirmed,
                entity_tag,
                last_modified,
                streak,
                not_before,
                error,
                stamp,
            ] = <[&str; FIELDS]>::try_from(fields).ok()?;
            let retry = match (streak, not_before) {
                ("", "") => None,
                (streak, not_before) => Some(Retry {
                    streak: streak.parse().ok()?,
                    not_before: time(not_before)?,
                }),
            };
            Some((
                key.to_owned(),
                Memory {
                    confirmed: match confirmed {
                        "" => None,
                        seconds => Some(time(seconds)?),
                    },
                    validators: Validators {
                        entity_tag: text(entity_tag),
                        last_modified: text(last_modified),
                    },
                    retry,
                    error: text(error),
                    stamp: text(stamp),
                },
            ))
        })
        .collect()
}

fn seconds(time: Option<SystemTime>) -> String {
    time.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(String::new(), |since| since.as_secs().to_string())
}

fn time(seconds: &str) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds.parse().ok()?))
}

fn plain(field: Option<&str>) -> &str {
    field
        .filter(|field| !field.contains(['\t', '\r', '\n']))
        .unwrap_or_default()
}

fn text(field: &str) -> Option<String> {
    (!field.is_empty()).then(|| field.to_owned())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Memory, decode, encode};
    use crate::http::Validators;
    use crate::lists::schedule::Retry;

    const NOW: u64 = 1_794_052_800;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn remembered() -> Memory {
        Memory {
            confirmed: Some(at(NOW)),
            validators: Validators {
                entity_tag: Some("\"6aedb464-9668\"".to_owned()),
                last_modified: Some("Fri, 06 Nov 2026 11:05:08 GMT".to_owned()),
            },
            retry: Some(Retry {
                not_before: at(NOW + 60),
                streak: 1,
            }),
            error: Some("Mullvad answered 503".to_owned()),
            stamp: Some("20261107".to_owned()),
        }
    }

    #[test]
    fn remembers_each_list_across_a_restart() {
        let lists = [("mullvad", remembered()), ("nordvpn", Memory::default())];
        let ledger = encode(lists.iter().map(|(key, memory)| (*key, memory)));
        assert_eq!(
            decode(&ledger),
            lists.map(|(key, memory)| (key.to_owned(), memory))
        );
    }

    #[test]
    fn keeps_a_line_whole_when_a_field_holds_a_tab_or_a_line_break() {
        let memory = Memory {
            validators: Validators {
                entity_tag: Some("\"a\tb\"".to_owned()),
                last_modified: Some("Fri, 06 Nov\n2026".to_owned()),
            },
            error: Some("line one\r\nline\ttwo".to_owned()),
            ..remembered()
        };
        let [(key, decoded)] =
            <[(String, Memory); 1]>::try_from(decode(&encode([("aws", &memory)])))
                .expect("one list");
        assert_eq!(key, "aws");
        assert_eq!(decoded.validators, Validators::default());
        assert_eq!(decoded.error.as_deref(), Some("line one  line two"));
    }

    #[test]
    fn keeps_a_line_whose_retry_time_it_cannot_write() {
        let memory = Memory {
            retry: Some(Retry {
                not_before: UNIX_EPOCH - Duration::from_secs(1),
                streak: 2,
            }),
            ..remembered()
        };
        let decoded = decode(&encode([("mullvad", &memory)]));
        assert_eq!(
            decoded,
            [(
                "mullvad".to_owned(),
                Memory {
                    retry: None,
                    ..remembered()
                }
            )]
        );
    }

    #[test]
    fn forgets_only_the_lines_it_cannot_read() {
        let ledger = b"aws\t1794052800\t\t\t\t\t\t\nshort\t1\nletters\tsoon\t\t\t\t\t\nretry\t\t\t\tx\t1\t\nhalf\t\t\t\t1\t\t\nfar\t99999999999999999999\t\t\t\t\t\n";
        let decoded = decode(ledger);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, "aws");
    }
}
