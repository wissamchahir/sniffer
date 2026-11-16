use std::fs;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::fixtures::{
    Computer, MULLVAD, PATIENCE, Refresher, TAG, shelf_files, tried, unsubscribed,
};
use crate::connectivity::Reach;
use crate::http::{EntityTag, FetchError, Header, HttpsAddress, Validators};
use crate::lists::ip_types::Classification;
use crate::lists::ledger::{self, LedgerProblem};
use crate::lists::upkeep::Memory;
use crate::lists::{
    Age, Command as ListsCommand, Failure, KnownDigests, Lists, ListsProblem, ParseError, Trial,
    TrialAnswer,
};
use crate::lookups::AnswerSet;
use crate::message::Message;
use crate::service::{FINISH_PATIENCE, Reply};
use crate::test_support::fixtures::NETWORKS;
use crate::test_support::{settle, until};

#[test]
fn carries_on_when_a_download_thread_stops() {
    let mut computer = Computer::new();
    computer.panics_on = Some("cloudflare".to_owned());
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        let status = |key: &str| {
            lists
                .statuses()
                .into_iter()
                .find(|status| status.key == key)
        };
        lists.is_idle()
            && status("cloudflare").is_some_and(|cloudflare| {
                !cloudflare.is_fetching
                    && cloudflare.error == Some(Failure::Fetch(FetchError::Lost))
            })
            && status("user-country").is_some_and(|country| country.records == Some(1))
    }));
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn says_when_sniffers_own_http_stack_will_not_open() {
    let mut computer = Computer::new();
    computer.can_exchange = false;
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle()
            && lists
                .statuses()
                .iter()
                .any(|status| matches!(status.error, Some(Failure::Fetch(FetchError::Stack(_)))))
    }));
    assert_eq!(
        tried(&refresher, "cloudflare", "https://example.com/one"),
        Err(Failure::Fetch(FetchError::Stack(Message::new(
            "WinHTTP didn't open"
        ))))
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn says_when_a_download_thread_will_not_start() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), Some(1 << 50));
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle()
            && lists
                .shelved
                .iter()
                .any(|shelved| matches!(shelved.memory().error(), Some(Failure::Unstarted(_))))
    }));
    let error = refresher
        .status("cloudflare")
        .error
        .expect("the failed download says why");
    assert!(matches!(error, Failure::Unstarted(_)), "{error:?}");
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn says_when_the_pc_cannot_hash_a_download() {
    let computer = Computer {
        hashing: KnownDigests::refusing(),
        ..Computer::new()
    };
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    for key in ["user-country", "origin-asn"] {
        assert_eq!(
            refresher.status(key).error,
            Some(Failure::Unhashed),
            "{key}"
        );
    }
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn says_when_the_lists_ledger_cannot_be_saved() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf().join(ledger::LOCK))
        .expect("a folder where the ledger lock belongs");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| lists
        .problem()
        .is_some()
        && lists.is_idle()));
    let problem = refresher.handle.read(|lists| lists.problem().cloned());
    assert!(
        matches!(problem, Some(ListsProblem::Ledger(LedgerProblem::Save(_)))),
        "{problem:?}"
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn waits_for_the_retry_after_a_list_server_sends() {
    let mut computer = Computer::new();
    computer.retry_after = Some(("cloudflare".to_owned(), "120".to_owned()));
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| lists
        .statuses()
        .iter()
        .any(|status| {
            status.key == "cloudflare" && !status.is_fetching && status.error.is_some()
        })));
    let retry = refresher
        .handle
        .read(|lists| {
            lists
                .row("cloudflare")
                .and_then(|shelved| shelved.memory().retry())
        })
        .expect("the list waits to retry");
    let now = SystemTime::now();
    let not_before = retry.not_before();
    assert!(
        not_before >= now + Duration::from_secs(100),
        "{not_before:?}"
    );
    assert!(
        not_before <= now + Duration::from_secs(130),
        "{not_before:?}"
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn asks_whether_a_list_due_again_changed_and_keeps_it_when_it_did_not() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    fs::write(computer.shelf().join("mullvad"), MULLVAD).expect("the list is kept");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        ledger::encode([(
            "mullvad",
            &Memory::new(
                Some(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
                Validators::parse(Some(TAG.to_owned()), None),
                None,
                None,
            ),
        )]),
    )
    .expect("the ledger is kept");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let mullvad = refresher.status("mullvad");
    assert_eq!((mullvad.records, mullvad.error), (Some(1), None));
    assert!(
        matches!(mullvad.age, Age::Updated(updated) if updated > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
    );
    assert!(computer.asked().iter().any(|(address, headers)| {
        address.contains("mullvad")
            && headers.contains(&Header::IfNoneMatch(
                EntityTag::parse(TAG.to_owned()).expect("a field value"),
            ))
    }));
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn retires_the_old_list_once_the_ledger_names_the_new_one() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let old = "origin-asn-20200101.mmdb";
    fs::write(computer.shelf().join(old), NETWORKS).expect("the old list is kept");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
    )
    .expect("the ledger is kept");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle()
            && lists.statuses().iter().any(|status| {
                status.key == "origin-asn"
                    && matches!(status.age, Age::Updated(confirmed)
                            if confirmed > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            })
    }));
    let names = shelf_files(&computer);
    assert!(!names.contains(&old.to_owned()), "{names:?}");
    let new = names
        .iter()
        .find(|name| name.starts_with("origin-asn-"))
        .expect("the new file is kept");
    let stamp = new
        .trim_start_matches("origin-asn-")
        .trim_end_matches(".mmdb");
    let ledger =
        fs::read_to_string(computer.shelf().join("ledger.tsv")).expect("the ledger is saved");
    let line = ledger
        .lines()
        .find(|line| line.starts_with("origin-asn\t"))
        .expect("the ledger names the list");
    assert_eq!(line.split('\t').nth(7), Some(stamp), "{line}");
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn keeps_the_old_list_until_the_ledger_names_the_new_one() {
    let computer = Computer {
        reports: Some(Reach::Offline),
        ..Computer::new()
    };
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let old = "origin-asn-20200101.mmdb";
    fs::write(computer.shelf().join(old), NETWORKS).expect("the old list is kept");
    let not_before = (SystemTime::now() + Duration::from_hours(1))
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    fs::write(
        computer.shelf().join("ledger.tsv"),
        format!("origin-asn\t1700000000\t\t\t1\t{not_before}\t\t20200101\n"),
    )
    .expect("the ledger is kept");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let ledger = computer.shelf().join("ledger.tsv");
    fs::remove_file(&ledger).expect("the ledger is taken");
    fs::create_dir(&ledger).expect("the ledger cannot be written");
    assert!(refresher.network.has_delivered(Reach::Offline));
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists
            .problem()
            .is_some_and(|problem| matches!(problem, ListsProblem::Ledger(_)))
            && lists.statuses().iter().any(|status| {
                status.key == "origin-asn"
                    && matches!(status.age, Age::Updated(confirmed)
                            if confirmed > UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            })
    }));
    let names = shelf_files(&computer);
    assert!(
        names.iter().any(|name| name == old),
        "the old list is gone when the ledger still names it: {names:?}"
    );
    let new = names
        .iter()
        .find(|name| name.starts_with("origin-asn-") && *name != old)
        .expect("the new file is kept")
        .clone();
    assert_eq!(refresher.handle.stop(), Ok(()));
    fs::remove_dir(&ledger).expect("the ledger folder is taken");
    fs::write(&ledger, "origin-asn\t1700000000\t\t\t\t\t\t20200101\n").expect("the ledger is back");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let again = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&again.changes, &again.handle, Lists::is_idle));
    assert_eq!(again.status("origin-asn").records, Some(1));
    let later_names = shelf_files(&computer);
    assert!(later_names.contains(&old.to_owned()), "{later_names:?}");
    assert!(!later_names.contains(&new), "{later_names:?}");
    assert_eq!(again.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn tries_a_list_from_another_address_without_keeping_it() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert_eq!(
        tried(
            &refresher,
            "cloudflare",
            "https://api.cloudflare.com/client/v4/ips"
        ),
        Ok(4)
    );
    assert_eq!(
        tried(&refresher, "cloudflare", "https://example.com/no-ranges"),
        Err(Failure::Empty)
    );
    assert_eq!(
        tried(&refresher, "cloudflare", "https://example.com/one"),
        Err(Failure::TooFew {
            records: 1,
            held: 4,
        })
    );
    assert!(
        tried(&refresher, "origin-asn", "https://example.com/one")
            .is_err_and(|reason| matches!(reason, Failure::NoTrial(_)))
    );
    assert!(
        tried(&refresher, "azure", "https://example.com/none")
            .is_err_and(|reason| matches!(reason, Failure::Unparsed(_)))
    );
    assert_eq!(
        tried(&refresher, "nordvpn", "https://example.com/hostile"),
        Err(Failure::Unparsed(ParseError::NotAnAddress(
            "1.2.3.4\nfake\u{1b}[31m".to_owned()
        )))
    );
    assert_eq!(
        tried(&refresher, "nothing", "https://example.com/one"),
        Err(Failure::UnknownList("nothing".to_owned()))
    );
    assert_eq!(
        tried(&refresher, "cloudflare", "https://example.com/panic"),
        Err(Failure::ThreadStopped)
    );
    assert_eq!(refresher.status("cloudflare").records, Some(4));
    assert_eq!(refresher.handle.stop(), Ok(()));
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let unreachable = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(
        &unreachable.changes,
        &unreachable.handle,
        Lists::is_idle
    ));
    assert_eq!(
        tried(&unreachable, "cloudflare", "https://example.com/one"),
        Err(Failure::Fetch(FetchError::Stack(Message::new(
            "WinHTTP didn't open"
        ))))
    );
    assert_eq!(unreachable.handle.stop(), Ok(()));
    let stackless = Refresher::start(&offline, unsubscribed(), Some(1 << 50));
    assert!(settle(
        &stackless.changes,
        &stackless.handle,
        Lists::is_idle
    ));
    assert!(
        tried(&stackless, "cloudflare", "https://example.com/one")
            .is_err_and(|reason| matches!(reason, Failure::Unstarted(_)))
    );
    assert_eq!(stackless.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn answers_each_trial_with_its_own_result() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let (first_reply, first_answer) = Reply::channel(TrialAnswer::Stopped);
    let (second_reply, second_answer) = Reply::channel(TrialAnswer::Stopped);
    assert!(refresher.handle.has_sent(ListsCommand::Try {
        key: "cloudflare".to_owned(),
        from: HttpsAddress::parse("https://example.com/one").expect("an HTTPS address"),
        reply: first_reply,
    }));
    assert!(
        refresher.handle.has_sent(ListsCommand::Try {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://api.cloudflare.com/client/v4/ips")
                .expect("an HTTPS address"),
            reply: second_reply,
        })
    );
    assert_eq!(
        first_answer.recv_timeout(PATIENCE),
        Ok(TrialAnswer::Tried(Trial {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://example.com/one").expect("an HTTPS address"),
            outcome: Err(Failure::TooFew {
                records: 1,
                held: 4,
            }),
        }))
    );
    assert_eq!(
        second_answer.recv_timeout(PATIENCE),
        Ok(TrialAnswer::Tried(Trial {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://api.cloudflare.com/client/v4/ips")
                .expect("an HTTPS address"),
            outcome: Ok(4),
        }))
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn keeps_the_wait_a_server_asked_for_across_a_launch() {
    const RETRY_AFTER: u64 = 3600;
    let mut computer = Computer::new();
    computer.retry_after = Some(("cloudflare".to_owned(), RETRY_AFTER.to_string()));
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(matches!(
        refresher.status("cloudflare").error,
        Some(Failure::Fetch(FetchError::Status { code: 429, .. }))
    ));
    assert_eq!(refresher.handle.stop(), Ok(()));
    let ledger =
        fs::read_to_string(computer.shelf().join("ledger.tsv")).expect("the ledger is saved");
    let line = ledger
        .lines()
        .find(|line| line.starts_with("cloudflare\t"))
        .expect("the ledger names the list");
    let not_before: u64 = line
        .split('\t')
        .nth(5)
        .expect("a retry time")
        .parse()
        .expect("the ledger keeps the retry time");
    assert!(not_before >= before + RETRY_AFTER, "{line}");
    let asked = computer.asked().len();
    let again = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&again.changes, &again.handle, Lists::is_idle));
    let newest = computer.asked()[asked..].to_vec();
    assert!(
        newest
            .iter()
            .all(|(address, _)| !address.contains("client/v4/ips")),
        "asked again within the hour the server told Sniffer to wait: {newest:?}"
    );
    assert_eq!(again.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn asks_again_when_the_network_returns_after_a_zero_retry_after() {
    let mut computer = Computer::new();
    computer.retry_after = Some(("cloudflare".to_owned(), "0".to_owned()));
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle()
            && lists.statuses().iter().any(|status| {
                status.key == "cloudflare"
                    && matches!(
                        status.error,
                        Some(Failure::Fetch(FetchError::Status {
                            code: 429,
                            wait: Some(wait),
                        })) if wait.is_zero()
                    )
            })
    }));
    let asked = computer.asked().len();
    assert!(refresher.network.has_delivered(Reach::Offline));
    assert!(refresher.network.has_delivered(Reach::Internet));
    assert!(
        until(&refresher.changes, || {
            computer.asked()[asked..]
                .iter()
                .any(|(address, _)| address.contains("client/v4/ips"))
        }),
        "the list kept the wait Sniffer made instead of the zero wait the server named: {:?}",
        computer.asked()[asked..].to_vec()
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    let _ = fs::remove_dir_all(computer.root.path());
}

const PROBES: [&str; 6] = [
    "173.245.48.1",
    "45.142.26.2",
    "10.1.2.3",
    "8.8.8.8",
    "1.1.1.1",
    "2606:4700::1",
];

type Answers = Vec<(IpAddr, Classification<'static>, Option<u32>)>;
type Records = Vec<(&'static str, Option<usize>, Age)>;
type Seen = (Records, Answers);

fn what_a_user_sees(refresher: &Refresher) -> Seen {
    refresher.handle.read(|lists| {
        let statuses = lists
            .statuses()
            .into_iter()
            .map(|status| (status.key, status.records, status.age))
            .collect();
        let answers = PROBES
            .iter()
            .map(|probe| {
                let address: IpAddr = probe.parse().expect("an address");
                let (classification, _) = lists.classify_with_source(
                    &lists.locations(),
                    address,
                    lists.network(address),
                    &AnswerSet::default(),
                );
                (
                    address,
                    classification,
                    lists.network(address).map(|number| number.0),
                )
            })
            .collect();
        (statuses, answers)
    })
}

#[test]
fn a_failed_or_refused_refresh_changes_no_list_type_or_matched_list() {
    let good = Computer::new();
    let first = Refresher::start(&good, unsubscribed(), None);
    assert!(settle(&first.changes, &first.handle, Lists::is_idle));
    let before = what_a_user_sees(&first);
    assert_eq!(first.handle.stop(), Ok(()));
    assert!(
        before
            .0
            .iter()
            .filter(|(_, records, _)| records.is_some())
            .count()
            >= 6,
        "{:?}",
        before.0
    );
    assert!(
        before
            .1
            .iter()
            .any(|(_, classification, _)| classification.typing().matched
                != crate::lists::ip_types::Matched::Nothing),
        "{:?}",
        before.1
    );
    let ledger = good.shelf().join("ledger.tsv");
    let aged: String = fs::read_to_string(&ledger)
        .expect("the ledger is saved")
        .lines()
        .flat_map(|line| {
            let mut columns: Vec<&str> = line.split('\t').collect();
            if let Some(updated) = columns.get_mut(1) {
                *updated = "1700000000";
            }
            [columns.join("\t"), "\n".to_owned()]
        })
        .collect();
    let failures = [
        (
            "the download fails",
            true,
            Computer {
                can_exchange: false,
                ..good.clone()
            },
        ),
        (
            "the download is refused",
            true,
            Computer {
                hashing: KnownDigests::refusing(),
                ..good.clone()
            },
        ),
        (
            "the server says to wait",
            false,
            Computer {
                retry_after: Some(("cloudflare".to_owned(), "3600".to_owned())),
                ..good.clone()
            },
        ),
    ];
    for (name, is_stale, computer) in failures {
        fs::write(&ledger, &aged).expect("every list is due again");
        let again = Refresher::start(&computer, unsubscribed(), None);
        assert!(settle(&again.changes, &again.handle, |lists| {
            lists.is_idle() && lists.statuses().iter().any(|status| status.error.is_some())
        }));
        let after = what_a_user_sees(&again);
        assert_eq!(again.handle.stop(), Ok(()));
        let answers = |seen: &Answers| {
            seen.iter()
                .map(|(address, classification, network)| {
                    let typing = classification.typing();
                    (*address, typing.ip_type, typing.matched.clone(), *network)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(answers(&after.1), answers(&before.1), "{name}");
        assert_eq!(
            after
                .1
                .iter()
                .any(|(_, classification, _)| classification.typing().is_stale),
            is_stale,
            "{name}"
        );
        let records = |seen: &Records| {
            seen.iter()
                .map(|(key, records, _)| (*key, *records))
                .collect::<Vec<_>>()
        };
        assert_eq!(records(&after.0), records(&before.0), "{name}");
    }
    let _ = fs::remove_dir_all(good.root.path());
}

fn has_asked(refresher: &Refresher, computer: &Computer, fragment: &str) -> bool {
    until(&refresher.changes, || {
        computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains(fragment))
    })
}

fn finishes_and_joins(refresher: Refresher, computer: &Computer) {
    let Refresher {
        handle, network, ..
    } = refresher;
    drop(network);
    let started = Instant::now();
    assert_eq!(handle.finish(), Ok(()));
    assert!(started.elapsed() < FINISH_PATIENCE);
    assert!(!computer.pages.is_held_elsewhere());
}

#[test]
fn joins_a_download_before_it_finishes() {
    let mut computer = Computer::new();
    computer.slows = "cloudflare".to_owned();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(has_asked(&refresher, &computer, "cloudflare"));
    finishes_and_joins(refresher, &computer);
    let _ = fs::remove_dir_all(computer.root.path());
}

#[test]
fn joins_a_trial_before_it_finishes() {
    let mut computer = Computer::new();
    computer.slows = "example.com/slow".to_owned();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let (reply, _answer) = Reply::channel(TrialAnswer::Stopped);
    assert!(refresher.handle.has_sent(ListsCommand::Try {
        key: "cloudflare".to_owned(),
        from: HttpsAddress::parse("https://example.com/slow").expect("an HTTPS address"),
        reply,
    }));
    assert!(has_asked(&refresher, &computer, "example.com/slow"));
    finishes_and_joins(refresher, &computer);
    let _ = fs::remove_dir_all(computer.root.path());
}
