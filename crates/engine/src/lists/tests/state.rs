use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};
use std::{fs, slice};

use super::fixtures::{Computer, Refresher, shelf_files, unsubscribed};
use crate::cache::{FileName, LISTS_SHELF};
use crate::connectivity::Reach;
use crate::folders::FolderError;
use crate::http::Validators;
use crate::lists::catalogue::CATALOGUE;
use crate::lists::index::Blocks;
use crate::lists::ledger;
use crate::lists::refresh::{Index, Refreshed};
use crate::lists::state::{age, problem, retiring};
use crate::lists::tables::NetworkTables;
use crate::lists::upkeep::Stamp;
use crate::lists::{Age, Failure, LedgerProblem, Lists, ListsProblem, Shelved, credits};
use crate::special::Registry;
use crate::test_support::catalogue_entry;
use crate::test_support::fixtures::{CLOUDFLARE, NETWORKS};
use crate::test_support::settle;

#[test]
fn names_each_row_by_the_catalogue_entry_it_holds() {
    let lists = Lists::holding(vec![
        Shelved::holding(
            catalogue_entry("cloudflare"),
            Some(Index::Blocks(Blocks::default())),
            false,
        ),
        Shelved::holding(catalogue_entry("iana"), None, false),
    ]);
    let keys: Vec<&str> = lists.statuses().iter().map(|status| status.key).collect();
    assert_eq!(keys, ["cloudflare", "iana"]);
}

#[test]
fn updates_the_row_a_finished_job_names_by_key() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let mut lists = Lists::holding(vec![
        Shelved::holding(catalogue_entry("iana"), None, false),
        Shelved::holding(catalogue_entry("cloudflare"), None, false),
    ]);
    let result = Ok(Refreshed::Changed {
        index: Index::Blocks(Blocks::default()),
        validators: Validators::default(),
        stamp: None,
    });
    let shelved = lists.row_mut("cloudflare").expect("the named list");
    shelved.record(result, &Registry::built_in(), now);
    assert_eq!(lists.row("cloudflare").and_then(Shelved::records), Some(0));
    assert_eq!(lists.row("iana").and_then(Shelved::records), None);
}

#[test]
fn shows_a_built_in_age_only_for_the_lists_that_ship_inside_the_program() {
    let built_in: Vec<&str> = CATALOGUE
        .iter()
        .filter(|entry| entry.is_built_in)
        .map(|entry| entry.key)
        .collect();
    assert_eq!(
        built_in,
        [
            "iana",
            "iana-ipv6",
            "dbip-country-lite",
            "origin-asn",
            "network-tables"
        ]
    );
    for entry in CATALOGUE {
        let expected = if built_in.contains(&entry.key) {
            Age::BuiltIn
        } else {
            Age::NotDownloadedYet
        };
        assert_eq!(age(&Shelved::new(entry)), expected, "{}", entry.key);
    }
}

#[test]
fn credits_exactly_the_lists_whose_license_asks_for_it() {
    let credits = credits();
    assert!(credits.iter().any(|&(owner, credit)| owner == "DB-IP"
        && credit.starts_with("IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0")));
    assert!(credits.iter().all(|&(owner, _)| owner != "APNIC"));
    assert!(
        credits
            .iter()
            .any(|&(owner, credit)| owner == "brianhama" && credit.starts_with("MIT License"))
    );
    assert!(
        credits
            .iter()
            .any(|&(owner, credit)| owner == "gluetun" && credit.starts_with("MIT License"))
    );
    assert!(credits.iter().any(|&(owner, credit)| {
        owner == "GeoNames"
            && credit
                .starts_with("Time zones by GeoNames, https://www.geonames.org, under CC BY 4.0")
    }));
    assert_eq!(credits.len(), 4);
}

#[test]
fn gives_each_cache_file_a_name_the_shelf_accepts() {
    for name in [LISTS_SHELF, ledger::NAME, ledger::LOCK] {
        FileName::new(name).expect("the cache file's name is a file name");
    }
}

#[test]
fn reads_a_list_whose_file_survives_a_lost_ledger_as_downloaded() {
    let computer = Computer::new();
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert_eq!(refresher.status("cloudflare").records, Some(4));
    assert_eq!(refresher.handle.stop(), Ok(()));
    fs::remove_file(computer.shelf().join("ledger.tsv")).expect("the ledger is taken");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let again = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&again.changes, &again.handle, Lists::is_idle));
    let cloudflare = again.status("cloudflare");
    assert_eq!(cloudflare.records, Some(4));
    assert_eq!(cloudflare.age, Age::Unknown);
    assert_eq!(again.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn replaces_a_saved_list_it_cannot_read() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let broken = "origin-asn-20200101.mmdb";
    fs::write(computer.shelf().join(broken), b"not a database").expect("the broken file is kept");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "ledger 1\norigin-asn\t1700000000\t\t\t\t\t\t20200101\n",
    )
    .expect("the ledger is kept");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists.is_idle()
            && lists.statuses().iter().any(|status| {
                status.key == "origin-asn" && status.records.is_some() && status.error.is_none()
            })
    }));
    let names = shelf_files(&computer);
    let origin_file_count = names
        .iter()
        .filter(|name| {
            *name != broken
                && name.starts_with("origin-asn-")
                && Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("mmdb"))
        })
        .count();
    assert_eq!(origin_file_count, 1, "{names:?}");
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn says_when_the_lists_ledger_cannot_be_read_and_leaves_it_alone() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf().join("ledger.tsv"))
        .expect("a folder where the ledger belongs");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let problem = refresher.handle.read(|lists| lists.problem().cloned());
    let is_ledger = matches!(
        problem,
        Some(ListsProblem::Ledger(
            LedgerProblem::Read(_) | LedgerProblem::Unreadable(_)
        ))
    );
    assert!(is_ledger, "{problem:?}");
    assert!(computer.shelf().join("ledger.tsv").is_dir());
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn joins_every_problem_it_is_given() {
    let one = ListsProblem::Unwatched;
    assert_eq!(problem(&[]), None);
    assert_eq!(problem(slice::from_ref(&one)), Some(one.clone()));
    let many = problem(&[one.clone(), ListsProblem::Folder(FolderError::Unnamed)]);
    assert_eq!(
        many,
        Some(ListsProblem::Many(vec![
            one,
            ListsProblem::Folder(FolderError::Unnamed)
        ]))
    );
}

#[test]
fn keeps_a_lists_ledger_from_a_newer_sniffer() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let ledger = b"ledger 4\nmullvad\t1700000000\t\n";
    fs::write(computer.shelf().join("ledger.tsv"), ledger).expect("the ledger is kept");
    let refresher = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let problem = refresher.handle.read(|lists| lists.problem().cloned());
    let is_ledger = matches!(
        problem,
        Some(ListsProblem::Ledger(
            LedgerProblem::Read(_) | LedgerProblem::Unreadable(_)
        ))
    );
    assert!(is_ledger, "{problem:?}");
    assert_eq!(
        fs::read(computer.shelf().join("ledger.tsv")).expect("the ledger is kept"),
        ledger
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn retires_only_the_file_the_new_stamp_replaces() {
    let origin = CATALOGUE
        .iter()
        .find(|entry| entry.key == "origin-asn")
        .expect("a list");
    let index = origin
        .kind
        .parse(NETWORKS.to_vec())
        .expect("the list parses");
    let changed = Ok(Refreshed::Changed {
        index,
        validators: Validators::default(),
        stamp: Some(Stamp::Day("20261108".to_owned())),
    });
    assert_eq!(
        retiring(origin, Some(&Stamp::Day("20261107".to_owned())), &changed),
        FileName::new("origin-asn-20261107.mmdb")
    );
    assert_eq!(
        retiring(origin, Some(&Stamp::Day("20261108".to_owned())), &changed),
        None
    );
    assert_eq!(retiring(origin, None, &changed), None);
    assert_eq!(
        retiring(
            origin,
            Some(&Stamp::Day("20261107".to_owned())),
            &Ok(Refreshed::Unchanged)
        ),
        None
    );
    let failed: Result<Refreshed, Failure> = Err(Failure::Stopped);
    assert_eq!(
        retiring(origin, Some(&Stamp::Day("20261107".to_owned())), &failed),
        None
    );
}

#[test]
fn keeps_the_list_files_when_it_cannot_read_the_ledger() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let dated = "origin-asn-20200101.mmdb";
    fs::write(computer.shelf().join(dated), NETWORKS).expect("the dated list is kept");
    fs::create_dir(computer.shelf().join("ledger.tsv")).expect("the ledger cannot be read");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let refresher = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(shelf_files(&computer).contains(&dated.to_owned()));
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn a_start_sweeps_the_partial_files_a_killed_run_left() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let leftover = computer
        .shelf()
        .join("origin-asn-20200101.mmdb.4242-7.partial");
    fs::write(&leftover, b"half").expect("a leftover");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let refresher = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    assert!(
        !leftover.exists(),
        "the partial file is swept at the service start"
    );
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn sweeps_only_the_files_the_ledger_does_not_name() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    let kept = "origin-asn-20200101.mmdb";
    let stray = "origin-asn-20190101.mmdb";
    fs::write(computer.shelf().join(kept), NETWORKS).expect("the named list is kept");
    fs::write(computer.shelf().join(stray), NETWORKS).expect("the stray list is kept");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
    )
    .expect("the ledger is kept");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let refresher = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(
        &refresher.changes,
        &refresher.handle,
        Lists::is_idle
    ));
    let names = shelf_files(&computer);
    assert!(names.contains(&kept.to_owned()), "{names:?}");
    assert!(!names.contains(&stray.to_owned()), "{names:?}");
    assert!(names.contains(&"ledger.tsv".to_owned()), "{names:?}");
    assert!(names.contains(&"ledger.lock".to_owned()), "{names:?}");
    assert_eq!(refresher.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn a_second_sniffer_leaves_the_files_the_ledger_does_not_name() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "origin-asn\t1700000000\t\t\t\t\t\t20200101\n",
    )
    .expect("the ledger is kept");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    let first = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&first.changes, &first.handle, Lists::is_idle));
    let stray = "origin-asn-20190101.mmdb";
    fs::write(computer.shelf().join(stray), NETWORKS).expect("the stray list is kept");
    let second = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&second.changes, &second.handle, Lists::is_idle));
    assert!(shelf_files(&computer).contains(&stray.to_owned()));
    assert_eq!(second.handle.stop(), Ok(()));
    assert_eq!(first.handle.stop(), Ok(()));
    let third = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&third.changes, &third.handle, Lists::is_idle));
    assert!(!shelf_files(&computer).contains(&stray.to_owned()));
    assert_eq!(third.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn a_second_sniffer_downloads_a_list_once_not_at_each_start() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    fs::write(computer.shelf().join("cloudflare"), CLOUDFLARE).expect("an older list is kept");
    fs::write(computer.shelf().join("origin-asn-20200101.mmdb"), NETWORKS)
        .expect("an older database is kept");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "cloudflare\t1700000000\t\t\t\t\t\t\norigin-asn\t1700000000\t\t\t\t\t\t20200101\n",
    )
    .expect("the ledger is kept");
    let mut offline = computer.clone();
    offline.can_exchange = false;
    offline.reports = Some(Reach::Offline);
    let first = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&first.changes, &first.handle, Lists::is_idle));
    let second = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&second.changes, &second.handle, Lists::is_idle));
    assert_eq!(second.status("cloudflare").records, Some(4));
    assert_eq!(second.handle.stop(), Ok(()));
    let asked = computer.asked().len();
    let third = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&third.changes, &third.handle, Lists::is_idle));
    assert_eq!(third.status("cloudflare").records, Some(4));
    let newest = computer.asked()[asked..].to_vec();
    assert!(
        newest
            .iter()
            .all(|(address, _)| !address.contains("client/v4/ips")
                && !address.contains("origin-asn")),
        "downloaded again what the second Sniffer already downloaded: {newest:?}"
    );
    let names = shelf_files(&computer);
    assert_eq!(third.handle.stop(), Ok(()));
    assert_eq!(first.handle.stop(), Ok(()));
    let fourth = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&fourth.changes, &fourth.handle, Lists::is_idle));
    assert_eq!(
        shelf_files(&computer)
            .iter()
            .filter(|name| name.starts_with("origin-asn-"))
            .count(),
        names
            .iter()
            .filter(|name| name.starts_with("origin-asn-"))
            .count(),
        "the next launch removed the database the second Sniffer downloaded"
    );
    assert_eq!(fourth.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn takes_the_ledger_and_downloads_once_the_holder_closes() {
    let computer = Computer::new();
    fs::create_dir_all(computer.shelf()).expect("the shelf is made");
    fs::write(
        computer.shelf().join("ledger.tsv"),
        "cloudflare\t1700000000\t\t\t\t\t\t\n",
    )
    .expect("the ledger is kept");
    let offline = Computer {
        can_exchange: false,
        reports: Some(Reach::Offline),
        ..computer.clone()
    };
    let first = Refresher::start(&offline, unsubscribed(), None);
    assert!(settle(&first.changes, &first.handle, Lists::is_idle));
    let second = Refresher::start(&computer, unsubscribed(), None);
    assert!(settle(&second.changes, &second.handle, Lists::is_idle));
    let held = second.handle.read(|lists| lists.problem().cloned());
    assert!(
        matches!(held, Some(ListsProblem::Ledger(LedgerProblem::Held))),
        "{held:?}"
    );
    assert_eq!(first.handle.stop(), Ok(()));
    assert!(second.network.has_delivered(Reach::Internet));
    let has_downloaded = settle(&second.changes, &second.handle, |lists| {
        lists.problem().is_none()
            && lists
                .statuses()
                .iter()
                .any(|status| status.key == "cloudflare" && status.records == Some(4))
    });
    assert!(
        has_downloaded,
        "the second Sniffer still says {:?} and cloudflare holds {:?} after the first closed",
        second.handle.read(|lists| lists.problem().cloned()),
        second.status("cloudflare").records
    );
    assert!(
        computer
            .asked()
            .iter()
            .any(|(address, _)| address.contains("client/v4/ips")),
        "{:?}",
        computer.asked()
    );
    assert_eq!(second.handle.stop(), Ok(()));
    drop(fs::remove_dir_all(computer.root.path()));
}

#[test]
fn counts_the_built_in_tables_and_shows_no_error_while_no_file_is_served() {
    let now = UNIX_EPOCH + Duration::from_secs(1_000);
    let unserved: Vec<&str> = CATALOGUE
        .iter()
        .filter(|entry| !entry.is_served)
        .map(|entry| entry.key)
        .collect();
    assert_eq!(unserved, ["network-tables"]);
    let mut tables = Shelved::new(catalogue_entry("network-tables"));
    tables.record(Err(Failure::Empty), &Registry::built_in(), now);
    let mut cloudflare = Shelved::new(catalogue_entry("cloudflare"));
    cloudflare.record(Err(Failure::Empty), &Registry::built_in(), now);
    let statuses = Lists::holding(vec![tables, cloudflare]).statuses();
    assert_eq!(
        statuses[0].records,
        Some(NetworkTables::built_in().records())
    );
    assert_eq!(statuses[0].error, None);
    assert_eq!(statuses[0].age, Age::BuiltIn);
    assert_eq!(statuses[1].records, None);
    assert_eq!(statuses[1].error, Some(Failure::Empty));
}
