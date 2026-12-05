use std::net::IpAddr;

use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::lookups::ScriptedSystem;
use sniffer_engine::network::ScriptedNetwork;
use sniffer_engine::storage::refuse_setting;
use sniffer_engine::testing::{GOOGLE, Page, ServedPages};

use crate::command::tests::reference::assert_documented;
use crate::testing::{self, Opening, Outcome, Scratch, TestCapture, run_creating, wi_fi};

const ALL_DEFAULT: &str = "Setting                Value          Default        Source   Does\n\
         capture.adapter        automatic      automatic      default  The adapter that devices, status, watch, check and record use\n\
         capture.device         all            all            default  The device whose packets count, or every device\n\
         line.target            1.1.1.1        1.1.1.1        default  The address your line pings once a second while a capture runs\n\
         lookups.enabled        on             on             default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n\
         columns.city           off            off            default  Shows each peer's city, and downloads DB-IP's city file once\n\
         columns.region         off            off            default  Shows each peer's region, and downloads DB-IP's city file once\n\
         columns.zone           off            off            default  Shows each peer's time zone and local time, and downloads DB-IP's city file once\n\
         formats.clock          windows        windows        default  The clock times use, or the one Windows' Region settings use\n\
         formats.dates          windows-short  windows-short  default  How dates look, as a style or a Windows date pattern such as dddd d MMMM yyyy\n\
         formats.numbers        windows        windows        default  The thousands and decimal separators, or the ones Windows' Region settings use\n\
         formats.zone           local          local          default  Whether dates and times are in your time zone or in UTC\n\
         privacy.addresses      shown          shown          default  Covers every peer's address and hostname, for streaming or sharing a screenshot\n\
         privacy.own-addresses  shown          shown          default  Covers this PC's and the console's addresses too, while privacy.addresses is hidden\n";

const SET_USAGE: &str = "Usage: sniffer set NAME VALUE [--json]\n";

const GOOGLE_ADDRESS: IpAddr = IpAddr::V4(GOOGLE);

fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    let folders = scratch.folders();
    run_creating(
        arguments,
        move || {
            testing::TestEngine::default()
                .with_folders(Ok(folders.clone()))
                .parts()
        },
        "",
    )
}

#[test]
fn lists_every_setting_with_its_default_until_you_change_one() {
    let scratch = Scratch::new();
    let outcome = run(&scratch, &["settings"]);
    assert_eq!(
        (
            outcome.code,
            outcome.output.as_str(),
            outcome.errors.as_str()
        ),
        (0, ALL_DEFAULT, "")
    );
}

#[test]
fn sets_the_line_target_and_lists_it_as_yours() {
    let scratch = Scratch::new();
    let set = run(&scratch, &["set", "line.target", "9.9.9.9"]);
    assert_eq!(
        (set.code, set.output.as_str(), set.errors.as_str()),
        (0, "line.target is now 9.9.9.9.\n", "")
    );
    assert_eq!(
        run(&scratch, &["settings"]).output,
        "Setting                Value          Default        Source   Does\n\
         capture.adapter        automatic      automatic      default  The adapter that devices, status, watch, check and record use\n\
         capture.device         all            all            default  The device whose packets count, or every device\n\
         line.target            9.9.9.9        1.1.1.1        you      The address your line pings once a second while a capture runs\n\
         lookups.enabled        on             on             default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n\
         columns.city           off            off            default  Shows each peer's city, and downloads DB-IP's city file once\n\
         columns.region         off            off            default  Shows each peer's region, and downloads DB-IP's city file once\n\
         columns.zone           off            off            default  Shows each peer's time zone and local time, and downloads DB-IP's city file once\n\
         formats.clock          windows        windows        default  The clock times use, or the one Windows' Region settings use\n\
         formats.dates          windows-short  windows-short  default  How dates look, as a style or a Windows date pattern such as dddd d MMMM yyyy\n\
         formats.numbers        windows        windows        default  The thousands and decimal separators, or the ones Windows' Region settings use\n\
         formats.zone           local          local          default  Whether dates and times are in your time zone or in UTC\n\
         privacy.addresses      shown          shown          default  Covers every peer's address and hostname, for streaming or sharing a screenshot\n\
         privacy.own-addresses  shown          shown          default  Covers this PC's and the console's addresses too, while privacy.addresses is hidden\n"
    );
    let listed = run(&scratch, &["settings", "--json"]);
    assert_eq!(
        (listed.code, listed.output.as_str(), listed.errors.as_str()),
        (
            0,
            "{\"settings\":[{\"name\":\"capture.adapter\",\"value\":\"automatic\",\"default\":\"automatic\",\"source\":\"default\"},{\"name\":\"capture.device\",\"value\":\"all\",\"default\":\"all\",\"source\":\"default\"},{\"name\":\"line.target\",\"value\":\"9.9.9.9\",\"default\":\"1.1.1.1\",\"source\":\"you\"},{\"name\":\"lookups.enabled\",\"value\":\"on\",\"default\":\"on\",\"source\":\"default\"},{\"name\":\"columns.city\",\"value\":\"off\",\"default\":\"off\",\"source\":\"default\"},{\"name\":\"columns.region\",\"value\":\"off\",\"default\":\"off\",\"source\":\"default\"},{\"name\":\"columns.zone\",\"value\":\"off\",\"default\":\"off\",\"source\":\"default\"},{\"name\":\"formats.clock\",\"value\":\"windows\",\"default\":\"windows\",\"source\":\"default\"},{\"name\":\"formats.dates\",\"value\":\"windows-short\",\"default\":\"windows-short\",\"source\":\"default\"},{\"name\":\"formats.numbers\",\"value\":\"windows\",\"default\":\"windows\",\"source\":\"default\"},{\"name\":\"formats.zone\",\"value\":\"local\",\"default\":\"local\",\"source\":\"default\"},{\"name\":\"privacy.addresses\",\"value\":\"shown\",\"default\":\"shown\",\"source\":\"default\"},{\"name\":\"privacy.own-addresses\",\"value\":\"shown\",\"default\":\"shown\",\"source\":\"default\"}]}\n",
            ""
        )
    );
    assert_documented("settings", &listed.output);
    let back = run(&scratch, &["set", "line.target", "1.1.1.1", "--json"]);
    assert_eq!(
        back.output,
        "{\"name\":\"line.target\",\"value\":\"1.1.1.1\"}\n"
    );
    assert_documented("set", &back.output);
    assert_eq!(run(&scratch, &["settings"]).output, ALL_DEFAULT);
}

#[test]
fn says_a_setting_s_value_in_its_own_form() {
    let scratch = Scratch::new();
    let device = run(&scratch, &["set", "capture.device", "a4-fc-77-01-02-03"]);
    assert_eq!(device.output, "capture.device is now A4:FC:77:01:02:03.\n");
    let adapter = run(&scratch, &["set", "capture.adapter", "{ABC}"]);
    assert_eq!(adapter.output, "capture.adapter is now {ABC}.\n");
    let lookups = run(&scratch, &["set", "lookups.enabled", "OFF"]);
    assert_eq!(lookups.output, "lookups.enabled is now off.\n");
    assert_eq!(
        run(&scratch, &["settings"]).output,
        "Setting                Value              Default        Source   Does\n\
         capture.adapter        {ABC}              automatic      you      The adapter that devices, status, watch, check and record use\n\
         capture.device         A4:FC:77:01:02:03  all            you      The device whose packets count, or every device\n\
         line.target            1.1.1.1            1.1.1.1        default  The address your line pings once a second while a capture runs\n\
         lookups.enabled        off                on             you      Whether Sniffer asks RDAP and reverse DNS about a peer's address\n\
         columns.city           off                off            default  Shows each peer's city, and downloads DB-IP's city file once\n\
         columns.region         off                off            default  Shows each peer's region, and downloads DB-IP's city file once\n\
         columns.zone           off                off            default  Shows each peer's time zone and local time, and downloads DB-IP's city file once\n\
         formats.clock          windows            windows        default  The clock times use, or the one Windows' Region settings use\n\
         formats.dates          windows-short      windows-short  default  How dates look, as a style or a Windows date pattern such as dddd d MMMM yyyy\n\
         formats.numbers        windows            windows        default  The thousands and decimal separators, or the ones Windows' Region settings use\n\
         formats.zone           local              local          default  Whether dates and times are in your time zone or in UTC\n\
         privacy.addresses      shown              shown          default  Covers every peer's address and hostname, for streaming or sharing a screenshot\n\
         privacy.own-addresses  shown              shown          default  Covers this PC's and the console's addresses too, while privacy.addresses is hidden\n"
    );
}

#[test]
fn sets_each_format_by_its_word_or_a_date_pattern_and_refuses_anything_else() {
    let scratch = Scratch::new();
    let changes = [
        (
            ["set", "formats.clock", "24-HOUR"],
            "formats.clock is now 24-hour.\n",
        ),
        (
            ["set", "formats.dates", " dddd d 'de' MMMM yyyy "],
            "formats.dates is now dddd d 'de' MMMM yyyy.\n",
        ),
        (
            ["set", "formats.numbers", "point-comma"],
            "formats.numbers is now point-comma.\n",
        ),
        (["set", "formats.zone", "UTC"], "formats.zone is now utc.\n"),
        (
            ["set", "privacy.addresses", "Hidden"],
            "privacy.addresses is now hidden.\n",
        ),
        (
            ["set", "privacy.own-addresses", "hidden"],
            "privacy.own-addresses is now hidden.\n",
        ),
    ];
    for (arguments, sentence) in changes {
        let outcome = run(&scratch, &arguments);
        assert_eq!(
            (
                outcome.code,
                outcome.output.as_str(),
                outcome.errors.as_str()
            ),
            (0, sentence, "")
        );
    }
    let listed = run(&scratch, &["settings"]).output;
    let formats: Vec<Vec<&str>> = listed
        .lines()
        .filter(|line| line.starts_with("formats.") || line.starts_with("privacy."))
        .map(|line| {
            line.split("  ")
                .map(str::trim)
                .filter(|cell| !cell.is_empty())
                .take(4)
                .collect()
        })
        .collect();
    assert_eq!(
        formats,
        [
            ["formats.clock", "24-hour", "windows", "you"],
            [
                "formats.dates",
                "dddd d 'de' MMMM yyyy",
                "windows-short",
                "you"
            ],
            ["formats.numbers", "point-comma", "windows", "you"],
            ["formats.zone", "utc", "local", "you"],
            ["privacy.addresses", "hidden", "shown", "you"],
            ["privacy.own-addresses", "hidden", "shown", "you"],
        ]
    );
    let refusals = [
        (
            ["set", "formats.clock", "13-hour"],
            "formats.clock takes windows, 12-hour or 24-hour, not 13-hour.\n",
        ),
        (
            ["set", "formats.dates", "HH:mm"],
            "formats.dates takes windows-short, windows-long, year-month-day, day-month-year, month-day-year, day-month-name, month-name-day, weekday, or a Windows date pattern, not HH:mm.\n",
        ),
        (
            ["set", "formats.numbers", "dots"],
            "formats.numbers takes windows, comma-point, point-comma, space-comma, apostrophe-point or plain, not dots.\n",
        ),
        (
            ["set", "formats.zone", "gmt"],
            "formats.zone takes local or utc, not gmt.\n",
        ),
        (
            ["set", "privacy.addresses", "covered"],
            "privacy.addresses takes shown or hidden, not covered.\n",
        ),
    ];
    for (arguments, sentence) in refusals {
        let refused = run(&scratch, &arguments);
        assert_eq!(
            (refused.code, refused.errors.as_str()),
            (2, format!("{sentence}{SET_USAGE}").as_str())
        );
    }
}

#[test]
fn refuses_a_value_of_the_wrong_kind_with_what_the_setting_takes_and_changes_nothing() {
    let scratch = Scratch::new();
    let refusals = [
        (
            ["set", "line.target", "quad9"],
            "line.target takes an IPv4 or IPv6 address, not quad9.\n",
        ),
        (
            ["set", "lookups.enabled", "yes"],
            "lookups.enabled takes on or off, not yes.\n",
        ),
        (
            ["set", "capture.device", "laptop"],
            "capture.device takes a hardware address, or all, not laptop.\n",
        ),
        (
            ["set", "capture.adapter", " "],
            "capture.adapter takes an ID from sniffer adapters, or automatic, not  .\n",
        ),
    ];
    for (arguments, sentence) in refusals {
        let refused = run(&scratch, &arguments);
        assert_eq!(
            (
                refused.code,
                refused.output.as_str(),
                refused.errors.as_str()
            ),
            (2, "", format!("{sentence}{SET_USAGE}").as_str())
        );
    }
    assert_eq!(run(&scratch, &["settings"]).output, ALL_DEFAULT);
}

#[test]
fn refuses_a_setting_it_does_not_have_and_a_wrong_number_of_arguments() {
    let scratch = Scratch::new();
    let unknown = run(&scratch, &["set", "line.targets", "9.9.9.9"]);
    assert_eq!((unknown.code, unknown.output.as_str()), (2, ""));
    assert_eq!(
        unknown.errors,
        format!(
            "line.targets isn't a setting. The settings are capture.adapter, capture.device, line.target, lookups.enabled, columns.city, columns.region, columns.zone, formats.clock, formats.dates, formats.numbers, formats.zone, privacy.addresses, privacy.own-addresses.\n{SET_USAGE}"
        )
    );
    for arguments in [
        &["set"][..],
        &["set", "line.target"],
        &["set", "a", "b", "c"],
    ] {
        let refused = run(&scratch, arguments);
        assert_eq!(
            (refused.code, refused.errors.as_str()),
            (
                2,
                format!("set takes a setting's name and its value.\n{SET_USAGE}").as_str()
            ),
            "{arguments:?}"
        );
    }
    let listing = run(&scratch, &["settings", "--all"]);
    assert_eq!(listing.code, 2);
    assert_eq!(run(&scratch, &["settings"]).output, ALL_DEFAULT);
}

#[test]
fn choose_remembers_the_first_two_settings_as_yours() {
    let scratch = Scratch::new();
    assert_eq!(run(&scratch, &["choose", "--adapter", "{ABC}"]).code, 0);
    assert_eq!(
        run(&scratch, &["choose", "--device", "A4:FC:77:01:02:03"]).code,
        0
    );
    assert_eq!(
        run(&scratch, &["settings"]).output,
        "Setting                Value              Default        Source   Does\n\
         capture.adapter        {ABC}              automatic      you      The adapter that devices, status, watch, check and record use\n\
         capture.device         A4:FC:77:01:02:03  all            you      The device whose packets count, or every device\n\
         line.target            1.1.1.1            1.1.1.1        default  The address your line pings once a second while a capture runs\n\
         lookups.enabled        on                 on             default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n\
         columns.city           off                off            default  Shows each peer's city, and downloads DB-IP's city file once\n\
         columns.region         off                off            default  Shows each peer's region, and downloads DB-IP's city file once\n\
         columns.zone           off                off            default  Shows each peer's time zone and local time, and downloads DB-IP's city file once\n\
         formats.clock          windows            windows        default  The clock times use, or the one Windows' Region settings use\n\
         formats.dates          windows-short      windows-short  default  How dates look, as a style or a Windows date pattern such as dddd d MMMM yyyy\n\
         formats.numbers        windows            windows        default  The thousands and decimal separators, or the ones Windows' Region settings use\n\
         formats.zone           local              local          default  Whether dates and times are in your time zone or in UTC\n\
         privacy.addresses      shown              shown          default  Covers every peer's address and hostname, for streaming or sharing a screenshot\n\
         privacy.own-addresses  shown              shown          default  Covers this PC's and the console's addresses too, while privacy.addresses is hidden\n"
    );
}

#[test]
fn a_choice_set_that_cannot_save_every_choice_saves_none() {
    let scratch = Scratch::new();
    assert_eq!(refuse_setting(&scratch.folders(), "device"), Ok(()));
    let refused = run(
        &scratch,
        &[
            "choose",
            "--adapter",
            "{ABC}",
            "--device",
            "A4:FC:77:01:02:03",
        ],
    );
    assert_eq!(
        (
            refused.code,
            refused.output.as_str(),
            refused.errors.as_str()
        ),
        (
            1,
            "",
            "Sniffer couldn't use its storage: the disk said no\n"
        )
    );
    assert_eq!(run(&scratch, &["settings"]).output, ALL_DEFAULT);
}

fn registry_pages() -> ServedPages {
    let pages = ServedPages::default();
    pages.failing_missing("no such page in the fake");
    pages.serve(
        "https://data.iana.org/rdap/ipv4.json",
        Page::answering(
            200,
            br#"{"services":[[["8.0.0.0/8"],["https:\/\/rdap.arin.net\/registry\/"]]]}"#,
        ),
    );
    pages.serve(
        "https://rdap.arin.net/registry/ip/8.8.8.8",
        Page::answering(
            200,
            br#"{"startAddress":"8.8.8.0","endAddress":"8.8.8.255"}"#,
        ),
    );
    pages
}

fn run_with_a_peer(
    scratch: &Scratch,
    arguments: &[&str],
    lookups: &ScriptedSystem,
    pages: &ServedPages,
) -> Outcome {
    let folders = scratch.folders();
    let cloned_lookups = lookups.clone();
    let cloned_pages = pages.clone();
    run_creating(
        arguments,
        move || {
            testing::TestEngine::default()
                .with_folders(Ok(folders.clone()))
                .watching(ScriptedNetwork::serving(cloned_pages.clone()))
                .resolving(cloned_lookups.clone())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![Observation::Datagram(Datagram::sample(
                        GOOGLE_ADDRESS,
                    ))]),
                ))
                .parts()
        },
        "",
    )
}

#[test]
fn sends_no_lookup_request_in_a_capture_or_a_details_command_while_lookups_are_off() {
    let scratch = Scratch::new();
    let lookups_while_on = ScriptedSystem::default()
        .pointing(GOOGLE_ADDRESS, &["dns.google"])
        .addressing("dns.google", &[GOOGLE_ADDRESS]);
    let pages_while_on = registry_pages();
    let on = run_with_a_peer(
        &scratch,
        &["details", "8.8.8.8"],
        &lookups_while_on,
        &pages_while_on,
    );
    assert_eq!(on.code, 0, "{}", on.errors);
    assert_eq!(
        lookups_while_on.asked(),
        ["8.8.8.8.in-addr.arpa", "dns.google"]
    );
    assert!(
        pages_while_on
            .asked()
            .iter()
            .any(|(address, _)| address == "https://rdap.arin.net/registry/ip/8.8.8.8")
    );
    let off = Scratch::new();
    assert_eq!(run(&off, &["set", "lookups.enabled", "off"]).code, 0);
    let (offline_lookups, offline_pages) = (
        ScriptedSystem::default()
            .pointing(GOOGLE_ADDRESS, &["dns.google"])
            .addressing("dns.google", &[GOOGLE_ADDRESS]),
        registry_pages(),
    );
    let watched = run_with_a_peer(
        &off,
        &["watch", "--for", "1"],
        &offline_lookups,
        &offline_pages,
    );
    assert_eq!(watched.code, 0, "{}", watched.errors);
    let details = run_with_a_peer(
        &off,
        &["details", "8.8.8.8"],
        &offline_lookups,
        &offline_pages,
    );
    assert_eq!(details.code, 1);
    assert!(
        details
            .output
            .contains("Lookups are off, and sniffer set lookups.enabled on turns them on"),
        "{}",
        details.output
    );
    assert_eq!(offline_lookups.asked(), Vec::<String>::new());
    assert!(
        offline_pages
            .asked()
            .iter()
            .all(|(address, _)| !address.contains("rdap"))
    );
}
