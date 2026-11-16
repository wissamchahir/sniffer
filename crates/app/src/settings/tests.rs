use std::net::IpAddr;
use std::path::Path;
use std::{fs, iter};

use sniffer_engine::VariantArray as _;
use sniffer_engine::capture::Observation;
use sniffer_engine::datagram::Datagram;
use sniffer_engine::lookups::ScriptedSystem;
use sniffer_engine::network::ScriptedNetwork;
use sniffer_engine::setting::Setting;
use sniffer_engine::storage::refuse_setting;
use sniffer_engine::test_support::{GOOGLE, Page, ServedPages};

use crate::command::tests::reference::assert_documented;
use crate::test_support::{self, Opening, Outcome, Scratch, TestCapture, run_creating, wi_fi};
use crate::{recording, wording};

const ALL_DEFAULT: &str = "Setting          Value      Default    Source   Does\n\
    capture.adapter  automatic  automatic  default  The adapter that status, watch and record capture on\n\
    capture.device   all        all        default  The device whose packets count, or every device\n\
    line.target      1.1.1.1    1.1.1.1    default  The address your line pings once a second while a capture runs\n\
    lookups.enabled  on         on         default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n";

const SET_USAGE: &str = "Usage: sniffer set NAME VALUE [--json]\n";

const GOOGLE_ADDRESS: IpAddr = IpAddr::V4(GOOGLE);

const REFERENCE_HEADINGS: [&str; 4] = ["Setting", "Takes", "Default", "Does"];

fn run(scratch: &Scratch, arguments: &[&str]) -> Outcome {
    let folders = scratch.folders();
    run_creating(
        arguments,
        move || {
            test_support::stepped()
                .with_folders(Ok(folders.clone()))
                .parts()
        },
        "",
        recording::create,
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
        "Setting          Value      Default    Source   Does\n\
         capture.adapter  automatic  automatic  default  The adapter that status, watch and record capture on\n\
         capture.device   all        all        default  The device whose packets count, or every device\n\
         line.target      9.9.9.9    1.1.1.1    you      The address your line pings once a second while a capture runs\n\
         lookups.enabled  on         on         default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n"
    );
    let listed = run(&scratch, &["settings", "--json"]);
    assert_eq!(
        (listed.code, listed.output.as_str(), listed.errors.as_str()),
        (
            0,
            "{\"settings\":[{\"name\":\"capture.adapter\",\"value\":\"automatic\",\"default\":\"automatic\",\"source\":\"default\"},{\"name\":\"capture.device\",\"value\":\"all\",\"default\":\"all\",\"source\":\"default\"},{\"name\":\"line.target\",\"value\":\"9.9.9.9\",\"default\":\"1.1.1.1\",\"source\":\"you\"},{\"name\":\"lookups.enabled\",\"value\":\"on\",\"default\":\"on\",\"source\":\"default\"}]}\n",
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
        "Setting          Value              Default    Source   Does\n\
         capture.adapter  {ABC}              automatic  you      The adapter that status, watch and record capture on\n\
         capture.device   A4:FC:77:01:02:03  all        you      The device whose packets count, or every device\n\
         line.target      1.1.1.1            1.1.1.1    default  The address your line pings once a second while a capture runs\n\
         lookups.enabled  off                on         you      Whether Sniffer asks RDAP and reverse DNS about a peer's address\n"
    );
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
            "line.targets isn't a setting. The settings are capture.adapter, capture.device, line.target, lookups.enabled.\n{SET_USAGE}"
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
                format!("sniffer set takes a setting's name and its value.\n{SET_USAGE}").as_str()
            )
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
        "Setting          Value              Default    Source   Does\n\
         capture.adapter  {ABC}              automatic  you      The adapter that status, watch and record capture on\n\
         capture.device   A4:FC:77:01:02:03  all        you      The device whose packets count, or every device\n\
         line.target      1.1.1.1            1.1.1.1    default  The address your line pings once a second while a capture runs\n\
         lookups.enabled  on                 on         default  Whether Sniffer asks RDAP and reverse DNS about a peer's address\n"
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
            test_support::stepped()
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
        recording::create,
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

fn reference() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/settings.md");
    fs::read_to_string(path).expect("the settings reference reads")
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_matches('|')
        .split('|')
        .map(|cell| cell.trim().trim_matches('`').to_owned())
        .collect()
}

fn documented(reference: &str) -> Vec<Vec<String>> {
    reference
        .lines()
        .filter(|line| line.starts_with('|') && !line.starts_with("| -"))
        .map(cells)
        .collect()
}

fn listed() -> Vec<Vec<String>> {
    let headings = REFERENCE_HEADINGS
        .iter()
        .map(|heading| (*heading).to_owned());
    let rows = Setting::VARIANTS.iter().map(|&setting| {
        vec![
            setting.name().to_owned(),
            wording::setting_takes(setting.kind()).to_owned(),
            setting.default_text(),
            wording::setting_does(setting).to_owned(),
        ]
    });
    iter::once(headings.collect()).chain(rows).collect()
}

#[test]
fn the_reference_lists_every_setting_as_the_engine_and_the_wording_hold_it() {
    assert_eq!(documented(&reference()), listed());
}

#[test]
fn the_reference_check_fails_on_a_renamed_setting() {
    let renamed = reference().replacen("`line.target`", "`line.targets`", 1);
    assert_ne!(documented(&renamed), listed());
}

#[test]
fn the_reference_check_fails_on_a_missing_setting_and_a_changed_default() {
    let missing = reference().replacen("`lookups.enabled`", "`lookups`", 1);
    assert_ne!(documented(&missing), listed());
    let changed = reference().replacen("`1.1.1.1`", "`8.8.8.8`", 1);
    assert_ne!(documented(&changed), listed());
}
