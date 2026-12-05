mod alone;
mod stopping;

use crate::storage::database::{Database, DatabaseFailure};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Cursor, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{
    AddressList, Attention, Command, Contents, Counts, Edit, EditError, Event, ExportFailure, File,
    FileFailure, ImportFailure, ImportMode, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE,
    LastSave, ListColor, ListName, Mark, NonEmptyText, NotebookFile, Problem, ProblemFailure,
    SavedList, SettingValue, StorageReply, StorageService, Stored, TextKind, ask, refuse_rule,
};
use crate::VariantArray as _;
use crate::adapter::{AdapterId, Choice};
use crate::block::Subnet;
use crate::capturing::{CaptureState, Closing, Feed};
use crate::datagram::{Datagram, Direction};
use crate::folders::{FolderError, Folders};
use crate::formats::{Addresses, Clock, DateZone, Dates, FormatChoices, Numbers};
use crate::hiding::{HideError, Outcome, Protocol, Rule, RuleId, Target};
use crate::lists::Observed;
use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
use crate::location::{AsNumber, Country};
use crate::message::Message;
use crate::peers::PEER_LIMIT;
use crate::service::{Changes, Sink, start};
use crate::session::Stay;
use crate::setting::{Setting, WindowWord};
use crate::sniffer::{Need, Readiness, Sniffer, StopError, StorageOnly, Why};
use crate::storage::history;
use crate::storage::history::tests::datagram_at;
#[cfg(unix)]
use crate::storage::service::open_file;
use crate::testing::{self, FRIEND, ManualClock, TestCapture, TestEngine, approved};
use crate::testing::{PATIENCE, has_started, settle, until};
use crate::testing::{Scratch, ScriptedPinger};

const KILLED_FOLDER: &str = "SNIFFER_KILLED_FOLDER";

const SQLITE_DEFAULT_PAGE_SIZE: usize = 4096;

pub(crate) fn refuse_joins(folders: &Folders) {
    let database = File::History.open(folders.local()).expect("history opens");
    database
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON joins BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a trigger that refuses");
}

fn sniffer(folders: Result<Folders, FolderError>, computer: TestCapture) -> Sniffer {
    sniffer_on(folders, computer, &ManualClock::default())
}

fn sniffer_on(
    folders: Result<Folders, FolderError>,
    computer: TestCapture,
    clock: &ManualClock,
) -> Sniffer {
    TestEngine::default()
        .capturing(computer)
        .with_folders(folders)
        .on(clock)
        .build()
        .expect("the services start")
}

fn label(text: &str) -> Edit {
    Edit::Label {
        peer: FRIEND.into(),
        text: NonEmptyText::parse(text),
    }
}

fn rule_targets() -> [Target; 5] {
    [
        Target::Address(FRIEND.into()),
        Target::Block(Subnet::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
        Target::Network(AsNumber(13_335)),
        Target::Organization("Example Mobile".to_owned()),
        Target::Type(IpType::GameServer),
    ]
}

fn saved_rules(sniffer: &Sniffer) -> [RuleId; 5] {
    rule_targets().map(|target| {
        match ask(sniffer.storage_handle(), |reply| {
            Command::Hide(approved(target), reply)
        })
        .as_deref()
        {
            Ok([Outcome::Added(id)]) => *id,
            saved => panic!("one rule is added, not {saved:?}"),
        }
    })
}

fn kept(stored: &Stored) -> Vec<(RuleId, Target, bool)> {
    stored
        .rules
        .rules()
        .iter()
        .map(|rule| (rule.id, rule.target.clone(), rule.is_on))
        .collect()
}

#[test]
fn a_failed_save_keeps_the_time_of_the_last_good_one() {
    let first = UNIX_EPOCH + Duration::from_secs(10);
    let later = UNIX_EPOCH + Duration::from_secs(20);
    let saved = LastSave::Never.after(true, first);
    assert_eq!(saved, LastSave::At(first));
    assert_eq!(saved.after(false, later), LastSave::At(first));
    assert_eq!(saved.after(true, later), LastSave::At(later));
    assert_eq!(LastSave::Never.after(false, later), LastSave::Never);
    assert!(!LastSave::Never.is_saved());
}

#[test]
fn reads_each_setting_as_it_prints_once_it_is_saved() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens");
    for setting in Setting::VARIANTS {
        assert_eq!(
            storage.setting(*setting),
            setting.default_text(),
            "{setting:?}"
        );
    }
    let edits = [
        (Setting::CaptureAdapter, "{ABC}"),
        (Setting::CaptureDevice, "a4-fc-77-01-02-03"),
        (Setting::LineTarget, "9.9.9.9"),
        (Setting::LookupsEnabled, "off"),
        (Setting::CityColumn, "on"),
        (Setting::ZoneColumn, "on"),
        (Setting::Clock, "24-hour"),
        (Setting::Dates, "d MMM yyyy"),
        (Setting::Numbers, "space-comma"),
        (Setting::DateZone, "utc"),
        (Setting::Addresses, "Hidden"),
        (Setting::OwnAddresses, "hidden"),
    ];
    for (setting, text) in edits {
        let edit = setting.edit(text).expect("a value of the right kind");
        assert_eq!(storage.edit(edit), Ok(()));
    }
    let saved: Vec<String> = Setting::VARIANTS
        .iter()
        .map(|setting| storage.setting(*setting))
        .collect();
    assert_eq!(
        saved,
        [
            "{ABC}",
            "A4:FC:77:01:02:03",
            "9.9.9.9",
            "off",
            "on",
            "off",
            "on",
            "24-hour",
            "d MMM yyyy",
            "space-comma",
            "utc",
            "hidden",
            "hidden"
        ]
    );
    assert_eq!(storage.stop(), Ok(()));
    let reopened = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens again");
    assert_eq!(reopened.setting(Setting::CityColumn), "on");
    assert_eq!(reopened.setting(Setting::RegionColumn), "off");
    assert_eq!(reopened.setting(Setting::ZoneColumn), "on");
    assert_eq!(
        reopened.format_choices(),
        FormatChoices {
            clock: Clock::TwentyFourHour,
            dates: Dates::parse("d MMM yyyy").expect("a pattern"),
            numbers: Numbers::SpaceComma,
            zone: DateZone::Utc,
            addresses: Addresses::Hidden,
            own_addresses: Addresses::Hidden,
        }
    );
    assert_eq!(reopened.stop(), Ok(()));
}

#[test]
fn takes_hide_addresses_from_the_window_until_the_shared_setting_is_saved() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens");
    let word = |text: &str| WindowWord::parse(text).expect("a window word");
    assert_eq!(
        storage.edit(Edit::Set(vec![
            SettingValue::Window {
                name: word("addresses"),
                value: word("hidden"),
            },
            SettingValue::Window {
                name: word("own-addresses"),
                value: word("hidden"),
            },
        ])),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let reopened = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens again");
    let choices = reopened.format_choices();
    assert_eq!(
        (choices.addresses, choices.own_addresses),
        (Addresses::Hidden, Addresses::Hidden)
    );
    let edit = Setting::Addresses
        .edit("shown")
        .expect("a value of the right kind");
    assert_eq!(reopened.edit(edit), Ok(()));
    assert_eq!(reopened.stop(), Ok(()));
    let last = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens a third time");
    let kept = last.format_choices();
    assert_eq!(
        (kept.addresses, kept.own_addresses),
        (Addresses::Shown, Addresses::Hidden)
    );
    assert_eq!(kept.own(), Addresses::Shown);
    assert_eq!(last.stop(), Ok(()));
}

#[test]
fn a_saved_line_target_is_used_by_the_next_sniffer() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage opens");
    let target = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    assert_eq!(
        storage.edit(Edit::from(SettingValue::LineTarget(target))),
        Ok(())
    );
    assert_eq!(storage.stop(), Ok(()));
    let pinger = ScriptedPinger::default();
    let sniffer = TestEngine::default()
        .capturing(TestCapture::opened())
        .with_folders(Ok(folders))
        .pinging(pinger.clone())
        .build()
        .expect("the services start");
    assert_eq!(sniffer.line_target(), target);
    assert!(has_started(&sniffer));
    assert!(until(&sniffer, || { !pinger.asked().is_empty() }));
    assert_eq!(
        pinger
            .asked()
            .iter()
            .map(|asked| asked.target)
            .collect::<Vec<_>>(),
        [target]
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn hide_rules_saved_in_the_notebook_hide_the_same_peers_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let targets = rule_targets();
    let ids = saved_rules(&first);
    assert_eq!(
        ask(first.storage_handle(), |reply| Command::Hide(
            approved(Target::Network(AsNumber(13_335))),
            reply
        )),
        Ok(vec![Outcome::AlreadyOn(ids[2])])
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::TurnRuleOff(RuleId(99), reply)
        }),
        Err(Problem::Edit(EditError::NoSuchRule))
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::TurnRuleOff(ids[1], reply)
        }),
        Ok(())
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::RemoveRule(ids[0], reply)
        }),
        Ok(())
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::RemoveRule(ids[0], reply)
        }),
        Err(Problem::Edit(EditError::NoSuchRule))
    );
    let before = first.storage_handle().read(kept);
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(second.storage_handle().read(kept), before);
    assert_eq!(
        before,
        [
            (ids[1], targets[1].clone(), false),
            (ids[2], targets[2].clone(), true),
            (ids[3], targets[3].clone(), true),
            (ids[4], targets[4].clone(), true),
        ]
    );
    assert_eq!(second.stop(), Ok(()));
}

#[test]
fn a_removed_rule_number_is_never_reused() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        saved_rules(&first),
        [RuleId(1), RuleId(2), RuleId(3), RuleId(4), RuleId(5),]
    );
    let added = RuleId(6);
    assert_eq!(
        first.hide(
            vec![Target::Address(Ipv4Addr::new(203, 0, 113, 8).into())],
            &[]
        ),
        Ok(vec![Outcome::Added(added)])
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::RemoveRule(added, reply)
        }),
        Ok(())
    );
    assert_eq!(
        first.hide(
            vec![Target::Address(Ipv4Addr::new(203, 0, 113, 9).into())],
            &[]
        ),
        Ok(vec![Outcome::Added(RuleId(7))])
    );
    assert_eq!(first.stop(), Ok(()));
}

#[test]
fn hiding_keeps_a_rule_already_on_turns_on_one_off_and_adds_the_rest() {
    const QUIET: Duration = Duration::from_millis(300);
    let scratch = Scratch::new();
    let sniffer = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let friend = || Target::Address(FRIEND.into());
    let hosting = || Target::Type(IpType::Hosting);
    assert_eq!(
        sniffer.hide(vec![friend()], &[]),
        Ok(vec![Outcome::Added(RuleId(1))])
    );
    assert_eq!(
        ask(sniffer.storage_handle(), |reply| {
            Command::TurnRuleOff(RuleId(1), reply)
        }),
        Ok(())
    );
    assert_eq!(
        sniffer.hide(vec![hosting(), friend()], &[]),
        Ok(vec![
            Outcome::Added(RuleId(2)),
            Outcome::TurnedOn(RuleId(1))
        ])
    );
    let rules = sniffer.rules().expect("the rules");
    assert_eq!(
        rules,
        [
            Rule {
                id: RuleId(1),
                target: friend(),
                is_on: true,
            },
            Rule {
                id: RuleId(2),
                target: hosting(),
                is_on: true,
            },
        ]
    );
    loop {
        let started = Instant::now();
        sniffer.wait(QUIET);
        if started.elapsed() >= QUIET {
            break;
        }
    }
    assert_eq!(
        sniffer.hide(vec![friend(), hosting()], &[]),
        Ok(vec![
            Outcome::AlreadyOn(RuleId(1)),
            Outcome::AlreadyOn(RuleId(2))
        ])
    );
    let started = Instant::now();
    sniffer.wait(QUIET);
    assert!(
        started.elapsed() >= QUIET,
        "a rule already on was written again"
    );
    assert_eq!(sniffer.rules(), Ok(rules));
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn a_hide_that_fails_partway_changes_no_rule() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let friend = || Target::Address(FRIEND.into());
    let hosting = || Target::Type(IpType::Hosting);
    let refused = || Target::Address(Ipv4Addr::new(203, 0, 113, 9).into());
    assert_eq!(
        first.hide(vec![friend()], &[]),
        Ok(vec![Outcome::Added(RuleId(1))])
    );
    assert_eq!(
        ask(first.storage_handle(), |reply| {
            Command::TurnRuleOff(RuleId(1), reply)
        }),
        Ok(())
    );
    let before = first.rules().expect("the rules");
    assert_eq!(first.stop(), Ok(()));
    assert_eq!(refuse_rule(&scratch.folders(), "203.0.113.9"), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        second.hide(vec![friend(), hosting(), refused()], &[]),
        Err(HideError::Unsaved(Problem::Edit(EditError::DuplicateRule)))
    );
    assert_eq!(second.rules().as_ref(), Ok(&before));
    assert_eq!(second.stop(), Ok(()));
    let third = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(third.rules(), Ok(before));
    assert_eq!(third.stop(), Ok(()));
}

#[test]
fn saved_country_and_port_rules_hide_their_peers_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let country = Target::Country(Country {
        code: "FI".to_owned(),
    });
    let port = Target::Port {
        port: 3074,
        protocol: Some(Protocol::Udp),
    };
    assert_eq!(
        first.hide(vec![country.clone(), port.clone()], &[]),
        Ok(vec![Outcome::Added(RuleId(1)), Outcome::Added(RuleId(2))])
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        second.storage_handle().read(kept),
        [(RuleId(1), country, true), (RuleId(2), port, true)]
    );
    let peer = |address: Ipv4Addr, country_code: Option<&str>, ports: Vec<u16>| Observed {
        address: address.into(),
        network: None,
        organization: None,
        country: country_code.map(str::to_owned),
        ports,
        classification: Classification::Known(Typing {
            ip_type: IpType::Isp,
            matched: Matched::Hostname,
            is_stale: false,
        }),
        classification_source: None,
    };
    let hidden_by = |sniffer: &Sniffer| {
        sniffer.storage_handle().read(|stored| {
            stored
                .rules
                .sort([
                    peer(Ipv4Addr::new(192, 0, 2, 1), Some("FI"), vec![50_000]),
                    peer(Ipv4Addr::new(192, 0, 2, 2), Some("SE"), vec![50_000, 3074]),
                    peer(Ipv4Addr::new(192, 0, 2, 3), Some("SE"), vec![50_000]),
                ])
                .hidden
                .iter()
                .map(|(listed_peer, rule)| (listed_peer.address, rule.id))
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(
        hidden_by(&second),
        [
            (Ipv4Addr::new(192, 0, 2, 1).into(), RuleId(1)),
            (Ipv4Addr::new(192, 0, 2, 2).into(), RuleId(2)),
        ]
    );
    assert_eq!(
        ask(second.storage_handle(), |reply| {
            Command::RemoveRule(RuleId(1), reply)
        }),
        Ok(())
    );
    assert_eq!(second.stop(), Ok(()));
    let third = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        hidden_by(&third),
        [(Ipv4Addr::new(192, 0, 2, 2).into(), RuleId(2))]
    );
    assert_eq!(third.stop(), Ok(()));
}

#[test]
fn a_saved_organization_rule_hides_the_peer_it_names() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let targets = rule_targets();
    saved_rules(&first);
    let peer = |address: Ipv4Addr, organization: Option<&str>| Observed {
        address: address.into(),
        network: None,
        organization: organization.map(str::to_owned),
        country: None,
        ports: Vec::new(),
        classification: Classification::Known(Typing {
            ip_type: IpType::Mobile,
            matched: Matched::Hostname,
            is_stale: false,
        }),
        classification_source: None,
    };
    let (shown, hidden) = first.storage_handle().read(|stored| {
        let sorted = stored.rules.sort([
            peer(Ipv4Addr::new(192, 0, 2, 1), None),
            peer(Ipv4Addr::new(81, 2, 69, 160), Some("Example Mobile")),
        ]);
        (
            sorted
                .shown
                .iter()
                .map(|observed| observed.address)
                .collect::<Vec<_>>(),
            sorted
                .hidden
                .iter()
                .map(|(observed, rule)| (observed.address, rule.target.clone()))
                .collect::<Vec<_>>(),
        )
    });
    assert_eq!(shown, [IpAddr::from(Ipv4Addr::new(192, 0, 2, 1))]);
    assert_eq!(
        hidden,
        [(Ipv4Addr::new(81, 2, 69, 160).into(), targets[3].clone())]
    );
    assert_eq!(first.stop(), Ok(()));
}

#[test]
fn a_rule_saved_after_its_storage_stopped_says_its_storage_stopped() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let commands = first.storage_handle().commands();
    let (reply, answer) = StorageReply::channel();
    assert_eq!(first.stop(), Ok(()));
    commands.has_sent(Command::Hide(
        approved(Target::Address(FRIEND.into())),
        reply,
    ));
    assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
}

#[test]
fn a_saved_label_is_published_before_the_reply_and_kept_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let (published, heard) = mpsc::channel();
    let view = first.storage_handle().view();
    let reply = StorageReply::to(Sink::new(move |_answer| {
        published
            .send(view.read(|stored| stored.label(FRIEND.into()).map(str::to_owned)))
            .is_ok()
    }));
    assert!(
        first
            .storage_handle()
            .has_sent(Command::Edit(label("Friend"), reply))
    );
    let at_reply = heard.recv_timeout(PATIENCE).expect("the reply arrives");
    assert_eq!(at_reply, Some("Friend".to_owned()));
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let kept = second
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[test]
fn the_storage_service_refuses_to_take_a_peer_off_a_list_it_is_not_on() {
    let scratch = Scratch::new();
    let opened = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let refused = ask(opened.storage_handle(), |edit_reply| {
        Command::Edit(
            Edit::RemoveFromList {
                list: ListName::parse("Never").expect("a list name"),
                peers: BTreeSet::from([FRIEND.into()]),
            },
            edit_reply,
        )
    });
    assert_eq!(refused, Err(Problem::Edit(EditError::NotOnList)));
    assert_eq!(opened.stop(), Ok(()));
}

fn list(name: &str) -> ListName {
    ListName::parse(name).expect("a list name")
}

fn list_names(sniffer: &Sniffer) -> Vec<String> {
    sniffer
        .saved_lists()
        .expect("the lists read")
        .into_iter()
        .map(|saved| saved.name.text().to_owned())
        .collect()
}

#[test]
fn makes_and_moves_lists_that_keep_their_order_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    for edit in [
        Edit::AddToList {
            list: list("Friends"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::MakeList(list("Crew")),
        Edit::MakeList(list("Avoid")),
    ] {
        assert_eq!(first.edit(edit).wait(), Ok(()));
    }
    assert_eq!(list_names(&first), ["Friends", "Crew", "Avoid"]);
    assert_eq!(
        first
            .edit(Edit::MoveList {
                list: list("Avoid"),
                to: 0
            })
            .wait(),
        Ok(())
    );
    assert_eq!(list_names(&first), ["Avoid", "Friends", "Crew"]);
    assert_eq!(
        first
            .edit(Edit::MoveList {
                list: list("Friends"),
                to: 9
            })
            .wait(),
        Ok(())
    );
    assert_eq!(list_names(&first), ["Avoid", "Crew", "Friends"]);
    assert_eq!(
        first.edit(Edit::MakeList(list("Crew"))).wait(),
        Err(Problem::Edit(EditError::ListExists))
    );
    assert_eq!(
        first
            .edit(Edit::MoveList {
                list: list("Ghost"),
                to: 0
            })
            .wait(),
        Err(Problem::Edit(EditError::NoSuchList))
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(list_names(&second), ["Avoid", "Crew", "Friends"]);
    assert_eq!(
        second
            .notebook_file()
            .expect("the notebook reads")
            .lists
            .get(&FRIEND.into()),
        Some(&BTreeSet::from(["Friends".to_owned()]))
    );
}

fn list_colors(sniffer: &Sniffer) -> Vec<ListColor> {
    sniffer
        .saved_lists()
        .expect("the lists read")
        .into_iter()
        .map(|saved| saved.color)
        .collect()
}

#[test]
fn gives_each_new_list_the_next_color_and_keeps_a_chosen_one_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    for edit in [
        Edit::MakeList(list("Friends")),
        Edit::AddToList {
            list: list("Crew"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::MakeList(list("Avoid")),
    ] {
        assert_eq!(first.edit(edit).wait(), Ok(()));
    }
    assert_eq!(
        list_colors(&first),
        [ListColor::Blue, ListColor::Amber, ListColor::Violet]
    );
    assert_eq!(
        first
            .edit(Edit::ColorList {
                list: list("Crew"),
                color: ListColor::Green
            })
            .wait(),
        Ok(())
    );
    assert_eq!(
        first
            .edit(Edit::ColorList {
                list: list("Ghost"),
                color: ListColor::Red
            })
            .wait(),
        Err(Problem::Edit(EditError::NoSuchList))
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        list_colors(&second),
        [ListColor::Blue, ListColor::Green, ListColor::Violet]
    );
}

fn attention(sniffer: &Sniffer, name: &str) -> Option<Attention> {
    sniffer
        .list_attention()
        .expect("the notebook reads")
        .get(name)
        .copied()
}

#[test]
fn keeps_a_lists_mute_and_seen_mark_after_a_restart_and_a_rename() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let earlier = UNIX_EPOCH + Duration::from_micros(1_764_000_000_123_456);
    let later = earlier + Duration::from_micros(1);
    assert_eq!(first.edit(Edit::MakeList(list("Friends"))).wait(), Ok(()));
    assert_eq!(first.edit(Edit::MakeList(list("Crew"))).wait(), Ok(()));
    assert_eq!(attention(&first, "Friends"), Some(Attention::default()));
    for edit in [
        Edit::MuteList {
            list: list("Friends"),
            is_muted: true,
        },
        Edit::MarkList {
            list: list("Friends"),
            mark: Mark::Seen {
                through: Some(later),
            },
        },
        Edit::MarkList {
            list: list("Friends"),
            mark: Mark::Seen {
                through: Some(earlier),
            },
        },
        Edit::MarkList {
            list: list("Crew"),
            mark: Mark::Unseen,
        },
    ] {
        assert_eq!(first.edit(edit).wait(), Ok(()));
    }
    for edit in [
        Edit::MuteList {
            list: list("Ghost"),
            is_muted: true,
        },
        Edit::MarkList {
            list: list("Ghost"),
            mark: Mark::Unseen,
        },
    ] {
        assert_eq!(
            first.edit(edit).wait(),
            Err(Problem::Edit(EditError::NoSuchList))
        );
    }
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let friends = Attention {
        is_muted: true,
        is_unseen: false,
        seen_through: Some(later),
    };
    assert_eq!(attention(&second, "Friends"), Some(friends));
    assert_eq!(
        attention(&second, "Crew"),
        Some(Attention {
            is_unseen: true,
            ..Attention::default()
        })
    );
    assert_eq!(rename(&second, "Friends", "Mates"), Ok(()));
    assert_eq!(attention(&second, "Mates"), Some(friends));
    assert_eq!(attention(&second, "Friends"), None);
    assert_eq!(
        second
            .edit(Edit::MarkList {
                list: list("Crew"),
                mark: Mark::Seen { through: None },
            })
            .wait(),
        Ok(())
    );
    assert_eq!(attention(&second, "Crew"), Some(Attention::default()));
}

fn rename(sniffer: &Sniffer, from: &str, to: &str) -> Result<(), Problem> {
    sniffer
        .edit(Edit::RenameList {
            list: list(from),
            to: list(to),
        })
        .wait()
}

fn listed(sniffer: &Sniffer) -> Option<BTreeSet<String>> {
    sniffer
        .notebook_file()
        .expect("the notebook reads")
        .lists
        .get(&FRIEND.into())
        .cloned()
}

#[test]
fn a_renamed_list_keeps_its_people_place_and_color_after_a_restart() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    for edit in [
        Edit::AddToList {
            list: list("Friends"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::MakeList(list("Crew")),
    ] {
        assert_eq!(first.edit(edit).wait(), Ok(()));
    }
    assert_eq!(rename(&first, "Friends", "Mates"), Ok(()));
    assert_eq!(list_names(&first), ["Mates", "Crew"]);
    assert_eq!(listed(&first), Some(BTreeSet::from(["Mates".to_owned()])));
    assert_eq!(rename(&first, "Mates", "Mates"), Ok(()));
    assert_eq!(
        rename(&first, "Mates", "Crew"),
        Err(Problem::Edit(EditError::ListExists))
    );
    assert_eq!(
        rename(&first, "Ghost", "Spirit"),
        Err(Problem::Edit(EditError::NoSuchList))
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(list_names(&second), ["Mates", "Crew"]);
    assert_eq!(list_colors(&second), [ListColor::Blue, ListColor::Amber]);
    assert_eq!(listed(&second), Some(BTreeSet::from(["Mates".to_owned()])));
}

#[test]
fn a_deleted_list_is_gone_after_a_restart_and_its_people_keep_their_label_and_other_lists() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    for edit in [
        label("Friend"),
        Edit::AddToList {
            list: list("Friends"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::AddToList {
            list: list("Crew"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
    ] {
        assert_eq!(first.edit(edit).wait(), Ok(()));
    }
    assert_eq!(first.edit(Edit::DeleteList(list("Friends"))).wait(), Ok(()));
    assert_eq!(list_names(&first), ["Crew"]);
    assert_eq!(listed(&first), Some(BTreeSet::from(["Crew".to_owned()])));
    assert_eq!(
        first.edit(Edit::DeleteList(list("Friends"))).wait(),
        Err(Problem::Edit(EditError::NoSuchList))
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(list_names(&second), ["Crew"]);
    assert_eq!(listed(&second), Some(BTreeSet::from(["Crew".to_owned()])));
    assert_eq!(
        second
            .notes(FRIEND.into())
            .expect("the notes read")
            .label
            .as_deref(),
        Some("Friend")
    );
}

fn crew(sniffer: &Sniffer) -> Vec<IpAddr> {
    sniffer
        .notebook_file()
        .expect("the notebook reads")
        .lists
        .into_iter()
        .filter(|(_, names)| names.contains("Crew"))
        .map(|(peer, _)| peer)
        .collect()
}

#[test]
fn adds_and_removes_several_peers_in_one_edit_or_none_of_them() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));
    let stranger = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    let both = BTreeSet::from([FRIEND.into(), other]);
    assert_eq!(
        first
            .edit(Edit::AddToList {
                list: list("Crew"),
                peers: both.clone(),
            })
            .wait(),
        Ok(())
    );
    assert_eq!(crew(&first), [FRIEND.into(), other]);
    assert_eq!(
        first
            .edit(Edit::RemoveFromList {
                list: list("Crew"),
                peers: BTreeSet::from([FRIEND.into(), stranger]),
            })
            .wait(),
        Err(Problem::Edit(EditError::NotOnList))
    );
    assert_eq!(crew(&first), [FRIEND.into(), other]);
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(crew(&second), [FRIEND.into(), other]);
    assert_eq!(
        second
            .edit(Edit::RemoveFromList {
                list: list("Crew"),
                peers: both,
            })
            .wait(),
        Ok(())
    );
    assert_eq!(crew(&second), Vec::<IpAddr>::new());
    assert_eq!(list_names(&second), ["Crew"]);
}

#[test]
fn an_ipv6_label_and_an_ipv6_block_rule_survive_a_restart_and_hide_the_peer() {
    const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        ask(first.storage_handle(), |reply| Command::Edit(
            Edit::Label {
                peer: IpAddr::V6(FRIEND6),
                text: NonEmptyText::parse("Friend"),
            },
            reply
        )),
        Ok(())
    );
    let block = Subnet::try_from("2001:4860::/32").expect("an IPv6 block");
    assert_eq!(
        first.hide(vec![Target::Block(block)], &[]),
        Ok(vec![Outcome::Added(RuleId(1))])
    );
    assert_eq!(first.stop(), Ok(()));
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let kept = second
        .storage_handle()
        .read(|stored| stored.label(IpAddr::V6(FRIEND6)).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
    let (rules, shown, hidden) = second.storage_handle().read(|stored| {
        let rules = stored
            .rules
            .rules()
            .iter()
            .map(|rule| (rule.id, rule.target.clone()))
            .collect::<Vec<_>>();
        let sorted = stored.rules.sort([Observed {
            address: IpAddr::V6(FRIEND6),
            network: None,
            organization: None,
            country: None,
            ports: Vec::new(),
            classification: Classification::Known(Typing {
                ip_type: IpType::Isp,
                matched: Matched::Hostname,
                is_stale: false,
            }),
            classification_source: None,
        }]);
        (
            rules,
            sorted.shown.len(),
            sorted
                .hidden
                .iter()
                .map(|(peer, rule)| (peer.address, rule.id))
                .collect::<Vec<_>>(),
        )
    });
    assert_eq!(rules, [(RuleId(1), Target::Block(block))]);
    assert_eq!(shown, 0);
    assert_eq!(hidden, [(IpAddr::V6(FRIEND6), RuleId(1))]);
    assert_eq!(second.stop(), Ok(()));
}

#[test]
fn an_edit_answers_from_its_commit_and_a_bad_row_leaves_the_rest_readable() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let database = File::Notebook.open(folders.local()).expect("a notebook");
    database
            .execute("INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend'); INSERT INTO lists(name) VALUES (CAST(x'ff' AS TEXT));")
            .expect("a saved label and a bad list row");
    drop(database);
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    assert_eq!(opened.storage_handle().read(|stored| stored.skipped), 1);
    assert_eq!(
        opened
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        None
    );
    let published = |sniffer: &Sniffer| {
        sniffer
            .storage_handle()
            .read(|stored| stored.label(FRIEND.into()).map(str::to_owned))
    };
    assert_eq!(published(&opened), Some("Friend".to_owned()));
    assert_eq!(
        ask(opened.storage_handle(), |reply| Command::Edit(
            label("Best friend"),
            reply
        )),
        Ok(())
    );
    assert_eq!(published(&opened), Some("Best friend".to_owned()));
    assert_eq!(opened.stop(), Ok(()));
    let again = sniffer(Ok(folders), TestCapture::opened());
    assert_eq!(published(&again), Some("Best friend".to_owned()));
}

#[test]
fn exports_imports_and_reimports_a_notebook_with_ipv4_ipv6_and_escaped_text() {
    const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);
    let first = Scratch::new();
    let storage = StorageOnly::open(Ok(first.folders())).expect("the storage starts");
    for edit in [
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Friend \"from\" lobby\\two"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Met in a heist\tat 03:00\nSecond line"),
        },
        Edit::Label {
            peer: IpAddr::V6(FRIEND6),
            text: NonEmptyText::parse("Caf\u{e9} six"),
        },
        Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::AddToList {
            list: ListName::parse("Watch").expect("a list name"),
            peers: BTreeSet::from([IpAddr::V6(FRIEND6)]),
        },
        Edit::MakeList(ListName::parse("Empty").expect("a list name")),
        Edit::ColorList {
            list: ListName::parse("Friends").expect("a list name"),
            color: ListColor::Pink,
        },
        Edit::MoveList {
            list: ListName::parse("Watch").expect("a list name"),
            to: 0,
        },
        Edit::from(SettingValue::Adapter(Choice::Chosen(AdapterId::of(
            "{D2C4A6E8-1B3D}",
        )))),
    ] {
        storage.edit(edit).expect("the edit is saved");
    }
    let export = storage.export().expect("the notebook exports");
    assert!(!export.text().contains("D2C4A6E8"));
    assert_eq!(
        export.contents(),
        Contents {
            labels: 2,
            notes: 1,
            lists: 2,
            saved_lists: 3
        }
    );
    let exported = read_back(&storage);
    let saved = |name: &str, color| SavedList {
        name: ListName::parse(name).expect("a list name"),
        color,
    };
    assert_eq!(
        exported.saved_lists,
        [
            saved("Watch", ListColor::Amber),
            saved("Friends", ListColor::Pink),
            saved("Empty", ListColor::Violet),
        ]
    );
    assert_eq!(
        NotebookFile::read_limited(export.text().as_bytes()),
        Ok(exported.clone())
    );
    assert_eq!(storage.stop(), Ok(()));

    let second = Scratch::new();
    let second_storage = StorageOnly::open(Ok(second.folders())).expect("the storage starts");
    let report = second_storage
        .import(exported.clone(), ImportMode::KeepExisting)
        .expect("it imports");
    assert_eq!(
        report,
        super::ImportReport {
            labels: Counts {
                added: 2,
                kept: 0,
                replaced: 0
            },
            notes: Counts {
                added: 1,
                kept: 0,
                replaced: 0
            },
            lists: Counts {
                added: 2,
                kept: 0,
                replaced: 0
            },
            saved_lists: Counts {
                added: 3,
                kept: 0,
                replaced: 0
            },
        }
    );
    assert_eq!(read_back(&second_storage), exported);
    assert_eq!(second_storage.stop(), Ok(()));
}

fn read_back(storage: &StorageOnly) -> NotebookFile {
    let export = storage.export().expect("the notebook exports");
    NotebookFile::read_limited(export.text().as_bytes()).expect("the export reads back")
}

fn import_file() -> NotebookFile {
    NotebookFile {
        labels: BTreeMap::from([
            (IpAddr::from(FRIEND), "File".to_owned()),
            (
                IpAddr::from(Ipv4Addr::new(198, 51, 100, 20)),
                "New".to_owned(),
            ),
        ]),
        notes: BTreeMap::from([(IpAddr::from(FRIEND), "File note".to_owned())]),
        lists: BTreeMap::from([(
            IpAddr::from(FRIEND),
            BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]),
        )]),
        saved_lists: Vec::new(),
    }
}

#[test]
fn an_old_file_without_saved_lists_imports_each_list_from_its_members() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    let old = r#"{"format":"sniffer-notebook","version":1,"labels":{"203.0.113.7":"Friend"},"notes":{},"lists":{"203.0.113.7":["Watch","Friends"]}}"#;
    let file = NotebookFile::read_limited(old.as_bytes()).expect("an old file reads");
    let report = storage
        .import(file, ImportMode::KeepExisting)
        .expect("it imports");
    assert_eq!(report.saved_lists, Counts::default());
    assert_eq!(
        report.lists,
        Counts {
            added: 2,
            kept: 0,
            replaced: 0
        }
    );
    let imported = read_back(&storage);
    assert_eq!(
        imported.lists.get(&IpAddr::from(FRIEND)),
        Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
    );
    assert_eq!(
        imported
            .saved_lists
            .iter()
            .map(|saved| (saved.name.text(), saved.color))
            .collect::<Vec<_>>(),
        [("Friends", ListColor::Blue), ("Watch", ListColor::Amber)]
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn an_import_puts_new_lists_after_the_pcs_own_and_replace_takes_the_files_colors() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    for name in ["Own", "Friends"] {
        storage
            .edit(Edit::MakeList(ListName::parse(name).expect("a list name")))
            .expect("the list is made");
    }
    let saved = |name: &str, color| SavedList {
        name: ListName::parse(name).expect("a list name"),
        color,
    };
    let file = NotebookFile {
        saved_lists: vec![
            saved("Crew", ListColor::Red),
            saved("Friends", ListColor::Green),
            saved("Empty", ListColor::Pink),
        ],
        ..NotebookFile::default()
    };
    let order = |opened: &StorageOnly| {
        read_back(opened)
            .saved_lists
            .into_iter()
            .map(|list| (list.name.text().to_owned(), list.color))
            .collect::<Vec<_>>()
    };
    let kept = storage
        .import(file.clone(), ImportMode::KeepExisting)
        .expect("it imports");
    assert_eq!(
        kept.saved_lists,
        Counts {
            added: 2,
            kept: 1,
            replaced: 0
        }
    );
    assert_eq!(
        order(&storage),
        [
            ("Own".to_owned(), ListColor::Blue),
            ("Friends".to_owned(), ListColor::Amber),
            ("Crew".to_owned(), ListColor::Red),
            ("Empty".to_owned(), ListColor::Pink),
        ]
    );
    assert_eq!(
        storage.check_import(&file, ImportMode::Replace),
        Ok(super::ImportReport {
            saved_lists: Counts {
                added: 0,
                kept: 2,
                replaced: 1
            },
            ..super::ImportReport::default()
        })
    );
    storage
        .import(file, ImportMode::Replace)
        .expect("it replaces");
    assert_eq!(
        order(&storage),
        [
            ("Own".to_owned(), ListColor::Blue),
            ("Friends".to_owned(), ListColor::Green),
            ("Crew".to_owned(), ListColor::Red),
            ("Empty".to_owned(), ListColor::Pink),
        ]
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn import_keeps_the_pcs_own_and_replace_makes_the_file_win() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    for edit in [
        label("Own"),
        Edit::Note {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Own note"),
        },
        Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
    ] {
        storage.edit(edit).expect("the edit is saved");
    }
    let merged = storage
        .import(import_file(), ImportMode::KeepExisting)
        .expect("the import merges");
    assert_eq!(
        merged,
        super::ImportReport {
            labels: Counts {
                added: 1,
                kept: 1,
                replaced: 0
            },
            notes: Counts {
                added: 0,
                kept: 1,
                replaced: 0
            },
            lists: Counts {
                added: 1,
                kept: 1,
                replaced: 0
            },
            saved_lists: Counts::default(),
        }
    );
    let kept = read_back(&storage);
    assert_eq!(
        kept.labels.get(&IpAddr::from(FRIEND)),
        Some(&"Own".to_owned())
    );
    assert_eq!(
        kept.notes.get(&IpAddr::from(FRIEND)),
        Some(&"Own note".to_owned())
    );
    assert_eq!(
        kept.lists.get(&IpAddr::from(FRIEND)),
        Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
    );
    assert_eq!(
        kept.labels
            .get(&IpAddr::from(Ipv4Addr::new(198, 51, 100, 20))),
        Some(&"New".to_owned())
    );

    let replaced = storage
        .import(import_file(), ImportMode::Replace)
        .expect("the import replaces");
    assert_eq!(
        replaced,
        super::ImportReport {
            labels: Counts {
                added: 0,
                kept: 1,
                replaced: 1
            },
            notes: Counts {
                added: 0,
                kept: 0,
                replaced: 1
            },
            lists: Counts {
                added: 0,
                kept: 2,
                replaced: 0
            },
            saved_lists: Counts::default(),
        }
    );
    let won = read_back(&storage);
    assert_eq!(
        won.labels.get(&IpAddr::from(FRIEND)),
        Some(&"File".to_owned())
    );
    assert_eq!(
        won.notes.get(&IpAddr::from(FRIEND)),
        Some(&"File note".to_owned())
    );
    assert_eq!(
        won.lists.get(&IpAddr::from(FRIEND)),
        Some(&BTreeSet::from(["Friends".to_owned(), "Watch".to_owned()]))
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn importing_one_file_twice_with_replace_reports_nothing_replaced() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    storage
        .import(import_file(), ImportMode::Replace)
        .expect("the first import adds");
    let before = read_back(&storage);
    let again = storage
        .import(import_file(), ImportMode::Replace)
        .expect("the second import keeps");
    assert_eq!(
        again,
        super::ImportReport {
            labels: Counts {
                added: 0,
                kept: 2,
                replaced: 0
            },
            notes: Counts {
                added: 0,
                kept: 1,
                replaced: 0
            },
            lists: Counts {
                added: 0,
                kept: 2,
                replaced: 0
            },
            saved_lists: Counts::default(),
        }
    );
    assert_eq!(read_back(&storage), before);
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn a_bad_entry_changes_nothing() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    storage.edit(label("Own")).expect("the edit is saved");
    let before = read_back(&storage);
    let text = r#"{"format":"sniffer-notebook","version":1,"labels":{"198.51.100.20":"Good","203.0.113.7.8":"Bad"},"notes":{},"lists":{}}"#;
    assert_eq!(
        NotebookFile::read_limited(Cursor::new(text)),
        Err(ImportFailure::Entry {
            address: Message::new("203.0.113.7.8"),
            problem: super::EntryProblem::NotAnAddress
        })
    );
    assert_eq!(read_back(&storage), before);
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn a_check_reports_the_counts_its_import_then_makes() {
    for mode in [ImportMode::KeepExisting, ImportMode::Replace] {
        let scratch = Scratch::new();
        let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
        for edit in [
            label("Own"),
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse("File note"),
            },
            Edit::AddToList {
                list: ListName::parse("Friends").expect("a list name"),
                peers: BTreeSet::from([FRIEND.into()]),
            },
        ] {
            storage.edit(edit).expect("the edit is saved");
        }
        let file = import_file();
        let checked = storage
            .check_import(&file, mode)
            .expect("the import checks");
        assert_eq!(storage.import(file, mode), Ok(checked), "{mode:?}");
        let addresses = AddressList::check(Cursor::new("203.0.113.7\n198.51.100.20\n"))
            .expect("the list checks");
        let friends = ListName::parse("Friends").expect("a list name");
        let checked_again = storage
            .check_add_to_list(&friends, &addresses)
            .expect("the list checks");
        assert_eq!(
            storage.add_to_list(friends, addresses),
            Ok(checked_again),
            "{mode:?}"
        );
        assert_eq!(storage.stop(), Ok(()), "{mode:?}");
    }
}

#[test]
fn checking_an_import_or_a_list_file_reports_counts_and_refused_lines_without_saving() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    storage.edit(label("Own")).expect("the edit is saved");
    storage
        .edit(Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        })
        .expect("the peer is on the list");
    let before = read_back(&storage);
    assert_eq!(
        storage.check_import(&import_file(), ImportMode::KeepExisting),
        Ok(super::ImportReport {
            labels: Counts {
                added: 1,
                kept: 1,
                replaced: 0,
            },
            notes: Counts {
                added: 1,
                kept: 0,
                replaced: 0,
            },
            lists: Counts {
                added: 1,
                kept: 1,
                replaced: 0,
            },
            saved_lists: Counts::default(),
        })
    );
    assert_eq!(
        storage.check_import(&import_file(), ImportMode::Replace),
        Ok(super::ImportReport {
            labels: Counts {
                added: 1,
                kept: 0,
                replaced: 1,
            },
            notes: Counts {
                added: 1,
                kept: 0,
                replaced: 0,
            },
            lists: Counts {
                added: 1,
                kept: 1,
                replaced: 0,
            },
            saved_lists: Counts::default(),
        })
    );
    let checked = AddressList::check(Cursor::new(
        "203.0.113.7\nnot-an-address\n198.51.100.20\nstill-bad\n",
    ))
    .expect("the list checks");
    assert_eq!(checked.refused_lines(), [2, 4]);
    let friends = ListName::parse("Friends").expect("a list name");
    assert_eq!(
        storage.check_add_to_list(&friends, &checked),
        Ok(Counts {
            added: 1,
            kept: 1,
            replaced: 0,
        })
    );
    assert_eq!(read_back(&storage), before);
    assert_eq!(storage.stop(), Ok(()));
}

fn addresses(text: &str) -> AddressList {
    AddressList::read(Cursor::new(text)).expect("an address list")
}

#[test]
fn adds_every_address_to_a_list_once_and_keeps_one_already_on_it() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    storage
        .edit(Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        })
        .expect("the edit is saved");
    let friends = ListName::parse("Friends").expect("a list name");
    assert_eq!(
        storage.add_to_list(
            friends.clone(),
            addresses("203.0.113.7\n198.51.100.20\n198.51.100.20\n")
        ),
        Ok(Counts {
            added: 1,
            kept: 1,
            replaced: 0
        })
    );
    let lists = BTreeSet::from(["Friends".to_owned()]);
    assert_eq!(
        read_back(&storage).lists,
        BTreeMap::from([
            (IpAddr::from(Ipv4Addr::new(198, 51, 100, 20)), lists.clone()),
            (IpAddr::from(FRIEND), lists.clone()),
        ])
    );
    assert_eq!(
        storage
            .notes(Ipv4Addr::new(198, 51, 100, 20).into())
            .map(|notes| notes.lists),
        Ok(lists)
    );
    assert_eq!(
        storage.add_to_list(friends, addresses("")),
        Ok(Counts::default())
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn an_add_to_a_list_that_fails_part_way_adds_nobody() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    File::Notebook
            .open(folders.local())
            .expect("the notebook opens")
            .execute(
                "CREATE TRIGGER refuse BEFORE INSERT ON members WHEN new.address = '203.0.113.7' BEGIN SELECT RAISE(ABORT, 'the disk said no'); END;",
            )
            .expect("a refusing member table");
    let storage = StorageOnly::open(Ok(folders)).expect("the storage starts");
    assert_eq!(
        storage.add_to_list(
            ListName::parse("Friends").expect("a list name"),
            addresses("198.51.100.20\n203.0.113.7\n")
        ),
        Err(Problem::Failed(ProblemFailure::Refused(
            DatabaseFailure::Said(Message::new("the disk said no"))
        )))
    );
    assert_eq!(read_back(&storage), NotebookFile::default());
    assert_eq!(
        storage
            .notes(Ipv4Addr::new(198, 51, 100, 20).into())
            .map(|notes| notes.lists),
        Ok(BTreeSet::new())
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn an_import_that_fails_half_way_writes_nothing() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let database = File::Notebook
        .open(folders.local())
        .expect("the notebook opens");
    database
        .execute("DROP TABLE members;")
        .expect("a broken list table");
    drop(database);
    let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
    let file = NotebookFile {
        labels: BTreeMap::from([(IpAddr::from(FRIEND), "Friend".to_owned())]),
        notes: BTreeMap::from([(IpAddr::from(FRIEND), "Note".to_owned())]),
        lists: BTreeMap::from([(IpAddr::from(FRIEND), BTreeSet::from(["Friends".to_owned()]))]),
        saved_lists: Vec::new(),
    };
    assert!(matches!(
        storage.import(file, ImportMode::KeepExisting),
        Err(Problem::Failed(_))
    ));
    assert_eq!(storage.stop(), Ok(()));
    let reopened = File::Notebook
        .open(folders.local())
        .expect("the notebook reopens");
    let mut rows = 0;
    reopened
        .prepare("SELECT count(*) FROM peers")
        .expect("a query")
        .rows(&[], |row| {
            rows = row.required_integer(0)?;
            Ok(())
        })
        .expect("its answer");
    assert_eq!(rows, 0);
}

#[test]
fn an_import_refuses_a_list_name_the_file_reader_refuses_and_writes_nothing() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    let file = NotebookFile {
        labels: BTreeMap::from([(IpAddr::from(FRIEND), "Friend".to_owned())]),
        lists: BTreeMap::from([(IpAddr::from(FRIEND), BTreeSet::from([" ".to_owned()]))]),
        ..NotebookFile::default()
    };
    assert_eq!(
        storage.check_import(&file, ImportMode::KeepExisting),
        Err(Problem::Edit(EditError::EmptyListName))
    );
    assert_eq!(
        storage.import(file, ImportMode::KeepExisting),
        Err(Problem::Edit(EditError::EmptyListName))
    );
    assert_eq!(read_back(&storage), NotebookFile::default());
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn every_notebook_read_refuses_the_problem_the_notebook_reported() {
    let scratch = Scratch::new();
    let first = StorageOnly::open(Ok(scratch.folders())).expect("the first storage");
    first.edit(label("Own")).expect("the edit is saved");
    let second = StorageOnly::open(Ok(scratch.folders())).expect("the second storage");
    assert_eq!(second.export(), Err(ExportFailure::Notebook(Problem::Held)));
    assert_eq!(second.notes(FRIEND.into()), Err(Problem::Held));
    let held = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(held.notes(FRIEND.into()), Err(Problem::Held));
    assert_eq!(held.rules(), Err(Problem::Held));
    assert_eq!(held.stop(), Ok(()));
    assert_eq!(second.stop(), Ok(()));
    assert_eq!(
        first.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(Some("Own".to_owned()))
    );
    assert_eq!(first.stop(), Ok(()));
}

#[test]
fn a_label_note_or_list_name_past_its_limit_is_refused() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage starts");
    let cases = [
        (
            Edit::Label {
                peer: FRIEND.into(),
                text: NonEmptyText::parse(&"a".repeat(LONGEST_LABEL + 1)),
            },
            TextKind::Label,
            LONGEST_LABEL,
        ),
        (
            Edit::Note {
                peer: FRIEND.into(),
                text: NonEmptyText::parse(&"a".repeat(LONGEST_NOTE + 1)),
            },
            TextKind::Note,
            LONGEST_NOTE,
        ),
    ];
    for (edit, kind, longest) in cases {
        assert_eq!(
            storage.edit(edit),
            Err(Problem::Edit(EditError::TooLong { kind, longest }))
        );
    }
    assert_eq!(read_back(&storage), NotebookFile::default());
    assert_eq!(
        ListName::parse("Friends").map(|list| list.text().to_owned()),
        Ok("Friends".to_owned())
    );
    assert_eq!(ListName::parse(" "), Err(EditError::EmptyListName));
    assert_eq!(
        ListName::parse(&"a".repeat(LONGEST_LIST_NAME + 1)),
        Err(EditError::TooLong {
            kind: TextKind::ListName,
            longest: LONGEST_LIST_NAME
        })
    );
    assert_eq!(storage.stop(), Ok(()));
}

#[test]
fn keeps_a_new_notebook_in_the_local_folder() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    assert_eq!(
        opened
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        None
    );
    assert!(folders.local().join("Sniffer.sqlite").is_file());
    assert!(!folders.roaming().join("Sniffer.sqlite").exists());
}

#[test]
fn moves_a_notebook_left_in_the_roaming_folder_to_the_local_one() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let old = File::Notebook
        .open(folders.roaming())
        .expect("the old notebook");
    super::notebook::apply(&old, &label("Friend")).expect("a stored label");
    drop(old);
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    let kept = opened
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
    assert!(folders.local().join("Sniffer.sqlite").is_file());
    assert!(!folders.roaming().join("Sniffer.sqlite").exists());
}

#[test]
fn keeps_a_label_in_the_roaming_log_when_a_move_stopped_after_the_main_file() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let live = scratch.path().join("Live");
    let old = File::Notebook.open(&live).expect("the old notebook");
    super::notebook::apply(&old, &label("Friend")).expect("a stored label");
    fs::create_dir_all(folders.roaming()).expect("the roaming folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        fs::copy(live.join(name), folders.roaming().join(name)).expect("a killed run's files");
    }
    drop(old);
    fs::create_dir_all(folders.local()).expect("the local folder");
    fs::rename(
        folders.roaming().join("Sniffer.sqlite"),
        folders.local().join("Sniffer.sqlite"),
    )
    .expect("the first rename of the move");
    let opened = sniffer(Ok(folders), TestCapture::opened());
    let kept = opened
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[test]
fn keeps_a_label_when_the_roaming_log_move_fails_and_a_later_start_finishes_it() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let live = scratch.path().join("Live");
    let old = File::Notebook.open(&live).expect("the old notebook");
    super::notebook::apply(&old, &label("Friend")).expect("a stored label");
    fs::create_dir_all(folders.roaming()).expect("the roaming folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        fs::copy(live.join(name), folders.roaming().join(name)).expect("a killed run's files");
    }
    drop(old);
    fs::create_dir_all(folders.local()).expect("the local folder");
    fs::create_dir(folders.local().join("Sniffer.sqlite-wal")).expect("a blocked roaming log");
    let failed = sniffer(Ok(folders.clone()), TestCapture::opened());
    assert!(matches!(
        failed
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(Problem::Failed(_))
    ));
    assert!(folders.roaming().join("Sniffer.sqlite").is_file());
    assert_eq!(failed.stop(), Ok(()));
    fs::remove_dir(folders.local().join("Sniffer.sqlite-wal")).expect("the roaming log again");
    let opened = sniffer(Ok(folders), TestCapture::opened());
    let kept = opened
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[test]
fn keeps_a_local_label_in_its_own_log_when_the_roaming_folder_holds_a_stale_log() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let stale = scratch.path().join("Stale");
    let old = File::Notebook.open(&stale).expect("an old notebook");
    super::notebook::apply(&old, &label("Old")).expect("an old label");
    fs::create_dir_all(folders.roaming()).expect("the roaming folder");
    fs::copy(
        stale.join("Sniffer.sqlite-wal"),
        folders.roaming().join("Sniffer.sqlite-wal"),
    )
    .expect("a stale roaming log");
    drop(old);
    let live = scratch.path().join("Live");
    let current = File::Notebook.open(&live).expect("the local notebook");
    super::notebook::apply(&current, &label("Friend")).expect("a stored label");
    fs::create_dir_all(folders.local()).expect("the local folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        fs::copy(live.join(name), folders.local().join(name)).expect("a killed run's files");
    }
    drop(current);
    let opened = sniffer(Ok(folders), TestCapture::opened());
    let (kept, problem) = opened.storage_handle().read(|stored| {
        (
            stored.label(FRIEND.into()).map(str::to_owned),
            stored.notebook_problem.clone(),
        )
    });
    assert_eq!(problem, None);
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[test]
fn control_keeps_a_local_label_in_its_own_log() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let live = scratch.path().join("Live");
    let current = File::Notebook.open(&live).expect("the local notebook");
    super::notebook::apply(&current, &label("Friend")).expect("a stored label");
    fs::create_dir_all(folders.local()).expect("the local folder");
    for name in ["Sniffer.sqlite", "Sniffer.sqlite-wal"] {
        fs::copy(live.join(name), folders.local().join(name)).expect("a killed run's files");
    }
    drop(current);
    let opened = sniffer(Ok(folders), TestCapture::opened());
    let kept = opened
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[test]
fn sets_aside_a_notebook_whose_tables_are_corrupt_and_starts_a_new_one() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let notebook = File::Notebook.open(folders.local()).expect("the notebook");
    super::notebook::apply(&notebook, &label("Friend")).expect("a stored label");
    drop(notebook);
    let path = folders.local().join("Sniffer.sqlite");
    let mut bytes = fs::read(&path).expect("its bytes");
    assert!(bytes.len() > 2 * SQLITE_DEFAULT_PAGE_SIZE);
    for byte in bytes.iter_mut().skip(SQLITE_DEFAULT_PAGE_SIZE) {
        *byte = 0xFF;
    }
    fs::write(&path, bytes).expect("a notebook with corrupt tables");
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    let (problem, warnings) = opened
        .storage_handle()
        .read(|stored| (stored.notebook_problem.clone(), stored.warnings.clone()));
    let edited = ask(opened.storage_handle(), |reply| {
        Command::Edit(label("Again"), reply)
    });
    assert_eq!((problem, warnings.len(), edited), (None, 1, Ok(())));
    assert!(folders.local().join("Sniffer.sqlite.corrupt").is_file());
}

#[test]
fn sets_aside_a_history_whose_tables_are_corrupt_and_starts_a_new_one() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let first = sniffer(
        Ok(folders.clone()),
        TestCapture::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
    );
    assert!(has_started(&first));
    assert!(until(&first, || { first.capture().peer_count == 1 }));
    assert_eq!(first.stop(), Ok(()));
    let path = folders.local().join("History.sqlite");
    let mut bytes = fs::read(&path).expect("its bytes");
    assert!(bytes.len() > 2 * SQLITE_DEFAULT_PAGE_SIZE);
    for byte in bytes.iter_mut().skip(SQLITE_DEFAULT_PAGE_SIZE) {
        *byte = 0xFF;
    }
    fs::write(&path, bytes).expect("a history with corrupt tables");
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    let asked = ask(opened.storage_handle(), Command::Everyone);
    let warnings = opened.storage_handle().read(|stored| stored.warnings.len());
    assert_eq!((asked, warnings), (Ok(Vec::new()), 1));
    assert!(folders.local().join("History.sqlite.corrupt").is_file());
}

#[test]
fn keeps_the_local_notebook_when_the_roaming_folder_also_holds_one() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    for (folder, text) in [(&folders.local(), "Local"), (&folders.roaming(), "Roaming")] {
        let database = File::Notebook.open(folder).expect("a notebook");
        super::notebook::apply(&database, &label(text)).expect("a stored label");
    }
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    let kept = opened
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Local".to_owned()));
    assert!(folders.roaming().join("Sniffer.sqlite").is_file());
}

#[test]
fn a_held_storage_is_a_problem_and_the_capture_still_runs() {
    let scratch = Scratch::new();
    let first = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let second = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        second
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(Problem::Held)
    );
    assert_eq!(
        second
            .storage_handle()
            .read(|stored| stored.history_problem.clone()),
        Some(Problem::Held)
    );
    assert_eq!(
        ask(second.storage_handle(), |reply| Command::Edit(
            label("Friend"),
            reply
        )),
        Err(Problem::Held)
    );
    assert_eq!(
        ask(second.storage_handle(), Command::Everyone),
        Err(Problem::Held)
    );
    assert!(has_started(&second));
    assert!(until(&second, || matches!(
        second.capture().state,
        CaptureState::Capturing { .. }
    )));
    assert_eq!(
        ask(first.storage_handle(), |reply| Command::Edit(
            label("Friend"),
            reply
        )),
        Ok(())
    );
}

#[test]
fn leaves_a_newer_sniffers_file_alone_and_says_so() {
    let scratch = Scratch::new();
    let local = scratch.folders().local().to_owned();
    fs::create_dir_all(&local).expect("a folder");
    let known = i64::try_from(super::notebook::LAYOUTS.len()).expect("a count");
    Database::open(&local.join("Sniffer.sqlite"))
        .and_then(|future| future.execute(&format!("PRAGMA user_version = {};", known + 1)))
        .expect("a newer file");
    let opened = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        opened
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(Problem::Newer {
            found: known + 1,
            known
        })
    );
    assert_eq!(
        opened
            .storage_handle()
            .read(|stored| stored.history_problem.clone()),
        None
    );
}

#[test]
fn sets_a_corrupt_notebook_aside_and_starts_a_fresh_one() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    fs::create_dir_all(folders.local()).expect("a folder");
    fs::write(folders.local().join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
    let opened = sniffer(Ok(folders.clone()), TestCapture::opened());
    let (unavailable, warnings) = opened
        .storage_handle()
        .read(|stored| (stored.notebook_problem.clone(), stored.warnings.clone()));
    assert_eq!(unavailable, None);
    assert_eq!(
        warnings,
        [Problem::Corrupt {
            file: "Sniffer.sqlite".to_owned(),
            kept_as: "Sniffer.sqlite.corrupt".to_owned()
        }]
    );
    assert_eq!(
        fs::read(folders.local().join("Sniffer.sqlite.corrupt")).ok(),
        Some(b"not a database".to_vec())
    );
    assert_eq!(
        ask(opened.storage_handle(), |reply| Command::Edit(
            label("Friend"),
            reply
        )),
        Ok(())
    );
    assert_eq!(opened.stop(), Ok(()));
    let again = sniffer(Ok(folders), TestCapture::opened());
    assert_eq!(
        again
            .storage_handle()
            .read(|stored| stored.warnings.clone()),
        []
    );
    let kept = again
        .storage_handle()
        .read(|stored| stored.label(FRIEND.into()).map(str::to_owned));
    assert_eq!(kept, Some("Friend".to_owned()));
}

#[cfg(unix)]
#[test]
fn refuses_a_corrupt_file_it_cannot_set_aside() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = Scratch::new();
    let folder = scratch.path().join("Sniffer");
    fs::create_dir_all(&folder).expect("a folder");
    fs::write(folder.join("Sniffer.sqlite"), "not a database").expect("a corrupt file");
    let mut permissions = fs::metadata(&folder).expect("the folder").permissions();
    permissions.set_mode(0o555);
    fs::set_permissions(&folder, permissions.clone()).expect("a read-only folder");
    let (database, warning) = open_file(File::Notebook, &folder);
    assert!(matches!(database.err(), Some(Problem::Failed(_))));
    assert_eq!(warning, None);
    permissions.set_mode(0o755);
    fs::set_permissions(&folder, permissions).expect("the folder again");
}

#[test]
fn refuses_the_notebook_when_its_new_folder_cannot_be_made() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let old = File::Notebook
        .open(folders.roaming())
        .expect("the old notebook");
    drop(old);
    fs::create_dir_all(folders.local().parent().expect("a parent")).expect("the local folder");
    fs::write(folders.local(), "a file where the folder goes").expect("a file");
    let opened = sniffer(Ok(folders), TestCapture::opened());
    assert!(matches!(
        opened
            .storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(Problem::Failed(_))
    ));
}

#[test]
fn without_folders_storage_says_why() {
    let lost = sniffer(
        Err(FolderError::Windows(Message::new("Element not found."))),
        TestCapture::opened(),
    );
    let problem = Problem::NoFolders(FolderError::Windows(Message::new("Element not found.")));
    assert_eq!(
        lost.storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(problem.clone())
    );
    assert_eq!(
        ask(lost.storage_handle(), |reply| Command::Edit(
            label("Friend"),
            reply
        )),
        Err(problem)
    );
}

#[test]
fn reads_a_peers_notes_from_the_storage_alone() {
    let scratch = Scratch::new();
    let storage = StorageOnly::open(Ok(scratch.folders())).expect("the storage opens");
    assert_eq!(
        storage.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(None)
    );
    storage.edit(label("Friend")).expect("the label is saved");
    assert_eq!(
        storage.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(Some("Friend".to_owned()))
    );
    assert_eq!(storage.stop(), Ok(()));
    let lost = StorageOnly::open(Err(FolderError::Unnamed)).expect("the storage opens");
    assert!(matches!(
        lost.notes(FRIEND.into()),
        Err(Problem::NoFolders(FolderError::Unnamed))
    ));
    assert_eq!(lost.stop(), Ok(()));
}

#[test]
fn reads_a_peers_notes_while_the_other_services_run() {
    let scratch = Scratch::new();
    let running = sniffer(Ok(scratch.folders()), TestCapture::opened());
    assert_eq!(
        running.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(None)
    );
    assert_eq!(
        ask(running.storage_handle(), |reply| Command::Edit(
            label("Friend"),
            reply
        )),
        Ok(())
    );
    assert_eq!(
        running.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(Some("Friend".to_owned()))
    );
    assert_eq!(running.stop(), Ok(()));
    let lost = sniffer(Err(FolderError::Unnamed), TestCapture::opened());
    assert!(matches!(
        lost.notes(FRIEND.into()),
        Err(Problem::NoFolders(FolderError::Unnamed))
    ));
    assert_eq!(lost.stop(), Ok(()));
}

#[test]
fn an_unnamed_folder_failure_does_not_read_as_a_missing_appdata_folder() {
    let lost = sniffer(Err(FolderError::Unnamed), TestCapture::opened());
    assert_eq!(
        lost.storage_handle()
            .read(|stored| stored.notebook_problem.clone()),
        Some(Problem::NoFolders(FolderError::Unnamed))
    );
}

#[test]
fn a_missing_folder_does_not_fail_a_command_that_never_saved() {
    let lost = sniffer(
        Err(FolderError::Windows(Message::new("Element not found."))),
        TestCapture::opened(),
    );
    assert_eq!(lost.stop(), Ok(()));
}

#[test]
fn records_the_capture_feed_saves_it_after_five_seconds_and_again_at_the_end() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let watching = sniffer_on(
        Ok(scratch.folders()),
        TestCapture::delivering(vec![
            datagram_at(FRIEND, Direction::Sent, 100),
            datagram_at(FRIEND, Direction::Received, 60),
        ]),
        &clock,
    );
    assert!(has_started(&watching));
    assert!(until(&watching, || watching.handled().kept == 2));
    assert!(watching.has_flushed_capture() && watching.has_flushed_capture());
    let storage = watching.storage_handle();
    assert!(storage.has_flushed());
    let is_saved_after = |step: Duration| {
        clock.advance(step);
        assert!(storage.has_flushed() && storage.has_flushed());
        storage.read(|stored| stored.saved.is_saved())
    };
    assert!(!is_saved_after(
        history::SAVE_INTERVAL
            .checked_sub(Duration::from_nanos(1))
            .unwrap()
    ));
    assert!(is_saved_after(Duration::from_nanos(1)));
    let found = ask(watching.storage_handle(), |reply| {
        Command::History(FRIEND.into(), reply)
    })
    .expect("history answers");
    assert_eq!(
        found.map(|present_found| (present_found.summary.address, present_found.summary.sniffs)),
        Some((IpAddr::from(FRIEND), 1))
    );
    assert!(watching.stop_capture());
    assert_eq!(watching.stop(), Ok(()));
    let again = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let everyone = ask(again.storage_handle(), Command::Everyone).expect("history answers");
    assert_eq!(
        everyone
            .iter()
            .map(|listed| (listed.join_count, listed.sniffs))
            .collect::<Vec<_>>(),
        [(1, 1)]
    );
}

#[test]
fn a_reply_never_sent_answers_that_the_service_stopped() {
    let (reply, answer) = StorageReply::<()>::channel();
    drop(reply);
    assert_eq!(answer.recv(), Ok(Err(Problem::Stopped)));
    let (sender, heard) = mpsc::channel();
    let sunk_reply = StorageReply::to(Sink::new(move |value| sender.send(value).is_ok()));
    sunk_reply.send(Ok(7_i32));
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [Ok(7_i32)]);
}

#[test]
fn names_the_problem_of_each_file_that_will_not_open() {
    let scratch = Scratch::new();
    let path = scratch.path().join("broken.sqlite");
    fs::write(&path, "not a database").expect("a broken file");
    let corrupt = Database::open(&path)
        .and_then(|database| database.execute("SELECT 1"))
        .expect_err("SQLite refuses the file");
    assert_eq!(
        Problem::from(super::Unopened::Database(corrupt)),
        Problem::Failed(ProblemFailure::Unreadable)
    );
    assert_eq!(
        Problem::from(super::Unopened::Foreign("Sniffer.sqlite".to_owned())),
        Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned()))
    );
    let file = FileFailure::from(io::Error::from(ErrorKind::PermissionDenied));
    assert_eq!(
        Problem::from(super::Unopened::File(file.clone())),
        Problem::Failed(ProblemFailure::File(file))
    );
}

#[test]
fn an_edit_failure_reads_like_a_storage_failure() {
    assert_eq!(
        Problem::from(EditError::Failed(DatabaseFailure::Said(Message::new(
            "disk I/O error"
        )))),
        Problem::Failed(ProblemFailure::Refused(DatabaseFailure::Said(
            Message::new("disk I/O error")
        )))
    );
}

#[test]
fn a_packet_after_a_failed_save_leaves_the_problem_standing() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    let database = File::History.open(folders.local()).expect("history opens");
    database
        .execute("DROP TABLE joins;")
        .expect("a broken file");
    drop(database);
    let changes = Changes::default();
    let (sender, receiver) = mpsc::channel::<Sink<Event>>();
    let watching = start(Stored::default(), &changes, move |publisher, mailbox| {
        sender
            .send(mailbox.sink(|event| event))
            .expect("the test takes the sink");
        StorageService::new(publisher, Ok(folders))
    })
    .expect("the storage service starts");
    let events = receiver.recv().expect("a sink");
    let run = history::tests::real_run();
    let packet = || Event::Datagram {
        datagram: datagram_at(FRIEND, Direction::Sent, 10),
        stay: Stay::Kept,
    };
    assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
    assert!(events.has_delivered(packet()));
    assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
        run: run.number,
        statistics: None,
    }))));
    assert!(settle(&changes, &watching, |stored| matches!(
        stored.history_problem.clone(),
        Some(Problem::Failed(_))
    )));
    assert!(events.has_delivered(packet()));
    assert!(matches!(
        watching.read(|stored| stored.history_problem.clone()),
        Some(Problem::Failed(_))
    ));
    assert_eq!(watching.stop(), Ok(()));
}

#[test]
fn a_resumed_capture_keeps_a_failed_history_save_visible() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    refuse_joins(&folders);
    let changes = Changes::default();
    let (sender, receiver) = mpsc::channel::<Sink<Event>>();
    let watching = start(Stored::default(), &changes, move |publisher, mailbox| {
        sender
            .send(mailbox.sink(|event| event))
            .expect("the test takes the sink");
        StorageService::new(publisher, Ok(folders))
    })
    .expect("the storage service starts");
    let events = receiver.recv().expect("a sink");
    let run = history::tests::real_run();
    assert!(events.has_delivered(Event::Feed(Feed::Started(run.clone()))));
    assert!(events.has_delivered(Event::Datagram {
        datagram: datagram_at(FRIEND, Direction::Sent, 100),
        stay: Stay::Kept,
    }));
    assert!(events.has_delivered(Event::Feed(Feed::Paused(Closing {
        run: run.number,
        statistics: None,
    }))));
    assert!(until(&changes, || matches!(
        watching.read(|stored| stored.history_problem.clone()),
        Some(Problem::Failed(_))
    )));
    assert!(events.has_delivered(Event::Feed(Feed::Resumed(run))));
    assert!(testing::has_rung(&changes));
    assert!(matches!(
        watching.read(|stored| stored.history_problem.clone()),
        Some(Problem::Failed(_))
    ));
    assert_eq!(watching.stop(), Ok(()));
}

#[test]
fn stop_saves_every_packet_the_capture_already_fed() {
    let scratch = Scratch::new();
    let count = u32::try_from(PEER_LIMIT).expect("the limit fits");
    let datagrams = (0..count)
        .map(|index| Datagram {
            bytes: 60,
            time: SystemTime::now(),
            ..Datagram::sample(Ipv4Addr::from(0x0A00_0000 + index).into())
        })
        .collect();
    let watching = sniffer(Ok(scratch.folders()), TestCapture::delivering(datagrams));
    let (release, gate) = mpsc::channel::<()>();
    let gate_slot = Mutex::new(gate);
    let busy = StorageReply::to(Sink::new(move |_| {
        gate_slot
            .lock()
            .is_ok_and(|locked_gate| locked_gate.recv().is_ok())
    }));
    assert!(watching.storage_handle().has_sent(Command::Everyone(busy)));
    assert!(has_started(&watching));
    assert!(until(&watching, || watching.capture().peer_count == PEER_LIMIT));
    let releasing = thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        release.send(())
    });
    assert_eq!(watching.stop(), Ok(()));
    releasing
        .join()
        .expect("the release thread ends")
        .expect("the capture still waits for the release");
    let again = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let everyone = ask(again.storage_handle(), Command::Everyone).expect("history answers");
    assert_eq!(everyone.len(), PEER_LIMIT);
}

#[test]
fn labels_lists_and_history_survive_a_process_killed_without_a_clean_stop() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command as Process, Stdio};

    use crate::storage::history::everyone;
    use crate::storage::history::tests::wall;
    use crate::storage::notebook::load;

    let scratch = Scratch::new();
    let mut child = Process::new(env::current_exe().expect("the test binary"))
        .args([
            "--exact",
            "storage::tests::alone::writes_and_waits_to_be_killed",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(KILLED_FOLDER, scratch.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the test binary starts");
    let stdout = child.stdout.take().expect("the child has an output");
    let is_written = BufReader::new(stdout)
        .lines()
        .map_while(Result::ok)
        .any(|line| line.ends_with("written"));
    assert!(is_written, "the child wrote nothing");
    child.kill().expect("the child is killed");
    let status = child.wait().expect("the child ends");
    assert!(!status.success());
    let loaded = load(
        &File::Notebook
            .open(scratch.path())
            .expect("the notebook reopens"),
    )
    .expect("the notebook reads");
    assert_eq!(loaded.notes.label(FRIEND.into()), Some("Killed friend"));
    assert_eq!(
        loaded.lists.of(FRIEND.into()),
        ["Friends".to_owned()].into()
    );
    let found = everyone(
        &File::History.open(scratch.path()).expect("history reopens"),
        wall(60),
    )
    .expect("history reads");
    assert_eq!(
        found.iter().map(|peer| peer.address).collect::<Vec<_>>(),
        [IpAddr::from(FRIEND)]
    );
    assert_eq!(found.first().map(|peer| peer.join_count), Some(1));
}

#[test]
fn stop_says_when_the_last_save_failed() {
    let scratch = Scratch::new();
    let folders = scratch.folders();
    refuse_joins(&folders);
    let watching = sniffer(
        Ok(folders),
        TestCapture::delivering(vec![datagram_at(FRIEND, Direction::Sent, 100)]),
    );
    assert!(has_started(&watching));
    assert!(until(&watching, || { watching.capture().peer_count == 1 }));
    assert!(matches!(
        watching.stop(),
        Err(StopError::Save(Problem::Failed(_)))
    ));
}

#[test]
fn stop_says_when_the_capture_had_panicked() {
    let scratch = Scratch::new();
    let broken = sniffer(Ok(scratch.folders()), TestCapture::panicking());
    assert!(matches!(
        broken.ready(&[Need::Started(None)], None, &|| false),
        Readiness::Stopped(Why::Service(_))
    ));
    assert!(until(&broken, || broken.died().is_some()));
    assert!(matches!(broken.stop(), Err(StopError::Service(_))));
}

#[test]
fn undoes_one_step_at_a_time_and_does_nothing_once_none_are_left() {
    let scratch = Scratch::new();
    let running = sniffer(Ok(scratch.folders()), TestCapture::opened());
    let crew = ListName::parse("Crew").expect("a list name");
    let label_of = |sniffer: &Sniffer| sniffer.notes(FRIEND.into()).expect("the notes read").label;
    assert_eq!(running.edit(label("Friend")).wait(), Ok(()));
    assert_eq!(
        running
            .edit_together(vec![
                label("Old friend"),
                Edit::AddToList {
                    list: crew,
                    peers: BTreeSet::from([FRIEND.into()]),
                },
            ])
            .wait(),
        Ok(())
    );
    assert_eq!(
        running
            .edit(Edit::from(SettingValue::Lookups(false)))
            .wait(),
        Ok(())
    );
    assert_eq!(running.undo().wait(), Ok(()));
    assert_eq!(label_of(&running).as_deref(), Some("Friend"));
    assert_eq!(list_names(&running), Vec::<String>::new());
    assert!(!running.storage_handle().read(Stored::is_lookups_enabled));
    assert_eq!(running.undo().wait(), Ok(()));
    assert_eq!(label_of(&running), None);
    assert_eq!(running.undo().wait(), Ok(()));
    assert_eq!(label_of(&running), None);
}
