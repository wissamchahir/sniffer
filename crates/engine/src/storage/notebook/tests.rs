use crate::alerts::{AlertKind, AlertSettings, Delivery, Volume};
use crate::mirroring::Mirroring;
use crate::setting::WindowWord;
use crate::storage::database::DatabaseFailure;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use super::{
    Edit, EditError, ListColor, ListName, Loaded, NonEmptyText, PeerNotes, SettingValue, apply,
    change_rule, hide, load, remove_rule,
};
use crate::adapter::{AdapterId, Choice};
use crate::block::Subnet;
use crate::devices::DeviceChoice;
use crate::hiding::{Outcome, RuleId, RuleKind, Step, Target};
use crate::line::DEFAULT_TARGET;
use crate::lists::ip_types::IpType;
use crate::location::AsNumber;
use crate::message::Message;
use crate::storage::database::{Database, DatabaseError, Value};
use crate::storage::files::{File, read_integer};
use crate::testing::FRIEND;
use crate::testing::Scratch;

const STRANGER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));

fn edit(database: &Database, change: &Edit) -> Result<(), EditError> {
    apply(database, change).map(|_| ())
}

fn opened(database: &Database) -> Loaded {
    load(database).expect("it reads back")
}

fn add_rule(database: &Database, target: &Target) -> Result<RuleId, EditError> {
    match hide(database, vec![Step::Add(target.clone())])?
        .value
        .as_slice()
    {
        [Outcome::Added(id)] => Ok(*id),
        _ => Err(EditError::RuleNotReturned),
    }
}

fn key(kind: RuleKind, pattern: &str) -> Target {
    Target::parse(kind, pattern).expect("a rule")
}

fn notes(loaded: &Loaded, peer: IpAddr) -> PeerNotes {
    PeerNotes {
        label: loaded.notes.label(peer).map(str::to_owned),
        note: loaded.notes.note(peer).map(str::to_owned),
        lists: loaded.lists.of(peer),
    }
}

fn peers(loaded: &Loaded) -> Vec<IpAddr> {
    let mut addresses: BTreeSet<IpAddr> = loaded.notes.peers().collect();
    addresses.extend(loaded.lists.peers());
    addresses.into_iter().collect()
}

fn kept(loaded: &Loaded) -> Vec<(RuleId, Target, bool)> {
    loaded
        .rules
        .rules()
        .iter()
        .map(|rule| (rule.id, rule.target.clone(), rule.is_on))
        .collect()
}

#[test]
fn keeps_every_kind_of_change_across_a_reopen() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    let changes = [
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Friend from the lobby"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Plays most evenings"),
        },
        Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::AddToList {
            list: ListName::parse("Watch").expect("a list name"),
            peers: BTreeSet::from([STRANGER]),
        },
        Edit::from(SettingValue::Adapter(Choice::Chosen(AdapterId::of(
            "\\Device\\NPF_{D2C4A6E8-1B3D}",
        )))),
        Edit::from(SettingValue::Device(DeviceChoice::Device([
            0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03,
        ]))),
        Edit::from(SettingValue::Mirroring(Mirroring::On)),
        Edit::from(SettingValue::Alert {
            kind: AlertKind::ListedPeer,
            is_enabled: true,
        }),
        Edit::from(SettingValue::Alert {
            kind: AlertKind::LineLoss,
            is_enabled: true,
        }),
        Edit::from(SettingValue::Alert {
            kind: AlertKind::LineLoss,
            is_enabled: false,
        }),
    ];
    for change in changes {
        assert_eq!(edit(&database, &change), Ok(()));
    }
    add_rule(&database, &key(RuleKind::Network, "AS13335")).expect("a network rule");
    let hosting = add_rule(&database, &key(RuleKind::Type, "Hosting")).expect("a hosting rule");
    change_rule(&database, hosting, false).expect("a switched off rule");
    drop(database);
    let loaded = opened(&File::Notebook.open(scratch.path()).expect("it reopens"));
    assert_eq!(
        notes(&loaded, FRIEND.into()),
        PeerNotes {
            label: Some("Friend from the lobby".to_owned()),
            note: Some("Plays most evenings".to_owned()),
            lists: BTreeSet::from(["Friends".to_owned()]),
        }
    );
    assert_eq!(peers(&loaded), [STRANGER, FRIEND.into()]);
    assert_eq!(
        loaded.lists.names().collect::<Vec<_>>(),
        ["Friends", "Watch"]
    );
    assert_eq!(
        kept(&loaded),
        [
            (RuleId(1), Target::Network(AsNumber(13_335)), true),
            (RuleId(2), Target::Type(IpType::Hosting), false),
        ]
    );
    assert_eq!(
        loaded.settings.choice(),
        &Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D}"))
    );
    assert_eq!(
        loaded.settings.device(),
        DeviceChoice::Device([0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03])
    );
    assert_eq!(loaded.settings.mirroring(), Mirroring::On);
    assert_eq!(
        loaded.settings.alerts(),
        AlertSettings::default().with(AlertKind::ListedPeer, true)
    );
}

#[test]
fn clearing_a_label_keeps_the_note_and_the_lists() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    for change in [
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Friend"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Kind"),
        },
        Edit::AddToList {
            list: ListName::parse("Friends").expect("a list name"),
            peers: BTreeSet::from([FRIEND.into()]),
        },
        Edit::Label {
            peer: FRIEND.into(),
            text: None,
        },
        Edit::Label {
            peer: STRANGER,
            text: NonEmptyText::parse("Stranger"),
        },
        Edit::Label {
            peer: STRANGER,
            text: NonEmptyText::parse(" \t\n"),
        },
    ] {
        assert_eq!(edit(&database, &change), Ok(()));
    }
    let loaded = opened(&database);
    let friend = notes(&loaded, FRIEND.into());
    assert_eq!(friend.label, None);
    assert_eq!(friend.note.as_deref(), Some("Kind"));
    assert_eq!(friend.lists, BTreeSet::from(["Friends".to_owned()]));
    assert_eq!(notes(&loaded, STRANGER), PeerNotes::default());
    assert_eq!(
        edit(
            &database,
            &Edit::RemoveFromList {
                list: ListName::parse("Friends").expect("a list name"),
                peers: BTreeSet::from([FRIEND.into()])
            }
        ),
        Ok(())
    );
    assert_eq!(
        edit(
            &database,
            &Edit::Note {
                peer: FRIEND.into(),
                text: None
            }
        ),
        Ok(())
    );
    let reloaded = opened(&database);
    assert_eq!(notes(&reloaded, FRIEND.into()), PeerNotes::default());
    assert_eq!(reloaded.lists.names().collect::<Vec<_>>(), ["Friends"]);
}

#[test]
fn keeps_the_chosen_adapter_and_the_line_target_across_changes() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    assert_eq!(
        edit(
            &database,
            &Edit::from(SettingValue::Adapter(Choice::Chosen(AdapterId::of(
                "{D2C4A6E8-1B3D}",
            ))))
        ),
        Ok(())
    );
    let loaded = opened(&database);
    assert_eq!(
        loaded.settings.choice(),
        &Choice::Chosen(AdapterId::of("{D2C4A6E8-1B3D}"))
    );
    assert_eq!(Choice::Automatic.to_string(), "automatic");
    assert_eq!(
        edit(
            &database,
            &Edit::from(SettingValue::Adapter(Choice::Automatic))
        ),
        Ok(())
    );
    assert_eq!(opened(&database).settings.choice(), &Choice::Automatic);
    let target = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    assert_eq!(
        edit(&database, &Edit::from(SettingValue::LineTarget(target))),
        Ok(())
    );
    assert_eq!(opened(&database).settings.line_target(), target);
    assert_eq!(
        edit(
            &database,
            &Edit::from(SettingValue::LineTarget(FRIEND.into()))
        ),
        Ok(())
    );
    assert_eq!(opened(&database).settings.line_target(), IpAddr::V4(FRIEND));
}

#[test]
fn a_rule_that_sqlite_refuses_for_another_reason_is_no_duplicate() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    database
        .execute("DROP TABLE rules;")
        .expect("a broken file");
    let added = add_rule(&database, &key(RuleKind::Type, "Hosting"));
    assert_eq!(
        added.err(),
        Some(EditError::Failed(DatabaseFailure::Said(Message::new(
            "no such table: rules"
        ))))
    );
}

#[test]
fn changes_and_deletes_only_rules_that_exist() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    let address = key(RuleKind::Address, "203.0.113.7");
    let saved = add_rule(&database, &address).expect("a saved rule");
    assert_eq!(saved, RuleId(1));
    assert_eq!(add_rule(&database, &address), Err(EditError::DuplicateRule));
    let quiet = change_rule(&database, saved, false).expect("a switched rule");
    assert!(!quiet.is_on);
    assert_eq!(
        kept(&opened(&database)),
        [(
            RuleId(1),
            Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
            false
        )]
    );
    assert_eq!(
        change_rule(&database, RuleId(9), true),
        Err(EditError::NoSuchRule)
    );
    assert_eq!(
        remove_rule(&database, RuleId(9)),
        Err(EditError::NoSuchRule)
    );
    assert_eq!(remove_rule(&database, saved), Ok(saved));
    assert_eq!(opened(&database).rules.rules(), []);
}

#[test]
fn refuses_to_remove_a_peer_that_is_not_on_the_list() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    assert_eq!(
        edit(
            &database,
            &Edit::RemoveFromList {
                list: ListName::parse("Never").expect("a list name"),
                peers: BTreeSet::from([FRIEND.into()])
            }
        ),
        Err(EditError::NotOnList)
    );
}

#[test]
fn saves_a_block_rule_and_an_organization_rule_with_their_targets() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    for (kind, pattern) in [
        (RuleKind::Block, "198.51.100.0/24"),
        (RuleKind::Organization, "x"),
    ] {
        add_rule(&database, &key(kind, pattern)).expect("a saved rule");
    }
    let targets: Vec<Target> = opened(&database)
        .rules
        .rules()
        .iter()
        .map(|rule| rule.target.clone())
        .collect();
    assert_eq!(
        targets,
        [
            Target::Block(Subnet::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Organization("x".to_owned()),
        ]
    );
}

#[test]
fn gives_each_saved_rule_a_number_and_keeps_the_old_rows() {
    let scratch = Scratch::new();
    let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
    database.execute(super::LAYOUT_1).expect("the first layout");
    database
        .execute("PRAGMA user_version = 1;")
        .expect("an older version");
    database
        .execute(
            "INSERT INTO rules(kind, value, note, is_on, changed) \
             VALUES ('type', 'Game server', 'Kept', 0, 5); \
             INSERT INTO rules(kind, value, note, is_on, changed) \
             VALUES ('network', 'AS46555', NULL, 1, 6);",
        )
        .expect("old rules");
    drop(database);
    let upgraded = File::Notebook.open(scratch.path()).expect("it upgrades");
    assert_eq!(
        read_integer(&upgraded, "PRAGMA user_version"),
        Ok(i64::try_from(super::LAYOUTS.len()).expect("a count"))
    );
    assert_eq!(
        read_integer(&upgraded, "PRAGMA application_id"),
        Ok(File::Notebook.application())
    );
    assert_eq!(
        read_integer(
            &upgraded,
            "SELECT count(*) FROM pragma_table_info('rules') WHERE name = 'changed'"
        ),
        Ok(0)
    );
    let mut rows = Vec::new();
    upgraded
        .prepare("SELECT id, kind, value, note, is_on FROM rules ORDER BY id")
        .expect("a query")
        .rows(&[], |row| {
            rows.push((
                row.required_integer(0)?,
                row.required_text(1)?,
                row.required_text(2)?,
                row.text(3)?,
                row.required_integer(4)?,
            ));
            Ok(())
        })
        .expect("the old rules");
    assert_eq!(
        rows,
        [
            (
                1,
                "type".to_owned(),
                "game-server".to_owned(),
                Some("Kept".to_owned()),
                0
            ),
            (2, "network".to_owned(), "AS46555".to_owned(), None, 1),
        ]
    );
    upgraded
        .execute(
            "INSERT INTO rules(kind, value, note, is_on) \
             VALUES ('address', '203.0.113.7', NULL, 1);",
        )
        .expect("a new rule");
    assert_eq!(read_integer(&upgraded, "SELECT max(id) FROM rules"), Ok(3));
}

#[test]
fn drops_the_rule_change_time_from_a_saved_layout_two() {
    let scratch = Scratch::new();
    let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
    database.execute(super::LAYOUT_1).expect("the first layout");
    database
        .execute(super::LAYOUT_2)
        .expect("the second layout");
    database
        .execute(
            "PRAGMA user_version = 2; \
             INSERT INTO rules(kind, value, note, is_on, changed) \
             VALUES ('type', 'hosting', 'Cloud', 0, 7);",
        )
        .expect("a layout two rule");
    drop(database);
    let upgraded = File::Notebook.open(scratch.path()).expect("it upgrades");
    assert_eq!(
        read_integer(&upgraded, "PRAGMA user_version"),
        Ok(i64::try_from(super::LAYOUTS.len()).expect("a count"))
    );
    assert_eq!(
        read_integer(
            &upgraded,
            "SELECT count(*) FROM pragma_table_info('rules') WHERE name = 'changed'"
        ),
        Ok(0)
    );
    assert_eq!(read_integer(&upgraded, "SELECT count(*) FROM rules"), Ok(1));
    let mut rule = None;
    upgraded
        .prepare("SELECT id, kind, value, note, is_on FROM rules")
        .expect("a query")
        .rows(&[], |row| {
            rule = Some((
                row.required_integer(0)?,
                row.required_text(1)?,
                row.required_text(2)?,
                row.text(3)?,
                row.required_integer(4)?,
            ));
            Ok(())
        })
        .expect("the old rule");
    assert_eq!(
        rule,
        Some((
            1,
            "type".to_owned(),
            "hosting".to_owned(),
            Some("Cloud".to_owned()),
            0
        ))
    );
}

#[test]
fn moves_a_saved_layout_three_address_to_text_and_keeps_its_label_and_list() {
    let scratch = Scratch::new();
    let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
    for layout in [super::LAYOUT_1, super::LAYOUT_2, super::LAYOUT_3] {
        database.execute(layout).expect("an older layout");
    }
    database
        .execute(
            "PRAGMA user_version = 3; \
             INSERT INTO lists(name) VALUES ('Friends'); \
             INSERT INTO peers(address, label, label_changed) VALUES (3405803783, 'Friend', 5); \
             INSERT INTO members(list, address) VALUES ('Friends', 3405803783);",
        )
        .expect("a layout three notebook");
    drop(database);
    let upgraded = File::Notebook.open(scratch.path()).expect("it upgrades");
    assert_eq!(
        read_integer(&upgraded, "PRAGMA user_version"),
        Ok(i64::try_from(super::LAYOUTS.len()).expect("a count"))
    );
    for column in ["label_changed", "note_changed"] {
        assert_eq!(
            read_integer(
                &upgraded,
                &format!("SELECT count(*) FROM pragma_table_info('peers') WHERE name = '{column}'")
            ),
            Ok(0),
            "{column}"
        );
    }
    let loaded = load(&upgraded).expect("it reads back");
    assert_eq!(
        notes(&loaded, FRIEND.into()),
        PeerNotes {
            label: Some("Friend".to_owned()),
            note: None,
            lists: BTreeSet::from(["Friends".to_owned()]),
        }
    );
}

#[test]
fn places_and_colors_the_lists_of_a_layout_five_notebook_in_name_order_before_a_new_one() {
    let scratch = Scratch::new();
    let database = Database::open(&scratch.path().join("Sniffer.sqlite")).expect("a file");
    for layout in &super::LAYOUTS[..5] {
        database.execute(layout).expect("an older layout");
    }
    database
        .execute(
            "PRAGMA user_version = 5; \
             INSERT INTO lists(name) VALUES ('Watch'); \
             INSERT INTO lists(name) VALUES ('Crew'); \
             INSERT INTO lists(name) VALUES ('Friends');",
        )
        .expect("a layout five notebook");
    drop(database);
    let upgraded = File::Notebook.open(scratch.path()).expect("it upgrades");
    assert_eq!(
        edit(
            &upgraded,
            &Edit::MakeList(ListName::parse("Avoid").expect("a list name"))
        ),
        Ok(())
    );
    let colored: Vec<(String, ListColor)> = opened(&upgraded)
        .lists
        .saved()
        .iter()
        .map(|saved| (saved.name.text().to_owned(), saved.color))
        .collect();
    assert_eq!(
        colored,
        [
            ("Crew".to_owned(), ListColor::Blue),
            ("Friends".to_owned(), ListColor::Amber),
            ("Watch".to_owned(), ListColor::Violet),
            ("Avoid".to_owned(), ListColor::Red),
        ]
    );
}

#[test]
fn skips_and_counts_a_bad_row_in_every_table() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    database
        .execute(
            "INSERT INTO peers(address, label) VALUES ('203.0.113.7', 'Friend'); \
             INSERT INTO peers(address, label) VALUES ('not an address', 'Bad'); \
             INSERT INTO lists(name) VALUES ('Friends'); \
             INSERT INTO lists(name) VALUES (CAST(x'FF' AS TEXT)); \
             INSERT INTO lists(name) VALUES (' '); \
             INSERT INTO lists(name, color) VALUES ('Painted', 'plaid'); \
             INSERT INTO members(list, address) VALUES ('Friends', '203.0.113.7'); \
             INSERT INTO members(list, address) VALUES ('Friends', '-1'); \
             INSERT INTO rules(id, kind, value, note, is_on) VALUES (1, 'address', '203.0.113.7', NULL, 1); \
             INSERT INTO rules(id, kind, value, note, is_on) VALUES (2, 'colour', 'red', NULL, 1); \
             INSERT INTO settings(name, value) VALUES ('adapter', CAST(x'FF' AS TEXT));",
        )
        .expect("bad rows in each of the five tables");
    let loaded = load(&database).expect("it reads the good rows");
    assert_eq!(loaded.skipped, 7);
    assert_eq!(
        notes(&loaded, FRIEND.into()),
        PeerNotes {
            label: Some("Friend".to_owned()),
            note: None,
            lists: BTreeSet::from(["Friends".to_owned()]),
        }
    );
    assert_eq!(loaded.lists.names().collect::<Vec<_>>(), ["Friends"]);
    assert_eq!(
        kept(&loaded),
        [(RuleId(1), Target::Address(FRIEND.into()), true)]
    );
    assert_eq!(loaded.settings.choice(), &Choice::Automatic);
}

#[test]
fn reads_each_alert_as_off_unless_its_row_says_on() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    assert_eq!(
        opened(&database).settings.alerts(),
        AlertSettings::default()
    );
    for (name, value) in [
        ("alert-new-peer", "on"),
        ("alert-listed-peer", "maybe"),
        ("alert-new-device", "OFF"),
        ("alert-line-loss", " On "),
        ("alert-from-a-newer-sniffer", "on"),
    ] {
        database
            .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
            .expect("an insert")
            .run(&[Value::Text(name), Value::Text(value)])
            .expect("SQLite stores the row");
    }
    let loaded = load(&database).expect("it reads the rows");
    assert_eq!(loaded.skipped, 0);
    assert_eq!(
        loaded.settings.alerts(),
        AlertSettings::default()
            .with(AlertKind::NewPeer, true)
            .with(AlertKind::LineLoss, true)
    );
}

#[test]
fn keeps_each_delivery_switch_and_the_volume_and_skips_a_row_it_cannot_read() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    let quieter = Volume::new(30).expect("30 is a volume");
    assert_eq!(
        edit(
            &database,
            &Edit::Set(vec![
                SettingValue::Alert {
                    kind: AlertKind::NewPeer,
                    is_enabled: true,
                },
                SettingValue::Delivery {
                    kind: AlertKind::NewPeer,
                    delivery: Delivery::Badge,
                    is_on: false,
                },
                SettingValue::Volume(quieter),
            ])
        ),
        Ok(())
    );
    let names = read_settings(&database);
    assert!(names.contains(&("alert-new-peer-badge".to_owned(), "off".to_owned())));
    assert!(names.contains(&("alert-volume".to_owned(), "30".to_owned())));
    for (name, value) in [
        ("alert-line-loss-sound", "OFF"),
        ("alert-line-loss-chime", "off"),
        ("alert-lost-sound", "off"),
        ("alert-new-device-mark", "maybe"),
    ] {
        database
            .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
            .expect("an insert")
            .run(&[Value::Text(name), Value::Text(value)])
            .expect("SQLite stores the row");
    }
    assert_eq!(
        opened(&database).settings.alerts(),
        AlertSettings::default()
            .with(AlertKind::NewPeer, true)
            .with_delivery(AlertKind::NewPeer, Delivery::Badge, false)
            .with_delivery(AlertKind::LineLoss, Delivery::Sound, false)
            .with_volume(quieter)
    );
    database
        .prepare("UPDATE settings SET value = ? WHERE name = ?")
        .expect("an update")
        .run(&[Value::Text("101"), Value::Text("alert-volume")])
        .expect("SQLite stores the row");
    assert_eq!(
        opened(&database).settings.alerts().volume(),
        Volume::LOUDEST
    );
}

fn read_settings(database: &Database) -> Vec<(String, String)> {
    super::read(database, "SELECT name, value FROM settings", &[], |row| {
        Ok((row.required_text(0)?, row.required_text(1)?))
    })
    .expect("the settings read")
    .rows
}

#[test]
fn reads_whether_lookups_are_enabled_or_the_default_of_on() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    assert!(opened(&database).settings.is_lookups_enabled());
    assert_eq!(
        edit(&database, &Edit::from(SettingValue::Lookups(false))),
        Ok(())
    );
    assert!(!opened(&database).settings.is_lookups_enabled());
    database
        .prepare("UPDATE settings SET value = ? WHERE name = ?")
        .expect("an update")
        .run(&[Value::Text("maybe"), Value::Text("lookups-enabled")])
        .expect("SQLite stores the row");
    assert!(opened(&database).settings.is_lookups_enabled());
    assert_eq!(
        edit(&database, &Edit::from(SettingValue::Lookups(true))),
        Ok(())
    );
    assert!(opened(&database).settings.is_lookups_enabled());
}

#[test]
fn reads_the_line_target_or_the_default() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    assert_eq!(opened(&database).settings.line_target(), DEFAULT_TARGET);
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
        .expect("an insert")
        .run(&[Value::Text("line-target"), Value::Text("not an address")])
        .expect("SQLite stores the row");
    assert_eq!(opened(&database).settings.line_target(), DEFAULT_TARGET);
    let ipv6 = "2606:4700:4700::1111".parse().expect("an address");
    assert_eq!(
        edit(&database, &Edit::from(SettingValue::LineTarget(ipv6))),
        Ok(())
    );
    assert_eq!(opened(&database).settings.line_target(), ipv6);
}

#[test]
fn keeps_each_window_choice_by_name_and_skips_one_it_cannot_read() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    let word = |text| WindowWord::parse(text).expect("a word");
    for (name, value) in [("theme", "light"), ("rows", "compact"), ("theme", "dark")] {
        let choice = SettingValue::Window {
            name: word(name),
            value: word(value),
        };
        assert_eq!(edit(&database, &Edit::from(choice)), Ok(()));
    }
    database
        .prepare("INSERT INTO settings(name, value) VALUES (?, ?)")
        .expect("an insert")
        .run(&[Value::Text("window-accent"), Value::Text("Bright Red")])
        .expect("SQLite stores the row");
    assert_eq!(
        opened(&database).settings.window(),
        &BTreeMap::from([
            (word("rows"), word("compact")),
            (word("theme"), word("dark"))
        ])
    );
}

#[test]
fn skips_a_saved_rule_sniffer_cannot_read() {
    for (kind, value) in [("colour", "red"), ("type", "robots")] {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .prepare("INSERT INTO rules(kind, value, note, is_on) VALUES (?, ?, NULL, 1)")
            .expect("an insert")
            .run(&[Value::Text(kind), Value::Text(value)])
            .expect("SQLite stores the row");
        let loaded = load(&database).expect("it skips the row");
        assert_eq!(loaded.skipped, 1, "{kind} {value}");
        assert_eq!(loaded.rules.rules(), [], "{kind} {value}");
    }
}

#[test]
fn skips_a_saved_rule_without_a_number() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    database
        .prepare(
            "INSERT INTO rules(id, kind, value, note, is_on) VALUES (-1, 'type', 'hosting', NULL, 1)",
        )
        .expect("an insert")
        .run(&[])
        .expect("SQLite stores a negative number");
    let loaded = load(&database).expect("it skips the row");
    assert_eq!(loaded.skipped, 1);
    assert_eq!(loaded.rules.rules(), []);
}

#[test]
fn skips_a_stored_value_that_is_not_an_address() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    database
        .prepare("INSERT INTO peers(address, label) VALUES (?, 'x')")
        .expect("an insert")
        .run(&[Value::Text("203.0.113.7.8")])
        .expect("SQLite stores any text");
    let loaded = load(&database).expect("it skips the row");
    assert_eq!(loaded.skipped, 1);
    assert_eq!(loaded.notes.peers().count(), 0);
}

#[test]
fn a_missing_table_still_fails_the_load() {
    for table in ["peers", "rules", "settings"] {
        let scratch = Scratch::new();
        let database = File::Notebook.open(scratch.path()).expect("it opens");
        database
            .execute(&format!("DROP TABLE {table};"))
            .expect("a broken file");
        assert_eq!(
            load(&database).err().map(DatabaseError::into_failure),
            Some(DatabaseFailure::Said(Message::new(format!(
                "no such table: {table}"
            ))))
        );
    }
}

#[test]
fn an_edit_reports_a_missing_table() {
    let scratch = Scratch::new();
    let database = File::Notebook.open(scratch.path()).expect("it opens");
    database
        .execute("DROP TABLE peers;")
        .expect("a broken file");
    for edit in [
        Edit::Label {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Friend"),
        },
        Edit::Note {
            peer: FRIEND.into(),
            text: NonEmptyText::parse("Note"),
        },
    ] {
        assert_eq!(
            apply(&database, &edit).err(),
            Some(EditError::Failed(DatabaseFailure::Said(Message::new(
                "no such table: peers"
            )))),
            "{edit:?}"
        );
    }
    database
        .execute("DROP TABLE rules;")
        .expect("a broken file");
    assert_eq!(
        change_rule(&database, RuleId(1), true),
        Err(EditError::Failed(DatabaseFailure::Said(Message::new(
            "no such table: rules"
        ))))
    );
    assert_eq!(
        remove_rule(&database, RuleId(1)),
        Err(EditError::Failed(DatabaseFailure::Said(Message::new(
            "no such table: rules"
        ))))
    );
}
