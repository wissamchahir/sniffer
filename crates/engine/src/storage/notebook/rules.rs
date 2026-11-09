use std::fmt;

use crate::StaticText;
use crate::block::AddressBlock;
use crate::database::{Database, DatabaseError, Row, Value};
use crate::lists::hiding::{Rule, RuleBook, RuleId, Target};
use crate::lists::ip_types::IpType;
use crate::lists::{AS_PREFIX, AS_PREFIX_LOWERCASE};
use crate::location::AsNumber;

use super::{EditError, read};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKind {
    Address,
    Block,
    Network,
    Organization,
    Type,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleKey {
    kind: RuleKind,
    pattern: String,
}

struct RuleKindEntry {
    kind: RuleKind,
    name: StaticText<'static>,
    option: StaticText<'static>,
    expects: fn() -> String,
    parse: fn(&str) -> Option<Target>,
    show: fn(&str) -> String,
}

const RULE_KINDS: [RuleKindEntry; 5] = [
    RuleKindEntry {
        kind: RuleKind::Address,
        name: "address",
        option: "--hide-address",
        expects: || "an IP address".to_owned(),
        parse: |text| text.parse().ok().map(Target::Address),
        show: |pattern| format!("address {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Block,
        name: "block",
        option: "--hide-block",
        expects: || "an IP block like 203.0.113.0/24 or 2001:db8::/32".to_owned(),
        parse: |text| AddressBlock::try_from(text).ok().map(Target::Block),
        show: |pattern| format!("block {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Network,
        name: "network",
        option: "--hide-network",
        expects: || "an AS number like AS46555".to_owned(),
        parse: |text| {
            text.strip_prefix(AS_PREFIX)
                .or_else(|| text.strip_prefix(AS_PREFIX_LOWERCASE))
                .unwrap_or(text)
                .parse::<u32>()
                .ok()
                .map(AsNumber)
                .map(Target::Network)
        },
        show: |pattern| format!("network {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Organization,
        name: "organization",
        option: "--hide-organization",
        expects: || "an organization's name".to_owned(),
        parse: |text| (!text.trim().is_empty()).then(|| Target::Organization(text.to_owned())),
        show: |pattern| format!("organization {pattern}"),
    },
    RuleKindEntry {
        kind: RuleKind::Type,
        name: "type",
        option: "--hide-type",
        expects: || {
            format!(
                "one of {}",
                IpType::ALL
                    .iter()
                    .map(|ip_type| ip_type.key())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        },
        parse: |text| IpType::of(text).map(Target::Type),
        show: |pattern| {
            format!(
                "type {}",
                IpType::of(pattern).unwrap_or(IpType::Unknown).name()
            )
        },
    },
];

impl RuleKind {
    pub const ALL: [Self; 5] = [
        Self::Address,
        Self::Block,
        Self::Network,
        Self::Organization,
        Self::Type,
    ];

    fn entry(self) -> &'static RuleKindEntry {
        RULE_KINDS
            .iter()
            .find(|entry| entry.kind == self)
            .unwrap_or(&RULE_KINDS[0])
    }

    #[must_use]
    pub fn name(self) -> StaticText<'static> {
        self.entry().name
    }

    #[must_use]
    pub fn option(self) -> StaticText<'static> {
        self.entry().option
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn of_option(option: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.option() == option)
    }

    #[must_use]
    pub fn expects(self) -> String {
        (self.entry().expects)()
    }
}

impl RuleKey {
    #[must_use]
    pub fn of(target: &Target) -> Self {
        let (kind, pattern) = match target {
            Target::Address(address) => (RuleKind::Address, address.to_string()),
            Target::Block(block) => (RuleKind::Block, block.to_string()),
            Target::Network(network) => (
                RuleKind::Network,
                format!("{AS_PREFIX}{}", network.number()),
            ),
            Target::Organization(organization) => (RuleKind::Organization, organization.clone()),
            Target::Type(ip_type) => (RuleKind::Type, ip_type.key().to_owned()),
        };
        Self { kind, pattern }
    }

    #[must_use]
    pub fn target(&self) -> Option<Target> {
        (self.kind.entry().parse)(&self.pattern)
    }

    #[must_use]
    pub fn parse(kind: RuleKind, text: &str) -> Option<(Self, Target)> {
        let key = Self {
            kind,
            pattern: text.trim().to_owned(),
        };
        key.target().map(|target| (Self::of(&target), target))
    }

    #[must_use]
    pub fn from_entry(entry: &str) -> Option<Self> {
        let (kind, pattern) = entry.split_once(':')?;
        Self::parse(RuleKind::named(kind)?, pattern).map(|(key, _)| key)
    }

    #[must_use]
    pub fn entry(&self) -> String {
        format!("{}:{}", self.kind.name(), self.pattern)
    }
}

impl fmt::Display for RuleKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&(self.kind.entry().show)(&self.pattern))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Rules {
    book: RuleBook,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Added(Rule),
    Changed(Rule),
    Removed(RuleId),
}

impl Rules {
    pub(crate) fn load(database: &Database) -> Result<(Self, usize), DatabaseError> {
        let rules = read(
            database,
            "SELECT id, kind, value, is_on FROM rules ORDER BY id",
            &[],
            read_rule,
        )?;
        Ok((
            Self {
                book: RuleBook::from_rules(rules.rows),
            },
            rules.skipped,
        ))
    }

    pub(crate) fn apply(&mut self, change: Change) {
        match change {
            Change::Added(rule) => self.book.insert(rule),
            Change::Changed(rule) => self.book.update(&rule),
            Change::Removed(id) => self.book.remove(id),
        }
    }

    pub(crate) fn rules(&self) -> &[Rule] {
        self.book.rules()
    }

    pub(crate) fn book(&self) -> &RuleBook {
        &self.book
    }
}

fn read_rule(row: &Row<'_>) -> Result<Rule, DatabaseError> {
    let id = u64::try_from(row.required_integer(0)?)
        .map_err(|_| DatabaseError::refused("the storage holds a hide rule without a number"))?;
    let kind = RuleKind::named(&row.required_text(1)?).ok_or_else(|| {
        DatabaseError::refused("the storage holds a hide rule of an unknown kind")
    })?;
    let key = RuleKey {
        kind,
        pattern: row.required_text(2)?,
    };
    let target = key.target().ok_or_else(|| {
        DatabaseError::refused("the storage holds a hide rule Sniffer can't read")
    })?;
    Ok(Rule {
        id: RuleId(id),
        target,
        is_on: row.required_integer(3)? != 0,
    })
}

pub(crate) fn add(database: &Database, key: &RuleKey) -> Result<Rule, EditError> {
    let mut added = None;
    let outcome = database
        .prepare("INSERT INTO rules(kind, value, is_on) VALUES (?, ?, 1) RETURNING id, kind, value, is_on")?
        .rows(
            &[
                Value::Text(key.kind.name()),
                Value::Text(&key.pattern),
            ],
            |row| {
                added = Some(read_rule(row)?);
                Ok(())
            },
        );
    match outcome {
        Err(error) if error.is_constraint() => Err(EditError::DuplicateRule),
        written => {
            written?;
            added.ok_or_else(|| EditError::Failed("the stored rule came back empty".to_owned()))
        }
    }
}

pub(crate) fn change(database: &Database, id: RuleId, is_on: bool) -> Result<Rule, EditError> {
    let id = i64::try_from(id.0).map_err(|_| EditError::NoSuchRule)?;
    let mut found = None;
    let changed = database
        .prepare("UPDATE rules SET is_on = ? WHERE id = ? RETURNING id, kind, value, is_on")?
        .rows(
            &[Value::Integer(i64::from(is_on)), Value::Integer(id)],
            |row| {
                found = Some(read_rule(row)?);
                Ok(())
            },
        );
    changed?;
    found.ok_or(EditError::NoSuchRule)
}

pub(crate) fn remove(database: &Database, id: RuleId) -> Result<RuleId, EditError> {
    let number = i64::try_from(id.0).map_err(|_| EditError::NoSuchRule)?;
    let removed = database
        .prepare("DELETE FROM rules WHERE id = ?")?
        .run(&[Value::Integer(number)])?;
    if removed == 0 {
        Err(EditError::NoSuchRule)
    } else {
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{RuleKey, RuleKind};
    use crate::block::AddressBlock;
    use crate::lists::hiding::Target;
    use crate::lists::ip_types::IpType;
    use crate::location::AsNumber;

    #[test]
    fn gives_every_rule_kind_its_own_table_entry() {
        for kind in RuleKind::ALL {
            assert_eq!(kind.entry().kind, kind);
            assert_eq!(RuleKind::named(kind.name()), Some(kind));
            assert_eq!(RuleKind::of_option(kind.option()), Some(kind));
            assert!(kind.option().starts_with("--hide-"));
        }
    }

    #[test]
    fn reads_and_prints_every_rule_it_saves() {
        let targets = [
            Target::Address(Ipv4Addr::new(203, 0, 113, 7).into()),
            Target::Block(AddressBlock::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("a block")),
            Target::Network(AsNumber(46_555)),
            Target::Organization("Example Hosting".to_owned()),
            Target::Type(IpType::GameServer),
        ];
        for target in targets {
            let key = RuleKey::of(&target);
            assert_eq!(key.target(), Some(target));
        }
        assert_eq!(
            RuleKey::of(&Target::Network(AsNumber(46_555))).entry(),
            "network:AS46555"
        );
        for ip_type in IpType::ALL {
            let target = Target::Type(ip_type);
            let key = RuleKey::of(&target);
            assert_eq!(key.entry(), format!("type:{}", ip_type.key()));
            assert_eq!(
                RuleKey::parse(RuleKind::Type, ip_type.name())
                    .expect("a display name reads")
                    .1,
                target.clone()
            );
            assert_eq!(
                RuleKey::parse(RuleKind::Type, ip_type.key())
                    .expect("a kebab name reads")
                    .1,
                target
            );
        }
        assert_eq!(
            RuleKey::parse(RuleKind::Network, "46555")
                .expect("a bare AS number reads")
                .0
                .entry(),
            "network:AS46555"
        );
        assert_eq!(
            RuleKey::from_entry("network:AS46555")
                .expect("a confirmation reads")
                .to_string(),
            "network AS46555"
        );
        assert_eq!(
            RuleKey::of(&Target::Type(IpType::GameServer)).to_string(),
            "type Game server"
        );
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_target() -> impl Strategy<Value = Target> {
        prop_oneof![
            prop_oneof![
                any::<u32>().prop_map(|bits| IpAddr::V4(Ipv4Addr::from_bits(bits))),
                any::<u128>().prop_map(|bits| IpAddr::V6(Ipv6Addr::from_bits(bits))),
            ]
            .prop_map(Target::Address),
            prop_oneof![
                (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| {
                    AddressBlock::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
                }),
                (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| {
                    AddressBlock::new(Ipv6Addr::from_bits(bits), prefix_length).expect("a block")
                }),
            ]
            .prop_map(Target::Block),
            any::<u32>().prop_map(|number| Target::Network(AsNumber(number))),
            "[a-z][a-z ]{0,10}[a-z]".prop_map(Target::Organization),
            prop::sample::select(IpType::ALL.to_vec()).prop_map(Target::Type),
        ]
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_rule_it_writes(target in a_target()) {
            let key = RuleKey::of(&target);
            prop_assert_eq!(key.target(), Some(target.clone()));
            prop_assert_eq!(RuleKey::from_entry(&key.entry()), Some(key.clone()));
        }

        #[test]
        fn reads_any_rule_text_without_panicking(kind in prop::sample::select(RuleKind::ALL.to_vec()), text in any::<String>()) {
            let _ = RuleKey::parse(kind, &text);
            let _ = RuleKey::from_entry(&text);
        }
    }
}
