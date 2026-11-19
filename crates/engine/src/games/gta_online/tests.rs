use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use crate::analysis::owner;
use crate::block::Subnet;
use crate::hiding::{Refusal, Target, approve};
use crate::lists::Lists;
use crate::lists::ip_types::{
    Answer, CompanyNetwork, Hostname, IpType, LookupAnswers, Matched, Registered,
};
use crate::location::{AsNumber, Location, Locations, NetworkName};
use crate::session::Owner;

const RELAY: Ipv4Addr = Ipv4Addr::new(104, 255, 104, 10);
const TERMS: [&str; 5] = ["gta", "rockstar", "take-two", "take two", "grand theft"];
const SEARCHED: [&str; 3] = ["crates", "fuzz", "scripts"];

struct Unanswered;

impl LookupAnswers for Unanswered {
    fn hostname(&self, _address: IpAddr) -> Answer<Hostname<'_>> {
        Answer::Nothing
    }

    fn registered(&self, _address: IpAddr) -> Answer<&Registered> {
        Answer::Nothing
    }
}

fn rockstar(network: u32) -> CompanyNetwork {
    CompanyNetwork {
        company: "Rockstar".to_owned(),
        network: AsNumber(network),
    }
}

fn warning(target: Target) -> Option<Vec<CompanyNetwork>> {
    match approve(vec![target], &[], &Locations::built_in()) {
        Ok(_) => None,
        Err(Refusal::Unconfirmed { networks, .. }) => Some(networks),
        Err(Refusal::Stray(stray)) => panic!("no confirmation was given, yet {stray:?} strays"),
    }
}

#[test]
fn counts_rockstar_s_networks_as_a_game_company() {
    for number in [46_555, 202_021] {
        let location = Location {
            country: None,
            network: Some(NetworkName {
                number: AsNumber(number),
                name: String::new(),
            }),
        };
        assert_eq!(owner(&location), Owner::Company, "AS{number}");
    }
}

#[test]
fn types_rockstar_s_relay_as_its_game_server() {
    let observed = Lists::default().observe(RELAY, &Unanswered);
    let typing = observed.classification.typing();
    assert_eq!(typing.ip_type, IpType::GameServer);
    assert_eq!(
        typing.matched,
        Matched::Company {
            name: "Rockstar".into(),
            network: AsNumber(46_555),
        }
    );
}

#[test]
fn warns_before_a_rule_hides_rockstar_s_networks() {
    let relay = Subnet::new(Ipv4Addr::new(104, 255, 104, 0), 24).expect("a block");
    for target in [
        Target::Network(AsNumber(46_555)),
        Target::Address(RELAY.into()),
        Target::Block(relay),
    ] {
        assert_eq!(warning(target), Some(vec![rockstar(46_555)]));
    }
    assert_eq!(
        warning(Target::Organization("Rockstar".to_owned())),
        Some(vec![rockstar(46_555), rockstar(202_021)])
    );
}

#[test]
fn lists_rockstar_s_networks_first_among_the_game_servers() {
    let every = warning(Target::Type(IpType::GameServer)).expect("game servers warn");
    assert_eq!(every.len(), 8);
    assert_eq!(
        every.get(..2),
        Some([rockstar(46_555), rockstar(202_021)].as_slice())
    );
}

fn files_under(top: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut folders = vec![top.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(&folder).expect("the folder reads") {
            let path = entry.expect("the entry reads").path();
            if path.is_dir() {
                if path.file_name().is_none_or(|name| name != "target") {
                    folders.push(path);
                }
            } else {
                files.push(path);
            }
        }
    }
    files
}

fn files_naming_the_game() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    SEARCHED
        .iter()
        .flat_map(|folder| files_under(&root.join(folder)))
        .filter(|path| {
            fs::read_to_string(path).is_ok_and(|text| {
                let lowercase = text.to_lowercase();
                TERMS.iter().any(|term| lowercase.contains(term))
            })
        })
        .map(|path| {
            path.strip_prefix(&root)
                .expect("the file is under the repository")
                .to_path_buf()
        })
        .collect()
}

#[test]
fn names_the_game_only_inside_its_own_member() {
    let games = Path::new("crates/engine/src/games");
    let member = games.join("gta_online");
    let (inside, outside): (Vec<PathBuf>, Vec<PathBuf>) =
        files_naming_the_game().into_iter().partition(|path| {
            path.starts_with(&member)
                || *path == games.join("gta_online.rs")
                || *path == games.with_extension("rs")
        });
    assert!(outside.is_empty(), "{outside:?}");
    assert!(
        inside.contains(&member.join("network-tables.json")),
        "{inside:?}"
    );
}
