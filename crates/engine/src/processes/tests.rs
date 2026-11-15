use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Endpoint, PortOwners, Process, ProcessName, Reading};

mod following;

const PC: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));

fn name(text: &str) -> ProcessName {
    ProcessName::new(text).expect("a process name")
}

fn owners(endpoints: &[(IpAddr, u16, u32)]) -> PortOwners {
    PortOwners::of(Reading {
        processes: vec![
            Process {
                id: 4,
                name: name("System"),
            },
            Process {
                id: 7_120,
                name: name("cs2.exe"),
            },
            Process {
                id: 9_300,
                name: name("Discord.exe"),
            },
        ],
        endpoints: endpoints
            .iter()
            .map(|&(address, port, process)| Endpoint {
                address,
                port,
                process,
            })
            .collect(),
    })
}

#[test]
fn names_a_process_by_its_whole_file_name_or_without_exe_in_any_case() {
    let game = name("cs2.exe");
    assert!(game.is_named(&name("CS2.EXE")));
    assert!(game.is_named(&name("cs2")));
    assert!(!game.is_named(&name("cs")));
    assert!(!game.is_named(&name("cs2.ex")));
    assert!(!name("exe").is_named(&name("e")));
    assert!(!name("cs2.dll").is_named(&name("cs2")));
    assert_eq!(ProcessName::new("  \t"), None);
    assert_eq!(name(" cs2.exe ").as_str(), "cs2.exe");
}

#[test]
fn finds_the_socket_bound_to_the_address_before_one_bound_to_every_address() {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let owners = owners(&[(any, 27_015, 9_300), (PC, 27_015, 7_120)]);
    assert_eq!(owners.owner(PC, 27_015), Some(&name("cs2.exe")));
    let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21));
    assert_eq!(owners.owner(other, 27_015), Some(&name("Discord.exe")));
    assert_eq!(owners.owner(PC, 27_016), None);
}

#[test]
fn falls_back_to_a_dual_stack_socket_and_never_to_another_address() {
    let any_ipv6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let other = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 21));
    let owners = owners(&[(other, 3_074, 9_300), (any_ipv6, 3_478, 7_120)]);
    assert_eq!(owners.owner(PC, 3_074), None);
    assert_eq!(owners.owner(PC, 3_478), Some(&name("cs2.exe")));
    let ipv6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    assert_eq!(owners.owner(ipv6, 3_478), Some(&name("cs2.exe")));
    let unnamed = PortOwners::of(Reading {
        processes: Vec::new(),
        endpoints: vec![Endpoint {
            address: PC,
            port: 3_074,
            process: 1,
        }],
    });
    assert_eq!(unnamed.owner(PC, 3_074), None);
}

#[test]
fn says_whether_a_process_of_that_name_runs() {
    let owners = owners(&[]);
    assert!(owners.is_running(&name("CS2")));
    assert!(!owners.is_running(&name("valorant")));
}
