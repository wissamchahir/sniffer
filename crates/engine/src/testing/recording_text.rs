use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr};

use super::CONSOLE;
use crate::location::{AsNumber, Location, NetworkName};
use crate::recording::first_line;

pub const STARTED: &str = "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}";
pub const PLAYER: Ipv4Addr = Ipv4Addr::new(81, 12, 40, 7);
pub const RELAY: Ipv4Addr = Ipv4Addr::new(162, 254, 193, 1);
pub const VOICE: Ipv4Addr = Ipv4Addr::new(100, 42, 96, 9);

const GAME_PORT: u16 = 6672;
const COMPANY_PORT: u16 = 61_456;
const PARTY_CHAT_PORT: u16 = 49_152;
const FIRST_SECOND: u64 = 1_793_999_000;

#[must_use]
pub fn locate(address: IpAddr) -> Location {
    let IpAddr::V4(ipv4_address) = address else {
        return Location::default();
    };
    let named = |number, name: &str| {
        Some(NetworkName {
            number: AsNumber(number),
            name: name.to_owned(),
        })
    };
    Location {
        country: None,
        network: match ipv4_address {
            RELAY => named(32_590, "Valve Corporation"),
            VOICE => named(33_353, "Sony Interactive Entertainment"),
            _ => None,
        },
    }
}

#[must_use]
pub fn line(milliseconds: u64, rest: &str) -> String {
    format!(
        "{}.{:06} {rest}\n",
        FIRST_SECOND.saturating_add(milliseconds / 1000),
        (milliseconds % 1000).saturating_mul(1000)
    )
}

#[must_use]
pub fn packet_between(
    milliseconds: u64,
    direction: &str,
    ports: (u16, u16),
    remote: impl Display,
    bytes: u16,
) -> String {
    line(
        milliseconds,
        &format!(
            "{direction} {CONSOLE}:{} {remote}:{} {bytes} - - - - -",
            ports.0, ports.1
        ),
    )
}

fn ports(remote: &impl Display) -> (u16, u16) {
    let is_company = [RELAY, VOICE]
        .iter()
        .any(|address| address.to_string() == remote.to_string());
    let console_port = if remote.to_string() == VOICE.to_string() {
        PARTY_CHAT_PORT
    } else {
        GAME_PORT
    };
    (
        console_port,
        if is_company { COMPANY_PORT } else { GAME_PORT },
    )
}

#[must_use]
pub fn packet(milliseconds: u64, direction: &str, remote: impl Display, bytes: u16) -> String {
    packet_between(milliseconds, direction, ports(&remote), remote, bytes)
}

#[must_use]
pub fn packet_with_header(
    milliseconds: u64,
    direction: &str,
    remote: impl Display,
    bytes: u16,
    header: &str,
) -> String {
    let (console_port, port) = ports(&remote);
    line(
        milliseconds,
        &format!("{direction} {CONSOLE}:{console_port} {remote}:{port} {bytes} - {header}"),
    )
}

#[must_use]
pub fn ipv6_packet(milliseconds: u64, direction: &str) -> String {
    line(
        milliseconds,
        &format!(
            "{direction} {CONSOLE}:{GAME_PORT} [2606:4700:4700::1111]:{GAME_PORT} 100 - - - - -"
        ),
    )
}

#[must_use]
pub fn recording(lines: &[String]) -> String {
    format!("{}\n{}", first_line(), lines.concat())
}
