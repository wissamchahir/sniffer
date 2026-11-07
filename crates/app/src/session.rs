use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;

use sniffer_engine::session::{EveryAddressUnlisted, Kind, Numbers, Session, State};
use sniffer_engine::sniffer::Sniffer;

use crate::command::{Failure, unable_to_start};

pub(crate) type Sessions = HashMap<Ipv4Addr, String>;

pub(crate) fn measure(sniffer: &mut Sniffer, report: &str) -> Result<(), Failure> {
    let text = fs::read_to_string(report).map_err(|error| {
        Failure::Unable(format!(
            "Sniffer couldn't read the report {report}: {error}"
        ))
    })?;
    let numbers = Numbers::read(&text).map_err(|refusal| {
        Failure::Unable(format!(
            "Sniffer won't run the session model on {report}: {refusal}."
        ))
    })?;
    sniffer
        .measure(numbers, Box::new(EveryAddressUnlisted))
        .map_err(|error| unable_to_start(&error))
}

pub(crate) fn sessions(sniffer: &Sniffer) -> Option<Sessions> {
    sniffer
        .session
        .as_ref()
        .map(|session| session.read(describe))
}

fn describe(session: &Session) -> Sessions {
    session
        .peers()
        .map(|peer| (peer.address, label(peer.kind, peer.state, peer.rejoins)))
        .collect()
}

fn label(kind: Kind, state: State, rejoins: u32) -> String {
    let kind = match kind {
        Kind::Unconfirmed => "Unconfirmed",
        Kind::Player => "Player",
        Kind::Relay => "Relay",
        Kind::Service => "Service",
    };
    let state = match state {
        State::Active => "active".to_owned(),
        State::Quiet => "quiet".to_owned(),
        State::BehindRelay(relay) => format!("behind relay {relay}"),
        State::Left => "left".to_owned(),
        State::Paused => "paused".to_owned(),
    };
    let rejoins = match rejoins {
        0 => String::new(),
        1 => ", 1 rejoin".to_owned(),
        rejoins => format!(", {rejoins} rejoins"),
    };
    format!("{kind}, {state}{rejoins}")
}

pub(crate) fn column(sessions: Option<&Sessions>, address: Ipv4Addr) -> String {
    sessions.map_or_else(
        || "Unmeasured".to_owned(),
        |sessions| {
            sessions
                .get(&address)
                .cloned()
                .unwrap_or_else(|| "New".to_owned())
        },
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use sniffer_engine::session::{Kind, State};

    use super::label;

    #[test]
    fn names_each_kind_state_and_rejoin_count() {
        let relay = Ipv4Addr::new(185, 56, 65, 10);
        assert_eq!(
            [
                label(Kind::Relay, State::Quiet, 0),
                label(Kind::Service, State::Left, 1),
                label(Kind::Player, State::BehindRelay(relay), 2),
                label(Kind::Unconfirmed, State::Paused, 0),
            ],
            [
                "Relay, quiet",
                "Service, left, 1 rejoin",
                "Player, behind relay 185.56.65.10, 2 rejoins",
                "Unconfirmed, paused",
            ]
        );
    }
}
