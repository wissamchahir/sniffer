use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::capture::Observation;
use crate::capturing::{PauseAnswer, ResumeAnswer};
use crate::charts::{PEER_SECONDS, Packets, Second, Shown, Until};
use crate::datagram::Datagram;
use crate::recording::{self, Entry};
use crate::service::Waited;
use crate::session::numbers::tests::REPORT;
use crate::session::{EveryAddressUnlisted, Numbers};
use crate::sniffer::{Need, Readiness, Sniffer};
use crate::testing::{ManualClock, Scratch, TestCapture, TestEngine, until};

const RECONNECT: &str = include_str!("../../../tests/recordings/reconnect.recording");
const PAUSE: Duration = Duration::from_secs(30);
const RECONNECTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 22);

fn recorded() -> Vec<Datagram> {
    recording::entries(Cursor::new(RECONNECT))
        .filter_map(|entry| {
            let Entry::Datagram(datagram) = entry.expect("the recording reads") else {
                return None;
            };
            Some(Datagram {
                remote: datagram.remote,
                ports: datagram.ports,
                direction: datagram.direction,
                bytes: datagram.bytes,
                time: datagram.time,
                ..Datagram::sample(datagram.remote)
            })
        })
        .collect()
}

fn total(seconds: &[Packets]) -> Packets {
    seconds
        .iter()
        .fold(Packets::default(), |sum, second| Packets {
            received: sum.received.saturating_add(second.received),
            sent: sum.sent.saturating_add(second.sent),
        })
}

fn replayed(engine: TestEngine) -> (Sniffer, Packets) {
    let capture = TestCapture::opened();
    let sniffer = engine
        .capturing(capture.clone())
        .build()
        .expect("the services start");
    assert_eq!(
        sniffer.ready(&[Need::Started(None)], None, &|| false),
        Readiness::Ready
    );
    let datagrams = recorded();
    let mut expected = Packets::default();
    for datagram in &datagrams {
        expected.count(datagram.direction);
    }
    assert!(
        datagrams
            .iter()
            .all(|datagram| datagram.remote == IpAddr::from(RECONNECTER))
    );
    assert!(capture.has_delivered_together(
        0,
        datagrams.into_iter().map(Observation::Datagram).collect()
    ));
    assert!(until(&sniffer, || {
        sniffer
            .peer_seconds(RECONNECTER.into())
            .is_some_and(|seconds| total(&seconds.values) == expected)
    }));
    assert_eq!(
        sniffer.ready(&[Need::Settled(None)], None, &|| false),
        Readiness::Ready
    );
    (sniffer, expected)
}

#[test]
fn charts_every_kept_packet_and_the_players_of_a_replay() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let (sniffer, expected) = replayed(
        TestEngine::default()
            .on(&clock)
            .keeping(&scratch)
            .with_session(
                Numbers::read(REPORT).expect("the report reads"),
                EveryAddressUnlisted,
            ),
    );
    let charts = sniffer.charts();
    assert_eq!(total(&charts.packets.values), expected);
    assert_eq!(charts.packets.values.len(), 68);
    let peer = sniffer
        .peer_seconds(RECONNECTER.into())
        .expect("the peer has seconds");
    assert_eq!(peer, charts.packets);
    let busiest = peer.values.iter().map(|second| second.received).max();
    let unknown = IpAddr::from(Ipv4Addr::new(192, 0, 2, 1));
    let whole = Shown {
        since: Second::default(),
        until: Until::LastPacket,
    };
    assert_eq!(
        Some(sniffer.busiest_received(
            &[(RECONNECTER.into(), whole), (unknown, whole)],
            PEER_SECONDS
        )),
        busiest
    );
    assert_eq!(
        sniffer.busiest_received(&[(unknown, whole)], PEER_SECONDS),
        0
    );
    let players = charts.players.expect("the session counts players");
    assert_eq!(players.last, charts.packets.last);
    assert_eq!(players.values.len(), charts.packets.values.len());
    let lobby = sniffer
        .sightings()
        .measured
        .and_then(|measured| measured.lobby)
        .map_or(0, |lobby| lobby.players);
    assert_eq!(players.values.last().copied(), Some(lobby));
    assert_eq!(
        sniffer.peer_seconds(Ipv4Addr::new(192, 0, 2, 1).into()),
        None
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn starts_a_returning_peer_s_stay_at_the_capture_second_of_its_return() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let (sniffer, _) = replayed(
        TestEngine::default()
            .on(&clock)
            .keeping(&scratch)
            .with_session(
                Numbers::read(REPORT).expect("the report reads"),
                EveryAddressUnlisted,
            ),
    );
    let session = sniffer
        .sightings()
        .rows
        .iter()
        .find(|row| row.address == IpAddr::from(RECONNECTER))
        .and_then(|row| row.session)
        .expect("the session knows the peer");
    assert_eq!(session.rejoins, 1);
    assert_eq!(session.stay_started, Second(66));
    let seconds = sniffer
        .peer_seconds(RECONNECTER.into())
        .expect("the peer has seconds");
    let stay = seconds.clone().since(session.stay_started);
    assert_eq!(stay.first(), Some(Second(66)));
    assert_eq!(stay.last, Second(67));
    assert_eq!(
        stay.values.as_slice(),
        seconds.values.get(66..).unwrap_or_default()
    );
    let busiest_of_stay = stay.values.iter().map(|second| second.received).max();
    let shown = Shown {
        since: session.stay_started,
        until: Until::LastPacket,
    };
    assert_eq!(
        Some(sniffer.busiest_received(&[(RECONNECTER.into(), shown)], PEER_SECONDS)),
        busiest_of_stay
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn charts_no_players_without_session_numbers() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let (sniffer, expected) = replayed(TestEngine::default().on(&clock).keeping(&scratch));
    let charts = sniffer.charts();
    assert_eq!(total(&charts.packets.values), expected);
    assert_eq!(charts.players, None);
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn stamps_each_echo_with_the_capture_second_so_a_pause_adds_none() {
    let scratch = Scratch::new();
    let clock = ManualClock::default();
    let (sniffer, _) = replayed(TestEngine::default().on(&clock).keeping(&scratch));
    let heard = sniffer.charts().packets.last;
    assert_eq!(heard, Second(67));
    assert!(matches!(
        sniffer.pause(),
        Waited::Ready(PauseAnswer::Paused(_))
    ));
    assert_eq!(
        sniffer.ready(&[Need::Settled(None)], None, &|| false),
        Readiness::Ready
    );
    clock.advance(PAUSE);
    assert_eq!(sniffer.charts().packets.last, heard);
    assert!(matches!(
        sniffer.resume(),
        Waited::Ready(ResumeAnswer::Resumed(_))
    ));
    assert!(until(&sniffer, || sniffer.line().sent == 2));
    let line = sniffer.line();
    let [started, resumed] = line.capture_echoes() else {
        panic!("the capture sent two echoes: {line:?}");
    };
    assert!(started.second <= heard);
    assert_eq!(resumed.second, heard);
    assert!(
        resumed
            .at
            .duration_since(started.at)
            .is_ok_and(|between| between >= PAUSE)
    );
    assert_eq!(sniffer.stop(), Ok(()));
}
