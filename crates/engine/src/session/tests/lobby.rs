use std::net::Ipv4Addr;
use std::ops::Range;
use std::time::{Instant, SystemTime};

use super::super::numbers::tests::REPORT;
use super::super::{Lobby, Numbers, Owner, Session};
use crate::datagram::{Datagram, Direction, Ports};
use crate::testing::at;

const GAME_PORT: u16 = 6672;
const COMPANY_PORT: u16 = 61_456;
const RELAY: [u8; 4] = [185, 56, 65, 10];
const GOODBYE: u16 = 67;
const CADENCE: u64 = 500;
const GOODBYE_FROM: u64 = 14_070;
const GOODBYE_SPREAD: u64 = 1_230;
const ABRUPT_TRAIL: u64 = 15_000;
const ONE_WAY_PACKETS: u64 = 18;
const ONE_WAY_LASTS: u64 = 4_200;
const DAY_END: u64 = 900_000;
const CHECK_EVERY: u64 = 2_500;

const DAY: [Shape; 6] = [
    Shape {
        burst: 10..11,
        players: 28,
        sony: 0,
        joins: &[5_840, 31_970, 36_170],
        leaves: &[1_440, 5_460, 11_340, 25_760],
        abrupt: &[],
        one_way: 0,
        stop: Some(48_900),
    },
    Shape {
        burst: 51_780..56_230,
        players: 27,
        sony: 0,
        joins: &[
            114_220, 136_910, 154_860, 206_710, 225_290, 226_600, 279_580, 325_530, 337_440,
            394_590, 439_810, 471_770, 501_900, 503_440, 618_850,
        ],
        leaves: &[
            93_450, 120_120, 147_610, 200_020, 222_580, 272_460, 308_870, 320_270, 385_770,
            426_630, 455_190, 456_750, 459_570, 496_800, 601_440,
        ],
        abrupt: &[601_440],
        one_way: 1,
        stop: Some(622_570),
    },
    Shape {
        burst: 626_580..629_390,
        players: 22,
        sony: 2,
        joins: &[
            670_670, 674_820, 675_120, 678_560, 684_600, 687_670, 691_970,
        ],
        leaves: &[644_060, 682_900],
        abrupt: &[644_060],
        one_way: 0,
        stop: Some(695_150),
    },
    Shape {
        burst: 699_190..700_800,
        players: 10,
        sony: 0,
        joins: &[],
        leaves: &[733_350, 733_450],
        abrupt: &[],
        one_way: 4,
        stop: Some(746_200),
    },
    Shape {
        burst: 749_980..751_730,
        players: 27,
        sony: 0,
        joins: &[768_590],
        leaves: &[791_600, 794_350, 795_950, 809_350, 840_400],
        abrupt: &[],
        one_way: 1,
        stop: Some(855_300),
    },
    Shape {
        burst: 859_100..860_470,
        players: 28,
        sony: 0,
        joins: &[895_500],
        leaves: &[879_520],
        abrupt: &[],
        one_way: 0,
        stop: None,
    },
];

struct Shape {
    burst: Range<u64>,
    players: usize,
    sony: usize,
    joins: &'static [u64],
    leaves: &'static [u64],
    abrupt: &'static [u64],
    one_way: usize,
    stop: Option<u64>,
}

#[derive(Clone, Copy)]
struct Heard {
    at: u64,
    remote: [u8; 4],
    direction: Direction,
    bytes: u16,
    owner: Owner,
    port: u16,
}

struct Player {
    remote: [u8; 4],
    owner: Owner,
    start: u64,
    end: u64,
    goodbye: Option<u64>,
    is_abrupt: bool,
}

impl Player {
    fn is_joined_at(&self, moment: u64) -> bool {
        self.start <= moment && self.goodbye.is_none_or(|goodbye| goodbye > moment)
    }

    fn heard(&self) -> Vec<Heard> {
        let packet = |at, direction, bytes| Heard {
            at,
            remote: self.remote,
            direction,
            bytes,
            owner: self.owner,
            port: GAME_PORT,
        };
        let mut heard: Vec<Heard> = (self.start..=self.end)
            .step_by(usize::try_from(CADENCE).unwrap_or(1))
            .flat_map(|moment| {
                [Direction::Sent, Direction::Received]
                    .map(|direction| packet(moment, direction, 120))
            })
            .collect();
        if let Some(goodbye) = self.goodbye {
            if self.is_abrupt {
                heard.extend(
                    (self.end..goodbye.saturating_sub(CADENCE))
                        .step_by(usize::try_from(CADENCE).unwrap_or(1))
                        .skip(1)
                        .map(|moment| packet(moment, Direction::Sent, 120)),
                );
            } else {
                heard.push(packet(goodbye, Direction::Received, GOODBYE));
            }
            heard.push(packet(goodbye.saturating_add(10), Direction::Sent, GOODBYE));
        }
        heard
    }
}

fn address(lobby: usize, group: u8, index: usize) -> [u8; 4] {
    [
        81,
        u8::try_from(lobby).unwrap_or(0).saturating_add(20),
        group,
        u8::try_from(index).unwrap_or(u8::MAX),
    ]
}

fn players(lobby: usize, shape: &Shape) -> Vec<Player> {
    let burst_players = shape.players.saturating_add(shape.sony);
    let end = shape.stop.unwrap_or(DAY_END);
    let spread = shape.burst.end.saturating_sub(shape.burst.start);
    let mut players: Vec<Player> = (0..burst_players)
        .map(|index| {
            let leave = shape.leaves.get(index).copied();
            let is_sony = index >= shape.players;
            Player {
                remote: if is_sony {
                    [
                        104,
                        142,
                        u8::try_from(lobby).unwrap_or(0),
                        u8::try_from(index).unwrap_or(0),
                    ]
                } else {
                    address(lobby, 1, index)
                },
                owner: if is_sony {
                    Owner::PartyHost
                } else {
                    Owner::Unlisted
                },
                start: shape.burst.start.saturating_add(
                    spread
                        .saturating_mul(u64::try_from(index).unwrap_or(0))
                        .checked_div(u64::try_from(burst_players).unwrap_or(1))
                        .unwrap_or(0),
                ),
                end: leave.unwrap_or(end),
                goodbye: None,
                is_abrupt: leave.is_some_and(|left| shape.abrupt.contains(&left)),
            }
        })
        .collect();
    players.extend(shape.joins.iter().enumerate().map(|(index, join)| Player {
        remote: address(lobby, 2, index),
        owner: Owner::Unlisted,
        start: *join,
        end,
        goodbye: None,
        is_abrupt: false,
    }));
    let mut leaving = 0_u64;
    for player in &mut players {
        player.goodbye = if player.is_abrupt {
            Some(player.end.saturating_add(ABRUPT_TRAIL))
        } else if player.end < end {
            Some(player.end.saturating_add(GOODBYE_FROM))
        } else {
            shape.stop.map(|stop| {
                leaving = leaving.saturating_add(41);
                stop.saturating_add(GOODBYE_FROM)
                    .saturating_add(leaving % GOODBYE_SPREAD)
            })
        };
    }
    players
}

fn others(lobby: usize, shape: &Shape) -> Vec<Heard> {
    let relay = |at, direction| Heard {
        at,
        remote: RELAY,
        direction,
        bytes: 200,
        owner: Owner::Company,
        port: COMPANY_PORT,
    };
    let mut heard: Vec<Heard> = (shape.burst.start.saturating_add(1_200)
        ..shape.burst.start.saturating_add(2_400))
        .step_by(100)
        .flat_map(|moment| {
            [
                relay(moment, Direction::Sent),
                relay(moment, Direction::Received),
            ]
        })
        .collect();
    for index in 0..shape.one_way {
        heard.extend((0..ONE_WAY_PACKETS).map(|packet| {
            Heard {
                at: shape.burst.start.saturating_add(300).saturating_add(
                    packet
                        .saturating_mul(ONE_WAY_LASTS)
                        .checked_div(ONE_WAY_PACKETS.saturating_sub(1))
                        .unwrap_or(0),
                ),
                remote: address(lobby, 3, index),
                direction: Direction::Sent,
                bytes: 120,
                owner: Owner::Unlisted,
                port: GAME_PORT,
            }
        }));
    }
    heard
}

fn hear(session: &mut Session, heard: Heard) {
    session.hear(
        Datagram {
            local: Ipv4Addr::new(192, 168, 137, 151).into(),
            ports: Ports {
                local: GAME_PORT,
                remote: heard.port,
            },
            direction: heard.direction,
            bytes: heard.bytes,
            time: at(heard.at),
            ..Datagram::sample(Ipv4Addr::from(heard.remote).into())
        },
        heard.owner,
        Instant::now(),
    );
}

fn expected_since(moment: u64) -> Option<u64> {
    let mut since = None;
    for (index, shape) in DAY.iter().enumerate() {
        let settled = match index.checked_sub(1).and_then(|previous| DAY.get(previous)) {
            None => shape.burst.start,
            Some(previous) => previous.stop?.saturating_add(GOODBYE_FROM + GOODBYE_SPREAD),
        };
        if moment >= settled {
            since = Some(shape.burst.start);
        }
    }
    since
}

fn is_switching(moment: u64) -> bool {
    DAY.iter().filter_map(|shape| shape.stop).any(|stop| {
        (stop.saturating_add(GOODBYE_FROM)..=stop.saturating_add(GOODBYE_FROM + GOODBYE_SPREAD))
            .contains(&moment)
    })
}

#[test]
fn the_lobby_follows_the_five_switches_of_the_day_recording_and_counts_its_players() {
    let everyone: Vec<Player> = DAY
        .iter()
        .enumerate()
        .flat_map(|(lobby, shape)| players(lobby, shape))
        .collect();
    let mut heard: Vec<Heard> = everyone.iter().flat_map(Player::heard).collect();
    heard.extend(
        DAY.iter()
            .enumerate()
            .flat_map(|(lobby, shape)| others(lobby, shape)),
    );
    heard.sort_by_key(|packet| packet.at);
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    session.start();
    let mut next = heard.iter().peekable();
    let mut sinces: Vec<SystemTime> = Vec::new();
    for moment in (0..=DAY_END).step_by(usize::try_from(CHECK_EVERY).unwrap_or(1)) {
        while let Some(packet) = next.next_if(|packet| packet.at <= moment) {
            hear(&mut session, *packet);
        }
        let lobby = session.lobby();
        let present = session
            .players()
            .filter(|track| !track.presence.is_left())
            .count();
        assert_eq!(
            session
                .player_seconds(Instant::now())
                .values
                .last()
                .copied()
                .unwrap_or_default(),
            present,
            "at {moment} ms"
        );
        if let Some(Lobby { since, .. }) = lobby
            && sinces.last() != Some(&since)
        {
            sinces.push(since);
        }
        if is_switching(moment) {
            continue;
        }
        let joined = everyone
            .iter()
            .filter(|player| player.is_joined_at(moment))
            .count();
        assert_eq!(
            lobby.map(|counted| (counted.since, counted.players)),
            expected_since(moment).map(|since| (at(since), joined)),
            "at {moment} ms"
        );
    }
    assert_eq!(
        sinces,
        DAY.iter()
            .map(|shape| at(shape.burst.start))
            .collect::<Vec<_>>()
    );
    for (lobby, counted) in [(2, 22), (3, 8)] {
        let settled = DAY
            .get(lobby - 1)
            .and_then(|previous| previous.stop)
            .expect("a lobby before")
            + GOODBYE_FROM
            + GOODBYE_SPREAD;
        let players = everyone
            .iter()
            .filter(|player| player.is_joined_at(settled))
            .count();
        assert!(players.abs_diff(counted) <= 2, "{lobby}: {players}");
    }
}

fn play(session: &mut Session, remote: [u8; 4], milliseconds: Range<u64>) {
    for moment in milliseconds.step_by(usize::try_from(CADENCE).unwrap_or(1)) {
        for direction in [Direction::Sent, Direction::Received] {
            hear(
                session,
                Heard {
                    at: moment,
                    remote,
                    direction,
                    bytes: 120,
                    owner: Owner::Unlisted,
                    port: GAME_PORT,
                },
            );
        }
    }
}

fn say_goodbye(session: &mut Session, remote: [u8; 4], moment: u64) {
    hear(
        session,
        Heard {
            at: moment,
            remote,
            direction: Direction::Received,
            bytes: GOODBYE,
            owner: Owner::Unlisted,
            port: GAME_PORT,
        },
    );
}

#[test]
fn half_the_lobby_leaving_is_no_switch_and_more_than_half_is() {
    let [first, second, third] = [address(0, 1, 0), address(0, 1, 1), address(0, 2, 0)];
    let mut session = Session::new(Numbers::read(REPORT).expect("the report reads"));
    session.start();
    play(&mut session, first, 0..20_000);
    play(&mut session, second, 1_000..30_000);
    say_goodbye(&mut session, first, 34_000);
    assert_eq!(
        session.lobby(),
        Some(Lobby {
            since: at(0),
            players: 1,
            no_direct_link: 0
        })
    );
    say_goodbye(&mut session, second, 44_000);
    assert_eq!(session.lobby(), None);
    play(&mut session, third, 50_000..53_000);
    assert_eq!(
        session.lobby(),
        Some(Lobby {
            since: at(50_000),
            players: 1,
            no_direct_link: 0
        })
    );
}
