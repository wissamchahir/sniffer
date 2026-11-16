#[cfg(test)]
use std::time::Instant;

use super::Session;
#[cfg(test)]
use super::{Numbers, Owners};
#[cfg(test)]
use crate::recording::{Entry, ReadError, Runs};

impl Session {
    #[cfg(test)]
    fn replay(
        numbers: Numbers,
        entries: impl IntoIterator<Item = Entry>,
        owners: &dyn Owners,
    ) -> Result<Self, ReadError> {
        let mut session = Self::new(numbers);
        let mut runs = Runs::new();
        for entry in entries {
            if let Some(lifecycle) = runs.track(&entry)? {
                session.apply(lifecycle, entry.time(), Instant::now());
            }
            if let Entry::Datagram(datagram) = entry {
                session.has_rejoined(datagram, owners.owner(datagram.remote), Instant::now());
            }
        }
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::Ipv4Addr;

    use crate::VariantArray;
    use crate::adapter::{AdapterId, Origin};
    use crate::analysis;
    use crate::block::AddressBlock;
    use crate::capture::Statistics;
    use crate::capturing::RunNumber;
    use crate::datagram::{Datagram, Direction, Ports};
    use crate::location;
    use crate::message::Message;
    use crate::recording::{self, Entry, Note, Opening, ReadError, RunStatistics};
    use crate::session::numbers::tests::{REPORT, report_with};
    use crate::session::{
        EveryAddressUnlisted, Kind, Measurement, Numbers, Phase, Refusal, Session, State,
    };
    use crate::test_support::INTERNET_PEER;
    use crate::test_support::at;

    const THIS_COMPUTER: &str = include_str!("../../tests/recordings/this-pc.recording");
    const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];

    fn opening(run: RunNumber) -> Opening {
        Opening {
            run,
            origin: Origin::ThisComputer,
            network: AddressBlock::try_from("192.168.1.0/24").expect("a block"),
            adapter: AdapterId::of(crate::test_support::WI_FI_ID),
        }
    }

    fn played(remote: [u8; 4], milliseconds: std::ops::Range<u64>) -> Vec<Entry> {
        milliseconds
            .step_by(100)
            .flat_map(|moment| {
                Direction::VARIANTS.iter().map(move |&direction| {
                    Entry::Datagram(Datagram {
                        ports: Ports {
                            local: 6672,
                            remote: 6672,
                        },
                        direction,
                        bytes: 120,
                        time: at(moment),
                        ..Datagram::sample(Ipv4Addr::from(remote).into())
                    })
                })
            })
            .collect()
    }

    fn written_and_read(entries: &[Entry]) -> Vec<Entry> {
        let text: String = std::iter::once(recording::first_line())
            .chain(entries.iter().map(ToString::to_string))
            .flat_map(|line| [line, "\n".to_owned()])
            .collect();
        recording::entries(Cursor::new(text))
            .collect::<Result<Vec<_>, _>>()
            .expect("the recording reads")
    }

    #[test]
    fn replays_a_recording_as_the_live_model_runs_it() {
        let numbers = Numbers::read(&report_with(
            "Together count",
            Some("2 peers, from 1 relay switch, the fewest seen"),
        ))
        .expect("the report reads");
        let mut entries = vec![Entry::Started {
            time: at(0),
            opening: opening(RunNumber::of(1)),
        }];
        entries.extend(played(PLAYERS[0], 0..10_000));
        entries.extend(played(PLAYERS[1], 0..10_000));
        entries.push(Entry::Note {
            time: at(10_000),
            note: Note::new("playing").expect("a note"),
        });
        entries.extend(played(PLAYERS[2], 10_000..20_000));
        entries.push(Entry::Paused {
            time: at(20_000),
            run: RunNumber::of(1),
        });
        entries.push(Entry::Resumed {
            time: at(90_000),
            opening: opening(RunNumber::of(2)),
        });
        entries.extend(played(PLAYERS[2], 90_000..95_000));
        entries.push(Entry::Statistics {
            time: at(95_000),
            statistics: RunStatistics {
                run: RunNumber::of(2),
                statistics: Statistics {
                    received: 9,
                    dropped: 0,
                },
            },
        });
        entries.push(Entry::Closed {
            time: at(95_000),
            run: RunNumber::of(2),
        });
        entries.push(Entry::Ended { time: at(95_001) });
        let replayed = Session::replay(numbers, written_and_read(&entries), &EveryAddressUnlisted)
            .expect("the recording reads");
        let states = |session: &Session| -> Vec<(Kind, State)> {
            session
                .peers()
                .map(|peer| (peer.kind, peer.state))
                .collect()
        };
        assert_eq!(replayed.phase(), Phase::Closed);
        assert_eq!(
            states(&replayed),
            [
                (Kind::Player, State::Quiet),
                (Kind::Player, State::Quiet),
                (Kind::Player, State::Active)
            ]
        );
    }

    struct Listed;

    impl crate::session::Owners for Listed {
        fn owner(&self, address: std::net::IpAddr) -> crate::session::Owner {
            analysis::owner(&crate::test_support::recording_text::locate(address))
        }
    }

    #[test]
    fn the_service_burst_stream_lasts_was_measured_from_is_not_a_relay_stream() {
        use crate::test_support::recording_text::{RELAY, STARTED, line, packet, recording};
        let text = recording(&[
            line(0, STARTED),
            line(1000, "note home"),
            packet(2000, "sent", RELAY, 80),
            packet(2100, "received", RELAY, 80),
            packet(2200, "sent", RELAY, 80),
            line(3000, "note playing"),
            packet(3100, "sent", RELAY, 80),
            packet(3400, "received", RELAY, 80),
            line(4000, "note home"),
            line(5000, "closed 1"),
        ]);
        let section = analysis::tests::facts(&text).section(analysis::tests::prose);
        let measured = |name: &str| {
            section
                .lines()
                .find_map(|line| line.strip_prefix(&format!("- {name}: ")))
                .expect("a measured line")
                .to_owned()
        };
        assert!(measured("Stream lasts").starts_with("0.200000 s, "));
        assert!(measured("Stream gap").starts_with("0.300000 s, "));
        let report = report_with("Stream lasts", Some(&measured("Stream lasts"))).replace(
            "- Stream gap: 0.412 s, from 6 relay streams, the longest gap inside a relay stream",
            &format!("- Stream gap: {}", measured("Stream gap")),
        );
        let numbers = Numbers::read(&report).expect("the report reads");
        assert_eq!(
            numbers.stream_gap().amount(),
            std::time::Duration::from_millis(300)
        );
        let at_home = recording::entries(Cursor::new(text))
            .collect::<Result<Vec<_>, _>>()
            .expect("the recording reads")
            .into_iter()
            .take(5);
        let session = Session::replay(numbers, at_home, &Listed).expect("the recording replays");
        assert_eq!(
            session.peer(RELAY.into()).map(|peer| peer.kind),
            Some(Kind::Service)
        );
    }

    #[test]
    fn refuses_a_recording_whose_closed_names_another_run() {
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let entries = vec![
            Entry::Started {
                time: at(0),
                opening: opening(RunNumber::of(1)),
            },
            Entry::Closed {
                time: at(1_000),
                run: RunNumber::of(2),
            },
        ];
        assert_eq!(
            Session::replay(numbers, entries, &EveryAddressUnlisted),
            Err(ReadError::Run {
                named: RunNumber::of(2),
                open: Some(RunNumber::of(1)),
            })
        );
    }

    #[test]
    fn replays_the_pcs_own_traffic_and_refuses_the_numbers_it_could_not_measure() {
        let locations = location::Locations::built_in();
        let facts = analysis::gather(
            Cursor::new(THIS_COMPUTER),
            "this-pc.recording",
            &|address| locations.locate(address),
        )
        .expect("the recording is analysed");
        let section = facts.section(analysis::tests::prose);
        let why = section
            .lines()
            .find_map(|line| line.strip_prefix("- Quiet after: not measured, "))
            .unwrap_or_default()
            .to_owned();
        assert_eq!(
            Numbers::read(&section),
            Err(Refusal::NotMeasured {
                number: Measurement::QuietAfter,
                why: Message::new(why),
            })
        );
        let entries = recording::entries(Cursor::new(THIS_COMPUTER))
            .collect::<Result<Vec<_>, _>>()
            .expect("the recording reads");
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let session =
            Session::replay(numbers, entries, &EveryAddressUnlisted).expect("the recording reads");
        let peers: Vec<_> = session
            .peers()
            .map(|peer| {
                (
                    peer.address,
                    peer.kind,
                    peer.state,
                    peer.times.rejoins,
                    peer.latest.sent.packets,
                    peer.latest.received.bytes,
                )
            })
            .collect();
        assert_eq!(
            peers,
            [(
                INTERNET_PEER.into(),
                Kind::Player,
                State::Active,
                0,
                25,
                1_500
            )]
        );
        assert_eq!(session.phase(), Phase::Closed);
    }
}
