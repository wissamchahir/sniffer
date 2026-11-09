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
                session.apply(lifecycle);
            }
            if let Entry::Datagram(datagram) = entry {
                session.has_rejoined(datagram, owners.owner(datagram.remote));
            }
        }
        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::Ipv4Addr;
    use std::time::{Duration, SystemTime};

    use crate::adapter::{AdapterId, Origin};
    use crate::analysis::{self, numbers};
    use crate::block::AddressBlock;
    use crate::capture::Statistics;
    use crate::capturing::RunNumber;
    use crate::datagram::{AddressReading, Datagram, Direction, Ports};
    use crate::location;
    use crate::recording::{self, Entry, Note, Opening, ReadError, RunStatistics};
    use crate::session::numbers::tests::{REPORT, report_with};
    use crate::session::{
        EveryAddressUnlisted, Kind, Number, Numbers, Phase, Refusal, Session, State,
    };
    use crate::test_support::INTERNET_PEER;

    const THIS_COMPUTER: &str = include_str!("../../tests/recordings/this-pc.recording");
    const PLAYERS: [[u8; 4]; 3] = [[81, 12, 40, 7], [86, 4, 11, 200], [92, 170, 3, 9]];

    fn at(milliseconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH
            + Duration::from_secs(1_793_999_534)
            + Duration::from_millis(milliseconds)
    }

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
                [Direction::Sent, Direction::Received].map(|direction| {
                    Entry::Datagram(Datagram {
                        remote: Ipv4Addr::from(remote).into(),
                        reading: AddressReading::Ipv4Header,
                        local: Ipv4Addr::new(192, 168, 18, 17).into(),
                        hardware: None,
                        ports: Ports {
                            local: 6672,
                            remote: 6672,
                        },
                        direction,
                        bytes: 120,
                        time: at(moment),
                    })
                })
            })
            .collect()
    }

    fn written_and_read(entries: &[Entry]) -> Vec<Entry> {
        let text: String = std::iter::once(recording::first_line())
            .chain(entries.iter().map(ToString::to_string))
            .map(|line| line + "\n")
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
        let replayed = Session::replay(
            numbers.clone(),
            written_and_read(&entries),
            &EveryAddressUnlisted,
        )
        .expect("the recording reads");
        let mut live = Session::new(numbers);
        live.start();
        for entry in &entries {
            match entry {
                Entry::Datagram(datagram) => {
                    live.has_rejoined(*datagram, crate::session::Owner::Unlisted);
                }
                Entry::Paused { .. } => live.pause(),
                Entry::Resumed { .. } => live.resume(),
                Entry::Closed { .. } => live.close(),
                Entry::Started { .. }
                | Entry::Note { .. }
                | Entry::Statistics { .. }
                | Entry::Ended { .. } => {}
            }
        }
        let states = |session: &Session| -> Vec<(Kind, State)> {
            session
                .peers()
                .map(|peer| (peer.kind, peer.state))
                .collect()
        };
        assert_eq!(states(&replayed), states(&live));
        assert_eq!(replayed.phase(), live.phase());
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
        let section = numbers::section(&facts);
        let why = section
            .lines()
            .find_map(|line| line.strip_prefix("- Quiet after: not measured, "))
            .unwrap_or_default()
            .to_owned();
        assert_eq!(
            Numbers::read(&section),
            Err(Refusal::NotMeasured {
                number: Number::QuietAfter,
                why,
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
                    peer.rejoins,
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
