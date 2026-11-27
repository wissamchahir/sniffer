use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::iter;
use std::net::IpAddr;
use std::time::Instant;

use super::Facts;
use crate::recording::{Entry, ReadError, Runs, entries, typed_count};
use crate::session::{Numbers, Owner, Owners, Session};
use crate::time::microseconds_since_epoch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypedCount {
    pub at: u64,
    pub typed: u32,
    pub players: Option<usize>,
    pub no_direct_link: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LobbyStretch {
    pub since: u64,
    pub players: usize,
    pub typed: Vec<TypedCount>,
}

#[derive(Debug)]
struct SeriesOwners(HashMap<IpAddr, Owner>);

impl Owners for SeriesOwners {
    fn owner(&self, address: IpAddr) -> Owner {
        self.0.get(&address).copied().unwrap_or(Owner::Unlisted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    since: u64,
    players: usize,
    no_direct_link: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    at: u64,
    held: Option<Held>,
}

pub fn lobbies(
    facts: &Facts,
    numbers: Numbers,
    input: impl BufRead,
) -> Result<Vec<LobbyStretch>, ReadError> {
    let owners = SeriesOwners(
        facts
            .series
            .iter()
            .map(|series| (series.address, series.owner))
            .collect(),
    );
    let mut session = Session::new(numbers);
    let mut runs = Runs::new();
    let mut steps: Vec<Step> = Vec::new();
    let mut typed: Vec<(u64, u32)> = Vec::new();
    for read in entries(input) {
        let entry = match read {
            Ok(entry) => entry,
            Err(ReadError::Cut { .. }) => break,
            Err(error) => return Err(error),
        };
        let at = microseconds_since_epoch(entry.time());
        if let Some(lifecycle) = runs.track(&entry)? {
            session.apply(lifecycle, entry.time(), Instant::now());
        }
        if let Entry::Datagram(datagram) = entry {
            session.hear(datagram, owners.owner(datagram.remote), Instant::now());
        } else if let Entry::Note { note, .. } = &entry {
            typed.extend(typed_count(&note.to_string()).map(|count| (at, count)));
        }
        let held = session
            .lobby()
            .filter(|_| session.is_live())
            .map(|lobby| Held {
                since: microseconds_since_epoch(lobby.since),
                players: lobby.players,
                no_direct_link: lobby.no_direct_link,
            });
        if steps.last().is_none_or(|step| step.held != held) {
            steps.push(Step { at, held });
        }
    }
    Ok(stretches(
        &steps,
        &typed,
        facts.extent.map_or_default(|extent| extent.last),
    ))
}

fn stretches(steps: &[Step], typed: &[(u64, u32)], end: u64) -> Vec<LobbyStretch> {
    let mut sinces: Vec<u64> = Vec::new();
    for held in steps.iter().filter_map(|step| step.held) {
        if sinces.last() != Some(&held.since) {
            sinces.push(held.since);
        }
    }
    let held_at = |at: u64| {
        let index = steps.partition_point(|step| step.at <= at).checked_sub(1)?;
        steps.get(index)?.held
    };
    sinces
        .iter()
        .enumerate()
        .filter_map(|(index, since)| {
            let next = sinces.get(index.saturating_add(1)).copied();
            let stop = next.unwrap_or(end);
            let mut held_for: BTreeMap<usize, u64> = BTreeMap::new();
            let ends = steps
                .iter()
                .skip(1)
                .map(|step| step.at)
                .chain(iter::once(end));
            for (step, step_end) in steps.iter().zip(ends) {
                let Some(held) = step.held else {
                    continue;
                };
                let from = step.at.max(*since);
                let to = step_end.min(stop);
                if to > from {
                    let time = held_for.entry(held.players).or_insert(0);
                    *time = time.saturating_add(to.saturating_sub(from));
                }
            }
            let players = held_for
                .iter()
                .max_by_key(|(players, time)| (**time, **players))
                .map(|(players, _)| *players)?;
            Some(LobbyStretch {
                since: *since,
                players,
                typed: typed
                    .iter()
                    .filter(|(at, _)| {
                        *at >= *since && next.is_none_or(|next_since| *at < next_since)
                    })
                    .map(|(at, count)| TypedCount {
                        at: *at,
                        typed: *count,
                        players: held_at(*at).map(|held| held.players),
                        no_direct_link: held_at(*at).map_or(0, |held| held.no_direct_link),
                    })
                    .collect(),
            })
        })
        .collect()
}
