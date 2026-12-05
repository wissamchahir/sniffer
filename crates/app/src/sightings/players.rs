use std::collections::HashMap;
use std::net::IpAddr;
use std::time::SystemTime;

use sniffer_engine::session::{Kind, State};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::text;
use unicode_width::UnicodeWidthStr as _;

use super::{process, shown_or_empty};
use crate::table;
use crate::wording::{self, UNKNOWN};

const NETWORK_WIDTH: usize = 24;
const LABEL_WIDTH: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ColumnSet {
    #[default]
    Players,
    All,
}

impl ColumnSet {
    pub(crate) fn named(name: &str) -> Option<Self> {
        let [players, all] = wording::COLUMN_SETS;
        if name.eq_ignore_ascii_case(players) {
            Some(Self::Players)
        } else if name.eq_ignore_ascii_case(all) {
            Some(Self::All)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    Peers,
    Joined,
    Paused,
    Unseen,
    Left,
    NoDirectLink,
}

#[derive(Debug, Default)]
pub(crate) struct Shown(HashMap<IpAddr, Group>);

impl Shown {
    pub(crate) fn remember(&mut self, sightings: &Sightings) {
        self.0 = sightings
            .rows
            .iter()
            .filter(|sighting| sighting.is_shown())
            .map(|sighting| (sighting.address, group(sighting, sightings.is_measured())))
            .collect();
    }

    fn mark(&self, address: IpAddr, group: Group) -> &'static str {
        match (self.0.get(&address).copied(), group) {
            (Some(Group::Left), Group::Left) => "",
            (_, Group::Left) => wording::LEFT_MARK,
            (None, _) | (Some(Group::Left), Group::Joined) => wording::NEW_MARK,
            _ => "",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct WatchTable<'view> {
    pub(crate) columns: ColumnSet,
    pub(crate) width: Option<usize>,
    pub(crate) shown: &'view Shown,
    pub(crate) places: super::Places,
}

struct Row<'sighting> {
    sighting: &'sighting Sighting,
    group: Group,
    mark: &'static str,
}

struct Column {
    heading: &'static str,
    drop_turn: Option<u8>,
    cell: fn(&Row<'_>, SystemTime) -> String,
}

pub(super) fn table(
    shown: &[&Sighting],
    now: SystemTime,
    is_measured: bool,
    watch: WatchTable<'_>,
) -> Vec<String> {
    let (services, players): (Vec<&Sighting>, Vec<&Sighting>) = shown
        .iter()
        .partition(|sighting| is_service(sighting, is_measured));
    let mut rows: Vec<Row<'_>> = players
        .into_iter()
        .map(|sighting| {
            let row_group = group(sighting, is_measured);
            Row {
                sighting,
                group: row_group,
                mark: watch.shown.mark(sighting.address, row_group),
            }
        })
        .collect();
    rows.sort_by_key(|row| row.group);
    let mut lines = Vec::new();
    if !rows.is_empty() {
        let mut fitted_lines = fitted(&rows, now, watch.width).into_iter();
        lines.extend(fitted_lines.next());
        let mut heading_group = None;
        for (row, line) in rows.iter().zip(fitted_lines) {
            if is_measured && heading_group != Some(row.group) {
                lines.push(wording::group_heading(
                    row.sighting.session.map(|session| session.state),
                ));
                heading_group = Some(row.group);
            }
            lines.push(line);
        }
    }
    if !services.is_empty() {
        lines.push(services_line(&services, watch.width));
    }
    lines
}

fn is_service(sighting: &Sighting, is_measured: bool) -> bool {
    is_measured
        && sighting
            .session
            .is_some_and(|session| matches!(session.kind, Kind::Service | Kind::Relay))
}

fn group(sighting: &Sighting, is_measured: bool) -> Group {
    if !is_measured {
        return Group::Peers;
    }
    match sighting.session.map(|session| session.state) {
        None => Group::Unseen,
        Some(State::Joined) => Group::Joined,
        Some(State::Paused) => Group::Paused,
        Some(State::Left) => Group::Left,
        Some(State::NoDirectLink) => Group::NoDirectLink,
    }
}

fn fitted(rows: &[Row<'_>], now: SystemTime, width: Option<usize>) -> Vec<String> {
    let mut columns = columns(rows);
    loop {
        let headings: Vec<&str> = columns.iter().map(|column| column.heading).collect();
        let lines = table::headed(
            &headings,
            rows.iter().map(|row| {
                columns
                    .iter()
                    .map(|column| (column.cell)(row, now))
                    .collect()
            }),
        );
        let is_fitting = width
            .is_none_or(|present_width| lines.iter().all(|line| line.width() <= present_width));
        let next_turn = columns.iter().filter_map(|column| column.drop_turn).min();
        match next_turn {
            Some(turn) if !is_fitting => columns.retain(|column| column.drop_turn != Some(turn)),
            _ => return lines,
        }
    }
}

fn services_line(services: &[&Sighting], width: Option<usize>) -> String {
    let mut addresses: Vec<String> = services
        .iter()
        .map(|sighting| text::address(sighting.address))
        .collect();
    loop {
        let line = wording::services(services.len(), &addresses);
        let is_fitting = width.is_none_or(|present_width| line.chars().count() <= present_width);
        if is_fitting || addresses.pop().is_none() {
            return line;
        }
    }
}

fn columns(rows: &[Row<'_>]) -> Vec<Column> {
    let [
        state,
        address,
        country,
        network,
        packets,
        last_packet,
        seen_before,
        label,
    ] = wording::PLAYER_HEADINGS;
    let mut columns = vec![
        Column {
            heading: state,
            drop_turn: None,
            cell: |row, _| row.mark.to_owned(),
        },
        Column {
            heading: address,
            drop_turn: None,
            cell: |row, _| text::address(row.sighting.address),
        },
        Column {
            heading: country,
            drop_turn: None,
            cell: |row, _| {
                row.sighting.country.as_ref().map_or_else(
                    || UNKNOWN.to_owned(),
                    |known| wording::shown(known.shown_name()),
                )
            },
        },
        Column {
            heading: network,
            drop_turn: Some(3),
            cell: |row, _| {
                row.sighting.network.as_ref().map_or_else(
                    || UNKNOWN.to_owned(),
                    |known| wording::cut(&wording::network_owner(known), NETWORK_WIDTH),
                )
            },
        },
        Column {
            heading: packets,
            drop_turn: None,
            cell: |row, now| {
                row.sighting.traffic.map_or_else(
                    || UNKNOWN.to_owned(),
                    |traffic| {
                        wording::packets_both_ways(&wording::PacketCounts {
                            received: traffic.received_rates.at(now).packets,
                            sent: traffic.sent_rates.at(now).packets,
                        })
                    },
                )
            },
        },
        Column {
            heading: last_packet,
            drop_turn: Some(4),
            cell: |row, now| {
                row.sighting.traffic.map_or_else(
                    || UNKNOWN.to_owned(),
                    |traffic| wording::short_ago(now, traffic.last_packet),
                )
            },
        },
        Column {
            heading: seen_before,
            drop_turn: Some(2),
            cell: |row, _| wording::seen_before_count(row.sighting.seen_before),
        },
    ];
    if rows.iter().any(|row| row.sighting.label.is_some()) {
        columns.push(Column {
            heading: label,
            drop_turn: Some(0),
            cell: |row, _| {
                wording::cut(&shown_or_empty(row.sighting.label.as_deref()), LABEL_WIDTH)
            },
        });
    }
    if rows.iter().any(|row| process(row.sighting).is_some()) {
        columns.push(Column {
            heading: wording::PROCESS_HEADING,
            drop_turn: Some(1),
            cell: |row, _| shown_or_empty(process(row.sighting)),
        });
    }
    columns
}
