use crate::menu::{Entry, Listing, Part};
use crate::palette::Command;
use crate::peers::Status;
use crate::wording;
use gpui::{Pixels, Point};
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::session::State;
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::watch::View;
use std::collections::BTreeMap;
use std::net::IpAddr;
use strum::VariantArray;

#[cfg(test)]
mod tests;

const MENU_WIDTH: f32 = 200.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Clear {
    Left,
    Table,
}

#[derive(Debug, Default)]
pub(crate) struct Cleared(BTreeMap<IpAddr, u32>);

impl Cleared {
    pub(crate) fn clear_left(&mut self, sightings: &mut Sightings) {
        for sighting in &sightings.rows {
            if let Some(session) = sighting.session
                && Status::of(sighting, sightings) == Status::Left
            {
                self.0.insert(sighting.address, session.rejoins);
            }
        }
        self.keep(sightings);
    }

    pub(crate) fn keep(&self, sightings: &mut Sightings) {
        sightings
            .rows
            .retain(|sighting| !self.has_cleared(sighting));
    }

    pub(crate) fn forget(&mut self) {
        self.0.clear();
    }

    fn has_cleared(&self, sighting: &Sighting) -> bool {
        sighting.session.is_some_and(|session| {
            session.state == State::Left && self.0.get(&sighting.address) == Some(&session.rejoins)
        })
    }
}

pub(crate) fn offered(view: &View) -> Vec<Clear> {
    let sightings = &view.sightings;
    let has_left = sightings
        .rows
        .iter()
        .any(|sighting| Status::of(sighting, sightings) == Status::Left);
    let can_clear_table =
        matches!(view.capture.state, CaptureState::Capturing { .. }) && !sightings.rows.is_empty();
    Clear::VARIANTS
        .iter()
        .copied()
        .filter(|clear| match clear {
            Clear::Left => has_left,
            Clear::Table => can_clear_table,
        })
        .collect()
}

pub(crate) fn menu(position: Point<Pixels>, offered: &[Clear]) -> Listing {
    let parts = if offered.is_empty() {
        vec![Part::Note(wording::NOTHING_TO_CLEAR)]
    } else {
        offered
            .iter()
            .map(|clear| Part::Entry(Entry::command(Command::Clear(*clear))))
            .collect()
    };
    Listing {
        position,
        width: MENU_WIDTH,
        parts,
    }
}
