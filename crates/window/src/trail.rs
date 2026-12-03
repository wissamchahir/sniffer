use crate::filters::Filters;
use crate::sidebar::Place;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

const KEPT: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Way {
    Back,
    Forward,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Visit {
    pub(crate) place: Place,
    pub(crate) peer: Option<IpAddr>,
    pub(crate) filters: Filters,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Trail {
    back: Vec<Visit>,
    now: Option<Visit>,
    forward: Vec<Visit>,
}

impl Trail {
    pub(crate) fn see(&mut self, visit: Visit) {
        if self.now.as_ref() == Some(&visit) {
            return;
        }
        if let Some(left) = self.now.replace(visit) {
            keep(&mut self.back, left);
            self.forward.clear();
        }
    }

    pub(crate) fn can_go(&self, way: Way) -> bool {
        match way {
            Way::Back => !self.back.is_empty(),
            Way::Forward => !self.forward.is_empty(),
        }
    }

    pub(crate) fn go(&mut self, way: Way) -> Option<Visit> {
        let (from, to) = match way {
            Way::Back => (&mut self.back, &mut self.forward),
            Way::Forward => (&mut self.forward, &mut self.back),
        };
        let reached = from.pop()?;
        if let Some(left) = self.now.replace(reached.clone()) {
            keep(to, left);
        }
        Some(reached)
    }
}

fn keep(visits: &mut Vec<Visit>, visit: Visit) {
    visits.push(visit);
    if visits.len() > KEPT {
        visits.remove(0);
    }
}
