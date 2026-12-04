use gpui::{App, Modifiers};
use std::collections::BTreeSet;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Click {
    Only,
    Toggle,
    Extend,
}

impl Click {
    pub(crate) fn of(modifiers: Modifiers, application: &App) -> Self {
        if modifiers.secondary(application) {
            Self::Toggle
        } else if modifiers.shift {
            Self::Extend
        } else {
            Self::Only
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pane {
    Open,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selection {
    anchor: IpAddr,
    focus: IpAddr,
    others: BTreeSet<IpAddr>,
    pane: Pane,
}

impl Selection {
    pub(crate) fn one(address: IpAddr) -> Self {
        Self {
            anchor: address,
            focus: address,
            others: BTreeSet::new(),
            pane: Pane::Open,
        }
    }

    pub(crate) fn focus(&self) -> IpAddr {
        self.focus
    }

    pub(crate) fn pane(&self) -> Pane {
        self.pane
    }

    pub(crate) fn with_pane(self, pane: Pane) -> Self {
        Self { pane, ..self }
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        self.focus == address || self.others.contains(&address)
    }

    pub(crate) fn peers(&self) -> BTreeSet<IpAddr> {
        let mut peers = self.others.clone();
        peers.insert(self.focus);
        peers
    }

    pub(crate) fn after_click(
        current: Option<Self>,
        address: IpAddr,
        click: Click,
        order: &[IpAddr],
    ) -> Option<Self> {
        match (current, click) {
            (Some(selection), Click::Toggle) => selection.toggled(address),
            (Some(selection), Click::Extend) => Some(selection.extended(address, order)),
            (Some(_), Click::Only) | (None, _) => Some(Self::one(address)),
        }
    }

    fn toggled(mut self, address: IpAddr) -> Option<Self> {
        if self.focus == address {
            let next = self.others.pop_first()?;
            self.focus = next;
        } else if !self.others.remove(&address) {
            self.others.insert(self.focus);
            self.focus = address;
        }
        self.anchor = self.focus;
        self.pane = Pane::Open;
        Some(self)
    }

    fn extended(self, address: IpAddr, order: &[IpAddr]) -> Self {
        let place = |wanted: IpAddr| order.iter().position(|shown| *shown == wanted);
        let (Some(anchor), Some(end)) = (place(self.anchor), place(address)) else {
            return Self::one(address);
        };
        let range = order
            .get(anchor.min(end)..=anchor.max(end))
            .unwrap_or_default();
        Self {
            anchor: self.anchor,
            focus: address,
            others: range
                .iter()
                .copied()
                .filter(|shown| *shown != address)
                .collect(),
            pane: Pane::Open,
        }
    }
}
