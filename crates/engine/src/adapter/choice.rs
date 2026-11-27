use std::fmt;
use std::net::IpAddr;

use super::model::{Adapter, AdapterId, CaptureAdapter};
use super::origin::Origin;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Choice {
    #[default]
    Automatic,
    Chosen(AdapterId),
}

impl Choice {
    pub const AUTOMATIC_WORD: &str = "automatic";

    #[must_use]
    pub fn parse(text: &str) -> Self {
        let word = text.trim();
        if word.eq_ignore_ascii_case(Self::AUTOMATIC_WORD) {
            Self::Automatic
        } else {
            Self::Chosen(AdapterId::of(word))
        }
    }
}

impl fmt::Display for Choice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Automatic => formatter.write_str(Self::AUTOMATIC_WORD),
            Self::Chosen(id) => id.fmt(formatter),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Absence {
    NoAdapter,
    UnknownAdapter(AdapterId),
    NoAddress(AdapterId),
}

#[must_use]
pub fn choose(adapters: &[Adapter], internet_address: Option<IpAddr>) -> Option<CaptureAdapter> {
    console(adapters, internet_address).or_else(|| this_computer(adapters, internet_address?))
}

pub fn chosen(adapters: &[Adapter], id: &AdapterId) -> Result<CaptureAdapter, Absence> {
    let Some(adapter) = adapters.iter().find(|adapter| adapter.id() == *id) else {
        return Err(Absence::UnknownAdapter(id.clone()));
    };
    let interface = adapter
        .usable_address()
        .or_else(|| adapter.addresses.first().copied())
        .ok_or_else(|| Absence::NoAddress(id.clone()))?;
    Ok(adapter.capture(interface, Origin::Chosen))
}

#[must_use]
pub fn find(
    adapters: &[Adapter],
    adapter: &CaptureAdapter,
    internet_address: Option<IpAddr>,
) -> Option<CaptureAdapter> {
    match adapter.origin {
        Origin::Console(_) => adapters
            .iter()
            .filter_map(|listed| console_adapter(listed, internet_address))
            .find(|found| found.origin == adapter.origin),
        Origin::ThisComputer => this_computer(adapters, internet_address?),
        Origin::Chosen => chosen(adapters, &adapter.id()).ok(),
    }
}

#[must_use]
pub fn console(adapters: &[Adapter], internet_address: Option<IpAddr>) -> Option<CaptureAdapter> {
    adapters
        .iter()
        .find_map(|adapter| console_adapter(adapter, internet_address))
}

fn console_adapter(adapter: &Adapter, internet_address: Option<IpAddr>) -> Option<CaptureAdapter> {
    adapter.addresses.iter().find_map(|interface| {
        let sharing = adapter.sharing(*interface, internet_address)?;
        Some(adapter.capture(*interface, Origin::Console(sharing)))
    })
}

fn this_computer(adapters: &[Adapter], internet_address: IpAddr) -> Option<CaptureAdapter> {
    adapters.iter().find_map(|adapter| {
        Some(adapter.capture(adapter.address(internet_address)?, Origin::ThisComputer))
    })
}
