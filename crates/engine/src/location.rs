mod atlas;
mod geofeed;
#[cfg(test)]
mod hex;
mod packed;
mod reader;
mod zones;

#[cfg(test)]
mod tests;

use std::fmt;

use crate::lists::AS_PREFIX;
use crate::setting::{PlaceColumn, PlaceColumns};

pub use atlas::Locations;
pub(crate) use atlas::Origin;
pub(crate) use geofeed::{Geofeed, GeofeedBuilder};
pub use reader::GeoIpError;
pub(crate) use reader::{Cities, MaxMindDatabase, MaxMindLayout};
pub use zones::Zone;
pub(crate) use zones::{Coordinates, ZoneCities};

#[cfg(test)]
use packed::inflate;
#[cfg(test)]
use reader::{BuiltIn, PACKED_COUNTRIES, PLAIN_NETWORKS};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Country {
    pub code: String,
}

impl Country {
    #[must_use]
    pub fn name(&self) -> Option<&'static str> {
        reader::country_name(&self.code)
    }

    #[must_use]
    pub fn shown_name(&self) -> &str {
        self.name().unwrap_or(&self.code)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AsNumber(pub u32);

impl AsNumber {
    #[must_use]
    pub fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for AsNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{AS_PREFIX}{}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkName {
    pub number: AsNumber,
    pub name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Location {
    pub country: Option<Country>,
    pub network: Option<NetworkName>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub region: Option<String>,
    pub city: Option<String>,
}

impl Place {
    #[must_use]
    pub fn within(&self, columns: PlaceColumns) -> Self {
        Self {
            region: self
                .region
                .clone()
                .filter(|_| columns.is_shown(PlaceColumn::Region)),
            city: self
                .city
                .clone()
                .filter(|_| columns.is_shown(PlaceColumn::City)),
        }
    }
}
