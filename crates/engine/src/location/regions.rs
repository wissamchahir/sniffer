use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;

pub(super) const BUILT_IN_REGIONS: &str = include_str!("m49.csv");

pub(super) static CONTINENTS: LazyLock<HashMap<String, Continent>> =
    LazyLock::new(|| continents(BUILT_IN_REGIONS));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Continent {
    Africa,
    Americas,
    Asia,
    Europe,
    Oceania,
}

impl Continent {
    fn from_region(name: &str) -> Option<Self> {
        match name {
            "Africa" => Some(Self::Africa),
            "Americas" => Some(Self::Americas),
            "Asia" => Some(Self::Asia),
            "Europe" => Some(Self::Europe),
            "Oceania" => Some(Self::Oceania),
            _ => None,
        }
    }
}

impl fmt::Display for Continent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Africa => "Africa",
            Self::Americas => "Americas",
            Self::Asia => "Asia",
            Self::Europe => "Europe",
            Self::Oceania => "Oceania",
        })
    }
}
pub(super) fn continents(table: &str) -> HashMap<String, Continent> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (region, codes) = line.split_once(',')?;
            Some((Continent::from_region(region)?, codes))
        })
        .flat_map(|(continent, codes)| {
            codes
                .as_bytes()
                .chunks(2)
                .map(move |code| (String::from_utf8_lossy(code).into_owned(), continent))
        })
        .collect()
}
