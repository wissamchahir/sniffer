#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    MobileHotspot,
    InternetConnectionSharing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Console(Sharing),
    ThisComputer,
    Chosen,
}

impl Origin {
    #[must_use]
    pub fn word<'word>(self) -> &'word str {
        match self {
            Self::ThisComputer => "this-pc",
            Self::Console(Sharing::MobileHotspot) => "mobile-hotspot",
            Self::Console(Sharing::InternetConnectionSharing) => "internet-connection-sharing",
            Self::Chosen => "chosen",
        }
    }

    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        match word {
            "this-pc" => Some(Self::ThisComputer),
            "mobile-hotspot" => Some(Self::Console(Sharing::MobileHotspot)),
            "internet-connection-sharing" => {
                Some(Self::Console(Sharing::InternetConnectionSharing))
            }
            "chosen" => Some(Self::Chosen),
            _ => None,
        }
    }
}
