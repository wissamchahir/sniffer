use std::fmt;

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
    pub const ALL: [Self; 4] = [
        Self::ThisComputer,
        Self::Console(Sharing::MobileHotspot),
        Self::Console(Sharing::InternetConnectionSharing),
        Self::Chosen,
    ];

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
        Self::ALL.into_iter().find(|origin| origin.word() == word)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Console(Sharing::MobileHotspot) => "Mobile Hotspot",
            Self::Console(Sharing::InternetConnectionSharing) => "Internet Connection Sharing",
            Self::ThisComputer => "This PC",
            Self::Chosen => "Your choice",
        })
    }
}
