#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    MobileHotspot,
    InternetConnectionSharing,
    Forwarding,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Console(Sharing),
    ThisComputer,
    Chosen,
}

impl Origin {
    const ALL: [Self; 5] = [
        Self::ThisComputer,
        Self::Console(Sharing::MobileHotspot),
        Self::Console(Sharing::InternetConnectionSharing),
        Self::Console(Sharing::Forwarding),
        Self::Chosen,
    ];

    #[must_use]
    pub fn word<'word>(self) -> &'word str {
        match self {
            Self::ThisComputer => "this-pc",
            Self::Console(Sharing::MobileHotspot) => "mobile-hotspot",
            Self::Console(Sharing::InternetConnectionSharing) => "internet-connection-sharing",
            Self::Console(Sharing::Forwarding) => "forwarding",
            Self::Chosen => "chosen",
        }
    }

    #[must_use]
    pub fn is_this_computer(self) -> bool {
        self == Self::ThisComputer
    }

    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|origin| origin.word() == word)
    }
}
