#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::ConnectivityWatch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    Unknown,
    Offline,
    LocalOnly,
    Internet,
    CaptivePortal,
    Hidden,
}

impl Reach {
    #[cfg(any(windows, test))]
    fn from_level(level: i32) -> Self {
        match level {
            1 => Self::Offline,
            2 => Self::LocalOnly,
            3 => Self::Internet,
            4 => Self::CaptivePortal,
            5 => Self::Hidden,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Link {
    #[default]
    Unsure,
    Down,
    Up,
}

impl Link {
    #[must_use]
    pub fn from_reach(reach: Reach) -> Self {
        match reach {
            Reach::Internet => Self::Up,
            Reach::Unknown => Self::Unsure,
            Reach::Offline | Reach::LocalOnly | Reach::CaptivePortal | Reach::Hidden => Self::Down,
        }
    }

    #[must_use]
    pub fn can_download(self) -> bool {
        self == Self::Up
    }
}

#[cfg(test)]
mod tests {
    use super::{Link, Reach};

    #[test]
    fn reads_each_level_windows_reports_and_any_newer_one_as_unknown() {
        let reaches = [0, 1, 2, 3, 4, 5, 6].map(Reach::from_level);
        assert_eq!(
            reaches,
            [
                Reach::Unknown,
                Reach::Offline,
                Reach::LocalOnly,
                Reach::Internet,
                Reach::CaptivePortal,
                Reach::Hidden,
                Reach::Unknown,
            ]
        );
    }

    #[test]
    fn downloads_only_once_windows_says_the_pc_has_internet() {
        let links = [
            Reach::Unknown,
            Reach::Offline,
            Reach::LocalOnly,
            Reach::Internet,
            Reach::CaptivePortal,
            Reach::Hidden,
        ]
        .map(Link::from_reach);
        assert_eq!(
            links,
            [
                Link::Unsure,
                Link::Down,
                Link::Down,
                Link::Up,
                Link::Down,
                Link::Down,
            ]
        );
        assert_eq!(
            links.map(Link::can_download),
            [false, false, false, true, false, false]
        );
    }
}
