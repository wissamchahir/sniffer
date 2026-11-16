#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::ConnectivityWatch;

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
        const WINDOWS_NONE_LEVEL: i32 = 1;
        const WINDOWS_LOCAL_ACCESS_LEVEL: i32 = 2;
        const WINDOWS_INTERNET_ACCESS_LEVEL: i32 = 3;
        const WINDOWS_CONSTRAINED_INTERNET_ACCESS_LEVEL: i32 = 4;
        const WINDOWS_HIDDEN_LEVEL: i32 = 5;
        match level {
            WINDOWS_NONE_LEVEL => Self::Offline,
            WINDOWS_LOCAL_ACCESS_LEVEL => Self::LocalOnly,
            WINDOWS_INTERNET_ACCESS_LEVEL => Self::Internet,
            WINDOWS_CONSTRAINED_INTERNET_ACCESS_LEVEL => Self::CaptivePortal,
            WINDOWS_HIDDEN_LEVEL => Self::Hidden,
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
        let reaches = [0_i32, 1_i32, 2_i32, 3_i32, 4_i32, 5_i32, 6_i32].map(Reach::from_level);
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
