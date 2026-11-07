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

    #[must_use]
    pub fn is_online(self) -> bool {
        self == Self::Internet
    }
}

#[cfg(test)]
mod tests {
    use super::Reach;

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
    fn counts_only_internet_access_as_online_not_a_captive_portal() {
        let online: Vec<Reach> = [
            Reach::Unknown,
            Reach::Offline,
            Reach::LocalOnly,
            Reach::Internet,
            Reach::CaptivePortal,
            Reach::Hidden,
        ]
        .into_iter()
        .filter(|reach| reach.is_online())
        .collect();
        assert_eq!(online, [Reach::Internet]);
    }
}
