pub(super) const PARTIAL: &str = ".partial";
pub(super) const LONGEST_FILE_NAME: usize = 255;

const DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileName(String);

impl FileName {
    #[must_use]
    pub(crate) fn new(name: &str) -> Option<Self> {
        let lowercase_name = name.to_ascii_lowercase();
        let is_plain = lowercase_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        let has_a_plain_start = lowercase_name
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric());
        let has_a_plain_end = !lowercase_name.ends_with('.');
        let stem = lowercase_name
            .split_once('.')
            .map_or(lowercase_name.as_str(), |(stem, _)| stem);
        let is_device = DEVICE_NAMES
            .iter()
            .any(|device| device.eq_ignore_ascii_case(stem));
        let is_partial = lowercase_name.ends_with(PARTIAL);
        let has_room_for_a_partial_file =
            partial_file_name(&lowercase_name, u32::MAX, u64::MAX).len() <= LONGEST_FILE_NAME;
        (is_plain
            && has_a_plain_start
            && has_a_plain_end
            && !is_device
            && !is_partial
            && has_room_for_a_partial_file)
            .then_some(Self(lowercase_name))
    }

    #[must_use]
    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub(crate) fn known(name: &str) -> Self {
        Self(name.to_owned())
    }
}

pub(super) fn partial_file_name(name: &str, process: u32, stage: u64) -> String {
    format!("{name}.{process}-{stage}{PARTIAL}")
}

#[cfg(test)]
mod tests {
    use super::{FileName, LONGEST_FILE_NAME, PARTIAL};

    #[test]
    fn accepts_one_plain_file_name_only() {
        for plain in [
            "mullvad.json",
            "as13335.json",
            "geo-whois-asn-country_2026-11-07.mmdb",
            "com10",
            "console.json",
            "nul-list.json",
        ] {
            assert_eq!(
                FileName::new(plain).map(|name| name.text().to_owned()),
                Some(plain.to_ascii_lowercase())
            );
        }
        for refused in [
            "",
            ".",
            "..",
            ".hidden",
            "-dash",
            "lists/mullvad.json",
            "lists\\mullvad.json",
            "C:mullvad.json",
            "mullvad json",
            "mullvad.json.",
            "mullvad.json.partial",
            "MULLVAD.JSON.PARTIAL",
            "con",
            "NUL.txt",
            "Com1.tar.gz",
            "LPT9",
            "COM\u{b9}",
            "gr\u{fc}n.json",
        ] {
            assert_eq!(FileName::new(refused), None, "{refused}");
        }
        assert_eq!(FileName::new("AS13335.json"), FileName::new("as13335.json"));
    }

    #[test]
    fn refuses_a_name_whose_partial_file_name_would_be_too_long() {
        let longest = LONGEST_FILE_NAME - ".4294967295-18446744073709551615.partial".len();
        let longest_without_process_and_stage = LONGEST_FILE_NAME - PARTIAL.len();
        for too_long in [
            longest + 1,
            longest_without_process_and_stage + 1,
            LONGEST_FILE_NAME,
        ] {
            assert_eq!(FileName::new(&"a".repeat(too_long)), None, "{too_long}");
        }
        FileName::new(&"a".repeat(longest)).expect("the longest name fits");
    }
}
