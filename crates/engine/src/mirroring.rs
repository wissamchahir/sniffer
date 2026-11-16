use std::fmt;

use crate::VariantArray;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub enum Mirroring {
    #[default]
    Off,
    On,
}

impl Mirroring {
    pub const OFF_WORD: &str = "off";
    pub const ON_WORD: &str = "on";

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let trimmed_text = text.trim();
        if trimmed_text.eq_ignore_ascii_case(Self::ON_WORD) {
            Some(Self::On)
        } else if trimmed_text.eq_ignore_ascii_case(Self::OFF_WORD) {
            Some(Self::Off)
        } else {
            None
        }
    }

    #[must_use]
    pub const fn is_promiscuous(self) -> bool {
        matches!(self, Self::On)
    }
}

impl fmt::Display for Mirroring {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Off => Self::OFF_WORD,
            Self::On => Self::ON_WORD,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Mirroring;
    use crate::VariantArray as _;

    #[test]
    fn reads_on_and_off_in_any_case_and_nothing_else() {
        assert_eq!(Mirroring::parse("on"), Some(Mirroring::On));
        assert_eq!(Mirroring::parse(" ON "), Some(Mirroring::On));
        assert_eq!(Mirroring::parse("Off"), Some(Mirroring::Off));
        assert_eq!(Mirroring::parse("yes"), None);
        assert_eq!(Mirroring::parse(""), None);
    }

    #[test]
    fn writes_the_word_it_reads() {
        for &mirroring in Mirroring::VARIANTS {
            assert_eq!(Mirroring::parse(&mirroring.to_string()), Some(mirroring));
        }
    }

    #[test]
    fn is_off_by_default_and_promiscuous_only_when_on() {
        assert_eq!(Mirroring::default(), Mirroring::Off);
        assert!(!Mirroring::Off.is_promiscuous());
        assert!(Mirroring::On.is_promiscuous());
    }
}
