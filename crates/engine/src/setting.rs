use crate::VariantArray;
use crate::adapter::Choice;
use crate::alerts::switch_of;
use crate::storage::{Edit, SettingValue, Stored, has_words};
use crate::watching::DeviceChoice;

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Setting {
    CaptureAdapter,
    CaptureDevice,
    LineTarget,
    LookupsEnabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Adapter,
    Device,
    Address,
    Switch,
}

impl Setting {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::CaptureAdapter => "capture.adapter",
            Self::CaptureDevice => "capture.device",
            Self::LineTarget => "line.target",
            Self::LookupsEnabled => "lookups.enabled",
        }
    }

    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Self::CaptureAdapter => Kind::Adapter,
            Self::CaptureDevice => Kind::Device,
            Self::LineTarget => Kind::Address,
            Self::LookupsEnabled => Kind::Switch,
        }
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|setting| setting.name() == name)
    }

    #[must_use]
    pub fn default_text(self) -> String {
        Stored::default().setting(self)
    }

    #[must_use]
    pub fn edit(self, text: &str) -> Option<Edit> {
        if !has_words(text) {
            return None;
        }
        match self {
            Self::CaptureAdapter => Some(SettingValue::Adapter(Choice::parse(text))),
            Self::CaptureDevice => DeviceChoice::parse(text).map(SettingValue::Device),
            Self::LineTarget => text.trim().parse().ok().map(SettingValue::LineTarget),
            Self::LookupsEnabled => switch_of(text).map(SettingValue::Lookups),
        }
        .map(Edit::from)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{Kind, Setting};
    use crate::VariantArray as _;
    use crate::adapter::{AdapterId, Choice};
    use crate::storage::{Edit, SettingValue};
    use crate::watching::DeviceChoice;

    #[test]
    fn names_each_setting_once_and_finds_it_by_its_exact_name() {
        let names: Vec<&str> = Setting::VARIANTS
            .iter()
            .map(|setting| setting.name())
            .collect();
        assert_eq!(
            names,
            [
                "capture.adapter",
                "capture.device",
                "line.target",
                "lookups.enabled"
            ]
        );
        for &setting in Setting::VARIANTS {
            assert_eq!(Setting::named(setting.name()), Some(setting));
        }
        assert_eq!(Setting::named("Line.target"), None);
        assert_eq!(Setting::named("line"), None);
    }

    #[test]
    fn gives_each_setting_its_kind_and_its_default() {
        let defaults: Vec<(Kind, String)> = Setting::VARIANTS
            .iter()
            .map(|setting| (setting.kind(), setting.default_text()))
            .collect();
        assert_eq!(
            defaults,
            [
                (Kind::Adapter, "automatic".to_owned()),
                (Kind::Device, "all".to_owned()),
                (Kind::Address, "1.1.1.1".to_owned()),
                (Kind::Switch, "on".to_owned()),
            ]
        );
    }

    #[test]
    fn turns_a_value_of_the_right_kind_into_its_edit_and_refuses_any_other() {
        assert_eq!(
            Setting::CaptureAdapter.edit("Automatic"),
            Some(Edit::from(SettingValue::Adapter(Choice::Automatic)))
        );
        assert_eq!(
            Setting::CaptureAdapter.edit("{ABC}"),
            Some(Edit::from(SettingValue::Adapter(Choice::Chosen(
                AdapterId::of("{ABC}")
            ))))
        );
        assert_eq!(Setting::CaptureAdapter.edit("  "), None);
        assert_eq!(
            Setting::CaptureDevice.edit("a4-fc-77-01-02-03"),
            Some(Edit::from(SettingValue::Device(DeviceChoice::Device([
                0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03
            ]))))
        );
        assert_eq!(Setting::CaptureDevice.edit("laptop"), None);
        assert_eq!(
            Setting::LineTarget.edit(" 9.9.9.9 "),
            Some(Edit::from(SettingValue::LineTarget(IpAddr::V4(
                Ipv4Addr::new(9, 9, 9, 9)
            ))))
        );
        assert_eq!(Setting::LineTarget.edit("quad9"), None);
        assert_eq!(
            Setting::LookupsEnabled.edit("OFF"),
            Some(Edit::from(SettingValue::Lookups(false)))
        );
        assert_eq!(Setting::LookupsEnabled.edit("yes"), None);
    }
}
