use std::fmt;

use crate::datagram::Datagram;
use crate::text::HardwareAddress;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceChoice {
    #[default]
    AllDevices,
    Device([u8; 6]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeviceMatch {
    Counted,
    OtherDevice,
    NoHardware,
}

impl DeviceChoice {
    pub const ALL_WORD: &str = "all";

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let trimmed_text = text.trim();
        if trimmed_text.eq_ignore_ascii_case(Self::ALL_WORD) {
            return Some(Self::AllDevices);
        }
        HardwareAddress::parse(trimmed_text).map(|address| Self::Device(address.0))
    }

    pub(crate) fn hardware(self) -> Option<[u8; 6]> {
        match self {
            Self::AllDevices => None,
            Self::Device(hardware) => Some(hardware),
        }
    }

    pub(crate) fn admit(self, datagram: &Datagram) -> DeviceMatch {
        self.admit_hardware(datagram.local_hardware)
    }

    pub(crate) fn admit_hardware(self, local_hardware: Option<[u8; 6]>) -> DeviceMatch {
        let Some(chosen) = self.hardware() else {
            return DeviceMatch::Counted;
        };
        match local_hardware {
            Some(found) if found == chosen => DeviceMatch::Counted,
            Some(_) => DeviceMatch::OtherDevice,
            None => DeviceMatch::NoHardware,
        }
    }
}

impl fmt::Display for DeviceChoice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllDevices => formatter.write_str(Self::ALL_WORD),
            Self::Device(address) => HardwareAddress(*address).fmt(formatter),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{DeviceChoice, DeviceMatch};
    use crate::VariantArray as _;
    use crate::datagram::{Datagram, Direction};

    const SONY: [u8; 6] = [0xA4, 0xFC, 0x77, 0x01, 0x02, 0x03];
    const PHONE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];

    fn datagram(direction: Direction, local_hardware: Option<[u8; 6]>) -> Datagram {
        Datagram {
            local_hardware,
            direction,
            ..Datagram::sample(Ipv4Addr::new(74, 125, 250, 129).into())
        }
    }

    #[test]
    fn reads_every_common_hardware_form() {
        for text in [
            "A4:FC:77:01:02:03",
            "a4:fc:77:01:02:03",
            "a4-fc-77-01-02-03",
            "A4-FC-77-01-02-03",
            "a4fc.7701.0203",
            "a4fc77010203",
            "A4FC77010203",
            " a4:fc:77:1:2:3 ",
        ] {
            assert_eq!(
                DeviceChoice::parse(text),
                Some(DeviceChoice::Device(SONY)),
                "{text}"
            );
        }
        assert_eq!(DeviceChoice::parse("ALL"), Some(DeviceChoice::AllDevices));
        assert_eq!(DeviceChoice::parse("all"), Some(DeviceChoice::AllDevices));
    }

    #[test]
    fn refuses_what_is_not_a_hardware_address() {
        for text in [
            "",
            "all devices",
            "A4:FC:77:01:02",
            "A4:FC:77:01:02:03:04",
            "A4.FC.77.01.02.03",
            "a4fc.7701.02",
            "\u{e9}\u{e9}.7701.0203",
            "\u{1f980}.7701.0203",
            "zz:fc:77:01:02:03",
            "a4:fc:77:01:02:003",
            "a4fc7701020",
            "a4fc770102030",
            "+4fc77010203",
            "a4:fc:77:01:02:+1",
        ] {
            assert_eq!(DeviceChoice::parse(text), None, "{text}");
        }
    }

    #[test]
    fn writes_all_and_the_address_in_capitals_with_colons() {
        assert_eq!(DeviceChoice::AllDevices.to_string(), "all");
        assert_eq!(DeviceChoice::Device(SONY).to_string(), "A4:FC:77:01:02:03");
        assert_eq!(
            DeviceChoice::parse(&DeviceChoice::Device(SONY).to_string()),
            Some(DeviceChoice::Device(SONY))
        );
    }

    #[test]
    fn counts_every_device_when_none_is_chosen() {
        let choice = DeviceChoice::AllDevices;
        for local_hardware in [None, Some(SONY), Some(PHONE)] {
            assert_eq!(
                choice.admit(&datagram(Direction::Sent, local_hardware)),
                DeviceMatch::Counted,
                "{local_hardware:?}"
            );
        }
    }

    #[test]
    fn counts_only_the_chosen_device_in_either_direction() {
        let choice = DeviceChoice::Device(SONY);
        for &direction in Direction::VARIANTS {
            assert_eq!(
                choice.admit(&datagram(direction, Some(SONY))),
                DeviceMatch::Counted,
                "{direction:?} from the chosen device"
            );
            assert_eq!(
                choice.admit(&datagram(direction, Some(PHONE))),
                DeviceMatch::OtherDevice,
                "{direction:?} from another device"
            );
            assert_eq!(
                choice.admit(&datagram(direction, None)),
                DeviceMatch::NoHardware,
                "{direction:?} with no hardware"
            );
        }
    }
}
