use std::fmt;

use crate::datagram::Datagram;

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
        let text = text.trim();
        if text.eq_ignore_ascii_case(Self::ALL_WORD) {
            return Some(Self::AllDevices);
        }
        hardware(text).map(Self::Device)
    }

    pub(crate) fn admit(self, datagram: &Datagram) -> DeviceMatch {
        self.admit_hardware(datagram.local_hardware)
    }

    pub(crate) fn admit_hardware(self, local_hardware: Option<[u8; 6]>) -> DeviceMatch {
        let Self::Device(chosen) = self else {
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
            Self::Device(address) => {
                let [first, second, third, fourth, fifth, sixth] = address;
                write!(
                    formatter,
                    "{first:02X}:{second:02X}:{third:02X}:{fourth:02X}:{fifth:02X}:{sixth:02X}"
                )
            }
        }
    }
}

fn hardware(text: &str) -> Option<[u8; 6]> {
    let mut digits = Vec::with_capacity(12);
    if text.contains(':') || text.contains('-') {
        let pieces: Vec<&str> = text.split([':', '-']).collect();
        if pieces.len() != 6 {
            return None;
        }
        for piece in pieces {
            if piece.is_empty() || piece.len() > 2 {
                return None;
            }
            if piece.len() == 1 {
                digits.push(b'0');
            }
            digits.extend_from_slice(piece.as_bytes());
        }
    } else if text.contains('.') {
        let groups: Vec<&str> = text.split('.').collect();
        if groups.len() != 3 || groups.iter().any(|group| group.len() != 4) {
            return None;
        }
        for group in groups {
            for pair in group.as_bytes().as_chunks::<2>().0 {
                digits.extend_from_slice(pair);
            }
        }
    } else {
        if text.len() != 12 {
            return None;
        }
        digits.extend_from_slice(text.as_bytes());
    }
    let mut address = [0; 6];
    for (place, pair) in address.iter_mut().zip(digits.as_chunks::<2>().0) {
        let piece = std::str::from_utf8(pair).ok()?;
        if !piece.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        *place = u8::from_str_radix(piece, 16).ok()?;
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{DeviceChoice, DeviceMatch};
    use crate::VariantArray;
    use crate::datagram::{Datagram, Direction};

    const SONY: [u8; 6] = [0xa4, 0xfc, 0x77, 0x01, 0x02, 0x03];
    const PHONE: [u8; 6] = [0xb2, 0xe8, 0x59, 0x76, 0x0c, 0x90];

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
            "éé.7701.0203",
            "🦀.7701.0203",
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
                DeviceMatch::Counted
            );
        }
    }

    #[test]
    fn counts_only_the_chosen_device_in_either_direction() {
        let choice = DeviceChoice::Device(SONY);
        for &direction in Direction::VARIANTS {
            assert_eq!(
                choice.admit(&datagram(direction, Some(SONY))),
                DeviceMatch::Counted
            );
            assert_eq!(
                choice.admit(&datagram(direction, Some(PHONE))),
                DeviceMatch::OtherDevice
            );
            assert_eq!(
                choice.admit(&datagram(direction, None)),
                DeviceMatch::NoHardware
            );
        }
    }
}
