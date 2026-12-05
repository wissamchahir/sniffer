use std::net::{IpAddr, Ipv4Addr};

use sniffer_engine::arp::Warning;
use sniffer_engine::capture::{Fault, NpcapError, Unopened};
use sniffer_engine::devices::DeviceChoice;
use sniffer_engine::text;
use sniffer_engine::toast::Notice;

use crate::general::said;

#[must_use]
pub fn capture_stopped(fault: &Fault) -> String {
    match fault {
        Fault::Npcap(error) => format!(
            "The capture stopped because Npcap reported an error: {}.",
            npcap_error(error)
        ),
        Fault::Panicked(message) => format!(
            "The capture stopped because its thread panicked: {}.",
            text::shown(&said(message))
        ),
        Fault::PanickedUnsaid => {
            "The capture stopped because its thread panicked without saying why.".to_owned()
        }
        Fault::UnreadableLink(link_type) => format!(
            "The capture stopped because Sniffer can\u{2019}t read packets of the link type {link_type}."
        ),
        Fault::Unopened(Unopened::Thread(message)) => format!(
            "The capture stopped because its thread didn\u{2019}t start: {}.",
            text::shown(&said(message))
        ),
        Fault::Vanished => "The capture stopped without saying why.".to_owned(),
        Fault::EndedOnItsOwn => "The capture ended on its own.".to_owned(),
    }
}

#[must_use]
pub fn npcap_error(error: &NpcapError) -> String {
    match error {
        NpcapError::Said(message) => format!("libpcap error: {}", text::shown(&said(message))),
        NpcapError::NoText => "libpcap returned a null string".to_owned(),
        NpcapError::NulInText => "invalid input string (internal null)".to_owned(),
        NpcapError::TimedOut => "timeout expired while reading from a live capture".to_owned(),
        NpcapError::NoMorePackets => "no more packets to read from the file".to_owned(),
        NpcapError::NoHeader => {
            "libpcap error: wpcap.dll reported a packet without its header".to_owned()
        }
        NpcapError::NoData => {
            "libpcap error: wpcap.dll reported a packet without its data".to_owned()
        }
        NpcapError::NoExport(name) => format!("libpcap error: wpcap.dll has no {name}"),
    }
}

#[must_use]
pub fn arp_warning(warning: &Warning, address: &dyn Fn(IpAddr) -> String) -> Notice {
    let v4 = |held: Ipv4Addr| address(IpAddr::V4(held));
    let body = match *warning {
        Warning::AddressMoved {
            address: moved,
            was,
            now,
        } => format!(
            "{} was at {} and now answers from {}. Sniffer only listens and changed nothing.",
            v4(moved),
            DeviceChoice::Device(was),
            DeviceChoice::Device(now)
        ),
        Warning::HardwareHoldsTwo { hardware, was, now } => format!(
            "{} claimed {} and now also claims {}. Sniffer only listens and changed nothing.",
            DeviceChoice::Device(hardware),
            v4(was),
            v4(now)
        ),
    };
    Notice {
        title: "Someone on this network may be ARP spoofing".to_owned(),
        body,
    }
}

#[cfg(test)]
mod tests;
