use std::net::{IpAddr, Ipv4Addr};

use sniffer_engine::arp::Warning;
use sniffer_engine::capture::{Fault, NpcapError, Unopened};
use sniffer_engine::message::Message;
use sniffer_engine::toast::Notice;

use super::{arp_warning, capture_stopped, npcap_error};

#[test]
fn words_what_npcap_said_or_left_out() {
    for (error, text) in [
        (
            NpcapError::Said(Message::new("read\nerror")),
            "libpcap error: read\\nerror",
        ),
        (NpcapError::Said(Message::new("")), "libpcap error: "),
        (NpcapError::NoText, "libpcap returned a null string"),
        (
            NpcapError::NulInText,
            "invalid input string (internal null)",
        ),
        (
            NpcapError::TimedOut,
            "timeout expired while reading from a live capture",
        ),
        (
            NpcapError::NoMorePackets,
            "no more packets to read from the file",
        ),
        (
            NpcapError::NoHeader,
            "libpcap error: wpcap.dll reported a packet without its header",
        ),
        (
            NpcapError::NoData,
            "libpcap error: wpcap.dll reported a packet without its data",
        ),
        (
            NpcapError::NoExport("pcap_create"),
            "libpcap error: wpcap.dll has no pcap_create",
        ),
    ] {
        assert_eq!(npcap_error(&error), text);
    }
}

#[test]
fn says_why_the_capture_stopped_in_one_sentence() {
    let sentences = [
        Fault::Npcap(NpcapError::Said(Message::new("read error"))),
        Fault::UnreadableLink(113),
        Fault::Unopened(Unopened::Thread(Message::new("no thread"))),
        Fault::Panicked(Message::new("the capture thread gave up")),
        Fault::PanickedUnsaid,
        Fault::Vanished,
        Fault::EndedOnItsOwn,
    ]
    .map(|fault| capture_stopped(&fault));
    assert_eq!(
        sentences,
        [
            "The capture stopped because Npcap reported an error: libpcap error: read error.",
            "The capture stopped because Sniffer can\u{2019}t read packets of the link type 113.",
            "The capture stopped because its thread didn\u{2019}t start: no thread.",
            "The capture stopped because its thread panicked: the capture thread gave up.",
            "The capture stopped because its thread panicked without saying why.",
            "The capture stopped without saying why.",
            "The capture ended on its own.",
        ]
    );
}

#[test]
fn warns_of_arp_spoofing_with_each_address_written_as_asked() {
    let hardware = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];
    let other = [0x28, 0x6F, 0xB9, 0x01, 0x02, 0x03];
    let plain = |address: IpAddr| address.to_string();
    assert_eq!(
        arp_warning(
            &Warning::AddressMoved {
                address: Ipv4Addr::new(192, 168, 137, 1),
                was: hardware,
                now: other,
            },
            &plain
        ),
        Notice {
            title: "Someone on this network may be ARP spoofing".to_owned(),
            body: "192.168.137.1 was at B2:E8:59:76:0C:90 and now answers from 28:6F:B9:01:02:03. Sniffer only listens and changed nothing.".to_owned(),
        }
    );
    assert_eq!(
        arp_warning(
            &Warning::HardwareHoldsTwo {
                hardware,
                was: Ipv4Addr::new(192, 168, 137, 1),
                now: Ipv4Addr::new(192, 168, 137, 2),
            },
            &|_| "Hidden".to_owned()
        )
        .body,
        "B2:E8:59:76:0C:90 claimed Hidden and now also claims Hidden. Sniffer only listens and changed nothing."
    );
}
