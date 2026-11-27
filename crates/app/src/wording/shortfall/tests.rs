use std::net::{IpAddr, Ipv4Addr};

use sniffer_engine::adapter::{AdapterId, ListFailure};
use sniffer_engine::capture::{Fault, NpcapError};
use sniffer_engine::capturing::StartRefusal;
use sniffer_engine::lists::Failure;
use sniffer_engine::lookups::LookupFailure;
use sniffer_engine::message::Message;
use sniffer_engine::npcap::Defect;
use sniffer_engine::ping::Ending;

use super::shortfall;
use crate::command::{Missing, Shortfall, Unanswered};

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

#[test]
fn names_what_fell_short_and_what_to_do() {
    let shortfalls = [
        (
            Shortfall::Findings(3),
            "Sniffer's check found 3 problems. Fix what it lists, and then run sniffer check again.",
        ),
        (
            Shortfall::Failed(Fault::EndedOnItsOwn),
            "Sniffer's capture stopped. The capture ended on its own. Run the command again to start a new capture.",
        ),
        (
            Shortfall::Failed(Fault::PanickedUnsaid),
            "Sniffer's capture stopped. It didn't say why. Run the command again to start a new capture.",
        ),
        (
            Shortfall::Unechoed {
                target: PEER,
                sent: 0,
            },
            "Sniffer sent no echo to 203.0.113.7 before you stopped it.",
        ),
        (
            Shortfall::Unechoed {
                target: PEER,
                sent: 1,
            },
            "203.0.113.7 answered none of Sniffer's 1 echo. Check that 203.0.113.7 is online, and then run sniffer ping again.",
        ),
        (
            Shortfall::Untraced {
                target: PEER,
                ending: Ending::OutOfHops,
                last_hop: Some(30),
                maximum_hops: 30,
            },
            "Didn't reach 203.0.113.7 within 30 hops.",
        ),
        (
            Shortfall::Untried {
                key: "ipinfo".to_owned(),
                failure: Some(Failure::UnknownList("ipinfo".to_owned())),
            },
            "Sniffer couldn't try the ipinfo list. No list is named ipinfo.",
        ),
        (
            Shortfall::Untried {
                key: "ipinfo".to_owned(),
                failure: None,
            },
            "Sniffer didn't finish trying the ipinfo list within the time --for gives. Run sniffer lists again with a longer --for.",
        ),
    ];
    for (given, expected) in shortfalls {
        assert_eq!(shortfall(&given), expected);
    }
}

#[test]
fn names_why_the_capture_could_not_start() {
    let refusals = [
        (
            StartRefusal::Stopped,
            "Sniffer's capture stopped. Run the command again to start a new capture.",
        ),
        (
            StartRefusal::Unchecked,
            "Sniffer hadn't finished checking Npcap and the adapters. Run the command again.",
        ),
        (
            StartRefusal::Npcap(Defect::Missing),
            "Npcap is missing. Its license doesn't let Sniffer install it for you, so install it from https://npcap.com/#download, then run Sniffer again.",
        ),
        (
            StartRefusal::NoAutomaticAdapter,
            "No console adapter and no internet connection. Turn on Mobile hotspot or Internet Connection Sharing in Windows.",
        ),
        (
            StartRefusal::UnknownAdapter(AdapterId::of("{ABC}")),
            "No adapter has the ID {ABC}. Run sniffer adapters to see every adapter.",
        ),
        (
            StartRefusal::AdapterWithoutAddress(AdapterId::of("{ABC}")),
            "The adapter {ABC} has no IPv4 address, so Sniffer can't capture on it.",
        ),
        (
            StartRefusal::Unlisted(ListFailure::Npcap(NpcapError::Said(Message::new(
                "PacketGetAdapterNames failed",
            )))),
            "Sniffer couldn't list the network adapters. Libpcap error: PacketGetAdapterNames failed. Run sniffer status to check Npcap.",
        ),
    ];
    for (refusal, expected) in refusals {
        assert_eq!(shortfall(&Shortfall::Refused(refusal)), expected);
    }
}

#[test]
fn names_each_lookup_left_unanswered() {
    let lookups = [
        (
            Missing::Registration(Unanswered::Waiting),
            "Sniffer didn't learn who registered 203.0.113.7 in time. Run sniffer details 203.0.113.7 again.",
        ),
        (
            Missing::Hostname(Unanswered::Offline),
            "Sniffer didn't look up 203.0.113.7's hostname because this PC has no network. Run sniffer details 203.0.113.7 again.",
        ),
        (
            Missing::Both {
                registration: Unanswered::Failed(LookupFailure::NoRegistry),
                hostname: Unanswered::Waiting,
            },
            "Sniffer couldn't look up who registered 203.0.113.7. No registry lists this address. Sniffer didn't learn 203.0.113.7's hostname in time. Run sniffer details 203.0.113.7 again.",
        ),
    ];
    for (missing, expected) in lookups {
        assert_eq!(
            shortfall(&Shortfall::Unlooked {
                address: PEER,
                missing,
            }),
            expected
        );
    }
}
