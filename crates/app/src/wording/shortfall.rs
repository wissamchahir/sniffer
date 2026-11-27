use std::net::IpAddr;

use sniffer_engine::adapter::Absence;
use sniffer_engine::capturing::StartRefusal;

use super::capture::{absence, capture_failure, listing_failure, npcap_problem};
use super::general::counted;
use super::lists::list_failure;
use super::lookups::lookup_failure;
use super::traceroute::trace_ending;
use crate::command::{Missing, Shortfall, Unanswered};

const CAPTURE_AGAIN: &str = "Run the command again to start a new capture.";

pub(crate) fn shortfall(shortfall: &Shortfall) -> String {
    match shortfall {
        Shortfall::Findings(count) => format!(
            "Sniffer's check found {}. Fix what it lists, and then run sniffer check again.",
            counted(*count, "problem", "problems")
        ),
        Shortfall::Refused(refusal) => start_refusal(refusal),
        Shortfall::Failed(fault) => format!(
            "Sniffer's capture stopped. {} {CAPTURE_AGAIN}",
            sentence(&capture_failure(fault))
        ),
        Shortfall::Unechoed { target, sent: 0 } => {
            format!("Sniffer sent no echo to {target} before you stopped it.")
        }
        Shortfall::Unechoed { target, sent } => format!(
            "{target} answered none of Sniffer's {}. Check that {target} is online, and then run sniffer ping again.",
            counted(*sent, "echo", "echoes")
        ),
        Shortfall::Untraced {
            target,
            ending,
            last_hop,
            maximum_hops,
        } => trace_ending(*target, *ending, *last_hop, *maximum_hops),
        Shortfall::Untried {
            key,
            failure: Some(failure),
        } => format!(
            "Sniffer couldn't try the {key} list. {}",
            sentence(&list_failure(failure))
        ),
        Shortfall::Untried { key, failure: None } => format!(
            "Sniffer didn't finish trying the {key} list within the time --for gives. Run sniffer lists again with a longer --for."
        ),
        Shortfall::Unlooked { address, missing } => unlooked(*address, missing),
    }
}

fn start_refusal(refusal: &StartRefusal) -> String {
    match refusal {
        StartRefusal::Stopped => format!("Sniffer's capture stopped. {CAPTURE_AGAIN}"),
        StartRefusal::Unchecked => {
            "Sniffer hadn't finished checking Npcap and the adapters. Run the command again."
                .to_owned()
        }
        StartRefusal::Npcap(defect) => npcap_problem(*defect),
        StartRefusal::NoAutomaticAdapter => absence(&Absence::NoAdapter),
        StartRefusal::UnknownAdapter(id) => absence(&Absence::UnknownAdapter(id.clone())),
        StartRefusal::AdapterWithoutAddress(id) => absence(&Absence::NoAddress(id.clone())),
        StartRefusal::Unlisted(failure) => format!(
            "Sniffer couldn't list the network adapters. {} Run sniffer status to check Npcap.",
            sentence(&listing_failure(failure))
        ),
    }
}

fn unlooked(address: IpAddr, missing: &Missing) -> String {
    let registration = format!("who registered {address}");
    let hostname = format!("{address}'s hostname");
    let told = match missing {
        Missing::Registration(left) => unanswered(&registration, left),
        Missing::Hostname(left) => unanswered(&hostname, left),
        Missing::Both {
            registration: registration_left,
            hostname: hostname_left,
        } => format!(
            "{} {}",
            unanswered(&registration, registration_left),
            unanswered(&hostname, hostname_left)
        ),
    };
    format!("{told} Run sniffer details {address} again.")
}

fn unanswered(what: &str, left: &Unanswered) -> String {
    match left {
        Unanswered::Waiting => format!("Sniffer didn't learn {what} in time."),
        Unanswered::Offline => {
            format!("Sniffer didn't look up {what} because this PC has no network.")
        }
        Unanswered::Failed(reason) => format!(
            "Sniffer couldn't look up {what}. {}",
            sentence(&lookup_failure(reason))
        ),
    }
}

fn sentence(text: &str) -> String {
    let mut characters = text.chars();
    let mut whole: String = characters
        .next()
        .map_or_default(|first| first.to_uppercase().chain(characters).collect());
    if !whole.ends_with('.') {
        whole.push('.');
    }
    whole
}

#[cfg(test)]
mod tests;
