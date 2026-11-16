use std::net::IpAddr;
use std::time::Instant;

use sniffer_engine::sniffer::{Need, Readiness, Sniffer, Why};

use crate::command::{CommandFailure, Host};
use crate::wording;

pub(crate) enum Reached {
    Ready,
    Late,
}

pub(crate) fn ready(
    sniffer: &Sniffer,
    host: &Host<'_>,
    needs: &[Need],
) -> Result<(), CommandFailure> {
    answer(sniffer.ready(needs, None, host.is_interrupted))
}

pub(crate) fn ready_for_addresses(
    sniffer: &Sniffer,
    host: &Host<'_>,
    addresses: Vec<IpAddr>,
) -> Result<(), CommandFailure> {
    ready(sniffer, host, &[Need::Lists, Need::Addresses(addresses)])
}

pub(crate) fn ready_by(
    sniffer: &Sniffer,
    host: &Host<'_>,
    needs: &[Need],
    deadline: Option<Instant>,
) -> Result<Reached, CommandFailure> {
    match sniffer.ready(needs, deadline, host.is_interrupted) {
        Readiness::Late(_) => Ok(Reached::Late),
        readiness @ (Readiness::Ready | Readiness::Stopped(_) | Readiness::Interrupted) => {
            answer(readiness).map(|()| Reached::Ready)
        }
    }
}

pub(crate) fn answer(readiness: Readiness) -> Result<(), CommandFailure> {
    match readiness {
        Readiness::Ready => Ok(()),
        Readiness::Stopped(why @ Why::Service(_)) => {
            Err(CommandFailure::ServiceStopped(wording::why(&why)))
        }
        Readiness::Stopped(why @ Why::Notebook(_)) => {
            Err(CommandFailure::NotebookProblem(wording::why(&why)))
        }
        Readiness::Late(need) => Err(CommandFailure::Late(wording::late(&need))),
        Readiness::Interrupted => Err(CommandFailure::Interrupted),
    }
}
