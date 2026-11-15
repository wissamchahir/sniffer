use sniffer_engine::sniffer::{Need, Readiness, Sniffer};

use crate::command::{CommandFailure, Host};
use crate::wording;

pub(crate) fn ready(
    sniffer: &Sniffer,
    host: &Host<'_>,
    needs: &[Need],
) -> Result<(), CommandFailure> {
    answer(sniffer.ready(needs, None, host.is_interrupted))
}

pub(crate) fn answer(readiness: Readiness) -> Result<(), CommandFailure> {
    match readiness {
        Readiness::Ready => Ok(()),
        Readiness::Stopped(why) => Err(CommandFailure::Unable(wording::why(&why))),
        Readiness::Late(need) => Err(CommandFailure::Unable(wording::late(&need))),
        Readiness::Interrupted => Err(CommandFailure::Reported),
    }
}
