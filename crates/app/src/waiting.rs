use sniffer_engine::sniffer::{Need, Readiness, Sniffer, Why};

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
