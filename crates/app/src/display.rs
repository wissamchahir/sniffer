#[cfg(test)]
mod tests;

use sniffer_engine::adapter::{Absence, Adapter, CaptureAdapter, ListFailure};
use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
use sniffer_engine::line::Quality;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::npcap::{CaptureAccess, Defect, Version};

use crate::json::Json;
use crate::{table, wording};

enum MissingAdapter<'snapshot> {
    Absent(&'snapshot Absence),
    Unlisted(&'snapshot ListFailure),
    Unchecked,
}

impl MissingAdapter<'_> {
    fn wording(&self) -> String {
        match self {
            Self::Absent(absence) => wording::absence(absence),
            Self::Unlisted(reason) => wording::unlisted(reason),
            Self::Unchecked => wording::LISTING_ADAPTERS.to_owned(),
        }
    }
}

struct NpcapStatus {
    name: &'static str,
    version: Option<Version>,
    access: Option<CaptureAccess>,
}

impl NpcapStatus {
    const fn named(name: &'static str) -> Self {
        Self {
            name,
            version: None,
            access: None,
        }
    }
}

pub(crate) fn capture(snapshot: &Snapshot, peers: usize) -> String {
    table::text(&capture_lines(snapshot, peers))
}

pub(crate) fn capture_lines(snapshot: &Snapshot, peers: usize) -> Vec<String> {
    let npcap = match snapshot.npcap {
        None => return vec![wording::CHECKING_NPCAP.to_owned()],
        Some(Err(problem)) => return vec![wording::npcap_problem(problem)],
        Some(Ok(npcap)) => npcap,
    };
    let mut lines = vec![wording::npcap(npcap)];
    match adapter(snapshot) {
        Ok(adapter) => {
            lines.push(wording::adapter(adapter));
            if snapshot.mirroring == Mirroring::On {
                lines.push(wording::MIRRORING_ON.to_owned());
            }
            if adapter.origin.is_this_computer() && snapshot.offer.is_none() {
                lines.push(wording::this_computer());
            }
        }
        Err(missing) => lines.push(missing.wording()),
    }
    if let Some(console) = &snapshot.offer {
        lines.push(wording::offer(console));
    }
    if let Some(cause) = &snapshot.address_watch_failure {
        lines.push(wording::address_watch_failure(cause));
    }
    if !snapshot.is_following_adapters {
        lines.push(wording::NOT_FOLLOWING.to_owned());
    }
    if let Some(process) = &snapshot.process_choice {
        let is_this_computer =
            adapter(snapshot).is_ok_and(|adapter| adapter.origin.is_this_computer());
        lines.push(wording::watching_process(process, is_this_computer));
    }
    if let Some(failure) = &snapshot.process_failure {
        lines.push(wording::process_failure(failure));
    }
    lines.push(wording::capture_state(
        &snapshot.state,
        snapshot.process_choice.as_ref(),
    ));
    lines.push(wording::summary(snapshot, peers));
    lines
}

fn adapter(snapshot: &Snapshot) -> Result<&CaptureAdapter, MissingAdapter<'_>> {
    if let Some(run) = snapshot.state.run() {
        return Ok(&run.adapter);
    }
    match &snapshot.source {
        Source::Found(adapter) => Ok(adapter),
        Source::Absent(absence) => Err(MissingAdapter::Absent(absence)),
        Source::Unlisted(reason) => Err(MissingAdapter::Unlisted(reason)),
        Source::Unchecked => Err(MissingAdapter::Unchecked),
    }
}

pub(crate) fn line_json(line: &Quality) -> Json {
    Json::Object(vec![
        ("target", Json::address(line.target)),
        ("sent", Json::count(line.sent)),
        ("lost", Json::count(line.lost)),
        (
            "delay",
            Json::optional(line.delay, |delay| Json::Seconds(delay.last)),
        ),
        ("jitter", Json::optional(line.jitter, Json::Seconds)),
    ])
}

pub(crate) fn capture_json(snapshot: &Snapshot, peers: usize) -> Json {
    let npcap = match snapshot.npcap {
        None => NpcapStatus::named("checking"),
        Some(Ok(npcap)) => NpcapStatus {
            name: "ready",
            version: Some(npcap.version),
            access: Some(npcap.access),
        },
        Some(Err(Defect::Missing)) => NpcapStatus::named("missing"),
        Some(Err(Defect::Broken)) => NpcapStatus::named("broken"),
        Some(Err(Defect::Outdated(version))) => NpcapStatus {
            name: "outdated",
            version: Some(version),
            access: None,
        },
    };
    let state = match snapshot.state {
        CaptureState::Stopped => "stopped",
        CaptureState::Capturing { .. } => "capturing",
        CaptureState::Paused { .. } => "paused",
        CaptureState::Failed { .. } => "failed",
    };
    Json::Object(vec![
        ("npcap", Json::text(npcap.name)),
        (
            "npcap_version",
            Json::optional(npcap.version, |version| Json::text(version.to_string())),
        ),
        (
            "npcap_access",
            Json::optional(npcap.access, |access| {
                Json::text(match access {
                    CaptureAccess::StandardUser => "standard_user",
                    CaptureAccess::Administrators => "administrators",
                })
            }),
        ),
        (
            "adapter",
            Json::optional(adapter(snapshot).ok(), capture_adapter_json),
        ),
        ("mirroring", Json::text(snapshot.mirroring.to_string())),
        ("device", Json::text(snapshot.device_choice.to_string())),
        (
            "process",
            Json::optional(snapshot.process_choice.as_ref(), |process| {
                Json::text(process.as_str())
            }),
        ),
        ("state", Json::text(state)),
        ("peers", Json::count(peers)),
        ("other_devices", Json::count(snapshot.other_devices)),
        ("other_processes", Json::count(snapshot.other_processes)),
        (
            "packets_before_console_sent",
            Json::count(snapshot.packets_before_console_sent),
        ),
        (
            "addresses_before_console_sent",
            Json::count(snapshot.addresses_before_console_sent),
        ),
        ("left_out", Json::count(snapshot.left_out)),
        ("unread_ipv6", Json::count(snapshot.unread_ipv6)),
        ("unread_teredo", Json::count(snapshot.unread_teredo)),
        (
            "lines",
            Json::list(capture_lines(snapshot, peers), Json::text),
        ),
    ])
}

fn capture_adapter_json(adapter: &CaptureAdapter) -> Json {
    Json::Object(vec![
        ("id", Json::text(adapter.id().to_string())),
        ("name", Json::text(adapter.name())),
        ("network", Json::text(adapter.network.to_string())),
        ("origin", Json::text(adapter.origin.word())),
    ])
}

fn picked<'pick>(
    automatic: Option<&'pick CaptureAdapter>,
    adapter: &Adapter,
) -> Option<&'pick CaptureAdapter> {
    automatic.filter(|pick| pick.name == adapter.name)
}

pub(crate) fn adapters_json(
    listed: &[Adapter],
    automatic: Option<&CaptureAdapter>,
    snapshot: &Snapshot,
) -> Json {
    Json::Object(vec![
        (
            "adapters",
            Json::list(listed, |adapter| {
                Json::Object(vec![
                    ("id", Json::text(adapter.id().to_string())),
                    ("name", Json::text(adapter.name())),
                    (
                        "addresses",
                        Json::list(&adapter.addresses, |address| {
                            Json::text(address.to_string())
                        }),
                    ),
                    (
                        "is_automatic",
                        Json::Flag(picked(automatic, adapter).is_some()),
                    ),
                ])
            }),
        ),
        ("automatic", Json::optional(automatic, capture_adapter_json)),
        ("capture", capture_json(snapshot, snapshot.peer_count)),
    ])
}

pub(crate) fn adapters(listed: &[Adapter], automatic: Option<&CaptureAdapter>) -> String {
    let rows = listed.iter().map(|adapter| {
        vec![
            adapter.id().to_string(),
            adapter.name(),
            adapter.addresses_text(),
            picked(automatic, adapter)
                .map_or_default(|pick| wording::origin(pick.origin).to_owned()),
        ]
    });
    let mut lines = if listed.is_empty() {
        vec![wording::NO_ADAPTER_LISTED.to_owned()]
    } else {
        table::headed(&wording::ADAPTER_HEADINGS, rows)
    };
    if automatic.is_none() {
        lines.push(wording::no_automatic_adapter());
    }
    table::text(&lines)
}
