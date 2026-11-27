use std::io::Write;
use std::time::Duration;

use sniffer_engine::check::{Check, Finding, Players};
use sniffer_engine::sniffer::Need;
use sniffer_engine::uplink::Signal;

use crate::command::{
    CommandFailure, Host, Shortfall, Subcommand, adapter_choice, chosen_adapter, chosen_format,
    options, print, seconds, with_engine,
};
use crate::json::Json;
use crate::lists::types::collect;
use crate::waiting;
use crate::wording::{self, Captured};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "check",
    text: wording::CHECK_COMMAND,
    run: check,
}];

fn check(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::CHECK_COMMAND.options)?;
    let longest = seconds(&options)?;
    let asked = adapter_choice(&options);
    with_engine(host, |sniffer| {
        let choice = chosen_adapter(sniffer, asked);
        let snapshot = if let Some(present_longest) = longest {
            waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
            collect(sniffer, &choice, present_longest, host)?
        } else {
            waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
            sniffer.capture()
        };
        let check = sniffer.check();
        let captured = longest.map(|present_longest| Captured {
            longest: present_longest,
            snapshot: &snapshot,
        });
        print(
            output,
            format,
            || wording::check(&check, captured.as_ref()),
            || check_json(&check, longest),
        )?;
        if check.findings.is_empty() {
            Ok(())
        } else {
            Err(CommandFailure::Reported(Shortfall::Findings(
                check.findings.len(),
            )))
        }
    })
}

fn check_json(check: &Check, longest: Option<Duration>) -> Json {
    let peers_shown = match check.players {
        Players::NotCaptured => None,
        Players::NoneShown => Some(0),
        Players::Shown(count) => Some(count),
    };
    let problems = check
        .findings
        .iter()
        .map(|finding| {
            let problem = wording::check_problem(finding);
            Json::Object(vec![
                ("kind", Json::text(kind(finding))),
                ("title", Json::Text(problem.title)),
                ("why", Json::Text(problem.why)),
                ("what_to_do", Json::Text(problem.remedy)),
            ])
        })
        .collect();
    Json::Object(vec![
        (
            "capture_seconds",
            Json::optional(longest, |present_longest| {
                Json::Number(present_longest.as_secs())
            }),
        ),
        ("peers_shown", Json::optional(peers_shown, Json::count)),
        ("wifi_signal", wifi_signal_json(&check.signal)),
        ("problems", Json::List(problems)),
    ])
}

fn wifi_signal_json(signal: &Signal) -> Json {
    if *signal == Signal::Absent {
        return Json::Null;
    }
    Json::Object(vec![
        (
            "percent",
            Json::optional(wording::signal_percent(signal), |percent| {
                Json::Number(u64::from(percent))
            }),
        ),
        ("source", Json::text(wording::SIGNAL_SOURCE)),
        (
            "problem",
            Json::optional(wording::signal_problem(signal), Json::Text),
        ),
    ])
}

fn kind(finding: &Finding) -> &'static str {
    match finding {
        Finding::Npcap(_) => "npcap",
        Finding::AdaptersUnlisted(_) => "adapters_unlisted",
        Finding::SharingOff { .. } => "sharing_off",
        Finding::WrongAdapter(_) => "wrong_adapter",
        Finding::AdapterWentAway(_) => "adapter_went_away",
        Finding::CaptureFailed(_) => "capture_failed",
        Finding::NoConsoleSeen(_) => "no_console_seen",
        Finding::UnreadTraffic(_) => "unread_traffic",
        Finding::DeviceFilter(_) => "device_filter",
        Finding::EveryPeerHidden(_) => "every_peer_hidden",
        Finding::OnlyServers(_) => "only_servers",
    }
}

#[cfg(test)]
mod tests;
