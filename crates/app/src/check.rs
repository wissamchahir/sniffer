use std::io::Write;

use sniffer_engine::check::{Check, Finding, Players};
use sniffer_engine::sniffer::Need;

use crate::command::{
    CommandFailure, Host, Subcommand, adapter_choice, chosen_format, flags, options, print,
    seconds, with_engine,
};
use crate::json::Json;
use crate::lists::types::collect;
use crate::waiting;
use crate::wording::{self, Captured};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "check",
    usage: wording::CHECK_USAGE,
    summary: wording::CHECK_SUMMARY,
    options: wording::CHECK_OPTIONS,
    examples: wording::CHECK_EXAMPLES,
    run: check,
}];

fn check(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let options = options(&arguments, &flags(wording::CHECK_OPTIONS))?;
    let longest = seconds(&options)?;
    let asked = adapter_choice(&options);
    with_engine(host, |sniffer| {
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
        let snapshot = if let Some(longest) = longest {
            waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
            collect(sniffer, &choice, longest, host)?
        } else {
            waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
            sniffer.capture()
        };
        let check = sniffer.check();
        let captured = longest.map(|longest| Captured {
            longest,
            snapshot: &snapshot,
        });
        print(
            output,
            format,
            || wording::check(&check, captured.as_ref()),
            || check_json(&check, longest.map(|longest| longest.as_secs())),
        )?;
        if check.findings.is_empty() {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn check_json(check: &Check, seconds: Option<u64>) -> Json {
    let peers_shown = match check.players {
        Players::NotCaptured => None,
        Players::NoneShown => Some(0),
        Players::Shown(count) => Some(count),
    };
    let problems = check
        .findings
        .iter()
        .zip(wording::check_problems(check))
        .map(|(finding, [title, why, remedy])| {
            Json::Object(vec![
                ("kind", Json::text(kind(finding))),
                ("title", Json::Text(title)),
                ("why", Json::Text(why)),
                ("what_to_do", Json::Text(remedy)),
            ])
        })
        .collect();
    Json::Object(vec![
        ("capture_seconds", Json::optional(seconds, Json::Number)),
        ("peers_shown", Json::optional(peers_shown, Json::count)),
        ("problems", Json::List(problems)),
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
