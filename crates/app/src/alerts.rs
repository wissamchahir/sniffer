#[cfg(test)]
mod tests;

use std::io::Write;

use sniffer_engine::VariantArray as _;
use sniffer_engine::alerts::{AlertKind, AlertSettings, switch_of};
use sniffer_engine::storage::{Edit, SettingValue};

use crate::command::{
    CommandFailure, Host, LINE_LOSS_FLAG, LISTED_PEER_FLAG, LISTED_REJOIN_FLAG, NEW_DEVICE_FLAG,
    NEW_PEER_FLAG, Subcommand, chosen_format, options, print, with_storage,
};
use crate::json::Json;
use crate::{table, wording};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "alerts",
    text: wording::ALERTS_COMMAND,
    run: alerts,
}];

pub(crate) const fn flag(kind: AlertKind) -> &'static str {
    match kind {
        AlertKind::NewPeer => NEW_PEER_FLAG,
        AlertKind::ListedPeer => LISTED_PEER_FLAG,
        AlertKind::ListedRejoin => LISTED_REJOIN_FLAG,
        AlertKind::NewDevice => NEW_DEVICE_FLAG,
        AlertKind::LineLoss => LINE_LOSS_FLAG,
    }
}

fn alerts(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::ALERTS_COMMAND.options)?;
    let mut switches = Vec::new();
    for &kind in AlertKind::VARIANTS {
        let flag = flag(kind);
        if let Some(given) = options.get(flag) {
            let is_enabled = switch_of(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_on_or_off(flag, given)))?;
            switches.push((kind, is_enabled));
        }
    }
    with_storage(host, |storage| {
        if !switches.is_empty() {
            let values = switches
                .iter()
                .map(|&(kind, is_enabled)| SettingValue::Alert { kind, is_enabled })
                .collect();
            storage.edit(Edit::Set(values))?;
        }
        let settings = storage.alert_settings();
        let is_listing = switches.is_empty();
        let shown: Vec<(AlertKind, bool)> = if is_listing {
            AlertKind::VARIANTS
                .iter()
                .map(|&kind| (kind, settings.is_enabled(kind)))
                .collect()
        } else {
            switches
        };
        print(
            output,
            format,
            || {
                if is_listing {
                    listing(settings)
                } else {
                    let lines: Vec<String> = shown
                        .iter()
                        .map(|&(kind, is_enabled)| wording::alert_switched(kind, is_enabled))
                        .collect();
                    table::text(&lines)
                }
            },
            || {
                Json::Object(vec![(
                    "alerts",
                    Json::list(&shown, |&(kind, is_enabled)| {
                        Json::Object(vec![
                            ("name", Json::text(kind.word())),
                            ("is_on", Json::Flag(is_enabled)),
                        ])
                    }),
                )])
            },
        )
    })
}

fn listing(settings: AlertSettings) -> String {
    let rows = AlertKind::VARIANTS.iter().map(|&kind| {
        vec![
            kind.word().to_owned(),
            wording::alert_state(settings.is_enabled(kind)).to_owned(),
            wording::alert_when(kind).to_owned(),
        ]
    });
    format!(
        "{}\n",
        table::headed(&wording::ALERT_HEADINGS, rows).join("\n")
    )
}
