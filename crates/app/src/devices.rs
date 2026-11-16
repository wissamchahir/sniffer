#[cfg(test)]
mod tests;

use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::adapter::CaptureAdapter;
use sniffer_engine::capturing::{Snapshot, Source};
use sniffer_engine::devices::{Neighbour, Neighbourhood};
use sniffer_engine::sniffer::Need;
use sniffer_engine::text::HardwareAddress;

use crate::command::{
    CommandFailure, Host, Subcommand, adapter_choice, chosen_adapter, chosen_format, options,
    print, with_engine,
};
use crate::json::Json;
use crate::wording::{self, UNKNOWN};
use crate::{display, table, waiting};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "devices",
    text: wording::DEVICES_COMMAND,
    run: devices,
}];

fn report_json(devices: Json, problems: Json, snapshot: &Snapshot) -> Json {
    Json::Object(vec![
        ("devices", devices),
        ("problems", problems),
        (
            "capture",
            display::capture_json(snapshot, snapshot.peer_count),
        ),
    ])
}

fn devices(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::DEVICES_COMMAND.options)?;
    let asked = adapter_choice(&options);
    with_engine(host, |sniffer| {
        let choice = chosen_adapter(sniffer, asked);
        waiting::ready(sniffer, host, &[Need::Settled(Some(choice)), Need::Lists])?;
        let snapshot = sniffer.capture();
        let Some(adapter) = shown_adapter(&snapshot) else {
            print(
                output,
                format,
                || display::capture(&snapshot, snapshot.peer_count),
                || report_json(Json::List(Vec::new()), Json::List(Vec::new()), &snapshot),
            )?;
            return Err(CommandFailure::Reported);
        };
        let neighbourhood = sniffer.neighbours(&adapter);
        print(
            output,
            format,
            || render(&neighbourhood),
            || {
                report_json(
                    Json::list(&neighbourhood.neighbours, neighbour_json),
                    Json::list(&neighbourhood.problems, |problem| {
                        Json::text(wording::neighbour_problem(problem))
                    }),
                    &snapshot,
                )
            },
        )
    })
}

fn neighbour_json(neighbour: &Neighbour) -> Json {
    let maker = neighbour.maker.as_ref();
    Json::Object(vec![
        (
            "hardware",
            Json::text(HardwareAddress(neighbour.hardware).to_string()),
        ),
        (
            "addresses",
            Json::list(&neighbour.addresses, |&address| Json::address(address)),
        ),
        (
            "maker",
            Json::optional(maker, |present_maker| Json::text(&present_maker.value)),
        ),
        (
            "maker_source",
            Json::optional(maker, |present_maker| {
                Json::text(present_maker.source.origin.to_string())
            }),
        ),
        (
            "maker_source_date",
            Json::optional(maker, |present_maker| {
                Json::Time(present_maker.source.as_of)
            }),
        ),
        (
            "is_neighbour_table",
            Json::Flag(neighbour.seen_by.is_neighbour_table),
        ),
        (
            "is_mobile_hotspot",
            Json::Flag(neighbour.seen_by.is_mobile_hotspot),
        ),
        ("is_captured", Json::Flag(neighbour.seen_by.is_captured)),
    ])
}

fn shown_adapter(snapshot: &Snapshot) -> Option<CaptureAdapter> {
    match &snapshot.source {
        Source::Found(adapter) => Some(adapter.clone()),
        Source::Unchecked | Source::Absent(_) | Source::Unlisted(_) => None,
    }
}

fn render(neighbourhood: &Neighbourhood) -> String {
    let mut lines = table::headed(
        &wording::DEVICE_HEADINGS,
        neighbourhood.neighbours.iter().map(row),
    );
    lines.extend(
        neighbourhood
            .problems
            .iter()
            .map(wording::neighbour_problem),
    );
    table::text(&lines)
}

fn row(neighbour: &Neighbour) -> Vec<String> {
    vec![
        HardwareAddress(neighbour.hardware).to_string(),
        addresses(&neighbour.addresses),
        neighbour.maker.as_ref().map_or_else(
            || UNKNOWN.to_owned(),
            |maker| {
                format!(
                    "{}, {}",
                    wording::shown(&maker.value),
                    wording::source(maker.source)
                )
            },
        ),
        wording::seen_by(neighbour.seen_by),
    ]
}

fn addresses(addresses: &[IpAddr]) -> String {
    if addresses.is_empty() {
        return UNKNOWN.to_owned();
    }
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
