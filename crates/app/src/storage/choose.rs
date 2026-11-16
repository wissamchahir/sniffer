use std::io::Write;

use sniffer_engine::adapter::Choice;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::storage::{Edit, has_words};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, CommandFailure, DEVICE_FLAG, Host, MIRROR_FLAG, chosen_format, flags, options,
    print, with_storage,
};
use crate::json::Json;
use crate::wording;

pub(super) fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let options = options(&arguments, &flags(wording::CHOOSE_OPTIONS))?;
    let adapter = options
        .get(ADAPTER_FLAG)
        .filter(|given| has_words(given))
        .map(Choice::parse);
    let device = match options.get(DEVICE_FLAG).filter(|given| has_words(given)) {
        Some(given) => Some(
            DeviceChoice::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_a_hardware_address(given)))?,
        ),
        None => None,
    };
    let mirroring = match options.get(MIRROR_FLAG).filter(|given| has_words(given)) {
        Some(given) => Some(
            Mirroring::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_on_or_off(MIRROR_FLAG, given)))?,
        ),
        None => None,
    };
    if adapter.is_none() && device.is_none() && mirroring.is_none() {
        return Err(CommandFailure::Usage(wording::no_choice()));
    }
    let json = Json::Object(vec![
        (
            "adapter",
            Json::optional(adapter.as_ref(), |choice| Json::text(choice.to_string())),
        ),
        (
            "device",
            Json::optional(device, |choice| Json::text(choice.to_string())),
        ),
        (
            "mirroring",
            Json::optional(mirroring, |choice| Json::text(choice.to_string())),
        ),
    ]);
    let mut done = Vec::new();
    if let Some(choice) = &adapter {
        done.push(wording::adapter_chosen(choice));
    }
    if let Some(choice) = device {
        done.push(wording::device_chosen(choice));
    }
    if let Some(choice) = mirroring {
        done.push(wording::mirroring_chosen(choice));
    }
    with_storage(host, |storage| {
        if let Some(choice) = adapter {
            storage
                .edit(Edit::Choose(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        if let Some(choice) = device {
            storage
                .edit(Edit::ChooseDevice(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        if let Some(choice) = mirroring {
            storage
                .edit(Edit::ChooseMirroring(choice))
                .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        }
        print(output, format, || format!("{}\n", done.join("\n")), || json)
    })
}
