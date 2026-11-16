use std::io::Write;

use sniffer_engine::adapter::Choice;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::storage::{Edit, SettingValue, has_words};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, CommandFailure, DEVICE_FLAG, Host, MIRROR_FLAG, chosen_format, options, print,
    with_storage,
};
use crate::json::Json;
use crate::table;
use crate::wording;

pub(super) fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::CHOOSE_COMMAND.options)?;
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
    let values: Vec<SettingValue> = adapter
        .map(SettingValue::Adapter)
        .into_iter()
        .chain(device.map(SettingValue::Device))
        .chain(mirroring.map(SettingValue::Mirroring))
        .collect();
    with_storage(host, |storage| {
        storage.edit(Edit::Set(values))?;
        print(output, format, || table::text(&done), || json)
    })
}
