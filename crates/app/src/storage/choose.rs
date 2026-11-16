use std::io::Write;

use sniffer_engine::adapter::Choice;
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::storage::{Edit, SettingValue, has_words};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, CommandFailure, DEVICE_FLAG, Host, MIRROR_FLAG, Options, chosen_format, options,
    print, with_storage,
};
use crate::json::Json;
use crate::table;
use crate::wording;

struct Choices {
    adapter: Option<Choice>,
    device: Option<DeviceChoice>,
    mirroring: Option<Mirroring>,
}

pub(super) fn choose(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::CHOOSE_COMMAND.options)?;
    let Choices {
        adapter,
        device,
        mirroring,
    } = parse_choices(&options)?;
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
    let values = values_of(adapter, device, mirroring);
    with_storage(host, |storage| {
        storage.edit(Edit::Set(values))?;
        print(output, format, || table::text(&done), || json)
    })
}

fn parse_choices(options: &Options<'_>) -> Result<Choices, CommandFailure> {
    let adapter = worded(options, ADAPTER_FLAG).map(Choice::parse);
    let device = match worded(options, DEVICE_FLAG) {
        Some(given) => Some(
            DeviceChoice::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_a_hardware_address(given)))?,
        ),
        None => None,
    };
    let mirroring = match worded(options, MIRROR_FLAG) {
        Some(given) => Some(
            Mirroring::parse(given)
                .ok_or_else(|| CommandFailure::Usage(wording::not_on_or_off(MIRROR_FLAG, given)))?,
        ),
        None => None,
    };
    if adapter.is_none() && device.is_none() && mirroring.is_none() {
        return Err(CommandFailure::Usage(wording::no_choice()));
    }
    Ok(Choices {
        adapter,
        device,
        mirroring,
    })
}

fn worded<'given>(options: &Options<'given>, flag: &str) -> Option<&'given str> {
    options.get(flag).filter(|given| has_words(given))
}

fn values_of(
    adapter: Option<Choice>,
    device: Option<DeviceChoice>,
    mirroring: Option<Mirroring>,
) -> Vec<SettingValue> {
    adapter
        .map(SettingValue::Adapter)
        .into_iter()
        .chain(device.map(SettingValue::Device))
        .chain(mirroring.map(SettingValue::Mirroring))
        .collect()
}
