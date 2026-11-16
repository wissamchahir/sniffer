use std::io::Write;

use sniffer_engine::VariantArray;
use sniffer_engine::setting::Setting;

use crate::command::{CommandFailure, Host, Subcommand, options, unwritable, with_storage};
use crate::table;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "settings",
        usage: wording::SETTINGS_USAGE,
        summary: wording::SETTINGS_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::SETTINGS_EXAMPLES,
        run: settings,
    },
    Subcommand {
        name: "set",
        usage: wording::SET_USAGE,
        summary: wording::SET_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::SET_EXAMPLES,
        run: set,
    },
];

fn settings(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    with_storage(host, |storage| {
        let headings = wording::SETTING_HEADINGS
            .iter()
            .map(|heading| (*heading).to_owned())
            .collect();
        let rows = Setting::VARIANTS.iter().map(|&setting| {
            let value = storage.setting(setting);
            let default = setting.default_text();
            let source = wording::setting_source(value == default);
            vec![
                setting.name().to_owned(),
                value,
                default,
                source.to_owned(),
                wording::setting_does(setting).to_owned(),
            ]
        });
        let lines = table::lines(std::iter::once(headings).chain(rows));
        writeln!(output, "{}", lines.join("\n")).map_err(|error| unwritable(&error))
    })
}

fn set(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [name, given] = arguments else {
        return Err(CommandFailure::Usage(wording::SET_ARGUMENTS.to_owned()));
    };
    let setting =
        Setting::named(name).ok_or_else(|| CommandFailure::Usage(wording::not_a_setting(name)))?;
    let edit = setting
        .edit(given)
        .ok_or_else(|| CommandFailure::Usage(wording::wrong_setting_value(setting, given)))?;
    with_storage(host, |storage| {
        storage
            .edit(edit)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let done = wording::setting_set(setting, &storage.setting(setting));
        writeln!(output, "{done}").map_err(|error| unwritable(&error))
    })
}

#[cfg(test)]
mod tests;
