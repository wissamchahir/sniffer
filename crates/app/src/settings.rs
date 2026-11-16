use std::io::Write;

use sniffer_engine::VariantArray;
use sniffer_engine::setting::Setting;

use crate::command::{
    CommandFailure, Host, Subcommand, chosen_format, flags, options, print, with_storage,
};
use crate::json::Json;
use crate::table;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "settings",
        usage: wording::SETTINGS_USAGE,
        summary: wording::SETTINGS_SUMMARY,
        options: wording::JSON_ONLY,
        examples: wording::SETTINGS_EXAMPLES,
        run: settings,
    },
    Subcommand {
        name: "set",
        usage: wording::SET_USAGE,
        summary: wording::SET_SUMMARY,
        options: wording::JSON_ONLY,
        examples: wording::SET_EXAMPLES,
        run: set,
    },
];

fn settings(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    options(&arguments, &flags(wording::JSON_ONLY))?;
    with_storage(host, |storage| {
        let values: Vec<(Setting, String, String)> = Setting::VARIANTS
            .iter()
            .map(|&setting| (setting, storage.setting(setting), setting.default_text()))
            .collect();
        print(
            output,
            format,
            || {
                let headings = wording::SETTING_HEADINGS
                    .iter()
                    .map(|heading| (*heading).to_owned())
                    .collect();
                let rows = values.iter().map(|(setting, value, default)| {
                    vec![
                        setting.name().to_owned(),
                        value.clone(),
                        default.clone(),
                        wording::setting_source(value == default).to_owned(),
                        wording::setting_does(*setting).to_owned(),
                    ]
                });
                let lines = table::lines(std::iter::once(headings).chain(rows));
                format!("{}\n", lines.join("\n"))
            },
            || {
                Json::Object(vec![(
                    "settings",
                    Json::list(&values, |(setting, value, default)| {
                        Json::Object(vec![
                            ("name", Json::text(setting.name())),
                            ("value", Json::text(value)),
                            ("default", Json::text(default)),
                            (
                                "source",
                                Json::text(wording::setting_source(value == default)),
                            ),
                        ])
                    }),
                )])
            },
        )
    })
}

fn set(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let [name, given] = arguments.as_slice() else {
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
        let value = storage.setting(setting);
        print(
            output,
            format,
            || format!("{}\n", wording::setting_set(setting, &value)),
            || {
                Json::Object(vec![
                    ("name", Json::text(setting.name())),
                    ("value", Json::text(&value)),
                ])
            },
        )
    })
}

#[cfg(test)]
mod tests;
