use std::io::Write;

use sniffer_engine::VariantArray as _;
use sniffer_engine::setting::Setting;

use crate::command::{
    CommandFailure, Host, Subcommand, chosen_format, options, print, with_storage,
};
use crate::json::Json;
use crate::table;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "settings",
        text: wording::SETTINGS_COMMAND,
        run: settings,
    },
    Subcommand {
        name: "set",
        text: wording::SET_COMMAND,
        run: set,
    },
];

fn settings(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    options(&remaining_arguments, wording::JSON_ONLY)?;
    with_storage(host, |storage| {
        let values: Vec<(Setting, String, String, &str)> = Setting::VARIANTS
            .iter()
            .map(|&setting| {
                let value = storage.setting(setting);
                let default = setting.default_text();
                let source = wording::setting_source(value == default);
                (setting, value, default, source)
            })
            .collect();
        print(
            output,
            format,
            || {
                let rows = values.iter().map(|(setting, value, default, source)| {
                    vec![
                        setting.name().to_owned(),
                        value.clone(),
                        default.clone(),
                        (*source).to_owned(),
                        wording::setting_does(*setting).to_owned(),
                    ]
                });
                let lines = table::headed(&wording::SETTING_HEADINGS, rows);
                table::text(&lines)
            },
            || {
                Json::Object(vec![(
                    "settings",
                    Json::list(&values, |(setting, value, default, source)| {
                        Json::Object(vec![
                            ("name", Json::text(setting.name())),
                            ("value", Json::text(value)),
                            ("default", Json::text(default)),
                            ("source", Json::text(*source)),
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
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let [name, given] = remaining_arguments.as_slice() else {
        return Err(CommandFailure::Usage(wording::SET_ARGUMENTS.to_owned()));
    };
    let setting =
        Setting::named(name).ok_or_else(|| CommandFailure::Usage(wording::not_a_setting(name)))?;
    let edit = setting
        .edit(given)
        .ok_or_else(|| CommandFailure::Usage(wording::wrong_setting_value(setting, given)))?;
    with_storage(host, |storage| {
        storage.edit(edit)?;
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
