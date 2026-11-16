use std::io::Write;

use crate::command::{CommandFailure, CommandOption, Host, Subcommand, commands, unwritable};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "completion",
    usage: wording::COMPLETION_USAGE,
    summary: wording::COMPLETION_SUMMARY,
    options: &[],
    examples: wording::COMPLETION_EXAMPLES,
    run: completion,
}];

fn completion(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    match arguments {
        [shell] if shell == wording::COMPLETION_SHELL => {
            write!(output, "{}", powershell()).map_err(|error| unwritable(&error))
        }
        _ => Err(CommandFailure::Usage(
            wording::COMPLETION_ARGUMENTS.to_owned(),
        )),
    }
}

fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn values(option: &CommandOption) -> String {
    if option.takes.is_none() {
        return wording::NO_VALUE.to_owned();
    }
    let known: Vec<String> = option.values.iter().map(|value| quoted(value)).collect();
    format!("@({})", known.join(", "))
}

fn powershell() -> String {
    let entries: Vec<String> = commands()
        .map(|command| {
            let options: Vec<String> = command
                .options
                .iter()
                .map(|option| format!("            {} = {}\n", quoted(option.flag), values(option)))
                .collect();
            format!(
                "        {} = [ordered]@{{\n{}        }}\n",
                quoted(command.name),
                options.concat()
            )
        })
        .collect();
    format!(
        "{}{}{}",
        wording::COMPLETER_HEAD,
        entries.concat(),
        wording::COMPLETER_TAIL
    )
}

#[cfg(test)]
mod tests;
