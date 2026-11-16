mod analyse;
mod record;

use std::fs::File;
use std::io::{self, Write};

use self::analyse::analyse;
use self::record::record;
use crate::command::{CommandFailure, Subcommand, positional};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "record",
        text: wording::RECORD_COMMAND,
        run: record,
    },
    Subcommand {
        name: "analyse",
        text: wording::ANALYSE_COMMAND,
        run: analyse,
    },
];

pub(crate) fn create(path: &str) -> io::Result<Box<dyn Write + Send>> {
    Ok(Box::new(File::create_new(path)?))
}

fn first_path<'file>(
    arguments: &'file [String],
    message: &str,
) -> Result<(&'file str, &'file [String]), CommandFailure> {
    positional(arguments).ok_or_else(|| CommandFailure::Usage(message.to_owned()))
}
