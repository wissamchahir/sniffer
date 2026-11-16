use std::fs::File;
use std::io::Write;

use sniffer_engine::storage::{Counts, NotebookFile};

use crate::command::{
    CHECK_FLAG, CommandFailure, FLAG_PREFIX, Host, REPLACE_FLAG, chosen_format, flags, options,
    positional, print, with_storage,
};
use crate::json::Json;
use crate::wording;

pub(super) fn export(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let (path, rest) = positional(&arguments)
        .ok_or_else(|| CommandFailure::Usage(wording::NO_EXPORT_FILE.to_owned()))?;
    options(rest, &flags(wording::JSON_ONLY))?;
    let export = with_storage(host, |storage| {
        storage
            .export()
            .map_err(|failure| CommandFailure::Unable(wording::export_failure(path, &failure)))
    })?;
    let mut file = (host.create)(path)
        .map_err(|error| CommandFailure::Unable(wording::create_failure(path, error)))?;
    file.write_all(export.text().as_bytes())
        .map_err(|error| CommandFailure::Unable(wording::write_failure(path, error)))?;
    file.flush()
        .map_err(|error| CommandFailure::Unable(wording::write_failure(path, error)))?;
    let contents = export.contents();
    print(
        output,
        format,
        || format!("{}\n", wording::exported(path, contents)),
        || {
            Json::Object(vec![
                ("file", Json::text(path)),
                ("labels", Json::count(contents.labels)),
                ("notes", Json::count(contents.notes)),
                ("list_entries", Json::count(contents.lists)),
            ])
        },
    )
}

pub(super) fn import(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let mut path = None;
    let mut is_replace = false;
    let mut is_check = false;
    for argument in &arguments {
        match argument.as_str() {
            REPLACE_FLAG if !is_replace => is_replace = true,
            REPLACE_FLAG => {
                return Err(CommandFailure::Usage(wording::replace_twice()));
            }
            CHECK_FLAG if !is_check => is_check = true,
            CHECK_FLAG => {
                return Err(CommandFailure::Usage(wording::check_twice()));
            }
            given if given.starts_with(FLAG_PREFIX) => {
                return Err(CommandFailure::Usage(wording::unknown_option(given)));
            }
            given => match path {
                None => path = Some(given),
                Some(_) => {
                    return Err(CommandFailure::Usage(
                        wording::MORE_THAN_ONE_IMPORT_FILE.to_owned(),
                    ));
                }
            },
        }
    }
    let path = path.ok_or_else(|| CommandFailure::Usage(wording::NO_IMPORT_FILE.to_owned()))?;
    let file = File::open(path)
        .map_err(|error| CommandFailure::Unable(wording::read_failure(path, error)))?;
    let notebook = NotebookFile::read_limited(file)
        .map_err(|refusal| CommandFailure::Unable(wording::notebook_refused(path, &refusal)))?;
    let report = with_storage(host, |storage| {
        if is_check {
            storage.check_import(&notebook, is_replace)
        } else {
            storage.import(notebook, is_replace)
        }
        .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))
    })?;
    print(
        output,
        format,
        || format!("{}\n", wording::imported(&report)),
        || {
            Json::Object(vec![
                ("is_check", Json::Flag(is_check)),
                ("is_replace", Json::Flag(is_replace)),
                ("labels", counts_json(&report.labels)),
                ("notes", counts_json(&report.notes)),
                ("list_entries", counts_json(&report.lists)),
            ])
        },
    )
}

fn counts_json(counts: &Counts) -> Json {
    Json::Object(vec![
        ("added", Json::count(counts.added)),
        ("kept", Json::count(counts.kept)),
        ("replaced", Json::count(counts.replaced)),
    ])
}
