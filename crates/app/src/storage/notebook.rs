use std::fs::File;
use std::io::Write;

use sniffer_engine::storage::{Counts, NotebookFile};

use crate::command::{
    CHECK_FLAG, CommandFailure, Host, REPLACE_FLAG, chosen_format, options, options_and_one_word,
    positional, print, with_storage,
};
use crate::json::Json;
use crate::wording;

pub(super) fn export(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let (path, rest) = positional(&remaining_arguments)
        .ok_or_else(|| CommandFailure::Usage(wording::NO_EXPORT_FILE.to_owned()))?;
    options(rest, wording::JSON_ONLY)?;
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
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let (given, path) = options_and_one_word(
        &remaining_arguments,
        wording::IMPORT_COMMAND.options,
        wording::MORE_THAN_ONE_IMPORT_FILE,
    )?;
    let is_replace = given.is_given(REPLACE_FLAG);
    let is_check = given.is_given(CHECK_FLAG);
    let import_path =
        path.ok_or_else(|| CommandFailure::Usage(wording::NO_IMPORT_FILE.to_owned()))?;
    let file = File::open(import_path)
        .map_err(|error| CommandFailure::Unable(wording::read_failure(import_path, error)))?;
    let notebook = NotebookFile::read_limited(file).map_err(|refusal| {
        CommandFailure::Unable(wording::notebook_refused(import_path, &refusal))
    })?;
    let report = with_storage(host, |storage| {
        if is_check {
            storage.check_import(&notebook, is_replace)
        } else {
            storage.import(notebook, is_replace)
        }
        .map_err(CommandFailure::from)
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
