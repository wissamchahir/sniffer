use std::io::Write;
use std::path::Path;

use sniffer_engine::storage::{Counts, ImportMode, NotebookFile, Policy, SavedFile};

use super::open_to_read;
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
    (host.save)(
        &SavedFile::at(Path::new(path), Policy::KeepExisting),
        export.text().as_bytes(),
    )
    .map_err(|failure| CommandFailure::Unable(wording::export_unsaved(path, &failure)))?;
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
                ("lists", Json::count(contents.saved_lists)),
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
        wording::IMPORT_ARGUMENTS,
    )?;
    let mode = if given.is_given(REPLACE_FLAG) {
        ImportMode::Replace
    } else {
        ImportMode::KeepExisting
    };
    let is_check = given.is_given(CHECK_FLAG);
    let import_path =
        path.ok_or_else(|| CommandFailure::Usage(wording::IMPORT_ARGUMENTS.to_owned()))?;
    let file = open_to_read(import_path)?;
    let notebook = NotebookFile::read_limited(file).map_err(|refusal| {
        CommandFailure::Unable(wording::notebook_refused(import_path, &refusal))
    })?;
    let report = with_storage(host, |storage| {
        if is_check {
            storage.check_import(&notebook, mode)
        } else {
            storage.import(notebook, mode)
        }
        .map_err(CommandFailure::from)
    })?;
    print(
        output,
        format,
        || format!("{}\n", wording::imported(&report, is_check)),
        || {
            Json::Object(vec![
                ("is_check", Json::Flag(is_check)),
                ("is_replace", Json::Flag(mode == ImportMode::Replace)),
                ("labels", counts_json(&report.labels)),
                ("notes", counts_json(&report.notes)),
                ("lists", counts_json(&report.saved_lists)),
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
