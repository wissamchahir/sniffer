use crate::choices::Addresses;
use crate::parts;
use crate::peers::Column;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, FocusHandle, FontWeight, MouseButton, Role, deferred, div,
    prelude::*, px,
};
use sniffer_engine::export::{self, Fields};
use sniffer_engine::sightings::Sightings;
use sniffer_engine::storage::{Counts, ImportFailure, ImportMode, ImportReport, NotebookFile};
use std::env;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(test)]
mod tests;

pub(crate) const SUGGESTED_NAME: &str = "sniffer-notebook.json";
const DIALOG_WIDTH: f32 = 480.0;
const DIALOG_TOP: f32 = 96.0;
const COUNT_WIDTH: f32 = 76.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Csv,
    Json,
}

impl Format {
    pub(crate) fn suggested_name(self) -> &'static str {
        match self {
            Self::Csv => "sniffer-peers.csv",
            Self::Json => "sniffer-peers.json",
        }
    }

    pub(crate) fn text(
        self,
        sightings: &Sightings,
        (now, addresses): (SystemTime, Addresses),
        columns: &[Column],
    ) -> String {
        let fields = Fields::named(
            columns
                .iter()
                .flat_map(|column| column.fields().iter().copied()),
        );
        let address = |shown: IpAddr| wording::address(shown, addresses);
        match self {
            Self::Csv => export::csv_with(sightings, now, &fields, &address),
            Self::Json => export::json_with(sightings, now, &fields, &address),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Entries {
    Labels,
    Notes,
    Lists,
    Members,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Add,
    Keep,
    Replace,
}

#[derive(Debug)]
pub(crate) enum Unread {
    Unopened(io::Error),
    Refused(ImportFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Import {
    pub(crate) name: String,
    pub(crate) file: NotebookFile,
    pub(crate) mode: ImportMode,
}

pub(crate) struct Preview<'shell> {
    pub(crate) import: &'shell Import,
    pub(crate) report: ImportReport,
    pub(crate) has_differences: bool,
}

pub(crate) fn read(path: &Path) -> Result<NotebookFile, Unread> {
    let file = File::open(path).map_err(Unread::Unopened)?;
    NotebookFile::read_limited(file).map_err(Unread::Refused)
}

pub(crate) fn name_of(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

pub(crate) fn folder() -> PathBuf {
    env::home_dir().map_or_else(PathBuf::new, |home| home.join("Documents"))
}

fn counts(report: &ImportReport, entries: Entries) -> Counts {
    match entries {
        Entries::Labels => report.labels,
        Entries::Notes => report.notes,
        Entries::Lists => report.saved_lists,
        Entries::Members => report.lists,
    }
}

fn count(counts: Counts, outcome: Outcome) -> usize {
    match outcome {
        Outcome::Add => counts.added,
        Outcome::Keep => counts.kept,
        Outcome::Replace => counts.replaced,
    }
}

pub(crate) fn has_changes(report: &ImportReport) -> bool {
    [
        report.labels,
        report.notes,
        report.saved_lists,
        report.lists,
    ]
    .iter()
    .any(|counts| counts.added > 0 || counts.replaced > 0)
}

pub(crate) fn layer(
    preview: &Preview<'_>,
    scope: &FocusHandle,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let has_changes = has_changes(&preview.report);
    let outcomes = [Outcome::Add, Outcome::Keep, Outcome::Replace];
    let headings = outcomes.map(|outcome| wording::outcome(outcome).to_owned());
    let rows = [
        Entries::Labels,
        Entries::Notes,
        Entries::Lists,
        Entries::Members,
    ]
    .map(|entries| {
        let found = counts(&preview.report, entries);
        let name = wording::entries(entries);
        let cells = outcomes.map(|outcome| {
            let number = count(found, outcome).to_string();
            let selector = format!("{name} {}: {number}", wording::outcome(outcome));
            (number, selector)
        });
        count_row(name, cells, tokens)
    });
    let choices = [ImportMode::KeepExisting, ImportMode::Replace].map(|mode| {
        let name = wording::mode(mode);
        let is_on = preview.import.mode == mode;
        parts::button(name, tokens)
            .role(Role::RadioButton)
            .aria_selected(is_on)
            .when(is_on, |chosen| chosen.bg(tokens.selected))
            .on_click(context.listener(move |shell, _, _, shell_context| {
                shell.choose_mode(mode, shell_context);
            }))
    });
    let choice = preview.has_differences.then(|| {
        div()
            .flex()
            .items_center()
            .gap(px(tokens::GAP))
            .px(px(tokens::HEADER_INSET))
            .py(px(tokens::GAP))
            .border_b_1()
            .border_color(tokens.rule)
            .child(
                div()
                    .debug_selector(|| wording::DIFFERENCES.to_owned())
                    .flex_1()
                    .child(wording::DIFFERENCES),
            )
            .children(choices)
    });
    let nothing = (!has_changes).then(|| {
        div()
            .debug_selector(|| wording::NOTHING_TO_IMPORT.to_owned())
            .px(px(tokens::HEADER_INSET))
            .py(px(tokens::GAP))
            .border_b_1()
            .border_color(tokens.rule)
            .text_color(tokens.muted)
            .child(wording::NOTHING_TO_IMPORT)
    });
    let close = if has_changes {
        wording::CANCEL
    } else {
        wording::CLOSE
    };
    let dialog = div()
        .id("import")
        .track_focus(scope)
        .role(Role::Dialog)
        .aria_label(wording::IMPORT_TITLE)
        .occlude()
        .flex()
        .flex_col()
        .w(px(DIALOG_WIDTH))
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .on_mouse_down(MouseButton::Left, |_, _, app| app.stop_propagation())
        .child(
            div()
                .p(px(tokens::HEADER_INSET))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    div()
                        .debug_selector(|| wording::IMPORT_TITLE.to_owned())
                        .text_size(px(tokens::EMPTY_TITLE_SIZE))
                        .line_height(px(tokens::EMPTY_TITLE_LINE_HEIGHT))
                        .font_weight(FontWeight::MEDIUM)
                        .child(wording::IMPORT_TITLE),
                )
                .child(
                    div()
                        .truncate()
                        .font_family(tokens.mono)
                        .text_color(tokens.muted)
                        .child(preview.import.name.clone()),
                ),
        )
        .child(
            count_row("", headings.map(|heading| (heading, String::new())), tokens)
                .text_color(tokens.muted),
        )
        .children(rows)
        .children(choice)
        .children(nothing)
        .child(
            div()
                .flex()
                .justify_end()
                .gap(px(tokens::GAP))
                .p(px(tokens::HEADER_INSET))
                .child(parts::button(close, tokens).on_click(context.listener(
                    |shell, _, _, shell_context| {
                        shell.cancel_import(shell_context);
                    },
                )))
                .when(has_changes, |buttons| {
                    buttons.child(parts::button(wording::IMPORT, tokens).on_click(
                        context.listener(|shell, _, _, shell_context| {
                            shell.finish_import(shell_context);
                        }),
                    ))
                }),
        );
    let shade = div()
        .id("import-shade")
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .occlude()
        .flex()
        .justify_center()
        .items_start()
        .pt(px(DIALOG_TOP))
        .child(dialog);
    deferred(shade).with_priority(3).into_any_element()
}

fn count_row(name: &'static str, cells: [(String, String); 3], tokens: Tokens) -> Div {
    div()
        .flex()
        .items_center()
        .h(px(tokens::ITEM_HEIGHT))
        .px(px(tokens::HEADER_INSET))
        .border_b_1()
        .border_color(tokens.rule)
        .child(div().flex_1().child(name))
        .children(cells.map(|(text, selector)| {
            div()
                .when(!selector.is_empty(), |counted| {
                    counted.debug_selector(|| selector).font_family(tokens.mono)
                })
                .w(px(COUNT_WIDTH))
                .text_right()
                .child(text)
        }))
}
