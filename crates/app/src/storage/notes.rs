use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::storage::{Edit, NonEmptyText};

use super::save;
use super::target::resolve;
use crate::command::{
    CommandFailure, CommandOption, Host, Options, TEXT_FLAG, chosen_format, options,
};
use crate::json::Json;
use crate::wording;

#[derive(Clone, Copy)]
enum TextKind {
    Label,
    Note,
}

impl TextKind {
    fn edit(self, peer: IpAddr, text: Option<NonEmptyText>) -> Edit {
        match self {
            Self::Label => Edit::Label { peer, text },
            Self::Note => Edit::Note { peer, text },
        }
    }

    fn options(self) -> &'static [CommandOption] {
        match self {
            Self::Label => wording::LABEL_COMMAND.options,
            Self::Note => wording::NOTE_COMMAND.options,
        }
    }

    fn done(self, peer: IpAddr, text: Option<&str>) -> String {
        match self {
            Self::Label => wording::label_saved(peer, text),
            Self::Note => wording::note_saved(peer, text),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Label => "label",
            Self::Note => "note",
        }
    }
}

fn text_of(options: &Options<'_>) -> Option<NonEmptyText> {
    NonEmptyText::parse(options.get(TEXT_FLAG)?)
}

fn text(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
    kind: TextKind,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, kind.options())?;
    let peer = resolve(&options, host)?;
    let text = text_of(&options);
    let shown = text.as_ref().map(NonEmptyText::text);
    let done = || kind.done(peer, shown);
    let json = Json::Object(vec![
        ("peer", Json::address(peer)),
        (kind.key(), Json::optional(shown, Json::text)),
    ]);
    let edit = kind.edit(peer, text.clone());
    save(host, edit, output, format, done, json)
}

pub(super) fn label(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    text(arguments, output, host, TextKind::Label)
}

pub(super) fn note(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    text(arguments, output, host, TextKind::Note)
}
