use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::storage::{Edit, NonEmptyText};

use super::{address, save};
use crate::command::{CommandFailure, CommandOption, Host, Options, TEXT_FLAG, flags, options};
use crate::wording;

fn text_of(options: &Options<'_>) -> Option<NonEmptyText> {
    NonEmptyText::parse(options.get(TEXT_FLAG)?)
}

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
            Self::Label => wording::LABEL_OPTIONS,
            Self::Note => wording::NOTE_OPTIONS,
        }
    }

    fn done(self, peer: IpAddr, text: Option<&str>) -> String {
        match self {
            Self::Label => wording::label_saved(peer, text),
            Self::Note => wording::note_saved(peer, text),
        }
    }
}

fn text(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
    kind: TextKind,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(kind.options()))?;
    let peer = address(&options)?;
    let text = text_of(&options);
    let done = kind.done(peer, text.as_ref().map(NonEmptyText::text));
    save(host, kind.edit(peer, text), output, &done)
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
