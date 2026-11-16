mod hiding;
mod refresh;
mod render;
pub(crate) mod types;

use self::hiding::{rules, unhide};
use self::refresh::lists;
use self::types::{capture_types, classify};
use crate::command::Subcommand;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "lists",
        text: wording::LISTS_COMMAND,
        run: lists,
    },
    Subcommand {
        name: "type",
        text: wording::TYPE_COMMAND,
        run: classify,
    },
    Subcommand {
        name: "types",
        text: wording::TYPES_COMMAND,
        run: capture_types,
    },
    Subcommand {
        name: "rules",
        text: wording::RULES_COMMAND,
        run: rules,
    },
    Subcommand {
        name: "unhide",
        text: wording::UNHIDE_COMMAND,
        run: unhide,
    },
];

#[cfg(test)]
pub(crate) mod tests;
