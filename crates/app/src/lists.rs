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
        usage: wording::LISTS_USAGE,
        summary: wording::LISTS_SUMMARY,
        options: wording::LISTS_OPTIONS,
        examples: wording::LISTS_EXAMPLES,
        run: lists,
    },
    Subcommand {
        name: "type",
        usage: wording::TYPE_USAGE,
        summary: wording::TYPE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::TYPE_EXAMPLES,
        run: classify,
    },
    Subcommand {
        name: "types",
        usage: wording::TYPES_USAGE,
        summary: wording::TYPES_SUMMARY,
        options: wording::TYPES_OPTIONS,
        examples: wording::TYPES_EXAMPLES,
        run: capture_types,
    },
    Subcommand {
        name: "rules",
        usage: wording::RULES_USAGE,
        summary: wording::RULES_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::RULES_EXAMPLES,
        run: rules,
    },
    Subcommand {
        name: "unhide",
        usage: wording::UNHIDE_USAGE,
        summary: wording::UNHIDE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::UNHIDE_EXAMPLES,
        run: unhide,
    },
];

#[cfg(test)]
pub(crate) mod tests;
