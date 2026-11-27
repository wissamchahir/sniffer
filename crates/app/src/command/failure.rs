use std::borrow::Cow;
use std::io::{self, Write};

use super::Shortfall;
use crate::json::{JSON_FLAG, Json};
use crate::wording;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandFailure {
    Usage(String),
    Unable(String),
    ServiceStopped(String),
    NotebookProblem(String),
    Late(String),
    Ambiguous(String),
    Interrupted,
    Reported(Shortfall),
}

struct Facts<'failure> {
    exit_code: u8,
    name: &'static str,
    message: Option<&'failure str>,
    json_message: Cow<'failure, str>,
}

impl CommandFailure {
    fn facts(&self) -> Facts<'_> {
        let (exit_code, name, message) = match self {
            Self::Usage(message) => (2, "usage", message),
            Self::Unable(message) => (1, "unable", message),
            Self::ServiceStopped(message) => (1, "service_stopped", message),
            Self::NotebookProblem(message) => (1, "notebook_problem", message),
            Self::Late(message) => (1, "late", message),
            Self::Ambiguous(message) => (3, "ambiguous_peer", message),
            Self::Interrupted => {
                return Facts {
                    exit_code: 1,
                    name: "interrupted",
                    message: None,
                    json_message: Cow::Borrowed(wording::INTERRUPTED),
                };
            }
            Self::Reported(shortfall) => {
                return Facts {
                    exit_code: 1,
                    name: "reported",
                    message: None,
                    json_message: Cow::Owned(wording::shortfall(shortfall)),
                };
            }
        };
        Facts {
            exit_code,
            name,
            message: Some(message),
            json_message: Cow::Borrowed(message),
        }
    }

    pub(super) fn exit_code(&self) -> u8 {
        self.facts().exit_code
    }

    #[cfg(test)]
    pub(super) fn name(&self) -> &'static str {
        self.facts().name
    }

    pub(super) fn message(&self) -> Option<&str> {
        self.facts().message
    }

    pub(super) fn json(&self) -> Json {
        let facts = self.facts();
        Json::Object(vec![(
            "error",
            Json::Object(vec![
                ("code", Json::text(facts.name)),
                ("message", Json::text(facts.json_message.into_owned())),
            ]),
        )])
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Format {
    #[default]
    Text,
    Json,
}

pub(crate) fn chosen_format(arguments: &[String]) -> Result<(Format, Vec<String>), CommandFailure> {
    let mut rest = Vec::with_capacity(arguments.len());
    let mut format = Format::Text;
    for argument in arguments {
        if argument == JSON_FLAG {
            if format == Format::Json {
                return Err(CommandFailure::Usage(wording::given_twice(JSON_FLAG)));
            }
            format = Format::Json;
        } else {
            rest.push(argument.clone());
        }
    }
    Ok((format, rest))
}

pub(crate) fn print(
    output: &mut dyn Write,
    format: Format,
    text: impl FnOnce() -> String,
    json: impl FnOnce() -> Json,
) -> Result<(), CommandFailure> {
    write_text(output, &rendered(format, text, json))
}

pub(crate) fn rendered(
    format: Format,
    text: impl FnOnce() -> String,
    json: impl FnOnce() -> Json,
) -> String {
    match format {
        Format::Text => text(),
        Format::Json => format!("{}\n", json()),
    }
}

pub(crate) fn write_text(output: &mut dyn Write, text: &str) -> Result<(), CommandFailure> {
    output
        .write_all(text.as_bytes())
        .map_err(|error| unwritable(&error))
}

pub(crate) fn unwritable(error: &io::Error) -> CommandFailure {
    CommandFailure::Unable(wording::unwritable(error))
}
