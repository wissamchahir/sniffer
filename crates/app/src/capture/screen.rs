use std::io::Write;

use crate::command::{CommandFailure, Format, write_text};
use crate::sightings::Shown;

const ALTERNATE_SCREEN: &str = "\u{1b}[?1049h";
const MAIN_SCREEN: &str = "\u{1b}[?1049l";
const CURSOR_HOME: &str = "\u{1b}[H";
const ERASE_REST_OF_LINE: &str = "\u{1b}[K";
const ERASE_BELOW: &str = "\u{1b}[J";

#[derive(Debug, Default)]
pub(crate) struct Screen {
    pub(crate) shown: Shown,
    has_written: bool,
    is_alternate: bool,
    last_frame: String,
}

impl Screen {
    pub(crate) fn write(
        &mut self,
        output: &mut dyn Write,
        frame: &str,
        format: Format,
        is_drawn: bool,
    ) -> Result<(), CommandFailure> {
        let text = if is_drawn {
            let opening = if self.is_alternate {
                ""
            } else {
                ALTERNATE_SCREEN
            };
            self.is_alternate = true;
            frame.clone_into(&mut self.last_frame);
            let lines: String = frame
                .lines()
                .flat_map(|line| [line, ERASE_REST_OF_LINE, "\n"])
                .collect();
            format!("{opening}{CURSOR_HOME}{lines}{ERASE_BELOW}")
        } else {
            let separator = if self.has_written && format == Format::Text {
                "\n"
            } else {
                ""
            };
            format!("{separator}{frame}")
        };
        self.has_written = true;
        write_text(output, &text)
    }

    pub(crate) fn close(&mut self, output: &mut dyn Write) -> Result<(), CommandFailure> {
        if !self.is_alternate {
            return Ok(());
        }
        self.is_alternate = false;
        write_text(output, &format!("{MAIN_SCREEN}{}", self.last_frame))
    }
}
