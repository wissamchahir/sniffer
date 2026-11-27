use std::io::Write;
use std::mem;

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
    shape: Shape,
}

#[derive(Debug, Default)]
enum Shape {
    #[default]
    Blank,
    Written,
    Alternate {
        last_frame: String,
    },
}

impl Screen {
    pub(crate) fn append(
        &mut self,
        output: &mut dyn Write,
        frame: &str,
        format: Format,
    ) -> Result<(), CommandFailure> {
        let separator = if matches!(self.shape, Shape::Blank) || format != Format::Text {
            ""
        } else {
            "\n"
        };
        if matches!(self.shape, Shape::Blank) {
            self.shape = Shape::Written;
        }
        write_text(output, &format!("{separator}{frame}"))
    }

    pub(crate) fn draw(
        &mut self,
        output: &mut dyn Write,
        frame: &str,
    ) -> Result<(), CommandFailure> {
        let opening = if matches!(self.shape, Shape::Alternate { .. }) {
            ""
        } else {
            ALTERNATE_SCREEN
        };
        self.shape = Shape::Alternate {
            last_frame: frame.to_owned(),
        };
        let lines: String = frame
            .lines()
            .flat_map(|line| [line, ERASE_REST_OF_LINE, "\n"])
            .collect();
        write_text(
            output,
            &format!("{opening}{CURSOR_HOME}{lines}{ERASE_BELOW}"),
        )
    }

    pub(crate) fn close(&mut self, output: &mut dyn Write) -> Result<(), CommandFailure> {
        let Shape::Alternate { last_frame } = mem::replace(&mut self.shape, Shape::Written) else {
            return Ok(());
        };
        write_text(output, &format!("{MAIN_SCREEN}{last_frame}"))
    }
}
