#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::show;

#[cfg(windows)]
use crate::message::Message;

pub const SIDE: usize = 16;
const GLYPH_WIDTH: usize = 3;
const GLYPH_HEIGHT: usize = 5;
const GLYPH_GAP: usize = 1;
const LARGER: usize = 2;
const DIGITS: [[u8; GLYPH_HEIGHT]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111],
    [0b010, 0b110, 0b010, 0b010, 0b111],
    [0b111, 0b001, 0b111, 0b100, 0b111],
    [0b111, 0b001, 0b111, 0b001, 0b111],
    [0b101, 0b101, 0b111, 0b001, 0b001],
    [0b111, 0b100, 0b111, 0b001, 0b111],
    [0b111, 0b100, 0b111, 0b101, 0b111],
    [0b111, 0b001, 0b001, 0b001, 0b001],
    [0b111, 0b101, 0b111, 0b101, 0b111],
    [0b111, 0b101, 0b111, 0b001, 0b111],
];
const PLUS: [u8; GLYPH_HEIGHT] = [0b000, 0b010, 0b111, 0b010, 0b000];

#[cfg(windows)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unshown {
    Unlabelled,
    Drawn(Message),
    Taskbar(Message),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Badge<'text> {
    pub label: &'text str,
    pub description: &'text str,
    pub colors: Colors,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Colors {
    pub fill: [u8; 3],
    pub ink: [u8; 3],
}

#[must_use]
pub fn pixels(label: &str, colors: Colors) -> Option<Vec<[u8; 3]>> {
    let glyphs = label
        .chars()
        .map(|character| match character {
            '+' => Some(PLUS),
            digit => DIGITS
                .get(usize::try_from(digit.to_digit(10)?).ok()?)
                .copied(),
        })
        .collect::<Option<Vec<_>>>()?;
    let width = glyphs
        .len()
        .checked_mul(GLYPH_WIDTH + GLYPH_GAP)?
        .checked_sub(GLYPH_GAP)?;
    let scale = if width.checked_mul(LARGER)? <= SIDE - LARGER {
        LARGER
    } else {
        1
    };
    let drawn_width = width.checked_mul(scale)?;
    let drawn_height = GLYPH_HEIGHT.checked_mul(scale)?;
    let left = SIDE.checked_sub(drawn_width)? / 2;
    let top = SIDE.checked_sub(drawn_height)? / 2;
    let mut image = vec![colors.fill; SIDE * SIDE];
    let advance = (GLYPH_WIDTH + GLYPH_GAP).checked_mul(scale)?;
    for (index, glyph) in glyphs.iter().enumerate() {
        let glyph_left = left.checked_add(index.checked_mul(advance)?)?;
        for (row, bits) in glyph.iter().enumerate() {
            for column in 0..GLYPH_WIDTH {
                let shift = GLYPH_WIDTH.checked_sub(column)?.checked_sub(1)?;
                if bits.checked_shr(u32::try_from(shift).ok()?)? & 1 == 0 {
                    continue;
                }
                for step_down in 0..scale {
                    for step_across in 0..scale {
                        let y = top.checked_add(row.checked_mul(scale)?.checked_add(step_down)?)?;
                        let x = glyph_left
                            .checked_add(column.checked_mul(scale)?.checked_add(step_across)?)?;
                        *image.get_mut(y.checked_mul(SIDE)?.checked_add(x)?)? = colors.ink;
                    }
                }
            }
        }
    }
    Some(image)
}

#[cfg(test)]
mod tests;
