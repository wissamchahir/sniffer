use std::fmt::Write as _;
use std::iter::Peekable;
use std::str::Chars;

use super::{Civil, PATTERN_CAPACITY, Region, WEEKDAYS};
use crate::local_time::Weekday;

const QUOTE: char = '\'';
const HOURS_ON_A_CLOCK: u8 = 12;
const YEARS_PER_CENTURY: i64 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Piece {
    Literal(String),
    Day(usize),
    Month(usize),
    Year(usize),
    TwelveHour(usize),
    TwentyFourHour(usize),
    Minute(usize),
    Second(usize),
    Meridiem(usize),
    Era,
}

impl Piece {
    const fn is_date(&self) -> bool {
        matches!(self, Self::Day(_) | Self::Month(_) | Self::Year(_))
    }

    const fn is_time(&self) -> bool {
        matches!(
            self,
            Self::TwelveHour(_)
                | Self::TwentyFourHour(_)
                | Self::Minute(_)
                | Self::Second(_)
                | Self::Meridiem(_)
        )
    }

    const fn is_numeric_day(&self) -> bool {
        matches!(self, Self::Day(1 | 2))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    text: String,
    pieces: Vec<Piece>,
}

impl Pattern {
    #[must_use]
    pub fn read(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            pieces: pieces_of(text),
        }
    }

    #[must_use]
    pub fn date(text: &str) -> Option<Self> {
        let trimmed = text.trim();
        let pattern = Self::read(trimmed);
        let is_usable = trimmed.chars().count() < PATTERN_CAPACITY
            && pattern.pieces.iter().any(Piece::is_date)
            && !pattern.pieces.iter().any(Piece::is_time);
        is_usable.then_some(pattern)
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    pub(super) fn render(&self, civil: &Civil, region: &Region) -> String {
        let is_genitive = self.pieces.iter().any(Piece::is_numeric_day);
        let mut text = String::with_capacity(self.text.len());
        for piece in &self.pieces {
            match piece {
                Piece::Literal(literal) => text.push_str(literal),
                Piece::Day(1) => text.push_str(&civil.day.to_string()),
                Piece::Day(2) => push_number(&mut text, civil.day, 2),
                Piece::Day(3) => text.push_str(weekday_name(&region.weekdays.short, civil.weekday)),
                Piece::Day(_) => text.push_str(weekday_name(&region.weekdays.full, civil.weekday)),
                Piece::Month(1) => text.push_str(&civil.month.to_string()),
                Piece::Month(2) => push_number(&mut text, civil.month, 2),
                Piece::Month(3) => text.push_str(month_name(
                    if is_genitive {
                        &region.months.short_genitive
                    } else {
                        &region.months.short
                    },
                    civil.month,
                )),
                Piece::Month(_) => text.push_str(month_name(
                    if is_genitive {
                        &region.months.full_genitive
                    } else {
                        &region.months.full
                    },
                    civil.month,
                )),
                Piece::Year(1) => {
                    text.push_str(&civil.year.rem_euclid(YEARS_PER_CENTURY).to_string());
                }
                Piece::Year(2) => {
                    let _ignored = write!(text, "{:02}", civil.year.rem_euclid(YEARS_PER_CENTURY));
                }
                Piece::Year(_) => {
                    let _ignored = write!(text, "{:04}", civil.year);
                }
                Piece::TwelveHour(count) => {
                    let hour = match civil.hour % HOURS_ON_A_CLOCK {
                        0 => HOURS_ON_A_CLOCK,
                        hour => hour,
                    };
                    push_number(&mut text, hour, *count);
                }
                Piece::TwentyFourHour(count) => push_number(&mut text, civil.hour, *count),
                Piece::Minute(count) => push_number(&mut text, civil.minute, *count),
                Piece::Second(count) => push_number(&mut text, civil.second, *count),
                Piece::Meridiem(count) => {
                    let designator = if civil.hour < HOURS_ON_A_CLOCK {
                        &region.morning
                    } else {
                        &region.evening
                    };
                    if *count == 1 {
                        text.extend(designator.chars().take(1));
                    } else {
                        text.push_str(designator);
                    }
                }
                Piece::Era => {}
            }
        }
        text.trim().to_owned()
    }
}

pub(super) fn weekday_name(names: &[String; WEEKDAYS], weekday: Weekday) -> &str {
    let index = match weekday {
        Weekday::Sunday => 0,
        Weekday::Monday => 1,
        Weekday::Tuesday => 2,
        Weekday::Wednesday => 3,
        Weekday::Thursday => 4,
        Weekday::Friday => 5,
        Weekday::Saturday => 6,
    };
    names.get(index).map_or("", String::as_str)
}

fn month_name(names: &[String], month: u8) -> &str {
    usize::from(month)
        .checked_sub(1)
        .and_then(|index| names.get(index))
        .map_or("", String::as_str)
}

fn push_number(text: &mut String, number: u8, count: usize) {
    let _ignored = if count == 1 {
        write!(text, "{number}")
    } else {
        write!(text, "{number:02}")
    };
}

fn pieces_of(text: &str) -> Vec<Piece> {
    let mut pieces = Vec::new();
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if character == QUOTE {
            push_literal(&mut pieces, &quoted(&mut characters));
            continue;
        }
        let count = 1_usize.saturating_add(run_after(character, &mut characters));
        let piece = match character {
            'd' => Piece::Day(count),
            'M' => Piece::Month(count),
            'y' => Piece::Year(count),
            'h' => Piece::TwelveHour(count),
            'H' => Piece::TwentyFourHour(count),
            'm' => Piece::Minute(count),
            's' => Piece::Second(count),
            't' => Piece::Meridiem(count),
            'g' => Piece::Era,
            literal => {
                push_literal(&mut pieces, &literal.to_string().repeat(count));
                continue;
            }
        };
        pieces.push(piece);
    }
    pieces
}

fn run_after(character: char, characters: &mut Peekable<Chars<'_>>) -> usize {
    let mut run = 0_usize;
    while characters.next_if_eq(&character).is_some() {
        run = run.saturating_add(1);
    }
    run
}

fn quoted(characters: &mut Peekable<Chars<'_>>) -> String {
    let mut literal = String::new();
    if characters.next_if_eq(&QUOTE).is_some() {
        literal.push(QUOTE);
        return literal;
    }
    while let Some(character) = characters.next() {
        if character != QUOTE {
            literal.push(character);
        } else if characters.next_if_eq(&QUOTE).is_some() {
            literal.push(QUOTE);
        } else {
            break;
        }
    }
    literal
}

fn push_literal(pieces: &mut Vec<Piece>, literal: &str) {
    if let Some(Piece::Literal(last)) = pieces.last_mut() {
        last.push_str(literal);
    } else {
        pieces.push(Piece::Literal(literal.to_owned()));
    }
}
