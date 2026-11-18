use super::super::index::Blocks;
use super::{ParseError, text};
use crate::block::{IpRange, Subnet};
use crate::json::{DEEPEST_NESTING, Part, texts_at};
use crate::location::{GeofeedBuilder, Stated};

const WIDEST_IPV4_PREFIX_LENGTH: u8 = 8;
const WIDEST_IPV6_PREFIX_LENGTH: u8 = 12;

#[derive(Debug)]
pub(crate) enum AddressFormat {
    Json {
        paths: &'static [&'static [Part<'static>]],
        after: After,
    },
    Geofeed,
    Lines,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    Nothing,
    Signature,
}
struct Line<'text> {
    range: IpRange,
    block: Subnet,
    rest: &'text str,
}

pub(crate) fn addresses(format: &AddressFormat, download: &[u8]) -> Result<Blocks, ParseError> {
    let ranges = match format {
        AddressFormat::Json { paths, after } => {
            let text = text(download)?;
            let document = match after {
                After::Nothing => text,
                After::Signature => text
                    .split_once("\n\n")
                    .map_or(text, |(document, _)| document),
            };
            texts_at(document, DEEPEST_NESTING, paths)
                .map_err(ParseError::from)?
                .iter()
                .map(|address| {
                    let block = Subnet::try_from(address.as_ref())
                        .ok()
                        .ok_or_else(|| ParseError::NotAnAddress(address.to_string()))?;
                    range(block, address.as_ref())
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        AddressFormat::Geofeed => {
            let text = text(download)?;
            let most = most_lines(text);
            let mut ranges = Vec::with_capacity(most);
            let mut feed = GeofeedBuilder::with_capacity(most);
            each_line(
                text,
                |line| {
                    line.split_once(',')
                        .map(|(block, rest)| (block.trim(), rest))
                },
                |line| {
                    ranges.push(line.range);
                    let mut fields = line.rest.split(',');
                    let country = fields.next().unwrap_or_default();
                    let city = fields.nth(1).unwrap_or_default();
                    if let Some(stated) = Stated::read(country, city) {
                        feed.add(line.block, stated);
                    }
                },
            )?;
            return Ok(Blocks::stating(ranges, feed.built()));
        }
        AddressFormat::Lines => {
            let text = text(download)?;
            let mut ranges = Vec::with_capacity(most_lines(text));
            each_line(
                text,
                |line| Some((line, "")),
                |line| ranges.push(line.range),
            )?;
            ranges
        }
    };
    Ok(Blocks::new(ranges))
}

fn most_lines(text: &str) -> usize {
    text.bytes()
        .filter(|byte| *byte == b'\n')
        .count()
        .saturating_add(1)
}

fn each_line<'text>(
    text: &'text str,
    split: impl Fn(&'text str) -> Option<(&'text str, &'text str)>,
    mut visit: impl FnMut(Line<'text>),
) -> Result<(), ParseError> {
    for (index, line) in text.lines().enumerate() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() || trimmed_line.starts_with('#') {
            continue;
        }
        let refusal = || ParseError::NoAddressBlock {
            line: index.saturating_add(1),
        };
        let (block, rest) = split(trimmed_line).ok_or_else(refusal)?;
        let parsed = Subnet::try_from(block).ok().ok_or_else(refusal)?;
        visit(Line {
            range: range(parsed, block)?,
            block: parsed,
            rest,
        });
    }
    Ok(())
}

fn range(block: Subnet, printed: &str) -> Result<IpRange, ParseError> {
    let widest = if block.is_ipv4() {
        WIDEST_IPV4_PREFIX_LENGTH
    } else {
        WIDEST_IPV6_PREFIX_LENGTH
    };
    if block.prefix_length() < widest {
        return Err(ParseError::BlockTooWide {
            block: printed.to_owned(),
            widest,
        });
    }
    Ok(IpRange::of(block))
}
