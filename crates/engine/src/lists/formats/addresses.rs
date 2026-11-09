use super::super::catalogue::deepest_path;
use super::super::index::Blocks;
use super::{ParseError, text};
use crate::block::IpRange;
use crate::json::{Part, texts_at};

pub(crate) enum AddressFormat<'list> {
    Json {
        paths: &'list [&'list [Part<'list>]],
        after: After,
    },
    Geofeed,
    Lines,
    Fixed(&'list [&'list str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    Nothing,
    Signature,
}
pub(crate) fn addresses(format: &AddressFormat<'_>, download: &[u8]) -> Result<Blocks, ParseError> {
    let ranges = match format {
        AddressFormat::Json { paths, after } => {
            let text = text(download)?;
            let document = match after {
                After::Nothing => text,
                After::Signature => text
                    .split_once("\n\n")
                    .map_or(text, |(document, _)| document),
            };
            texts_at(document, deepest_path(), paths)
                .map_err(|error| ParseError::Json(error.to_string()))?
                .iter()
                .map(|address| {
                    IpRange::try_from(address.as_ref())
                        .map_err(|_| ParseError::NotAnAddress(address.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        AddressFormat::Geofeed => lines(text(download)?, |line| {
            line.split_once(',').map(|(block, _)| block.trim())
        })?,
        AddressFormat::Lines => lines(text(download)?, Some)?,
        AddressFormat::Fixed(blocks) => blocks
            .iter()
            .map(|block| {
                IpRange::try_from(*block).map_err(|_| ParseError::NotAnAddress((*block).to_owned()))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Blocks::new(ranges))
}

fn lines<'text>(
    text: &'text str,
    block: impl Fn(&'text str) -> Option<&'text str>,
) -> Result<Vec<IpRange>, ParseError> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refusal = || ParseError::NoAddressBlock { line: index + 1 };
        let block = block(line).ok_or_else(refusal)?;
        found.push(IpRange::try_from(block).map_err(|_| refusal())?);
    }
    Ok(found)
}
