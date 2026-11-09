use std::fmt::Write;

use super::super::catalogue::deepest_path;
use super::super::index::{Categories, Category};
use super::{ParseError, text};
use crate::json::{Scalar, Step, visit};
use crate::location::AsNumber;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    Network,
    Category,
    Other,
}

pub(crate) fn field(path: &[Step<'_>]) -> Option<(usize, Field)> {
    match path {
        [Step::Index(element), Step::Key(key)] if key == "asn" => Some((*element, Field::Network)),
        [Step::Index(element), Step::Key(metadata), Step::Key(key)]
            if metadata == "metadata" && key == "category" =>
        {
            Some((*element, Field::Category))
        }
        [Step::Index(element), ..] => Some((*element, Field::Other)),
        _ => None,
    }
}
pub(crate) fn categories(download: &[u8]) -> Result<Categories, ParseError> {
    let mut found = Vec::new();
    let mut entry: Option<(usize, Option<AsNumber>, Option<Category>)> = None;
    visit(text(download)?, deepest_path(), &mut |path, scalar| {
        let Some((element, field)) = field(path) else {
            return;
        };
        if entry.is_some_and(|(current, _, _)| current != element) {
            found.extend(complete(entry.take()));
        }
        let (_, network, category) = entry.get_or_insert((element, None, None));
        match (field, scalar) {
            (Field::Network, Scalar::Number(number)) => {
                *network = number.parse().ok().map(AsNumber);
            }
            (Field::Category, Scalar::Text(name)) if name == "hosting" => {
                *category = Some(Category::Hosting);
            }
            (Field::Category, Scalar::Text(name)) if name == "isp" => {
                *category = Some(Category::Isp);
            }
            (Field::Network | Field::Category | Field::Other, _) => {}
        }
    })
    .map_err(|error| ParseError(error.to_string()))?;
    found.extend(complete(entry));
    Ok(Categories::keeping_the_first(found))
}

fn complete(
    entry: Option<(usize, Option<AsNumber>, Option<Category>)>,
) -> Option<(AsNumber, Category)> {
    let (_, network, category) = entry?;
    network.zip(category)
}

pub(crate) fn kept_categories(categories: &Categories) -> Vec<u8> {
    let mut kept = String::from("[");
    for (index, (network, category)) in categories.iter().enumerate() {
        let separator = if index == 0 { "" } else { "," };
        let name = match category {
            Category::Hosting => "hosting",
            Category::Isp => "isp",
        };
        let _ = write!(
            kept,
            "{separator}{{\"asn\":{},\"metadata\":{{\"category\":\"{name}\"}}}}",
            network.number()
        );
    }
    kept.push(']');
    kept.into_bytes()
}
