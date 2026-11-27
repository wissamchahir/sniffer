use std::borrow::Borrow;
use std::iter;

use unicode_width::UnicodeWidthStr as _;

pub(crate) fn text<S>(lines: &[S]) -> String
where
    S: Borrow<str>,
{
    format!("{}\n", lines.join("\n"))
}

pub(crate) fn headed(headings: &[&str], rows: impl Iterator<Item = Vec<String>>) -> Vec<String> {
    let owned_headings = headings.iter().map(|&heading| heading.to_owned()).collect();
    lines(iter::once(owned_headings).chain(rows))
}

pub(crate) fn lines(rows: impl Iterator<Item = Vec<String>>) -> Vec<String> {
    let collected_rows: Vec<Vec<String>> = rows.collect();
    let mut widths: Vec<usize> = Vec::new();
    for row in &collected_rows {
        for (column, cell) in row.iter().enumerate() {
            let width = cell.width();
            match widths.get_mut(column) {
                Some(widest) => *widest = (*widest).max(width),
                None => widths.push(width),
            }
        }
    }
    collected_rows
        .iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, &width)| {
                    let padding = " ".repeat(width.saturating_sub(cell.width()));
                    format!("{cell}{padding}")
                })
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::lines;

    #[test]
    fn lines_up_each_column_to_its_widest_cell_counted_in_columns() {
        let rows = [
            vec!["Country".to_owned(), "Name".to_owned(), "Size".to_owned()],
            vec!["\u{c5}X".to_owned(), "Z\u{fc}rich Network".to_owned()],
            vec!["US".to_owned(), String::new(), "1.2 kB".to_owned()],
        ];
        assert_eq!(
            lines(rows.into_iter()),
            [
                "Country  Name            Size",
                "\u{c5}X       Z\u{fc}rich Network",
                "US                       1.2 kB",
            ]
        );
    }

    #[test]
    fn lines_up_a_column_after_a_label_in_wide_characters() {
        let rows = [
            vec!["Label".to_owned(), "Port".to_owned()],
            vec![
                "\u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}".to_owned(),
                "3074".to_owned(),
            ],
            vec!["Bob".to_owned(), "6672".to_owned()],
        ];
        assert_eq!(
            lines(rows.into_iter()),
            [
                "Label       Port",
                "\u{6771}\u{4eac}\u{306e}\u{53cb}\u{9054}  3074",
                "Bob         6672",
            ]
        );
    }
}
