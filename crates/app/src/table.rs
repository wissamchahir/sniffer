use std::borrow::Borrow;
use std::iter;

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
            let width = cell.chars().count();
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
                .map(|(cell, &width)| format!("{cell:width$}"))
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::lines;

    #[test]
    fn lines_up_each_column_to_its_widest_cell_counted_in_characters() {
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
}
