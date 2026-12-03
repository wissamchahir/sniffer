use super::{Colors, SIDE, pixels};

const COLORS: Colors = Colors {
    fill: [200, 30, 30],
    ink: [255, 255, 255],
};

fn art(label: &str) -> Vec<String> {
    let image = pixels(label, COLORS).expect("the label draws");
    assert_eq!(image.len(), SIDE * SIDE);
    image
        .chunks(SIDE)
        .map(|row| {
            row.iter()
                .map(|&pixel| if pixel == COLORS.ink { '#' } else { '.' })
                .collect()
        })
        .collect()
}

#[test]
fn draws_one_digit_twice_as_large_in_the_middle() {
    assert_eq!(
        art("7"),
        [
            "................",
            "................",
            "................",
            ".....######.....",
            ".....######.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            ".........##.....",
            "................",
            "................",
            "................",
        ]
    );
}

#[test]
fn draws_99_and_more_at_its_own_size_to_fit() {
    assert_eq!(
        art("99+"),
        [
            "................",
            "................",
            "................",
            "................",
            "................",
            "..###.###.......",
            "..#.#.#.#..#....",
            "..###.###.###...",
            "....#...#..#....",
            "..###.###.......",
            "................",
            "................",
            "................",
            "................",
            "................",
            "................",
        ]
    );
}

#[test]
fn refuses_a_label_it_has_no_glyph_for() {
    assert_eq!(pixels("4a", COLORS), None);
    assert_eq!(pixels("", COLORS), None);
}
