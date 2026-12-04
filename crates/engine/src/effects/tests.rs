use super::TextScale;

#[test]
fn a_text_scale_keeps_to_the_100_to_225_percent_windows_offers() {
    assert_eq!(TextScale::of_factor(1.0), TextScale::NORMAL);
    assert_eq!(TextScale::of_factor(1.5).percent(), 150);
    assert_eq!(TextScale::of_factor(2.25).percent(), 225);
    assert_eq!(TextScale::of_factor(3.0).percent(), 225);
    assert_eq!(TextScale::of_factor(0.5).percent(), 100);
    assert_eq!(TextScale::of_factor(f64::NAN).percent(), 100);
    assert_eq!(TextScale::of_percent(80).percent(), 100);
}

#[test]
fn a_text_scale_scales_a_size_to_the_nearest_whole_point() {
    assert_eq!(TextScale::NORMAL.scaled(13), 13);
    assert_eq!(TextScale::of_percent(103).scaled(13), 13);
    assert_eq!(TextScale::of_percent(104).scaled(13), 14);
    assert_eq!(TextScale::of_percent(150).scaled(13), 20);
    assert_eq!(TextScale::of_percent(225).scaled(13), 29);
}

#[cfg(not(windows))]
#[test]
fn off_windows_the_text_scale_is_the_normal_size_and_never_changes() {
    use super::{TextScaleWatch, text_scale};

    assert_eq!(text_scale(), Ok(TextScale::NORMAL));
    let mut watch = TextScaleWatch::start().expect("the watch starts");
    assert_eq!(watch.changed(), None);
}
