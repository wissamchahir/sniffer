use super::descendants;

#[test]
fn finds_children_and_grandchildren() {
    let pairs = [(10, 1), (11, 10), (12, 11), (13, 10), (20, 2), (21, 20)];
    assert_eq!(descendants(10, &pairs), [10, 11, 13, 12]);
}

#[test]
fn returns_only_the_root_when_it_has_no_children() {
    assert_eq!(descendants(7, &[(10, 1), (11, 10)]), [7]);
    assert_eq!(descendants(7, &[]), [7]);
}

#[test]
fn survives_a_process_that_names_itself_or_a_cycle() {
    let pairs = [(10, 10), (11, 10), (10, 11)];
    assert_eq!(descendants(10, &pairs), [10, 11]);
}
