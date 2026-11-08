#[must_use]
pub(crate) fn is_at_least_half(kept: usize, held: usize) -> bool {
    kept.saturating_mul(2) >= held
}

#[cfg(test)]
mod tests {
    use super::is_at_least_half;

    #[test]
    fn keeps_a_replacement_of_half_or_more() {
        assert!(is_at_least_half(2, 4));
        assert!(is_at_least_half(3, 4));
        assert!(is_at_least_half(0, 0));
        assert!(!is_at_least_half(1, 4));
        assert!(!is_at_least_half(0, 1));
        assert!(is_at_least_half(usize::MAX, usize::MAX));
    }
}
