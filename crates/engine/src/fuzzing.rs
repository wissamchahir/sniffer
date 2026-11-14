#[must_use]
pub fn reads_json(bytes: &[u8]) -> bool {
    crate::json::reads_bytes(bytes)
}

#[must_use]
pub fn reads_list(bytes: &[u8]) -> usize {
    crate::lists::reads_list(bytes)
}

#[must_use]
pub fn reads_dns_answer(bytes: &[u8]) -> usize {
    crate::lookups::reads_dns_answer(bytes)
}

#[must_use]
pub fn reads_recording(bytes: &[u8]) -> usize {
    crate::recording::reads_bytes(bytes)
}

#[must_use]
pub fn reads_address_block(bytes: &[u8]) -> bool {
    crate::block::reads_text(bytes)
}
