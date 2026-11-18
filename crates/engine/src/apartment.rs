use std::sync::OnceLock;

use sniffer_bindings::init_mta;

use crate::message::Message;

static KEPT: OnceLock<Result<(), Message>> = OnceLock::new();

pub fn keep() -> Result<(), Message> {
    KEPT.get_or_init(|| init_mta().map_err(|error| Message::new(error.to_string())))
        .clone()
}
