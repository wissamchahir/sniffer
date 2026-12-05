use std::io;

use sniffer_engine::message::Message;

#[must_use]
pub fn said(message: &Message) -> String {
    match message {
        Message::Code(code) => io::Error::from_raw_os_error(*code).to_string(),
        Message::Kind(kind) => io::Error::from(*kind).to_string(),
        Message::Text(text) => text.clone(),
    }
}
