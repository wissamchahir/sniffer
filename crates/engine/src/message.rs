use std::io;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message(String);

impl Message {
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    #[must_use]
    pub fn of_system_error(status: u32) -> Self {
        let code = i32::try_from(status).unwrap_or(i32::MAX);
        Self::new(io::Error::from_raw_os_error(code).to_string())
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::Message;

    #[test]
    fn words_a_system_error_with_its_code() {
        assert!(Message::of_system_error(2).text().ends_with("(os error 2)"));
    }
}
