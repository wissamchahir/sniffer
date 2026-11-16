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
        Self::new(std::io::Error::from_raw_os_error(code).to_string())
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
    fn words_a_system_error_as_the_system_does() {
        let expected = if cfg!(windows) {
            "The system cannot find the file specified. (os error 2)"
        } else {
            "No such file or directory (os error 2)"
        };
        assert_eq!(Message::of_system_error(2).text(), expected);
    }
}
