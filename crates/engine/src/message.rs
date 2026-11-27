use std::io;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Code(i32),
    Kind(io::ErrorKind),
    Text(String),
}

impl Message {
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }

    #[must_use]
    pub fn of_system_error(status: u32) -> Self {
        Self::Code(i32::try_from(status).unwrap_or(i32::MAX))
    }

    #[must_use]
    pub fn of_io(error: &io::Error) -> Self {
        error
            .raw_os_error()
            .map_or_else(|| Self::new(error.to_string()), Self::Code)
    }
}

impl From<io::Error> for Message {
    fn from(error: io::Error) -> Self {
        Self::of_io(&error)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::Message;

    #[test]
    fn keeps_the_code_of_a_system_error_and_not_its_sentence() {
        assert_eq!(Message::of_system_error(2), Message::Code(2));
        assert_eq!(
            Message::from(io::Error::from_raw_os_error(112)),
            Message::Code(112)
        );
    }

    #[test]
    fn keeps_the_text_of_an_error_that_has_no_code() {
        assert_eq!(
            Message::of_io(&io::Error::other("the archive ends early")),
            Message::Text("the archive ends early".to_owned())
        );
    }
}
