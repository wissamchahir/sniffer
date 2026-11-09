#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message(String);

impl Message {
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.0
    }
}
