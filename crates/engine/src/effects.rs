#[cfg(windows)]
mod windows;

use crate::message::Message;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    Animated,
    Reduced,
}

impl Motion {
    #[must_use]
    pub const fn of(is_animated: bool) -> Self {
        if is_animated {
            Self::Animated
        } else {
            Self::Reduced
        }
    }
}

#[cfg(windows)]
pub fn motion() -> Result<Motion, Message> {
    windows::motion()
}

#[cfg(not(windows))]
pub fn motion() -> Result<Motion, Message> {
    Ok(Motion::Animated)
}
