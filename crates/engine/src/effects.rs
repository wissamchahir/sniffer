#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::TextScaleWatch;

use crate::message::Message;

const NORMAL_PERCENT: u16 = 100;
const LARGEST_PERCENT: u16 = 225;
const HALF_PERCENT: u32 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Motion {
    Animated,
    Reduced,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TextScale(u16);

#[cfg(not(windows))]
#[derive(Clone, Copy, Debug)]
pub struct TextScaleWatch;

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

impl TextScale {
    pub const NORMAL: Self = Self(NORMAL_PERCENT);

    #[must_use]
    pub fn of_percent(percent: u16) -> Self {
        Self(percent.clamp(NORMAL_PERCENT, LARGEST_PERCENT))
    }

    #[must_use]
    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a float cast to u16 saturates, and the percent is clamped to 100 through 225 after it"
    )]
    pub fn of_factor(factor: f64) -> Self {
        Self::of_percent((factor * f64::from(NORMAL_PERCENT)).round() as u16)
    }

    #[must_use]
    pub const fn percent(self) -> u16 {
        self.0
    }

    #[must_use]
    pub fn scaled(self, points: u16) -> u16 {
        let scaled = u32::from(points)
            .saturating_mul(u32::from(self.0))
            .saturating_add(HALF_PERCENT)
            .checked_div(u32::from(NORMAL_PERCENT))
            .unwrap_or(u32::MAX);
        u16::try_from(scaled).unwrap_or(u16::MAX)
    }
}

#[cfg(not(windows))]
impl TextScaleWatch {
    pub const fn start() -> Result<Self, Message> {
        Ok(Self)
    }

    pub const fn changed(&mut self) -> Option<TextScale> {
        None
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

#[cfg(windows)]
pub fn text_scale() -> Result<TextScale, Message> {
    windows::text_scale()
}

#[cfg(not(windows))]
pub fn text_scale() -> Result<TextScale, Message> {
    Ok(TextScale::NORMAL)
}

#[cfg(test)]
mod tests;
