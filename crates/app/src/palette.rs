use iced::border::Radius;
use iced::widget::{button, container};
use iced::{Background, Border, Color, Shadow, Vector};

pub(crate) const BACKGROUND: Color = Color::from_rgb(0.039, 0.043, 0.059);
pub(crate) const SIDEBAR: Color = Color::from_rgb(0.047, 0.051, 0.071);
pub(crate) const PANEL: Color = Color::from_rgb(0.067, 0.075, 0.125);
pub(crate) const PANEL_ALTERNATE: Color = Color::from_rgb(0.055, 0.063, 0.094);
pub(crate) const LINE: Color = Color::from_rgb(0.106, 0.118, 0.169);
pub(crate) const LINE_STRONG: Color = Color::from_rgb(0.137, 0.157, 0.22);
pub(crate) const TEXT: Color = Color::from_rgb(0.914, 0.925, 0.953);
pub(crate) const MUTED: Color = Color::from_rgb(0.486, 0.518, 0.596);
pub(crate) const DIM: Color = Color::from_rgb(0.337, 0.365, 0.439);
pub(crate) const ACCENT: Color = Color::from_rgb(0.184, 0.42, 1.0);
pub(crate) const ACCENT_LIGHT: Color = Color::from_rgb(0.31, 0.525, 1.0);
pub(crate) const ADDRESS: Color = Color::from_rgb(0.81, 0.88, 1.0);
pub(crate) const GREEN: Color = Color::from_rgb(0.21, 0.816, 0.498);
pub(crate) const YELLOW: Color = Color::from_rgb(0.949, 0.757, 0.306);
pub(crate) const ON_CHIP: Color = Color::from_rgb(0.04, 0.11, 0.06);
pub(crate) const COUNTRY_CODE: Color = Color::from_rgb(0.61, 0.76, 1.0);
pub(crate) const COUNTRY_BACKGROUND: Color = Color::from_rgb(0.08, 0.12, 0.22);

macro_rules! style {
    ($background:expr) => {
        style!($background, Color::TRANSPARENT, 0.0, 0.0)
    };
    ($background:expr, $radius:expr) => {
        style!($background, Color::TRANSPARENT, 0.0, $radius)
    };
    ($background:expr, $border:expr, $width:expr, $radius:expr) => {
        container::Style {
            text_color: None,
            background: Some(Background::Color($background)),
            border: Border {
                color: $border,
                width: $width,
                radius: Radius {
                    top_left: $radius,
                    top_right: $radius,
                    bottom_right: $radius,
                    bottom_left: $radius,
                },
            },
            shadow: Shadow {
                color: Color::TRANSPARENT,
                offset: Vector::ZERO,
                blur_radius: 0.0,
            },
            snap: true,
        }
    };
}

pub(crate) const BACKGROUND_STYLE: container::Style = style!(BACKGROUND);
pub(crate) const SIDEBAR_STYLE: container::Style = style!(SIDEBAR, LINE, 1.0, 0.0);
pub(crate) const BRAND_STYLE: container::Style = style!(ACCENT, 9.0);
pub(crate) const CURRENT_PAGE_STYLE: container::Style = style!(Color { a: 0.13, ..ACCENT }, 9.0);
pub(crate) const CARD_STYLE: container::Style = style!(PANEL_ALTERNATE, LINE, 1.0, 9.0);
pub(crate) const LINE_STYLE: container::Style = style!(LINE);
pub(crate) const STRONG_LINE_STYLE: container::Style = style!(LINE_STRONG);
pub(crate) const STOPPED_STYLE: container::Style = style!(DIM, 9.0);
pub(crate) const CAPTURING_STYLE: container::Style = style!(GREEN, 9.0);
pub(crate) const PAUSED_STYLE: container::Style = style!(YELLOW, 9.0);
pub(crate) const TABLE_STYLE: container::Style = style!(PANEL, LINE, 1.0, 12.0);
pub(crate) const COUNTRY_STYLE: container::Style = style!(COUNTRY_BACKGROUND, 6.0);

macro_rules! row_style {
    ($background:expr) => {
        button::Style {
            background: Some(Background::Color($background)),
            text_color: TEXT,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius {
                    top_left: 0.0,
                    top_right: 0.0,
                    bottom_right: 0.0,
                    bottom_left: 0.0,
                },
            },
            shadow: Shadow {
                color: Color::TRANSPARENT,
                offset: Vector::ZERO,
                blur_radius: 0.0,
            },
            snap: true,
        }
    };
}

pub(crate) const ROW_STYLE: button::Style = row_style!(PANEL);
pub(crate) const ALTERNATE_ROW_STYLE: button::Style = row_style!(PANEL_ALTERNATE);
