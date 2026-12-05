use crate::flags;
use gpui::{AssetSource, Hsla, Result, SharedString, Svg, prelude::*, px, svg};
use std::borrow::Cow;
use strum::VariantArray;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Icon {
    Computer,
    Devices,
    Ethernet,
    WiFi,
    Eye,
    EyeOff,
    Gear,
    History,
    Joined,
    Left,
    List,
    Notebook,
    Service,
    Unlinked,
    Users,
    Bell,
    BellOff,
    ChevronLeft,
    Columns,
    Data,
    Radar,
    Theme,
    Check,
    Search,
    Command,
    Checked,
    ChevronRight,
    ChevronUp,
    ChevronDown,
    Close,
    Filter,
    Globe,
    Unchecked,
    ArrowUp,
    ArrowDown,
    WindowClose,
    WindowMaximize,
    WindowMinimize,
    WindowRestore,
    Plus,
    Sidebar,
    Play,
    Pause,
    Reset,
    More,
    Trash,
}

impl Icon {
    pub(crate) fn draw(self, color: Hsla, side: f32) -> Svg {
        svg()
            .path(self.path())
            .flex_none()
            .size(px(side))
            .text_color(color)
    }

    fn path(self) -> &'static str {
        match self {
            Self::Computer => "icons/solid/computer.svg",
            Self::Devices => "icons/solid/devices.svg",
            Self::Ethernet => "icons/solid/ethernet.svg",
            Self::WiFi => "icons/solid/wifi.svg",
            Self::Eye => "icons/solid/eye.svg",
            Self::EyeOff => "icons/solid/eye-off.svg",
            Self::Gear => "icons/solid/gear.svg",
            Self::History => "icons/solid/history.svg",
            Self::Joined => "icons/solid/joined.svg",
            Self::Left => "icons/solid/left.svg",
            Self::List => "icons/solid/list.svg",
            Self::Notebook => "icons/solid/notebook.svg",
            Self::Service => "icons/solid/service.svg",
            Self::Unlinked => "icons/solid/unlinked.svg",
            Self::Users => "icons/solid/users.svg",
            Self::Bell => "icons/solid/bell.svg",
            Self::BellOff => "icons/solid/bell-off.svg",
            Self::ChevronLeft => "icons/solid/chevron-left.svg",
            Self::Columns => "icons/solid/columns.svg",
            Self::Data => "icons/solid/data.svg",
            Self::Radar => "icons/solid/radar.svg",
            Self::Theme => "icons/solid/theme.svg",
            Self::Check => "icons/solid/check.svg",
            Self::Search => "icons/solid/search.svg",
            Self::Command => "icons/solid/command.svg",
            Self::Checked => "icons/solid/checked.svg",
            Self::ChevronRight => "icons/solid/chevron-right.svg",
            Self::ChevronUp => "icons/solid/chevron-up.svg",
            Self::ChevronDown => "icons/solid/chevron-down.svg",
            Self::Close => "icons/solid/close.svg",
            Self::Filter => "icons/solid/filter.svg",
            Self::Globe => "icons/solid/globe.svg",
            Self::Unchecked => "icons/solid/unchecked.svg",
            Self::ArrowUp => "icons/solid/arrow-up.svg",
            Self::ArrowDown => "icons/solid/arrow-down.svg",
            Self::WindowClose => "icons/window-close.svg",
            Self::WindowMaximize => "icons/window-maximize.svg",
            Self::WindowMinimize => "icons/window-minimize.svg",
            Self::WindowRestore => "icons/window-restore.svg",
            Self::Plus => "icons/solid/plus.svg",
            Self::Sidebar => "icons/solid/sidebar.svg",
            Self::Play => "icons/solid/play.svg",
            Self::Pause => "icons/solid/pause.svg",
            Self::Reset => "icons/solid/reset.svg",
            Self::More => "icons/solid/more.svg",
            Self::Trash => "icons/solid/trash.svg",
        }
    }

    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Computer => include_bytes!("../assets/icons/solid/computer.svg"),
            Self::Devices => include_bytes!("../assets/icons/solid/devices.svg"),
            Self::Ethernet => include_bytes!("../assets/icons/solid/ethernet.svg"),
            Self::WiFi => include_bytes!("../assets/icons/solid/wifi.svg"),
            Self::Eye => include_bytes!("../assets/icons/solid/eye.svg"),
            Self::EyeOff => include_bytes!("../assets/icons/solid/eye-off.svg"),
            Self::Gear => include_bytes!("../assets/icons/solid/gear.svg"),
            Self::History => include_bytes!("../assets/icons/solid/history.svg"),
            Self::Joined => include_bytes!("../assets/icons/solid/joined.svg"),
            Self::Left => include_bytes!("../assets/icons/solid/left.svg"),
            Self::List => include_bytes!("../assets/icons/solid/list.svg"),
            Self::Notebook => include_bytes!("../assets/icons/solid/notebook.svg"),
            Self::Service => include_bytes!("../assets/icons/solid/service.svg"),
            Self::Unlinked => include_bytes!("../assets/icons/solid/unlinked.svg"),
            Self::Users => include_bytes!("../assets/icons/solid/users.svg"),
            Self::Bell => include_bytes!("../assets/icons/solid/bell.svg"),
            Self::BellOff => include_bytes!("../assets/icons/solid/bell-off.svg"),
            Self::ChevronLeft => include_bytes!("../assets/icons/solid/chevron-left.svg"),
            Self::Columns => include_bytes!("../assets/icons/solid/columns.svg"),
            Self::Data => include_bytes!("../assets/icons/solid/data.svg"),
            Self::Radar => include_bytes!("../assets/icons/solid/radar.svg"),
            Self::Theme => include_bytes!("../assets/icons/solid/theme.svg"),
            Self::Check => include_bytes!("../assets/icons/solid/check.svg"),
            Self::Search => include_bytes!("../assets/icons/solid/search.svg"),
            Self::Command => include_bytes!("../assets/icons/solid/command.svg"),
            Self::Checked => include_bytes!("../assets/icons/solid/checked.svg"),
            Self::ChevronRight => include_bytes!("../assets/icons/solid/chevron-right.svg"),
            Self::ChevronUp => include_bytes!("../assets/icons/solid/chevron-up.svg"),
            Self::ChevronDown => include_bytes!("../assets/icons/solid/chevron-down.svg"),
            Self::Close => include_bytes!("../assets/icons/solid/close.svg"),
            Self::Filter => include_bytes!("../assets/icons/solid/filter.svg"),
            Self::Globe => include_bytes!("../assets/icons/solid/globe.svg"),
            Self::Unchecked => include_bytes!("../assets/icons/solid/unchecked.svg"),
            Self::ArrowUp => include_bytes!("../assets/icons/solid/arrow-up.svg"),
            Self::ArrowDown => include_bytes!("../assets/icons/solid/arrow-down.svg"),
            Self::WindowClose => include_bytes!("../assets/icons/window-close.svg"),
            Self::WindowMaximize => include_bytes!("../assets/icons/window-maximize.svg"),
            Self::WindowMinimize => include_bytes!("../assets/icons/window-minimize.svg"),
            Self::WindowRestore => include_bytes!("../assets/icons/window-restore.svg"),
            Self::Plus => include_bytes!("../assets/icons/solid/plus.svg"),
            Self::Sidebar => include_bytes!("../assets/icons/solid/sidebar.svg"),
            Self::Play => include_bytes!("../assets/icons/solid/play.svg"),
            Self::Pause => include_bytes!("../assets/icons/solid/pause.svg"),
            Self::Reset => include_bytes!("../assets/icons/solid/reset.svg"),
            Self::More => include_bytes!("../assets/icons/solid/more.svg"),
            Self::Trash => include_bytes!("../assets/icons/solid/trash.svg"),
        }
    }
}

pub(crate) struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(Icon::VARIANTS
            .iter()
            .find(|icon| icon.path() == path)
            .map(|icon| Cow::Borrowed(icon.bytes()))
            .or_else(|| flags::drawing(path).map(Cow::Owned)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(Icon::VARIANTS
            .iter()
            .map(|icon| icon.path())
            .filter(|found| found.starts_with(path))
            .map(SharedString::from)
            .collect())
    }
}
