use crate::choices::{Charts, Details, SidebarWidth};
use crate::tokens;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Arrangement {
    pub(crate) details: Details,
    pub(crate) sidebar: SidebarWidth,
    pub(crate) charts: Charts,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Room {
    pub(crate) width: f32,
    pub(crate) height: f32,
}

impl Room {
    pub(crate) fn is_large(self) -> bool {
        self.width >= tokens::LARGE_WINDOW
    }
}

impl Arrangement {
    pub(crate) fn within(self, room: Room, is_details_shown: bool) -> Self {
        let beside = tokens::DETAILS_WIDTH + tokens::GAP;
        let below = tokens::DETAILS_HEIGHT + tokens::GAP;
        let can_go_beside = room.width - beside >= tokens::LARGE_WINDOW;
        let can_go_below = room.height - below >= tokens::SMALLEST_WINDOW_HEIGHT;
        let details = if can_go_beside && (self.details == Details::Right || !can_go_below) {
            Details::Right
        } else {
            Details::Below
        };
        let sidebar = if room.is_large() {
            self.sidebar
        } else {
            SidebarWidth::Icons
        };
        let below_table = if is_details_shown && details == Details::Below {
            below
        } else {
            0.0
        };
        let charts_height = tokens::CHARTS_HEIGHT + tokens::GAP;
        let has_charts_room = room.width > tokens::SMALL_WINDOW
            && room.height - below_table - charts_height >= tokens::SMALLEST_WINDOW_HEIGHT;
        let charts = if has_charts_room {
            self.charts
        } else {
            Charts::Hidden
        };
        Self {
            details,
            sidebar,
            charts,
        }
    }
}
