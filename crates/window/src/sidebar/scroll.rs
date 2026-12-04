use crate::choices::{Scrollbars, SidebarSide};
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, MouseButton, MouseDownEvent, Role, ScrollHandle, canvas, div, point,
    prelude::*, px,
};

pub(crate) struct Scroll {
    handle: ScrollHandle,
    grip: Option<Grip>,
}

#[derive(Clone, Copy, Debug)]
struct Grip {
    from_y: f32,
    from_offset: f32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Thumb {
    top: f32,
    length: f32,
}

impl Thumb {
    pub(crate) fn of(view: f32, most: f32, offset: f32) -> Option<Self> {
        if most <= 0.0 || view <= 0.0 {
            return None;
        }
        let length = (view * view / (view + most))
            .max(tokens::SHORTEST_THUMB)
            .min(view);
        let scrolled = (-offset).clamp(0.0, most);
        Some(Self {
            top: scrolled / most * (view - length),
            length,
        })
    }

    fn offset_moved(self, view: f32, most: f32, moved: f32) -> f32 {
        let room = view - self.length;
        if room <= 0.0 {
            return 0.0;
        }
        -moved * most / room
    }
}

impl Scroll {
    pub(crate) fn new() -> Self {
        Self {
            handle: ScrollHandle::new(),
            grip: None,
        }
    }

    fn view(&self) -> f32 {
        f32::from(self.handle.bounds().size.height)
    }

    fn most(&self) -> f32 {
        f32::from(self.handle.max_offset().y)
    }

    fn offset(&self) -> f32 {
        f32::from(self.handle.offset().y)
    }

    fn thumb(&self) -> Option<Thumb> {
        Thumb::of(self.view(), self.most(), self.offset())
    }

    pub(crate) fn grab(&mut self, y: f32) {
        self.grip = Some(Grip {
            from_y: y,
            from_offset: self.offset(),
        });
    }

    pub(crate) fn drag(&self, y: f32) -> bool {
        let Some(grip) = self.grip else {
            return false;
        };
        let (view, most) = (self.view(), self.most());
        if let Some(thumb) = self.thumb() {
            let moved = thumb.offset_moved(view, most, y - grip.from_y);
            let offset = (grip.from_offset + moved).clamp(-most, 0.0);
            let across = self.handle.offset().x;
            self.handle.set_offset(point(across, px(offset)));
        }
        true
    }

    pub(crate) fn let_go(&mut self) -> bool {
        self.grip.take().is_some()
    }

    pub(crate) fn area(
        &self,
        groups: impl IntoIterator<Item = Div>,
        (side, scrollbars, tokens): (SidebarSide, Scrollbars, Tokens),
        context: &Context<'_, Shell>,
    ) -> Div {
        let thumb = self.thumb();
        div()
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(
                div()
                    .id("sidebar-scroll")
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.handle)
                    .children(groups),
            )
            .children(
                thumb.map(|shown| self.thumb_element(shown, (side, scrollbars, tokens), context)),
            )
            .child(self.watch(thumb.is_some()))
    }

    fn thumb_element(
        &self,
        thumb: Thumb,
        (side, scrollbars, tokens): (SidebarSide, Scrollbars, Tokens),
        context: &Context<'_, Shell>,
    ) -> AnyElement {
        let beside_edge = match side {
            SidebarSide::Left => tokens::SIDEBAR_EDGE,
            SidebarSide::Right => 0.0,
        };
        let is_held = self.grip.is_some();
        div()
            .id("sidebar-thumb")
            .debug_selector(|| wording::SCROLL_SIDEBAR.to_owned())
            .role(Role::ScrollBar)
            .aria_label(wording::SCROLL_SIDEBAR)
            .absolute()
            .top(px(thumb.top))
            .right(px(
                beside_edge + (scrollbars.track() - scrollbars.thumb()) / 2.0
            ))
            .w(px(scrollbars.thumb()))
            .h(px(thumb.length))
            .bg(if is_held { tokens.muted } else { tokens.rule })
            .hover(move |style| style.bg(tokens.muted))
            .on_mouse_down(
                MouseButton::Left,
                context.listener(|shell, event: &MouseDownEvent, _, shell_context| {
                    shell.grab_sidebar_thumb(f32::from(event.position.y), shell_context);
                    shell_context.stop_propagation();
                }),
            )
            .into_any_element()
    }

    fn watch(&self, was_shown: bool) -> impl IntoElement {
        let handle = self.handle.clone();
        canvas(
            move |_, window, _| {
                let is_shown = Thumb::of(
                    f32::from(handle.bounds().size.height),
                    f32::from(handle.max_offset().y),
                    f32::from(handle.offset().y),
                )
                .is_some();
                if is_shown != was_shown {
                    window.request_animation_frame();
                }
            },
            |_, (), _, _| {},
        )
        .absolute()
        .size_0()
    }
}
