use crate::choices::{Scrollbars, SidebarSide};
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, Hsla, MouseButton, MouseDownEvent, Role, ScrollHandle, canvas, div,
    linear_color_stop, linear_gradient, point, prelude::*, px,
};
use std::cell::Cell;
use std::rc::Rc;

pub(crate) struct Scroll {
    handle: ScrollHandle,
    grip: Option<Grip>,
    reveal: Rc<Cell<bool>>,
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
            reveal: Rc::default(),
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

    pub(crate) fn reveal_chosen(&self) {
        self.reveal.set(true);
    }

    pub(crate) fn anchor(&self, fade: f32) -> impl IntoElement {
        let (handle, reveal) = (self.handle.clone(), Rc::clone(&self.reveal));
        canvas(
            move |bounds, window, _| {
                if !reveal.replace(false) {
                    return;
                }
                let view = handle.bounds();
                let offset = f32::from(handle.offset().y);
                if let Some(wanted) = clear_of_fade(
                    (f32::from(bounds.top()), f32::from(bounds.bottom())),
                    (
                        f32::from(view.top()) + fade,
                        f32::from(view.bottom()) - fade,
                    ),
                    offset,
                    f32::from(handle.max_offset().y),
                ) {
                    handle.set_offset(point(handle.offset().x, px(wanted)));
                    window.request_animation_frame();
                }
            },
            |_, (), _, _| {},
        )
        .absolute()
        .inset(px(-tokens::RULE_WIDTH))
    }

    pub(crate) fn let_go(&mut self) -> bool {
        self.grip.take().is_some()
    }

    pub(crate) fn area(
        &self,
        groups: impl IntoIterator<Item = Div>,
        (side, scrollbars, tokens): (SidebarSide, Scrollbars, Tokens),
        fade: f32,
        context: &Context<'_, Shell>,
    ) -> Div {
        let thumb = self.thumb();
        let scrolled = -self.offset();
        let is_above = scrolled > 0.0;
        let is_below = scrolled < self.most();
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
            .when(is_above, |faded| {
                faded.child(edge_fade("sidebar-fade-above", 180.0, fade, tokens.panel).top_0())
            })
            .when(is_below, |faded| {
                faded.child(edge_fade("sidebar-fade-below", 0.0, fade, tokens.panel).bottom_0())
            })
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

fn clear_of_fade(row: (f32, f32), clear: (f32, f32), offset: f32, most: f32) -> Option<f32> {
    let ((top, bottom), (highest, lowest)) = (row, clear);
    let shift = if top < highest {
        highest - top
    } else if bottom > lowest {
        lowest - bottom
    } else {
        return None;
    };
    Some((offset + shift).clamp(-most, 0.0))
}

fn edge_fade(name: &'static str, angle: f32, fade: f32, color: Hsla) -> Div {
    div()
        .debug_selector(|| name.to_owned())
        .absolute()
        .left_0()
        .right_0()
        .h(px(fade))
        .bg(linear_gradient(
            angle,
            linear_color_stop(color, 0.0),
            linear_color_stop(color.opacity(0.0), 1.0),
        ))
}
