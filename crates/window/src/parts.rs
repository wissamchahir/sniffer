use crate::assets::Icon;
use crate::tokens::{self, Tokens};
use gpui::{Div, ElementId, MouseButton, Role, Stateful, div, prelude::*, px};

pub(crate) fn button(name: &'static str, tokens: Tokens) -> Stateful<Div> {
    frame(name, tokens)
        .px(px(tokens::HEADER_INSET))
        .border_1()
        .border_color(tokens.rule)
        .child(name)
}

pub(crate) fn icon_button(
    name: &'static str,
    icon: Icon,
    side: f32,
    tokens: Tokens,
) -> Stateful<Div> {
    frame(name, tokens)
        .justify_center()
        .w(px(tokens::ITEM_HEIGHT))
        .child(icon.draw(tokens.muted, side))
}

fn frame(name: &'static str, tokens: Tokens) -> Stateful<Div> {
    div()
        .id(ElementId::Name(name.into()))
        .debug_selector(|| name.to_owned())
        .role(Role::Button)
        .aria_label(name)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .h(px(tokens::ITEM_HEIGHT))
        .cursor_pointer()
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
}
