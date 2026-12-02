use crate::assets::Icon;
use crate::tokens::{self, Tokens};
use gpui::{Div, ElementId, MouseButton, Role, SharedString, Stateful, div, prelude::*, px};

pub(crate) fn button(name: &'static str, tokens: Tokens) -> Stateful<Div> {
    named_button(
        ElementId::Name(name.into()),
        name.into(),
        name.into(),
        tokens,
    )
}

pub(crate) fn named_button(
    id: ElementId,
    label: SharedString,
    text: SharedString,
    tokens: Tokens,
) -> Stateful<Div> {
    frame(id, label, tokens)
        .px(px(tokens::HEADER_INSET))
        .border_1()
        .border_color(tokens.rule)
        .child(text)
}

pub(crate) fn icon_button(
    name: &'static str,
    icon: Icon,
    side: f32,
    tokens: Tokens,
) -> Stateful<Div> {
    frame(ElementId::Name(name.into()), name.into(), tokens)
        .justify_center()
        .w(px(tokens::ITEM_HEIGHT))
        .child(icon.draw(tokens.muted, side))
}

fn frame(id: ElementId, label: SharedString, tokens: Tokens) -> Stateful<Div> {
    let selector = label.to_string();
    div()
        .id(id)
        .debug_selector(|| selector)
        .role(Role::Button)
        .aria_label(label)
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
