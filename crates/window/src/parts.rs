use crate::assets::Icon;
use crate::keymap::Keys;
use crate::tokens::{self, Tokens};
use gpui::{
    AnyView, App, Div, ElementId, FontWeight, Hsla, MouseButton, Role, SharedString, Stateful,
    Window, div, prelude::*, px,
};
use gpui_component::tooltip::Tooltip;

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
    outlined_frame(id, label, tokens).child(text)
}

pub(crate) fn marked_button(
    name: &'static str,
    icon: Icon,
    side: f32,
    tokens: Tokens,
) -> Stateful<Div> {
    let mark = format!("Mark {name}");
    outlined(
        frame(ElementId::Name(name.into()), name.into(), tokens),
        tokens,
    )
    .gap(px(tokens::MARK_GAP))
    .child(
        div()
            .debug_selector(|| mark)
            .child(icon.draw(tokens.text, side)),
    )
    .child(name)
}

pub(crate) fn icon_button(
    name: &'static str,
    icon: Icon,
    side: f32,
    tokens: Tokens,
) -> Stateful<Div> {
    named_icon_button(
        ElementId::Name(name.into()),
        name.into(),
        icon,
        (side, tokens),
    )
}

pub(crate) fn named_icon_button(
    id: ElementId,
    label: SharedString,
    icon: Icon,
    (side, tokens): (f32, Tokens),
) -> Stateful<Div> {
    framed_icon(frame(id, label, tokens), icon, (side, tokens.muted))
}

pub(crate) fn tinted_icon_button(
    name: &'static str,
    icon: Icon,
    (side, color): (f32, Hsla),
    tokens: Tokens,
) -> Stateful<Div> {
    framed_icon(
        frame(ElementId::Name(name.into()), name.into(), tokens),
        icon,
        (side, color),
    )
}

fn framed_icon(button: Stateful<Div>, icon: Icon, (side, color): (f32, Hsla)) -> Stateful<Div> {
    button
        .justify_center()
        .w(px(tokens::ITEM_HEIGHT))
        .child(icon.draw(color, side))
}

fn outlined(button: Stateful<Div>, tokens: Tokens) -> Stateful<Div> {
    button
        .px(px(tokens::BUTTON_INSET))
        .border_1()
        .border_color(tokens.strong())
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
}

pub(crate) fn outlined_frame(id: ElementId, label: SharedString, tokens: Tokens) -> Stateful<Div> {
    outlined(frame(id, label, tokens), tokens)
}

pub(crate) fn solid_frame(id: ElementId, label: SharedString, tokens: Tokens) -> Stateful<Div> {
    pressable(id, label)
        .px(px(tokens::BUTTON_INSET))
        .border_1()
        .border_color(tokens.solid)
        .bg(tokens.solid)
        .text_color(tokens.on_solid)
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
        .hover(|style| style.opacity(tokens::SOLID_HOVER_OPACITY))
        .focus_visible(move |style| tokens.focus_ring(style))
}

pub(crate) fn choice(element: Stateful<Div>, (index, count): (usize, usize)) -> Stateful<Div> {
    element.on_key_down(move |event, window, app| {
        if event.keystroke.modifiers.modified() {
            return;
        }
        let is_forward = match event.keystroke.key.as_str() {
            "down" | "right" => true,
            "up" | "left" => false,
            _ => return,
        };
        app.stop_propagation();
        if is_forward && index.saturating_add(1) < count {
            window.focus_next(app);
        } else if !is_forward && index > 0 {
            window.focus_prev(app);
        }
    })
}

pub(crate) fn ringed(element: Stateful<Div>, tokens: Tokens) -> Stateful<Div> {
    element
        .border_1()
        .border_color(tokens::NO_RING)
        .focus_visible(move |style| tokens.focus_ring(style))
}

fn frame(id: ElementId, label: SharedString, tokens: Tokens) -> Stateful<Div> {
    pressable(id, label)
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
}

fn pressable(id: ElementId, label: SharedString) -> Stateful<Div> {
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
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
}

pub(crate) fn tooltip(
    name: &'static str,
    keys: Option<Keys>,
    tokens: Tokens,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    move |window, app| {
        let shown = keys.and_then(|pressed| pressed.shown(app));
        let selector = shown.as_ref().map_or_else(
            || format!("Tooltip {name}"),
            |written| format!("Tooltip {name} {written}"),
        );
        Tooltip::element(move |_, drawn| {
            let named = selector.clone();
            let ink = tokens.applied(drawn).muted;
            div()
                .debug_selector(|| named)
                .flex()
                .gap(px(tokens::GAP))
                .child(name)
                .children(
                    shown
                        .clone()
                        .map(|written| div().text_color(ink).child(written)),
                )
        })
        .build(window, app)
    }
}
