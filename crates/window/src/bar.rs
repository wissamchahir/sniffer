use crate::assets::Icon;
use crate::choices::Sidebar;
use crate::engine::{Control, Engine};
use crate::palette::ToggleSidebar;
use crate::parts;
use crate::picker;
use crate::settings::Change;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Context, Div, ElementId, MouseButton, Role, Stateful, div, prelude::*, px};
use gpui_component::TitleBar;
use gpui_component::tooltip::Tooltip;
use sniffer_engine::capturing::Snapshot;
use strum::VariantArray as _;

pub(crate) fn bar(
    engine: &Engine,
    sidebar: Option<Sidebar>,
    area: &Area,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> TitleBar {
    let toggle = sidebar.map(|shown| {
        let name = wording::sidebar(shown);
        parts::icon_button(name, Icon::Sidebar, icon_side, tokens)
            .tooltip(move |window, app| {
                Tooltip::new(name)
                    .action(&ToggleSidebar, None)
                    .build(window, app)
            })
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(Change::Sidebar(shown.other()), window, shell_context);
            }))
    });
    let title_bar = TitleBar::new()
        .h(px(tokens::BAR_HEIGHT))
        .bg(tokens.panel)
        .border_color(tokens.panel)
        .children(toggle);
    let Some(view) = engine.view() else {
        return title_bar;
    };
    let capture = &view.capture;
    let status = wording::capture(capture, engine.left_behind());
    let selector = status.clone();
    let controls = Control::VARIANTS
        .iter()
        .copied()
        .filter(|control| control.is_offered(capture))
        .map(|control| button(control, capture, tokens, context));
    title_bar.child(
        div()
            .flex()
            .flex_1()
            .min_w_0()
            .items_center()
            .gap(px(tokens::GAP))
            .pr(px(tokens::GAP))
            .child(picker::button(capture, area, tokens, icon_side, context))
            .child(
                div()
                    .debug_selector(|| selector)
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_color(tokens.muted)
                    .child(status),
            )
            .children(controls),
    )
}

fn button(
    control: Control,
    capture: &Snapshot,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name = wording::control(control);
    let can_act = control.can_act(capture);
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
        .px(px(tokens::HEADER_INSET))
        .border_1()
        .border_color(tokens.rule)
        .bg(tokens.background)
        .when(!can_act, |disabled| disabled.text_color(tokens.faint))
        .when(can_act, |enabled| {
            enabled
                .cursor_pointer()
                .hover(move |style| style.bg(tokens.hover))
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.act(control, shell_context);
                }))
        })
        .focus_visible(move |style| style.bg(tokens.selected))
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
        .child(name)
}
