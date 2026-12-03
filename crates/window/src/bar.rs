use crate::assets::Icon;
use crate::choices::{Bar, Sidebar};
use crate::engine::{Control, Engine};
use crate::first_run::{self, Check, Mark};
use crate::keymap::Keys;
use crate::palette::Command;
use crate::parts;
use crate::picker;
use crate::settings::Change;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, ElementId, FontWeight, MouseButton, MouseMoveEvent, Role, Stateful,
    WindowControlArea, div, prelude::*, px,
};
use gpui_component::TitleBar;
use sniffer_engine::capturing::{CaptureState, Snapshot};
use strum::VariantArray as _;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Reveal {
    #[default]
    Tucked,
    Out,
}

impl Reveal {
    pub(crate) fn is_shown(self, chosen: Bar) -> bool {
        chosen == Bar::Always || self == Self::Out
    }
}

pub(crate) fn placed(
    bar: TitleBar,
    chosen: Bar,
    reveal: Reveal,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> (AnyElement, Option<AnyElement>) {
    if chosen == Bar::Always {
        return (bar.into_any_element(), None);
    }
    let floating = reveal.is_shown(chosen).then(|| {
        div()
            .id("floating-title-bar")
            .absolute()
            .top_0()
            .left_0()
            .right_0()
            .occlude()
            .on_hover(
                context.listener(|shell, is_hovered: &bool, _, shell_context| {
                    if !*is_hovered {
                        shell.tuck_bar(shell_context);
                    }
                }),
            )
            .child(bar)
            .into_any_element()
    });
    (strip(tokens, context).into_any_element(), floating)
}

fn strip(tokens: Tokens, context: &Context<'_, Shell>) -> Stateful<Div> {
    div()
        .id(wording::TITLE_BAR_STRIP)
        .debug_selector(|| wording::TITLE_BAR_STRIP.to_owned())
        .flex_none()
        .w_full()
        .h(px(tokens::BAR_STRIP_HEIGHT))
        .bg(tokens.panel)
        .window_control_area(WindowControlArea::Drag)
        .on_hover(
            context.listener(|shell, is_hovered: &bool, _, shell_context| {
                if *is_hovered {
                    shell.peek_bar(shell_context);
                }
            }),
        )
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, _, _, _| shell.press_strip()),
        )
        .on_mouse_up(
            MouseButton::Left,
            context.listener(|shell, _, _, _| {
                shell.let_go_of_strip();
            }),
        )
        .on_mouse_move(
            context.listener(|shell, event: &MouseMoveEvent, window, _| {
                if shell.let_go_of_strip() && event.pressed_button == Some(MouseButton::Left) {
                    window.start_window_move();
                }
            }),
        )
        .on_click(|event, window, _| {
            if event.click_count() == 2 {
                window.titlebar_double_click();
            }
        })
}

pub(crate) fn bar(
    engine: &Engine,
    sidebar: Option<Sidebar>,
    area: &Area,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> TitleBar {
    let is_unseen = engine.attention().values().any(|held| held.is_unseen);
    let toggle = sidebar.map(|shown| {
        let name = wording::sidebar(shown);
        parts::icon_button(name, Icon::Sidebar, icon_side, tokens)
            .tooltip(parts::tooltip(name, Some(Keys::Sidebar), tokens))
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.change_setting(Change::Sidebar(shown.other()), window, shell_context);
            }))
            .when(shown == Sidebar::Hidden && is_unseen, |marked| {
                marked.relative().child(
                    div()
                        .debug_selector(|| wording::UNSEEN_LISTS.to_owned())
                        .absolute()
                        .top_0()
                        .right_0()
                        .size(px(tokens::UNSEEN_MARK))
                        .bg(tokens.accent),
                )
            })
    });
    let capture = engine.view().map(|view| &view.capture);
    let status = capture.and_then(|shown| wording::capture(shown, engine.left_behind()));
    let is_paused = capture.is_some_and(|shown| matches!(shown.state, CaptureState::Paused { .. }));
    let paused = is_paused.then(|| {
        Icon::Pause
            .draw(tokens.paused(), icon_side)
            .debug_selector(|| wording::MARK_PAUSED.to_owned())
    });
    let timer = capture
        .filter(|shown| {
            matches!(
                shown.state,
                CaptureState::Capturing { .. } | CaptureState::Paused { .. }
            )
        })
        .and_then(|_| engine.scale())
        .map(|(now, _)| {
            let time = wording::minutes_and_seconds(now.elapsed());
            let selector = wording::capture_time(&time);
            div()
                .debug_selector(|| selector)
                .flex_none()
                .font_family(tokens.mono)
                .text_size(px(tokens::FIGURES_SIZE))
                .text_color(tokens.muted)
                .child(time)
        });
    let source = capture.map(|shown| picker::button(shown, area, tokens, icon_side, context));
    let controls = capture.into_iter().flat_map(|shown| {
        Control::VARIANTS
            .iter()
            .copied()
            .filter(move |control| control.is_offered(shown))
            .map(move |control| button(control, shown, (tokens, icon_side), context))
    });
    let attention = capture.filter(|shown| needs_attention(shown)).map(|_| {
        parts::tinted_icon_button(
            wording::SETUP_NEEDS_ATTENTION,
            Icon::Bell,
            (icon_side, tokens.accent_text),
            tokens,
        )
        .tooltip(parts::tooltip(wording::SETUP_NEEDS_ATTENTION, None, tokens))
        .on_click(context.listener(|shell, _, window, shell_context| {
            shell.run(Command::CheckCaptureSetup, window, shell_context);
        }))
    });
    let palette = parts::icon_button(wording::PALETTE, Icon::Command, icon_side, tokens)
        .tooltip(parts::tooltip(
            wording::PALETTE,
            Some(Keys::Palette),
            tokens,
        ))
        .on_click(context.listener(|shell, _, window, shell_context| {
            shell.run(Command::Palette, window, shell_context);
        }));
    TitleBar::new()
        .h(px(tokens::BAR_HEIGHT))
        .bg(tokens.panel)
        .border_color(tokens.panel)
        .children(toggle)
        .child(
            div()
                .flex()
                .flex_1()
                .min_w_0()
                .items_center()
                .gap(px(tokens::GAP))
                .pr(px(tokens::GAP))
                .children(source)
                .child(
                    div()
                        .flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .gap(px(tokens::GAP))
                        .children(paused)
                        .children(status.map(|text| {
                            let selector = text.clone();
                            div()
                                .debug_selector(|| selector)
                                .min_w_0()
                                .truncate()
                                .text_color(tokens.muted)
                                .child(text)
                        }))
                        .children(timer),
                )
                .children(controls)
                .children(attention)
                .child(palette),
        )
}

fn needs_attention(capture: &Snapshot) -> bool {
    first_run::checklist(capture)
        .iter()
        .any(|line| line.mark == Mark::Unmet && matches!(line.check, Check::Npcap | Check::Adapter))
}

pub(crate) fn button(
    control: Control,
    capture: &Snapshot,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name = wording::control(control);
    let can_act = control.can_act(capture);
    let is_main = can_act && control == Control::Start;
    let play = is_main.then(|| {
        Icon::Play
            .draw(tokens.on_solid, icon_side)
            .debug_selector(|| format!("Mark {name}"))
    });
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
        .when(is_main, |main| {
            main.gap(px(tokens::FACT_INSET))
                .border_color(tokens.solid)
                .bg(tokens.solid)
                .text_color(tokens.on_solid)
                .font_weight(FontWeight::MEDIUM)
        })
        .when_some(Command::Capture(control).keys(), |keyed, keys| {
            keyed.tooltip(parts::tooltip(name, Some(keys), tokens))
        })
        .when(can_act, |enabled| {
            enabled
                .cursor_pointer()
                .hover(move |style| {
                    if is_main {
                        style.opacity(tokens::SOLID_HOVER_OPACITY)
                    } else {
                        style.bg(tokens.hover)
                    }
                })
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.act(control, shell_context);
                }))
        })
        .focus_visible(move |style| {
            if is_main {
                style.border_color(tokens.text)
            } else {
                style.bg(tokens.selected)
            }
        })
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
        .children(play)
        .child(name)
}
