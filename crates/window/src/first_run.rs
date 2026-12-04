use crate::assets::Icon;
use crate::engine::Unstarted;
use crate::keymap::Keys;
use crate::palette::{Command, Hint, System};
use crate::parts;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, App, Context, Div, ElementId, FocusHandle, FontWeight, MouseButton, Role,
    SharedString, Stateful, deferred, div, prelude::*, px,
};
use sniffer_engine::adapter::{Absence, Origin};
use sniffer_engine::capturing::{Snapshot, Source};
use strum::VariantArray;

#[cfg(test)]
mod tests;

const PAGE_WIDTH: f32 = 640.0;
const PAGE_INSET: f32 = 32.0;
const TITLE_SIZE: f32 = 20.0;
const TITLE_LINE_HEIGHT: f32 = 24.0;
const SECTION_GAP: f32 = 16.0;
const LINE_GAP: f32 = 12.0;
const KEYS_WIDTH: f32 = 120.0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, VariantArray)]
pub(crate) enum Step {
    #[default]
    Welcome,
    Capture,
    Console,
    Appearance,
    Import,
    Finish,
}

impl Step {
    pub(crate) fn next(self) -> Option<Self> {
        let place = Self::VARIANTS.iter().position(|step| *step == self)?;
        Self::VARIANTS.get(place.checked_add(1)?).copied()
    }

    pub(crate) fn previous(self) -> Option<Self> {
        let place = Self::VARIANTS.iter().position(|step| *step == self)?;
        Self::VARIANTS.get(place.checked_sub(1)?).copied()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Check {
    Npcap,
    Adapter,
    Sharing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Met,
    Waiting,
    Unmet,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) check: Check,
    pub(crate) mark: Mark,
    pub(crate) detail: String,
}

pub(crate) struct Shown<'shell> {
    pub(crate) step: Step,
    pub(crate) capture: Option<&'shell Snapshot>,
    pub(crate) unstarted: Option<&'shell Unstarted>,
    pub(crate) imported: Option<SharedString>,
    pub(crate) body: Option<AnyElement>,
    pub(crate) icon_side: f32,
    pub(crate) scope: &'shell FocusHandle,
}

pub(crate) fn checklist(capture: &Snapshot) -> Vec<Line> {
    let npcap = match capture.npcap {
        None => (Mark::Waiting, wording::npcap_version(None).1),
        Some(Ok(found)) => (Mark::Met, wording::npcap_found(found.version)),
        Some(Err(defect)) => (Mark::Unmet, wording::npcap_version(Some(Err(defect))).1),
    };
    let adapter = match &capture.source {
        Source::Unchecked => (Mark::Waiting, wording::LISTING_ADAPTERS.to_owned()),
        Source::Unlisted(failure) => (Mark::Unmet, wording::unlisted(failure)),
        Source::Absent(Absence::NoAdapter) => (Mark::Unmet, wording::NO_INTERNET.to_owned()),
        Source::Absent(Absence::UnknownAdapter(_)) => {
            (Mark::Unmet, wording::UNKNOWN_ADAPTER.to_owned())
        }
        Source::Absent(Absence::NoAddress(_)) => {
            (Mark::Unmet, wording::ADAPTER_WITHOUT_ADDRESS.to_owned())
        }
        Source::Found(found) => (Mark::Met, wording::captures_on(&found.name())),
    };
    let sharing = match &capture.source {
        Source::Found(found) => match found.origin {
            Origin::Console(sharing) => (Mark::Met, wording::shares(&found.name(), sharing)),
            Origin::Chosen => (Mark::Met, wording::chosen_adapter(&found.name())),
            Origin::ThisComputer => (Mark::Unmet, wording::ONLY_THIS_PC.to_owned()),
        },
        Source::Unchecked | Source::Unlisted(_) | Source::Absent(_) => {
            (Mark::Waiting, wording::SHARING_WAITS.to_owned())
        }
    };
    [
        (Check::Npcap, npcap),
        (Check::Adapter, adapter),
        (Check::Sharing, sharing),
    ]
    .into_iter()
    .map(|(check, (mark, detail))| Line {
        check,
        mark,
        detail,
    })
    .collect()
}

pub(crate) fn keys(app: &App) -> Vec<(String, String)> {
    [
        Keys::Palette,
        Keys::Capture,
        Keys::Find,
        Keys::Filter,
        Keys::Settings,
    ]
    .into_iter()
    .filter_map(|keys| Some((wording::shortcut(keys), keys.shown(app)?)))
    .collect()
}

pub(crate) fn layer(shown: Shown<'_>, tokens: Tokens, context: &Context<'_, Shell>) -> AnyElement {
    let step = shown.step;
    let title = wording::step(step);
    let part = match step {
        Step::Capture => Some(capture(&shown, tokens).into_any_element()),
        Step::Import => Some(import(shown.imported.clone(), tokens, context).into_any_element()),
        Step::Finish => Some(keys_list(tokens, context).into_any_element()),
        Step::Welcome | Step::Console | Step::Appearance => None,
    };
    let page = div()
        .id("first-run")
        .track_focus(shown.scope)
        .flex()
        .flex_col()
        .w_full()
        .max_w(px(PAGE_WIDTH))
        .max_h_full()
        .overflow_y_scroll()
        .gap(px(SECTION_GAP))
        .p(px(PAGE_INSET))
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .child(steps(step, tokens, context))
        .child(
            div()
                .debug_selector(|| format!("Title {title}"))
                .text_size(px(TITLE_SIZE))
                .line_height(px(TITLE_LINE_HEIGHT))
                .font_weight(FontWeight::MEDIUM)
                .child(title),
        )
        .children(wording::step_text(step).iter().map(|&sentence| {
            div()
                .debug_selector(|| sentence.to_owned())
                .text_color(tokens.muted)
                .child(sentence)
        }))
        .children(part)
        .children(shown.body)
        .child(footer(step, tokens, context));
    let shade = div()
        .id("first-run-shade")
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .occlude()
        .flex()
        .justify_center()
        .items_center()
        .p(px(PAGE_INSET))
        .bg(tokens.panel)
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
        .child(page);
    deferred(shade).into_any_element()
}

fn steps(current: Step, tokens: Tokens, context: &Context<'_, Shell>) -> Div {
    div()
        .flex()
        .flex_wrap()
        .gap(px(tokens::GAP))
        .text_size(px(tokens::HEADING_SIZE))
        .children(
            Step::VARIANTS
                .iter()
                .zip(0_u64..)
                .enumerate()
                .map(|(index, (&step, order))| {
                    let name = wording::step(step);
                    let is_current = step == current;
                    let selector = wording::step_selector(name, is_current);
                    let drawn = div()
                        .id(ElementId::NamedInteger("first-run-step".into(), order))
                        .debug_selector(|| selector)
                        .role(Role::Tab)
                        .aria_label(name)
                        .aria_selected(is_current)
                        .tab_index(0)
                        .px(px(tokens::FACT_INSET))
                        .cursor_pointer()
                        .text_color(if is_current {
                            tokens.text
                        } else {
                            tokens.muted
                        })
                        .when(is_current, |chosen| chosen.font_weight(FontWeight::MEDIUM))
                        .hover(move |style| style.text_color(tokens.text))
                        .child(name)
                        .on_click(context.listener(move |shell, _, _, shell_context| {
                            shell.go_to_step(step, shell_context);
                        }));
                    parts::choice(parts::ringed(drawn, tokens), (index, Step::VARIANTS.len()))
                }),
        )
}

fn capture(shown: &Shown<'_>, tokens: Tokens) -> Div {
    let Some(snapshot) = shown.capture else {
        let said = shown
            .unstarted
            .map_or_else(|| wording::NOT_RUNNING.to_owned(), wording::unstarted);
        let selector = said.clone();
        return div().debug_selector(|| selector).child(said);
    };
    div()
        .flex()
        .flex_col()
        .border_t_1()
        .border_color(tokens.rule)
        .children(checklist(snapshot).into_iter().map(|line| {
            let name = wording::check(line.check);
            let state = wording::mark(line.mark);
            let (icon, color) = match line.mark {
                Mark::Met => (Icon::Checked, tokens.accent),
                Mark::Waiting => (Icon::Unchecked, tokens.faint),
                Mark::Unmet => (Icon::Close, tokens.text),
            };
            let mark_selector = format!("Mark {name} {state}");
            let detail = line.detail;
            let detail_selector = format!("{name}: {detail}");
            div()
                .flex()
                .gap(px(LINE_GAP))
                .py(px(LINE_GAP))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    div()
                        .debug_selector(|| mark_selector)
                        .pt(px(tokens::FACT_INSET / 2.0))
                        .child(icon.draw(color, shown.icon_side)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(div().font_weight(FontWeight::MEDIUM).child(name))
                        .child(
                            div()
                                .debug_selector(|| detail_selector)
                                .text_color(tokens.muted)
                                .child(detail),
                        ),
                )
        }))
        .children(wording::SHARING_STEPS.iter().map(|&sentence| {
            div()
                .debug_selector(|| sentence.to_owned())
                .pt(px(LINE_GAP))
                .text_color(tokens.muted)
                .child(sentence)
        }))
}

fn import(imported: Option<SharedString>, tokens: Tokens, context: &Context<'_, Shell>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(LINE_GAP))
        .child(
            parts::named_button(
                ElementId::Name("first-run-import".into()),
                wording::asking(wording::IMPORT_TITLE).into(),
                wording::asking(wording::IMPORT_TITLE).into(),
                tokens,
            )
            .on_click(context.listener(|shell, _, window, shell_context| {
                shell.run(Command::Import, window, shell_context);
            })),
        )
        .children(imported.map(|text| {
            let selector = format!("Imported: {text}");
            div().debug_selector(|| selector).child(text)
        }))
}

fn keys_list(tokens: Tokens, app: &App) -> Div {
    div()
        .flex()
        .flex_col()
        .border_t_1()
        .border_color(tokens.rule)
        .children(keys(app).into_iter().map(|(name, written)| {
            let selector = format!("Keys {name} {written}");
            div()
                .debug_selector(|| selector)
                .flex()
                .items_center()
                .gap(px(tokens::GAP))
                .h(px(tokens::HEADER_HEIGHT))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    div()
                        .flex_none()
                        .w(px(KEYS_WIDTH))
                        .font_family(tokens.mono)
                        .text_color(tokens.muted)
                        .child(written),
                )
                .child(div().flex_1().child(name))
        }))
}

fn footer(step: Step, tokens: Tokens, context: &Context<'_, Shell>) -> Div {
    let back = step.previous().map(|previous| {
        parts::button(wording::BACK, tokens).on_click(context.listener(
            move |shell, _, _, shell_context| {
                shell.go_to_step(previous, shell_context);
            },
        ))
    });
    let onward = if step.next().is_some() {
        wording::CONTINUE
    } else {
        wording::DONE
    };
    let hint = Hint::Return.shown(System::CURRENT);
    div()
        .flex()
        .items_center()
        .gap(px(tokens::GAP))
        .pt(px(tokens::GAP))
        .child(
            div()
                .id("skip-setup")
                .debug_selector(|| wording::SKIP_SETUP.to_owned())
                .role(Role::Button)
                .aria_label(wording::SKIP_SETUP)
                .tab_index(0)
                .cursor_pointer()
                .text_color(tokens.muted)
                .hover(Styled::underline)
                .focus_visible(Styled::underline)
                .child(wording::SKIP_SETUP)
                .on_click(context.listener(|shell, _, window, shell_context| {
                    shell.close_first_run(window, shell_context);
                })),
        )
        .child(div().flex_1())
        .children(back)
        .child(solid(onward, hint, tokens).on_click(context.listener(
            |shell, _, window, shell_context| {
                shell.next_step(window, shell_context);
            },
        )))
}

fn solid(name: &'static str, hint: &'static str, tokens: Tokens) -> Stateful<Div> {
    div()
        .id(ElementId::Name(name.into()))
        .debug_selector(|| name.to_owned())
        .role(Role::Button)
        .aria_label(name)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(tokens::ITEM_HEIGHT))
        .px(px(tokens::BUTTON_INSET))
        .border_1()
        .border_color(tokens.solid)
        .bg(tokens.solid)
        .text_color(tokens.on_solid)
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .hover(|style| style.opacity(tokens::SOLID_HOVER_OPACITY))
        .focus_visible(move |style| tokens.focus_ring(style))
        .on_mouse_down(MouseButton::Left, |_, window, _| window.prevent_default())
        .child(name)
        .child(
            div()
                .debug_selector(|| format!("Hint {name} {hint}"))
                .font_weight(FontWeight::NORMAL)
                .child(hint),
        )
}
