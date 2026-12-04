use crate::assets::Icon;
use crate::settings::Change;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, ElementId, Entity, MouseButton, MouseDownEvent, Role, SharedString,
    Stateful, div, prelude::*, px,
};
use gpui_component::input::{Input, InputState, MoveDown, MoveUp};

#[cfg(test)]
mod tests;

const NUMBER_WIDTH: f32 = 2.0 * tokens::ITEM_HEIGHT;
const ARROW_HEIGHT: f32 = tokens::ITEM_HEIGHT / 2.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Number {
    TextSize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Steps {
    pub(crate) larger: Option<Change>,
    pub(crate) smaller: Option<Change>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Pull {
    pub(crate) number: Number,
    last_y: f32,
    moved: f32,
}

impl Pull {
    pub(crate) fn from(number: Number, y: f32) -> Self {
        Self {
            number,
            last_y: y,
            moved: 0.0,
        }
    }

    pub(crate) fn steps_to(&mut self, y: f32, line: f32) -> i64 {
        self.moved += self.last_y - y;
        self.last_y = y;
        let mut steps = 0_i64;
        while self.moved >= line {
            self.moved -= line;
            steps = steps.saturating_add(1);
        }
        while self.moved <= -line {
            self.moved += line;
            steps = steps.saturating_sub(1);
        }
        steps
    }
}

pub(crate) struct Shown<'shell> {
    pub(crate) number: Number,
    pub(crate) name: &'shell SharedString,
    pub(crate) typed: &'shell Entity<InputState>,
    pub(crate) steps: &'shell Steps,
}

pub(crate) fn field(
    shown: &Shown<'_>,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let number = shown.number;
    let name = shown.name;
    let drawn = format!("{name} {}", shown.typed.read(context).value());
    let larger = shown.steps.larger.clone();
    let smaller = shown.steps.smaller.clone();
    div()
        .id(ElementId::Name(format!("number {name}").into()))
        .debug_selector(|| drawn)
        .role(Role::SpinButton)
        .aria_label(name.clone())
        .flex()
        .flex_none()
        .items_center()
        .h(px(tokens::ITEM_HEIGHT))
        .border_1()
        .border_color(tokens.rule)
        .cursor_ns_resize()
        .on_mouse_down(
            MouseButton::Left,
            context.listener(move |shell, event: &MouseDownEvent, _, shell_context| {
                shell.grab_number(number, f32::from(event.position.y), shell_context);
            }),
        )
        .capture_action(context.listener({
            let up = larger.clone();
            move |shell, _: &MoveUp, window, shell_context| {
                if let Some(change) = up.clone() {
                    shell.change_setting(change, window, shell_context);
                }
                shell_context.stop_propagation();
            }
        }))
        .capture_action(context.listener({
            let down = smaller.clone();
            move |shell, _: &MoveDown, window, shell_context| {
                if let Some(change) = down.clone() {
                    shell.change_setting(change, window, shell_context);
                }
                shell_context.stop_propagation();
            }
        }))
        .child(
            div().w(px(NUMBER_WIDTH)).child(
                Input::new(shown.typed)
                    .aria_label(name.clone())
                    .appearance(false),
            ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .border_l_1()
                .border_color(tokens.rule)
                .child(arrow(
                    (wording::increase(name), Icon::ChevronUp),
                    larger,
                    (tokens, icon_side),
                    context,
                ))
                .child(arrow(
                    (wording::decrease(name), Icon::ChevronDown),
                    smaller,
                    (tokens, icon_side),
                    context,
                )),
        )
        .into_any_element()
}

fn arrow(
    (label, icon): (String, Icon),
    step: Option<Change>,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let selector = label.clone();
    let color = if step.is_some() {
        tokens.muted
    } else {
        tokens.faint
    };
    div()
        .id(ElementId::Name(label.clone().into()))
        .debug_selector(|| selector)
        .role(Role::Button)
        .aria_label(label)
        .flex()
        .items_center()
        .justify_center()
        .w(px(tokens::ITEM_HEIGHT))
        .h(px(ARROW_HEIGHT))
        .child(icon.draw(color, icon_side))
        .when_some(step, |active, change| {
            active
                .cursor_pointer()
                .hover(move |style| style.bg(tokens.selected))
                .on_click(context.listener(move |shell, _, window, shell_context| {
                    shell.change_setting(change.clone(), window, shell_context);
                }))
        })
}
