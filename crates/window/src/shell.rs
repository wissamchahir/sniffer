use crate::tokens::{self, Accent, Appearance, Tokens};
use gpui::{Context, IntoElement, Render, Window, div, prelude::*, px};
use gpui_component::TitleBar;

#[cfg(test)]
mod tests;

pub(crate) struct Shell {
    appearance: Appearance,
    accent: Accent,
}

impl Shell {
    pub(crate) fn new(window: &mut Window, context: &mut Context<'_, Self>) -> Self {
        context
            .observe_window_appearance(window, Self::follow_system)
            .detach();
        let shell = Self {
            appearance: Appearance::of(window.appearance()),
            accent: Accent::default(),
        };
        shell.tokens().apply(shell.appearance, context);
        shell
    }

    fn follow_system(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.follow(Appearance::of(window.appearance()), context);
    }

    fn follow(&mut self, appearance: Appearance, context: &mut Context<'_, Self>) {
        self.appearance = appearance;
        self.tokens().apply(appearance, context);
        context.notify();
    }

    fn tokens(&self) -> Tokens {
        Tokens::of(self.appearance, self.accent)
    }
}

impl Render for Shell {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens();
        div()
            .flex()
            .flex_col()
            .size_full()
            .bg(tokens.panel)
            .text_color(tokens.text)
            .font_family(tokens::SANS)
            .font_features(tokens::tabular())
            .text_size(px(tokens::TEXT_SIZE))
            .line_height(px(tokens::LINE_HEIGHT))
            .child(TitleBar::new())
    }
}
