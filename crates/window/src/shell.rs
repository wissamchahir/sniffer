use crate::bar;
use crate::engine::{Control, Engine, LOOK_INTERVAL};
use crate::panel;
use crate::sidebar::{self, Place};
use crate::tokens::{self, Accent, Appearance, Tokens};
use gpui::{Context, IntoElement, Render, SharedString, Window, div, prelude::*, px};

#[cfg(test)]
mod tests;

pub(crate) struct Shell {
    engine: Engine,
    appearance: Appearance,
    accent: Accent,
    place: Place,
    lists: Vec<SharedString>,
}

impl Shell {
    pub(crate) fn new(
        engine: Engine,
        window: &mut Window,
        context: &mut Context<'_, Self>,
    ) -> Self {
        context
            .observe_window_appearance(window, Self::follow_system)
            .detach();
        context
            .on_app_quit(|shell, _| {
                shell.engine.stop();
                async {}
            })
            .detach();
        context
            .spawn(async move |shell, application| {
                loop {
                    application.background_executor().timer(LOOK_INTERVAL).await;
                    let is_open = shell.update(application, |opened, shell_context| {
                        if opened.engine.follow() {
                            shell_context.notify();
                        }
                    });
                    if is_open.is_err() {
                        break;
                    }
                }
            })
            .detach();
        let shell = Self {
            engine,
            appearance: Appearance::of(window.appearance()),
            accent: Accent::default(),
            place: Place::Everyone,
            lists: Vec::new(),
        };
        shell.tokens().apply(shell.appearance, context);
        shell
    }

    pub(crate) fn choose(&mut self, place: Place, context: &mut Context<'_, Self>) {
        self.place = place;
        context.notify();
    }

    pub(crate) fn act(&mut self, control: Control, context: &mut Context<'_, Self>) {
        self.engine.act(control);
        context.notify();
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
    fn render(&mut self, window: &mut Window, context: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens();
        let icon_side = tokens::icon_side(window.scale_factor());
        let main_panel = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .h_full()
            .pr(px(tokens::GAP))
            .pb(px(tokens::GAP))
            .child(panel::panel(&self.place, self.engine.unstarted(), tokens));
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
            .child(bar::bar(&self.engine, tokens, context))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(sidebar::sidebar(
                        &self.place,
                        &self.lists,
                        tokens,
                        icon_side,
                        context,
                    ))
                    .child(main_panel),
            )
    }
}
