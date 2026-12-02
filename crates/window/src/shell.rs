use crate::bar;
use crate::engine::{Control, Engine, LOOK_INTERVAL};
use crate::panel;
use crate::peers::{Column, Sort};
use crate::sidebar::{self, Place};
use crate::table::{self, Layout, Peer, Pins, Shown};
use crate::tokens::{self, Accent, Appearance, Tokens};
use gpui::{
    Context, Div, IntoElement, MouseMoveEvent, Render, ScrollEvent, SharedString, Stateful, Window,
    div, prelude::*, px,
};
use std::net::IpAddr;
use std::ops::Range;

#[cfg(test)]
mod tests;

const PANEL_BORDERS: f32 = 2.0;
const TABLE_LEFT: f32 = tokens::SIDEBAR_WIDTH + PANEL_BORDERS / 2.0;

pub(crate) struct Shell {
    engine: Engine,
    appearance: Appearance,
    accent: Accent,
    place: Place,
    lists: Vec<SharedString>,
    selected: Option<IpAddr>,
    sort: Option<Sort>,
    pins: Pins,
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
            selected: None,
            sort: None,
            pins: Pins::default(),
        };
        shell.tokens().apply(shell.appearance, context);
        shell
    }

    pub(crate) fn choose(&mut self, place: Place, context: &mut Context<'_, Self>) {
        self.place = place;
        context.notify();
    }

    pub(crate) fn sort_by(&mut self, column: Column, context: &mut Context<'_, Self>) {
        self.sort = Sort::after_click(self.sort, column);
        context.notify();
    }

    pub(crate) fn select(&mut self, address: IpAddr, context: &mut Context<'_, Self>) {
        self.selected = Some(address);
        context.notify();
    }

    pub(crate) fn start_divider(&mut self, context: &mut Context<'_, Self>) {
        self.pins.start_divider();
        context.notify();
    }

    pub(crate) fn start_thumb(&mut self, x: f32, window: &Window, context: &mut Context<'_, Self>) {
        let layout = self.layout(window);
        self.pins.start_thumb(x, &layout);
        context.notify();
    }

    pub(crate) fn drag_table(
        &mut self,
        event: &MouseMoveEvent,
        window: &Window,
        context: &mut Context<'_, Self>,
    ) {
        let layout = self.layout(window);
        let at = f32::from(event.position.x) - TABLE_LEFT;
        if self.pins.drag(event, at, &layout) {
            context.notify();
        }
    }

    pub(crate) fn scroll_across(
        &mut self,
        event: &ScrollEvent,
        window: &Window,
        context: &mut Context<'_, Self>,
    ) {
        let layout = self.layout(window);
        if self.pins.scroll(event, window.line_height(), &layout) {
            context.notify();
        }
    }

    fn layout(&self, window: &Window) -> Layout {
        let room = f32::from(window.viewport_size().width)
            - tokens::SIDEBAR_WIDTH
            - tokens::GAP
            - PANEL_BORDERS;
        Layout::of(self.engine.places(), self.pins.pinned, room)
    }

    pub(crate) fn peer_rows(
        &self,
        rows: &[usize],
        range: Range<usize>,
        window: &Window,
        context: &Context<'_, Self>,
    ) -> Vec<Stateful<Div>> {
        let Some(view) = self.engine.view() else {
            return Vec::new();
        };
        let tokens = self.tokens();
        let layout = self.layout(window);
        let across = self.pins.across(&layout);
        rows.get(range)
            .unwrap_or_default()
            .iter()
            .filter_map(|&index| {
                let is_selected = view
                    .sightings
                    .rows
                    .get(index)
                    .is_some_and(|sighting| Some(sighting.address) == self.selected);
                let peer = Peer {
                    view,
                    index,
                    place: &self.place,
                    is_selected,
                };
                table::row(&peer, &layout, across, tokens, context)
            })
            .collect()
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

#[cfg(test)]
impl Shell {
    pub(crate) fn engine_mut(&mut self) -> &mut Engine {
        &mut self.engine
    }

    pub(crate) fn selected(&self) -> Option<IpAddr> {
        self.selected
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
            .child(panel::panel(
                &self.place,
                self.engine.unstarted(),
                self.engine.view().and_then(|view| {
                    table::table(
                        view,
                        &Shown {
                            place: &self.place,
                            layout: self.layout(window),
                            sort: self.sort,
                            pins: self.pins,
                        },
                        tokens,
                        context,
                    )
                }),
                tokens,
            ));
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
            .on_mouse_move(context.listener(
                |shell, event: &MouseMoveEvent, event_window, shell_context| {
                    shell.drag_table(event, event_window, shell_context);
                },
            ))
            .child(bar::bar(&self.engine, tokens, context))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(sidebar::sidebar(
                        &self.place,
                        &self.lists,
                        self.engine.view().map(|view| &view.sightings),
                        tokens,
                        icon_side,
                        context,
                    ))
                    .child(main_panel),
            )
    }
}
