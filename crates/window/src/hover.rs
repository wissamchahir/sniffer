use crate::choices::Addresses;
use crate::flags::{self, Flag};
use crate::peers::{Column, Status};
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyView, App, ClickEvent, Context, Font, FontWeight, Hsla, Pixels, SharedString, TextRun,
    WeakEntity, Window, div, font, prelude::*, px,
};
use gpui_component::tooltip::Tooltip;
use sniffer_engine::sightings::Sighting;
use sniffer_engine::watch::View;
use std::net::IpAddr;

#[derive(Clone)]
pub(crate) struct Card {
    address: IpAddr,
    heading: String,
    status: String,
    country: Option<(String, Option<Flag>)>,
    lines: Vec<String>,
    tokens: Tokens,
    shell: WeakEntity<Shell>,
    is_closed: bool,
}

impl Card {
    pub(crate) fn of(
        sighting: &Sighting,
        view: &View,
        (addresses, tokens): (Addresses, Tokens),
        shell: WeakEntity<Shell>,
    ) -> Self {
        let status = Status::of(sighting, &view.sightings);
        let worded = |column: Column| {
            let value = column.value(sighting, status, (view.now, view.places));
            Some(wording::cell(&value, addresses))
                .filter(|text| !value.is_unknown() && !text.is_empty())
        };
        let last_packet = sighting.traffic.map(|known| {
            view.now
                .duration_since(known.last_packet)
                .unwrap_or_default()
        });
        Self {
            address: sighting.address,
            heading: wording::address(sighting.address, addresses),
            status: wording::status_hint(status, last_packet),
            country: worded(Column::Country).map(|name| {
                let flag = sighting
                    .country
                    .as_ref()
                    .and_then(|country| Flag::of(&country.code));
                (name, flag)
            }),
            lines: [Column::Network, Column::Label]
                .into_iter()
                .filter_map(worded)
                .collect(),
            tokens,
            shell,
            is_closed: false,
        }
    }

    pub(crate) fn shown(&self) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
        let card = self.clone();
        move |_, app| app.new(|_| card.clone()).into()
    }

    fn open(&mut self, window: &mut Window, context: &mut Context<'_, Self>) {
        self.is_closed = true;
        let address = self.address;
        if let Some(shell) = self.shell.upgrade() {
            shell.update(context, |opened, shell_context| {
                opened.select(address, window, shell_context);
            });
        }
        context.notify();
    }
}

impl Render for Card {
    fn render(&mut self, window: &mut Window, context: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens.applied(context);
        let address = self.address;
        if self.is_closed {
            return div().id("card");
        }
        let line = |text: String, color: Hsla| {
            let selector = format!("Card {address}: {text}");
            div()
                .debug_selector(|| selector)
                .text_color(color)
                .child(text)
        };
        let country = self.country.clone().map(|(name, flag)| {
            let selector = format!("Card {address}: {name}");
            div()
                .debug_selector(|| selector)
                .flex()
                .items_center()
                .gap(px(tokens::GAP))
                .child(flags::mark(flag, window.scale_factor(), tokens))
                .child(name)
        });
        div()
            .id("card")
            .debug_selector(move || format!("Card {address}"))
            .occlude()
            .flex()
            .flex_col()
            .gap(px(tokens::FACT_INSET))
            .w(px(tokens::CARD_WIDTH))
            .p(px(tokens::GAP))
            .bg(tokens.background)
            .border_1()
            .border_color(tokens.rule)
            .font_family(tokens.sans)
            .font_features(tokens::tabular())
            .text_size(px(tokens::TEXT_SIZE))
            .line_height(px(tokens::LINE_HEIGHT))
            .text_color(tokens.text)
            .cursor_pointer()
            .child(
                line(self.heading.clone(), tokens.text)
                    .font_family(tokens.mono)
                    .font_weight(FontWeight::MEDIUM),
            )
            .child(line(self.status.clone(), tokens.muted))
            .children(country)
            .children(
                self.lines
                    .iter()
                    .map(|text| line(text.clone(), tokens.text)),
            )
            .on_click(
                context.listener(|card, _: &ClickEvent, click_window, card_context| {
                    card.open(click_window, card_context);
                }),
            )
    }
}

pub(crate) struct Measure {
    pub(crate) font: Font,
    pub(crate) size: Pixels,
    pub(crate) room: f32,
}

impl Measure {
    pub(crate) fn of(family: &'static str, weight: FontWeight, size: f32, room: f32) -> Self {
        Self {
            font: Font {
                weight,
                features: tokens::tabular(),
                ..font(family)
            },
            size: px(size),
            room,
        }
    }

    pub(crate) const fn plain(font: Font, size: Pixels) -> Self {
        Self {
            font,
            size,
            room: f32::MAX,
        }
    }

    pub(crate) fn is_cut(&self, text: &str, window: &Window) -> bool {
        self.width(text, window) > self.room
    }

    pub(crate) fn width(&self, text: &str, window: &Window) -> f32 {
        let run = TextRun {
            len: text.len(),
            font: self.font.clone(),
            color: Hsla::default(),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let line = window.text_system().shape_line(
            SharedString::from(text.to_owned()),
            self.size,
            &[run],
            None,
        );
        f32::from(line.width)
    }
}

pub(crate) fn full_text(text: String) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    move |window, app| {
        let shown = text.clone();
        Tooltip::element(move |_, _| {
            let selector = format!("Tooltip {shown}");
            div().debug_selector(|| selector).child(shown.clone())
        })
        .build(window, app)
    }
}
