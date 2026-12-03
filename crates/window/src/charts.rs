use crate::shell::{Area, Shell};
use crate::tokens::{self, Inks, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Bounds, Context, Div, FontWeight, Hsla, MouseMoveEvent, Pixels, Role, Window,
    canvas, div, fill, point, prelude::*, px, size,
};
use sniffer_engine::charts::{Charts, Packets, SESSION_SECONDS, Second, Timeline};
use sniffer_engine::line::{Echo, Quality};
use std::rc::Rc;
use std::time::{Duration, SystemTime};
use strum::VariantArray;

#[cfg(test)]
mod tests;

const DITHER_LEVELS: u32 = 3;
const GHOSTS: usize = 8;
const HEADROOM: f32 = 1.08;
const NARROWEST: f32 = 60.0;
const MILLISECONDS_PER_SECOND: f32 = 1_000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum Metric {
    Packets,
    Players,
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Hover {
    pub(crate) metric: Metric,
    pub(crate) fraction: f32,
}

#[derive(Clone, Default)]
pub(crate) struct Areas {
    packets: Area,
    players: Area,
    ping: Area,
}

impl Areas {
    pub(crate) fn of(&self, metric: Metric) -> &Area {
        match metric {
            Metric::Packets => &self.packets,
            Metric::Players => &self.players,
            Metric::Ping => &self.ping,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Reading {
    Empty,
    Packets { received: f32, sent: f32 },
    Players(usize),
    Ping(Vec<Echo>),
}

#[derive(Clone, Debug, PartialEq)]
struct Span {
    first: u64,
    reading: Reading,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ink {
    Received,
    Sent,
    Players,
    Trail,
    Answered,
    Lost,
}

impl Ink {
    fn color(self, inks: Inks) -> Hsla {
        match self {
            Self::Received => inks.received,
            Self::Sent => inks.sent,
            Self::Players => inks.players,
            Self::Trail => inks.trail,
            Self::Answered => inks.answered,
            Self::Lost => inks.lost,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Plot {
    metric: Metric,
    spans: Vec<Span>,
    peak: f32,
}

pub(crate) struct Sources<'data> {
    pub(crate) charts: &'data Charts,
    pub(crate) line: &'data Quality,
    pub(crate) now: SystemTime,
}

impl Sources<'_> {
    pub(crate) fn has_data(&self) -> bool {
        !self.charts.packets.values.is_empty()
    }

    pub(crate) fn plot(&self, metric: Metric, width: f32) -> Option<Plot> {
        let columns = whole_dots(width.max(NARROWEST));
        let spans = match metric {
            Metric::Packets => {
                let packets = &self.charts.packets;
                spans(packets.last.0, columns, |from, to| mean(packets, from, to))
            }
            Metric::Players => {
                let players = self.charts.players.as_ref()?;
                spans(players.last.0, columns, |from, to| {
                    (from..to)
                        .rev()
                        .find_map(|second| players.at(Second(second)))
                        .map_or(Reading::Empty, Reading::Players)
                })
            }
            Metric::Ping => {
                let last = self.line.sent.checked_sub(1)?;
                let first = self
                    .line
                    .sent
                    .saturating_sub(u64::try_from(self.line.log.len()).unwrap_or(u64::MAX));
                spans(last, columns, |from, to| {
                    let echoes: Vec<Echo> = self
                        .line
                        .log
                        .iter()
                        .zip(first..)
                        .filter(|(_, number)| (from..to).contains(number))
                        .map(|(echo, _)| *echo)
                        .collect();
                    if echoes.is_empty() {
                        Reading::Empty
                    } else {
                        Reading::Ping(echoes)
                    }
                })
            }
        };
        let peak = spans
            .iter()
            .flat_map(|span| match &span.reading {
                Reading::Empty => Vec::new(),
                Reading::Packets { received, sent } => vec![*received, *sent],
                Reading::Players(count) => vec![exact(*count)],
                Reading::Ping(echoes) => echoes
                    .iter()
                    .filter_map(|echo| echo.delay.map(milliseconds))
                    .collect(),
            })
            .fold(1.0, f32::max);
        Some(Plot {
            metric,
            spans,
            peak: peak * HEADROOM,
        })
    }

    pub(crate) fn reading(&self, metric: Metric) -> Option<(String, String)> {
        match metric {
            Metric::Packets => {
                let values = &self.charts.packets.values;
                let whole = values
                    .len()
                    .checked_sub(2)
                    .and_then(|place| values.get(place))
                    .or_else(|| values.last())?;
                Some((
                    wording::packets_in(exact_count(whole.received)),
                    wording::packets_out(exact_count(whole.sent)),
                ))
            }
            Metric::Players => {
                let players = self.charts.players.as_ref()?;
                let now = players.values.last()?;
                let most = players.values.iter().copied().max().unwrap_or_default();
                Some((now.to_string(), wording::most(most)))
            }
            Metric::Ping => {
                let delay = self.line.delay?;
                let shown = self.line.log.len().saturating_sub(SESSION_SECONDS);
                let lost = self
                    .line
                    .log
                    .iter()
                    .skip(shown)
                    .filter(|echo| echo.delay.is_none())
                    .count();
                Some((
                    wording::milliseconds(delay.last),
                    wording::jitter_and_lost(self.line.jitter, lost),
                ))
            }
        }
    }

    fn missing(&self, metric: Metric) -> Option<&'static str> {
        match metric {
            Metric::Packets => None,
            Metric::Players => self
                .charts
                .players
                .is_none()
                .then_some(wording::NO_PLAYER_COUNT),
            Metric::Ping => (self.line.sent == 0).then_some(wording::NO_PINGS),
        }
    }
}

impl Plot {
    fn index(&self, fraction: f32) -> Option<usize> {
        let count = self.spans.len();
        let last = count.checked_sub(1)?;
        Some(
            (0..count)
                .find(|place| exact(place.saturating_add(1)) / exact(count) > fraction)
                .unwrap_or(last),
        )
    }

    pub(crate) fn caption(&self, fraction: f32, now: SystemTime) -> Option<(String, String)> {
        let span = self.spans.get(self.index(fraction)?)?;
        let capture_time = || wording::minutes_and_seconds(Second(span.first).elapsed());
        match &span.reading {
            Reading::Empty => None,
            Reading::Packets { received, sent } => Some((
                capture_time(),
                wording::packets_in_and_out(*received, *sent),
            )),
            Reading::Players(count) => Some((capture_time(), wording::players(*count))),
            Reading::Ping(echoes) => {
                let first = echoes.first()?;
                let since = now.duration_since(first.at).unwrap_or_default();
                let answered = || echoes.iter().filter_map(|echo| echo.delay);
                let delay = match (answered().min(), answered().max()) {
                    (Some(least), Some(most)) => wording::delays(least, most),
                    _ => wording::NO_ANSWER.to_owned(),
                };
                let lost = echoes.iter().filter(|echo| echo.delay.is_none()).count();
                Some((wording::ago(since), wording::with_lost(&delay, lost)))
            }
        }
    }

    fn tone(&self, index: usize, up: f32, tall: f32) -> Option<(f32, Ink)> {
        match &self.spans.get(index)?.reading {
            Reading::Empty => None,
            Reading::Packets { received, sent } => {
                let (reach, share, ink) = if up >= 0.5 {
                    (up - 0.5, *received, Ink::Received)
                } else {
                    (0.5 - up, *sent, Ink::Sent)
                };
                let most = 0.5 * share / self.peak;
                (reach <= most)
                    .then(|| (0.85f32.mul_add((reach / most.max(0.01)).powi(2), 0.15), ink))
            }
            Reading::Players(count) => {
                let height = exact(*count) / self.peak;
                if up <= height {
                    let is_top = height - up < tall;
                    let strength = if is_top {
                        1.0
                    } else {
                        0.45f32.mul_add(up / height, 0.2)
                    };
                    return Some((strength, Ink::Players));
                }
                (1..=GHOSTS.min(index)).find_map(|back| {
                    let Reading::Players(before) =
                        self.spans.get(index.checked_sub(back)?)?.reading
                    else {
                        return None;
                    };
                    (up <= exact(before) / self.peak).then(|| {
                        (
                            0.45 * (1.0 - exact(back) / exact(GHOSTS.saturating_add(1))),
                            Ink::Trail,
                        )
                    })
                })
            }
            Reading::Ping(echoes) => {
                let total = exact(echoes.len().max(1));
                let hits = echoes
                    .iter()
                    .filter_map(|echo| echo.delay)
                    .filter(|delay| (milliseconds(*delay) / self.peak - up).abs() <= tall / 2.0)
                    .count();
                if hits > 0 {
                    return Some((0.5f32.mul_add(exact(hits) / total, 0.5), Ink::Answered));
                }
                echoes
                    .iter()
                    .any(|echo| echo.delay.is_none())
                    .then_some((if up < tall * 2.0 { 1.0 } else { 0.4 }, Ink::Lost))
            }
        }
    }

    fn paint(&self, bounds: Bounds<Pixels>, inks: Inks, window: &mut Window) {
        let columns = whole_dots(f32::from(bounds.size.width));
        let rows = whole_dots(f32::from(bounds.size.height));
        let count = self.spans.len();
        if columns == 0 || rows == 0 || count == 0 {
            return;
        }
        let tall = 1.0 / exact(rows);
        for row in 0..rows {
            let up = 1.0 - (exact(row) + 0.5) / exact(rows);
            let top = exact(row) * tokens::CHART_DOT;
            for column in 0..columns {
                let index = column
                    .saturating_mul(count)
                    .checked_div(columns)
                    .unwrap_or_default();
                let left = exact(column) * tokens::CHART_DOT;
                match self.tone(index, up, tall) {
                    None if row.saturating_add(1) == rows && column % 2 == 0 => {
                        dot(
                            bounds,
                            (left, top + tokens::CHART_DOT - tokens::CHART_HAIRLINE),
                            tokens::CHART_HAIRLINE,
                            inks.strong,
                            window,
                        );
                    }
                    Some((strength, ink)) if self.metric == Metric::Ping => {
                        let color = ink.color(inks).opacity(strength);
                        dot(bounds, (left, top), tokens::CHART_DOT, color, window);
                    }
                    Some((strength, ink)) if threshold(column, row, DITHER_LEVELS) < strength => {
                        dot(
                            bounds,
                            (left, top),
                            tokens::CHART_DOT,
                            ink.color(inks),
                            window,
                        );
                    }
                    Some(_) | None => {}
                }
            }
        }
    }
}

fn spans(last: u64, columns: usize, reading: impl Fn(u64, u64) -> Reading) -> Vec<Span> {
    let per = SESSION_SECONDS.div_ceil(columns.max(1)).max(1);
    let count = SESSION_SECONDS.checked_div(per).unwrap_or_default();
    let width = u64::try_from(per).unwrap_or(u64::MAX);
    let last_key = last.checked_div(width).unwrap_or_default();
    (0..count)
        .map(|place| {
            let back =
                u64::try_from(count.saturating_sub(place).saturating_sub(1)).unwrap_or(u64::MAX);
            match last_key.checked_sub(back) {
                Some(key) => {
                    let first = key.saturating_mul(width);
                    Span {
                        first,
                        reading: reading(first, first.saturating_add(width)),
                    }
                }
                None => Span {
                    first: 0,
                    reading: Reading::Empty,
                },
            }
        })
        .collect()
}

fn mean(packets: &Timeline<Packets>, from: u64, to: u64) -> Reading {
    let seconds: Vec<Packets> = (from..to)
        .filter_map(|second| packets.at(Second(second)))
        .collect();
    if seconds.is_empty() {
        return Reading::Empty;
    }
    let count = exact(seconds.len());
    let sum = |pick: fn(&Packets) -> u32| {
        seconds
            .iter()
            .map(|second| exact_count(pick(second)))
            .sum::<f32>()
            / count
    };
    Reading::Packets {
        received: sum(|second| second.received),
        sent: sum(|second| second.sent),
    }
}

fn whole_dots(length: f32) -> usize {
    let mut count = 0_usize;
    let mut edge = tokens::CHART_DOT;
    while edge <= length {
        count = count.saturating_add(1);
        edge += tokens::CHART_DOT;
    }
    count
}

pub(crate) fn threshold(column: usize, row: usize, levels: u32) -> f32 {
    let (mut across, mut down, mut value) = (column, row, 0_usize);
    for _ in 0..levels {
        let cell = match (down % 2, across % 2) {
            (0, 0) => 0,
            (0, _) => 2,
            (_, 0) => 3,
            _ => 1,
        };
        value = value.saturating_mul(4).saturating_add(cell);
        across /= 2;
        down /= 2;
    }
    (exact(value) + 0.5) / exact(4_usize.pow(levels))
}

fn dot(
    bounds: Bounds<Pixels>,
    (left, top): (f32, f32),
    side: f32,
    color: Hsla,
    window: &mut Window,
) {
    let corner = point(
        px(f32::from(bounds.origin.x) + left),
        px(f32::from(bounds.origin.y) + top),
    );
    window.paint_quad(fill(Bounds::new(corner, size(px(side), px(side))), color));
}

fn milliseconds(delay: Duration) -> f32 {
    delay.as_secs_f32() * MILLISECONDS_PER_SECOND
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a count of dots, seconds or players stays far below the 24 bits a float keeps exactly"
)]
pub(crate) const fn exact(count: usize) -> f32 {
    count as f32
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a packet count past 24 bits only loses precision no pixel shows"
)]
pub(crate) const fn exact_count(count: u32) -> f32 {
    count as f32
}

pub(crate) fn strip(
    sources: &Sources<'_>,
    hover: Option<Hover>,
    areas: &Areas,
    (tokens, inks): (Tokens, Inks),
    context: &Context<'_, Shell>,
) -> Div {
    let cells: Vec<Div> = Metric::VARIANTS
        .iter()
        .map(|metric| cell(*metric, sources, hover, areas, (tokens, inks), context))
        .collect();
    div()
        .flex()
        .flex_none()
        .h(px(tokens::CHARTS_HEIGHT))
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .overflow_hidden()
        .children(cells)
}

fn cell(
    metric: Metric,
    sources: &Sources<'_>,
    hover: Option<Hover>,
    areas: &Areas,
    (tokens, inks): (Tokens, Inks),
    context: &Context<'_, Shell>,
) -> Div {
    let (value, more) = sources.reading(metric).unwrap_or_default();
    let label = wording::chart_label(metric, &value, &more);
    let area = Rc::clone(areas.of(metric));
    let width = area
        .get()
        .map_or(0.0, |bounds| f32::from(bounds.size.width));
    let plot = sources.plot(metric, width);
    let fraction = hover
        .filter(|hovered| hovered.metric == metric)
        .map(|hovered| hovered.fraction);
    let tip = fraction.and_then(|at| {
        let (time, text) = plot.as_ref()?.caption(at, sources.now)?;
        Some(tip(at * width, width, (time, text), (tokens, inks)))
    });
    let tracked = Rc::clone(&area);
    let drawn = plot;
    let chart = div()
        .id(wording::metric(metric))
        .debug_selector(|| wording::metric(metric).to_owned())
        .role(Role::Image)
        .aria_label(label)
        .relative()
        .size_full()
        .child(
            canvas(
                move |bounds, _, _| tracked.set(Some(bounds)),
                move |bounds, (), window, _| {
                    if let Some(shown) = &drawn {
                        shown.paint(bounds, inks, window);
                    }
                },
            )
            .size_full(),
        )
        .children(tip)
        .on_mouse_move(
            context.listener(move |shell, event: &MouseMoveEvent, _, shell_context| {
                if let Some(bounds) = area.get() {
                    let share = (f32::from(event.position.x) - f32::from(bounds.origin.x))
                        / f32::from(bounds.size.width).max(1.0);
                    shell.hover_chart(
                        Some(Hover {
                            metric,
                            fraction: share.clamp(0.0, 0.999),
                        }),
                        shell_context,
                    );
                }
            }),
        )
        .on_hover(
            context.listener(move |shell, is_over: &bool, _, shell_context| {
                if !is_over {
                    shell.leave_chart(metric, shell_context);
                }
            }),
        );
    let missing = sources.missing(metric).map(|sentence| {
        div()
            .debug_selector(|| sentence.to_owned())
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .text_color(tokens.faint)
            .child(sentence)
    });
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .gap(px(tokens::GAP))
        .p(px(tokens::CHART_INSET))
        .when(metric != Metric::Packets, Styled::border_l_1)
        .border_color(tokens.rule)
        .child(
            div()
                .flex()
                .flex_none()
                .items_baseline()
                .gap(px(tokens::GAP))
                .h(px(tokens::CHART_VALUE_LINE_HEIGHT))
                .whitespace_nowrap()
                .child(
                    div()
                        .text_size(px(tokens::CHART_LABEL_SIZE))
                        .text_color(tokens.muted)
                        .child(wording::metric(metric)),
                )
                .child(
                    div()
                        .debug_selector({
                            let shown = value.clone();
                            move || shown
                        })
                        .text_size(px(tokens::CHART_VALUE_SIZE))
                        .line_height(px(tokens::CHART_VALUE_LINE_HEIGHT))
                        .font_weight(FontWeight::MEDIUM)
                        .child(value),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .debug_selector({
                            let shown = more.clone();
                            move || shown
                        })
                        .text_size(px(tokens::CHART_LABEL_SIZE))
                        .text_color(tokens.muted)
                        .child(more),
                ),
        )
        .child(
            div()
                .relative()
                .flex_1()
                .min_h_0()
                .child(chart)
                .children(missing),
        )
}

pub(crate) fn tip(
    at: f32,
    width: f32,
    (time, text): (String, String),
    (tokens, inks): (Tokens, Inks),
) -> AnyElement {
    let left = if at + tokens::CHART_TIP_WIDTH + tokens::CHART_INSET < width {
        at + tokens::GAP
    } else {
        (at - tokens::CHART_TIP_WIDTH - tokens::GAP).max(0.0)
    };
    let line = div()
        .absolute()
        .left(px(at))
        .top_0()
        .w(px(tokens::CHART_HAIRLINE))
        .h_full()
        .bg(tokens.muted);
    let caption = text.clone();
    let card = div()
        .absolute()
        .left(px(left))
        .top_0()
        .w(px(tokens::CHART_TIP_WIDTH))
        .px(px(tokens::GAP))
        .py(px(tokens::FACT_INSET))
        .bg(tokens.background)
        .border_1()
        .border_color(inks.strong)
        .child(
            div()
                .font_family(tokens::MONO)
                .text_size(px(tokens::CHART_TIP_TIME_SIZE))
                .text_color(tokens.muted)
                .child(time),
        )
        .child(
            div()
                .debug_selector(move || caption)
                .font_weight(FontWeight::MEDIUM)
                .child(text),
        );
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .child(line)
        .child(card)
        .into_any_element()
}
