use crate::charts::tip;
use crate::charts::{exact, exact_count, threshold};
use crate::peers::Status;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Inks, Tokens};
use crate::wording;
use gpui::{
    Bounds, Context, Div, Hsla, MouseMoveEvent, Path, PathBuilder, Pixels, Role, Window, canvas,
    div, fill, point, prelude::*, px, size,
};
use sniffer_engine::charts::{PEER_SECONDS, Packets, Second, Timeline, Until};
use sniffer_engine::sightings::Sighting;
use sniffer_engine::sniffer::Sniffer;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

#[cfg(test)]
mod tests;

pub(crate) const ROW_SECONDS: usize = 48;
const SMOOTHED_SECONDS: u64 = 3;
const ROW_DITHER_LEVELS: u32 = 2;
const CHART_DITHER_LEVELS: u32 = 3;
const SHADE_REACH: f32 = 0.8;
const FADE_SECONDS: f32 = 900.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Look {
    Moving,
    Quiet,
    Left { since: Duration },
    NoReply,
}

impl Look {
    pub(crate) fn of(sighting: &Sighting, status: Status, now: SystemTime) -> Self {
        match status {
            Status::Unmeasured | Status::Joined => Self::Moving,
            Status::Service => Self::Quiet,
            Status::NoDirectLink => Self::NoReply,
            Status::Left => Self::Left {
                since: sighting
                    .traffic
                    .and_then(|traffic| now.duration_since(traffic.last_packet).ok())
                    .unwrap_or_default(),
            },
        }
    }

    pub(crate) fn until(self, now: Second) -> Until {
        match self {
            Self::Moving | Self::Quiet => Until::Now(now),
            Self::Left { .. } | Self::NoReply => Until::LastPacket,
        }
    }

    pub(crate) fn sets_scale(self) -> bool {
        matches!(self, Self::Moving | Self::Left { .. })
    }

    fn colors(self, tokens: Tokens, inks: Inks) -> Colors {
        let live = match self {
            Self::Moving => inks.received,
            Self::NoReply => tokens.unlinked,
            Self::Quiet | Self::Left { .. } => tokens.faint,
        };
        let end = match self {
            Self::Left { since } => {
                let warmth = 1.0 - (1.0 + since.as_secs_f32()).ln() / (1.0 + FADE_SECONDS).ln();
                Some(inks.departed(warmth))
            }
            Self::Moving | Self::Quiet | Self::NoReply => None,
        };
        let out = if self == Self::Moving {
            inks.sent
        } else {
            live
        };
        Colors {
            live,
            out,
            track: inks.strong,
            end,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Colors {
    live: Hsla,
    out: Hsla,
    track: Hsla,
    end: Option<Hsla>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Point {
    pub(crate) place: usize,
    pub(crate) value: f32,
}

#[derive(Clone, Copy)]
enum Direction {
    Received,
    Sent,
}

impl Direction {
    const fn pick(self, packets: Packets) -> u32 {
        match self {
            Self::Received => packets.received,
            Self::Sent => packets.sent,
        }
    }
}

struct Span<'timeline> {
    timeline: &'timeline Timeline<Packets>,
    end: Second,
    seconds: usize,
}

impl<'timeline> Span<'timeline> {
    fn new(timeline: &'timeline Timeline<Packets>, until: Until, seconds: usize) -> Self {
        let end = match until {
            Until::Now(now) => now.max(timeline.last),
            Until::LastPacket => timeline.last,
        };
        Self {
            timeline,
            end,
            seconds,
        }
    }

    fn second(&self, place: usize) -> Option<Second> {
        let back = u64::try_from(self.seconds.checked_sub(1)?.checked_sub(place)?).ok()?;
        self.end.0.checked_sub(back).map(Second)
    }

    fn count(&self, second: Second) -> Option<Packets> {
        let first = self.timeline.first()?;
        if second < first || second > self.end {
            return None;
        }
        Some(self.timeline.at(second).unwrap_or_default())
    }

    fn trace(&self, direction: Direction) -> Vec<Point> {
        (0..self.seconds)
            .filter_map(|place| {
                let second = self.second(place)?;
                self.count(second)?;
                let counted: Vec<f32> = (0..SMOOTHED_SECONDS)
                    .filter_map(|back| second.0.checked_sub(back))
                    .filter_map(|earlier| self.count(Second(earlier)))
                    .map(|packets| exact_count(direction.pick(packets)))
                    .collect();
                let value = counted.iter().sum::<f32>() / exact(counted.len().max(1));
                Some(Point { place, value })
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Run {
    pub(crate) column: usize,
    pub(crate) row: usize,
    pub(crate) length: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Sparkline {
    look: Look,
    pub(crate) points: Vec<Point>,
    peak: f32,
}

impl Sparkline {
    pub(crate) fn of(look: Look, timeline: &Timeline<Packets>, now: Second, busiest: u32) -> Self {
        let span = Span::new(timeline, look.until(now), ROW_SECONDS);
        let (direction, peak) = match look {
            Look::NoReply => (Direction::Sent, 1.0),
            Look::Moving | Look::Quiet | Look::Left { .. } => {
                (Direction::Received, exact_count(busiest.max(1)))
            }
        };
        Self {
            look,
            points: span.trace(direction),
            peak,
        }
    }

    pub(crate) fn strength(&self, place: usize) -> Option<f32> {
        self.points
            .iter()
            .find(|point| point.place == place)
            .map(|point| (point.value / self.peak).min(1.0))
    }

    pub(crate) fn paint(
        &self,
        bounds: Bounds<Pixels>,
        (tokens, inks): (Tokens, Inks),
        window: &mut Window,
    ) {
        let colors = self.look.colors(tokens, inks);
        let wide = f32::from(bounds.size.width) - tokens::SPARKLINE_END;
        let floor = tokens::SPARKLINE_HEIGHT - tokens::CHART_DOT;
        track(bounds, wide, floor, colors.track, window);
        let step = wide / exact(ROW_SECONDS.saturating_sub(1).max(1));
        let spots: Vec<(f32, f32)> = self
            .points
            .iter()
            .map(|point| {
                let share = (point.value / self.peak).min(1.0);
                (
                    exact(point.place) * step,
                    share.mul_add(-(floor - tokens::CHART_HAIRLINE), floor),
                )
            })
            .collect();
        if self.look == Look::NoReply {
            for (spot, point) in spots.iter().zip(&self.points) {
                if point.value > 0.0 {
                    quad(
                        bounds,
                        (spot.0, floor - tokens::SPARKLINE_TICK),
                        (tokens::CHART_HAIRLINE, tokens::SPARKLINE_TICK),
                        colors.live,
                        window,
                    );
                }
            }
            return;
        }
        let line = wave(
            bounds,
            &spots,
            floor,
            (ROW_DITHER_LEVELS, colors.live),
            window,
        );
        if let Some(end) = colors.end {
            quad(
                bounds,
                (wide, tokens::CHART_HAIRLINE),
                (tokens::CHART_DOT, floor),
                end,
                window,
            );
        }
        paint_lines([line], window);
    }

    pub(crate) fn paint_strip(
        &self,
        bounds: Bounds<Pixels>,
        (tokens, inks): (Tokens, Inks),
        window: &mut Window,
    ) {
        let colors = self.look.colors(tokens, inks);
        let count =
            whole((f32::from(bounds.size.width) - tokens::SPARKLINE_END) / tokens::STRIP_STEP)
                .min(ROW_SECONDS);
        let skipped = ROW_SECONDS.saturating_sub(count);
        for slot in 0..count {
            let strength = self.strength(skipped.saturating_add(slot));
            let color = strength.map_or(colors.track, |share| {
                colors.live.opacity(0.7f32.mul_add(share, 0.3))
            });
            let tall = if strength.is_some_and(|share| share > 0.0) {
                tokens::STRIP_HEIGHT
            } else {
                tokens::CHART_HAIRLINE
            };
            quad(
                bounds,
                (
                    exact(slot) * tokens::STRIP_STEP,
                    tokens::STRIP_HEIGHT - tall,
                ),
                (tokens::CHART_DOT, tall),
                color,
                window,
            );
        }
        if let Some(end) = colors.end {
            quad(
                bounds,
                (exact(count) * tokens::STRIP_STEP, 0.0),
                (tokens::CHART_DOT, tokens::STRIP_HEIGHT),
                end,
                window,
            );
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PeerChart {
    look: Look,
    seconds: Vec<Option<Packets>>,
    received: Vec<Point>,
    sent: Vec<Point>,
    end: Second,
    peak: f32,
}

impl PeerChart {
    pub(crate) fn of(look: Look, timeline: &Timeline<Packets>, now: Second) -> Option<Self> {
        timeline.first()?;
        let span = Span::new(timeline, look.until(now), PEER_SECONDS);
        let seconds: Vec<Option<Packets>> = (0..PEER_SECONDS)
            .map(|place| {
                let second = span.second(place)?;
                span.count(second)
            })
            .collect();
        let peak = seconds
            .iter()
            .flatten()
            .flat_map(|packets| [packets.received, packets.sent])
            .max()
            .unwrap_or_default()
            .max(1);
        Some(Self {
            look,
            received: span.trace(Direction::Received),
            sent: span.trace(Direction::Sent),
            seconds,
            end: span.end,
            peak: exact_count(peak),
        })
    }

    pub(crate) fn caption(&self, fraction: f32, width: f32) -> Option<(String, String)> {
        let plotted = width - tokens::SPARKLINE_END;
        if plotted <= 0.0 {
            return None;
        }
        let last = PEER_SECONDS.saturating_sub(1);
        let place = whole_rounded(fraction * width / plotted * exact(last)).min(last);
        let packets = (*self.seconds.get(place)?)?;
        let back = u64::try_from(last.saturating_sub(place)).ok()?;
        let second = Second(self.end.0.checked_sub(back)?);
        Some((
            wording::minutes_and_seconds(second.elapsed()),
            wording::packets_in_and_out(exact_count(packets.received), exact_count(packets.sent)),
        ))
    }

    pub(crate) fn paint(
        &self,
        bounds: Bounds<Pixels>,
        (tokens, inks): (Tokens, Inks),
        window: &mut Window,
    ) {
        let colors = self.look.colors(tokens, inks);
        let wide = f32::from(bounds.size.width) - tokens::SPARKLINE_END;
        let tall = f32::from(bounds.size.height);
        let middle = (tall / 2.0 / tokens::CHART_DOT).round() * tokens::CHART_DOT;
        let reach = middle.min(tall - middle) - tokens::CHART_DOT;
        track(bounds, wide, middle, colors.track, window);
        let step = wide / exact(PEER_SECONDS.saturating_sub(1).max(1));
        let place = |points: &[Point], sign: f32| -> Vec<(f32, f32)> {
            points
                .iter()
                .map(|point| {
                    (
                        exact(point.place) * step,
                        (sign * point.value / self.peak).mul_add(reach, middle),
                    )
                })
                .collect()
        };
        let down = place(&self.sent, 1.0);
        if self.look == Look::NoReply {
            for (spot, point) in down.iter().zip(&self.sent) {
                if point.value > 0.0 {
                    quad(
                        bounds,
                        (spot.0, middle + tokens::CHART_DOT),
                        (tokens::CHART_HAIRLINE, tokens::PEER_CHART_TICK),
                        colors.live,
                        window,
                    );
                }
            }
            return;
        }
        let up = place(&self.received, -1.0);
        let lines = [
            wave(
                bounds,
                &up,
                middle,
                (CHART_DITHER_LEVELS, colors.live),
                window,
            ),
            wave(
                bounds,
                &down,
                middle,
                (CHART_DITHER_LEVELS, colors.out),
                window,
            ),
        ];
        if let Some(end) = colors.end {
            quad(bounds, (wide, 0.0), (tokens::CHART_DOT, tall), end, window);
        }
        paint_lines(lines, window);
    }
}

pub(crate) struct Chart {
    pub(crate) drawn: PeerChart,
    pub(crate) area: Area,
    pub(crate) hover: Option<f32>,
    pub(crate) label: String,
}

pub(crate) fn stay_started(sighting: &Sighting) -> Second {
    sighting
        .session
        .map_or_else(Second::default, |session| session.stay_started)
}

pub(crate) fn stay_seconds(sniffer: &Sniffer, sighting: &Sighting) -> Option<Timeline<Packets>> {
    let seconds = sniffer.peer_seconds(sighting.address)?;
    Some(seconds.since(stay_started(sighting)))
}

pub(crate) fn peer_chart(
    chart: Chart,
    (tokens, inks): (Tokens, Inks),
    context: &Context<'_, Shell>,
) -> Div {
    let Chart {
        drawn,
        area,
        hover,
        label,
    } = chart;
    let width = area
        .get()
        .map_or(0.0, |bounds| f32::from(bounds.size.width));
    let tip = hover.and_then(|fraction| {
        let caption = drawn.caption(fraction, width)?;
        Some(tip(fraction * width, width, caption, (tokens, inks)))
    });
    let tracked = Rc::clone(&area);
    let plot = div()
        .id("peer-chart")
        .debug_selector(|| "peer chart".to_owned())
        .role(Role::Image)
        .aria_label(label)
        .relative()
        .size_full()
        .child(
            canvas(
                move |bounds, _, _| tracked.set(Some(bounds)),
                move |bounds, (), window, _| {
                    window.paint_layer(|layer| drawn.paint(bounds, (tokens, inks), layer));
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
                    shell.hover_peer_chart(Some(share.clamp(0.0, 0.999)), shell_context);
                }
            }),
        )
        .on_hover(
            context.listener(move |shell, is_over: &bool, _, shell_context| {
                if !is_over {
                    shell.hover_peer_chart(None, shell_context);
                }
            }),
        );
    div()
        .flex_none()
        .h(px(tokens::PEER_CHART_HEIGHT))
        .px(px(tokens::HEADER_INSET))
        .pb(px(tokens::GAP))
        .child(plot)
}

fn track(bounds: Bounds<Pixels>, wide: f32, at: f32, color: Hsla, window: &mut Window) {
    for dot in 0..whole(wide / tokens::SPARKLINE_TRACK_STEP) {
        quad(
            bounds,
            (exact(dot) * tokens::SPARKLINE_TRACK_STEP, at),
            (tokens::CHART_HAIRLINE, tokens::CHART_HAIRLINE),
            color,
            window,
        );
    }
}

fn wave(
    bounds: Bounds<Pixels>,
    spots: &[(f32, f32)],
    base: f32,
    (levels, color): (u32, Hsla),
    window: &mut Window,
) -> Option<(Path, Hsla)> {
    let (&first, &last) = (spots.first()?, spots.last()?);
    let shade = color.opacity(tokens::SPARKLINE_SHADE);
    for run in shading(spots, base, levels) {
        quad(
            bounds,
            (
                exact(run.column) * tokens::CHART_DOT,
                exact(run.row) * tokens::CHART_DOT,
            ),
            (exact(run.length) * tokens::CHART_DOT, tokens::CHART_DOT),
            shade,
            window,
        );
    }
    let at = |spot: (f32, f32)| {
        point(
            px(f32::from(bounds.origin.x) + spot.0),
            px(f32::from(bounds.origin.y) + spot.1),
        )
    };
    let mut line = PathBuilder::stroke(px(tokens::SPARKLINE_STROKE));
    line.move_to(at(first));
    for &spot in spots.iter().skip(1) {
        line.line_to(at(spot));
    }
    let half = (tokens::SPARKLINE_SPOT / 2.0).floor();
    quad(
        bounds,
        (last.0 - half, last.1 - tokens::SPARKLINE_SPOT / 2.0),
        (tokens::SPARKLINE_SPOT, tokens::SPARKLINE_SPOT),
        color,
        window,
    );
    line.build().ok().map(|path| (path, color))
}

fn paint_lines(lines: impl IntoIterator<Item = Option<(Path, Hsla)>>, window: &mut Window) {
    for (path, color) in lines.into_iter().flatten() {
        window.paint_path(path, color);
    }
}

pub(crate) fn shading(spots: &[(f32, f32)], base: f32, levels: u32) -> Vec<Run> {
    let edges: Vec<(usize, f32)> = spots
        .windows(2)
        .filter_map(|pair| Some((*pair.first()?, *pair.get(1)?)))
        .flat_map(|(left, right)| {
            let across = (right.0 - left.0).max(f32::EPSILON);
            (whole_up(left.0 / tokens::CHART_DOT)..whole_up(right.0 / tokens::CHART_DOT)).map(
                move |column| {
                    let x = exact(column) * tokens::CHART_DOT;
                    (
                        column,
                        (right.1 - left.1).mul_add((x - left.0) / across, left.1),
                    )
                },
            )
        })
        .collect();
    let top = edges
        .iter()
        .map(|&(_, edge)| whole_up(edge.min(base) / tokens::CHART_DOT))
        .min()
        .unwrap_or_default();
    let bottom = edges
        .iter()
        .map(|&(_, edge)| whole(edge.max(base) / tokens::CHART_DOT))
        .max()
        .unwrap_or_default();
    let mut runs: Vec<Run> = Vec::new();
    for row in top..bottom {
        let y = exact(row) * tokens::CHART_DOT;
        for &(column, edge) in &edges {
            let rows = whole_up(edge.min(base) / tokens::CHART_DOT)
                ..whole(edge.max(base) / tokens::CHART_DOT);
            let depth = (y - edge).abs() / (base - edge).abs().max(1.0);
            if !rows.contains(&row) || threshold(column, row, levels) >= SHADE_REACH * (1.0 - depth)
            {
                continue;
            }
            match runs.last_mut() {
                Some(run) if run.row == row && run.column.saturating_add(run.length) == column => {
                    run.length = run.length.saturating_add(1);
                }
                Some(_) | None => runs.push(Run {
                    column,
                    row,
                    length: 1,
                }),
            }
        }
    }
    runs
}

fn quad(
    bounds: Bounds<Pixels>,
    (left, top): (f32, f32),
    (wide, tall): (f32, f32),
    color: Hsla,
    window: &mut Window,
) {
    let corner = point(
        px(f32::from(bounds.origin.x) + left),
        px(f32::from(bounds.origin.y) + top),
    );
    window.paint_quad(fill(Bounds::new(corner, size(px(wide), px(tall))), color));
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a position on a chart is a small, finite, non-negative number of dots"
)]
fn whole(length: f32) -> usize {
    length.max(0.0) as usize
}

fn whole_up(length: f32) -> usize {
    whole(length.ceil())
}

fn whole_rounded(length: f32) -> usize {
    whole(length.round())
}
