use std::time::SystemTime;

use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Element, Font, Length};
use sniffer_engine::location::Location;
use sniffer_engine::peers::{Peer, Traffic};

use crate::palette;
use crate::peer_table::{autonomous_system, packets, since, size};
use crate::sniffer::Message;

const WIDTH: f32 = 270.0;
const LABEL_WIDTH: f32 = 100.0;
const UNKNOWN: &str = "Unknown";

pub(crate) fn view<'a>(
    peer: &'a Peer,
    location: Option<&'a Location>,
    now: SystemTime,
) -> Element<'a, Message> {
    let country = location.and_then(|location| location.country.as_ref());
    let network = location.and_then(|location| location.network.as_ref());
    container(
        column![
            row![
                text(peer.address.to_string())
                    .size(15)
                    .font(Font::MONOSPACE)
                    .color(palette::ADDRESS),
                space::horizontal(),
                button(text("Close").size(12)).on_press(Message::CloseDetails),
            ]
            .align_y(Alignment::Center),
            section(
                "Connection",
                [
                    ("Sent", traffic(peer.sent)),
                    ("Received", traffic(peer.received)),
                    ("Last packet", since(peer.last_packet, now)),
                ],
            ),
            section(
                "Location",
                [
                    (
                        "Country",
                        country.map_or_else(|| UNKNOWN.to_owned(), |country| country.code.clone()),
                    ),
                    (
                        "Continent",
                        country
                            .and_then(|country| country.continent)
                            .map_or_else(|| UNKNOWN.to_owned(), |continent| continent.to_string()),
                    ),
                ],
            ),
            section(
                "Network",
                [
                    (
                        "ISP",
                        network.map_or_else(|| UNKNOWN.to_owned(), |network| network.name.clone()),
                    ),
                    (
                        "AS number",
                        network.map_or_else(
                            || UNKNOWN.to_owned(),
                            |network| autonomous_system(network.number),
                        ),
                    ),
                ],
            ),
        ]
        .spacing(18),
    )
    .padding(16)
    .width(WIDTH)
    .height(Length::Fill)
    .style(|_| palette::CARD_STYLE)
    .into()
}

fn traffic(traffic: Traffic) -> String {
    format!("{}, {}", size(traffic.bytes), packets(traffic.packets))
}

fn section<'a, const ROWS: usize>(
    title: &'a str,
    rows: [(&'a str, String); ROWS],
) -> Element<'a, Message> {
    column(
        std::iter::once(text(title).size(12).color(palette::DIM).into()).chain(
            rows.into_iter().map(|(label, detail)| {
                row![
                    text(label)
                        .size(13)
                        .color(palette::MUTED)
                        .width(LABEL_WIDTH),
                    text(detail).size(13).color(palette::TEXT),
                ]
                .into()
            }),
        ),
    )
    .spacing(6)
    .into()
}
