use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::SystemTime;

use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Alignment, Element, Font, Length};
use sniffer_engine::location::{Country, Location, Network};
use sniffer_engine::peers::{Peer, Peers, Traffic};

use crate::palette;
use crate::sniffer::Message;

const ROW_SPACING: u32 = 14;
const COUNTRY_WIDTH: f32 = 60.0;
const ADDRESS_WIDTH: f32 = 130.0;
const TRAFFIC_WIDTH: f32 = 100.0;
const LAST_PACKET_WIDTH: f32 = 90.0;
const HEADER_SIZE: u32 = 11;
const CELL_SIZE: u32 = 13;
const DETAIL_SIZE: u32 = 11;

pub(crate) fn view<'a>(
    peers: &'a Peers,
    locations: &'a HashMap<Ipv4Addr, Location>,
    now: SystemTime,
    empty: &'a str,
) -> Element<'a, Message> {
    let header = container(
        row![
            header_cell("COUNTRY", Length::Fixed(COUNTRY_WIDTH)),
            header_cell("ADDRESS", Length::Fixed(ADDRESS_WIDTH)),
            header_cell("NETWORK", Length::Fill),
            header_cell("SENT", Length::Fixed(TRAFFIC_WIDTH)),
            header_cell("RECEIVED", Length::Fixed(TRAFFIC_WIDTH)),
            header_cell("LAST PACKET", Length::Fixed(LAST_PACKET_WIDTH)),
        ]
        .spacing(ROW_SPACING),
    )
    .padding([13, 16])
    .width(Length::Fill);
    let body: Element<'a, Message> = if peers.is_empty() {
        container(text(empty).size(CELL_SIZE).color(palette::MUTED))
            .padding(24)
            .center_x(Length::Fill)
            .into()
    } else {
        column(
            peers
                .iter()
                .zip(
                    [&palette::ROW_STYLE, &palette::ALTERNATE_ROW_STYLE]
                        .into_iter()
                        .cycle(),
                )
                .map(|(peer, style)| peer_row(peer, locations.get(&peer.address), now, style)),
        )
        .into()
    };
    container(column![
        header,
        container(space::horizontal().height(1)).style(|_| palette::STRONG_LINE_STYLE),
        scrollable(body).height(Length::Fill),
    ])
    .height(Length::Fill)
    .style(|_| palette::TABLE_STYLE)
    .into()
}

fn header_cell(label: &str, width: Length) -> Element<'_, Message> {
    text(label)
        .size(HEADER_SIZE)
        .color(palette::DIM)
        .width(width)
        .into()
}

fn peer_row<'a>(
    peer: &'a Peer,
    location: Option<&'a Location>,
    now: SystemTime,
    style: &'static button::Style,
) -> Element<'a, Message> {
    button(
        row![
            country_cell(location.and_then(|location| location.country.as_ref())),
            text(peer.address.to_string())
                .size(CELL_SIZE)
                .font(Font::MONOSPACE)
                .color(palette::ADDRESS)
                .width(ADDRESS_WIDTH),
            network_cell(location.and_then(|location| location.network.as_ref())),
            traffic(peer.sent),
            traffic(peer.received),
            text(since(peer.last_packet, now))
                .size(CELL_SIZE)
                .color(palette::MUTED)
                .width(LAST_PACKET_WIDTH),
        ]
        .spacing(ROW_SPACING)
        .align_y(Alignment::Center),
    )
    .on_press(Message::Select(peer.address))
    .padding([10, 16])
    .width(Length::Fill)
    .style(move |_, _| *style)
    .into()
}

fn country_cell(country: Option<&Country>) -> Element<'_, Message> {
    let code: Element<'_, Message> = match country {
        Some(country) => container(text(&country.code).size(12).color(palette::COUNTRY_CODE))
            .padding([3, 8])
            .style(|_| palette::COUNTRY_STYLE)
            .into(),
        None => text("Unknown").size(12).color(palette::DIM).into(),
    };
    container(code).width(COUNTRY_WIDTH).into()
}

fn network_cell(network: Option<&Network>) -> Element<'_, Message> {
    match network {
        Some(network) => column![
            text(&network.name).size(CELL_SIZE).color(palette::MUTED),
            text(autonomous_system(network.number))
                .size(DETAIL_SIZE)
                .color(palette::DIM),
        ]
        .width(Length::Fill)
        .into(),
        None => text("Unknown")
            .size(CELL_SIZE)
            .color(palette::DIM)
            .width(Length::Fill)
            .into(),
    }
}

fn traffic(traffic: Traffic) -> Element<'static, Message> {
    column![
        text(size(traffic.bytes))
            .size(CELL_SIZE)
            .color(palette::TEXT),
        text(packets(traffic.packets))
            .size(DETAIL_SIZE)
            .color(palette::DIM),
    ]
    .width(TRAFFIC_WIDTH)
    .into()
}

#[must_use]
pub(crate) fn autonomous_system(number: u32) -> String {
    format!("AS{number}")
}

#[must_use]
pub(crate) fn size(bytes: u64) -> String {
    match bytes {
        0..1_000 => format!("{bytes} B"),
        1_000..1_000_000 => tenths(bytes, 1_000, "kB"),
        1_000_000..1_000_000_000 => tenths(bytes, 1_000_000, "MB"),
        _ => tenths(bytes, 1_000_000_000, "GB"),
    }
}

fn tenths(bytes: u64, unit: u64, name: &str) -> String {
    let tenths = bytes / (unit / 10);
    format!("{}.{} {name}", tenths / 10, tenths % 10)
}

#[must_use]
pub(crate) fn packets(count: u64) -> String {
    if count == 1 {
        "1 packet".to_owned()
    } else {
        format!("{count} packets")
    }
}

#[must_use]
pub(crate) fn since(last_packet: SystemTime, now: SystemTime) -> String {
    let seconds = now
        .duration_since(last_packet)
        .map_or(0, |elapsed| elapsed.as_secs());
    match seconds {
        0 => "now".to_owned(),
        1..60 => format!("{seconds} s ago"),
        60..3_600 => format!("{} min ago", seconds / 60),
        _ => format!("{} h ago", seconds / 3_600),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::{packets, since, size};

    #[test]
    fn writes_sizes_in_bytes_kilobytes_megabytes_and_gigabytes() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(999), "999 B");
        assert_eq!(size(1_000), "1.0 kB");
        assert_eq!(size(11_437), "11.4 kB");
        assert_eq!(size(999_999), "999.9 kB");
        assert_eq!(size(1_000_000), "1.0 MB");
        assert_eq!(size(26_583_120), "26.5 MB");
        assert_eq!(size(1_000_000_000), "1.0 GB");
        assert_eq!(size(4_512_000_000), "4.5 GB");
    }

    #[test]
    fn writes_one_packet_in_the_singular() {
        assert_eq!(packets(0), "0 packets");
        assert_eq!(packets(1), "1 packet");
        assert_eq!(packets(17), "17 packets");
    }

    #[test]
    fn writes_how_long_ago_the_last_packet_arrived() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_999_600);
        let ago = |seconds| since(now - Duration::from_secs(seconds), now);
        assert_eq!(ago(0), "now");
        assert_eq!(since(now + Duration::from_secs(2), now), "now");
        assert_eq!(ago(1), "1 s ago");
        assert_eq!(ago(59), "59 s ago");
        assert_eq!(ago(60), "1 min ago");
        assert_eq!(ago(125), "2 min ago");
        assert_eq!(ago(3_599), "59 min ago");
        assert_eq!(ago(3_600), "1 h ago");
        assert_eq!(ago(7_300), "2 h ago");
    }
}
