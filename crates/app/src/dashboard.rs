use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Color, Element, Length};
use sniffer_engine::adapter::Origin;
use sniffer_engine::npcap::{CaptureAccess, Npcap};

use crate::palette;
use crate::peer_details;
use crate::peer_table;
use crate::sniffer::{Capture, Message, Session, Source};

const SIDEBAR_WIDTH: f32 = 230.0;
const TOP_BAR_HEIGHT: f32 = 60.0;

pub(crate) fn view(session: &Session) -> Element<'_, Message> {
    row![sidebar(&session.source, session.npcap), main(session)].into()
}

fn sidebar(source: &Source, npcap: Npcap) -> Element<'_, Message> {
    let brand = row![
        container(text("S").size(14).color(Color::WHITE))
            .padding([4, 9])
            .style(|_| palette::BRAND_STYLE),
        text("Sniffer").size(16).color(palette::TEXT),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    let session = container(text("Session").size(14).color(palette::ACCENT_LIGHT))
        .padding([9, 10])
        .width(Length::Fill)
        .style(|_| palette::CURRENT_PAGE_STYLE);
    let adapter: Element<'_, Message> = match source {
        Source::Found(adapter) => column![
            text(adapter.origin.to_string())
                .size(12)
                .color(palette::TEXT),
            text(&adapter.description).size(11).color(palette::MUTED),
            text(adapter.network.to_string())
                .size(11)
                .color(palette::DIM),
        ]
        .spacing(2)
        .into(),
        Source::Absent | Source::Unlisted(_) => {
            text("No adapter").size(12).color(palette::MUTED).into()
        }
    };
    container(
        column![
            brand,
            session,
            space::vertical(),
            container(adapter)
                .padding([10, 11])
                .width(Length::Fill)
                .style(|_| palette::CARD_STYLE),
            text(format!("Npcap {}", npcap.version))
                .size(11)
                .color(palette::DIM),
        ]
        .spacing(16)
        .padding(12),
    )
    .width(SIDEBAR_WIDTH)
    .height(Length::Fill)
    .style(|_| palette::SIDEBAR_STYLE)
    .into()
}

fn main(session: &Session) -> Element<'_, Message> {
    let empty = match session.capture {
        Capture::Stopped => "Press Start, then join a session.",
        Capture::Running | Capture::Paused(_) => "Waiting for traffic.",
    };
    container(
        column![
            top_bar(session),
            container(space::horizontal().height(1)).style(|_| palette::LINE_STYLE),
            column(
                notices(session)
                    .into_iter()
                    .map(|notice| { text(notice).size(12).color(palette::MUTED).into() })
            )
            .spacing(4)
            .padding([12, 20]),
            container(
                text(peer_count(session.peers.count()))
                    .size(14)
                    .color(palette::TEXT)
            )
            .padding([0, 20]),
            container(
                row![peer_table::view(
                    &session.peers,
                    &session.locations,
                    session.now,
                    empty
                )]
                .push(
                    session
                        .selected
                        .and_then(|address| session.peers.get(address))
                        .map(|peer| peer_details::view(
                            peer,
                            session.locations.get(&peer.address),
                            session.now
                        ))
                )
                .spacing(16)
            )
            .padding(20),
        ]
        .spacing(4),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(|_| palette::BACKGROUND_STYLE)
    .into()
}

fn top_bar(session: &Session) -> Element<'_, Message> {
    let (chip, chip_style) = match session.capture {
        Capture::Stopped => ("STOPPED", palette::STOPPED_STYLE),
        Capture::Running => ("CAPTURING", palette::CAPTURING_STYLE),
        Capture::Paused(_) => ("PAUSED", palette::PAUSED_STYLE),
    };
    let control = match session.capture {
        Capture::Stopped => button(text("Start").size(13))
            .on_press_maybe(session.source.target().map(|_| Message::Start)),
        Capture::Running | Capture::Paused(_) => {
            button(text("Stop").size(13)).on_press(Message::Stop)
        }
    };
    container(
        row![
            text("Session").size(17).color(palette::TEXT),
            container(text(chip).size(11).color(palette::ON_CHIP))
                .padding([4, 9])
                .style(move |_| chip_style),
            text(session.status()).size(12).color(palette::MUTED),
            space::horizontal(),
            control.padding([8, 16]),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([0, 20])
    .center_y(TOP_BAR_HEIGHT)
    .width(Length::Fill)
    .into()
}

fn notices(session: &Session) -> Vec<String> {
    let mut notices = Vec::new();
    match &session.source {
        Source::Found(adapter) if adapter.origin == Origin::ThisPc => notices.push(
            "No console adapter, so Sniffer captures this PC's own traffic. \
             Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console."
                .to_owned(),
        ),
        Source::Found(_) => {}
        Source::Absent => notices.push(
            "No console adapter and no internet connection. \
             Turn on Mobile Hotspot or Internet Connection Sharing in Windows."
                .to_owned(),
        ),
        Source::Unlisted(error) => {
            notices.push(format!(
                "Sniffer couldn't list the network adapters: {error}"
            ));
        }
    }
    if session.npcap.access == CaptureAccess::Administrators {
        notices
            .push("Npcap asks for administrator approval each time a capture starts.".to_owned());
    }
    notices
}

fn peer_count(count: usize) -> String {
    if count == 1 {
        "1 peer".to_owned()
    } else {
        format!("{count} peers")
    }
}
