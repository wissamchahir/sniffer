use iced::widget::{button, center, column, row, text};
use iced::{Element, Length};
use sniffer_engine::npcap::{NpcapProblem, NpcapVersion};

use crate::sniffer::Message;

const TITLE_SIZE: u32 = 28;
const SPACING: u32 = 16;
const WIDTH: u32 = 560;

pub(crate) fn view(problem: NpcapProblem) -> Element<'static, Message> {
    let (title, explanation) = match problem {
        NpcapProblem::Missing => (
            "Sniffer needs Npcap".to_owned(),
            "Npcap lets Sniffer see the traffic that passes through this PC. \
             Its license doesn't let Sniffer install it for you, \
             so install it from npcap.com, then check again."
                .to_owned(),
        ),
        NpcapProblem::Outdated(version) => (
            format!("Npcap {version} is too old"),
            format!(
                "Sniffer needs Npcap {} or newer. \
                 Install the newest Npcap from npcap.com over this one, then check again.",
                NpcapVersion::MINIMUM
            ),
        ),
        NpcapProblem::Broken => (
            "Npcap isn't working".to_owned(),
            "Npcap is installed, but Sniffer can't load it. \
             Repair it with FixInstall.bat in Npcap's folder, \
             or reinstall it from npcap.com, then check again."
                .to_owned(),
        ),
    };
    center(
        column![
            text(title).size(TITLE_SIZE),
            text(explanation),
            row![
                button("Download Npcap").on_press(Message::DownloadNpcap),
                button("Check again")
                    .on_press(Message::CheckNpcap)
                    .style(button::secondary),
            ]
            .spacing(SPACING),
        ]
        .spacing(SPACING)
        .max_width(WIDTH),
    )
    .width(Length::Fill)
    .into()
}
