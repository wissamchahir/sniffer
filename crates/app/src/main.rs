#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(any(windows, test))]
mod dashboard;
#[cfg(any(windows, test))]
mod npcap_screen;
#[cfg(any(windows, test))]
mod palette;
#[cfg(any(windows, test))]
mod peer_details;
#[cfg(any(windows, test))]
mod peer_table;
#[cfg(any(windows, test))]
mod sniffer;
#[cfg(any(windows, test))]
mod system;

#[cfg(windows)]
fn main() -> iced::Result {
    let system = system::System {
        detect_npcap: sniffer_engine::npcap::detect,
        list_adapters: sniffer_engine::adapter::list,
        internet_address: sniffer_engine::adapter::internet_address,
        clock: std::time::SystemTime::now,
        seconds: system::seconds,
        address_changes: system::windows::address_changes,
        capture: system::windows::capture,
        locate: sniffer_engine::location::locate,
        open_npcap_download: system::windows::open_npcap_download,
    };
    iced::application(
        move || sniffer::Sniffer::new(system),
        sniffer::Sniffer::update,
        sniffer::Sniffer::view,
    )
    .title("Sniffer")
    .theme(iced::Theme::Dark)
    .window_size(iced::Size::new(1280.0, 760.0))
    .subscription(sniffer::Sniffer::subscription)
    .default_font(iced::Font::with_name("Segoe UI"))
    .run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Sniffer runs on Windows 11.");
    std::process::ExitCode::FAILURE
}
