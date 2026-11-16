use std::io::Write;
use std::net::IpAddr;

use sniffer_engine::adapter::CaptureAdapter;
use sniffer_engine::capturing::{Snapshot, Source};
use sniffer_engine::devices::{Neighbour, Neighbourhood};
use sniffer_engine::sniffer::Need;
use sniffer_engine::text::HardwareAddress;

use crate::command::{
    CommandFailure, Host, Subcommand, adapter_choice, chosen_adapter, chosen_format, options,
    print, with_engine,
};
use crate::json::Json;
use crate::wording::{self, UNKNOWN};
use crate::{display, table, waiting};

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "devices",
    text: wording::DEVICES_COMMAND,
    run: devices,
}];

fn report_json(devices: Json, problems: Json, snapshot: &Snapshot) -> Json {
    Json::Object(vec![
        ("devices", devices),
        ("problems", problems),
        (
            "capture",
            display::capture_json(snapshot, snapshot.peer_count),
        ),
    ])
}

fn devices(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let options = options(&remaining_arguments, wording::DEVICES_COMMAND.options)?;
    let asked = adapter_choice(&options);
    with_engine(host, |sniffer| {
        let choice = chosen_adapter(sniffer, asked);
        waiting::ready(sniffer, host, &[Need::Settled(Some(choice)), Need::Lists])?;
        let snapshot = sniffer.capture();
        let Some(adapter) = shown_adapter(&snapshot) else {
            print(
                output,
                format,
                || display::capture(&snapshot, snapshot.peer_count),
                || report_json(Json::List(Vec::new()), Json::List(Vec::new()), &snapshot),
            )?;
            return Err(CommandFailure::Reported);
        };
        let neighbourhood = sniffer.neighbours(&adapter);
        print(
            output,
            format,
            || render(&neighbourhood),
            || {
                report_json(
                    Json::list(&neighbourhood.neighbours, neighbour_json),
                    Json::list(&neighbourhood.problems, |problem| {
                        Json::text(wording::neighbour_problem(problem))
                    }),
                    &snapshot,
                )
            },
        )
    })
}

fn neighbour_json(neighbour: &Neighbour) -> Json {
    let maker = neighbour.maker.as_ref();
    Json::Object(vec![
        (
            "hardware",
            Json::text(HardwareAddress(neighbour.hardware).to_string()),
        ),
        (
            "addresses",
            Json::list(&neighbour.addresses, |&address| Json::address(address)),
        ),
        (
            "maker",
            Json::optional(maker, |present_maker| Json::text(&present_maker.value)),
        ),
        (
            "maker_source",
            Json::optional(maker, |present_maker| {
                Json::text(present_maker.source.origin.to_string())
            }),
        ),
        (
            "maker_source_date",
            Json::optional(maker, |present_maker| {
                Json::Time(present_maker.source.as_of)
            }),
        ),
        (
            "is_neighbour_table",
            Json::Flag(neighbour.seen_by.is_neighbour_table),
        ),
        (
            "is_mobile_hotspot",
            Json::Flag(neighbour.seen_by.is_mobile_hotspot),
        ),
        ("is_captured", Json::Flag(neighbour.seen_by.is_captured)),
    ])
}

fn shown_adapter(snapshot: &Snapshot) -> Option<CaptureAdapter> {
    match &snapshot.source {
        Source::Found(adapter) => Some(adapter.clone()),
        Source::Unchecked | Source::Absent(_) | Source::Unlisted(_) => None,
    }
}

fn render(neighbourhood: &Neighbourhood) -> String {
    let mut lines = table::headed(
        &wording::DEVICE_HEADINGS,
        neighbourhood.neighbours.iter().map(row),
    );
    lines.extend(
        neighbourhood
            .problems
            .iter()
            .map(wording::neighbour_problem),
    );
    table::text(&lines)
}

fn row(neighbour: &Neighbour) -> Vec<String> {
    vec![
        HardwareAddress(neighbour.hardware).to_string(),
        addresses(&neighbour.addresses),
        neighbour.maker.as_ref().map_or_else(
            || UNKNOWN.to_owned(),
            |maker| {
                format!(
                    "{}, {}",
                    wording::shown(&maker.value),
                    wording::source(maker.source)
                )
            },
        ),
        wording::seen_by(neighbour.seen_by),
    ]
}

fn addresses(addresses: &[IpAddr]) -> String {
    if addresses.is_empty() {
        return UNKNOWN.to_owned();
    }
    addresses
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use sniffer_engine::adapter::{Adapter, CaptureAdapter};
    use sniffer_engine::devices::{
        Hotspot, NeighbourRow, NeighbourState, Neighbours, Reading, merge,
    };
    use sniffer_engine::lock::Recovered as _;
    use sniffer_engine::message::Message;
    use sniffer_engine::sniffer::Parts;

    use super::render;
    use crate::command::tests::reference;
    use crate::recording;
    use crate::test_support::{self, Opening, Scratch, TestCapture, WI_FI_ID, hotspot, wi_fi};
    use crate::test_support::{Outcome, run_creating};

    #[derive(Clone, Debug)]
    struct Naming {
        reading: Reading,
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl Naming {
        fn new(reading: Reading) -> Self {
            Self {
                reading,
                seen: Arc::default(),
            }
        }

        fn names(&self) -> Vec<String> {
            self.seen.lock().recovered().clone()
        }
    }

    impl Neighbours for Naming {
        fn read(&self, adapter: &CaptureAdapter) -> Reading {
            self.seen.lock().recovered().push(adapter.name.clone());
            self.reading.clone()
        }
    }

    const SONY: [u8; 6] = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];

    fn row(address: &str, hardware: [u8; 6]) -> NeighbourRow {
        NeighbourRow {
            hardware,
            addresses: vec![address.parse().expect("an address")],
            state: NeighbourState::Usable,
        }
    }

    fn with_adapters(
        adapters: Vec<Adapter>,
        root: Scratch,
        naming: Naming,
    ) -> impl Fn() -> Parts + Send + 'static {
        move || {
            test_support::stepped()
                .capturing(TestCapture::with(adapters.clone(), Opening::Panics))
                .keeping(&root)
                .watching(test_support::served_network())
                .naming(naming.clone())
                .parts()
        }
    }

    fn parts(root: Scratch, naming: Naming) -> impl Fn() -> Parts + Send + 'static {
        with_adapters(vec![wi_fi()], root, naming)
    }

    fn reading() -> Reading {
        Reading {
            neighbour_table: Ok(vec![row("192.168.137.23", SONY)]),
            hotspot: Hotspot::Clients(vec![row("192.168.137.23", SONY)]),
            own_hardware: Vec::new(),
        }
    }

    fn devices(arguments: &[&str], parts: impl Fn() -> Parts + Send + 'static) -> Outcome {
        let full_arguments: Vec<&str> = ["devices"].iter().chain(arguments).copied().collect();
        run_creating(&full_arguments, parts, "", recording::create)
    }

    #[test]
    fn prints_each_device_with_its_maker_and_sources() {
        let root = Scratch::new();
        let prepared = run_creating(
            &["lists"],
            parts(root.clone(), Naming::new(reading())),
            "",
            recording::create,
        );
        assert_eq!(prepared.code, 0, "{}", prepared.errors);
        let outcome = devices(&[], parts(root, Naming::new(reading())));
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            outcome.output.starts_with("Hardware address   Address"),
            "{}",
            outcome.output
        );
        assert!(
            outcome
                .output
                .contains("28:6F:B9:01:02:03  192.168.137.23  Nokia Shanghai Bell Co., Ltd."),
            "{}",
            outcome.output
        );
        assert!(
            outcome.output.contains("Mobile Hotspot, neighbour table"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn prints_each_device_as_json() {
        let root = Scratch::new();
        let prepared = run_creating(
            &["lists"],
            parts(root.clone(), Naming::new(reading())),
            "",
            recording::create,
        );
        assert_eq!(prepared.code, 0, "{}", prepared.errors);
        let outcome = devices(&["--json"], parts(root, Naming::new(reading())));
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        assert_eq!(
            outcome.output,
            "{\"devices\":[{\"hardware\":\"28:6F:B9:01:02:03\",\"addresses\":[\"192.168.137.23\"],\"maker\":\"Nokia Shanghai Bell Co., Ltd.\",\"maker_source\":\"IEEE ieee-oui\",\"maker_source_date\":\"2026-11-07T12:00:00Z\",\"is_neighbour_table\":true,\"is_mobile_hotspot\":true,\"is_captured\":false}],\"problems\":[],\"capture\":{\"npcap\":\"ready\",\"npcap_version\":\"1.86\",\"npcap_access\":\"standard_user\",\"adapter\":{\"id\":\"{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}\",\"name\":\"Intel(R) Wi-Fi 6 AX201 160MHz\",\"network\":\"192.168.1.0/24\",\"origin\":\"this-pc\"},\"mirroring\":\"off\",\"device\":\"all\",\"process\":null,\"state\":\"stopped\",\"peers\":0,\"other_devices\":0,\"other_processes\":0,\"packets_before_console_sent\":0,\"addresses_before_console_sent\":0,\"left_out\":0,\"unread_ipv6\":0,\"unread_teredo\":0,\"lines\":[\"Npcap 1.86, captures as a standard user\",\"Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24\",\"No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.\",\"Stopped\",\"0 peers\"]}}\n"
        );
        reference::assert_documented("devices", &outcome.output);
    }

    #[test]
    fn says_which_source_could_not_be_read() {
        let reading = Reading {
            neighbour_table: Err(Message::new("the table refused")),
            hotspot: Hotspot::Unreadable(Message::new("the hotspot refused")),
            own_hardware: Vec::new(),
        };
        let outcome = devices(&[], parts(Scratch::new(), Naming::new(reading)));
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            outcome
                .output
                .contains("Sniffer couldn't read Windows' neighbour table: the table refused"),
            "{}",
            outcome.output
        );
        assert!(
            outcome
                .output
                .contains("Sniffer couldn't read the Mobile Hotspot clients: the hotspot refused"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn asks_the_system_about_the_adapter_it_is_given() {
        let root = Scratch::new();
        let naming = Naming::new(reading());
        let prepared = run_creating(
            &["lists"],
            with_adapters(vec![hotspot(), wi_fi()], root.clone(), naming.clone()),
            "",
            recording::create,
        );
        assert_eq!(prepared.code, 0, "{}", prepared.errors);
        let outcome = devices(
            &["--adapter", WI_FI_ID],
            with_adapters(vec![hotspot(), wi_fi()], root, naming.clone()),
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(naming.names(), [wi_fi().name]);
    }

    #[test]
    fn prints_why_it_cannot_read_an_adapter() {
        let outcome = devices(
            &[],
            with_adapters(Vec::new(), Scratch::new(), Naming::new(reading())),
        );
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .output
                .contains("No console adapter and no internet connection."),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn refuses_an_option_it_does_not_take() {
        let outcome = devices(&["--for", "10"], test_support::no_engine);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "Unknown option --for.\nUsage: sniffer devices [--adapter ID] [--json]\n"
        );
    }

    #[test]
    fn names_an_address_that_no_source_named() {
        let text = render(&merge(
            Reading {
                neighbour_table: Ok(Vec::new()),
                hotspot: Hotspot::Clients(vec![NeighbourRow {
                    hardware: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                    addresses: Vec::new(),
                    state: NeighbourState::Usable,
                }]),
                own_hardware: Vec::new(),
            },
            [],
        ));
        assert!(text.contains("02:00:00:00:00:01  Unknown"), "{text}");
    }
}
