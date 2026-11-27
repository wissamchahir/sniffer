use std::fmt::Display;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process;

use etherparse::{Ipv4HeaderSlice, PacketBuilder, VlanId};

const CONSOLE: [u8; 4] = [192, 168, 137, 23];
const PLAYER: [u8; 4] = [81, 12, 40, 7];
const SERVER: [u8; 4] = [65, 54, 227, 120];
const CONSOLE_V6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x17];
const PLAYER_V6: [u8; 16] = [
    0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07,
];
const MULTICAST_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb];
const ALL_ROUTERS_V6: [u8; 16] = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
const ETHERNET_BYTES: usize = 14;
const IP_HEADER_BYTES: usize = 20;

fn fail(error: impl Display) -> ! {
    eprintln!("the seed frame could not be built: {error}");
    process::exit(1)
}

fn finish(frame: Vec<u8>, written: Result<(), impl Display>) -> Vec<u8> {
    match written {
        Ok(()) => frame,
        Err(error) => fail(error),
    }
}

fn ethernet_udp(
    source: [u8; 4],
    destination: [u8; 4],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, &vec![0; payload]);
    finish(frame, written)
}

fn raw_udp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: usize) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut packet, &vec![0; payload]);
    finish(packet, written)
}

fn vlan_udp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = match VlanId::try_new(5) {
        Ok(identifier) => PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
            .single_vlan(identifier)
            .ipv4(source, destination, 64)
            .udp(ports.0, ports.1)
            .write(&mut frame, &vec![0; payload]),
        Err(error) => fail(error),
    };
    finish(frame, written)
}

fn ethernet_ipv6_udp(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv6(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, &vec![0; payload]);
    finish(frame, written)
}

fn raw_ipv6_udp(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv6(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut packet, &vec![0; payload]);
    finish(packet, written)
}

fn length(value: usize) -> u16 {
    match u16::try_from(value) {
        Ok(length) => length,
        Err(error) => fail(error),
    }
}

fn ipv6_hop_by_hop(
    source: [u8; 16],
    destination: [u8; 16],
    ports: (u16, u16),
    payload: usize,
) -> Vec<u8> {
    let payload_length = 8 + 8 + payload;
    let mut frame = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
    ];
    frame.extend_from_slice(&length(payload_length).to_be_bytes());
    frame.extend_from_slice(&[0, 64]);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(&ports.0.to_be_bytes());
    frame.extend_from_slice(&ports.1.to_be_bytes());
    frame.extend_from_slice(&length(8 + payload).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.resize(frame.len() + payload, 0);
    frame
}

fn tcp(source: [u8; 4], destination: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .tcp(ports.0, ports.1, 1, 64_240)
        .write(&mut frame, &[0; 10]);
    finish(frame, written)
}

fn tcp_syn(source: [u8; 4], destination: [u8; 4], ports: (u16, u16)) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .tcp(ports.0, ports.1, 1, 64_240)
        .syn()
        .write(&mut frame, &[]);
    finish(frame, written)
}

fn fragment(whole: &[u8], offset_in_eight_bytes: u16, has_more: bool, kept: usize) -> Vec<u8> {
    let ip_bytes = IP_HEADER_BYTES + kept;
    let mut frame = match whole.get(..ETHERNET_BYTES + ip_bytes) {
        Some(frame) => frame.to_vec(),
        None => fail("the fragment is longer than the frame"),
    };
    let flags = if has_more { 0x2000 } else { 0 };
    match frame.get_mut(16..18) {
        Some(total_length) => total_length.copy_from_slice(&length(ip_bytes).to_be_bytes()),
        None => fail("the fragment has no total length"),
    }
    match frame.get_mut(20..22) {
        Some(fragment_offset) => {
            fragment_offset.copy_from_slice(&(flags | offset_in_eight_bytes).to_be_bytes());
        }
        None => fail("the fragment has no offset"),
    }
    let header = match Ipv4HeaderSlice::from_slice(&frame[ETHERNET_BYTES..]) {
        Ok(header) => header.to_header(),
        Err(error) => fail(error),
    };
    match frame.get_mut(24..26) {
        Some(checksum) => checksum.copy_from_slice(&header.calc_header_checksum().to_be_bytes()),
        None => fail("the fragment has no checksum"),
    }
    frame
}

fn teredo_address(server: [u8; 4], client: [u8; 4], port: u16) -> [u8; 16] {
    let mut address = [0; 16];
    address[..4].copy_from_slice(&[0x20, 0x01, 0, 0]);
    address[4..8].copy_from_slice(&server);
    address[8..10].copy_from_slice(&0x8000_u16.to_be_bytes());
    address[10..12].copy_from_slice(&(port ^ u16::MAX).to_be_bytes());
    address[12..].copy_from_slice(&(u32::from_be_bytes(client) ^ u32::MAX).to_be_bytes());
    address
}

fn teredo(source: [u8; 4], destination: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    let written = PacketBuilder::ethernet2([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2])
        .ipv4(source, destination, 64)
        .udp(ports.0, ports.1)
        .write(&mut frame, payload);
    finish(frame, written)
}

fn teredo_tunnel(inner: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    let written = PacketBuilder::ipv6(
        teredo_address(SERVER, CONSOLE, 50_000),
        teredo_address(SERVER, PLAYER, 40_000),
        64,
    )
    .udp(6672, 6672)
    .write(&mut packet, inner);
    finish(packet, written)
}

fn datagram_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let whole = ethernet_udp(CONSOLE, PLAYER, (6672, 6672), 3000);
    let inner = teredo_tunnel(&[0; 16]);
    let solicitation = {
        let mut packet = Vec::new();
        let written = PacketBuilder::ipv6(CONSOLE_V6, ALL_ROUTERS_V6, 255)
            .icmpv6_raw(133, 0, [0; 4])
            .write(&mut packet, &[]);
        finish(packet, written)
    };
    vec![
        (
            "ipv4_udp_from_console",
            ethernet_udp(CONSOLE, PLAYER, (6672, 6672), 100),
        ),
        (
            "ipv4_udp_from_player",
            ethernet_udp(PLAYER, CONSOLE, (61_455, 6672), 20),
        ),
        (
            "ipv4_udp_domain_name",
            ethernet_udp(CONSOLE, [1, 1, 1, 1], (60_795, 53), 29),
        ),
        (
            "ipv4_udp_network_time",
            ethernet_udp(CONSOLE, [51, 137, 137, 111], (49_381, 123), 48),
        ),
        ("ipv4_raw_udp", raw_udp(CONSOLE, PLAYER, (6672, 6672), 20)),
        (
            "ipv4_vlan_udp",
            vlan_udp(CONSOLE, PLAYER, (6672, 6672), 100),
        ),
        ("ipv4_first_fragment", fragment(&whole, 0, true, 1480)),
        ("ipv4_middle_fragment", fragment(&whole, 185, true, 1480)),
        ("ipv4_last_fragment", fragment(&whole, 370, false, 48)),
        ("ipv4_tcp", tcp(CONSOLE, PLAYER, (50_000, 443))),
        ("ipv4_tcp_syn", tcp_syn(PLAYER, CONSOLE, (50_000, 6672))),
        (
            "ipv6_udp_from_console",
            ethernet_ipv6_udp(CONSOLE_V6, PLAYER_V6, (50_000, 6672), 10),
        ),
        (
            "ipv6_udp_from_player",
            ethernet_ipv6_udp(PLAYER_V6, CONSOLE_V6, (6672, 50_001), 20),
        ),
        (
            "ipv6_udp_multicast",
            ethernet_ipv6_udp(CONSOLE_V6, MULTICAST_V6, (5353, 5353), 10),
        ),
        (
            "ipv6_raw_udp",
            raw_ipv6_udp(CONSOLE_V6, PLAYER_V6, (6672, 6672), 20),
        ),
        (
            "ipv6_hop_by_hop",
            ipv6_hop_by_hop(CONSOLE_V6, PLAYER_V6, (6672, 6672), 20),
        ),
        (
            "teredo_from_console",
            teredo(CONSOLE, SERVER, (50_000, 3544), &inner),
        ),
        (
            "teredo_from_server",
            teredo(SERVER, CONSOLE, (3544, 50_001), &inner),
        ),
        (
            "teredo_opaque",
            teredo(PLAYER, CONSOLE, (3544, 3074), &[0xff; 100]),
        ),
        (
            "teredo_router_solicitation",
            teredo(CONSOLE, SERVER, (50_000, 3544), &solicitation),
        ),
        ("truncated", whole[..20].to_vec()),
        (
            "unknown_ethertype",
            vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x12, 0x34, 0, 0],
        ),
        ("empty", Vec::new()),
    ]
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    if let Err(error) = encoder.write_all(bytes) {
        fail(error);
    }
    match encoder.finish() {
        Ok(packed) => packed,
        Err(error) => fail(error),
    }
}

fn json_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "rdap_arin",
            include_bytes!("../../../crates/engine/src/lookups/rdap-arin-8.8.8.8.json").to_vec(),
        ),
        (
            "windscribe",
            br#"{"data":[{"name":"US Central","nodes":[{"ip":"198.44.138.19","ip2":"198.44.138.20","ip3":"198.44.138.21","weight":1}]},{"nodes":[{"ip":"104.129.18.3"}]}]}"#.to_vec(),
        ),
        (
            "servers",
            br#"{"regions":[{"servers":{"wg":[{"ip":"158.173.25.24"}],"meta":[{"ip":"37.19.198.164"}]},"dns":"x"}]}"#.to_vec(),
        ),
        (
            "relays",
            br#"{"revision":1793736599,"pops":{"ams":{"geo":[4.9,52.37],"relays":[{"ipv4":"155.133.248.36"},{"ipv4":"155.133.248.37"}]},"atl":{"relays":[]}}}"#.to_vec(),
        ),
        (
            "scalars",
            b" [ true , false , null , -0.5e+3 , 0 , 12E-2 , \"\" ]\r\n\t".to_vec(),
        ),
        (
            "escapes",
            r#"{"tz":"America\/Chicago","\u00e9":"\"\\\b\f\n\r\t\ud83d\ude00é"}"#.as_bytes().to_vec(),
        ),
        (
            "empty_containers",
            br#"{"a":{},"b":[],"c":[{}, []],"d":1}"#.to_vec(),
        ),
        (
            "cut_document",
            r#"{"data":[{"ip":"198.44.138.19","weight":1.5e2,"on":true,"x":null}],"e":"\u00e9 é"}"#.as_bytes().to_vec(),
        ),
        ("not_json", b"[1,".to_vec()),
        ("trailing_comma", br#"{"a":1,}"#.to_vec()),
        (
            "deep_nesting",
            format!("{}1{}", "[".repeat(513), "]".repeat(513)).into_bytes(),
        ),
        ("not_utf8", b"{\"a\":\"\xff\"}".to_vec()),
    ]
}

fn list_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let lines = b"173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22\n141.101.64.0/18\n108.162.192.0/18\n190.93.240.0/20\n188.114.96.0/20\n197.234.240.0/22\n198.41.128.0/17\n162.158.0.0/15\n104.16.0.0/13\n104.24.0.0/14\n172.64.0.0/13\n131.0.72.0/22";
    let pia = br#"{"groups":{"wg":[{"name":"wireguard","ports":[1337]}]},"regions":[{"id":"us_new_york_city","servers":{"ikev2":[{"ip":"158.173.25.39","cn":"newyork433"}],"wg":[{"ip":"158.173.25.24","cn":"newyork434"}]}}]}

ZXdPoNfGmU
tVwA4DdfWH4/N54iWHwaubEEIk5qiIQ+LSnkMQQgRyy94upupARIH0staNWp
"#;
    let mut seeds = vec![
        ("lines", lines.to_vec()),
        (
            "geofeed",
            b"# <pre>\n# VPN by Google Geofeed\n136.23.48.0/25,US,US-NY,New York City,\r\n2606:40:2950::/54,US,,,\n\n  9.161.65.0/24 ,CA,CA-NU,Hope Bay,\n# </pre>\n".to_vec(),
        ),
        ("pia", pia.to_vec()),
        (
            "azure",
            br#"{"changeNumber":425,"values":[{"name":"ActionGroup","properties":{"addressPrefixes":["4.145.74.52/30","2603:1000:4::40/122","4.149.254.68/30"]}}]}"#.to_vec(),
        ),
        (
            "categories",
            br#"[{"asn":1,"metadata":{"handle":"LVLT-1","category":"isp"},"stats":{"ipv4":{"prefixes":8}}},{"asn":2,"metadata":{"category":"education_research"}},{"metadata":{"category":"hosting"},"asn":4711},{"asn":4712,"metadata":{"category":null},"stats":null},{"asn":5,"metadata":{}}]"#.to_vec(),
        ),
        (
            "hosting_networks",
            b"ASN,Entity\n1442,\"Surehosting Internet Solutions, Inc.\"\n3223,\"Voxility, Ro\"\n\n".to_vec(),
        ),
        (
            "shares",
            b"\"#Report of estimated users per AS - Date: 02/11/2026, Window: 60 days\"\n#Rank,AS,\"AS Name\",CC,\"Users (est.)\",\"% of Country\",\"% of Internet\",\"Samples\"\n1,\"AS55836\",\"RELIANCEJIO-IN - Reliance Jio Infocomm Limited\",\"IN\",286831114,48.56,6.8735,79228981\n9,\"AS24940\",\"HETZNER-AS, DE\",\"FI\",80000,1.46,0.01,100\n10,\"AS24940\",\"HETZNER \xe9\",\"DE\",80000,0.07,0.01,100\n".to_vec(),
        ),
        (
            "makers",
            b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388 Ning Qiao Road,Jin Qiao Pudong Shanghai Shanghai   CN 201206 \"\r\nMA-L,E80AB9,\"Cisco Systems, Inc\",80 West Tasman Drive San Jose CA US 94568 \r\nMA-L,ACDE48,\"The \"\"Quoted\"\" Maker\",Somewhere\r\n".to_vec(),
        ),
        (
            "checksum",
            b"9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc  origin-asn.mmdb\n".to_vec(),
        ),
        (
            "page",
            br#"{"url":"https://download.microsoft.com/download/ServiceTags_Public_20261102.json"}<a href="https://download.microsoft.com/setup.zip"></a><a href="https://download.microsoft.com/download/ServiceTags_Public_20261102.json">"#.to_vec(),
        ),
        (
            "special_ipv4",
            include_bytes!("../../../crates/engine/src/special/iana-ipv4-special-registry-1.csv").to_vec(),
        ),
        (
            "special_ipv6",
            include_bytes!("../../../crates/engine/src/special/iana-ipv6-special-registry-1.csv").to_vec(),
        ),
    ];
    seeds.push(("lines_gzip", gzip(lines)));
    seeds.push(("pia_gzip", gzip(pia)));
    seeds
}

fn dns_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let long_label = format!("{}.example", "a".repeat(63));
    let long_name = format!(
        "{}.{}.{}.{}.example",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    vec![
        ("name", b"dns.google".to_vec()),
        ("dot", b"dns.google.".to_vec()),
        ("non_ascii", "bücher.example".as_bytes().to_vec()),
        (
            "labels",
            b"a-b.example\na_b.example\nxn--bcher-kva.example\n".to_vec(),
        ),
        ("long_label", long_label.into_bytes()),
        ("long_name", long_name.into_bytes()),
        (
            "invalid",
            b"-bad.example\nbad-.example\nname with space\ninvalid..name\n.\n".to_vec(),
        ),
        (
            "pointer",
            b"139.6.0.193.in-addr.arpa\nb.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa\n".to_vec(),
        ),
        (
            "answers",
            b"dns.google\n139.6.0.193.in-addr.arpa\n".to_vec(),
        ),
        ("not_utf8", b"dns.google\n\xff\xfe\n".to_vec()),
    ]
}

fn recording_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "this_pc",
            include_bytes!("../../../crates/engine/tests/recordings/this-pc.recording").to_vec(),
        ),
        (
            "version_one",
            b"sniffer-recording 1\n1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48\n".to_vec(),
        ),
        (
            "version_two",
            b"sniffer-recording 2\n1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\r\n".to_vec(),
        ),
        (
            "version_three",
            b"sniffer-recording 3\n1793999534.137643 sent [fd00::17]:57365 [2606:4700:4700::1111]:3478 48 -\n".to_vec(),
        ),
        (
            "version_four",
            b"sniffer-recording 4\n1793999534.145557 received 192.168.1.17:57365 162.159.207.0:3478 60 02:00:00:00:00:02 58 0 0 D\n1793999534.200000 syn 192.168.1.17:6672 162.159.207.0:50000 02:00:00:00:00:02\n".to_vec(),
        ),
        (
            "entries",
            b"sniffer-recording 2\n1793999534.000000 started 1 this-pc 192.168.1.0/24 {D2C4A6E8}\n1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 -\r\n1793999540.512000 note friend left\n".to_vec(),
        ),
        (
            "newer",
            b"sniffer-recording 5\n1793999600.000000 ended\n".to_vec(),
        ),
        ("not_a_recording", Vec::new()),
        (
            "cut",
            b"sniffer-recording 3\n1793999541.000000 sent 192.168.1.17:57365 162.159.207.0:3478 4".to_vec(),
        ),
        (
            "long_line",
            format!(
                "sniffer-recording 3\n1793999534.000000 started 1 this-pc 192.168.137.0/24 {}\n",
                "A".repeat(16_384)
            )
            .into_bytes(),
        ),
    ]
}

fn block_seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ipv4_block", b"104.28.0.0/14".to_vec()),
        ("ipv4_address", b"155.133.248.36".to_vec()),
        ("ipv4_eighth", b"10.1.2.3/8".to_vec()),
        ("ipv4_all", b"0.0.0.0/0".to_vec()),
        ("ipv4_broadcast", b"255.255.255.255/32".to_vec()),
        ("ipv6_block", b"2600:3c00::/32".to_vec()),
        ("ipv6_address", b"2a04:4e40::1".to_vec()),
        ("ipv6_all", b"::/0".to_vec()),
        (
            "invalid",
            b"192.168.0/16\n192.168.0.0/x\n192.168.0.0/33\nfd00::/129\nfd00::/x\n10.0.0.0/\n2600:3c00::/\n10.0.0.0/+8\n10.0.0/8\n\n10.0.0.0/8/8\n".to_vec(),
        ),
        ("long", vec![b'a'; 4096]),
    ]
}

fn write_corpus(root: &Path, name: &str, seeds: Vec<(&'static str, Vec<u8>)>) {
    let directory = root.join(name);
    if let Err(error) = fs::create_dir_all(&directory) {
        fail(error);
    }
    for (seed, bytes) in seeds {
        let path = directory.join(seed);
        if let Err(error) = fs::write(&path, &bytes) {
            fail(error);
        }
        println!("{} {} bytes", path.display(), bytes.len());
    }
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    write_corpus(&root, "datagram", datagram_seeds());
    write_corpus(&root, "json", json_seeds());
    write_corpus(&root, "lists", list_seeds());
    write_corpus(&root, "dns", dns_seeds());
    write_corpus(&root, "recording", recording_seeds());
    write_corpus(&root, "block", block_seeds());
}
