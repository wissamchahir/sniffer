#[cfg(test)]
pub(crate) mod tests;

use std::time::Duration;

use super::formats::{AddressFormat, After};
use super::index::AssignmentSize;
use crate::json::Part::{Any, Each, Key};
use crate::lookups::Family;

use Freshness::{IfChanged, Unconditional};
use Role::{GameServer, Hosting, Relay, Satellite, Vpn};

const CAPTURE_LIMIT: u64 = 5_000_000;
const GROWTH: u64 = 4;
const BRIANHAMA_LICENSE: &str = include_str!("brianhama-license.txt");
const DB_IP_CREDIT: Credit = Credit {
    owner: "DB-IP",
    text: "IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.",
};
const GLUETUN: Credit = Credit {
    owner: "gluetun",
    text: include_str!("gluetun-license.txt"),
};
pub(crate) const GEONAMES: Credit = Credit {
    owner: "GeoNames",
    text: "Time zones by GeoNames, https://www.geonames.org, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.",
};
const GLUETUN_SERVERS: AddressFormat = AddressFormat::Json {
    paths: &[&[Key("servers"), Each, Key("ips"), Each]],
    after: After::Nothing,
};

const NO_LIFETIME: Every = lifetime(0);
const GITHUB_RAW: Every = lifetime(300);
pub(crate) const CATALOGUE: &[Entry] = &[
    Entry {
        key: "iana",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv4,
        },
        source: Provider::feed(
            "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
            Bytes::of(2_445),
            IfChanged,
        ),
        is_built_in: true,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    Entry {
        key: "iana-ipv6",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv6,
        },
        source: Provider::feed(
            "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
            Bytes::of(2_300),
            IfChanged,
        ),
        is_built_in: true,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    Entry {
        key: "steam",
        owner: "Valve",
        kind: ListKind::Addresses {
            role: GameServer,
            format: AddressFormat::Json {
                paths: &[&[Key("pops"), Any, Key("relays"), Each, Key("ipv4")]],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"revision":1793736599,"pops":{"ams":{"desc":"Amsterdam (Netherlands)","geo":[4.9,52.37],"relays":[{"ipv4":"155.133.248.36","port_range":[27015,27060]}]}}}"#,
                inside: "155.133.248.36",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730",
            Bytes::of(28_790),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(213),
        credit: None,
    },
    Entry {
        key: "icloud-private-relay",
        owner: "iCloud Private Relay",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
                inside: "172.224.226.31",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
                inside: "2a02:26f7:b000:4000::1",
            }),
        },
        source: Provider::feed(
            "https://mask-api.icloud.com/egress-ip-ranges.csv",
            Bytes::of(12_050_243),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    Entry {
        key: "cloudflare-egress",
        owner: "Cloudflare",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "104.28.88.130/32,ES,ES-MD,Madrid,\n2a09:bac1:180::/64,AD,AD-07,Andorra la Vella,\n",
                inside: "104.28.88.130",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2a09:bac1:180::/64,AD,AD-07,Andorra la Vella,\n",
                inside: "2a09:bac1:180::1",
            }),
        },
        source: Provider::feed(
            "https://api.cloudflare.com/local-ip-ranges.csv",
            Bytes::of(5_864_535),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(14_400),
        credit: None,
    },
    Entry {
        key: "tor",
        owner: "Tor",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Lines,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "171.25.193.25\n80.67.167.81\n",
                inside: "80.67.167.81",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://check.torproject.org/torbulkexitlist",
            Bytes::of(17_775),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "nordvpn",
        owner: "NordVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Each, Key("station")]],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"[{"ipv6_station":"","station":"89.35.28.131"}]"#,
                inside: "89.35.28.131",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://api.nordvpn.com/v1/servers?limit=10000&fields[servers.station]&fields[servers.ipv6_station]",
            Bytes::of(320_568),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(30),
        credit: None,
    },
    Entry {
        key: "mullvad",
        owner: "Mullvad",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[
                    &[Each, Key("ipv4_addr_in")],
                    &[Each, Key("ipv4_v2ray")],
                    &[Each, Key("ipv6_addr_in")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"[{"hostname":"al-tia-wg-001","ipv4_addr_in":"45.142.26.2","ipv6_addr_in":"2a04:27c0:0:e::f001"},{"ipv4_addr_in":"146.70.141.154","ipv4_v2ray":"146.70.141.155"}]"#,
                inside: "146.70.141.155",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"[{"ipv6_addr_in":"2a04:27c0:0:e::f001"}]"#,
                inside: "2a04:27c0:0:e::f001",
            }),
        },
        source: Provider::feed(
            "https://api.mullvad.net/www/relays/all/",
            Bytes::of(296_085),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "pia",
        owner: "Private Internet Access",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Key("regions"), Each, Key("servers"), Any, Each, Key("ip")]],
                after: After::Signature,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: "{\"regions\":[{\"servers\":{\"wg\":[{\"ip\":\"158.173.25.24\",\"cn\":\"newyork434\"}]}}]}\n\nZXdPoNfGmU\n",
                inside: "158.173.25.24",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://serverlist.piaservers.net/vpninfo/servers/v6",
            Bytes::of(171_258),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(14_400),
        credit: None,
    },
    Entry {
        key: "pia-gluetun",
        owner: "Private Internet Access",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":1,"timestamp":1793528504,"servers":[{"vpn":"openvpn","region":"AU Adelaide","server_name":"Server-11523-2a","hostname":"au-adelaide.pvt.site","tcp":true,"udp":true,"port_forward":true,"ips":["158.173.121.220","158.173.121.144"]}]}"#,
                inside: "158.173.121.220",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/private%20internet%20access.json",
            Bytes::of(226_810),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "ivpn",
        owner: "IVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("wireguard"), Each, Key("hosts"), Each, Key("host")],
                    &[Key("wireguard"), Each, Key("hosts"), Each, Key("v2ray")],
                    &[Key("openvpn"), Each, Key("hosts"), Each, Key("host")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"wireguard":[{"hosts":[{"host":"149.22.83.100","local_ip":"172.16.0.1/12","v2ray":"149.22.83.102"}]}],"openvpn":[{"hosts":[{"host":"149.22.83.97"}]}],"config":{"api":{"ips":["198.50.177.220"]}}}"#,
                inside: "149.22.83.97",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://api.ivpn.net/v5/servers.json",
            Bytes::of(74_348),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "windscribe",
        owner: "Windscribe",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("data"), Each, Key("nodes"), Each, Key("ip")],
                    &[Key("data"), Each, Key("nodes"), Each, Key("ip2")],
                    &[Key("data"), Each, Key("nodes"), Each, Key("ip3")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"data":[{"name":"US Central","nodes":[{"ip":"198.44.138.19","ip2":"198.44.138.20","ip3":"198.44.138.21"}]}]}"#,
                inside: "198.44.138.21",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://assets.windscribe.com/serverlist/desktop/1/1",
            Bytes::of(233_861),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(31_104_000),
        credit: None,
    },
    Entry {
        key: "airvpn",
        owner: "AirVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("servers"), Each, Key("ip_v4_in1")],
                    &[Key("servers"), Each, Key("ip_v4_in2")],
                    &[Key("servers"), Each, Key("ip_v4_in3")],
                    &[Key("servers"), Each, Key("ip_v4_in4")],
                    &[Key("servers"), Each, Key("ip_v6_in1")],
                    &[Key("servers"), Each, Key("ip_v6_in2")],
                    &[Key("servers"), Each, Key("ip_v6_in3")],
                    &[Key("servers"), Each, Key("ip_v6_in4")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"deprecated_warning":"'ip_entry' and 'ip_entry_alt' are deprecated. Use 'ip_v4_in1' and 'ip_v4_in2' instead.","servers":[{"public_name":"Achernar","country_code":"ch","ip_v4_in1":"185.156.175.170","ip_v4_in2":"185.156.175.172","ip_v4_in3":"185.156.175.173","ip_v4_in4":"185.156.175.174","ip_v6_in1":"2001:ac8:28:8:c4d0:d13a:3b31:4d","ip_v6_in2":"2001:ac8:28:8:55b7:bd13:3330:e8ed","ip_v6_in3":"2001:ac8:28:8:a59c:62d3:7664:de71","ip_v6_in4":"2001:ac8:28:8:e160:155f:6fdd:e281","health":"ok"}]}"#,
                inside: "185.156.175.174",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"servers":[{"public_name":"Achernar","ip_v6_in1":"2001:ac8:28:8:c4d0:d13a:3b31:4d","ip_v6_in4":"2001:ac8:28:8:e160:155f:6fdd:e281"}]}"#,
                inside: "2001:ac8:28:8:e160:155f:6fdd:e281",
            }),
        },
        source: Provider::feed(
            "https://airvpn.org/api/status/",
            Bytes::of(215_061),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "ovpn",
        owner: "OVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Key("datacenters"), Each, Key("servers"), Each, Key("ip")]],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"success":true,"datacenters":[{"slug":"vienna","city":"Vienna","country":"AT","ping_address":"37.120.212.227","servers":[{"ip":"37.120.212.227","ptr":"vpn44.prd.vienna.ovpn.com","name":"VPN44 - Vienna","online":true}]}]}"#,
                inside: "37.120.212.227",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://www.ovpn.com/v2/api/client/entry",
            Bytes::of(36_210),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "expressvpn",
        owner: "ExpressVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":2,"timestamp":1793528432,"servers":[{"vpn":"openvpn","country":"Albania","hostname":"albania-ca-version-2.expressnetw.com","udp":true,"ips":["31.171.152.205","31.171.153.179"]}]}"#,
                inside: "31.171.153.179",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json",
            Bytes::of(40_179),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "cyberghost",
        owner: "CyberGhost",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":5,"timestamp":1793528432,"servers":[{"vpn":"openvpn","country":"Albania","hostname":"87-1-al.cg-dialup.net","udp":true,"ips":["31.171.152.131","31.171.152.137"]}]}"#,
                inside: "31.171.152.137",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json",
            Bytes::of(109_876),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "protonvpn",
        owner: "Proton",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":4,"timestamp":1793528514,"servers":[{"vpn":"openvpn","country":"Argentina","city":"Buenos Aires","server_name":"AR#27","hostname":"node-ar-04.protonvpn.net","tcp":true,"udp":true,"stream":true,"port_forward":true,"ips":["149.102.224.161","2a10:9007:3::10"]}]}"#,
                inside: "149.102.224.161",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"servers":[{"hostname":"node-ar-04.protonvpn.net","ips":["2a10:9007:3::10"]}]}"#,
                inside: "2a10:9007:3::10",
            }),
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json",
            Bytes::of(653_643),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "surfshark",
        owner: "Surfshark",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":4,"timestamp":1793528535,"servers":[{"vpn":"openvpn","country":"Albania","region":"Europe","city":"Tirana","hostname":"al-tia.prod.surfshark.com","tcp":true,"udp":true,"retroloc":"Albania","ips":["172.216.14.21","172.216.14.211"]}]}"#,
                inside: "172.216.14.211",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/surfshark.json",
            Bytes::of(137_788),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "purevpn",
        owner: "PureVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":3,"timestamp":1793934602,"servers":[{"vpn":"openvpn","country":"Afghanistan","region":"Kabul","city":"Kabul","categories":["p2p"],"hostname":"af2-auto-udp-obf.ptoserver.com","udp":true,"udp_ports":[5565,1210],"obfuscated":true,"ips":["172.111.238.8","172.111.238.10"]}]}"#,
                inside: "172.111.238.10",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json",
            Bytes::of(86_022),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "privatevpn",
        owner: "PrivateVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":4,"timestamp":1793528507,"servers":[{"vpn":"openvpn","country":"Argentina","city":"Buenos Aires","hostname":"ar-bue.pvdata.host","tcp":true,"udp":true,"ips":["181.119.160.59"]}]}"#,
                inside: "181.119.160.59",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privatevpn.json",
            Bytes::of(18_916),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "privado",
        owner: "PrivadoVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":6,"timestamp":1793528443,"servers":[{"vpn":"openvpn","country":"Albania","city":"Tirana","hostname":"tia-005.vpn.privado.io","udp":true,"ips":["91.148.245.40"]}]}"#,
                inside: "91.148.245.40",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privado.json",
            Bytes::of(32_937),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "vpnsecure",
        owner: "VPNSecure",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":1,"timestamp":1793528539,"servers":[{"vpn":"openvpn","country":"Australia","city":"Sydney","hostname":"au1.isponeder.com","tcp":true,"udp":true,"ips":["103.75.119.47"]}]}"#,
                inside: "103.75.119.47",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpnsecure.json",
            Bytes::of(13_074),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "fastestvpn",
        owner: "FastestVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"version":2,"timestamp":1793528434,"servers":[{"vpn":"openvpn","country":"Australia","city":"Sydney","hostname":"au-stream.jumptoserver.com","tcp":true,"udp":true,"ips":["46.102.153.134"]}]}"#,
                inside: "46.102.153.134",
            },
            #[cfg(test)]
            ipv6_excerpt: None,
        },
        source: Provider::feed(
            "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/fastestvpn.json",
            Bytes::of(30_927),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    },
    Entry {
        key: "google-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "# <pre>\n136.23.48.0/25,US,US-NY,New York City,\n2606:40:2950::/54,US,,,\n# </pre>\n",
                inside: "136.23.48.1",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2606:40:2950::/54,US,,,\n",
                inside: "2606:40:2950::1",
            }),
        },
        source: Provider::feed(
            "https://www.gstatic.com/vpn/geofeed",
            Bytes::of(1_186_032),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(86_400),
        credit: None,
    },
    Entry {
        key: "google-fi-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "# Google Fi VPN Geofeed. Last updated: 2026-06-18T17:39:37.\n# Self-published Geofeed as defined in RFC 8805.\n192.104.160.0/26,US,US-WA,,\n2605:ef80:4000::/48,US,US-WA,,\n",
                inside: "192.104.160.0",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2605:ef80:4000::/48,US,US-WA,,\n",
                inside: "2605:ef80:4000::",
            }),
        },
        source: Provider::feed(
            "https://www.gstatic.com/fi/bridge/ipgeofeed.txt",
            Bytes::of(981),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "aws",
        owner: "AWS",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("prefixes"), Each, Key("ip_prefix")],
                    &[Key("ipv6_prefixes"), Each, Key("ipv6_prefix")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"syncToken":"1794052025","prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2"}],"ipv6_prefixes":[{"ipv6_prefix":"2406:daba:f000::/40"}]}"#,
                inside: "3.5.143.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"ipv6_prefixes":[{"ipv6_prefix":"2406:daba:f000::/40"}]}"#,
                inside: "2406:daba:f000::1",
            }),
        },
        source: Provider::feed(
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
            Bytes::of(2_754_476),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "google-cloud",
        owner: "Google Cloud",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("prefixes"), Each, Key("ipv4Prefix")],
                    &[Key("prefixes"), Each, Key("ipv6Prefix")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"prefixes":[{"ipv4Prefix":"34.1.208.0/20","scope":"africa-south1"},{"ipv6Prefix":"2600:1900:8000::/44"}]}"#,
                inside: "34.1.223.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"prefixes":[{"ipv6Prefix":"2600:1900:8000::/44"}]}"#,
                inside: "2600:1900:8000::1",
            }),
        },
        source: Provider::feed(
            "https://www.gstatic.com/ipranges/cloud.json",
            Bytes::of(117_975),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "azure",
        owner: "Azure",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[&[
                    Key("values"),
                    Each,
                    Key("properties"),
                    Key("addressPrefixes"),
                    Each,
                ]],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"values":[{"name":"ActionGroup","properties":{"addressPrefixes":["4.145.74.52/30","2603:1000:4::40/122"]}}]}"#,
                inside: "4.145.74.53",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"values":[{"properties":{"addressPrefixes":["2603:1000:4::40/122"]}}]}"#,
                inside: "2603:1000:4::41",
            }),
        },
        source: Provider::Page {
            page: Remote {
                address: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
                expected: Expected::of(Bytes::of(128_298), Unconditional),
            },
            link: Link {
                starts: "https://download.microsoft.com/",
                ends: ".json",
            },
            file: Expected::of(Bytes::of(4_655_501), IfChanged),
        },
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "oracle",
        owner: "Oracle Cloud",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("regions"), Each, Key("cidrs"), Each, Key("cidr")],
                    &[Key("regions"), Each, Key("ipv6_cidrs"), Each, Key("cidr")],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"regions":[{"region":"mx-monterrey-1","cidrs":[{"cidr":"40.233.0.0/19","tags":["OCI"]}],"ipv6_cidrs":[{"cidr":"2603:c028:8000::/35"}]}]}"#,
                inside: "40.233.31.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"regions":[{"ipv6_cidrs":[{"cidr":"2603:c028:8000::/35"}]}]}"#,
                inside: "2603:c028:8000::1",
            }),
        },
        source: Provider::feed(
            "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
            Bytes::of(236_787),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(480),
        credit: None,
    },
    Entry {
        key: "digitalocean",
        owner: "DigitalOcean",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
                inside: "5.101.103.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2400:6180:0:d0::/64,SG,SG-05,Singapore,627753\n",
                inside: "2400:6180:0:d0::1",
            }),
        },
        source: Provider::feed(
            "https://www.digitalocean.com/geo/google.csv",
            Bytes::of(53_437),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "linode",
        owner: "Linode",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "# ip_prefix, alpha2code, region, city, postal_code\n2600:3c00::/32,US,US-TX,Richardson,\n72.14.177.0/24,US,US-TX,Richardson,\n",
                inside: "72.14.177.9",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2600:3c00::/32,US,US-TX,Richardson,\n",
                inside: "2600:3c00::1",
            }),
        },
        source: Provider::feed(
            "https://ipgeo.akamai.com/linode-geofeed.csv",
            Bytes::of(192_744),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "vultr",
        owner: "Vultr",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "# Last Updated: 2026-11-06 21:36:17\n43.224.32.0/22,JP,JP-13,Shinagawa-ku,142-0002\n",
                inside: "43.224.35.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2001:19f0:8000::/38,US,US-WA,Kent,98032\n",
                inside: "2001:19f0:8000::1",
            }),
        },
        source: Provider::feed(
            "https://geofeed.constant.com/",
            Bytes::of(20_991),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(86_400),
        credit: None,
    },
    Entry {
        key: "cloudflare",
        owner: "Cloudflare",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[
                    &[Key("result"), Key("ipv4_cidrs"), Each],
                    &[Key("result"), Key("ipv6_cidrs"), Each],
                ],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22"],"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"],"etag":"38f79d050aa027e3be3865e495dcc9bc"},"success":true,"errors":[],"messages":[]}"#,
                inside: "103.21.247.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"result":{"ipv4_cidrs":[],"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"]}}"#,
                inside: "2606:4700::1",
            }),
        },
        source: Provider::feed(
            "https://api.cloudflare.com/client/v4/ips",
            Bytes::of(505),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "fastly",
        owner: "Fastly",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[&[Key("addresses"), Each], &[Key("ipv6_addresses"), Each]],
                after: After::Nothing,
            },
            #[cfg(test)]
            excerpt: Excerpt {
                text: r#"{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}"#,
                inside: "23.235.47.255",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: r#"{"ipv6_addresses":["2a04:4e40::/32"]}"#,
                inside: "2a04:4e40::1",
            }),
        },
        source: Provider::feed(
            "https://api.fastly.com/public-ip-list",
            Bytes::of(451),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "starlink",
        owner: "Starlink",
        kind: ListKind::Addresses {
            role: Satellite,
            format: AddressFormat::Geofeed,
            #[cfg(test)]
            excerpt: Excerpt {
                text: "9.161.65.0/24,CA,CA-NU,Hope Bay,\n",
                inside: "9.161.65.9",
            },
            #[cfg(test)]
            ipv6_excerpt: Some(Excerpt {
                text: "2401:e320::/38,ID,ID-KR,Batam,\n",
                inside: "2401:e320::1",
            }),
        },
        source: Provider::feed(
            "https://geoip.starlinkisp.net/feed.csv",
            Bytes::of(521_300),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "ipverse",
        owner: "ipverse",
        kind: ListKind::Categories,
        source: Provider::feed(
            "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json",
            Bytes::of(70_172_159),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: None,
    },
    Entry {
        key: "brianhama",
        owner: "brianhama",
        kind: ListKind::HostingNetworks,
        source: Provider::feed(
            "https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv",
            Bytes::of(24_159),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(Credit {
            owner: "brianhama",
            text: BRIANHAMA_LICENSE,
        }),
    },
    Entry {
        key: "apnic",
        owner: "APNIC",
        kind: ListKind::Shares,
        source: Provider::feed(
            "https://stats.labs.apnic.net/aspop/?f=c",
            Bytes::of(3_907_689),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "dbip-country-lite",
        owner: "DB-IP",
        kind: ListKind::Countries,
        source: Provider::Monthly {
            prefix: "https://download.db-ip.com/free/dbip-country-lite-",
            suffix: ".mmdb.gz",
            packed: Expected::of(Bytes::of(4_205_904), Unconditional),
            unpacked: Bytes::of(8_515_063),
        },
        is_built_in: true,
        is_served: true,
        every: Every::Month,
        credit: Some(DB_IP_CREDIT),
    },
    Entry {
        key: "origin-asn",
        owner: "ip-location-db",
        kind: ListKind::Networks,
        source: Provider::Checksummed {
            file: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
                expected: Expected::of(Bytes::of(10_606_287), Unconditional),
            },
            checksum: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/checksum/origin-asn.mmdb.sha256",
                expected: Expected::of(Bytes::of(82), IfChanged),
            },
        },
        is_built_in: true,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "network-tables",
        owner: "Sniffer",
        kind: ListKind::Tables,
        source: Provider::feed(
            "https://sniffer.rs/data/network-tables.json",
            Bytes::of(18_262),
            IfChanged,
        ),
        is_built_in: true,
        is_served: false,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "dbip-city-lite",
        owner: "DB-IP",
        kind: ListKind::Cities,
        source: Provider::Monthly {
            prefix: "https://download.db-ip.com/free/dbip-city-lite-",
            suffix: ".mmdb.gz",
            packed: Expected::of(Bytes::of(60_125_343), Unconditional),
            unpacked: Bytes::of(126_873_350),
        },
        is_built_in: false,
        is_served: true,
        every: Every::Month,
        credit: Some(DB_IP_CREDIT),
    },
    Entry {
        key: "ieee-mas",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui36/oui36.csv",
            Bytes::of(676_450),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "ieee-iab",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/iab/iab.csv",
            Bytes::of(381_117),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "ieee-mam",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Medium,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui28/mam.csv",
            Bytes::of(764_159),
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    Entry {
        key: "ieee-oui",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Large,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui/oui.csv",
            Bytes::of(3_875_121),
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
];

#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) key: &'static str,
    pub(crate) owner: &'static str,
    pub(crate) kind: ListKind,
    pub(crate) source: Provider,
    pub(crate) is_built_in: bool,
    pub(crate) is_served: bool,
    pub(crate) every: Every,
    pub(crate) credit: Option<Credit>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Credit {
    pub(crate) owner: &'static str,
    pub(crate) text: &'static str,
}

#[derive(Debug)]
pub(crate) enum ListKind {
    Addresses {
        role: Role,
        format: AddressFormat,
        #[cfg(test)]
        excerpt: Excerpt,
        #[cfg(test)]
        ipv6_excerpt: Option<Excerpt>,
    },
    Categories,
    HostingNetworks,
    Shares,
    Makers {
        size: AssignmentSize,
    },
    Special {
        family: Family,
    },
    Countries,
    Networks,
    Cities,
    Tables,
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct Excerpt {
    pub(crate) text: &'static str,
    pub(crate) inside: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    GameServer,
    Relay,
    Vpn,
    Satellite,
    Hosting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Remote {
    pub(crate) address: &'static str,
    pub(crate) expected: Expected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Bytes(u64);

impl Bytes {
    pub(crate) const fn of(bytes: u64) -> Self {
        Self(bytes)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) const fn value(self) -> u64 {
        self.0
    }

    pub(crate) const fn ceiling(self) -> u64 {
        self.0.saturating_mul(GROWTH)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Expected {
    pub(crate) measured: Bytes,
    pub(crate) conditional: Freshness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Freshness {
    Unconditional,
    IfChanged,
}

#[derive(Debug)]
pub(crate) enum Provider {
    Feed(Remote),
    Page {
        page: Remote,
        link: Link,
        file: Expected,
    },
    Checksummed {
        file: Remote,
        checksum: Remote,
    },
    Monthly {
        prefix: &'static str,
        suffix: &'static str,
        packed: Expected,
        unpacked: Bytes,
    },
}

impl Provider {
    const fn feed(address: &'static str, measured: Bytes, conditional: Freshness) -> Self {
        Self::Feed(Remote {
            address,
            expected: Expected::of(measured, conditional),
        })
    }

    fn largest_measured(&self) -> Bytes {
        match *self {
            Self::Feed(download) => download.expected.measured,
            Self::Page { page, file, .. } => page.expected.measured.max(file.measured),
            Self::Checksummed { file, .. } => file.expected.measured,
            Self::Monthly { packed, .. } => packed.measured,
        }
    }

    fn ceiling(&self) -> u64 {
        match *self {
            Self::Feed(download) => download.expected.ceiling(),
            Self::Page { file, .. } => file.ceiling(),
            Self::Checksummed { file, .. } => file.expected.ceiling(),
            Self::Monthly { unpacked, .. } => unpacked.ceiling(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub(crate) starts: &'static str,
    pub(crate) ends: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Every {
    Lifetime(Duration),
    Month,
}

impl Expected {
    const fn of(measured: Bytes, conditional: Freshness) -> Self {
        Self {
            measured,
            conditional,
        }
    }

    pub(crate) fn ceiling(&self) -> u64 {
        self.measured.ceiling()
    }
}

impl Entry {
    pub(crate) fn is_large(&self) -> bool {
        self.source.largest_measured().ceiling() > CAPTURE_LIMIT
    }

    pub(crate) fn ceiling(&self) -> u64 {
        self.source.ceiling()
    }
}

const fn lifetime(seconds: u64) -> Every {
    Every::Lifetime(Duration::from_secs(seconds))
}
