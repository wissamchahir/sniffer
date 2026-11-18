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
pub(crate) const CATALOGUE: &[CatalogueEntry] = &[
    CatalogueEntry {
        key: "iana",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv4,
        },
        source: Provider::feed(
            "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
            2_445,
            IfChanged,
        ),
        is_built_in: true,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    CatalogueEntry {
        key: "iana-ipv6",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv6,
        },
        source: Provider::feed(
            "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
            2_300,
            IfChanged,
        ),
        is_built_in: true,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    CatalogueEntry {
        key: "steam",
        owner: "Valve",
        kind: ListKind::Addresses {
            role: GameServer,
            format: AddressFormat::Json {
                paths: &[&[Key("pops"), Any, Key("relays"), Each, Key("ipv4")]],
                after: After::Nothing,
            },
        },
        source: Provider::feed(
            "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730",
            28_790,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(213),
        credit: None,
    },
    CatalogueEntry {
        key: "icloud-private-relay",
        owner: "iCloud Private Relay",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed(
            "https://mask-api.icloud.com/egress-ip-ranges.csv",
            12_050_243,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(3_600),
        credit: None,
    },
    CatalogueEntry {
        key: "cloudflare-egress",
        owner: "Cloudflare",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed(
            "https://api.cloudflare.com/local-ip-ranges.csv",
            5_864_535,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(14_400),
        credit: None,
    },
    CatalogueEntry {
        key: "tor",
        owner: "Tor",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Lines,
        },
        source: Provider::feed(
            "https://check.torproject.org/torbulkexitlist",
            17_775,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "nordvpn",
        owner: "NordVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Each, Key("station")]],
                after: After::Nothing,
            },
        },
        source: Provider::feed(
            "https://api.nordvpn.com/v1/servers?limit=10000&fields[servers.station]&fields[servers.ipv6_station]",
            320_568,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(30),
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://api.mullvad.net/www/relays/all/",
            296_085,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "pia",
        owner: "Private Internet Access",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Key("regions"), Each, Key("servers"), Any, Each, Key("ip")]],
                after: After::Signature,
            },
        },
        source: Provider::feed(
            "https://serverlist.piaservers.net/vpninfo/servers/v6",
            171_258,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(14_400),
        credit: None,
    },
    gluetun(
        "pia-gluetun",
        "Private Internet Access",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/private%20internet%20access.json",
        226_810,
    ),
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://api.ivpn.net/v5/servers.json",
            74_348,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://assets.windscribe.com/serverlist/desktop/1/1",
            233_861,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(31_104_000),
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed("https://airvpn.org/api/status/", 215_061, Unconditional),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "ovpn",
        owner: "OVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Json {
                paths: &[&[Key("datacenters"), Each, Key("servers"), Each, Key("ip")]],
                after: After::Nothing,
            },
        },
        source: Provider::feed(
            "https://www.ovpn.com/v2/api/client/entry",
            36_210,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    gluetun(
        "expressvpn",
        "ExpressVPN",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json",
        40_179,
    ),
    gluetun(
        "cyberghost",
        "CyberGhost",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json",
        109_876,
    ),
    gluetun(
        "protonvpn",
        "Proton",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json",
        653_643,
    ),
    gluetun(
        "surfshark",
        "Surfshark",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/surfshark.json",
        137_788,
    ),
    gluetun(
        "purevpn",
        "PureVPN",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json",
        86_022,
    ),
    gluetun(
        "privatevpn",
        "PrivateVPN",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privatevpn.json",
        18_916,
    ),
    gluetun(
        "privado",
        "PrivadoVPN",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privado.json",
        32_937,
    ),
    gluetun(
        "vpnsecure",
        "VPNSecure",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpnsecure.json",
        13_074,
    ),
    gluetun(
        "fastestvpn",
        "FastestVPN",
        "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/fastestvpn.json",
        30_927,
    ),
    CatalogueEntry {
        key: "google-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed("https://www.gstatic.com/vpn/geofeed", 1_186_032, IfChanged),
        is_built_in: false,
        is_served: true,
        every: lifetime(86_400),
        credit: None,
    },
    CatalogueEntry {
        key: "google-fi-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed(
            "https://www.gstatic.com/fi/bridge/ipgeofeed.txt",
            981,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
            2_754_476,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://www.gstatic.com/ipranges/cloud.json",
            117_975,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::Page {
            page: Remote {
                address: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
                expected: Expected::of(128_298, Unconditional),
            },
            link: CatalogueLink {
                starts: "https://download.microsoft.com/",
                ends: ".json",
            },
            file: Expected::of(4_655_501, IfChanged),
        },
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
            236_787,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: lifetime(480),
        credit: None,
    },
    CatalogueEntry {
        key: "digitalocean",
        owner: "DigitalOcean",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed(
            "https://www.digitalocean.com/geo/google.csv",
            53_437,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "linode",
        owner: "Linode",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed(
            "https://ipgeo.akamai.com/linode-geofeed.csv",
            192_744,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "vultr",
        owner: "Vultr",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed("https://geofeed.constant.com/", 20_991, Unconditional),
        is_built_in: false,
        is_served: true,
        every: lifetime(86_400),
        credit: None,
    },
    CatalogueEntry {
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
        },
        source: Provider::feed(
            "https://api.cloudflare.com/client/v4/ips",
            505,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "fastly",
        owner: "Fastly",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Json {
                paths: &[&[Key("addresses"), Each], &[Key("ipv6_addresses"), Each]],
                after: After::Nothing,
            },
        },
        source: Provider::feed("https://api.fastly.com/public-ip-list", 451, Unconditional),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "starlink",
        owner: "Starlink",
        kind: ListKind::Addresses {
            role: Satellite,
            format: AddressFormat::Geofeed,
        },
        source: Provider::feed("https://geoip.starlinkisp.net/feed.csv", 521_300, IfChanged),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "ipverse",
        owner: "ipverse",
        kind: ListKind::Categories,
        source: Provider::feed(
            "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json",
            70_172_159,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: None,
    },
    CatalogueEntry {
        key: "brianhama",
        owner: "brianhama",
        kind: ListKind::HostingNetworks,
        source: Provider::feed(
            "https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv",
            24_159,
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
    CatalogueEntry {
        key: "apnic",
        owner: "APNIC",
        kind: ListKind::Shares,
        source: Provider::feed(
            "https://stats.labs.apnic.net/aspop/?f=c",
            3_907_689,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "dbip-country-lite",
        owner: "DB-IP",
        kind: ListKind::Countries,
        source: Provider::Monthly {
            prefix: "https://download.db-ip.com/free/dbip-country-lite-",
            suffix: ".mmdb.gz",
            packed: Expected::of(4_205_904, Unconditional),
            unpacked: Bytes::of(8_515_063),
        },
        is_built_in: true,
        is_served: true,
        every: Every::Month,
        credit: Some(DB_IP_CREDIT),
    },
    CatalogueEntry {
        key: "origin-asn",
        owner: "ip-location-db",
        kind: ListKind::Networks,
        source: Provider::Checksummed {
            file: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
                expected: Expected::of(10_606_287, Unconditional),
            },
            checksum: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/checksum/origin-asn.mmdb.sha256",
                expected: Expected::of(82, IfChanged),
            },
        },
        is_built_in: true,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "network-tables",
        owner: "Sniffer",
        kind: ListKind::Tables,
        source: Provider::feed(
            "https://sniffer.rs/data/network-tables.json",
            17_535,
            IfChanged,
        ),
        is_built_in: true,
        is_served: false,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "dbip-city-lite",
        owner: "DB-IP",
        kind: ListKind::Cities,
        source: Provider::Monthly {
            prefix: "https://download.db-ip.com/free/dbip-city-lite-",
            suffix: ".mmdb.gz",
            packed: Expected::of(60_125_343, Unconditional),
            unpacked: Bytes::of(126_873_350),
        },
        is_built_in: false,
        is_served: true,
        every: Every::Month,
        credit: Some(DB_IP_CREDIT),
    },
    CatalogueEntry {
        key: "ieee-mas",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui36/oui36.csv",
            676_450,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-iab",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/iab/iab.csv",
            381_117,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-mam",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Medium,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui28/mam.csv",
            764_159,
            Unconditional,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-oui",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Large,
        },
        source: Provider::feed(
            "https://standards-oui.ieee.org/oui/oui.csv",
            3_875_121,
            IfChanged,
        ),
        is_built_in: false,
        is_served: true,
        every: NO_LIFETIME,
        credit: None,
    },
];

#[derive(Debug)]
pub(crate) struct CatalogueEntry {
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
    Addresses { role: Role, format: AddressFormat },
    Categories,
    HostingNetworks,
    Shares,
    Makers { size: AssignmentSize },
    Special { family: Family },
    Countries,
    Networks,
    Cities,
    Tables,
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
        link: CatalogueLink,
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
    const fn feed(address: &'static str, measured: u64, conditional: Freshness) -> Self {
        Self::Feed(Remote {
            address,
            expected: Expected::of(measured, conditional),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CatalogueLink {
    pub(crate) starts: &'static str,
    pub(crate) ends: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Every {
    Lifetime(Duration),
    Month,
}

impl Expected {
    const fn of(measured: u64, conditional: Freshness) -> Self {
        Self {
            measured: Bytes::of(measured),
            conditional,
        }
    }

    pub(crate) fn ceiling(&self) -> u64 {
        self.measured.ceiling()
    }
}

impl CatalogueEntry {
    fn largest_measured(&self) -> Bytes {
        match self.source {
            Provider::Feed(download) => download.expected.measured,
            Provider::Page { page, file, .. } => page.expected.measured.max(file.measured),
            Provider::Checksummed { file, .. } => file.expected.measured,
            Provider::Monthly { packed, .. } => packed.measured,
        }
    }

    pub(crate) fn is_large(&self) -> bool {
        self.largest_measured().ceiling() > CAPTURE_LIMIT
    }

    pub(crate) fn ceiling(&self) -> u64 {
        match self.source {
            Provider::Feed(download) => download.expected.ceiling(),
            Provider::Page { file, .. } => file.ceiling(),
            Provider::Checksummed { file, .. } => file.expected.ceiling(),
            Provider::Monthly { unpacked, .. } => unpacked.ceiling(),
        }
    }
}

const fn lifetime(seconds: u64) -> Every {
    Every::Lifetime(Duration::from_secs(seconds))
}

const fn gluetun(
    key: &'static str,
    owner: &'static str,
    address: &'static str,
    measured: u64,
) -> CatalogueEntry {
    CatalogueEntry {
        key,
        owner,
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: Provider::feed(address, measured, IfChanged),
        is_built_in: false,
        is_served: true,
        every: GITHUB_RAW,
        credit: Some(GLUETUN),
    }
}
