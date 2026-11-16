use super::formats::{AddressFormat, After};
use super::index::AssignmentSize;
use crate::json::Part::{Any, Each, Key};
use crate::lookups::Family;

const CAPTURE_LIMIT: u64 = 5_000_000;
pub(crate) const GROWTH: u64 = 4;
const BRIANHAMA_LICENSE: &str = include_str!("brianhama-license.txt");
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

pub(crate) struct CatalogueEntry {
    pub(crate) key: &'static str,
    pub(crate) owner: &'static str,
    pub(crate) kind: ListKind,
    pub(crate) source: ListSource,
    pub(crate) is_built_in: bool,
    pub(crate) every: Every,
    pub(crate) credit: Option<Credit>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Credit {
    pub(crate) owner: &'static str,
    pub(crate) text: &'static str,
}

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

    pub(crate) const fn value(self) -> u64 {
        self.0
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

pub(crate) enum ListSource {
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

#[derive(Clone, Copy)]
pub(crate) enum Downloadable {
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

impl ListSource {
    pub(crate) fn downloadable(&self) -> Downloadable {
        match self {
            Self::Feed(download) => Downloadable::Feed(*download),
            Self::Page { page, link, file } => Downloadable::Page {
                page: *page,
                link: *link,
                file: *file,
            },
            Self::Checksummed { file, checksum } => Downloadable::Checksummed {
                file: *file,
                checksum: *checksum,
            },
            Self::Monthly {
                prefix,
                suffix,
                packed,
                unpacked,
            } => Downloadable::Monthly {
                prefix,
                suffix,
                packed: *packed,
                unpacked: *unpacked,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CatalogueLink {
    pub(crate) starts: &'static str,
    pub(crate) ends: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Every {
    Days(u64),
    Month,
}

impl Expected {
    pub(crate) fn ceiling(&self) -> u64 {
        self.measured.value().saturating_mul(GROWTH)
    }
}

impl CatalogueEntry {
    fn largest_measured(&self) -> Bytes {
        match self.source {
            ListSource::Feed(download) => download.expected.measured,
            ListSource::Page { page, file, .. } => page.expected.measured.max(file.measured),
            ListSource::Checksummed { file, .. } => file.expected.measured,
            ListSource::Monthly { packed, .. } => packed.measured,
        }
    }

    pub(crate) fn is_large(&self) -> bool {
        self.largest_measured().value().saturating_mul(GROWTH) > CAPTURE_LIMIT
    }

    pub(crate) fn ceiling(&self) -> u64 {
        match self.source {
            ListSource::Feed(download) => download.expected.ceiling(),
            ListSource::Page { file, .. } => file.ceiling(),
            ListSource::Checksummed { file, .. } => file.expected.ceiling(),
            ListSource::Monthly { unpacked, .. } => unpacked.value().saturating_mul(GROWTH),
        }
    }

    pub(crate) fn downloadable(&self) -> Downloadable {
        self.source.downloadable()
    }
}

const DAILY: Every = Every::Days(1);
const WEEKLY: Every = Every::Days(7);
const MONTHLY: Every = Every::Days(30);
use Freshness::{IfChanged, Unconditional};
use Role::{GameServer, Hosting, Relay, Satellite, Vpn};

pub(crate) const CATALOGUE: &[CatalogueEntry] = &[
    CatalogueEntry {
        key: "iana",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv4,
        },
        source: ListSource::Feed(Remote {
            address: "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
            expected: Expected {
                measured: Bytes::of(2_445),
                conditional: Unconditional,
            },
        }),
        is_built_in: true,
        every: MONTHLY,
        credit: None,
    },
    CatalogueEntry {
        key: "iana-ipv6",
        owner: "IANA",
        kind: ListKind::Special {
            family: Family::Ipv6,
        },
        source: ListSource::Feed(Remote {
            address: "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
            expected: Expected {
                measured: Bytes::of(2_300),
                conditional: Unconditional,
            },
        }),
        is_built_in: true,
        every: MONTHLY,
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
        source: ListSource::Feed(Remote {
            address: "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730",
            expected: Expected {
                measured: Bytes::of(28_790),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "icloud-private-relay",
        owner: "iCloud Private Relay",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://mask-api.icloud.com/egress-ip-ranges.csv",
            expected: Expected {
                measured: Bytes::of(12_050_243),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "cloudflare-egress",
        owner: "Cloudflare",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://api.cloudflare.com/local-ip-ranges.csv",
            expected: Expected {
                measured: Bytes::of(5_864_535),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "tor",
        owner: "Tor",
        kind: ListKind::Addresses {
            role: Relay,
            format: AddressFormat::Lines,
        },
        source: ListSource::Feed(Remote {
            address: "https://check.torproject.org/torbulkexitlist",
            expected: Expected {
                measured: Bytes::of(17_775),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://api.nordvpn.com/v1/servers?limit=10000&fields[servers.station]&fields[servers.ipv6_station]",
            expected: Expected {
                measured: Bytes::of(320_568),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://api.mullvad.net/www/relays/all/",
            expected: Expected {
                measured: Bytes::of(296_085),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://serverlist.piaservers.net/vpninfo/servers/v6",
            expected: Expected {
                measured: Bytes::of(171_258),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "pia-gluetun",
        owner: "Private Internet Access",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/private%20internet%20access.json",
            expected: Expected {
                measured: Bytes::of(226_810),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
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
        source: ListSource::Feed(Remote {
            address: "https://api.ivpn.net/v5/servers.json",
            expected: Expected {
                measured: Bytes::of(74_348),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://assets.windscribe.com/serverlist/desktop/1/1",
            expected: Expected {
                measured: Bytes::of(233_861),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://airvpn.org/api/status/",
            expected: Expected {
                measured: Bytes::of(215_061),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://www.ovpn.com/v2/api/client/entry",
            expected: Expected {
                measured: Bytes::of(36_210),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "expressvpn",
        owner: "ExpressVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/expressvpn.json",
            expected: Expected {
                measured: Bytes::of(40_179),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "cyberghost",
        owner: "CyberGhost",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/cyberghost.json",
            expected: Expected {
                measured: Bytes::of(109_876),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "protonvpn",
        owner: "Proton",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/protonvpn.json",
            expected: Expected {
                measured: Bytes::of(653_643),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "surfshark",
        owner: "Surfshark",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/surfshark.json",
            expected: Expected {
                measured: Bytes::of(137_788),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "purevpn",
        owner: "PureVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/purevpn.json",
            expected: Expected {
                measured: Bytes::of(86_022),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "privatevpn",
        owner: "PrivateVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privatevpn.json",
            expected: Expected {
                measured: Bytes::of(18_916),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "privado",
        owner: "PrivadoVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/privado.json",
            expected: Expected {
                measured: Bytes::of(32_937),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "vpnsecure",
        owner: "VPNSecure",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/vpnsecure.json",
            expected: Expected {
                measured: Bytes::of(13_074),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "fastestvpn",
        owner: "FastestVPN",
        kind: ListKind::Addresses {
            role: Vpn,
            format: GLUETUN_SERVERS,
        },
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/qdm12/gluetun-servers/main/pkg/servers/fastestvpn.json",
            expected: Expected {
                measured: Bytes::of(30_927),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: Some(GLUETUN),
    },
    CatalogueEntry {
        key: "google-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://www.gstatic.com/vpn/geofeed",
            expected: Expected {
                measured: Bytes::of(1_186_032),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "google-fi-vpn",
        owner: "Google",
        kind: ListKind::Addresses {
            role: Vpn,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://www.gstatic.com/fi/bridge/ipgeofeed.txt",
            expected: Expected {
                measured: Bytes::of(981),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://ip-ranges.amazonaws.com/ip-ranges.json",
            expected: Expected {
                measured: Bytes::of(2_754_476),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://www.gstatic.com/ipranges/cloud.json",
            expected: Expected {
                measured: Bytes::of(117_975),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Page {
            page: Remote {
                address: "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
                expected: Expected {
                    measured: Bytes::of(128_298),
                    conditional: Unconditional,
                },
            },
            link: CatalogueLink {
                starts: "https://download.microsoft.com/",
                ends: ".json",
            },
            file: Expected {
                measured: Bytes::of(4_655_501),
                conditional: IfChanged,
            },
        },
        is_built_in: false,
        every: WEEKLY,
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
        source: ListSource::Feed(Remote {
            address: "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
            expected: Expected {
                measured: Bytes::of(236_787),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: WEEKLY,
        credit: None,
    },
    CatalogueEntry {
        key: "digitalocean",
        owner: "DigitalOcean",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://www.digitalocean.com/geo/google.csv",
            expected: Expected {
                measured: Bytes::of(53_437),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "linode",
        owner: "Linode",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://ipgeo.akamai.com/linode-geofeed.csv",
            expected: Expected {
                measured: Bytes::of(192_744),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "vultr",
        owner: "Vultr",
        kind: ListKind::Addresses {
            role: Hosting,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://geofeed.constant.com/",
            expected: Expected {
                measured: Bytes::of(20_991),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: DAILY,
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
        source: ListSource::Feed(Remote {
            address: "https://api.cloudflare.com/client/v4/ips",
            expected: Expected {
                measured: Bytes::of(505),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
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
        source: ListSource::Feed(Remote {
            address: "https://api.fastly.com/public-ip-list",
            expected: Expected {
                measured: Bytes::of(451),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: None,
    },
    CatalogueEntry {
        key: "starlink",
        owner: "Starlink",
        kind: ListKind::Addresses {
            role: Satellite,
            format: AddressFormat::Geofeed,
        },
        source: ListSource::Feed(Remote {
            address: "https://geoip.starlinkisp.net/feed.csv",
            expected: Expected {
                measured: Bytes::of(521_300),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "ipverse",
        owner: "ipverse",
        kind: ListKind::Categories,
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json",
            expected: Expected {
                measured: Bytes::of(70_172_159),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: WEEKLY,
        credit: None,
    },
    CatalogueEntry {
        key: "brianhama",
        owner: "brianhama",
        kind: ListKind::HostingNetworks,
        source: ListSource::Feed(Remote {
            address: "https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv",
            expected: Expected {
                measured: Bytes::of(24_159),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: WEEKLY,
        credit: Some(Credit {
            owner: "brianhama",
            text: BRIANHAMA_LICENSE,
        }),
    },
    CatalogueEntry {
        key: "apnic",
        owner: "APNIC",
        kind: ListKind::Shares,
        source: ListSource::Feed(Remote {
            address: "https://stats.labs.apnic.net/aspop/?f=c",
            expected: Expected {
                measured: Bytes::of(3_907_689),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: WEEKLY,
        credit: None,
    },
    CatalogueEntry {
        key: "user-country",
        owner: "ip-location-db",
        kind: ListKind::Countries,
        source: ListSource::Checksummed {
            file: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
                expected: Expected {
                    measured: Bytes::of(7_919_072),
                    conditional: Unconditional,
                },
            },
            checksum: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/checksum/user-country.mmdb.sha256",
                expected: Expected {
                    measured: Bytes::of(84),
                    conditional: IfChanged,
                },
            },
        },
        is_built_in: true,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "origin-asn",
        owner: "ip-location-db",
        kind: ListKind::Networks,
        source: ListSource::Checksummed {
            file: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
                expected: Expected {
                    measured: Bytes::of(10_606_287),
                    conditional: Unconditional,
                },
            },
            checksum: Remote {
                address: "https://github.com/sapics/ip-location-db/releases/download/checksum/origin-asn.mmdb.sha256",
                expected: Expected {
                    measured: Bytes::of(82),
                    conditional: IfChanged,
                },
            },
        },
        is_built_in: true,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "network-tables",
        owner: "Sniffer",
        kind: ListKind::Tables,
        source: ListSource::Feed(Remote {
            address: "https://sniffer.rs/data/network-tables.json",
            expected: Expected {
                measured: Bytes::of(17_011),
                conditional: Unconditional,
            },
        }),
        is_built_in: true,
        every: DAILY,
        credit: None,
    },
    CatalogueEntry {
        key: "dbip-city-lite",
        owner: "DB-IP",
        kind: ListKind::Cities,
        source: ListSource::Monthly {
            prefix: "https://download.db-ip.com/free/dbip-city-lite-",
            suffix: ".mmdb.gz",
            packed: Expected {
                measured: Bytes::of(60_125_343),
                conditional: Unconditional,
            },
            unpacked: Bytes::of(126_873_350),
        },
        is_built_in: false,
        every: Every::Month,
        credit: Some(Credit {
            owner: "DB-IP",
            text: "IP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.",
        }),
    },
    CatalogueEntry {
        key: "ieee-mas",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: ListSource::Feed(Remote {
            address: "https://standards-oui.ieee.org/oui36/oui36.csv",
            expected: Expected {
                measured: Bytes::of(676_450),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-iab",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Small,
        },
        source: ListSource::Feed(Remote {
            address: "https://standards-oui.ieee.org/iab/iab.csv",
            expected: Expected {
                measured: Bytes::of(381_117),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-mam",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Medium,
        },
        source: ListSource::Feed(Remote {
            address: "https://standards-oui.ieee.org/oui28/mam.csv",
            expected: Expected {
                measured: Bytes::of(764_159),
                conditional: Unconditional,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: None,
    },
    CatalogueEntry {
        key: "ieee-oui",
        owner: "IEEE",
        kind: ListKind::Makers {
            size: AssignmentSize::Large,
        },
        source: ListSource::Feed(Remote {
            address: "https://standards-oui.ieee.org/oui/oui.csv",
            expected: Expected {
                measured: Bytes::of(3_875_121),
                conditional: IfChanged,
            },
        }),
        is_built_in: false,
        every: MONTHLY,
        credit: None,
    },
];

#[cfg(test)]
pub(crate) mod tests;
