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
pub(crate) mod tests {
    use std::collections::HashSet;
    use std::net::IpAddr;

    use super::{CATALOGUE, CatalogueEntry, GLUETUN, ListKind, ListSource, MONTHLY};
    use crate::cache::FileName;
    use crate::http::HttpsAddress;
    use crate::lists::formats::addresses;

    pub(crate) const EXCERPTS: &[(&str, &str, &str)] = &[
        (
            "steam",
            r#"{"revision":1793736599,"pops":{"ams":{"desc":"Amsterdam (Netherlands)","geo":[4.9,52.37],"relays":[{"ipv4":"155.133.248.36","port_range":[27015,27060]}]}}}"#,
            "155.133.248.36",
        ),
        (
            "icloud-private-relay",
            "172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
            "172.224.226.31",
        ),
        (
            "cloudflare-egress",
            "104.28.88.130/32,ES,ES-MD,Madrid,\n2a09:bac1:180::/64,AD,AD-07,Andorra la Vella,\n",
            "104.28.88.130",
        ),
        ("tor", "171.25.193.25\n80.67.167.81\n", "80.67.167.81"),
        (
            "nordvpn",
            r#"[{"ipv6_station":"","station":"89.35.28.131"}]"#,
            "89.35.28.131",
        ),
        (
            "mullvad",
            r#"[{"hostname":"al-tia-wg-001","ipv4_addr_in":"45.142.26.2","ipv6_addr_in":"2a04:27c0:0:e::f001"},{"ipv4_addr_in":"146.70.141.154","ipv4_v2ray":"146.70.141.155"}]"#,
            "146.70.141.155",
        ),
        (
            "pia",
            "{\"regions\":[{\"servers\":{\"wg\":[{\"ip\":\"158.173.25.24\",\"cn\":\"newyork434\"}]}}]}\n\nZXdPoNfGmU\n",
            "158.173.25.24",
        ),
        (
            "pia-gluetun",
            r#"{"version":1,"timestamp":1793528504,"servers":[{"vpn":"openvpn","region":"AU Adelaide","server_name":"Server-11523-2a","hostname":"au-adelaide.pvt.site","tcp":true,"udp":true,"port_forward":true,"ips":["158.173.121.220","158.173.121.144"]}]}"#,
            "158.173.121.220",
        ),
        (
            "ivpn",
            r#"{"wireguard":[{"hosts":[{"host":"149.22.83.100","local_ip":"172.16.0.1/12","v2ray":"149.22.83.102"}]}],"openvpn":[{"hosts":[{"host":"149.22.83.97"}]}],"config":{"api":{"ips":["198.50.177.220"]}}}"#,
            "149.22.83.97",
        ),
        (
            "windscribe",
            r#"{"data":[{"name":"US Central","nodes":[{"ip":"198.44.138.19","ip2":"198.44.138.20","ip3":"198.44.138.21"}]}]}"#,
            "198.44.138.21",
        ),
        (
            "airvpn",
            r#"{"deprecated_warning":"'ip_entry' and 'ip_entry_alt' are deprecated. Use 'ip_v4_in1' and 'ip_v4_in2' instead.","servers":[{"public_name":"Achernar","country_code":"ch","ip_v4_in1":"185.156.175.170","ip_v4_in2":"185.156.175.172","ip_v4_in3":"185.156.175.173","ip_v4_in4":"185.156.175.174","ip_v6_in1":"2001:ac8:28:8:c4d0:d13a:3b31:4d","ip_v6_in2":"2001:ac8:28:8:55b7:bd13:3330:e8ed","ip_v6_in3":"2001:ac8:28:8:a59c:62d3:7664:de71","ip_v6_in4":"2001:ac8:28:8:e160:155f:6fdd:e281","health":"ok"}]}"#,
            "185.156.175.174",
        ),
        (
            "ovpn",
            r#"{"success":true,"datacenters":[{"slug":"vienna","city":"Vienna","country":"AT","ping_address":"37.120.212.227","servers":[{"ip":"37.120.212.227","ptr":"vpn44.prd.vienna.ovpn.com","name":"VPN44 - Vienna","online":true}]}]}"#,
            "37.120.212.227",
        ),
        (
            "expressvpn",
            r#"{"version":2,"timestamp":1793528432,"servers":[{"vpn":"openvpn","country":"Albania","hostname":"albania-ca-version-2.expressnetw.com","udp":true,"ips":["31.171.152.205","31.171.153.179"]}]}"#,
            "31.171.153.179",
        ),
        (
            "cyberghost",
            r#"{"version":5,"timestamp":1793528432,"servers":[{"vpn":"openvpn","country":"Albania","hostname":"87-1-al.cg-dialup.net","udp":true,"ips":["31.171.152.131","31.171.152.137"]}]}"#,
            "31.171.152.137",
        ),
        (
            "protonvpn",
            r#"{"version":4,"timestamp":1793528514,"servers":[{"vpn":"openvpn","country":"Argentina","city":"Buenos Aires","server_name":"AR#27","hostname":"node-ar-04.protonvpn.net","tcp":true,"udp":true,"stream":true,"port_forward":true,"ips":["149.102.224.161","2a10:9007:3::10"]}]}"#,
            "149.102.224.161",
        ),
        (
            "surfshark",
            r#"{"version":4,"timestamp":1793528535,"servers":[{"vpn":"openvpn","country":"Albania","region":"Europe","city":"Tirana","hostname":"al-tia.prod.surfshark.com","tcp":true,"udp":true,"retroloc":"Albania","ips":["172.216.14.21","172.216.14.211"]}]}"#,
            "172.216.14.211",
        ),
        (
            "purevpn",
            r#"{"version":3,"timestamp":1793934602,"servers":[{"vpn":"openvpn","country":"Afghanistan","region":"Kabul","city":"Kabul","categories":["p2p"],"hostname":"af2-auto-udp-obf.ptoserver.com","udp":true,"udp_ports":[5565,1210],"obfuscated":true,"ips":["172.111.238.8","172.111.238.10"]}]}"#,
            "172.111.238.10",
        ),
        (
            "privatevpn",
            r#"{"version":4,"timestamp":1793528507,"servers":[{"vpn":"openvpn","country":"Argentina","city":"Buenos Aires","hostname":"ar-bue.pvdata.host","tcp":true,"udp":true,"ips":["181.119.160.59"]}]}"#,
            "181.119.160.59",
        ),
        (
            "privado",
            r#"{"version":6,"timestamp":1793528443,"servers":[{"vpn":"openvpn","country":"Albania","city":"Tirana","hostname":"tia-005.vpn.privado.io","udp":true,"ips":["91.148.245.40"]}]}"#,
            "91.148.245.40",
        ),
        (
            "vpnsecure",
            r#"{"version":1,"timestamp":1793528539,"servers":[{"vpn":"openvpn","country":"Australia","city":"Sydney","hostname":"au1.isponeder.com","tcp":true,"udp":true,"ips":["103.75.119.47"]}]}"#,
            "103.75.119.47",
        ),
        (
            "fastestvpn",
            r#"{"version":2,"timestamp":1793528434,"servers":[{"vpn":"openvpn","country":"Australia","city":"Sydney","hostname":"au-stream.jumptoserver.com","tcp":true,"udp":true,"ips":["46.102.153.134"]}]}"#,
            "46.102.153.134",
        ),
        (
            "google-vpn",
            "# <pre>\n136.23.48.0/25,US,US-NY,New York City,\n2606:40:2950::/54,US,,,\n# </pre>\n",
            "136.23.48.1",
        ),
        (
            "google-fi-vpn",
            "# Google Fi VPN Geofeed. Last updated: 2026-06-18T17:39:37.\n# Self-published Geofeed as defined in RFC 8805.\n192.104.160.0/26,US,US-WA,,\n2605:ef80:4000::/48,US,US-WA,,\n",
            "192.104.160.0",
        ),
        (
            "aws",
            r#"{"syncToken":"1794052025","prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2"}],"ipv6_prefixes":[{"ipv6_prefix":"2406:daba:f000::/40"}]}"#,
            "3.5.143.255",
        ),
        (
            "google-cloud",
            r#"{"prefixes":[{"ipv4Prefix":"34.1.208.0/20","scope":"africa-south1"},{"ipv6Prefix":"2600:1900:8000::/44"}]}"#,
            "34.1.223.255",
        ),
        (
            "azure",
            r#"{"values":[{"name":"ActionGroup","properties":{"addressPrefixes":["4.145.74.52/30","2603:1000:4::40/122"]}}]}"#,
            "4.145.74.53",
        ),
        (
            "oracle",
            r#"{"regions":[{"region":"mx-monterrey-1","cidrs":[{"cidr":"40.233.0.0/19","tags":["OCI"]}],"ipv6_cidrs":[{"cidr":"2603:c028:8000::/35"}]}]}"#,
            "40.233.31.255",
        ),
        (
            "digitalocean",
            "5.101.96.0/21,NL,NL-NH,Amsterdam,1098 XH\n",
            "5.101.103.255",
        ),
        (
            "linode",
            "# ip_prefix, alpha2code, region, city, postal_code\n2600:3c00::/32,US,US-TX,Richardson,\n72.14.177.0/24,US,US-TX,Richardson,\n",
            "72.14.177.9",
        ),
        (
            "vultr",
            "# Last Updated: 2026-11-06 21:36:17\n43.224.32.0/22,JP,JP-13,Shinagawa-ku,142-0002\n",
            "43.224.35.255",
        ),
        (
            "cloudflare",
            r#"{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22"],"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"],"etag":"38f79d050aa027e3be3865e495dcc9bc"},"success":true,"errors":[],"messages":[]}"#,
            "103.21.247.255",
        ),
        (
            "fastly",
            r#"{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e40::/32"]}"#,
            "23.235.47.255",
        ),
        (
            "starlink",
            "9.161.65.0/24,CA,CA-NU,Hope Bay,\n",
            "9.161.65.9",
        ),
    ];

    const IPV6_EXCERPTS: &[(&str, &str, &str)] = &[
        (
            "icloud-private-relay",
            "2a02:26f7:b000:4000::/64,US,US-AK,Anchorage,\n",
            "2a02:26f7:b000:4000::1",
        ),
        (
            "cloudflare-egress",
            "2a09:bac1:180::/64,AD,AD-07,Andorra la Vella,\n",
            "2a09:bac1:180::1",
        ),
        (
            "mullvad",
            r#"[{"ipv6_addr_in":"2a04:27c0:0:e::f001"}]"#,
            "2a04:27c0:0:e::f001",
        ),
        (
            "airvpn",
            r#"{"servers":[{"public_name":"Achernar","ip_v6_in1":"2001:ac8:28:8:c4d0:d13a:3b31:4d","ip_v6_in4":"2001:ac8:28:8:e160:155f:6fdd:e281"}]}"#,
            "2001:ac8:28:8:e160:155f:6fdd:e281",
        ),
        ("google-vpn", "2606:40:2950::/54,US,,,\n", "2606:40:2950::1"),
        (
            "google-fi-vpn",
            "2605:ef80:4000::/48,US,US-WA,,\n",
            "2605:ef80:4000::",
        ),
        (
            "protonvpn",
            r#"{"servers":[{"hostname":"node-ar-04.protonvpn.net","ips":["2a10:9007:3::10"]}]}"#,
            "2a10:9007:3::10",
        ),
        (
            "aws",
            r#"{"ipv6_prefixes":[{"ipv6_prefix":"2406:daba:f000::/40"}]}"#,
            "2406:daba:f000::1",
        ),
        (
            "google-cloud",
            r#"{"prefixes":[{"ipv6Prefix":"2600:1900:8000::/44"}]}"#,
            "2600:1900:8000::1",
        ),
        (
            "azure",
            r#"{"values":[{"properties":{"addressPrefixes":["2603:1000:4::40/122"]}}]}"#,
            "2603:1000:4::41",
        ),
        (
            "oracle",
            r#"{"regions":[{"ipv6_cidrs":[{"cidr":"2603:c028:8000::/35"}]}]}"#,
            "2603:c028:8000::1",
        ),
        (
            "digitalocean",
            "2400:6180:0:d0::/64,SG,SG-05,Singapore,627753\n",
            "2400:6180:0:d0::1",
        ),
        (
            "linode",
            "2600:3c00::/32,US,US-TX,Richardson,\n",
            "2600:3c00::1",
        ),
        (
            "vultr",
            "2001:19f0:8000::/38,US,US-WA,Kent,98032\n",
            "2001:19f0:8000::1",
        ),
        (
            "cloudflare",
            r#"{"result":{"ipv4_cidrs":[],"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"]}}"#,
            "2606:4700::1",
        ),
        (
            "fastly",
            r#"{"ipv6_addresses":["2a04:4e40::/32"]}"#,
            "2a04:4e40::1",
        ),
        (
            "starlink",
            "2401:e320::/38,ID,ID-KR,Batam,\n",
            "2401:e320::1",
        ),
    ];

    #[test]
    fn reads_each_address_list_from_an_excerpt_of_its_real_feed() {
        for entry in CATALOGUE {
            let ListKind::Addresses { format, .. } = &entry.kind else {
                continue;
            };
            let (_, excerpt, inside) = EXCERPTS
                .iter()
                .find(|(key, _, _)| *key == entry.key)
                .unwrap_or_else(|| panic!("{} has an excerpt", entry.key));
            let blocks = addresses(format, excerpt.as_bytes()).expect("the excerpt reads");
            let inside: IpAddr = inside.parse().expect("an address");
            assert!(blocks.has_address(inside), "{}", entry.key);
        }
    }

    #[test]
    fn reads_the_ipv6_ranges_of_each_feed_that_publishes_them() {
        for entry in CATALOGUE {
            let ListKind::Addresses { format, .. } = &entry.kind else {
                continue;
            };
            let Some((_, excerpt, inside)) =
                IPV6_EXCERPTS.iter().find(|(key, _, _)| *key == entry.key)
            else {
                continue;
            };
            let blocks = addresses(format, excerpt.as_bytes()).expect("the excerpt reads");
            let inside: IpAddr = inside.parse().expect("an address");
            assert!(blocks.has_address(inside), "{}", entry.key);
        }
    }

    #[test]
    fn names_every_list_by_a_file_name_and_fetches_it_over_https() {
        let mut keys = HashSet::new();
        for entry in CATALOGUE {
            FileName::new(entry.key).expect("the list's key is a file name");
            assert!(keys.insert(entry.key), "{} twice", entry.key);
            let addresses = match &entry.source {
                ListSource::Feed(download) => vec![download.address.to_owned()],
                ListSource::Page { page, .. } => vec![page.address.to_owned()],
                ListSource::Checksummed { file, checksum } => {
                    vec![file.address.to_owned(), checksum.address.to_owned()]
                }
                ListSource::Monthly { prefix, suffix, .. } => {
                    vec![format!("{prefix}2026-11{suffix}")]
                }
            };
            for address in addresses {
                assert_eq!(HttpsAddress::parse_list(&address).err(), None, "{address}");
            }
        }
    }

    #[test]
    fn waits_for_the_capture_to_stop_for_every_list_that_can_pass_five_megabytes() {
        let large: HashSet<&str> = CATALOGUE
            .iter()
            .filter(|entry| entry.is_large())
            .map(|entry| entry.key)
            .collect();
        assert_eq!(
            large,
            HashSet::from([
                "apnic",
                "aws",
                "azure",
                "cloudflare-egress",
                "dbip-city-lite",
                "icloud-private-relay",
                "ieee-oui",
                "ipverse",
                "origin-asn",
                "user-country",
            ])
        );
    }

    #[test]
    fn credits_the_owners_whose_licenses_ask_for_it() {
        let credited: HashSet<&str> = CATALOGUE
            .iter()
            .filter(|entry| entry.credit.is_some())
            .map(|entry| entry.key)
            .collect();
        assert_eq!(
            credited,
            HashSet::from([
                "brianhama",
                "dbip-city-lite",
                "expressvpn",
                "cyberghost",
                "protonvpn",
                "surfshark",
                "purevpn",
                "privatevpn",
                "privado",
                "vpnsecure",
                "fastestvpn",
                "pia-gluetun"
            ])
        );
        let brianhama = CATALOGUE
            .iter()
            .find(|entry| entry.key == "brianhama")
            .and_then(|entry| entry.credit)
            .map(|credit| credit.text)
            .expect("brianhama's notice");
        assert!(brianhama.starts_with("MIT License\n\nCopyright (c) 2025 Brian Hamachek"));
        let gluetun = CATALOGUE
            .iter()
            .find(|entry| entry.key == "expressvpn")
            .and_then(|entry| entry.credit)
            .expect("gluetun's notice");
        assert_eq!(gluetun.owner, "gluetun");
        assert!(
            gluetun
                .text
                .starts_with("MIT License\n\nCopyright (c) 2026 Quentin McGaw")
        );
    }

    #[test]
    fn asks_for_gluetun_lists_each_month_as_gluetun_updates_them() {
        let gluetun: Vec<&CatalogueEntry> = CATALOGUE
            .iter()
            .filter(|entry| entry.credit == Some(GLUETUN))
            .collect();
        assert_eq!(gluetun.len(), 10);
        for entry in gluetun {
            assert_eq!(entry.every, MONTHLY, "{}", entry.key);
        }
    }

    #[test]
    fn credits_match_their_rows_in_the_notices() {
        const NOTICES: &str = include_str!("../../../../docs/reference/notices.md");
        for credit in CATALOGUE.iter().filter_map(|entry| entry.credit) {
            let row = NOTICES
                .lines()
                .filter(|line| line.starts_with("| "))
                .find(|line| {
                    line.split('|')
                        .nth(1)
                        .is_some_and(|owner| owner.trim() == credit.owner)
                })
                .map(|line| line.split('|').nth(2).expect("a credit cell").trim())
                .expect("a row for every credited owner")
                .replace(['<', '>'], "");
            if row.ends_with("below") {
                let heading = format!("### {}'s ", credit.owner);
                let below = NOTICES.split(&heading).nth(1).expect("the notice below");
                let block = below.split("```text\n").nth(1).expect("a fenced notice");
                let text = block.split("\n```").next().expect("a closed notice").trim();
                assert_eq!(
                    text,
                    credit.text.trim(),
                    "{}'s notice differs",
                    credit.owner
                );
            } else {
                assert_eq!(
                    row.trim_end_matches('.'),
                    credit.text.trim_end_matches('.'),
                    "{}'s credit differs from the notices",
                    credit.owner
                );
            }
        }
    }

    #[test]
    fn notices_quote_each_owners_page_or_say_it_states_no_license() {
        const NOTICES: &str = include_str!("../../../../docs/reference/notices.md");
        let data = NOTICES
            .split("## Data\n")
            .nth(1)
            .and_then(|after| after.split("\n## ").next())
            .expect("a data section");
        let rows: Vec<&str> = data
            .lines()
            .filter(|line| line.starts_with("| "))
            .skip(2)
            .collect();
        assert!(rows.len() >= 6);
        for row in rows {
            let says = row
                .split('|')
                .nth(3)
                .expect("a cell for what the owner's page says")
                .trim();
            assert!(
                says.starts_with("No license stated")
                    || (says.starts_with('"') && says.contains("<https://")),
                "{row}"
            );
        }
    }

    #[test]
    fn asks_the_registry_with_the_longest_assignment_first() {
        let sizes: Vec<u32> = CATALOGUE
            .iter()
            .filter_map(|entry| match entry.kind {
                ListKind::Makers { size } => Some(size.bits()),
                _ => None,
            })
            .collect();
        assert!(sizes.len() > 1);
        assert!(
            sizes.is_sorted_by(|first, second| first >= second),
            "{sizes:?}"
        );
    }

    #[test]
    fn measurements_names_the_unpacked_city_list() {
        let unpacked = CATALOGUE
            .iter()
            .find(|entry| entry.key == "dbip-city-lite")
            .and_then(|entry| match &entry.source {
                ListSource::Monthly { unpacked, .. } => Some(unpacked.value()),
                ListSource::Feed(_) | ListSource::Page { .. } | ListSource::Checksummed { .. } => {
                    None
                }
            })
            .expect("the city list is a monthly download");
        assert_eq!(
            crate::test_support::measurement("dbip-city-lite unpacked"),
            Some(unpacked)
        );
    }

    #[test]
    fn ip_data_names_every_list_a_capture_holds_back() {
        const SENTENCE: &str = "- The ten lists a capture holds back are ";
        let sentence = include_str!("../../../../docs/reference/ip-data.md")
            .lines()
            .find_map(|line| line.strip_prefix(SENTENCE))
            .expect("ip-data.md names the lists a capture holds back");
        let line = sentence
            .strip_suffix('.')
            .expect("the sentence ends with a period");
        let with_commas = line.replace(" and ", ", ");
        let mut named: Vec<&str> = with_commas.split(", ").collect();
        named.sort_unstable();
        let mut large: Vec<&str> = CATALOGUE
            .iter()
            .filter(|entry| entry.is_large())
            .map(|entry| entry.key)
            .collect();
        large.sort_unstable();
        assert_eq!(named, large);
    }

    #[test]
    fn measurements_names_the_size_of_each_downloaded_list() {
        for entry in CATALOGUE {
            let sizes = match &entry.source {
                ListSource::Feed(download) => {
                    vec![(entry.key.to_owned(), download.expected.measured)]
                }
                ListSource::Page { page, file, .. } => vec![
                    (format!("{} page", entry.key), page.expected.measured),
                    (format!("{} file", entry.key), file.measured),
                ],
                ListSource::Monthly { packed, .. } => {
                    vec![(entry.key.to_owned(), packed.measured)]
                }
                ListSource::Checksummed { .. } => vec![],
            };
            for (title, measured) in sizes {
                assert_eq!(
                    crate::test_support::measurement(&title),
                    Some(measured.value()),
                    "{title}"
                );
            }
        }
    }

    #[test]
    fn measurements_names_the_file_and_checksum_of_each_checksummed_list() {
        for entry in CATALOGUE {
            let ListSource::Checksummed { file, checksum } = &entry.source else {
                continue;
            };
            assert_eq!(
                crate::test_support::measurement(&format!("{} file", entry.key)),
                Some(file.expected.measured.value()),
                "{}",
                entry.key
            );
            assert_eq!(
                crate::test_support::measurement(&format!("{} checksum", entry.key)),
                Some(checksum.expected.measured.value()),
                "{}",
                entry.key
            );
        }
    }
}
