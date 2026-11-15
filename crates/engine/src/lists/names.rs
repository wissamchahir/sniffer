use crate::company::{ROCKSTAR_NETWORKS, SONY_NETWORKS};

pub(super) const GAME_NETWORKS: [(&str, &[u32]); 6] = [
    ("Rockstar", ROCKSTAR_NETWORKS),
    ("Sony", SONY_NETWORKS),
    ("Valve", &[32_590]),
    ("Blizzard", &[57_976]),
    ("Riot", &[6_507]),
    ("Bungie", &[394_073]),
];
pub(super) const VPN_NETWORKS: [(&str, &[u32]); 6] = [
    ("Mullvad", &[216_025]),
    ("Proton", &[209_103, 199_218, 208_172]),
    ("Windscribe", &[397_540]),
    ("IVPN", &[203_619]),
    ("IPVanish", &[46_253]),
    ("NoPing", &[403_010]),
];
pub(super) const SATELLITE_NETWORKS: [(&str, &[u32]); 14] = [
    ("Starlink", &[14_593]),
    ("Viasat", &[7_155]),
    ("Hughes", &[6_621, 28_613, 265_705, 17_648]),
    ("Eutelsat", &[29_286, 800]),
    ("SES", &[12_684, 60_725]),
    ("Kacific", &[135_409]),
    ("Yahsat", &[206_283, 208_428]),
    ("Hispasat", &[197_991, 39_151]),
    ("Avanti", &[39_356]),
    ("Inmarsat", &[31_515]),
    ("Marlink", &[5_377]),
    ("Speedcast", &[4_913, 5_666]),
    ("Panasonic Avionics", &[64_294]),
    ("Hispamar", &[28_273]),
];
pub(super) const HOSTING_NETWORKS: [(&str, &[u32]); 4] = [
    ("Gcore", &[199_524, 202_422]),
    ("Alibaba Cloud", &[37_963]),
    ("Fly.io", &[40_509]),
    ("DigitalOcean", &[393_406, 46_652]),
];
pub(super) const MOBILE_NETWORKS: [(&str, &[u32]); 6] = [
    ("Three UK", &[206_067]),
    ("WindTre", &[24_608]),
    ("Vodafone Turkey", &[15_897]),
    ("T-Mobile", &[6_614]),
    ("Telcel", &[28_403]),
    ("Boost Mobile", &[398_378]),
];
pub(super) const EDUCATION_NETWORKS: [(&str, &[u32]); 2] = [("Jisc", &[786]), ("SURF", &[1_103])];
pub(super) const ISP_NETWORKS: [(&str, &[u32]); 1] =
    [("Comcast", &[33_654, 33_655, 33_656, 33_665])];
pub(super) const STARLINK_NETWORKS: [u32; 3] = [14_593, 27_277, 45_700];
pub(super) const NON_EDUCATION_NETWORKS: [u32; 2] = [11_830, 200_702];
pub(super) const HOSTING_SHARE_BELOW_HUNDREDTHS_OF_A_PERCENT: u32 = 100;
pub(super) const FLAGGED_HOSTING_SHARE_UP_TO_HUNDREDTHS_OF_A_PERCENT: u32 = 300;
pub(super) const MOBILE_PARTS: [&str; 3] = ["mobile", "wireless", "mbb"];
pub(super) const MOBILE_DOMAINS: [&str; 4] = [
    "myvzw.com",
    "mycingular.net",
    "threembb.co.uk",
    "coucou-networks.fr",
];
pub(super) const FIXED_WORDS: [&str; 7] = [
    "ftth",
    "dsl",
    "cable",
    "hfc",
    "fixed",
    "bredband",
    "broadband",
];
pub(super) const REGISTRY_WORDS: [&str; 5] = ["MOBILE", "H3G", "HI3G", "UMTS", "GPRS"];
pub(super) const REGISTRY_WHOLE_WORDS: [&str; 6] =
    ["MBB", "MOBILITY", "WIRELESSDATANETWORK", "3G", "4G", "5G"];
pub(super) const NOT_MOBILE_WORDS: [&str; 7] = [
    "AUTOMOBIL",
    "IMMOBIL",
    "INMOBIL",
    "EXXONMOBIL",
    "REISEMOBIL",
    "BYTEMOBILE",
    "SONYMOBILE",
];

pub(super) fn is_a_fixed_line_name(hostname: &str) -> bool {
    let hostname = hostname.to_ascii_lowercase();
    FIXED_WORDS.iter().any(|word| hostname.contains(word))
}

pub(super) fn is_a_mobile_line_name(hostname: &str) -> bool {
    let hostname = hostname.to_ascii_lowercase();
    let hostname = hostname.trim_end_matches('.');
    let has_a_mobile_part = hostname
        .split(|character: char| matches!(character, '.' | '-' | '_') || character.is_ascii_digit())
        .any(|part| MOBILE_PARTS.contains(&part));
    let is_in_a_mobile_domain = MOBILE_DOMAINS.iter().any(|domain| {
        hostname == *domain
            || hostname
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
    });
    has_a_mobile_part || is_in_a_mobile_domain
}

pub(super) fn has_a_mobile_network(text: &str) -> bool {
    let text = text.to_ascii_uppercase();
    let cleared = NOT_MOBILE_WORDS
        .iter()
        .fold(text.clone(), |cleared, word| cleared.replace(word, " "));
    REGISTRY_WORDS.iter().any(|word| cleared.contains(word))
        || text
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|word| REGISTRY_WHOLE_WORDS.contains(&word))
}

#[cfg(test)]
mod tests {
    use super::{
        EDUCATION_NETWORKS, GAME_NETWORKS, HOSTING_NETWORKS, ISP_NETWORKS, MOBILE_NETWORKS,
        SATELLITE_NETWORKS, VPN_NETWORKS,
    };

    const IP_TYPES: &str = include_str!("../../../../docs/concepts/ip-types.md");

    fn documented(heading: &str) -> Vec<(String, Vec<u32>)> {
        IP_TYPES
            .lines()
            .skip_while(|line| *line != heading)
            .skip(1)
            .take_while(|line| !line.starts_with('#'))
            .filter(|line| line.starts_with("| ") && !line.contains("---"))
            .skip(1)
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                let networks = cells[2]
                    .split(", ")
                    .map(|network| {
                        network
                            .strip_prefix("AS")
                            .and_then(|number| number.parse().ok())
                            .unwrap_or_else(|| panic!("{network} in {line}"))
                    })
                    .collect();
                (cells[1].to_owned(), networks)
            })
            .collect()
    }

    fn listed(table: &[(&str, &[u32])]) -> Vec<(String, Vec<u32>)> {
        table
            .iter()
            .map(|(name, networks)| ((*name).to_owned(), networks.to_vec()))
            .collect()
    }

    #[test]
    fn keeps_every_carrier_that_mixes_home_and_mobile_lines_out_of_the_mobile_networks() {
        let mixed: Vec<u32> = documented("#### Carriers that mix home and mobile lines")
            .into_iter()
            .flat_map(|(_, networks)| networks)
            .collect();
        assert!(!mixed.is_empty());
        for (name, networks) in MOBILE_NETWORKS {
            for network in networks {
                assert!(!mixed.contains(network), "{name} AS{network}");
            }
        }
    }

    #[test]
    fn lists_every_company_network_as_the_ip_types_doc_does() {
        for (heading, table) in [
            ("### Game server", &GAME_NETWORKS[..]),
            ("### VPN", &VPN_NETWORKS[..]),
            ("### Satellite", &SATELLITE_NETWORKS[..]),
            ("### Hosting, from published lists", &HOSTING_NETWORKS[..]),
            ("### Mobile", &MOBILE_NETWORKS[..]),
            ("### Education", &EDUCATION_NETWORKS[..]),
            ("### ISP", &ISP_NETWORKS[..]),
        ] {
            assert_eq!(documented(heading), listed(table), "{heading}");
        }
    }
}
