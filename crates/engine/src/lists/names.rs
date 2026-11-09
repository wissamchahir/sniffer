use crate::company::{ROCKSTAR_NETWORKS, SONY_NETWORKS};

pub(super) const GAME_NETWORKS: [(&str, &[u32]); 6] = [
    ("Rockstar", ROCKSTAR_NETWORKS),
    ("Sony", SONY_NETWORKS),
    ("Valve", &[32_590]),
    ("Blizzard", &[57_976]),
    ("Riot", &[6_507]),
    ("Bungie", &[394_073]),
];
pub(super) const SATELLITE_NETWORKS: [(&str, &[u32]); 8] = [
    ("Starlink", &[14_593]),
    ("Viasat", &[7_155]),
    ("Hughes", &[6_621, 28_613, 265_705, 17_648]),
    ("Eutelsat", &[29_286, 800]),
    ("SES", &[12_684, 60_725]),
    ("Kacific", &[135_409]),
    ("Yahsat", &[206_283]),
    ("Hispasat", &[197_991]),
];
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
pub(super) const REGISTRY_WORDS: [&str; 6] = ["MOBILE", "H3G", "HI3G", "UMTS", "MBB", "GPRS"];
pub(super) const REGISTRY_WHOLE_WORDS: [&str; 3] = ["3G", "4G", "5G"];

pub(super) fn names_a_fixed_line(host_name: &str) -> bool {
    let host_name = host_name.to_ascii_lowercase();
    FIXED_WORDS.iter().any(|word| host_name.contains(word))
}

pub(super) fn names_a_mobile_line(host_name: &str) -> bool {
    let host_name = host_name.to_ascii_lowercase();
    let host_name = host_name.trim_end_matches('.');
    let has_a_mobile_part = host_name
        .split(|character: char| matches!(character, '.' | '-' | '_') || character.is_ascii_digit())
        .any(|part| MOBILE_PARTS.contains(&part));
    let is_in_a_mobile_domain = MOBILE_DOMAINS.iter().any(|domain| {
        host_name == *domain
            || host_name
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.'))
    });
    has_a_mobile_part || is_in_a_mobile_domain
}

pub(super) fn registers_a_mobile_network(text: &str) -> bool {
    let text = text.to_ascii_uppercase();
    REGISTRY_WORDS.iter().any(|word| text.contains(word))
        || text
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|word| REGISTRY_WHOLE_WORDS.contains(&word))
}
