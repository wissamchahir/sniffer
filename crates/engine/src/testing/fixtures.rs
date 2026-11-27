pub const CLOUDFLARE: &[u8] = br#"{"result":{"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22"],"ipv6_cidrs":[],"etag":"38f79d050aa027e3be3865e495dcc9bc"},"success":true,"errors":[],"messages":[]}"#;
pub const CLOUDFLARE_ONE_NETWORK: &[u8] =
    br#"{"result":{"ipv4_cidrs":["173.245.48.0/20"],"ipv6_cidrs":[]},"success":true}"#;
pub const CLOUDFLARE_NONE: &[u8] =
    br#"{"result":{"ipv4_cidrs":[],"ipv6_cidrs":[]},"success":true}"#;
pub const COUNTRIES: &[u8] = include_bytes!("../location/test-countries.mmdb");
pub const COUNTRIES_V6: &[u8] = include_bytes!("../location/test-countries-v6.mmdb");
pub const NETWORKS: &[u8] = include_bytes!("../location/test-networks.mmdb");
pub const NETWORKS_V6: &[u8] = include_bytes!("../location/test-networks-v6.mmdb");
pub const NETWORKS_V6_GAME: &[u8] = include_bytes!("../location/test-networks-v6-game.mmdb");
pub const NETWORKS_V6_SHARED_GAME: &[u8] =
    include_bytes!("../location/test-networks-v6-shared.mmdb");
pub const CITIES: &[u8] = include_bytes!("../lists/test-cities.mmdb");
pub const CITIES_V6: &[u8] = include_bytes!("../lists/test-cities-v6.mmdb");
pub const CITIES_CITY_ONLY: &[u8] = include_bytes!("../lists/test-cities-city-only.mmdb");
pub const CITIES_NAMELESS: &[u8] = include_bytes!("../lists/test-cities-nameless.mmdb");
pub const CITIES_ATLAS: &[u8] = include_bytes!("../lists/test-cities-atlas.mmdb");
pub const CITIES_ZONES: &[u8] = include_bytes!("../lists/test-cities-zones.mmdb");

#[must_use]
pub fn looping(database: &[u8]) -> Vec<u8> {
    let tree_bytes = maxminddb::Reader::from_source(database).map_or(0, |reader| {
        let metadata = reader.metadata();
        usize::try_from(metadata.node_count)
            .unwrap_or(0)
            .saturating_mul(usize::from(metadata.record_size))
            / 4
    });
    database
        .iter()
        .enumerate()
        .map(|(place, byte)| if place < tree_bytes { 0 } else { *byte })
        .collect()
}
