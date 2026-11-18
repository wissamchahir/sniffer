use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::slice;
use std::sync::Arc;
use std::sync::atomic::{self, AtomicBool};
use std::time::{Duration, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;

use super::super::testing::{
    answer, answering, asked_headers, changed, day, kept, month, order, ready, refresh, serving,
    stored,
};
use super::super::{Existing, Index, Refreshed, load};
use super::unpacking::{Capped, Unpacking};
use super::{Refresh, admit, request};
use crate::block::IpRange;
use crate::cache::FileName;
use crate::http::{Conditional, EntityTag, FetchError, Header, Http, HttpsAddress, Validators};
use crate::lists::catalogue::{CATALOGUE, Expected, ListKind, Provider};
use crate::lists::failure::Failure;
use crate::lists::formats::ParseError;
use crate::lists::index::Blocks;
use crate::lists::{Hasher as _, KnownDigests};
use crate::location::{GeoIpError, Locations};
use crate::test_support::catalogue_entry;
use crate::test_support::fixtures::{
    CITIES, CITIES_V6, CLOUDFLARE, CLOUDFLARE_NONE, CLOUDFLARE_ONE_NETWORK, COUNTRIES,
    COUNTRIES_V6, NETWORKS, NETWORKS_V6, looping,
};
use crate::test_support::{Page, ServedPages, clock};

#[test]
fn admits_a_download_only_when_it_holds_enough_records_and_is_not_older() {
    let validators = Validators::default();
    let database = || {
        ListKind::Networks
            .parse(NETWORKS.to_vec())
            .expect("the fixture opens")
    };
    let built = database().built();
    let held = |records, built_at| Existing {
        validators: &validators,
        records,
        built: built_at,
        stamp: None,
    };
    let blocks = |records: usize| {
        let ranges = (0..records)
            .map(|index| {
                let address = u32::try_from(index).expect("a small index");
                let doubled_address = address.saturating_mul(2);
                IpRange::new(
                    Ipv4Addr::from(doubled_address),
                    Ipv4Addr::from(doubled_address),
                )
                .expect("a range")
            })
            .collect();
        Index::Blocks(Blocks::new(ranges))
    };
    let cases = [
        (blocks(0), held(0, None), Err(Failure::Empty)),
        (blocks(0), held(4, None), Err(Failure::Empty)),
        (
            blocks(1),
            held(3, None),
            Err(Failure::TooFew {
                records: 1,
                held: 3,
            }),
        ),
        (blocks(1), held(2, None), Ok(())),
        (blocks(2), held(4, None), Ok(())),
        (
            blocks(4),
            held(9, None),
            Err(Failure::TooFew {
                records: 4,
                held: 9,
            }),
        ),
        (blocks(5), held(10, None), Ok(())),
        (
            blocks(1),
            held(4, None),
            Err(Failure::TooFew {
                records: 1,
                held: 4,
            }),
        ),
        (
            database(),
            held(0, built.map(|built_at| built_at + Duration::from_secs(1))),
            Err(Failure::Older {
                built,
                held: built.map(|built_at| built_at + Duration::from_secs(1)),
            }),
        ),
        (database(), held(0, built), Ok(())),
    ];
    for (index, existing, expected) in cases {
        let records = index.records();
        assert_eq!(admit(&index, &existing), expected, "{records} records");
    }
}

#[test]
fn keeps_a_good_download_and_reads_it_back_at_launch() {
    let (_scratch, shelf, stop, validators) = ready();
    let (mut http, _) = answering(200, CLOUDFLARE);
    let refreshed = refresh(
        &order(catalogue_entry("cloudflare"), 0, &stop, &validators),
        &mut http,
        &shelf,
    );
    let (index, fresh_validators) = changed(refreshed).expect("the list is kept");
    assert_eq!(index.records(), 4);
    assert_eq!(
        fresh_validators.entity_tag.as_ref().map(EntityTag::text),
        Some("\"seven\"")
    );
    assert_eq!(stored(&shelf, "cloudflare").as_deref(), Some(CLOUDFLARE));
    assert_eq!(
        load(catalogue_entry("cloudflare"), &shelf, None)
            .expect("the cache reads")
            .map(|loaded| loaded.records()),
        Some(4)
    );
    assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
}

#[test]
fn asks_whether_a_list_changed_and_keeps_it_when_it_did_not() {
    let (_scratch, shelf, stop, _) = ready();
    let validators = Validators::parse(Some("\"seven\"".to_owned()), None);
    let (mut http, heard) = answering(304, b"");
    let refreshed = refresh(
        &order(catalogue_entry("mullvad"), 566, &stop, &validators),
        &mut http,
        &shelf,
    );
    assert!(matches!(&refreshed, Ok(Refreshed::Unchanged)));
    assert_eq!(
        asked_headers(&heard),
        [vec![Header::IfNoneMatch(
            EntityTag::parse("\"seven\"".to_owned()).expect("a field value")
        )]]
    );
    assert_eq!(shelf.names().expect("the shelf lists"), []);
    assert_eq!(kept(refreshed).map(|(stamp, _)| stamp.is_some()), None);
    assert_eq!(
        changed(refresh(
            &order(catalogue_entry("mullvad"), 566, &stop, &validators),
            &mut http,
            &shelf
        ))
        .map(|(index, _)| index.records()),
        None
    );
}

#[test]
fn leaves_the_last_good_copy_when_a_download_is_refused() {
    let (_scratch, shelf, stop, validators) = ready();
    let (mut http, _) = answering(200, CLOUDFLARE);
    assert!(matches!(
        refresh(
            &order(catalogue_entry("cloudflare"), 0, &stop, &validators),
            &mut http,
            &shelf
        ),
        Ok(Refreshed::Changed { .. })
    ));
    let stopped = AtomicBool::new(true);
    for (status, body, held, stop_flag, failure) in [
        (
            200,
            b"<html>".as_slice(),
            4,
            &stop,
            Failure::Unparsed(ParseError::NotJson { offset: 0 }),
        ),
        (200, CLOUDFLARE_NONE, 0, &stop, Failure::Empty),
        (
            200,
            CLOUDFLARE_ONE_NETWORK,
            4,
            &stop,
            Failure::TooFew {
                records: 1,
                held: 4,
            },
        ),
        (
            503,
            b"".as_slice(),
            4,
            &stop,
            Failure::Fetch(FetchError::Status {
                code: 503,
                wait: None,
            }),
        ),
        (200, CLOUDFLARE, 4, &stopped, Failure::Stopped),
    ] {
        let (mut refused_http, _) = answering(status, body);
        assert_eq!(
            refresh(
                &order(catalogue_entry("cloudflare"), held, stop_flag, &validators),
                &mut refused_http,
                &shelf
            )
            .err(),
            Some(failure)
        );
        assert_eq!(stored(&shelf, "cloudflare").as_deref(), Some(CLOUDFLARE));
        assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
    }
}

#[test]
fn stops_before_asking_and_before_keeping_once_a_capture_starts() {
    let (_scratch, shelf, stopped, validators) = ready();
    stopped.store(true, atomic::Ordering::Release);
    let (mut http, heard) = answering(200, CLOUDFLARE);
    assert_eq!(
        refresh(
            &order(catalogue_entry("cloudflare"), 0, &stopped, &validators),
            &mut http,
            &shelf
        )
        .err(),
        Some(Failure::Stopped)
    );
    assert_eq!(asked_headers(&heard), Vec::<Vec<Header>>::new());
    let mut staged = shelf
        .stage(&FileName::new("cloudflare").expect("a file name"))
        .expect("the shelf stages");
    io::Write::write_all(&mut staged, CLOUDFLARE).expect("the stage writes");
    let written = staged.written().expect("the stage completes");
    let stopped_order = order(catalogue_entry("cloudflare"), 0, &stopped, &validators);
    assert_eq!(
        Refresh::new(&stopped_order, &mut http, &shelf)
            .keep(
                &FileName::new("cloudflare").expect("a file name"),
                written,
                CLOUDFLARE.to_vec()
            )
            .err(),
        Some(Failure::Stopped)
    );
    assert_eq!(shelf.names().expect("the shelf lists"), []);
    let midway = Arc::new(AtomicBool::new(false));
    let pages = ServedPages::default();
    pages.serve_containing(
        "",
        Page::answering(200, CLOUDFLARE).stopping(Arc::clone(&midway)),
    );
    let mut midway_http = Http::new(Box::new(pages));
    assert_eq!(
        refresh(
            &order(catalogue_entry("cloudflare"), 0, &midway, &validators),
            &mut midway_http,
            &shelf
        )
        .err(),
        Some(Failure::Stopped)
    );
    assert_eq!(shelf.names().expect("the shelf lists"), []);
}

#[test]
fn keeps_ipverse_trimmed_to_its_hosting_isp_and_education_networks() {
    let (_scratch, shelf, stop, validators) = ready();
    let networks = br#"[{"asn":1,"metadata":{"category":"isp","handle":"LVLT-1"}},{"asn":2,"metadata":{"category":"education_research"}},{"asn":3,"metadata":{"category":"business"}}]"#;
    let (mut http, _) = answering(200, networks);
    assert!(matches!(
        refresh(
            &order(catalogue_entry("ipverse"), 0, &stop, &validators),
            &mut http,
            &shelf
        ),
        Ok(Refreshed::Changed { .. })
    ));
    assert_eq!(
        stored(&shelf, "ipverse").as_deref(),
        Some(
            br#"[{"asn":1,"metadata":{"category":"isp"}},{"asn":2,"metadata":{"category":"education_research"}}]"#
                .as_slice()
        )
    );
    assert_eq!(
        load(catalogue_entry("ipverse"), &shelf, None)
            .expect("the cache reads")
            .map(|index| index.records()),
        Some(2)
    );
}

#[test]
fn refuses_a_database_older_than_the_one_in_use() {
    let (_scratch, shelf, stop, validators) = ready();
    let index = ListKind::Networks
        .parse(NETWORKS.to_vec())
        .expect("the fixture opens");
    let expected = clock();
    assert_eq!(index.built(), Some(expected));
    let cities = ListKind::Cities
        .parse(CITIES.to_vec())
        .expect("the fixture opens");
    assert_eq!(
        cities.built(),
        Some(UNIX_EPOCH + Duration::from_hours(498_192))
    );
    let iana = catalogue_entry("iana");
    let (mut http, _) = answering(200, b"Address Block,Globally Reachable\n10.0.0.0/8,False\n");
    let mut later = order(iana, 0, &stop, &validators);
    later.held.built = Some(UNIX_EPOCH + Duration::from_secs(1));
    assert_eq!(
        refresh(&later, &mut http, &shelf).err(),
        Some(Failure::Older {
            built: Some(UNIX_EPOCH),
            held: Some(UNIX_EPOCH + Duration::from_secs(1)),
        })
    );
    assert_eq!(
        load(iana, &shelf, None)
            .expect("the cache reads")
            .map(|loaded| loaded.records()),
        None
    );
}

#[test]
fn takes_the_one_file_azures_page_names() {
    let (_scratch, shelf, stop, validators) = ready();
    let link = "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261102.json";
    let page = format!(
        r#"{{"name":"ServiceTags_Public_20261102.json","url":"{link}","size":"4570790"}}<a href="{link}" download="" class="dlcd">"#
    );
    let tags = br#"{"values":[{"properties":{"addressPrefixes":["4.145.74.52/30"]}}]}"#;
    let (mut http, _) = serving(vec![
        ("details.aspx", answer(200, page.as_bytes())),
        ("ServiceTags", answer(200, tags)),
    ]);
    let refreshed = refresh(
        &order(catalogue_entry("azure"), 0, &stop, &validators),
        &mut http,
        &shelf,
    );
    assert_eq!(
        changed(refreshed).map(|(index, _)| index.records()),
        Some(1)
    );
    assert_eq!(stored(&shelf, "azure").as_deref(), Some(tags.as_slice()));
    for bad_page in [
        "<html>no file</html>".to_owned(),
        format!(
            "<a href=\"{link}\"></a><a href=\"https://download.microsoft.com/other.json\"></a>"
        ),
    ] {
        let (mut bad_page_http, _) = serving(vec![
            ("details.aspx", answer(200, bad_page.as_bytes())),
            ("ServiceTags", answer(200, tags)),
        ]);
        assert!(matches!(
            refresh(
                &order(catalogue_entry("azure"), 0, &stop, &validators),
                &mut bad_page_http,
                &shelf
            ),
            Err(Failure::Unparsed(_))
        ));
    }
}

#[test]
fn keeps_a_geoip_file_that_matches_its_published_checksum_under_a_dated_name() {
    let (_scratch, shelf, stop, validators) = ready();
    let origin = catalogue_entry("origin-asn");
    let (mut http, _) = serving(vec![
        ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    let mut held = order(origin, 0, &stop, &validators);
    let old = day("20261101");
    held.held.stamp = Some(&old);
    assert!(matches!(
        refresh(&held, &mut http, &shelf),
        Ok(Refreshed::Changed { .. })
    ));
    let mut newer = order(origin, 0, &stop, &validators);
    let held_stamp = day("20261106");
    newer.held.stamp = Some(&held_stamp);
    let (mut newer_http, _) = serving(vec![
        ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    let refreshed = refresh(&newer, &mut newer_http, &shelf);
    let (stamp, kept) = kept(refreshed).expect("the database is kept");
    assert_eq!(stamp, Some(day("20261107")));
    assert_eq!(
        kept.entity_tag.as_ref().map(EntityTag::text),
        Some("\"seven\"")
    );
    assert_eq!(
        load(origin, &shelf, Some(&day("20261107")))
            .expect("the cache reads")
            .map(|index| index.records()),
        Some(1)
    );
    assert_eq!(
        load(origin, &shelf, None)
            .expect("the cache reads")
            .map(|index| index.records()),
        None
    );
    assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
    let (mut mismatched_http, _) = serving(vec![
        (
            "sha256",
            answer(200, &KnownDigests::published(b"another file")),
        ),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    assert_eq!(
        refresh(&newer, &mut mismatched_http, &shelf).err(),
        Some(Failure::Checksum)
    );
    let (mut unchanged_http, _) = serving(vec![("sha256", answer(304, b""))]);
    let mut conditional = order(origin, 1, &stop, &kept);
    let newest = day("20261107");
    conditional.held.stamp = Some(&newest);
    assert!(matches!(
        refresh(&conditional, &mut unchanged_http, &shelf),
        Ok(Refreshed::Unchanged)
    ));
    assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
}

#[test]
fn says_when_the_download_cannot_be_hashed() {
    let (_scratch, shelf, stop, validators) = ready();
    let (mut http, _) = serving(vec![
        ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    let mut order = order(catalogue_entry("origin-asn"), 0, &stop, &validators);
    order.digest = &|bytes| KnownDigests::refusing().sha256(bytes);
    assert_eq!(
        refresh(&order, &mut http, &shelf).err(),
        Some(Failure::Unhashed)
    );
    assert_eq!(shelf.names().expect("the shelf lists"), []);
}

#[test]
fn keeps_the_old_geoip_file_until_the_ledger_names_the_new_one() {
    let (_scratch, shelf, stop, validators) = ready();
    let origin = catalogue_entry("origin-asn");
    let old = FileName::new("origin-asn-20200101.mmdb").expect("a file name");
    let mut staged = shelf.stage(&old).expect("the shelf stages");
    io::Write::write_all(&mut staged, NETWORKS).expect("the old file writes");
    staged
        .written()
        .expect("the old file syncs")
        .commit()
        .expect("the old file commits");
    let (mut http, _) = serving(vec![
        ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    let mut held = order(origin, 1, &stop, &validators);
    let old_stamp = day("20200101");
    held.held.stamp = Some(&old_stamp);
    assert_eq!(
        kept(refresh(&held, &mut http, &shelf)).map(|(stamp, _)| stamp.is_some()),
        Some(true)
    );
    let names = shelf.names().expect("the shelf lists");
    assert!(names.contains(&old), "{names:?}");
    assert_eq!(names.len(), 2, "{names:?}");
}

#[test]
fn asks_for_each_monthly_packed_file_without_a_validator() {
    let packed: Vec<Expected> = CATALOGUE
        .iter()
        .filter_map(|entry| match entry.source {
            Provider::Monthly { packed, .. } => Some(packed),
            Provider::Feed(_) | Provider::Page { .. } | Provider::Checksummed { .. } => None,
        })
        .collect();
    assert_eq!(packed.len(), 2);
    let address =
        HttpsAddress::parse_list("https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz")
            .expect("an HTTPS address");
    let validators = Validators::parse(Some("\"seven\"".to_owned()), None);
    for expected in packed {
        let request = request(&address, &validators, expected, None);
        assert_eq!(request.conditional, Conditional::Unconditional);
    }
}

#[test]
fn keeps_last_months_city_file_until_this_months_is_published() {
    let (_scratch, shelf, stop, validators) = ready();
    let cities = catalogue_entry("dbip-city-lite");
    let mut packed = GzEncoder::new(Vec::new(), Compression::default());
    io::Write::write_all(&mut packed, CITIES).expect("the fixture packs");
    let packed_bytes = packed.finish().expect("the fixture packs");
    let (mut http, _) = serving(vec![
        ("2026-11", answer(404, b"")),
        ("2026-10", answer(200, &packed_bytes)),
    ]);
    let refreshed = refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf);
    let (latest_stamp, _) = kept(refreshed).expect("last month's file is kept");
    assert_eq!(latest_stamp, Some(month("2026-10")));
    assert_eq!(
        load(cities, &shelf, Some(&month("2026-10")))
            .expect("the cache reads")
            .map(|index| index.records()),
        Some(1)
    );
    let mut held = order(cities, 1, &stop, &validators);
    let last = month("2026-10");
    held.held.stamp = Some(&last);
    let (mut held_http, _) = serving(vec![
        ("2026-11", answer(404, b"")),
        ("2026-10", answer(200, &packed_bytes)),
    ]);
    assert_eq!(
        refresh(&held, &mut held_http, &shelf).err(),
        Some(Failure::NotPublished("2026-11".to_owned()))
    );
    let mut older = order(cities, 1, &stop, &validators);
    let older_stamp = month("2026-09");
    older.held.stamp = Some(&older_stamp);
    let (mut older_http, _) = serving(vec![
        ("2026-11", answer(404, b"")),
        ("2026-10", answer(200, &packed_bytes)),
    ]);
    let (stamp, _) =
        kept(refresh(&older, &mut older_http, &shelf)).expect("last month's file is kept");
    assert_eq!(stamp, Some(month("2026-10")));
    let cut = packed_bytes
        .get(..packed_bytes.len() - 9)
        .expect("a long file");
    let (mut cut_http, _) = serving(vec![("2026-11", answer(200, cut))]);
    assert!(matches!(
        refresh(&held, &mut cut_http, &shelf),
        Err(Failure::Unpacked(_))
    ));
    let mut countries = GzEncoder::new(Vec::new(), Compression::default());
    io::Write::write_all(&mut countries, COUNTRIES).expect("the fixture packs");
    let countries_bytes = countries.finish().expect("the fixture packs");
    let (mut countries_http, _) = serving(vec![("2026-11", answer(200, &countries_bytes))]);
    assert!(matches!(
        refresh(&held, &mut countries_http, &shelf),
        Err(Failure::Unparsed(_))
    ));
    assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
}

#[test]
fn keeps_a_city_file_that_arrived_already_unpacked() {
    let (_scratch, shelf, stop, validators) = ready();
    let cities = catalogue_entry("dbip-city-lite");
    let (mut http, _) = serving(vec![("2026-11", answer(200, CITIES))]);
    let refreshed = refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf);
    let (stamp, _) = kept(refreshed).expect("the unpacked file is kept");
    assert_eq!(stamp, Some(month("2026-11")));
    assert_eq!(
        load(cities, &shelf, Some(&month("2026-11")))
            .expect("the cache reads")
            .map(|index| index.records()),
        Some(1)
    );
}

fn is_mapped(index: &Index) -> bool {
    matches!(index, Index::Cities(cities) if cities.is_mapped())
}

fn placed(index: &Index, address: impl Into<IpAddr>) -> Option<String> {
    let Index::Cities(cities) = index else {
        return None;
    };
    let place = cities.place(address.into())?;
    place.city
}

#[test]
fn maps_the_city_file_and_keeps_answering_while_it_is_replaced_and_removed() {
    let (_scratch, shelf, stop, validators) = ready();
    let cities = catalogue_entry("dbip-city-lite");
    let helsinki = Ipv4Addr::new(1, 2, 3, 4);
    let frankfurt = Ipv6Addr::new(0x2A00, 0x1450, 0x4001, 0x082F, 0, 0, 0, 0x200E);
    let (mut http, _) = serving(vec![
        ("2026-11", answer(404, b"")),
        ("2026-10", answer(200, CITIES)),
    ]);
    let refreshed = refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf);
    let (downloaded, _) = changed(refreshed).expect("last month's file is kept");
    let launched = load(cities, &shelf, Some(&month("2026-10")))
        .expect("the cache reads")
        .expect("the file is there");
    assert!(is_mapped(&downloaded), "a kept download is mapped");
    assert!(is_mapped(&launched), "a saved file is mapped");
    assert_eq!((downloaded.records(), launched.records()), (1, 1));
    let october = FileName::new("dbip-city-lite-2026-10.mmdb").expect("a file name");
    let mut staged = shelf.stage(&october).expect("the shelf stages");
    io::Write::write_all(&mut staged, CITIES_V6).expect("the new file writes");
    staged
        .written()
        .expect("the new file syncs")
        .commit()
        .expect("a mapped file is replaced under its own name");
    let replaced = load(cities, &shelf, Some(&month("2026-10")))
        .expect("the cache reads")
        .expect("the file is there");
    let last = month("2026-10");
    let mut later = order(cities, 1, &stop, &validators);
    later.held.stamp = Some(&last);
    let (mut later_http, _) = serving(vec![("2026-11", answer(200, CITIES_V6))]);
    let (november, _) =
        changed(refresh(&later, &mut later_http, &shelf)).expect("this month's file is kept");
    assert!(is_mapped(&november));
    shelf
        .remove(&october)
        .expect("a mapped file is removed once the ledger names the new one");
    assert_eq!(
        shelf.names().expect("the shelf lists"),
        [FileName::new("dbip-city-lite-2026-11.mmdb").expect("a file name")]
    );
    for old in [&downloaded, &launched] {
        assert_eq!(placed(old, helsinki).as_deref(), Some("Helsinki"));
        assert_eq!(placed(old, frankfurt), None);
    }
    for new in [&replaced, &november] {
        assert_eq!(placed(new, frankfurt).as_deref(), Some("Frankfurt am Main"));
        assert_eq!(placed(new, helsinki), None);
    }
}

fn is_database_mapped(index: &Index) -> bool {
    matches!(index, Index::Database(database) if database.is_mapped())
}

fn answered(index: &Index, key: &'static str, address: impl Into<IpAddr>) -> Option<String> {
    let mut locations = Locations::built_in();
    index.install(key, &mut locations);
    let found = locations.locate(address);
    if key == "origin-asn" {
        found.network.map(|network| network.number.0.to_string())
    } else {
        found.country.map(|country| country.code)
    }
}

#[test]
fn maps_each_geoip_file_and_keeps_answering_while_it_is_replaced_and_removed() {
    let helsinki = Ipv4Addr::new(1, 2, 3, 4);
    let frankfurt = Ipv6Addr::new(0x2A00, 0x1450, 0x4001, 0x082F, 0, 0, 0, 0x200E);
    for (key, stamp, file, old, new) in [
        (
            "origin-asn",
            day("20261101"),
            "origin-asn-20261101.mmdb",
            (NETWORKS, "64500"),
            (NETWORKS_V6, "15169"),
        ),
        (
            "dbip-country-lite",
            month("2026-10"),
            "dbip-country-lite-2026-10.mmdb",
            (COUNTRIES, "FI"),
            (COUNTRIES_V6, "IE"),
        ),
    ] {
        let (_scratch, shelf, _stop, _validators) = ready();
        let entry = catalogue_entry(key);
        let name = FileName::new(file).expect("a file name");
        let put = |bytes: &[u8]| {
            let mut staged = shelf.stage(&name).expect("the shelf stages");
            io::Write::write_all(&mut staged, bytes).expect("the file writes");
            staged
                .written()
                .expect("the file syncs")
                .commit()
                .expect("a mapped file is replaced under its own name");
        };
        put(old.0);
        let launched = load(entry, &shelf, Some(&stamp))
            .expect("the cache reads")
            .expect("the file is there");
        assert!(
            is_database_mapped(&launched),
            "{key}: a saved file is mapped"
        );
        assert_eq!(answered(&launched, key, helsinki).as_deref(), Some(old.1));
        put(new.0);
        let replaced = load(entry, &shelf, Some(&stamp))
            .expect("the cache reads")
            .expect("the file is there");
        assert!(is_database_mapped(&replaced), "{key}");
        shelf
            .remove(&name)
            .expect("a mapped file is removed once the ledger names the new one");
        assert_eq!(shelf.names().expect("the shelf lists"), []);
        assert_eq!(answered(&launched, key, helsinki).as_deref(), Some(old.1));
        assert_eq!(answered(&replaced, key, frankfurt).as_deref(), Some(new.1));
        assert_eq!(answered(&replaced, key, helsinki), None);
    }
}

#[test]
fn maps_a_downloaded_geoip_file_once_it_is_kept() {
    let (_scratch, shelf, stop, validators) = ready();
    let origin = catalogue_entry("origin-asn");
    let (mut http, _) = serving(vec![
        ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
        ("latest/origin-asn", answer(200, NETWORKS)),
    ]);
    let (origin_index, _) = changed(refresh(
        &order(origin, 0, &stop, &validators),
        &mut http,
        &shelf,
    ))
    .expect("the network database is kept");
    assert!(is_database_mapped(&origin_index));
    assert_eq!(origin_index.records(), 1);
    let countries = catalogue_entry("dbip-country-lite");
    let (mut countries_http, _) = serving(vec![("2026-11", answer(200, COUNTRIES))]);
    let (countries_index, _) = changed(refresh(
        &order(countries, 0, &stop, &validators),
        &mut countries_http,
        &shelf,
    ))
    .expect("the country database is kept");
    assert!(is_database_mapped(&countries_index));
    assert_eq!(countries_index.records(), 1);
}

#[test]
fn refuses_a_downloaded_city_file_whose_tree_loops_and_keeps_nothing() {
    let (_scratch, shelf, stop, validators) = ready();
    let cities = catalogue_entry("dbip-city-lite");
    let (mut http, _) = serving(vec![("2026-11", answer(200, &looping(CITIES_V6)))]);
    assert_eq!(
        refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf).err(),
        Some(Failure::Unparsed(ParseError::GeoIp(GeoIpError::Loops)))
    );
    assert_eq!(shelf.names().expect("the shelf lists"), Vec::new());
}

#[test]
fn stops_an_unpacked_file_at_its_ceiling() {
    let mut capped = Capped::recording(Vec::new(), 4);
    assert_eq!(io::Write::write(&mut capped, b"1234").ok(), Some(4));
    assert_eq!(
        io::Write::write(&mut capped, b"5").map_err(|error| error.kind()),
        Err(io::ErrorKind::FileTooLarge)
    );
    assert_eq!(
        io::Write::flush(&mut capped).map_err(|error| error.kind()),
        Ok(())
    );
    assert_eq!(capped.into_inner(), b"1234");
}

#[test]
fn unpacks_a_city_file_that_arrives_one_byte_at_a_time() {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    io::Write::write_all(&mut encoder, CITIES).expect("the fixture packs");
    let packed = encoder.finish().expect("the fixture packs");
    for body in [CITIES, packed.as_slice()] {
        let mut unpacked = Vec::new();
        let mut unpacking = Unpacking::new(&mut unpacked, u64::MAX);
        for byte in body {
            io::Write::write_all(&mut unpacking, slice::from_ref(byte)).expect("each byte writes");
            io::Write::flush(&mut unpacking).expect("each byte flushes");
        }
        unpacking.finish().expect("the body unpacks");
        assert_eq!(unpacked, CITIES);
    }
}

#[test]
fn keeps_a_body_too_short_to_tell_whether_it_is_packed() {
    let mut unpacked = Vec::new();
    let mut unpacking = Unpacking::new(&mut unpacked, u64::MAX);
    io::Write::write_all(&mut unpacking, &[0x1F]).expect("the byte writes");
    io::Write::flush(&mut unpacking).expect("the byte flushes");
    unpacking.finish().expect("the body is kept");
    assert_eq!(unpacked, [0x1F]);
}

#[test]
fn leaves_everything_as_it_was_when_any_step_of_a_source_fails() {
    let (_scratch, shelf, stop, validators) = ready();
    let link = "https://download.microsoft.com/download/ServiceTags_Public_20261102.json";
    let page = format!("<a href=\"{link}\">");
    let busy = || {
        Failure::Fetch(FetchError::Status {
            code: 503,
            wait: None,
        })
    };
    for (key, answers) in [
        ("azure", vec![("details.aspx", answer(503, b""))]),
        (
            "azure",
            vec![
                ("details.aspx", answer(200, page.as_bytes())),
                ("ServiceTags", answer(503, b"")),
            ],
        ),
        ("origin-asn", vec![("sha256", answer(503, b""))]),
        (
            "origin-asn",
            vec![
                ("sha256", answer(200, &KnownDigests::published(NETWORKS))),
                ("latest/origin-asn", answer(503, b"")),
            ],
        ),
        ("dbip-city-lite", vec![("2026-11", answer(503, b""))]),
    ] {
        let (mut http, _) = serving(answers);
        assert_eq!(
            refresh(
                &order(catalogue_entry(key), 0, &stop, &validators),
                &mut http,
                &shelf
            )
            .err(),
            Some(busy()),
            "{key}"
        );
    }
    assert_eq!(shelf.names().expect("the shelf lists"), []);
}

#[test]
fn says_when_the_shelf_cannot_be_written() {
    use std::fs;

    use crate::test_support::Scratch;

    let scratch = Scratch::new();
    let shelf = scratch.shelf("lists").expect("a plain test shelf name");
    fs::create_dir_all(scratch.shelf_folder("lists").join("cloudflare"))
        .expect("a folder where the list belongs");
    let stop = AtomicBool::new(false);
    let validators = Validators::default();
    let (mut http, _) = answering(200, CLOUDFLARE);
    let failure = refresh(
        &order(catalogue_entry("cloudflare"), 0, &stop, &validators),
        &mut http,
        &shelf,
    )
    .err();
    assert!(matches!(failure, Some(Failure::Unsaved(_))), "{failure:?}");
}
