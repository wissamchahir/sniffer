use super::{Trail, Visit, Way};
use crate::filters::{Field, Filters};
use crate::sidebar::Place;
use std::net::{IpAddr, Ipv4Addr};

fn on(place: Place) -> Visit {
    Visit {
        place,
        peer: None,
        filters: Filters::default(),
    }
}

#[test]
fn going_back_and_forward_retraces_the_visits_and_a_new_visit_drops_the_way_forward() {
    let mut trail = Trail::default();
    let peer = Visit {
        peer: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        ..on(Place::Everyone)
    };
    let mut filtered = Filters::default();
    filtered.toggle(Field::Country, "Germany".to_owned());
    let filtering = Visit {
        filters: filtered,
        ..on(Place::Everyone)
    };
    for visit in [
        on(Place::Everyone),
        peer.clone(),
        filtering.clone(),
        filtering,
    ] {
        trail.see(visit);
    }
    assert!(!trail.can_go(Way::Forward));
    assert_eq!(trail.go(Way::Back), Some(peer.clone()));
    assert_eq!(trail.go(Way::Back), Some(on(Place::Everyone)));
    assert_eq!(trail.go(Way::Back), None);
    assert_eq!(trail.go(Way::Forward), Some(peer.clone()));
    trail.see(peer);
    assert!(trail.can_go(Way::Forward));
    trail.see(on(Place::History));
    assert!(!trail.can_go(Way::Forward));
    assert_eq!(
        trail.go(Way::Back),
        Some(Visit {
            peer: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            ..on(Place::Everyone)
        })
    );
}

#[test]
fn the_trail_keeps_the_last_50_visits() {
    let mut trail = Trail::default();
    for last in 0..=60_u8 {
        trail.see(Visit {
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))),
            ..on(Place::Everyone)
        });
    }
    let mut steps = 0_u8;
    let mut oldest = None;
    while let Some(visit) = trail.go(Way::Back) {
        steps += 1;
        oldest = visit.peer;
    }
    assert_eq!(steps, 50);
    assert_eq!(oldest, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10))));
}
