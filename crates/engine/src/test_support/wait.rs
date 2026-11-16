use std::time::{Duration, Instant};

use crate::service::{Changes, View};

pub const PATIENCE: Duration = Duration::from_secs(60);

pub trait Rings {
    fn has_rung_within(&self, longest: Duration) -> bool;
}

impl Rings for Changes {
    fn has_rung_within(&self, longest: Duration) -> bool {
        self.has_woken_within(longest)
    }
}

impl<R: Rings + ?Sized> Rings for &R {
    fn has_rung_within(&self, longest: Duration) -> bool {
        (**self).has_rung_within(longest)
    }
}

pub fn until(rings: &impl Rings, is_done: impl Fn() -> bool) -> bool {
    let now = Instant::now();
    until_deadline(rings, now.checked_add(PATIENCE).unwrap_or(now), is_done)
}

pub fn settle<T>(changes: &Changes, view: &View<T>, is_done: impl Fn(&T) -> bool) -> bool {
    until(changes, || view.read(&is_done))
}

#[must_use]
pub fn has_rung(changes: &Changes) -> bool {
    changes.has_woken_within(PATIENCE)
}

#[must_use]
pub fn has_rung_already(changes: &Changes) -> bool {
    changes.has_woken_within(Duration::ZERO)
}

fn until_deadline(rings: &impl Rings, deadline: Instant, is_done: impl Fn() -> bool) -> bool {
    loop {
        if is_done() {
            return true;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let _ignored = rings.has_rung_within(left);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::thread;
    use std::time::Instant;

    use super::{has_rung, has_rung_already, until, until_deadline};
    use crate::service::Changes;

    #[test]
    fn looks_before_it_waits_so_a_condition_already_true_takes_no_ring() {
        let changes = Changes::default();
        changes.doorbell().ring();
        assert!(until(&changes, || true));
        assert!(has_rung_already(&changes));
    }

    #[test]
    fn looks_again_after_each_ring_until_the_condition_holds() {
        let changes = Changes::default();
        let looks = AtomicU32::new(0);
        let is_done = Arc::new(AtomicBool::new(false));
        let doorbell = changes.doorbell();
        let setter = Arc::clone(&is_done);
        let ringer = thread::spawn(move || {
            setter.store(true, Ordering::Release);
            doorbell.ring();
        });
        assert!(until(&changes, || {
            looks.fetch_add(1, Ordering::Relaxed);
            is_done.load(Ordering::Acquire)
        }));
        ringer.join().expect("the doorbell thread ends");
        assert!((1..=2).contains(&looks.load(Ordering::Relaxed)));
    }

    #[test]
    fn says_no_once_the_deadline_has_passed_after_one_last_look() {
        let changes = Changes::default();
        let looks = AtomicU32::new(0);
        assert!(!until_deadline(&changes, Instant::now(), || {
            looks.fetch_add(1, Ordering::Relaxed);
            false
        }));
        assert_eq!(looks.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn takes_one_ring_and_no_more() {
        let changes = Changes::default();
        assert!(!has_rung_already(&changes));
        changes.doorbell().ring();
        changes.doorbell().ring();
        assert!(has_rung(&changes));
        assert!(!has_rung_already(&changes));
    }
}
