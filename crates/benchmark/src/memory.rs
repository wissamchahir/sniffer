use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST_HELD: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        MOST_HELD.fetch_max(held, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

pub(crate) struct Peak {
    held_before: usize,
}

impl Peak {
    pub(crate) fn begin() -> Self {
        let held_before = HELD.load(Ordering::Relaxed);
        MOST_HELD.store(held_before, Ordering::Relaxed);
        Self { held_before }
    }

    pub(crate) fn most_held(&self) -> usize {
        MOST_HELD
            .load(Ordering::Relaxed)
            .saturating_sub(self.held_before)
    }
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    use super::Peak;

    const BLOCK: usize = 4 * 1024 * 1024;

    #[test]
    fn counts_a_block_held_after_it_begins() {
        let peak = Peak::begin();
        let block = black_box(vec![1_u8; BLOCK]);
        assert!(
            peak.most_held() >= BLOCK,
            "a held block of {BLOCK} bytes went uncounted: {}",
            peak.most_held()
        );
        drop(block);
    }

    #[test]
    fn keeps_the_peak_after_the_block_is_dropped() {
        let peak = Peak::begin();
        drop(black_box(vec![1_u8; BLOCK]));
        assert!(
            peak.most_held() >= BLOCK,
            "the peak fell back to {}",
            peak.most_held()
        );
    }
}
