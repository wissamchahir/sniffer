#[cfg(test)]
mod tests;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

static HELD: AtomicUsize = AtomicUsize::new(0);
static MOST_HELD: AtomicUsize = AtomicUsize::new(0);
static MEASURING: Mutex<()> = Mutex::new(());

#[global_allocator]
static ALLOCATOR: Counting = Counting;

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let held = HELD
            .fetch_add(layout.size(), Ordering::Relaxed)
            .saturating_add(layout.size());
        MOST_HELD.fetch_max(held, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        HELD.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) }
    }
}

pub(crate) struct Peak {
    held_before: usize,
    _measuring: MutexGuard<'static, ()>,
}

impl Peak {
    #[cfg(test)]
    pub(crate) fn begin() -> Self {
        Self::begin_after(|| ()).0
    }

    pub(crate) fn begin_after<Prepared>(prepare: impl FnOnce() -> Prepared) -> (Self, Prepared) {
        let measuring = MEASURING.lock().unwrap_or_else(PoisonError::into_inner);
        let prepared = prepare();
        let held_before = HELD.load(Ordering::Relaxed);
        MOST_HELD.store(held_before, Ordering::Relaxed);
        (
            Self {
                held_before,
                _measuring: measuring,
            },
            prepared,
        )
    }

    pub(crate) fn most_held(&self) -> usize {
        MOST_HELD
            .load(Ordering::Relaxed)
            .saturating_sub(self.held_before)
    }
}
