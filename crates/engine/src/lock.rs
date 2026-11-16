use std::sync::{LockResult, PoisonError};

pub trait Recovered<T> {
    #[must_use]
    fn recovered(self) -> T;
}

impl<T> Recovered<T> for LockResult<T> {
    fn recovered(self) -> T {
        self.unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::thread;

    use super::Recovered as _;

    #[test]
    fn takes_a_lock_that_no_one_poisoned() {
        let lock = Mutex::new(4_i32);
        *lock.lock().recovered() += 1_i32;
        assert_eq!(*lock.lock().recovered(), 5_i32);
    }

    #[test]
    fn takes_a_lock_whose_holder_panicked() {
        let lock = Mutex::new(4_i32);
        let panic = thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let mut guard = lock.lock().recovered();
                *guard += 1_i32;
                panic!("the holder panicked");
            });
            holder.join().expect_err("the holder panicked")
        });
        assert_eq!(
            panic.downcast_ref::<&str>(),
            Some(&"the holder panicked"),
            "the holder panicked with its own message"
        );
        assert!(lock.is_poisoned(), "the lock is poisoned");
        assert_eq!(
            *lock.lock().recovered(),
            5_i32,
            "the guard keeps what the holder wrote"
        );
    }
}
