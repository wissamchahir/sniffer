use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

#[cfg(any(test, feature = "testing"))]
use super::Service;
#[cfg(any(test, feature = "testing"))]
use super::mailbox::Letters;
#[cfg(any(test, feature = "testing"))]
use super::stepping::{self, Stepping};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment {
    pub instant: Instant,
    pub wall: SystemTime,
}

#[derive(Clone)]
pub struct Clock {
    read: Arc<dyn Fn() -> Moment + Send + Sync>,
    #[cfg(any(test, feature = "testing"))]
    stepping: Option<Arc<Stepping>>,
}

impl Debug for Clock {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Clock").finish_non_exhaustive()
    }
}

impl Clock {
    #[must_use]
    pub fn system() -> Self {
        Self {
            read: Arc::new(|| Moment {
                instant: Instant::now(),
                wall: SystemTime::now(),
            }),
            #[cfg(any(test, feature = "testing"))]
            stepping: None,
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from(source: impl Fn() -> Moment + Send + Sync + 'static) -> Self {
        Self {
            read: Arc::new(source),
            stepping: None,
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn stepped(
        source: impl Fn() -> Moment + Send + Sync + 'static,
        stepping: Arc<Stepping>,
    ) -> Self {
        Self {
            read: Arc::new(source),
            stepping: Some(stepping),
        }
    }

    pub(crate) fn now(&self) -> Moment {
        (self.read)()
    }

    #[cfg_attr(
        not(any(test, feature = "testing")),
        expect(
            clippy::unused_self,
            reason = "only a stepped clock reads its own state, and a release build has none"
        )
    )]
    pub(crate) fn receive<T>(
        &self,
        from: &Receiver<T>,
        longest: Duration,
    ) -> Result<T, RecvTimeoutError> {
        #[cfg(any(test, feature = "testing"))]
        if let Some(stepping) = &self.stepping {
            return stepping.receive(from, longest);
        }
        from.recv_timeout(longest)
    }

    #[cfg(any(test, feature = "testing"))]
    pub(super) fn follow<S>(&self, letters: Letters<S>, presence: Arc<stepping::Presence>)
    where
        S: Service,
    {
        if let Some(stepping) = &self.stepping {
            stepping.follow(letters, presence);
        }
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::system()
    }
}
