use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use super::{Letter, Service};
use crate::lock::Recovered as _;
use crate::test_support;
use crate::test_support::PATIENCE;

thread_local! {
    static HERE: RefCell<Option<Here>> = const { RefCell::new(None) };
}

pub(crate) struct Stepping {
    advance: Box<dyn Fn(Duration) + Send + Sync>,
    services: Mutex<Vec<Box<dyn Follower>>>,
}

#[derive(Debug, Default)]
pub(crate) struct Presence(Mutex<Whereabouts>);

#[derive(Debug, Default)]
struct Whereabouts {
    is_outside: bool,
    has_left: bool,
    next_asker: u64,
    askers: Vec<(u64, Sender<()>)>,
}

enum Asked {
    Left,
    Outside,
    Waiting(u64),
}

#[derive(Clone)]
enum Here {
    Service(Arc<Presence>),
    Errand {
        errands: Arc<AtomicU64>,
        ring: Arc<dyn Fn() + Send + Sync>,
    },
}

pub(crate) struct Entered(Option<Here>);

impl Drop for Entered {
    fn drop(&mut self) {
        let earlier = self.0.take();
        HERE.with(|here| here.replace(earlier));
    }
}

impl Presence {
    fn whereabouts(&self) -> MutexGuard<'_, Whereabouts> {
        self.0.lock().recovered()
    }

    pub(crate) fn leave(&self) {
        let mut whereabouts = self.whereabouts();
        whereabouts.has_left = true;
        whereabouts.askers.clear();
    }

    fn go_outside(&self) {
        let mut whereabouts = self.whereabouts();
        whereabouts.is_outside = true;
        for (_, asker) in whereabouts.askers.drain(..) {
            asker.send(()).unwrap_or_default();
        }
    }

    fn come_back_inside(&self) {
        self.whereabouts().is_outside = false;
    }

    fn ask(&self, answered: &Sender<()>) -> Asked {
        let mut whereabouts = self.whereabouts();
        if whereabouts.has_left {
            return Asked::Left;
        }
        if whereabouts.is_outside {
            return Asked::Outside;
        }
        let asker = whereabouts.next_asker;
        whereabouts.next_asker = asker.wrapping_add(1);
        whereabouts.askers.push((asker, answered.clone()));
        Asked::Waiting(asker)
    }

    fn forget(&self, asker: u64) {
        self.whereabouts()
            .askers
            .retain(|(waiting, _)| *waiting != asker);
    }
}

trait Follower: Send {
    fn is_running_once_settled(&self) -> bool;
}

struct Followed<S: Service> {
    letters: SyncSender<Letter<S>>,
    presence: Arc<Presence>,
}

impl<S: Service> Follower for Followed<S> {
    fn is_running_once_settled(&self) -> bool {
        let (answered, answer) = mpsc::channel();
        let asker = match self.presence.ask(&answered) {
            Asked::Left => return false,
            Asked::Outside => return true,
            Asked::Waiting(asker) => asker,
        };
        let is_running = self.letters.send(Letter::Idle(answered)).is_ok() && {
            let heard = answer.recv_timeout(PATIENCE);
            test_support::gives_up_when(
                heard == Err(RecvTimeoutError::Timeout),
                "a service on a stepped clock stayed busy past the tests' patience",
            );
            heard.is_ok()
        };
        self.presence.forget(asker);
        is_running
    }
}

impl Stepping {
    pub(crate) fn new(advance: impl Fn(Duration) + Send + Sync + 'static) -> Self {
        Self {
            advance: Box::new(advance),
            services: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn follow<S>(&self, letters: SyncSender<Letter<S>>, presence: Arc<Presence>)
    where
        S: Service,
    {
        self.services
            .lock()
            .recovered()
            .push(Box::new(Followed { letters, presence }));
    }

    pub(super) fn receive<T>(
        &self,
        from: &Receiver<T>,
        longest: Duration,
    ) -> Result<T, RecvTimeoutError> {
        match self.once_settled(from) {
            Err(RecvTimeoutError::Timeout) => {
                (self.advance)(longest);
                self.once_settled(from)
            }
            received => received,
        }
    }

    fn once_settled<T>(&self, from: &Receiver<T>) -> Result<T, RecvTimeoutError> {
        match from.try_recv() {
            Ok(received) => return Ok(received),
            Err(TryRecvError::Disconnected) => return Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {}
        }
        self.services
            .lock()
            .recovered()
            .retain(|service| service.is_running_once_settled());
        from.try_recv().map_err(|error| match error {
            TryRecvError::Empty => RecvTimeoutError::Timeout,
            TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
        })
    }
}

fn enter(here: Here) -> Entered {
    Entered(HERE.with(|current| current.replace(Some(here))))
}

pub(crate) fn enter_service(presence: &Arc<Presence>) -> Entered {
    enter(Here::Service(Arc::clone(presence)))
}

pub(crate) fn enter_errand(
    errands: &Arc<AtomicU64>,
    ring: &Arc<dyn Fn() + Send + Sync>,
) -> Entered {
    enter(Here::Errand {
        errands: Arc::clone(errands),
        ring: Arc::clone(ring),
    })
}

pub fn waiting_outside<T>(work: impl FnOnce() -> T) -> T {
    match HERE.with(|here| here.borrow().clone()) {
        None => work(),
        Some(Here::Errand { errands, ring }) => {
            errands.fetch_sub(1, Ordering::SeqCst);
            ring();
            let done = work();
            errands.fetch_add(1, Ordering::SeqCst);
            done
        }
        Some(Here::Service(presence)) => {
            presence.go_outside();
            let done = work();
            presence.come_back_inside();
            done
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::mpsc;

    use super::{Followed, Follower as _, Presence};
    use crate::service::{Moment, Service};

    struct Still;

    impl Service for Still {
        type Command = ();
        type Event = ();
        type State = ();

        const THREAD: &str = "still";

        fn command(&mut self, (): (), _now: Moment) {}

        fn event(&mut self, (): (), _now: Moment) {}
    }

    #[test]
    fn lets_go_at_once_of_a_service_that_left_before_its_letters_closed() {
        let presence = Arc::new(Presence::default());
        presence.leave();
        let (letters, _still_open) = mpsc::sync_channel(1);
        let followed = Followed::<Still> { letters, presence };
        assert!(!followed.is_running_once_settled());
    }
}
