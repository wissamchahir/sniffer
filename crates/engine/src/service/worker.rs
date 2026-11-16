use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

#[derive(Debug)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    pub(crate) fn flag(&self) -> &AtomicBool {
        &self.0
    }
}

#[derive(Debug)]
pub struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(crate) fn spawn(
        name: &str,
        stack: Option<usize>,
        work: impl FnOnce(&Stop) + Send + 'static,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let given = Stop(Arc::clone(&stop));
        let thread = thread::Builder::new().name(name.to_owned());
        let configured_thread = match stack {
            Some(size) => thread.stack_size(size),
            None => thread,
        };
        configured_thread
            .spawn(move || work(&given))
            .map(|spawned_thread| Self {
                stop,
                thread: Some(spawned_thread),
            })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            drop(thread.join());
        }
    }
}
