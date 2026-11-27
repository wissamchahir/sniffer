use std::sync::{Arc, Mutex};

use super::Network;
use crate::connectivity::{ConnectivityWatch, Reach};
use crate::http::{Exchange, WindowsExchange};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::service::Sink;

#[derive(Debug)]
pub struct WindowsConnection {
    reach: Arc<Mutex<Heard>>,
    watch: Mutex<Option<ConnectivityWatch>>,
}

#[derive(Debug, Default)]
struct Heard {
    reach: Option<Reach>,
    sinks: Vec<Sink<Reach>>,
}

impl WindowsConnection {
    #[must_use]
    pub fn open() -> Self {
        let shared = Arc::new(Mutex::new(Heard::default()));
        let heard = Arc::clone(&shared);
        let watch = ConnectivityWatch::start(move |reach| {
            let sinks = {
                let mut locked_heard = heard.lock().recovered();
                locked_heard.reach = Some(reach);
                locked_heard.sinks.clone()
            };
            for sink in sinks {
                sink.has_delivered(reach);
            }
        });
        Self {
            reach: shared,
            watch: Mutex::new(watch),
        }
    }
}

impl Network for WindowsConnection {
    fn exchange(&self) -> Result<Box<dyn Exchange>, Message> {
        WindowsExchange::open().map(|http| -> Box<dyn Exchange> { Box::new(http) })
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        self.watch.lock().recovered().as_ref()?;
        let mut heard = self.reach.lock().recovered();
        let reach = heard.reach;
        heard.sinks.push(changes.clone());
        drop(heard);
        if let Some(current_reach) = reach {
            changes.has_delivered(current_reach);
        }
        Some(Box::new(Arc::clone(&self.reach)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::WindowsConnection;
    use crate::connectivity::Reach;
    use crate::network::Network as _;
    use crate::service::Sink;
    use crate::testing::PATIENCE;

    #[test]
    fn opens_windows_http_and_hands_both_of_its_hears_every_reach_over_the_internet() {
        let network = WindowsConnection::open();
        assert_eq!(network.exchange().map(|_| ()), Ok(()));
        let (heard, hearing) = mpsc::channel();
        let reporting = heard.clone();
        let first = network.watch_reach(Sink::new(move |reach| reporting.send(reach).is_ok()));
        let second = network.watch_reach(Sink::new(move |reach| heard.send(reach).is_ok()));
        assert_eq!(first.map(drop), Some(()));
        assert_eq!(second.map(drop), Some(()));
        assert_eq!(hearing.recv_timeout(PATIENCE), Ok(Reach::Internet));
        assert_eq!(hearing.recv_timeout(PATIENCE), Ok(Reach::Internet));
    }
}
