use std::sync::{Arc, Mutex, PoisonError};

use super::Network;
use crate::connectivity::{ConnectivityWatch, Reach};
use crate::http::{Exchange, WinHttp};
use crate::service::Sink;

pub struct WindowsNetwork {
    reach: Arc<Mutex<Heard>>,
    watch: Mutex<Option<ConnectivityWatch>>,
}

#[derive(Default)]
struct Heard {
    reach: Option<Reach>,
    sinks: Vec<Sink<Reach>>,
}

impl WindowsNetwork {
    #[must_use]
    pub fn open() -> Self {
        let reach = Arc::new(Mutex::new(Heard::default()));
        let heard = Arc::clone(&reach);
        let watch = ConnectivityWatch::start(move |reach| {
            let sinks = {
                let mut heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
                heard.reach = Some(reach);
                heard.sinks.clone()
            };
            for sink in sinks {
                sink.has_delivered(reach);
            }
        });
        Self {
            reach,
            watch: Mutex::new(watch),
        }
    }
}

impl Network for WindowsNetwork {
    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        WinHttp::open().map(|http| -> Box<dyn Exchange> { Box::new(http) })
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        self.watch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()?;
        let mut heard = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
        let reach = heard.reach;
        heard.sinks.push(changes.clone());
        drop(heard);
        if let Some(reach) = reach {
            changes.has_delivered(reach);
        }
        Some(Box::new(Arc::clone(&self.reach)))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::WindowsNetwork;
    use crate::connectivity::Reach;
    use crate::network::Network;
    use crate::service::Sink;

    #[test]
    fn opens_windows_http_and_hands_both_of_its_hears_every_reach_over_the_internet() {
        let network = WindowsNetwork::open();
        assert_eq!(network.exchange().map(|_| ()), Ok(()));
        let (heard, hearing) = mpsc::channel();
        let reporting = heard.clone();
        let first = network.watch_reach(Sink::new(move |reach| reporting.send(reach).is_ok()));
        let second = network.watch_reach(Sink::new(move |reach| heard.send(reach).is_ok()));
        assert_eq!(first.map(drop), Some(()));
        assert_eq!(second.map(drop), Some(()));
        assert_eq!(
            hearing.recv_timeout(crate::test_support::PATIENCE),
            Ok(Reach::Internet)
        );
        assert_eq!(
            hearing.recv_timeout(crate::test_support::PATIENCE),
            Ok(Reach::Internet)
        );
    }
}
