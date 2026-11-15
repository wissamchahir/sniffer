#[cfg(any(test, feature = "test-support"))]
mod scripted;
#[cfg(windows)]
mod windows;

#[cfg(any(test, feature = "test-support"))]
pub use scripted::{Hold, NO_SERVER, ScriptedNetwork};

#[cfg(windows)]
pub use windows::WindowsNetwork;

use crate::connectivity::Reach;
use crate::http::{Exchange, Incoming, Outgoing};
use crate::service::Sink;

const UNPLUGGED: &str = "Sniffer looks nothing up without a network";

pub trait Network: Send + Sync + 'static {
    fn exchange(&self) -> Result<Box<dyn Exchange>, String>;

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>>;
}

pub struct UnpluggedNetwork;

impl Network for UnpluggedNetwork {
    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        Ok(Box::new(Self))
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        changes.has_delivered(Reach::Offline);
        Some(Box::new(()))
    }
}

impl Exchange for UnpluggedNetwork {
    fn exchange(&mut self, _outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
        Err(UNPLUGGED.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use super::{Network, UnpluggedNetwork};
    use crate::connectivity::Reach;
    use crate::http::{HttpsAddress, Outgoing};
    use crate::service::Sink;

    #[test]
    fn says_offline_and_answers_no_request() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heard);
        let delivered = UnpluggedNetwork.watch_reach(Sink::new(move |reach| {
            log.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(reach);
            true
        }));
        assert!(delivered.is_some());
        assert_eq!(
            heard
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_slice(),
            [Reach::Offline]
        );
        let mut exchange = UnpluggedNetwork
            .exchange()
            .expect("an unplugged exchange exists");
        let address =
            HttpsAddress::parse("https://example.com/").expect("the example address is HTTPS");
        let failed = exchange
            .exchange(&Outgoing::new(&address, Vec::new(), Duration::from_secs(1)))
            .err();
        assert_eq!(
            failed,
            Some("Sniffer looks nothing up without a network".to_owned())
        );
    }
}
