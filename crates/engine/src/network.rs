#[cfg(any(test, feature = "testing"))]
mod scripted;
#[cfg(windows)]
mod windows;

#[cfg(any(test, feature = "testing"))]
pub use scripted::{Hold, NO_SERVER, ScriptedNetwork};

#[cfg(windows)]
pub use windows::WindowsConnection;

use std::fmt::Debug;

use crate::connectivity::Reach;
use crate::http::{Exchange, Incoming, Outgoing, Unreached};
use crate::message::Message;
use crate::service::Sink;

pub trait Network: Debug + Send + Sync + 'static {
    fn exchange(&self) -> Result<Box<dyn Exchange>, Message>;

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>>;
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Unplugged;

impl Network for Unplugged {
    fn exchange(&self) -> Result<Box<dyn Exchange>, Message> {
        Ok(Box::new(Self))
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        changes.has_delivered(Reach::Offline);
        Some(Box::new(()))
    }
}

impl Exchange for Unplugged {
    fn exchange(&mut self, _outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, Unreached> {
        Err(Unreached::NoNetwork)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{Network as _, Unplugged};
    use crate::connectivity::Reach;
    use crate::http::{HttpsAddress, Outgoing, Unreached};
    use crate::lock::Recovered as _;
    use crate::service::Sink;

    #[test]
    fn says_offline_and_answers_no_request() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heard);
        let delivered = Unplugged.watch_reach(Sink::new(move |reach| {
            log.lock().recovered().push(reach);
            true
        }));
        assert_eq!(delivered.map(drop), Some(()));
        assert_eq!(heard.lock().recovered().as_slice(), [Reach::Offline]);
        let mut exchange = Unplugged.exchange().expect("an unplugged exchange exists");
        let address =
            HttpsAddress::parse("https://example.com/").expect("the example address is HTTPS");
        let failed = exchange
            .exchange(&Outgoing::new(&address, Vec::new(), Duration::from_secs(1)))
            .err();
        assert_eq!(failed, Some(Unreached::NoNetwork));
    }
}
