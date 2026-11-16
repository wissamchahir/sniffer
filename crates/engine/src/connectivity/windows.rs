use super::Reach;
use crate::notification::ConnectivityChanges;

#[derive(Debug)]
pub(crate) struct ConnectivityWatch {
    _changes: ConnectivityChanges,
}

impl ConnectivityWatch {
    pub(crate) fn start(on_change: impl Fn(Reach) + Send + Sync + 'static) -> Option<Self> {
        let changes = ConnectivityChanges::start(move |hint| {
            on_change(Reach::from_level(hint.ConnectivityLevel));
        })?;
        Some(Self { _changes: changes })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{self, RecvTimeoutError};

    use sniffer_bindings::{
        NetworkConnectivityLevelHintConstrainedInternetAccess, NetworkConnectivityLevelHintHidden,
        NetworkConnectivityLevelHintInternetAccess, NetworkConnectivityLevelHintLocalAccess,
        NetworkConnectivityLevelHintNone, NetworkConnectivityLevelHintUnknown,
    };

    use super::{ConnectivityWatch, Reach};
    use crate::notification::ConnectivityChanges;

    #[test]
    fn reads_each_level_as_windows_defines_it() {
        let reaches = [
            NetworkConnectivityLevelHintUnknown,
            NetworkConnectivityLevelHintNone,
            NetworkConnectivityLevelHintLocalAccess,
            NetworkConnectivityLevelHintInternetAccess,
            NetworkConnectivityLevelHintConstrainedInternetAccess,
            NetworkConnectivityLevelHintHidden,
        ]
        .map(Reach::from_level);
        assert_eq!(
            reaches,
            [
                Reach::Unknown,
                Reach::Offline,
                Reach::LocalOnly,
                Reach::Internet,
                Reach::CaptivePortal,
                Reach::Hidden,
            ]
        );
    }

    #[test]
    fn reports_the_level_windows_reports_as_soon_as_it_starts() {
        let (level_sender, level_receiver) = mpsc::channel();
        let changes = ConnectivityChanges::start(move |hint| {
            level_sender
                .send(hint.ConnectivityLevel)
                .unwrap_or_default();
        })
        .expect("Windows accepts the connectivity changes");
        let level = level_receiver
            .recv_timeout(crate::test_support::PATIENCE)
            .expect("Windows reports its level");
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            sender.send(reach).unwrap_or_default();
        })
        .expect("Windows accepts the connectivity watch");
        assert_eq!(
            receiver.recv_timeout(crate::test_support::PATIENCE),
            Ok(Reach::from_level(level))
        );
        drop(watch);
        drop(changes);
    }

    #[test]
    fn releases_its_callback_once_stopped() {
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            sender.send(reach).unwrap_or_default();
        })
        .expect("Windows accepts the connectivity watch");
        receiver
            .recv_timeout(crate::test_support::PATIENCE)
            .expect("the watch reports a reach");
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(crate::test_support::PATIENCE).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }

    #[test]
    fn returns_from_a_drop_inside_its_own_callback_then_releases_it() {
        let (watch_sender, watch_receiver) = mpsc::channel::<ConnectivityWatch>();
        let watch_receiver = Mutex::new(watch_receiver);
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |_| {
            let own_watch = watch_receiver
                .lock()
                .map(|watch_receiver| watch_receiver.recv_timeout(crate::test_support::PATIENCE));
            if let Ok(Ok(own_watch)) = own_watch {
                drop(own_watch);
                sender.send(()).unwrap_or_default();
            }
        })
        .expect("Windows accepts the connectivity watch");
        watch_sender
            .send(watch)
            .expect("the callback holds the receiver");
        drop(watch_sender);
        assert_eq!(receiver.recv_timeout(crate::test_support::PATIENCE), Ok(()));
        assert_eq!(
            receiver.recv_timeout(crate::test_support::PATIENCE),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn keeps_sniffer_running_over_the_internet_when_its_callback_panics() {
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            sender.send(reach).unwrap_or_default();
            panic!("a callback that panics");
        })
        .expect("Windows accepts the connectivity watch");
        assert_eq!(
            receiver.recv_timeout(crate::test_support::PATIENCE),
            Ok(Reach::Internet)
        );
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(crate::test_support::PATIENCE).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }
}
