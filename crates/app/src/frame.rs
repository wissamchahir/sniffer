use sniffer_engine::capturing::{Capturing, Snapshot};

pub(crate) struct Frame {
    pub(crate) snapshot: Snapshot,
}

impl Frame {
    pub(crate) fn of(capturing: &Capturing) -> Self {
        Self {
            snapshot: capturing.snapshot(),
        }
    }

    pub(crate) fn is_over(&self) -> bool {
        let state = &self.snapshot.state;
        state.is_over()
            && (state.failure().is_some()
                || !self.is_npcap_ready()
                || !self.snapshot.source.is_found())
    }

    pub(crate) fn is_npcap_ready(&self) -> bool {
        matches!(self.snapshot.npcap, Some(Ok(_)))
    }

    pub(crate) fn peer_count(&self) -> usize {
        self.snapshot.peer_count
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use sniffer_engine::adapter::{Absence, CaptureAdapter, Origin};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capturing::{CaptureState, Snapshot, Source};
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};

    use super::Frame;

    const ADMINISTRATORS: Npcap = Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::Administrators,
    };

    fn stopped(npcap: Option<Result<Npcap, NpcapProblem>>, source: Source) -> Frame {
        Frame {
            snapshot: Snapshot {
                npcap,
                source,
                is_following_adapters: true,
                offer: None,
                state: CaptureState::Stopped,
                peer_count: 0,
                packets_before_console_sent: 0,
                addresses_before_console_sent: 0,
                left_out: 0,
                unread_ipv6: 0,
                unread_teredo: 0,
            },
        }
    }

    #[test]
    fn a_stopped_frame_is_over_once_no_adapter_is_left_to_capture() {
        let adapter = CaptureAdapter {
            name: "\\Device\\NPF_{6D1A0C4E-55F1-4E0B-9F3E-2B7A3C8D9E10}".to_owned(),
            description: "Intel(R) Wi-Fi 6 AX201 160MHz".to_owned(),
            network: AddressBlock::new(Ipv4Addr::new(192, 168, 18, 17), 24).expect("a /24 block"),
            origin: Origin::ThisComputer,
        };
        assert!(!stopped(Some(Ok(ADMINISTRATORS)), Source::Found(adapter.clone())).is_over());
        assert!(stopped(Some(Ok(ADMINISTRATORS)), Source::Absent(Absence::NoAdapter)).is_over());
        assert!(stopped(Some(Ok(ADMINISTRATORS)), Source::Unchecked).is_over());
        assert!(
            stopped(
                Some(Ok(ADMINISTRATORS)),
                Source::Unlisted("access denied".to_owned())
            )
            .is_over()
        );
        assert!(stopped(Some(Err(NpcapProblem::Missing)), Source::Found(adapter)).is_over());
    }
}
