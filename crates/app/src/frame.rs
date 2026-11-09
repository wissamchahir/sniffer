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
    use std::time::{Duration, Instant};

    use sniffer_engine::npcap::NpcapProblem;
    use sniffer_engine::sniffer::Sniffer;

    use super::Frame;
    use crate::capture::tests::{IntoParts, Opening, TestCapture, wi_fi};
    use crate::waiting;

    fn frame_of(computer: TestCapture) -> Frame {
        let sniffer = Sniffer::assemble(computer.parts(), None).expect("the Sniffer starts");
        let waited = waiting::until(
            &sniffer.changes,
            &sniffer.capture,
            Some(Instant::now() + Duration::from_secs(5)),
            &|| false,
            |capturing| capturing.is_settled().then_some(Frame::of(capturing)),
        );
        let frame = waited
            .ready("the capture stopped")
            .expect("the capture settles");
        assert!(sniffer.stop().is_ok());
        frame
    }

    #[test]
    fn a_stopped_frame_is_over_once_no_adapter_is_left_to_capture() {
        let adapter = wi_fi();
        assert!(!frame_of(TestCapture::with(vec![adapter.clone()], Opening::Panics)).is_over());
        assert!(frame_of(TestCapture::with(Vec::new(), Opening::Panics)).is_over());
        let unlisted = TestCapture::with(vec![adapter.clone()], Opening::Panics);
        *unlisted.shared.adapters.lock().expect("the adapters") =
            Err(sniffer_engine::adapter::ListFailure::Npcap(
                sniffer_engine::message::Message::new("access denied"),
            ));
        assert!(frame_of(unlisted).is_over());
        assert!(frame_of(TestCapture::with(vec![adapter], Opening::Panics).unchecked()).is_over());
        assert!(
            frame_of(
                TestCapture::with(Vec::new(), Opening::Panics).refusing(NpcapProblem::Missing)
            )
            .is_over()
        );
    }
}
