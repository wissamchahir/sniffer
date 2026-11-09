use sniffer_engine::lookups::{DnsReply, HostnameFailure, LookupSystem, Question};
use sniffer_engine::service::Sink;

pub(crate) struct UnpluggedLookups;

impl LookupSystem for UnpluggedLookups {
    fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
        let _ = reply.has_delivered(DnsReply::Failed(HostnameFailure::NoResult));
    }
}
