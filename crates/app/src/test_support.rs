use sniffer_engine::lookups::{DnsReply, LookupSystem, Question};
use sniffer_engine::service::Sink;

pub(crate) const UNPLUGGED: &str = "Sniffer looks nothing up without a network";

pub(crate) struct UnpluggedLookups;

impl LookupSystem for UnpluggedLookups {
    fn resolve(&self, _question: &Question, reply: Sink<DnsReply>) {
        let _ = reply.has_delivered(DnsReply::Failed(UNPLUGGED.to_owned()));
    }
}
