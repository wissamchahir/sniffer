const fn narrowed(value: i32) -> u16 {
    assert!(
        value.cast_unsigned() >> u16::BITS == 0,
        "the constant fits in sixteen bits"
    );
    #[expect(
        clippy::as_conversions,
        clippy::cast_possible_truncation,
        reason = "the assertion above checks the range when compiling"
    )]
    {
        value.cast_unsigned() as u16
    }
}

pub const AF_APPLETALK: u16 = narrowed(crate::AF_APPLETALK);
pub const AF_INET: u16 = narrowed(crate::AF_INET);
pub const AF_INET6: u16 = narrowed(crate::AF_INET6);
pub const AF_UNSPEC: u16 = narrowed(crate::AF_UNSPEC);
pub const DNS_TYPE_A: u16 = narrowed(crate::DNS_TYPE_A);
pub const DNS_TYPE_AAAA: u16 = narrowed(crate::DNS_TYPE_AAAA);
pub const DNS_TYPE_MX: u16 = narrowed(crate::DNS_TYPE_MX);
pub const DNS_TYPE_PTR: u16 = narrowed(crate::DNS_TYPE_PTR);
pub const DNS_TYPE_SOA: u16 = narrowed(crate::DNS_TYPE_SOA);
pub const DNS_TYPE_TEXT: u16 = narrowed(crate::DNS_TYPE_TEXT);
