use crate::lists::Lists;

const LOCALLY_ADMINISTERED: u8 = 0b10;
const MULTICAST: u8 = 0b1;
const NOT_MAKERS: [&str; 2] = ["IEEE Registration Authority", "Private"];

impl Lists {
    #[must_use]
    pub fn maker(&self, hardware: [u8; 6]) -> Option<String> {
        let [first, second, third, ..] = hardware;
        if first & (LOCALLY_ADMINISTERED | MULTICAST) != 0 {
            return None;
        }
        self.found(|index| {
            index
                .maker([first, second, third])
                .filter(|maker| {
                    !NOT_MAKERS
                        .iter()
                        .any(|name| maker.eq_ignore_ascii_case(name))
                })
                .map(str::to_owned)
        })
        .map(|(maker, ..)| maker)
    }
}

#[cfg(test)]
mod tests {
    use crate::lists::details::holding;
    use crate::test_support::fixtures::CLOUDFLARE_ONE_NETWORK;

    const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\nMA-L,B84C87,IEEE Registration Authority,Piscataway\r\nMA-L,E4F14C,Private,\r\nMA-L,02608C,3COM,\r\nMA-L,111111,Private,\r\nMA-L,202020,ieee registration authority,Piscataway\r\nMA-L,303030,PRIVATE,\r\n";

    #[test]
    fn names_the_maker_of_a_hardware_address() {
        let lists = holding(&[
            ("cloudflare", CLOUDFLARE_ONE_NETWORK),
            ("ieee-oui", REGISTRY),
        ]);
        assert_eq!(
            lists.maker([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]).as_deref(),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(lists.maker([0xac, 0xde, 0x48, 0, 0, 0]), None);
        for unmade in [
            [0xb8, 0x4c, 0x87, 0x12, 0x34, 0x56],
            [0xe4, 0xf1, 0x4c, 0x12, 0x34, 0x56],
            [0x02, 0x60, 0x8c, 0x9a, 0xbc, 0xde],
            [0x11, 0x11, 0x11, 0, 0, 1],
            [0x20, 0x20, 0x20, 0x12, 0x34, 0x56],
            [0x30, 0x30, 0x30, 0x12, 0x34, 0x56],
        ] {
            assert_eq!(lists.maker(unmade), None, "{unmade:02x?}");
        }
    }
}
