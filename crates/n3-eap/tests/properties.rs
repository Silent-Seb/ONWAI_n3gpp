//! No input panics, and what is decoded is written to a packet that decodes to the same.

use n3_eap::eap5g::Packet;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20000))]

    #[test]
    fn packets(code in 1u8..3, id in 1u8..5, body in proptest::collection::vec(prop_oneof![0u8..9, any::<u8>()], 0..40)) {
        let mut b = vec![code, 1, 0, 14 + body.len() as u8, 254, 0, 0x28, 0xAF, 0, 0, 0, 3, id, 0];
        b.extend(body);
        if let Ok(p) = Packet::decode(&b) {
            let written = p.encode().expect("what was read is written");
            prop_assert_eq!(Packet::decode(&written), Ok(p));
        }
    }
}
