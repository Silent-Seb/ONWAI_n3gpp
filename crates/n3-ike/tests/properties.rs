//! No input panics, and what is decoded is written to octets that decode to the same.

use n3_ike::{Message, decode_payloads, encode_payloads};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn chains(kind in 33u8..50, bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        // one payload around the bytes reaches every body decoder
        let mut chain = vec![0, 0];
        chain.extend_from_slice(&(bytes.len() as u16 + 4).to_be_bytes());
        chain.extend_from_slice(&bytes);
        for input in [&chain, &bytes] {
            if let Ok(p) = decode_payloads(kind, input) {
                let (first, out) = encode_payloads(&p).expect("what was read is written");
                prop_assert_eq!(decode_payloads(first, &out).expect("and read again"), p);
            }
        }
    }

    #[test]
    fn messages(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
        let _ = Message::decode(&bytes);
    }
}
