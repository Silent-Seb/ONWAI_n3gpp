//! No input panics, and what is decoded is written back as it was.

use n3_3gpp::Notification;
use n3_ike::Notify;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20000))]

    #[test]
    fn notifications(
        message_type in prop_oneof![55500u16..55520, 40960u16..40963, 41040u16..41115, Just(41134), Just(41288),
            Just(41501), 42010u16..42100, 51015u16..51120, 52215u16..52340, Just(55911)],
        data in proptest::collection::vec(prop_oneof![0u8..8, any::<u8>()], 0..24),
    ) {
        let spi = if matches!(message_type, 55508 | 42020) { vec![0, 0, 0, 1] } else { vec![] };
        let n = Notify { protocol_id: if spi.is_empty() { 0 } else { 3 }, spi, message_type, data };
        if let Some(Ok(v)) = Notification::decode(&n) {
            let written = v.encode().expect("what was read is written");
            prop_assert_eq!(Notification::decode(&written), Some(Ok(v)));
        }
    }
}
