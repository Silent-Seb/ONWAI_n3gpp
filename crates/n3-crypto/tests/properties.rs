//! Whatever is sealed opens to the same, and whatever else arrives is refused without a panic.

use n3_crypto::Zeroizing;
use n3_crypto::cipher::{Authenticated, Cipher};
use n3_crypto::keys::DirectionKeys;
use n3_crypto::suite::{Encryption, Integrity};
use proptest::prelude::*;

fn cipher(kind: u8) -> Cipher {
    let (algorithms, e, a) = match kind {
        0 => ((Encryption::AesCbc(16), Integrity::HmacSha256_128), 16, 32),
        1 => ((Encryption::AesCbc(32), Integrity::HmacSha512_256), 32, 64),
        2 => ((Encryption::AesGcm(16, 12), Integrity::None), 20, 0),
        3 => ((Encryption::AesGcm(32, 16), Integrity::None), 36, 0),
        _ => ((Encryption::Null, Integrity::HmacSha384_192), 0, 48),
    };
    Cipher::new(
        algorithms,
        &DirectionKeys {
            encryption: Zeroizing::new(vec![3; e]),
            integrity: Zeroizing::new(vec![4; a]),
        },
    )
    .unwrap()
}

proptest! {
    #[test]
    fn what_is_sealed_opens(
        kind in 0u8..5,
        head in proptest::collection::vec(any::<u8>(), 0..64),
        blocks in proptest::collection::vec(any::<[u8; 16]>(), 1..8),
        flip in any::<prop::sample::Index>(),
    ) {
        let c = cipher(kind);
        let plain = blocks.concat();
        let iv = vec![9; c.iv_len()];
        let mut data = plain.clone();
        let tag = c.seal(Authenticated::all(&head), &iv, &mut data).unwrap();
        prop_assert_eq!(tag.len(), c.icv_len());

        let mut opened = data.clone();
        c.open(Authenticated::all(&head), &iv, &mut opened, &tag).unwrap();
        prop_assert_eq!(&opened, &plain);

        let mut bad = data.clone();
        let at = flip.index(bad.len());
        bad[at] ^= 1;
        let kept = bad.clone();
        prop_assert!(c.open(Authenticated::all(&head), &iv, &mut bad, &tag).is_err());
        // an HMAC is checked before anything is decrypted
        if !matches!(kind, 2 | 3) {
            prop_assert_eq!(bad, kept);
        }
    }

    #[test]
    fn arbitrary_messages_are_refused(data in proptest::collection::vec(any::<u8>(), 0..300)) {
        for kind in 0..5 {
            let c = cipher(kind);
            let mut copy = data.clone();
            let iv = vec![0; c.iv_len()];
            let tag = vec![0; c.icv_len()];
            prop_assert!(c.open(Authenticated::all(&[]), &iv, &mut copy, &tag).is_err());
        }
    }
}
