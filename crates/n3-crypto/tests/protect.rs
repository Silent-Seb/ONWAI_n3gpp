//! The expected messages were built with Python's `cryptography` and `hmac` from the layouts of RFC 7296 §3.14 and RFC 5282.

use n3_crypto::keys::IkeKeys;
use n3_crypto::protect::{Content, Protection, Reassembly};
use n3_crypto::suite::{Encryption, Integrity, Suite};
use n3_crypto::{Error, Prf, Zeroizing};
use n3_ike::{Body, Header, Payload};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn protection(
    encryption: Encryption,
    integrity: Integrity,
    sk_e: &[u8],
    sk_a: &[u8],
) -> Protection {
    let secret = |v: &[u8]| Zeroizing::new(v.to_vec());
    IkeKeys {
        suite: Suite {
            prf: Prf::HmacSha256,
            encryption,
            integrity,
        },
        sk_d: secret(&[]),
        sk_ai: secret(sk_a),
        sk_ar: secret(&[]),
        sk_ei: secret(sk_e),
        sk_er: secret(&[]),
        sk_pi: secret(&[]),
        sk_pr: secret(&[]),
    }
    .protection(true)
}

fn suites() -> [(Protection, Vec<u8>, &'static str); 3] {
    [
        (
            protection(
                Encryption::AesCbc(32),
                Integrity::HmacSha256_128,
                &[0x33; 32],
                &[0x44; 32],
            ),
            (0..16).collect(),
            "010101010101010102020202020202022e202308000000010000005028000034000102030405060708090a0b0c0d0e0faf4bef743be33632df468cc58005ac19271b1831450840aa0eb4fdca3ae0dbb4",
        ),
        (
            protection(
                Encryption::AesGcm(16, 16),
                Integrity::None,
                &[[0x55; 16].as_slice(), &[9, 8, 7, 6]].concat(),
                &[],
            ),
            (0..8).collect(),
            "010101010101010102020202020202022e2023080000000100000045280000290001020304050607ce79aa4ee0ccde3e4956741b244c9756adc39a7ab1a7f8d4725f6f8ef3",
        ),
        (
            protection(Encryption::Null, Integrity::HmacSha1_96, &[], &[0x66; 20]),
            Vec::new(),
            "010101010101010102020202020202022e20230800000001000000392800001d0000000c4e4f4e434544415400f54ffabddf57cdc5ca4b95d6",
        ),
    ]
}

fn header() -> Header {
    Header {
        initiator_spi: [1; 8],
        responder_spi: [2; 8],
        minor_version: 0,
        exchange_type: 35,
        flags: Header::INITIATOR,
        message_id: 1,
    }
}

fn inner() -> Vec<Payload> {
    vec![Body::Nonce(b"NONCEDAT".to_vec()).into()]
}

#[test]
fn seal_and_open_match_the_expected_messages() {
    for (p, iv, expected) in suites() {
        let sealed = p.seal(header(), &[], &inner(), &iv).unwrap();
        assert_eq!(sealed, hex(expected), "{p:?}");
        let opened = p.open(&sealed).unwrap();
        assert_eq!(opened.header, header());
        assert!(opened.unprotected.is_empty());
        match opened.content {
            Content::Payloads(payloads) => assert_eq!(payloads, inner()),
            Content::Fragment(_) => panic!("not a fragment"),
        }
    }
}

#[test]
fn any_changed_bit_is_refused() {
    for (p, iv, _) in suites() {
        let before = vec![Body::VendorId(vec![7; 4]).into()];
        let sealed = p.seal(header(), &before, &inner(), &iv).unwrap();
        assert_eq!(p.open(&sealed).unwrap().unprotected, before);
        for i in 0..sealed.len() * 8 {
            let mut bad = sealed.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert!(p.open(&bad).is_err(), "bit {i} of {p:?}");
        }
        for n in 0..sealed.len() {
            assert!(p.open(&sealed[..n]).is_err());
        }
    }
}

#[test]
fn fragments_reassemble_in_any_order() {
    let inner: Vec<Payload> = vec![
        Body::Nonce((0..200).collect()).into(),
        Body::VendorId(vec![3; 77]).into(),
    ];
    for (p, _, _) in suites() {
        let fragments = p
            .seal_fragments(header(), &inner, 50, |_| p.random_iv())
            .unwrap();
        assert_eq!(fragments.len(), 6);
        let mut all = Reassembly::default();
        let mut whole = None;
        for m in fragments.iter().rev() {
            assert!(whole.is_none());
            let opened = p.open(m).unwrap();
            let Content::Fragment(f) = opened.content else {
                panic!("not a fragment");
            };
            whole = all.push(opened.header, f.clone()).unwrap();
            if whole.is_none() {
                // the same fragment twice changes nothing
                assert_eq!(all.push(opened.header, f).unwrap(), None);
            }
        }
        assert_eq!(whole.unwrap(), inner);
    }
}

#[test]
fn a_larger_set_replaces_a_smaller_one_and_no_integrity_is_no_access() {
    let (p, _, _) = suites().into_iter().next().unwrap();
    let inner = vec![Payload::from(Body::VendorId(vec![3; 90]))];
    let parts = |size| {
        p.seal_fragments(header(), &inner, size, |_| p.random_iv())
            .unwrap()
            .iter()
            .map(|m| match p.open(m).unwrap().content {
                Content::Fragment(f) => f,
                Content::Payloads(_) => panic!("not a fragment"),
            })
            .collect::<Vec<_>>()
    };
    let (two, three) = (parts(50), parts(32));
    let mut r = Reassembly::default();
    assert_eq!(r.push(header(), two[0].clone()).unwrap(), None);
    assert_eq!(r.push(header(), three[0].clone()).unwrap(), None);
    // from the older, smaller set: ignored
    assert_eq!(r.push(header(), two[1].clone()).unwrap(), None);
    assert_eq!(r.push(header(), three[1].clone()).unwrap(), None);
    assert_eq!(
        r.push(header(), three[2].clone()).unwrap(),
        Some(inner.clone())
    );

    let none = protection(Encryption::Null, Integrity::None, &[], &[]);
    assert_eq!(
        none.seal(header(), &[], &inner, &[]).unwrap_err(),
        Error::Missing
    );
}
