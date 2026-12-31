//! Octets written by hand from the figures of the extension RFCs.

use std::net::IpAddr;

use n3_ike::notify::{self, DigitalSignature, Gateway, NotifyData};
use n3_ike::{Body, Notify, decode_payloads, encode_payloads, payload_type};

#[test]
fn encrypted_fragment() {
    // RFC 7383 clause 2.5: fragment 1 of 2 names the first inner payload (35), fragment 2 has 0
    for (first, number) in [(35u8, 1u8), (0, 2)] {
        let chain = vec![first, 0, 0, 12, 0, number, 0, 2, 9, 9, 9, 9];
        let p = decode_payloads(payload_type::ENCRYPTED_FRAGMENT, &chain).unwrap();
        assert_eq!(
            p[0].body,
            Body::EncryptedFragment {
                first_payload: first,
                number: number.into(),
                total: 2,
                data: vec![9; 4],
            }
        );
        assert_eq!(encode_payloads(&p).unwrap(), (53, chain));
    }
    for bad in [[0, 0, 0, 8, 0, 0, 0, 2], [0, 0, 0, 8, 0, 3, 0, 2]] {
        assert!(decode_payloads(payload_type::ENCRYPTED_FRAGMENT, &bad).is_err());
    }
}

fn check(message_type: u16, data: &[u8], expected: NotifyData) {
    let n = Notify::new(message_type, data.to_vec());
    assert_eq!(n.value().unwrap(), expected);
    assert_eq!(expected.encode().unwrap(), data);
}

#[test]
fn notification_data() {
    check(notify::MOBIKE_SUPPORTED, &[], NotifyData::None);
    check(notify::INVALID_KE_PAYLOAD, &[0, 19], NotifyData::Group(19));
    check(
        notify::SET_WINDOW_SIZE,
        &[0, 0, 0, 5],
        NotifyData::WindowSize(5),
    );
    check(
        notify::ADDITIONAL_IP4_ADDRESS,
        &[192, 0, 2, 1],
        NotifyData::Address(IpAddr::from([192, 0, 2, 1])),
    );
    check(
        notify::SIGNATURE_HASH_ALGORITHMS,
        &[0, 2, 0, 4],
        NotifyData::HashAlgorithms(vec![notify::hash::SHA2_256, notify::hash::SHA2_512]),
    );
    check(
        notify::NAT_DETECTION_SOURCE_IP,
        &[7; 20],
        NotifyData::NatDetection([7; 20]),
    );
    check(notify::COOKIE, &[1], NotifyData::Cookie(vec![1]));
    // RFC 5685: FQDN "gw" with a nonce; an IPv4 address
    check(
        notify::REDIRECT,
        &[3, 2, b'g', b'w', 0xAA, 0xBB],
        NotifyData::Redirect {
            gateway: Gateway::Fqdn(b"gw".to_vec()),
            nonce: vec![0xAA, 0xBB],
        },
    );
    check(
        notify::REDIRECTED_FROM,
        &[1, 4, 10, 0, 0, 1],
        NotifyData::RedirectedFrom(Gateway::Address(IpAddr::from([10, 0, 0, 1]))),
    );
    check(55501, &[1, 2], NotifyData::Other(vec![1, 2]));
    for (t, data) in [
        (notify::MOBIKE_SUPPORTED, &[1][..]),
        (notify::SIGNATURE_HASH_ALGORITHMS, &[0]),
        (notify::COOKIE2, &[1, 2, 3]),
        (notify::REDIRECT, &[1, 3, 1, 2, 3]),
        (notify::REDIRECTED_FROM, &[1, 4, 10, 0, 0, 1, 0]),
    ] {
        assert!(Notify::new(t, data.to_vec()).value().is_err(), "{t}");
    }
    assert_eq!(notify::name(16430), Some("IKEV2_FRAGMENTATION_SUPPORTED"));
    assert_eq!(notify::name(2), None);
}

#[test]
fn digital_signature_data() {
    // RFC 7427 clause 3: ASN.1 length, AlgorithmIdentifier (ecdsa-with-sha256, appendix A.3.2), signature
    let algorithm = vec![
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    let mut data = vec![12];
    data.extend_from_slice(&algorithm);
    data.extend_from_slice(&[5, 6, 7]);
    let s = DigitalSignature::decode(&data).unwrap();
    assert_eq!(
        (&s.algorithm, &s.signature[..]),
        (&algorithm, &[5, 6, 7][..])
    );
    assert_eq!(s.encode().unwrap(), data);
    assert!(DigitalSignature::decode(&[4, 1]).is_err());
}
