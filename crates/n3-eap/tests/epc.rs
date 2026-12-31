//! Attributes and messages written by hand from the figures of TS 24.302 clause 8.2.

use n3_eap::attributes::Attribute3gpp;
use n3_eap::limited::{Message, Packet};
use n3_eap::sec_eps::eap::Attribute;

#[test]
fn attributes() {
    use Attribute3gpp::*;
    for (ty, value, expected) in [
        (137, vec![0, 2], IpmsIndication(2)),
        (138, vec![0, 1], IpmsResponse(1)),
        (139, vec![0, 1], TrustIndication(1)),
        // length 2 units: name length 3, "abc", two octets of padding
        (
            141,
            vec![3, b'a', b'b', b'c', 0, 0],
            FullNameForNetwork(b"abc".to_vec()),
        ),
        (140, vec![1, b'x'], ShortNameForNetwork(b"x".to_vec())),
        // padding length 2 after a three-octet message
        (
            144,
            vec![2, 1, 2, 3, 0, 0],
            TwanConnectionMode(vec![1, 2, 3]),
        ),
        (
            151,
            vec![2, 2, 0x21, 0x43, 0, 0],
            DeviceIdentity {
                identity_type: 2,
                value: vec![0x21, 0x43],
            },
        ),
    ] {
        let a = Attribute::new(ty, value).unwrap();
        assert_eq!(Attribute3gpp::decode(&a), Some(Ok(expected.clone())));
        assert_eq!(expected.encode().unwrap(), a);
    }
    for (ty, value) in [
        (137, vec![0, 1, 0, 0, 0, 0]),
        (141, vec![9, 0]),
        (151, vec![1, 5]),
    ] {
        let a = Attribute::new(ty, value).unwrap();
        assert!(matches!(Attribute3gpp::decode(&a), Some(Err(_))), "{ty}");
    }
    assert!(Attribute3gpp::decode(&Attribute::new(1, vec![0, 0]).unwrap()).is_none());
}

#[test]
fn limited_service() {
    let request = [
        1, 5, 0, 20, 254, 0x00, 0x28, 0xAF, 0, 0, 0, 2, 1, 0, 0, 4, 139, 1, 0, 2,
    ];
    let p = Packet::decode(&request).unwrap();
    assert_eq!(
        p.message,
        Message::InitInfoRequest {
            attributes: vec![Attribute::new(139, vec![0, 2]).unwrap()],
            extensions: vec![],
        }
    );
    assert_eq!(p.encode().unwrap(), request);
    // the notification response ends after the Message-Id
    let response = [2, 5, 0, 13, 254, 0x00, 0x28, 0xAF, 0, 0, 0, 2, 2];
    let p = Packet::decode(&response).unwrap();
    assert_eq!(
        p.message,
        Message::NotificationResponse { extensions: vec![] }
    );
    assert_eq!(p.encode().unwrap(), response);
    let mut bad = request;
    bad[17] = 0;
    assert!(Packet::decode(&bad).is_err());
    assert!(Packet::decode(&request[..12]).is_err());
}
