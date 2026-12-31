//! Octets written by hand from the figures of RFC 7296 clause 3.

use std::net::IpAddr;

use n3_ike::*;

fn hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s
        .chars()
        .filter_map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    d.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

/// One payload body, read and written back.
fn check(kind: u8, octets: &str, expected: Body) {
    let body = hex(octets);
    let mut chain = vec![0, 0, 0, (body.len() + 4) as u8];
    chain.extend_from_slice(&body);
    let payloads = decode_payloads(kind, &chain).unwrap();
    assert_eq!(payloads, vec![Payload::from(expected)]);
    assert_eq!(encode_payloads(&payloads).unwrap(), (kind, chain));
}

#[test]
fn message_header_and_chain() {
    // figure 4: SPIs, next payload Ni, version 2.0, IKE_SA_INIT, flags I, message ID 0, length
    let octets = hex(
        "0102030405060708 0000000000000000 28 20 22 08 00000000 00000034
         29 00 0014 000102030405060708090a0b0c0d0e0f  00 00 0004",
    );
    // the second payload is a Notify header with nothing in it
    assert!(Message::decode(&octets).is_err());
    let octets = hex(
        "0102030405060708 0000000000000000 28 20 22 08 00000000 00000038
         29 00 0014 000102030405060708090a0b0c0d0e0f  00 00 0008 00 00 4000",
    );
    let m = Message::decode(&octets).unwrap();
    assert_eq!(m.header.exchange_type, exchange::IKE_SA_INIT);
    assert!(m.header.is_from_initiator() && !m.header.is_response());
    assert_eq!(
        m.payloads,
        vec![
            Body::Nonce((0..16).collect()).into(),
            Body::Notify(Notify::new(16384, vec![])).into(),
        ]
    );
    assert_eq!(m.encode().unwrap(), octets);
}

#[test]
fn security_association() {
    // figures 6 to 9: one IKE proposal with AES-CBC 256, HMAC-SHA2-256 as PRF and integrity, group 19
    check(
        payload_type::SA,
        "00 00 002c 01 01 00 04
         03 00 000c 01 00 000c 800e0100
         03 00 0008 02 00 0005
         03 00 0008 03 00 000c
         00 00 0008 04 00 0013",
        Body::SecurityAssociation(vec![Proposal {
            number: 1,
            protocol_id: Proposal::IKE,
            spi: vec![],
            transforms: vec![
                Transform::with_key_length(Transform::ENCR, 12, 256),
                Transform::new(Transform::PRF, 5),
                Transform::new(Transform::INTEG, 12),
                Transform::new(Transform::DH, 19),
            ],
        }]),
    );
    // two ESP proposals, the first with an SPI, and a variable-length attribute
    check(
        payload_type::SA,
        "02 00 0018 01 03 04 01 0a0b0c0d  00 00 000c 05 00 0000 80630001
         00 00 0016 02 03 00 01           00 00 000e 01 00 0014 0063 0002 abcd",
        Body::SecurityAssociation(vec![
            Proposal {
                number: 1,
                protocol_id: Proposal::ESP,
                spi: vec![0x0a, 0x0b, 0x0c, 0x0d],
                transforms: vec![Transform {
                    transform_type: Transform::ESN,
                    id: 0,
                    attributes: vec![TransformAttribute {
                        kind: 0x63,
                        value: TransformValue::Short(1),
                    }],
                }],
            },
            Proposal {
                number: 2,
                protocol_id: Proposal::ESP,
                spi: vec![],
                transforms: vec![Transform {
                    transform_type: Transform::ENCR,
                    id: 20,
                    attributes: vec![TransformAttribute {
                        kind: 0x63,
                        value: TransformValue::Long(vec![0xab, 0xcd]),
                    }],
                }],
            },
        ]),
    );
}

#[test]
fn simple_payloads() {
    check(
        payload_type::KE,
        "0013 0000 aabbcc",
        Body::KeyExchange(KeyExchange {
            group: 19,
            data: vec![0xaa, 0xbb, 0xcc],
        }),
    );
    check(
        payload_type::ID_I,
        "0b 000000 1234",
        Body::IdInitiator(Identification::new(
            Identification::KEY_ID,
            vec![0x12, 0x34],
        )),
    );
    check(
        payload_type::ID_R,
        "02 000000 61",
        Body::IdResponder(Identification::new(Identification::FQDN, b"a".to_vec())),
    );
    let cert = |data: &[u8]| CertData {
        encoding: CertData::X509_SIGNATURE,
        data: data.to_vec(),
    };
    check(
        payload_type::CERT,
        "04 3000",
        Body::Certificate(cert(&[0x30, 0])),
    );
    check(
        payload_type::CERTREQ,
        "04",
        Body::CertificateRequest(cert(&[])),
    );
    check(
        payload_type::AUTH,
        "02 000000 0102",
        Body::Authentication(Authentication {
            method: Authentication::SHARED_KEY_MIC,
            data: vec![1, 2],
        }),
    );
    check(
        payload_type::VENDOR_ID,
        "dead",
        Body::VendorId(vec![0xde, 0xad]),
    );
    // figure 16: REKEY_SA for an ESP SA
    check(
        payload_type::NOTIFY,
        "03 04 4009 01020304",
        Body::Notify(Notify {
            protocol_id: Proposal::ESP,
            spi: vec![1, 2, 3, 4],
            message_type: 16393,
            data: vec![],
        }),
    );
    check(
        payload_type::DELETE,
        "03 04 0002 01020304 05060708",
        Body::Delete(Delete {
            protocol_id: Proposal::ESP,
            spi_size: 4,
            spis: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
        }),
    );
    check(
        payload_type::CONFIGURATION,
        "01 000000 0001 0000 0008 0000",
        Body::Configuration(Configuration {
            cfg_type: Configuration::REQUEST,
            attributes: vec![
                Attribute {
                    kind: 1,
                    value: vec![],
                },
                Attribute {
                    kind: 8,
                    value: vec![],
                },
            ],
        }),
    );
    // figure 25: EAP-Success
    check(payload_type::EAP, "03 07 0004", Body::Eap(vec![3, 7, 0, 4]));
    check(
        99,
        "0102",
        Body::Unknown {
            payload_type: 99,
            data: vec![1, 2],
        },
    );
}

#[test]
fn traffic_selectors() {
    // figures 19 and 20: all IPv4 addresses, and one IPv6 address for UDP port 500
    check(
        payload_type::TS_I,
        "02 000000
         07 00 0010 0000 ffff 00000000 ffffffff
         08 11 0028 01f4 01f4 20010db8000000000000000000000001 20010db8000000000000000000000001",
        Body::TsInitiator(vec![
            Selector::Range {
                ip_protocol: 0,
                start_port: 0,
                end_port: 65535,
                start: IpAddr::from([0, 0, 0, 0]),
                end: IpAddr::from([255, 255, 255, 255]),
            },
            Selector::Range {
                ip_protocol: 17,
                start_port: 500,
                end_port: 500,
                start: "2001:db8::1".parse().unwrap(),
                end: "2001:db8::1".parse().unwrap(),
            },
        ]),
    );
    check(
        payload_type::TS_R,
        "01 000000 09 00 0006 abcd",
        Body::TsResponder(vec![Selector::Other {
            ts_type: 9,
            ip_protocol: 0,
            data: vec![0xab, 0xcd],
        }]),
    );
}

#[test]
fn encrypted_payload_ends_the_chain() {
    // its next payload field (35, IDi) names the first payload inside
    let chain = hex("23 00 0008 01020304");
    let p = decode_payloads(payload_type::ENCRYPTED, &chain).unwrap();
    assert_eq!(
        p[0].body,
        Body::Encrypted {
            first_payload: payload_type::ID_I,
            data: vec![1, 2, 3, 4],
        }
    );
    assert_eq!(encode_payloads(&p).unwrap(), (46, chain.clone()));
    let mut longer = chain;
    longer.push(0);
    assert!(decode_payloads(payload_type::ENCRYPTED, &longer).is_err());
    let two = vec![p[0].clone(), Body::Nonce(vec![]).into()];
    assert!(encode_payloads(&two).is_err());
}

#[test]
fn what_is_not_accepted() {
    let mut header = hex("0102030405060708 0000000000000000 00 20 22 08 00000000 0000001c");
    assert!(Message::decode(&header).is_ok());
    header[17] = 0x10;
    assert_eq!(Message::decode(&header), Err(Error::Version(1)));
    header[17] = 0x21;
    assert_eq!(Message::decode(&header).unwrap().header.minor_version, 1);
    header[27] = 29;
    assert!(Message::decode(&header).is_err());
    for (kind, body) in [
        // a proposal that says another follows
        (payload_type::SA, "02 00 0008 01 01 00 00"),
        // one transform announced, none there
        (payload_type::SA, "00 00 0008 01 01 00 01"),
        // an address range selector that is too short
        (payload_type::TS_I, "01 000000 07 00 0008 0000 ffff"),
        // two selectors announced, one there
        (payload_type::TS_I, "02 000000 09 00 0004"),
        (payload_type::DELETE, "03 04 0002 01020304"),
        (payload_type::DELETE, "01 00 0001"),
        (payload_type::EAP, "03 07 0005"),
        (payload_type::CONFIGURATION, "01 000000 0001 0001"),
    ] {
        let body = hex(body);
        let mut chain = vec![0, 0, 0, (body.len() + 4) as u8];
        chain.extend(body);
        assert!(
            decode_payloads(kind, &chain).is_err(),
            "{kind} {chain:02x?}"
        );
    }
    assert!(decode_payloads(payload_type::NONCE, &hex("00 00 0003")).is_err());
}

#[test]
fn critical_bit_is_kept() {
    let chain = hex("00 80 0005 ff");
    let p = decode_payloads(99, &chain).unwrap();
    assert!(p[0].critical);
    assert_eq!(encode_payloads(&p).unwrap().1, chain);
}
