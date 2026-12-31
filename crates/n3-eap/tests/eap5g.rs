//! Packets written by hand from the figures of TS 24.502 clause 9.3.2.

use n3_eap::eap5g::*;

/// Code, identifier, message identifier and what follows the spare octet.
fn packet(code: u8, id: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![code, 7, 0, (14 + body.len()) as u8];
    b.extend_from_slice(&[254, 0x00, 0x28, 0xAF, 0, 0, 0, 3, id, 0]);
    b.extend_from_slice(body);
    b
}

fn check(code: u8, id: u8, body: &[u8], message: Message) {
    let bytes = packet(code, id, body);
    let expected = Packet {
        identifier: 7,
        message,
    };
    assert_eq!(Packet::decode(&bytes), Ok(expected.clone()));
    assert_eq!(expected.encode().unwrap(), bytes);
}

#[test]
fn start_stop_notification_and_nas_request() {
    check(1, 1, &[], Message::Start { extensions: vec![] });
    check(2, 4, &[], Message::Stop { extensions: vec![] });
    check(
        2,
        3,
        &[0],
        Message::NotificationResponse {
            extensions: vec![0],
        },
    );
    check(
        1,
        2,
        &[0, 3, 0x7E, 0x00, 0x5C],
        Message::NasRequest {
            nas_pdu: vec![0x7E, 0x00, 0x5C],
            extensions: vec![],
        },
    );
    check(
        1,
        3,
        &[0, 6, 1, 4, 192, 0, 2, 7],
        Message::NotificationRequest {
            parameters: vec![NotificationParameter::TngfIpv4([192, 0, 2, 7])],
            extensions: vec![],
        },
    );
}

#[test]
fn nas_response_with_an_parameters() {
    // GUAMI (MCC 208, MNC 93, region 0xCA, set 0x3F8, pointer 1), selected PLMN, cause, NSSAI, then the NAS-PDU
    let body = [
        0, 21, // AN-parameters length
        1, 6, 0x02, 0xF8, 0x39, 0xCA, 0xFE, 0x01, // GUAMI
        2, 3, 0x02, 0xF8, 0x39, // selected PLMN
        4, 1, 0x03, // mo-Signalling
        3, 3, 2, 1, 1, // requested NSSAI: one S-NSSAI with SST 1
        0, 2, 0x7E, 0x00, // NAS-PDU
    ];
    let guami = AnParameter::Guami {
        plmn: Plmn([0x02, 0xF8, 0x39]),
        amf_region_id: 0xCA,
        amf_set_id: 0x3F8,
        amf_pointer: 1,
    };
    check(
        2,
        2,
        &body,
        Message::NasResponse {
            an_parameters: vec![
                guami,
                AnParameter::SelectedPlmn(Plmn([0x02, 0xF8, 0x39])),
                AnParameter::EstablishmentCause(3),
                AnParameter::RequestedNssai(vec![2, 1, 1]),
            ],
            nas_pdu: vec![0x7E, 0x00],
            extended: None,
            extensions: vec![],
        },
    );
    assert_eq!(Plmn([0x02, 0xF8, 0x39]).digits().as_deref(), Some("20893"));
    assert_eq!(Plmn([0x13, 0x00, 0x14]).digits().as_deref(), Some("310410"));
    // a long UE identity in an extended parameter
    check(
        2,
        2,
        &[0, 0, 0, 1, 0x7E, 0, 5, 6, 0, 2, 0x01, 0x02],
        Message::NasResponse {
            an_parameters: vec![],
            nas_pdu: vec![0x7E],
            extended: Some(vec![ExtendedAnParameter {
                kind: 6,
                value: vec![1, 2],
            }]),
            extensions: vec![],
        },
    );
    // a spare type and a known type of the wrong length are kept
    check(
        2,
        2,
        &[0, 7, 9, 1, 0xAA, 2, 2, 1, 2, 0, 1, 0x7E],
        Message::NasResponse {
            an_parameters: vec![
                AnParameter::Other {
                    kind: 9,
                    value: vec![0xAA],
                },
                AnParameter::Other {
                    kind: 2,
                    value: vec![1, 2],
                },
            ],
            nas_pdu: vec![0x7E],
            extended: None,
            extensions: vec![],
        },
    );
}

#[test]
fn what_is_not_eap_5g() {
    let good = packet(1, 1, &[]);
    for (at, value) in [(0, 3u8), (3, 15), (4, 1), (7, 0), (11, 4), (12, 9)] {
        let mut bad = good.clone();
        bad[at] = value;
        assert!(Packet::decode(&bad).is_err(), "octet {at}");
    }
    assert!(Packet::decode(&good[..13]).is_err());
    assert!(Packet::decode(&packet(2, 2, &[0, 5, 1])).is_err());
    assert!(Packet::decode(&packet(2, 1, &[])).is_err());
}
