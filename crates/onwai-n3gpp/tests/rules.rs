//! Messages as the procedures of TS 24.502 7.3, 7.3A, 7.5 and TS 24.302 7 describe them raise no finding; each thing left out
//! raises one.

use std::net::Ipv4Addr;

use onwai_n3gpp::n3_3gpp::{FivegsNotify, QosInfo};
use onwai_n3gpp::n3_ike::{
    Attribute, Authentication, Body, Configuration, Header, Identification, KeyExchange, Notify,
    Payload, Proposal, Selector, Transform, exchange, notify,
};
use onwai_n3gpp::rules::{Access, check};
use proptest::prelude::*;

fn header(exchange_type: u8, flags: u8, message_id: u32) -> Header {
    Header {
        initiator_spi: [1; 8],
        responder_spi: if exchange_type == exchange::IKE_SA_INIT && flags == Header::INITIATOR {
            [0; 8]
        } else {
            [2; 8]
        },
        minor_version: 0,
        exchange_type,
        flags,
        message_id,
    }
}

const REQUEST: u8 = Header::INITIATOR;
const RESPONSE: u8 = Header::RESPONSE;

fn sa(protocol_id: u8) -> Body {
    Body::SecurityAssociation(vec![Proposal {
        number: 1,
        protocol_id,
        spi: Vec::new(),
        transforms: vec![
            Transform::with_key_length(Transform::ENCR, 12, 128),
            Transform::new(Transform::DH, 19),
        ],
    }])
}

fn ke() -> Body {
    Body::KeyExchange(KeyExchange {
        group: 19,
        data: vec![0; 64],
    })
}

fn ts() -> [Body; 2] {
    let all = vec![Selector::Range {
        ip_protocol: 0,
        start_port: 0,
        end_port: 0xFFFF,
        start: Ipv4Addr::UNSPECIFIED.into(),
        end: Ipv4Addr::BROADCAST.into(),
    }];
    [Body::TsInitiator(all.clone()), Body::TsResponder(all)]
}

fn auth() -> Body {
    Body::Authentication(Authentication {
        method: 2,
        data: vec![0; 32],
    })
}

fn configuration(cfg_type: u8) -> Body {
    Body::Configuration(Configuration {
        cfg_type,
        attributes: vec![Attribute {
            kind: 1,
            value: if cfg_type == Configuration::REPLY {
                vec![10, 0, 0, 1]
            } else {
                Vec::new()
            },
        }],
    })
}

const EPC_NAI: &str = "0234150999999999@nai.epc.mnc015.mcc234.3gppnetwork.org";
const GUTI_NAI: &str = "tmsi06666666.pt12.set001.region48@nai.5gc.mnc015.mcc234.3gppnetwork.org";

fn id(id_type: u8) -> Identification {
    Identification::new(id_type, b"id".to_vec())
}

fn nai(text: &str) -> Identification {
    Identification::new(Identification::RFC822_ADDR, text.as_bytes().to_vec())
}

fn fivegs(n: FivegsNotify) -> Body {
    Body::Notify(n.encode().unwrap())
}

fn payloads(bodies: Vec<Body>) -> Vec<Payload> {
    bodies.into_iter().map(Payload::from).collect()
}

/// The message is clean, and leaving out any payload except those listed raises a finding.
fn needs_all(access: Access, h: Header, bodies: Vec<Body>, optional: &[usize]) {
    let message = payloads(bodies);
    assert_eq!(check(access, &h, &message), [], "{access:?} {h:?}");
    for i in 0..message.len() {
        let mut less = message.clone();
        less.remove(i);
        let found = check(access, &h, &less);
        assert_eq!(
            found.is_empty(),
            optional.contains(&i),
            "{access:?} without payload {i}: {found:?}"
        );
    }
}

#[test]
fn sa_init() {
    let request = header(exchange::IKE_SA_INIT, REQUEST, 0);
    needs_all(
        Access::Untrusted5g,
        request,
        vec![sa(1), ke(), Body::Nonce(vec![0; 32])],
        &[],
    );
    let response = header(exchange::IKE_SA_INIT, RESPONSE, 0);
    needs_all(
        Access::Epc,
        response,
        vec![sa(1), ke(), Body::Nonce(vec![0; 32])],
        &[],
    );
    // a refusal or a cookie request needs nothing else
    for message_type in [notify::NO_PROPOSAL_CHOSEN, notify::COOKIE] {
        let n = Body::Notify(Notify {
            protocol_id: 0,
            spi: Vec::new(),
            message_type,
            data: vec![1],
        });
        assert_eq!(check(Access::Epc, &response, &payloads(vec![n])), []);
    }
    let short = payloads(vec![sa(1), ke(), Body::Nonce(vec![0; 8])]);
    assert_eq!(check(Access::Epc, &request, &short).len(), 1);
}

#[test]
fn untrusted_access_exchange() {
    let [tsi, tsr] = ts();
    needs_all(
        Access::Untrusted5g,
        header(exchange::IKE_AUTH, REQUEST, 1),
        vec![
            Body::IdInitiator(id(Identification::KEY_ID)),
            sa(3),
            tsi,
            tsr,
        ],
        &[],
    );
    needs_all(
        Access::Untrusted5g,
        header(exchange::IKE_AUTH, RESPONSE, 1),
        vec![
            Body::IdResponder(id(Identification::FQDN)),
            auth(),
            Body::Eap(vec![1, 1, 0, 4]),
        ],
        &[],
    );
    let [tsi, tsr] = ts();
    needs_all(
        Access::Untrusted5g,
        header(exchange::IKE_AUTH, RESPONSE, 4),
        vec![
            auth(),
            configuration(Configuration::REPLY),
            sa(3),
            tsi,
            tsr,
            fivegs(FivegsNotify::NasIp4Address(Ipv4Addr::LOCALHOST)),
            fivegs(FivegsNotify::NasTcpPort(20000)),
        ],
        // without AUTH it is not recognised as the final response
        &[0],
    );
}

#[test]
fn trusted_and_epc_first_requests() {
    let [tsi, tsr] = ts();
    needs_all(
        Access::Trusted5g,
        header(exchange::IKE_AUTH, REQUEST, 1),
        vec![
            Body::IdInitiator(nai(GUTI_NAI)),
            auth(),
            configuration(Configuration::REQUEST),
            sa(3),
            tsi,
            tsr,
        ],
        &[],
    );
    let [tsi, tsr] = ts();
    needs_all(
        Access::Epc,
        header(exchange::IKE_AUTH, REQUEST, 1),
        vec![
            Body::IdInitiator(nai(EPC_NAI)),
            Body::IdResponder(id(Identification::FQDN)),
            configuration(Configuration::REQUEST),
            sa(3),
            tsi,
            tsr,
        ],
        // the APN may be left out
        &[1],
    );
}

#[test]
fn user_plane_child_sa() {
    let [tsi, tsr] = ts();
    let qos = QosInfo {
        pdu_session_id: 1,
        qfis: vec![1],
        default_child_sa: true,
        dscp: None,
        additional: None,
    };
    // the network did not initiate the IKE SA
    needs_all(
        Access::Untrusted5g,
        header(exchange::CREATE_CHILD_SA, 0, 0),
        vec![
            sa(3),
            Body::Nonce(vec![0; 32]),
            tsi,
            tsr,
            fivegs(FivegsNotify::UpIp4Address(Ipv4Addr::LOCALHOST)),
            fivegs(FivegsNotify::QosInfo(qos)),
        ],
        &[],
    );
}

#[test]
fn generic_rules() {
    let h = header(exchange::INFORMATIONAL, REQUEST, 7);
    let critical = Payload {
        critical: true,
        body: Body::Unknown {
            payload_type: 200,
            data: Vec::new(),
        },
    };
    let found = check(Access::Epc, &h, std::slice::from_ref(&critical));
    assert_eq!(found[0].notify, Some(notify::UNSUPPORTED_CRITICAL_PAYLOAD));
    let harmless = Payload {
        critical: false,
        ..critical
    };
    assert_eq!(check(Access::Epc, &h, &[harmless]), []);
}

proptest! {
    #[test]
    fn any_payloads_are_checked_without_panic(
        data in proptest::collection::vec(any::<u8>(), 0..120),
        first in 33u8..54,
        exchange_type in 34u8..38,
        flags in any::<u8>(),
        message_id in 0u32..3,
    ) {
        if let Ok(p) = onwai_n3gpp::n3_ike::decode_payloads(first, &data) {
            for access in [Access::Untrusted5g, Access::Trusted5g, Access::Epc] {
                check(access, &header(exchange_type, flags, message_id), &p);
            }
        }
    }
}

/// The findings of a first IKE_AUTH request, or of a response, that holds only these identities, on the identities.
fn identity_findings(access: Access, flags: u8, bodies: Vec<Body>) -> Vec<&'static str> {
    let payloads: Vec<Payload> = bodies.into_iter().map(Into::into).collect();
    check(access, &header(exchange::IKE_AUTH, flags, 1), &payloads)
        .into_iter()
        .map(|f| f.text)
        .filter(|t| t.starts_with("IDi ") || t.starts_with("IDr ") && !t.ends_with("missing"))
        .collect()
}

#[test]
fn epc_identities_of_a_request() {
    let sos = "0234150999999999@sos.nai.epc.mnc015.mcc234.3gppnetwork.org";
    let apn = |name: &str| {
        Body::IdResponder(Identification::new(
            Identification::FQDN,
            name.as_bytes().to_vec(),
        ))
    };
    let run = |idi: &str, idr: &str| {
        identity_findings(
            Access::Epc,
            REQUEST,
            vec![Body::IdInitiator(nai(idi)), apn(idr)],
        )
    };
    for (idi, idr) in [
        (EPC_NAI, "internet"),
        (sos, "EMERGENCY"),
        ("imei219551288888888@sos.invalid", "EMERGENCY"),
        // realms that say nothing about the username
        ("abc@aaa1.nai.epc.mnc015.mcc234.3gppnetwork.org", "internet"),
        ("user@example.com", "internet"),
    ] {
        assert!(run(idi, idr).is_empty(), "{idi} {idr}");
    }
    assert_eq!(run("user", "internet"), ["IDi is not a NAI"]);
    assert_eq!(
        run("user@nai.epc.mnc015.mcc234.3gppnetwork.org", "internet"),
        ["IDi username does not fit its realm"]
    );
    assert_eq!(
        run(EPC_NAI, "EMERGENCY"),
        ["IDi is not an emergency NAI in an emergency session"]
    );
    assert_eq!(run(EPC_NAI, ""), ["IDr does not hold an APN"]);
}

#[test]
fn trusted_and_gateway_identities() {
    let suci = "type0.rid678.schid0.userid0999999999@nai.5gc.mnc015.mcc234.3gppnetwork.org";
    for (text, ok) in [
        (GUTI_NAI, true),
        (suci, true),
        (EPC_NAI, false),
        ("x", false),
    ] {
        let found = identity_findings(
            Access::Trusted5g,
            REQUEST,
            vec![Body::IdInitiator(nai(text))],
        );
        assert_eq!(found.is_empty(), ok, "{text}");
    }
    let idr = |id_type, data: &[u8]| Body::IdResponder(Identification::new(id_type, data.to_vec()));
    let run = |access, body| identity_findings(access, RESPONSE, vec![body]);
    for access in [Access::Untrusted5g, Access::Trusted5g] {
        assert!(run(access, idr(Identification::IPV4_ADDR, &[192, 0, 2, 1])).is_empty());
        assert!(run(access, idr(Identification::FQDN, b"n3iwf.example")).is_empty());
        assert_eq!(
            run(access, idr(Identification::IPV6_ADDR, &[0; 4])),
            ["IDr is not an IP address or FQDN"]
        );
    }
    assert!(run(Access::Epc, idr(Identification::FQDN, b"epdg.example")).is_empty());
    assert_eq!(
        run(Access::Epc, idr(Identification::IPV4_ADDR, &[192, 0, 2, 1])),
        ["IDr is not ID_FQDN"]
    );
}
