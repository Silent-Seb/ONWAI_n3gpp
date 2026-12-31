//! A made-up exchange of untrusted access from IKE_SA_INIT to user data, with fixed private values, so that it is the same on
//! every run. It exercises the library end to end and gives a capture to compare other tools against. Its keys protect
//! nothing.

use std::net::{IpAddr, Ipv4Addr};

use onwai_n3gpp::n3_3gpp::{FivegsNotify, QosInfo};
use onwai_n3gpp::n3_crypto::auth_payload::{METHOD_DIGITAL_SIGNATURE, PrivateKey, shared_key};
use onwai_n3gpp::n3_crypto::cipher::Cipher;
use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
use onwai_n3gpp::n3_crypto::keys::{ChildKeys, Exchange, IkeKeys};
use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity, Suite};
use onwai_n3gpp::n3_crypto::{Prf, signed_octets};
use onwai_n3gpp::n3_data::{envelope, gre, ip};
use onwai_n3gpp::n3_eap::eap5g::{Message as Eap5g, Packet};
use onwai_n3gpp::n3_esp::{NEXT_IPV4, Outbound, udp};
use onwai_n3gpp::n3_ike::{
    Attribute, Body, Configuration, Header, Identification, KeyExchange, Message, Payload,
    Proposal, Selector, Transform, exchange,
};

use crate::hex;

const UE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const N3IWF: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const INNER_UE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const INNER_NAS: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const INNER_UP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const NAS_PORT: u16 = 20000;

/// The exchange: the IP packets in order, and the key file that opens them.
#[derive(Debug, Default)]
pub struct Sample {
    pub packets: Vec<Vec<u8>>,
    pub keys: String,
}

impl Sample {
    /// As a pcap file of raw IP packets.
    pub fn pcap(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for v in [0xA1B2_C3D4u32, 0x0004_0002, 0, 0, 0x0004_0000, 101] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for (i, p) in self.packets.iter().enumerate() {
            for v in [i as u32, 0, p.len() as u32, p.len() as u32] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(p);
        }
        out
    }

    fn send(&mut self, from_ue: bool, protocol: u8, payload: &[u8]) -> Result<(), String> {
        let (source, destination) = if from_ue { (UE, N3IWF) } else { (N3IWF, UE) };
        let d = ip::Datagram {
            source: IpAddr::V4(source),
            destination: IpAddr::V4(destination),
            protocol,
            dscp: 0,
            fragment: false,
            payload,
        };
        self.packets.push(d.encode().map_err(text)?);
        Ok(())
    }

    /// An IKE message on port 4500, behind the non-ESP marker.
    fn ike(&mut self, from_ue: bool, message: &[u8]) -> Result<(), String> {
        self.udp(from_ue, &udp::ike(message))
    }

    fn udp(&mut self, from_ue: bool, payload: &[u8]) -> Result<(), String> {
        let length = u16::try_from(8 + payload.len()).map_err(text)?;
        let mut d = Vec::new();
        // the UDP checksum may be left out over IPv4
        for v in [4500, 4500, length, 0] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d.extend_from_slice(payload);
        self.send(from_ue, 17, &d)
    }
}

fn text(e: impl core::fmt::Display) -> String {
    e.to_string()
}

/// A TCP segment with PSH and ACK and a right checksum.
fn tcp(from: (Ipv4Addr, u16), to: (Ipv4Addr, u16), seq: u32, ack: u32, data: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&from.1.to_be_bytes());
    s.extend_from_slice(&to.1.to_be_bytes());
    s.extend_from_slice(&seq.to_be_bytes());
    s.extend_from_slice(&ack.to_be_bytes());
    s.extend_from_slice(&[0x50, 0x18, 0xFF, 0xFF, 0, 0, 0, 0]);
    s.extend_from_slice(data);
    let mut pseudo = [from.0.octets(), to.0.octets()].concat();
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(s.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&s);
    let mut sum: u32 = pseudo
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    s[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    s
}

fn proposal(protocol_id: u8, spi: &[u8], transforms: Vec<Transform>) -> Body {
    Body::SecurityAssociation(vec![Proposal {
        number: 1,
        protocol_id,
        spi: spi.to_vec(),
        transforms,
    }])
}

fn cbc() -> Vec<Transform> {
    vec![
        Transform::with_key_length(Transform::ENCR, 12, 256),
        Transform::new(Transform::INTEG, 12),
        Transform::new(Transform::ESN, 0),
    ]
}

fn gcm() -> Vec<Transform> {
    vec![
        Transform::with_key_length(Transform::ENCR, 20, 128),
        Transform::new(Transform::ESN, 0),
    ]
}

fn selectors() -> [Body; 2] {
    let all = vec![Selector::Range {
        ip_protocol: 0,
        start_port: 0,
        end_port: 0xFFFF,
        start: Ipv4Addr::UNSPECIFIED.into(),
        end: Ipv4Addr::BROADCAST.into(),
    }];
    [Body::TsInitiator(all.clone()), Body::TsResponder(all)]
}

fn eap(identifier: u8, message: Eap5g) -> Result<Body, String> {
    Packet {
        identifier,
        message,
    }
    .encode()
    .map(Body::Eap)
    .map_err(text)
}

fn fivegs(n: FivegsNotify) -> Result<Body, String> {
    n.encode().map(Body::Notify).map_err(text)
}

fn payloads(bodies: Vec<Body>) -> Vec<Payload> {
    bodies.into_iter().map(Payload::from).collect()
}

struct Ike {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    keys: IkeKeys,
    iv: u8,
}

impl Ike {
    fn header(&self, exchange_type: u8, flags: u8, message_id: u32) -> Header {
        Header {
            initiator_spi: self.spi_i,
            responder_spi: self.spi_r,
            minor_version: 0,
            exchange_type,
            flags,
            message_id,
        }
    }

    fn seal(&mut self, h: Header, bodies: Vec<Body>) -> Result<Vec<u8>, String> {
        self.iv += 1;
        self.keys
            .protection(h.is_from_initiator())
            .seal(h, &[], &payloads(bodies), &[self.iv; 16])
            .map_err(text)
    }
}

/// The key lines of a Child SA.
fn esp_lines(s: &mut Sample, names: (&str, &str), spis: (u32, u32), keys: &ChildKeys) {
    for (spi, k) in [
        (spis.0, &keys.initiator_to_responder),
        (spis.1, &keys.responder_to_initiator),
    ] {
        let integrity = if k.integrity.is_empty() {
            "-".to_string()
        } else {
            hex(&k.integrity)
        };
        s.keys += &format!(
            "esp {spi:08x} {} {} {} {integrity}\n",
            names.0,
            hex(&k.encryption),
            names.1
        );
    }
}

/// Builds the exchange.
pub fn exchange() -> Result<Sample, String> {
    let mut s = Sample::default();
    let suite = Suite {
        prf: Prf::HmacSha256,
        encryption: Encryption::AesCbc(32),
        integrity: Integrity::HmacSha256_128,
    };
    let dh_i = KeyPair::from_private(Group::Ecp256, &[0x11; 32]).map_err(text)?;
    let dh_r = KeyPair::from_private(Group::Ecp256, &[0x22; 32]).map_err(text)?;
    let (nonce_i, nonce_r) = ([0xA1; 32], [0xB2; 32]);
    let (spi_i, spi_r) = ([0x1A; 8], [0x2B; 8]);

    // IKE_SA_INIT, on port 4500 from the start to keep the sample to one port
    let init = |flags, responder_spi, pair: &KeyPair, nonce: [u8; 32]| {
        let ike = vec![
            Transform::with_key_length(Transform::ENCR, 12, 256),
            Transform::new(Transform::PRF, 5),
            Transform::new(Transform::INTEG, 12),
            Transform::new(Transform::DH, 19),
        ];
        Message {
            header: Header {
                initiator_spi: spi_i,
                responder_spi,
                minor_version: 0,
                exchange_type: exchange::IKE_SA_INIT,
                flags,
                message_id: 0,
            },
            payloads: payloads(vec![
                proposal(1, &[], ike),
                Body::KeyExchange(KeyExchange {
                    group: 19,
                    data: pair.public().to_vec(),
                }),
                Body::Nonce(nonce.to_vec()),
            ]),
        }
        .encode()
        .map_err(text)
    };
    let request = init(Header::INITIATOR, [0; 8], &dh_i, nonce_i)?;
    let response = init(Header::RESPONSE, spi_r, &dh_r, nonce_r)?;
    s.ike(true, &request)?;
    s.ike(false, &response)?;

    let shared = dh_i.shared(dh_r.public()).map_err(text)?;
    let nonces = Exchange {
        nonce_i: &nonce_i,
        nonce_r: &nonce_r,
        spi_i,
        spi_r,
    };
    let keys = IkeKeys::derive(suite, &shared, &nonces).map_err(text)?;
    s.keys += &format!(
        "# keys of a made-up exchange\nike {} {} aes-cbc {} {} sha256-128 {} {}\n",
        hex(&spi_i),
        hex(&spi_r),
        hex(&keys.sk_ei),
        hex(&keys.sk_er),
        hex(&keys.sk_ai),
        hex(&keys.sk_ar)
    );
    let mut ike = Ike {
        spi_i,
        spi_r,
        keys,
        iv: 0,
    };

    // IKE_AUTH: the EAP-5G session
    let [tsi, tsr] = selectors();
    let idi = Identification::new(Identification::KEY_ID, vec![0x5C; 8]);
    let h = ike.header(exchange::IKE_AUTH, Header::INITIATOR, 1);
    let m = ike.seal(
        h,
        vec![
            Body::IdInitiator(idi.clone()),
            proposal(3, &0x0000_1001u32.to_be_bytes(), cbc()),
            tsi,
            tsr,
        ],
    )?;
    s.ike(true, &m)?;

    let idr = Identification::new(Identification::FQDN, b"n3iwf.example".to_vec());
    let signed = signed_octets(
        Prf::HmacSha256,
        &response,
        &nonce_i,
        &ike.keys.sk_pr,
        &idr.body(),
    );
    let gateway = PrivateKey::from_scalar(&[0x33; 32]).map_err(text)?;
    let auth_r = gateway
        .sign(METHOD_DIGITAL_SIGNATURE, &signed)
        .map_err(text)?;
    let h = ike.header(exchange::IKE_AUTH, Header::RESPONSE, 1);
    let m = ike.seal(
        h,
        vec![
            Body::IdResponder(idr.clone()),
            Body::Authentication(auth_r),
            eap(1, Eap5g::Start { extensions: vec![] })?,
        ],
    )?;
    s.ike(false, &m)?;

    // the NAS octets are a Registration Request header and padding, not a real message
    // REGISTRATION REQUEST, initial registration with a null-scheme SUCI of the test network 001/01
    let registration = vec![
        0x7E, 0x00, 0x41, 0x79, 0x00, 0x0D, 0x01, 0x00, 0xF1, 0x10, 0xF0, 0xFF, 0x00, 0x00, 0x10,
        0x32, 0x54, 0x76, 0x98,
    ];
    let h = ike.header(exchange::IKE_AUTH, Header::INITIATOR, 2);
    let m = ike.seal(
        h,
        vec![eap(
            1,
            Eap5g::NasResponse {
                an_parameters: vec![],
                nas_pdu: registration,
                extended: None,
                extensions: vec![],
            },
        )?],
    )?;
    s.ike(true, &m)?;

    // EAP-Success
    let h = ike.header(exchange::IKE_AUTH, Header::RESPONSE, 2);
    let m = ike.seal(h, vec![Body::Eap(vec![3, 1, 0, 4])])?;
    s.ike(false, &m)?;

    // IKE_AUTH with AUTH from KN3IWF (made up here)
    let kn3iwf = [0x4B; 32];
    let signed = signed_octets(
        Prf::HmacSha256,
        &request,
        &nonce_r,
        &ike.keys.sk_pi,
        &idi.body(),
    );
    let h = ike.header(exchange::IKE_AUTH, Header::INITIATOR, 3);
    let request_address = Body::Configuration(Configuration {
        cfg_type: Configuration::REQUEST,
        attributes: vec![Attribute {
            kind: 1,
            value: Vec::new(),
        }],
    });
    let m = ike.seal(
        h,
        vec![
            Body::Authentication(shared_key(Prf::HmacSha256, &kn3iwf, &signed)),
            request_address,
        ],
    )?;
    s.ike(true, &m)?;

    let signed = signed_octets(
        Prf::HmacSha256,
        &response,
        &nonce_i,
        &ike.keys.sk_pr,
        &idr.body(),
    );
    let [tsi, tsr] = selectors();
    let h = ike.header(exchange::IKE_AUTH, Header::RESPONSE, 3);
    let inner = payloads(vec![
        Body::Authentication(shared_key(Prf::HmacSha256, &kn3iwf, &signed)),
        Body::Configuration(Configuration {
            cfg_type: Configuration::REPLY,
            attributes: vec![Attribute {
                kind: 1,
                value: INNER_UE.octets().to_vec(),
            }],
        }),
        proposal(3, &0x0000_2001u32.to_be_bytes(), cbc()),
        tsi,
        tsr,
        fivegs(FivegsNotify::NasIp4Address(INNER_NAS))?,
        fivegs(FivegsNotify::NasTcpPort(NAS_PORT))?,
    ]);
    // sent in two fragments
    let fragments = ike
        .keys
        .protection(false)
        .seal_fragments(h, &inner, 100, |n| Ok(vec![0x40 + n as u8; 16]))
        .map_err(text)?;
    for f in &fragments {
        s.ike(false, f)?;
    }

    // NAS over TCP in the signalling SA
    let algorithms = (Encryption::AesCbc(32), Integrity::HmacSha256_128);
    let child = ike
        .keys
        .child(algorithms, None, &nonce_i, &nonce_r)
        .map_err(text)?;
    // a packet is sent with the SPI its receiver chose
    esp_lines(&mut s, ("aes-cbc", "sha256-128"), (0x2001, 0x1001), &child);
    let cipher = |k| Cipher::new(algorithms, k).map_err(text);
    let mut up = Outbound::new(0x2001, cipher(&child.initiator_to_responder)?, false);
    let mut down = Outbound::new(0x1001, cipher(&child.responder_to_initiator)?, false);
    let nas_up = envelope::frame(&[0x7E, 0x02, 0, 0, 0, 0, 1, 0x7E, 0x00, 0x5E]).map_err(text)?;
    let nas_down = envelope::frame(&[0x7E, 0x02, 0, 0, 0, 0, 1, 0x7E, 0x00, 0x42]).map_err(text)?;
    for (from_ue, data) in [(true, &nas_up), (false, &nas_down)] {
        let (from, to) = if from_ue {
            ((INNER_UE, 40000), (INNER_NAS, NAS_PORT))
        } else {
            ((INNER_NAS, NAS_PORT), (INNER_UE, 40000))
        };
        let segment = tcp(from, to, 1000, 1000, data);
        let inner = ip::Datagram {
            source: from.0.into(),
            destination: to.0.into(),
            protocol: 6,
            dscp: 0,
            fragment: false,
            payload: &segment,
        }
        .encode()
        .map_err(text)?;
        let sa = if from_ue { &mut up } else { &mut down };
        let packet = sa.seal(NEXT_IPV4, &inner, &[0x77; 16]).map_err(text)?;
        // ESP on port 4500
        s.udp(from_ue, &packet)?;
    }

    // CREATE_CHILD_SA from the network: the user plane SA
    let (up_i, up_r) = ([0xC3; 32], [0xD4; 32]);
    let [tsi, tsr] = selectors();
    let h = ike.header(exchange::CREATE_CHILD_SA, 0, 0);
    let m = ike.seal(
        h,
        vec![
            proposal(3, &0x0000_3001u32.to_be_bytes(), gcm()),
            Body::Nonce(up_i.to_vec()),
            tsi,
            tsr,
            fivegs(FivegsNotify::UpIp4Address(INNER_UP))?,
            fivegs(FivegsNotify::QosInfo(QosInfo {
                pdu_session_id: 1,
                qfis: vec![9],
                default_child_sa: true,
                dscp: None,
                additional: None,
            }))?,
        ],
    )?;
    s.ike(false, &m)?;
    let [tsi, tsr] = selectors();
    let h = ike.header(
        exchange::CREATE_CHILD_SA,
        Header::INITIATOR | Header::RESPONSE,
        0,
    );
    let m = ike.seal(
        h,
        vec![
            proposal(3, &0x0000_4001u32.to_be_bytes(), gcm()),
            Body::Nonce(up_r.to_vec()),
            tsi,
            tsr,
        ],
    )?;
    s.ike(true, &m)?;

    // here the network asked, so its direction takes the first keys, and the UE receives with SPI 0x4001
    let algorithms = (Encryption::AesGcm(16, 16), Integrity::None);
    let child = ike
        .keys
        .child(algorithms, None, &up_i, &up_r)
        .map_err(text)?;
    esp_lines(&mut s, ("aes-gcm-16", "none"), (0x4001, 0x3001), &child);
    let mut up = Outbound::new(
        0x3001,
        Cipher::new(algorithms, &child.responder_to_initiator).map_err(text)?,
        false,
    );
    let user = gre::Packet {
        qfi: 9,
        rqi: false,
        payload: b"user data",
    }
    .encode()
    .map_err(text)?;
    let inner = ip::Datagram {
        source: INNER_UE.into(),
        destination: INNER_UP.into(),
        protocol: gre::PROTOCOL,
        dscp: 0,
        fragment: false,
        payload: &user,
    }
    .encode()
    .map_err(text)?;
    let packet = up.seal_counted(NEXT_IPV4, &inner).map_err(text)?;
    s.udp(true, &packet)?;
    Ok(s)
}
