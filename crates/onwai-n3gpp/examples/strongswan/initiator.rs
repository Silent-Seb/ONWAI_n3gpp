//! strongSwan as the gateway: the library is the UE and starts every exchange.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use onwai_n3gpp::n3_crypto::auth_payload::{
    METHOD_DIGITAL_SIGNATURE, METHOD_ECDSA_256, METHOD_ECDSA_384, PublicKey, shared_key,
    verify_shared_key,
};
use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
use onwai_n3gpp::n3_crypto::keys::{Exchange, IkeKeys};
use onwai_n3gpp::n3_crypto::protect::{Content, Reassembly};
use onwai_n3gpp::n3_crypto::signed_octets;
use onwai_n3gpp::n3_crypto::suite::{self, Suite};
use onwai_n3gpp::n3_esp::udp;
use onwai_n3gpp::n3_ike::{
    Authentication, Body, Delete, Header, Identification, KeyExchange, Message, Notify, Payload,
    Proposal, Selector, Transform, exchange,
};

use crate::common::*;

const GATEWAY: &str = "127.0.0.1:4500";
const INNER_UE: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const INNER_GW: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);

struct Scenario {
    name: &'static str,
    /// `psk`, `rsa` or `ec`: how the gateway authenticates.
    gateway: &'static str,
    ike: Algorithms,
    prf: u16,
    group: Group,
    esp: Algorithms,
    extended_sequence_numbers: bool,
    /// Send our IKE_AUTH request in fragments of this many octets.
    fragment: Option<usize>,
    /// Offer the hashes of RFC 7427, so that the gateway signs with method 14.
    signature_hashes: bool,
    ue: Option<Certificate>,
}

fn scenarios() -> Vec<Scenario> {
    let base = Scenario {
        name: "PSK, AES-CBC-256 SHA2-256, ECP256",
        gateway: "psk",
        ike: cbc(256, 12),
        prf: 5,
        group: Group::Ecp256,
        esp: cbc(256, 12),
        extended_sequence_numbers: false,
        fragment: None,
        signature_hashes: true,
        ue: None,
    };
    let certificate = |name, curve, method, wrong_key| Scenario {
        name,
        gateway: "ec",
        ue: Some(Certificate {
            curve,
            method,
            wrong_key,
        }),
        ..base
    };
    vec![
        Scenario { ..base },
        Scenario {
            name: "PSK, AES-GCM-128, PRF SHA2-384, ECP384",
            ike: gcm(128),
            prf: 6,
            group: Group::Ecp384,
            esp: gcm(128),
            ..base
        },
        Scenario {
            name: "PSK, AES-GCM-256, PRF SHA2-512, X25519, ESN, our request fragmented",
            ike: gcm(256),
            prf: 7,
            group: Group::X25519,
            esp: gcm(256),
            extended_sequence_numbers: true,
            fragment: Some(64),
            ..base
        },
        Scenario {
            name: "PSK, AES-CBC-128 SHA1, MODP2048",
            ike: cbc(128, 2),
            prf: 2,
            group: Group::Modp2048,
            esp: cbc(128, 2),
            ..base
        },
        Scenario {
            name: "PSK, AES-CBC-192 SHA2-384, ECP256",
            ike: cbc(192, 13),
            prf: 6,
            esp: cbc(192, 13),
            ..base
        },
        Scenario {
            name: "PSK, AES-CBC-256 SHA2-512, X25519, ESN, our request fragmented",
            ike: cbc(256, 14),
            prf: 7,
            group: Group::X25519,
            esp: cbc(256, 14),
            extended_sequence_numbers: true,
            fragment: Some(64),
            ..base
        },
        Scenario {
            name: "gateway certificate RSA, method 14, fragmented response",
            gateway: "rsa",
            ..base
        },
        Scenario {
            name: "gateway certificate RSA, method 1",
            gateway: "rsa",
            signature_hashes: false,
            ..base
        },
        Scenario {
            name: "gateway certificate ECDSA P-256, method 14",
            gateway: "ec",
            ..base
        },
        Scenario {
            name: "gateway certificate ECDSA P-256, method 9",
            gateway: "ec",
            signature_hashes: false,
            ..base
        },
        certificate(
            "UE certificate P-256, method 14",
            "p256",
            METHOD_DIGITAL_SIGNATURE,
            false,
        ),
        certificate(
            "UE certificate P-256, method 9",
            "p256",
            METHOD_ECDSA_256,
            false,
        ),
        certificate(
            "UE certificate P-384, method 14",
            "p384",
            METHOD_DIGITAL_SIGNATURE,
            false,
        ),
        certificate(
            "UE certificate P-384, method 10",
            "p384",
            METHOD_ECDSA_384,
            false,
        ),
        certificate(
            "UE certificate P-256, signed with another key: refused",
            "p256",
            METHOD_DIGITAL_SIGNATURE,
            true,
        ),
    ]
}

fn selectors() -> [Body; 2] {
    let one = |address: Ipv4Addr| {
        vec![Selector::Range {
            ip_protocol: 0,
            start_port: 0,
            end_port: 0xFFFF,
            start: address.into(),
            end: address.into(),
        }]
    };
    [
        Body::TsInitiator(one(INNER_UE)),
        Body::TsResponder(one(INNER_GW)),
    ]
}

struct Ike {
    socket: UdpSocket,
    keys: IkeKeys,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    message_id: u32,
}

impl Ike {
    /// Sends a request and gives the payloads of its response.
    fn request(
        &mut self,
        exchange_type: u8,
        inner: Vec<Body>,
        fragment: Option<usize>,
    ) -> Result<Vec<Payload>> {
        let header = Header {
            initiator_spi: self.spi_i,
            responder_spi: self.spi_r,
            minor_version: 0,
            exchange_type,
            flags: Header::INITIATOR,
            message_id: self.message_id,
        };
        let out = self.keys.protection(true);
        let inner = payloads(inner);
        let messages = match fragment {
            Some(part) => out.seal_fragments(header, &inner, part, |_| out.random_iv())?,
            None => vec![out.seal(header, &[], &inner, &out.random_iv()?)?],
        };
        for m in &messages {
            self.socket.send(&udp::ike(m))?;
        }
        let back = self.keys.protection(false);
        let mut reassembly = Reassembly::default();
        loop {
            let datagram = receive(&self.socket)?;
            let Some(udp::Datagram::Ike(bytes)) = udp::classify(&datagram) else {
                continue;
            };
            let header = Message::decode(bytes)?.header;
            // requests of the gateway and late messages are not ours
            if !header.is_response() || header.message_id != self.message_id {
                continue;
            }
            match back.open(bytes)?.content {
                Content::Payloads(p) => {
                    self.message_id += 1;
                    return Ok(p);
                }
                Content::Fragment(f) => {
                    if let Some(p) = reassembly.push(header, f)? {
                        self.message_id += 1;
                        return Ok(p);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn child(
    keys: &IkeKeys,
    s: &Scenario,
    got: &[Payload],
    spi_in: u32,
    shared: Option<&[u8]>,
    nonce_i: &[u8],
    nonce_r: &[u8],
) -> Result<Child> {
    let p = chosen(got)?;
    let spi_out = u32::from_be_bytes(p.spi.as_slice().try_into()?);
    child_sa(
        keys,
        suite::protection(p)?,
        s.extended_sequence_numbers,
        (spi_in, spi_out),
        shared,
        (nonce_i, nonce_r),
        true,
    )
}

fn esp_transforms(s: &Scenario) -> Vec<Transform> {
    let mut t = s.esp.transforms();
    t.push(Transform::new(
        Transform::ESN,
        u16::from(s.extended_sequence_numbers),
    ));
    t
}

fn run(s: &Scenario, psk: &[u8]) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.connect(GATEWAY)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;

    // IKE_SA_INIT
    let spi_i: [u8; 8] = random()?;
    let nonce_i: [u8; 32] = random()?;
    let pair = KeyPair::generate(s.group)?;
    let mut transforms = s.ike.transforms();
    transforms.push(Transform::new(Transform::PRF, s.prf));
    transforms.push(Transform::new(Transform::DH, s.group.id()));
    let mut bodies = vec![
        proposal(Proposal::IKE, &[], transforms.clone()),
        Body::KeyExchange(KeyExchange {
            group: s.group.id(),
            data: pair.public().to_vec(),
        }),
        Body::Nonce(nonce_i.to_vec()),
        // values that match nothing: the gateway takes us to be behind a NAT and keeps ESP in UDP
        notify(NAT_DETECTION_SOURCE_IP, random::<20>()?.to_vec()),
        notify(NAT_DETECTION_DESTINATION_IP, random::<20>()?.to_vec()),
        notify(FRAGMENTATION_SUPPORTED, Vec::new()),
    ];
    if s.signature_hashes {
        bodies.push(notify(SIGNATURE_HASH_ALGORITHMS, vec![0, 2, 0, 3, 0, 4]));
    }
    let init = Message {
        header: Header {
            initiator_spi: spi_i,
            responder_spi: [0; 8],
            minor_version: 0,
            exchange_type: exchange::IKE_SA_INIT,
            flags: Header::INITIATOR,
            message_id: 0,
        },
        payloads: payloads(bodies),
    }
    .encode()?;
    socket.send(&udp::ike(&init))?;
    let datagram = receive(&socket).map_err(|e| format!("no IKE_SA_INIT response: {e}"))?;
    let Some(udp::Datagram::Ike(init_response)) = udp::classify(&datagram) else {
        return Err("the IKE_SA_INIT response is not IKE".into());
    };
    let response = Message::decode(init_response)?;
    let got = &response.payloads;
    let suite = Suite::from_proposal(chosen(got)?)?;
    let nonce_r = nonce(got)?.to_vec();
    let spi_r = response.header.responder_spi;
    let shared = pair.shared(&key_exchange(got)?.data)?;
    let keys = IkeKeys::derive(
        suite,
        &shared,
        &Exchange {
            nonce_i: &nonce_i,
            nonce_r: &nonce_r,
            spi_i,
            spi_r,
        },
    )?;
    let mut ike = Ike {
        socket,
        keys,
        spi_i,
        spi_r,
        message_id: 1,
    };

    // IKE_AUTH
    let idi = Identification::new(
        Identification::RFC822_ADDR,
        format!("ue-{}@onwai.test", s.ue.map_or(s.gateway, |u| u.curve)).into_bytes(),
    );
    let gateway_name = match s.gateway {
        "psk" => "gw.onwai.test".to_string(),
        kind => format!("gw-{kind}.onwai.test"),
    };
    let idr = Identification::new(Identification::FQDN, gateway_name.into_bytes());
    let signed = signed_octets(suite.prf, &init, &nonce_r, &ike.keys.sk_pi, &idi.body());
    let spi_in = u32::from_be_bytes(random()?) | 0x100;
    let [tsi, tsr] = selectors();
    let (certificate, auth) = match s.ue {
        Some(ue) => {
            let (certificate, auth) = sign(ue, &signed)?;
            (Some(certificate), auth)
        }
        None => (None, shared_key(suite.prf, psk, &signed)),
    };
    let mut bodies = vec![Body::IdInitiator(idi)];
    bodies.extend(certificate.map(Body::Certificate));
    bodies.extend([
        Body::IdResponder(idr),
        Body::Authentication(auth),
        proposal(Proposal::ESP, &spi_in.to_be_bytes(), esp_transforms(s)),
        tsi,
        tsr,
    ]);
    let got = ike.request(exchange::IKE_AUTH, bodies, s.fragment)?;
    if s.ue.is_some_and(|u| u.wrong_key) {
        let refused = got
            .iter()
            .any(|p| matches!(&p.body, Body::Notify(n) if n.message_type == AUTHENTICATION_FAILED));
        if !refused {
            return Err("the gateway did not refuse the wrong signature".into());
        }
        println!("    IKE_AUTH: refused with AUTHENTICATION_FAILED");
        return Ok(());
    }
    let idr = find(&got, "IDr", |b| match b {
        Body::IdResponder(i) => Some(i),
        _ => None,
    })?;
    let auth: &Authentication = find(&got, "AUTH", |b| match b {
        Body::Authentication(a) => Some(a),
        _ => None,
    })?;
    let signed = signed_octets(
        suite.prf,
        init_response,
        &nonce_i,
        &ike.keys.sk_pr,
        &idr.body(),
    );
    if s.gateway == "psk" {
        verify_shared_key(auth, suite.prf, psk, &signed)?;
    } else {
        let certificate = find(&got, "CERT", |b| match b {
            Body::Certificate(c) => Some(c),
            _ => None,
        })?;
        PublicKey::from_certificate(&certificate.data)?.verify(auth, &signed)?;
    }
    println!("    IKE_AUTH: gateway AUTH method {} verified", auth.method);
    let mut sa = child(&ike.keys, s, &got, spi_in, None, &nonce_i, &nonce_r)?;
    ping(&ike.socket, &mut sa, INNER_UE, INNER_GW)?;
    println!("    ESP: echo and reply through the first Child SA");

    // CREATE_CHILD_SA: rekey the Child SA, with its own Diffie-Hellman exchange
    let pair = KeyPair::generate(s.group)?;
    let nonce_i: [u8; 32] = random()?;
    let spi_in = u32::from_be_bytes(random()?) | 0x100;
    let mut transforms_child = esp_transforms(s);
    transforms_child.push(Transform::new(Transform::DH, s.group.id()));
    // the gateway's ESP proposals name only two groups
    let with_exchange = matches!(
        (s.esp.encryption, s.extended_sequence_numbers, s.group),
        ((12, 256), false, Group::Ecp256) | ((20, 128), false, Group::Ecp384)
    );
    if !with_exchange {
        transforms_child = esp_transforms(s);
    }
    let old = Notify {
        protocol_id: Proposal::ESP,
        spi: sa.spi_in.to_be_bytes().to_vec(),
        message_type: REKEY_SA,
        data: Vec::new(),
    };
    let [tsi, tsr] = selectors();
    let mut bodies = vec![
        Body::Notify(old),
        proposal(Proposal::ESP, &spi_in.to_be_bytes(), transforms_child),
        Body::Nonce(nonce_i.to_vec()),
    ];
    if with_exchange {
        bodies.push(Body::KeyExchange(KeyExchange {
            group: s.group.id(),
            data: pair.public().to_vec(),
        }));
    }
    bodies.extend([tsi, tsr]);
    let got = ike.request(exchange::CREATE_CHILD_SA, bodies, None)?;
    let shared = match with_exchange {
        true => Some(pair.shared(&key_exchange(&got)?.data)?),
        false => None,
    };
    let mut new = child(
        &ike.keys,
        s,
        &got,
        spi_in,
        shared.as_ref().map(|z| z.as_slice()),
        &nonce_i,
        nonce(&got)?,
    )?;
    let delete = Delete {
        protocol_id: Proposal::ESP,
        spi_size: 4,
        spis: vec![sa.spi_in.to_be_bytes().to_vec()],
    };
    ike.request(exchange::INFORMATIONAL, vec![Body::Delete(delete)], None)?;
    ping(&ike.socket, &mut new, INNER_UE, INNER_GW)?;
    println!(
        "    CREATE_CHILD_SA: Child SA rekeyed{}, echo and reply through the new one",
        if with_exchange { " with PFS" } else { "" }
    );

    // CREATE_CHILD_SA: rekey the IKE SA
    let pair = KeyPair::generate(s.group)?;
    let nonce_i: [u8; 32] = random()?;
    let new_spi_i: [u8; 8] = random()?;
    let got = ike.request(
        exchange::CREATE_CHILD_SA,
        vec![
            proposal(Proposal::IKE, &new_spi_i, transforms),
            Body::Nonce(nonce_i.to_vec()),
            Body::KeyExchange(KeyExchange {
                group: s.group.id(),
                data: pair.public().to_vec(),
            }),
        ],
        None,
    )?;
    let p = chosen(&got)?;
    let new_spi_r: [u8; 8] = p.spi.as_slice().try_into()?;
    let shared = pair.shared(&key_exchange(&got)?.data)?;
    let keys = ike.keys.rekey(
        Suite::from_proposal(p)?,
        &shared,
        &Exchange {
            nonce_i: &nonce_i,
            nonce_r: nonce(&got)?,
            spi_i: new_spi_i,
            spi_r: new_spi_r,
        },
    )?;
    let delete = |protocol_id| {
        vec![Body::Delete(Delete {
            protocol_id,
            spi_size: 0,
            spis: Vec::new(),
        })]
    };
    ike.request(exchange::INFORMATIONAL, delete(Proposal::IKE), None)?;
    (ike.keys, ike.spi_i, ike.spi_r, ike.message_id) = (keys, new_spi_i, new_spi_r, 0);
    // an answer under the new keys, then the end
    ike.request(exchange::INFORMATIONAL, Vec::new(), None)?;
    ike.request(exchange::INFORMATIONAL, delete(Proposal::IKE), None)?;
    println!("    CREATE_CHILD_SA: IKE SA rekeyed, new keys answered, SA deleted");
    Ok(())
}

/// Runs every scenario; gives the number that passed and the number there are.
pub fn run_all(psk: &[u8]) -> (usize, usize) {
    let all = scenarios();
    let mut passed = 0;
    for s in &all {
        println!("{}", s.name);
        match run(s, psk) {
            Ok(()) => passed += 1,
            Err(e) => println!("    FAILED: {e}"),
        }
    }
    (passed, all.len())
}
