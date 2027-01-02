//! An exchange with the strongSwan daemon of this host, the library playing the UE. It is a test of the library against a second
//! implementation, not an IKE client: no retransmission, no timers, no state machine beyond the script below.
//!
//! ```text
//! sudo tools/strongswan_interop.sh up
//! cargo run -p onwai-n3gpp --example strongswan
//! sudo tools/strongswan_interop.sh down
//! ```
//!
//! The UE authenticates with the pre-shared key, or in some scenarios with a certificate.
//!
//! Each scenario runs IKE_SA_INIT and IKE_AUTH, sends an ICMP echo through the Child SA and opens the reply, rekeys the Child SA
//! with a new Diffie-Hellman exchange, rekeys the IKE SA, and deletes it. The gateway accepts our AUTH and our packets only if
//! our keys are its keys, and we check its AUTH and integrity values the same way.

use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use onwai_n3gpp::n3_crypto::auth_payload::{
    METHOD_DIGITAL_SIGNATURE, METHOD_ECDSA_256, METHOD_ECDSA_384, PrivateKey, PublicKey,
    shared_key, verify_shared_key,
};
use onwai_n3gpp::n3_crypto::cipher::Cipher;
use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
use onwai_n3gpp::n3_crypto::keys::{Exchange, IkeKeys};
use onwai_n3gpp::n3_crypto::protect::{Content, Reassembly};
use onwai_n3gpp::n3_crypto::suite::{self, Suite};
use onwai_n3gpp::n3_crypto::{Zeroizing, signed_octets};
use onwai_n3gpp::n3_data::ip;
use onwai_n3gpp::n3_esp::{Inbound, NEXT_IPV4, Outbound, udp};
use onwai_n3gpp::n3_ike::{
    Authentication, Body, CertData, Delete, Header, Identification, KeyExchange, Message, Notify,
    Payload, Proposal, Selector, Transform, exchange,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const GATEWAY: &str = "127.0.0.1:4500";
const INNER_UE: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 2);
const INNER_GW: Ipv4Addr = Ipv4Addr::new(10, 99, 0, 1);

// notification types (RFC 7296 §3.10.1, RFC 7383, RFC 7427)
const NAT_DETECTION_SOURCE_IP: u16 = 16388;
const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
const REKEY_SA: u16 = 16393;
const AUTHENTICATION_FAILED: u16 = 24;
const FRAGMENTATION_SUPPORTED: u16 = 16430;
const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

/// Transform IDs of one SA: encryption with its key bits, integrity (none with an AEAD).
#[derive(Clone, Copy)]
struct Algorithms {
    encryption: (u16, u16),
    integrity: Option<u16>,
}

impl Algorithms {
    fn transforms(self) -> Vec<Transform> {
        let mut t = vec![Transform::with_key_length(
            Transform::ENCR,
            self.encryption.0,
            self.encryption.1,
        )];
        t.extend(self.integrity.map(|i| Transform::new(Transform::INTEG, i)));
        t
    }
}

/// The UE authenticates with a certificate and a signature made by the library, not with the pre-shared key.
#[derive(Clone, Copy)]
struct Certificate {
    /// `p256` or `p384`.
    curve: &'static str,
    /// AUTH method: 9 or 10 for the curve, or 14.
    method: u8,
    /// Sign with a key that is not the certificate's: the gateway must refuse.
    wrong_key: bool,
}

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

const fn cbc(bits: u16, integrity: u16) -> Algorithms {
    Algorithms {
        encryption: (12, bits),
        integrity: Some(integrity),
    }
}

const fn gcm(bits: u16) -> Algorithms {
    Algorithms {
        encryption: (20, bits),
        integrity: None,
    }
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

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut out)?;
    Ok(out)
}

/// A file the setup script left for the client.
fn test_file(name: &str) -> Result<Vec<u8>> {
    let path = format!("{}/../../target/interop/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).map_err(|e| {
        format!("cannot read {path}: {e}; run `sudo tools/strongswan_interop.sh up` first").into()
    })
}

fn unhex(text: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(text)?.trim();
    let octets = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()?;
    Ok(Zeroizing::new(octets))
}

/// The UE's certificate payload and its AUTH over `signed`.
fn sign(ue: Certificate, signed: &[u8]) -> Result<(CertData, Authentication)> {
    let data = test_file(&format!("ue-{}.der", ue.curve))?;
    let mut scalar = unhex(&Zeroizing::new(test_file(&format!(
        "ue-{}.scalar",
        ue.curve
    ))?))?;
    if ue.wrong_key {
        // a random value below the group order
        scalar = Zeroizing::new(random::<32>()?.to_vec());
        scalar[0] &= 0x7F;
    }
    let certificate = CertData {
        encoding: CertData::X509_SIGNATURE,
        data,
    };
    Ok((
        certificate,
        PrivateKey::from_scalar(&scalar)?.sign(ue.method, signed)?,
    ))
}

fn payloads(bodies: Vec<Body>) -> Vec<Payload> {
    bodies.into_iter().map(Payload::from).collect()
}

fn proposal(protocol_id: u8, spi: &[u8], transforms: Vec<Transform>) -> Body {
    Body::SecurityAssociation(vec![Proposal {
        number: 1,
        protocol_id,
        spi: spi.to_vec(),
        transforms,
    }])
}

fn notify(message_type: u16, data: Vec<u8>) -> Body {
    Body::Notify(Notify::new(message_type, data))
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

/// The first payload `pick` takes; otherwise an error that names the notifications received instead.
fn find<'a, T>(got: &'a [Payload], what: &str, pick: impl Fn(&'a Body) -> Option<T>) -> Result<T> {
    got.iter().find_map(|p| pick(&p.body)).ok_or_else(|| {
        let notifications: Vec<u16> = got
            .iter()
            .filter_map(|p| match &p.body {
                Body::Notify(n) => Some(n.message_type),
                _ => None,
            })
            .collect();
        format!("no {what} in the response; notifications {notifications:?}").into()
    })
}

fn chosen(got: &[Payload]) -> Result<&Proposal> {
    find(got, "SA", |b| match b {
        Body::SecurityAssociation(p) => p.first(),
        _ => None,
    })
}

fn nonce(got: &[Payload]) -> Result<&[u8]> {
    find(got, "nonce", |b| match b {
        Body::Nonce(n) => Some(n.as_slice()),
        _ => None,
    })
}

fn key_exchange(got: &[Payload]) -> Result<&KeyExchange> {
    find(got, "KE", |b| match b {
        Body::KeyExchange(k) => Some(k),
        _ => None,
    })
}

struct Ike {
    socket: UdpSocket,
    keys: IkeKeys,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    message_id: u32,
}

fn receive(socket: &UdpSocket) -> Result<Vec<u8>> {
    let mut buffer = vec![0; 65535];
    let n = socket.recv(&mut buffer)?;
    buffer.truncate(n);
    Ok(buffer)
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

/// The two directions of a Child SA, as the UE uses them.
struct Child {
    spi_in: u32,
    out: Outbound,
    inbound: Inbound,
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
    let algorithms = suite::protection(p)?;
    let k = keys.child(algorithms, shared, nonce_i, nonce_r)?;
    let esn = s.extended_sequence_numbers;
    Ok(Child {
        spi_in,
        out: Outbound::new(
            spi_out,
            Cipher::new(algorithms, &k.initiator_to_responder)?,
            esn,
        ),
        inbound: Inbound::new(
            spi_in,
            Cipher::new(algorithms, &k.responder_to_initiator)?,
            esn,
            64,
        ),
    })
}

fn esp_transforms(s: &Scenario) -> Vec<Transform> {
    let mut t = s.esp.transforms();
    t.push(Transform::new(
        Transform::ESN,
        u16::from(s.extended_sequence_numbers),
    ));
    t
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo to the gateway's inner address through the SA, and its reply.
fn ping(socket: &UdpSocket, sa: &mut Child) -> Result<()> {
    let mut echo = vec![8, 0, 0, 0, 0x4F, 0x4E, 0, 1];
    echo.extend_from_slice(b"ONWAI interoperability echo");
    let sum = checksum(&echo);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    let request = ip::Datagram {
        source: INNER_UE.into(),
        destination: INNER_GW.into(),
        protocol: 1,
        dscp: 0,
        fragment: false,
        payload: &echo,
    }
    .encode()?;
    socket.send(&sa.out.seal_counted(NEXT_IPV4, &request)?)?;
    loop {
        let datagram = receive(socket).map_err(|e| format!("no ESP reply to the echo: {e}"))?;
        let Some(udp::Datagram::Esp(packet)) = udp::classify(&datagram) else {
            continue;
        };
        let opened = sa.inbound.open(packet)?;
        let reply = ip::Datagram::decode(&opened.payload)?;
        if reply.protocol == 1 && reply.payload.first() == Some(&0) {
            if reply.payload.get(4..) != echo.get(4..) {
                return Err("the echo reply does not carry our data".into());
            }
            return Ok(());
        }
    }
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
    ping(&ike.socket, &mut sa)?;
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
    ping(&ike.socket, &mut new)?;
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

fn main() -> Result<()> {
    let psk = unhex(&Zeroizing::new(test_file("psk")?))?;
    let mut failed = 0;
    let all = scenarios();
    for s in &all {
        println!("{}", s.name);
        if let Err(e) = run(s, &psk) {
            println!("    FAILED: {e}");
            failed += 1;
        }
    }
    println!("{} of {} scenarios passed", all.len() - failed, all.len());
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}
