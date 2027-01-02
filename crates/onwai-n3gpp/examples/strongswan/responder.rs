//! strongSwan as the UE: it starts every exchange, including the rekeyings, and the library answers as the gateway.
//!
//! Each scenario has its own connection in `tools/strongswan_interop.sh`, with its algorithms; the library takes what is offered.
//! The connection is a trap policy for one inner address, so a datagram sent there makes the daemon start the exchange.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use onwai_n3gpp::n3_crypto::auth_payload::{
    METHOD_DIGITAL_SIGNATURE, METHOD_ECDSA_384, PublicKey, shared_key, verify_shared_key,
};
use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
use onwai_n3gpp::n3_crypto::keys::{Exchange, IkeKeys};
use onwai_n3gpp::n3_crypto::protect::{Content, Reassembly};
use onwai_n3gpp::n3_crypto::signed_octets;
use onwai_n3gpp::n3_crypto::suite::{self, Suite};
use onwai_n3gpp::n3_esp::udp;
use onwai_n3gpp::n3_ike::{
    Body, Delete, Header, Identification, KeyExchange, Message, Notify, Payload, Proposal,
    Selector, Transform, exchange,
};

use crate::common::*;

/// Where the NAT rule of the script brings what the daemon sends.
const LISTEN: &str = "127.0.0.1:15500";
/// The daemon's inner address; ours is 10.99.1.N for scenario N.
const INNER_UE: Ipv4Addr = Ipv4Addr::new(10, 99, 1, 254);

struct Scenario {
    name: &'static str,
    /// The daemon signs with a certificate (`rsa` or `ec`) instead of using the pre-shared key.
    peer_certificate: bool,
    /// We sign with a certificate instead of using the pre-shared key.
    our_certificate: Option<Certificate>,
    /// The daemon rekeys the Child SA and the IKE SA, which we answer.
    rekey: bool,
    /// Send our IKE_AUTH response in fragments of this many octets.
    fragment: Option<usize>,
}

/// In the order of the connections `onwai-resp-1`, `onwai-resp-2`, ... of the script.
fn scenarios() -> Vec<Scenario> {
    let base = Scenario {
        name: "",
        peer_certificate: false,
        our_certificate: None,
        rekey: false,
        fragment: None,
    };
    let signing = |name, curve, method, wrong_key| Scenario {
        name,
        our_certificate: Some(Certificate {
            curve,
            method,
            wrong_key,
        }),
        ..base
    };
    vec![
        Scenario {
            name: "PSK, AES-CBC-256 SHA2-256, ECP256, rekeyed by strongSwan with PFS",
            rekey: true,
            ..base
        },
        Scenario {
            name: "PSK, AES-GCM-128, PRF SHA2-384, ECP384, rekeyed by strongSwan with PFS",
            rekey: true,
            ..base
        },
        Scenario {
            name: "PSK, AES-GCM-256, PRF SHA2-512, X25519, ESN, our response fragmented",
            fragment: Some(64),
            ..base
        },
        Scenario {
            name: "PSK, AES-CBC-128 SHA1, MODP2048, rekeyed by strongSwan",
            rekey: true,
            ..base
        },
        Scenario {
            name: "strongSwan signs with RSA, its request fragmented",
            peer_certificate: true,
            ..base
        },
        Scenario {
            name: "strongSwan signs with ECDSA P-256",
            peer_certificate: true,
            ..base
        },
        signing(
            "we sign with P-256, method 14",
            "p256",
            METHOD_DIGITAL_SIGNATURE,
            false,
        ),
        signing(
            "we sign with P-384, method 10",
            "p384",
            METHOD_ECDSA_384,
            false,
        ),
        signing(
            "we sign with another key than the certificate's: refused",
            "p256",
            METHOD_DIGITAL_SIGNATURE,
            true,
        ),
    ]
}

/// The first transform of each type of the first proposal offered, the DH group only if a key exchange is wanted.
fn select(offered: &Proposal, spi: &[u8], with_group: bool) -> Proposal {
    let mut transforms: Vec<Transform> = Vec::new();
    for t in &offered.transforms {
        if (with_group || t.transform_type != Transform::DH)
            && transforms
                .iter()
                .all(|s| s.transform_type != t.transform_type)
        {
            transforms.push(t.clone());
        }
    }
    Proposal {
        number: offered.number,
        protocol_id: offered.protocol_id,
        spi: spi.to_vec(),
        transforms,
    }
}

fn extended_sequence_numbers(p: &Proposal) -> bool {
    p.transforms
        .iter()
        .any(|t| t.transform_type == Transform::ESN && t.id == 1)
}

fn selectors(ours: Ipv4Addr) -> [Body; 2] {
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
        Body::TsResponder(one(ours)),
    ]
}

/// The responder's side of one IKE SA.
struct Ike {
    socket: UdpSocket,
    keys: IkeKeys,
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    /// Message ID of the next request of the daemon.
    expected: u32,
    /// Message ID of our next request.
    ours: u32,
}

impl Ike {
    /// The next datagram that is an IKE message of this SA.
    fn message(&self) -> Result<(Header, Vec<u8>)> {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let datagram = receive(&self.socket)?;
            let Some(udp::Datagram::Ike(bytes)) = udp::classify(&datagram) else {
                continue;
            };
            let header = Message::decode(bytes)?.header;
            if header.initiator_spi == self.spi_i && header.responder_spi == self.spi_r {
                return Ok((header, bytes.to_vec()));
            }
        }
        Err("no message of this IKE SA within 15 s".into())
    }

    /// Opens a message of the daemon, collecting fragments; `None` while some are missing.
    fn open(
        &self,
        header: Header,
        bytes: &[u8],
        reassembly: &mut Reassembly,
    ) -> Result<Option<Vec<Payload>>> {
        Ok(match self.keys.protection(true).open(bytes)?.content {
            Content::Payloads(p) => Some(p),
            Content::Fragment(f) => reassembly.push(header, f)?,
        })
    }

    /// The next request of the daemon.
    fn request(&mut self) -> Result<(Header, Vec<Payload>)> {
        let mut reassembly = Reassembly::default();
        loop {
            let (header, bytes) = self.message()?;
            if header.is_response() || header.message_id != self.expected {
                continue;
            }
            if let Some(p) = self.open(header, &bytes, &mut reassembly)? {
                self.expected += 1;
                return Ok((header, p));
            }
        }
    }

    fn send(&self, header: Header, bodies: Vec<Body>, fragment: Option<usize>) -> Result<()> {
        let out = self.keys.protection(false);
        let inner = payloads(bodies);
        let messages = match fragment {
            Some(part) => out.seal_fragments(header, &inner, part, |_| out.random_iv())?,
            None => vec![out.seal(header, &[], &inner, &out.random_iv()?)?],
        };
        for m in &messages {
            self.socket.send(&udp::ike(m))?;
        }
        Ok(())
    }

    fn respond(&self, to: Header, bodies: Vec<Body>, fragment: Option<usize>) -> Result<()> {
        let header = Header {
            flags: Header::RESPONSE,
            ..to
        };
        self.send(header, bodies, fragment)
    }

    /// Sends a request of ours, an INFORMATIONAL one, and waits for its response.
    fn inform(&mut self, bodies: Vec<Body>) -> Result<()> {
        let header = Header {
            initiator_spi: self.spi_i,
            responder_spi: self.spi_r,
            minor_version: 0,
            exchange_type: exchange::INFORMATIONAL,
            flags: 0,
            message_id: self.ours,
        };
        self.send(header, bodies, None)?;
        let mut reassembly = Reassembly::default();
        loop {
            let (header, bytes) = self.message()?;
            if header.is_response()
                && header.message_id == self.ours
                && self.open(header, &bytes, &mut reassembly)?.is_some()
            {
                self.ours += 1;
                return Ok(());
            }
        }
    }
}

/// Makes the daemon start the exchange of scenario `ours` and gives its IKE_SA_INIT request.
fn trigger(socket: &UdpSocket, ours: Ipv4Addr) -> Result<(SocketAddr, Vec<u8>)> {
    // requests of an earlier exchange that the daemon still repeats are read and dropped first
    socket.set_nonblocking(true)?;
    let mut buffer = vec![0; 65535];
    while socket.recv_from(&mut buffer).is_ok() {}
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    let inner = UdpSocket::bind((INNER_UE, 0))?;
    for _ in 0..4 {
        inner.send_to(b"trigger", (ours, 9))?;
        let retry = Instant::now() + Duration::from_secs(3);
        while Instant::now() < retry {
            let Ok((n, from)) = socket.recv_from(&mut buffer) else {
                break;
            };
            if let Some(udp::Datagram::Ike(bytes)) = udp::classify(&buffer[..n]) {
                let header = Message::decode(bytes)?.header;
                if header.exchange_type == exchange::IKE_SA_INIT && !header.is_response() {
                    return Ok((from, bytes.to_vec()));
                }
            }
        }
    }
    Err("strongSwan did not start the exchange".into())
}

/// Answers the rekeyings the daemon starts until it has rekeyed the Child SA and the IKE SA once each.
fn answer_rekeyings(ike: &mut Ike, mut sa: Child, ours: Ipv4Addr) -> Result<Child> {
    let (mut children, mut ikes) = (0, 0);
    let mut replaced: Option<Child> = None;
    let mut next_ike = None;
    let deadline = Instant::now() + Duration::from_secs(30);
    while children == 0 || ikes == 0 || replaced.is_some() || next_ike.is_some() {
        if Instant::now() > deadline {
            return Err(format!("after 30 s: {children} Child and {ikes} IKE rekeyings").into());
        }
        let (header, got) = ike.request()?;
        match header.exchange_type {
            exchange::CREATE_CHILD_SA => {
                let offered = chosen(&got)?.clone();
                let nonce_i = nonce(&got)?.to_vec();
                let nonce_r: [u8; 32] = random()?;
                let ke = key_exchange(&got).ok();
                let (public, shared) = match ke {
                    Some(ke) => {
                        let pair = KeyPair::generate(Group::from_id(ke.group)?)?;
                        let shared = pair.shared(&ke.data)?;
                        let public = KeyExchange {
                            group: ke.group,
                            data: pair.public().to_vec(),
                        };
                        (Some(Body::KeyExchange(public)), Some(shared))
                    }
                    None => (None, None),
                };
                if offered.protocol_id == Proposal::IKE {
                    let spi_i: [u8; 8] = offered.spi.as_slice().try_into()?;
                    let spi_r: [u8; 8] = random()?;
                    let answer = select(&offered, &spi_r, true);
                    let shared = shared.ok_or("IKE rekeying without a key exchange")?;
                    let keys = ike.keys.rekey(
                        Suite::from_proposal(&answer)?,
                        &shared,
                        &Exchange {
                            nonce_i: &nonce_i,
                            nonce_r: &nonce_r,
                            spi_i,
                            spi_r,
                        },
                    )?;
                    next_ike = Some((keys, spi_i, spi_r));
                    let mut bodies = vec![
                        Body::SecurityAssociation(vec![answer]),
                        Body::Nonce(nonce_r.to_vec()),
                    ];
                    bodies.extend(public);
                    ike.respond(header, bodies, None)?;
                } else {
                    let spi_out = u32::from_be_bytes(offered.spi.as_slice().try_into()?);
                    let spi_in = u32::from_be_bytes(random()?) | 0x100;
                    let answer = select(&offered, &spi_in.to_be_bytes(), public.is_some());
                    let new = child_sa(
                        &ike.keys,
                        suite::protection(&answer)?,
                        extended_sequence_numbers(&answer),
                        (spi_in, spi_out),
                        shared.as_ref().map(|z| z.as_slice()),
                        (&nonce_i, &nonce_r),
                        false,
                    )?;
                    replaced = Some(std::mem::replace(&mut sa, new));
                    let mut bodies = vec![
                        Body::SecurityAssociation(vec![answer]),
                        Body::Nonce(nonce_r.to_vec()),
                    ];
                    bodies.extend(public);
                    bodies.extend(selectors(ours));
                    ike.respond(header, bodies, None)?;
                }
            }
            exchange::INFORMATIONAL => {
                let delete = got.iter().find_map(|p| match &p.body {
                    Body::Delete(d) => Some(d.protocol_id),
                    _ => None,
                });
                match delete {
                    Some(Proposal::ESP) => {
                        let old = replaced
                            .take()
                            .ok_or("a Child SA deleted that was not rekeyed")?;
                        let answer = Delete {
                            protocol_id: Proposal::ESP,
                            spi_size: 4,
                            spis: vec![old.spi_in.to_be_bytes().to_vec()],
                        };
                        ike.respond(header, vec![Body::Delete(answer)], None)?;
                        children += 1;
                    }
                    Some(Proposal::IKE) => {
                        ike.respond(header, Vec::new(), None)?;
                        let (keys, spi_i, spi_r) = next_ike
                            .take()
                            .ok_or("the IKE SA deleted before it was rekeyed")?;
                        (ike.keys, ike.spi_i, ike.spi_r) = (keys, spi_i, spi_r);
                        (ike.expected, ike.ours) = (0, 0);
                        ikes += 1;
                    }
                    _ => ike.respond(header, Vec::new(), None)?,
                }
            }
            other => return Err(format!("unexpected request of exchange type {other}").into()),
        }
    }
    println!("    CREATE_CHILD_SA: answered {children} Child SA and {ikes} IKE SA rekeyings");
    Ok(sa)
}

fn run(s: &Scenario, number: u8, psk: &[u8]) -> Result<()> {
    let ours = Ipv4Addr::new(10, 99, 1, number);
    let socket = UdpSocket::bind(LISTEN)?;

    // IKE_SA_INIT
    let (from, init) = trigger(&socket, ours)?;
    socket.connect(from)?;
    socket.set_read_timeout(Some(Duration::from_secs(12)))?;
    let request = Message::decode(&init)?;
    let got = &request.payloads;
    let spi_i = request.header.initiator_spi;
    let spi_r: [u8; 8] = random()?;
    let nonce_i = nonce(got)?.to_vec();
    let nonce_r: [u8; 32] = random()?;
    let answer = select(chosen(got)?, &[], true);
    let suite = Suite::from_proposal(&answer)?;
    let ke = key_exchange(got)?;
    let pair = KeyPair::generate(Group::from_id(ke.group)?)?;
    let shared = pair.shared(&ke.data)?;
    let response = Message {
        header: Header {
            responder_spi: spi_r,
            flags: Header::RESPONSE,
            ..request.header
        },
        payloads: payloads(vec![
            Body::SecurityAssociation(vec![answer]),
            Body::KeyExchange(KeyExchange {
                group: ke.group,
                data: pair.public().to_vec(),
            }),
            Body::Nonce(nonce_r.to_vec()),
            notify(NAT_DETECTION_SOURCE_IP, random::<20>()?.to_vec()),
            notify(NAT_DETECTION_DESTINATION_IP, random::<20>()?.to_vec()),
            notify(FRAGMENTATION_SUPPORTED, Vec::new()),
            notify(SIGNATURE_HASH_ALGORITHMS, vec![0, 2, 0, 3, 0, 4]),
        ]),
    }
    .encode()?;
    socket.send(&udp::ike(&response))?;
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
        expected: 1,
        ours: 0,
    };

    // IKE_AUTH: check the daemon's AUTH, then give ours
    let (header, got) = ike.request()?;
    let idi = find(&got, "IDi", |b| match b {
        Body::IdInitiator(i) => Some(i),
        _ => None,
    })?;
    let auth = find(&got, "AUTH", |b| match b {
        Body::Authentication(a) => Some(a),
        _ => None,
    })?;
    let signed = signed_octets(suite.prf, &init, &nonce_r, &ike.keys.sk_pi, &idi.body());
    if s.peer_certificate {
        let certificate = find(&got, "CERT", |b| match b {
            Body::Certificate(c) => Some(c),
            _ => None,
        })?;
        PublicKey::from_certificate(&certificate.data)?.verify(auth, &signed)?;
    } else {
        verify_shared_key(auth, suite.prf, psk, &signed)?;
    }
    println!(
        "    IKE_AUTH: strongSwan's AUTH method {} verified",
        auth.method
    );
    let name = s.our_certificate.map_or("psk", |c| c.curve);
    let idr = Identification::new(
        Identification::RFC822_ADDR,
        format!("ue-{name}@onwai.test").into_bytes(),
    );
    let signed = signed_octets(suite.prf, &response, &nonce_i, &ike.keys.sk_pr, &idr.body());
    let (certificate, auth) = match s.our_certificate {
        Some(c) => {
            let (certificate, auth) = sign(c, &signed)?;
            (Some(certificate), auth)
        }
        None => (None, shared_key(suite.prf, psk, &signed)),
    };
    let offered = chosen(&got)?;
    let spi_out = u32::from_be_bytes(offered.spi.as_slice().try_into()?);
    let spi_in = u32::from_be_bytes(random()?) | 0x100;
    let answer = select(offered, &spi_in.to_be_bytes(), false);
    let sa = child_sa(
        &ike.keys,
        suite::protection(&answer)?,
        extended_sequence_numbers(&answer),
        (spi_in, spi_out),
        None,
        (&nonce_i, &nonce_r),
        false,
    )?;
    let mut bodies = vec![Body::IdResponder(idr)];
    bodies.extend(certificate.map(Body::Certificate));
    bodies.push(Body::Authentication(auth));
    bodies.push(Body::SecurityAssociation(vec![answer]));
    bodies.extend(selectors(ours));
    ike.respond(header, bodies, s.fragment)?;

    if s.our_certificate.is_some_and(|c| c.wrong_key) {
        let (header, got) = ike.request()?;
        let refused = got.iter().any(|p| {
            matches!(&p.body, Body::Notify(Notify { message_type, .. }) if *message_type == AUTHENTICATION_FAILED)
        });
        if !refused {
            return Err("strongSwan did not refuse the wrong signature".into());
        }
        ike.respond(header, Vec::new(), None)?;
        println!("    IKE_AUTH: refused with AUTHENTICATION_FAILED");
        return Ok(());
    }

    let used = use_sa(&mut ike, sa, s.rekey, ours);
    // also after a failure: while the SA stands, the trap does not start another exchange
    let deleted = ike.inform(vec![Body::Delete(Delete {
        protocol_id: Proposal::IKE,
        spi_size: 0,
        spis: Vec::new(),
    })]);
    used?;
    deleted?;
    println!("    INFORMATIONAL: our deletion of the IKE SA answered");
    Ok(())
}

/// Traffic through the Child SA, and what the daemon's rekeyings leave of it.
fn use_sa(ike: &mut Ike, mut sa: Child, rekey: bool, ours: Ipv4Addr) -> Result<()> {
    ping(&ike.socket, &mut sa, ours, INNER_UE)?;
    println!("    ESP: echo and reply through the first Child SA");
    if rekey {
        sa = answer_rekeyings(ike, sa, ours)?;
        ping(&ike.socket, &mut sa, ours, INNER_UE)?;
        println!("    ESP: echo and reply after the rekeyings");
    }
    Ok(())
}

/// Runs every scenario; gives the number that passed and the number there are.
pub fn run_all(psk: &[u8]) -> (usize, usize) {
    let all = scenarios();
    let mut passed = 0;
    for (number, s) in (1..).zip(&all) {
        println!("{}", s.name);
        match run(s, number, psk) {
            Ok(()) => passed += 1,
            Err(e) => println!("    FAILED: {e}"),
        }
    }
    (passed, all.len())
}
