//! What both directions of the exchange use.

use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use onwai_n3gpp::n3_crypto::Zeroizing;
use onwai_n3gpp::n3_crypto::auth_payload::PrivateKey;
use onwai_n3gpp::n3_crypto::cipher::Cipher;
use onwai_n3gpp::n3_crypto::keys::IkeKeys;
use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity};
use onwai_n3gpp::n3_data::ip;
use onwai_n3gpp::n3_esp::{Inbound, NEXT_IPV4, Outbound, udp};
use onwai_n3gpp::n3_ike::{
    Authentication, Body, CertData, KeyExchange, Notify, Payload, Proposal, Transform,
};

pub type Result<T> = std::result::Result<T, Box<dyn Error>>;

// notification types (RFC 7296 §3.10.1, RFC 7383, RFC 7427)
pub const NAT_DETECTION_SOURCE_IP: u16 = 16388;
pub const NAT_DETECTION_DESTINATION_IP: u16 = 16389;
pub const REKEY_SA: u16 = 16393;
pub const AUTHENTICATION_FAILED: u16 = 24;
pub const FRAGMENTATION_SUPPORTED: u16 = 16430;
pub const SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

/// Transform IDs of one SA: encryption with its key bits, integrity (none with an AEAD).
#[derive(Clone, Copy)]
pub struct Algorithms {
    pub encryption: (u16, u16),
    pub integrity: Option<u16>,
}

impl Algorithms {
    pub fn transforms(self) -> Vec<Transform> {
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
pub struct Certificate {
    /// `p256` or `p384`.
    pub curve: &'static str,
    /// AUTH method: 9 or 10 for the curve, or 14.
    pub method: u8,
    /// Sign with a key that is not the certificate's: the gateway must refuse.
    pub wrong_key: bool,
}

pub const fn cbc(bits: u16, integrity: u16) -> Algorithms {
    Algorithms {
        encryption: (12, bits),
        integrity: Some(integrity),
    }
}

pub const fn gcm(bits: u16) -> Algorithms {
    Algorithms {
        encryption: (20, bits),
        integrity: None,
    }
}

pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut out)?;
    Ok(out)
}

/// A file the setup script left for the client.
pub fn test_file(name: &str) -> Result<Vec<u8>> {
    let path = format!("{}/../../target/interop/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).map_err(|e| {
        format!("cannot read {path}: {e}; run `sudo tools/strongswan_interop.sh up` first").into()
    })
}

pub fn unhex(text: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(text)?.trim();
    let octets = (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16))
        .collect::<std::result::Result<Vec<u8>, _>>()?;
    Ok(Zeroizing::new(octets))
}

/// The UE's certificate payload and its AUTH over `signed`.
pub fn sign(ue: Certificate, signed: &[u8]) -> Result<(CertData, Authentication)> {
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

pub fn payloads(bodies: Vec<Body>) -> Vec<Payload> {
    bodies.into_iter().map(Payload::from).collect()
}

pub fn proposal(protocol_id: u8, spi: &[u8], transforms: Vec<Transform>) -> Body {
    Body::SecurityAssociation(vec![Proposal {
        number: 1,
        protocol_id,
        spi: spi.to_vec(),
        transforms,
    }])
}

pub fn notify(message_type: u16, data: Vec<u8>) -> Body {
    Body::Notify(Notify::new(message_type, data))
}

/// The first payload `pick` takes; otherwise an error that names the notifications received instead.
pub fn find<'a, T>(
    got: &'a [Payload],
    what: &str,
    pick: impl Fn(&'a Body) -> Option<T>,
) -> Result<T> {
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

pub fn chosen(got: &[Payload]) -> Result<&Proposal> {
    find(got, "SA", |b| match b {
        Body::SecurityAssociation(p) => p.first(),
        _ => None,
    })
}

pub fn nonce(got: &[Payload]) -> Result<&[u8]> {
    find(got, "nonce", |b| match b {
        Body::Nonce(n) => Some(n.as_slice()),
        _ => None,
    })
}

pub fn key_exchange(got: &[Payload]) -> Result<&KeyExchange> {
    find(got, "KE", |b| match b {
        Body::KeyExchange(k) => Some(k),
        _ => None,
    })
}

pub fn receive(socket: &UdpSocket) -> Result<Vec<u8>> {
    let mut buffer = vec![0; 65535];
    let n = socket.recv(&mut buffer)?;
    buffer.truncate(n);
    Ok(buffer)
}

/// The two directions of a Child SA, as the UE uses them.
pub struct Child {
    pub spi_in: u32,
    pub out: Outbound,
    pub inbound: Inbound,
}

/// The Child SA pair for one end: `initiated` says that we started the exchange that made it, so that we send with the first
/// keys of the derivation.
#[allow(clippy::too_many_arguments)]
pub fn child_sa(
    keys: &IkeKeys,
    algorithms: (Encryption, Integrity),
    extended_sequence_numbers: bool,
    (spi_in, spi_out): (u32, u32),
    shared: Option<&[u8]>,
    (nonce_i, nonce_r): (&[u8], &[u8]),
    initiated: bool,
) -> Result<Child> {
    let k = keys.child(algorithms, shared, nonce_i, nonce_r)?;
    let (send, receive) = match initiated {
        true => (&k.initiator_to_responder, &k.responder_to_initiator),
        false => (&k.responder_to_initiator, &k.initiator_to_responder),
    };
    let esn = extended_sequence_numbers;
    Ok(Child {
        spi_in,
        out: Outbound::new(spi_out, Cipher::new(algorithms, send)?, esn),
        inbound: Inbound::new(spi_in, Cipher::new(algorithms, receive)?, esn, 64),
    })
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// An ICMP echo from our inner address to the other end's through the SA, and its reply.
pub fn ping(socket: &UdpSocket, sa: &mut Child, from: Ipv4Addr, to: Ipv4Addr) -> Result<()> {
    let mut echo = vec![8, 0, 0, 0, 0x4F, 0x4E, 0, 1];
    echo.extend_from_slice(b"ONWAI interoperability echo");
    let sum = checksum(&echo);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    let request = ip::Datagram {
        source: from.into(),
        destination: to.into(),
        protocol: 1,
        dscp: 0,
        fragment: false,
        payload: &echo,
    }
    .encode()?;
    let before = socket.read_timeout()?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    let answered = echo_until_answered(socket, sa, &request, &echo);
    socket.set_read_timeout(before)?;
    answered
}

/// Sends the echo until its reply arrives: as responder we can be ahead of the daemon, which installs the SA only when it has
/// our response, and what arrives before that is dropped.
pub fn echo_until_answered(
    socket: &UdpSocket,
    sa: &mut Child,
    request: &[u8],
    echo: &[u8],
) -> Result<()> {
    for _ in 0..10 {
        socket.send(&sa.out.seal_counted(NEXT_IPV4, request)?)?;
        let resend = Instant::now() + Duration::from_millis(500);
        while Instant::now() < resend {
            let Ok(datagram) = receive(socket) else {
                break;
            };
            let Some(udp::Datagram::Esp(packet)) = udp::classify(&datagram) else {
                continue;
            };
            // packets of an SA left over from an earlier exchange are not ours
            if onwai_n3gpp::n3_esp::spi(packet)? != sa.spi_in {
                continue;
            }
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
    Err("no ESP reply to the echo".into())
}
