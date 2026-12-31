//! IKEv2 messages (RFC 7296 clause 3): the header, the payload chain and the payloads. No cryptography: the content of an
//! Encrypted payload stays as octets, and [`decode_payloads`] reads it once it has been opened.
//!
//! Reserved fields are ignored on receipt and written as zero, except those of an Identification payload, which are part of what
//! AUTH signs. Everything that integrity protection covers must therefore be checked against the received octets, not against a
//! re-encoding.
#![forbid(unsafe_code)]

pub mod notify;
mod payload;
mod sa;
mod wire;

use std::fmt;

pub use payload::{
    Attribute, Authentication, Body, CertData, Configuration, Delete, Identification, KeyExchange,
    Notify, Selector,
};
pub use sa::{Proposal, Transform, TransformAttribute, TransformValue};
use wire::Reader;

/// Why octets are not an IKEv2 message, or why a message cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The octets end before the named field.
    Truncated(&'static str),
    /// A length or count does not fit what it describes.
    Length(&'static str),
    /// A field has a value the format does not allow.
    Invalid(&'static str),
    /// A major version other than 2.
    Version(u8),
    /// A value too large for its field.
    TooLong(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(what) => write!(f, "{what}: truncated"),
            Self::Length(what) => write!(f, "{what}: inconsistent length"),
            Self::Invalid(what) => write!(f, "{what}: invalid value"),
            Self::Version(v) => write!(f, "IKE major version {v}, not 2"),
            Self::TooLong(what) => write!(f, "{what}: too long to encode"),
        }
    }
}

impl std::error::Error for Error {}

/// Exchange types (clause 3.1).
pub mod exchange {
    pub const IKE_SA_INIT: u8 = 34;
    pub const IKE_AUTH: u8 = 35;
    pub const CREATE_CHILD_SA: u8 = 36;
    pub const INFORMATIONAL: u8 = 37;
}

/// Payload types (clause 3.2).
pub mod payload_type {
    pub const NONE: u8 = 0;
    pub const SA: u8 = 33;
    pub const KE: u8 = 34;
    pub const ID_I: u8 = 35;
    pub const ID_R: u8 = 36;
    pub const CERT: u8 = 37;
    pub const CERTREQ: u8 = 38;
    pub const AUTH: u8 = 39;
    pub const NONCE: u8 = 40;
    pub const NOTIFY: u8 = 41;
    pub const DELETE: u8 = 42;
    pub const VENDOR_ID: u8 = 43;
    pub const TS_I: u8 = 44;
    pub const TS_R: u8 = 45;
    pub const ENCRYPTED: u8 = 46;
    pub const CONFIGURATION: u8 = 47;
    pub const EAP: u8 = 48;
    /// Encrypted and Authenticated Fragment (RFC 7383).
    pub const ENCRYPTED_FRAGMENT: u8 = 53;
}

/// The length of the IKE header.
pub const HEADER_LEN: usize = 28;

/// The fixed header (clause 3.1) without the fields that follow from the payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub initiator_spi: [u8; 8],
    /// Zero in the first message of an IKE SA.
    pub responder_spi: [u8; 8],
    pub minor_version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
}

impl Header {
    pub const INITIATOR: u8 = 0x08;
    pub const VERSION: u8 = 0x10;
    pub const RESPONSE: u8 = 0x20;

    pub fn is_response(&self) -> bool {
        self.flags & Self::RESPONSE != 0
    }

    /// True if the original initiator of the IKE SA sent the message.
    pub fn is_from_initiator(&self) -> bool {
        self.flags & Self::INITIATOR != 0
    }
}

/// One payload of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// The critical bit: a receiver that does not know the type rejects the message.
    pub critical: bool,
    pub body: Body,
}

impl From<Body> for Payload {
    fn from(body: Body) -> Self {
        Self {
            critical: false,
            body,
        }
    }
}

/// An IKEv2 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub header: Header,
    pub payloads: Vec<Payload>,
}

impl Message {
    /// Reads one message, which fills `bytes` exactly (one datagram, without a non-ESP marker).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        let initiator_spi = r.array("initiator SPI")?;
        let responder_spi = r.array("responder SPI")?;
        let first = r.u8("next payload")?;
        let version = r.u8("version")?;
        if version >> 4 != 2 {
            return Err(Error::Version(version >> 4));
        }
        let exchange_type = r.u8("exchange type")?;
        let flags = r.u8("flags")?;
        let message_id = r.u32("message ID")?;
        let length = r.u32("length")?;
        if usize::try_from(length).ok() != Some(bytes.len()) {
            return Err(Error::Length("message"));
        }
        Ok(Self {
            header: Header {
                initiator_spi,
                responder_spi,
                minor_version: version & 0x0F,
                exchange_type,
                flags,
                message_id,
            },
            payloads: decode_payloads(first, r.rest())?,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (first, chain) = encode_payloads(&self.payloads)?;
        let length =
            u32::try_from(HEADER_LEN + chain.len()).map_err(|_| Error::TooLong("message"))?;
        let h = &self.header;
        let mut out = Vec::with_capacity(HEADER_LEN + chain.len());
        out.extend_from_slice(&h.initiator_spi);
        out.extend_from_slice(&h.responder_spi);
        out.push(first);
        out.push(0x20 | (h.minor_version & 0x0F));
        out.push(h.exchange_type);
        out.push(h.flags);
        out.extend_from_slice(&h.message_id.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&chain);
        Ok(out)
    }
}

/// Reads a payload chain whose first payload has type `first`: the payloads of a message, or the opened content of an Encrypted
/// payload. An Encrypted payload ends the chain.
pub fn decode_payloads(first: u8, bytes: &[u8]) -> Result<Vec<Payload>, Error> {
    let mut r = Reader::new(bytes);
    let mut kind = first;
    let mut payloads = Vec::new();
    while kind != payload_type::NONE {
        let next = r.u8("payload header")?;
        let critical = r.u8("payload header")? & 0x80 != 0;
        let length = usize::from(r.u16("payload length")?);
        let data = r.bytes(
            length.checked_sub(4).ok_or(Error::Length("payload"))?,
            "payload",
        )?;
        let body = Body::decode(kind, next, data)?;
        payloads.push(Payload { critical, body });
        // the next payload field of an Encrypted payload (or fragment) names the first payload inside it
        kind = if matches!(
            kind,
            payload_type::ENCRYPTED | payload_type::ENCRYPTED_FRAGMENT
        ) {
            payload_type::NONE
        } else {
            next
        };
    }
    if !r.is_empty() {
        return Err(Error::Length("octets after the last payload"));
    }
    Ok(payloads)
}

/// Writes a payload chain and returns the type of its first payload with the octets.
pub fn encode_payloads(payloads: &[Payload]) -> Result<(u8, Vec<u8>), Error> {
    let mut out = Vec::new();
    for (i, p) in payloads.iter().enumerate() {
        let next = match (&p.body, payloads.get(i + 1)) {
            (
                Body::Encrypted { first_payload, .. }
                | Body::EncryptedFragment { first_payload, .. },
                None,
            ) => *first_payload,
            (Body::Encrypted { .. } | Body::EncryptedFragment { .. }, Some(_)) => {
                return Err(Error::Invalid("Encrypted payload that is not the last"));
            }
            (_, following) => following.map_or(payload_type::NONE, |f| f.body.payload_type()),
        };
        let data = p.body.encode()?;
        let length = u16::try_from(data.len() + 4).map_err(|_| Error::TooLong("payload"))?;
        out.push(next);
        out.push(if p.critical { 0x80 } else { 0 });
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&data);
    }
    let first = payloads
        .first()
        .map_or(payload_type::NONE, |p| p.body.payload_type());
    Ok((first, out))
}
