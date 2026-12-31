//! Notify message types, and the data of those with a structure: RFC 7296 and the extensions for MOBIKE (RFC 4555), multiple
//! authentication (RFC 4739), redirect (RFC 5685), EAP-only authentication (RFC 5998), fragmentation (RFC 7383) and signature
//! authentication (RFC 7427).

use std::net::IpAddr;

use crate::wire::{Reader, len8};
use crate::{Error, Notify};

macro_rules! types {
    ($($name:ident = $value:literal,)*) => {
        $(pub const $name: u16 = $value;)*

        /// The name of a type of this list.
        pub fn name(message_type: u16) -> Option<&'static str> {
            match message_type {
                $($value => Some(stringify!($name)),)*
                _ => None,
            }
        }
    };
}

types! {
    UNSUPPORTED_CRITICAL_PAYLOAD = 1,
    INVALID_IKE_SPI = 4,
    INVALID_MAJOR_VERSION = 5,
    INVALID_SYNTAX = 7,
    INVALID_MESSAGE_ID = 9,
    INVALID_SPI = 11,
    NO_PROPOSAL_CHOSEN = 14,
    INVALID_KE_PAYLOAD = 17,
    AUTHENTICATION_FAILED = 24,
    SINGLE_PAIR_REQUIRED = 34,
    NO_ADDITIONAL_SAS = 35,
    INTERNAL_ADDRESS_FAILURE = 36,
    FAILED_CP_REQUIRED = 37,
    TS_UNACCEPTABLE = 38,
    INVALID_SELECTORS = 39,
    TEMPORARY_FAILURE = 43,
    CHILD_SA_NOT_FOUND = 44,
    INITIAL_CONTACT = 16384,
    SET_WINDOW_SIZE = 16385,
    ADDITIONAL_TS_POSSIBLE = 16386,
    IPCOMP_SUPPORTED = 16387,
    NAT_DETECTION_SOURCE_IP = 16388,
    NAT_DETECTION_DESTINATION_IP = 16389,
    COOKIE = 16390,
    USE_TRANSPORT_MODE = 16391,
    HTTP_CERT_LOOKUP_SUPPORTED = 16392,
    REKEY_SA = 16393,
    ESP_TFC_PADDING_NOT_SUPPORTED = 16394,
    NON_FIRST_FRAGMENTS_ALSO = 16395,
    MOBIKE_SUPPORTED = 16396,
    ADDITIONAL_IP4_ADDRESS = 16397,
    ADDITIONAL_IP6_ADDRESS = 16398,
    NO_ADDITIONAL_ADDRESSES = 16399,
    UPDATE_SA_ADDRESSES = 16400,
    COOKIE2 = 16401,
    NO_NATS_ALLOWED = 16402,
    MULTIPLE_AUTH_SUPPORTED = 16404,
    ANOTHER_AUTH_FOLLOWS = 16405,
    REDIRECT_SUPPORTED = 16406,
    REDIRECT = 16407,
    REDIRECTED_FROM = 16408,
    EAP_ONLY_AUTHENTICATION = 16417,
    IKEV2_FRAGMENTATION_SUPPORTED = 16430,
    SIGNATURE_HASH_ALGORITHMS = 16431,
}

/// Hash algorithm identifiers of SIGNATURE_HASH_ALGORITHMS (RFC 7427).
pub mod hash {
    pub const SHA1: u16 = 1;
    pub const SHA2_256: u16 = 2;
    pub const SHA2_384: u16 = 3;
    pub const SHA2_512: u16 = 4;
}

/// The gateway of REDIRECT and REDIRECTED_FROM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gateway {
    Address(IpAddr),
    Fqdn(Vec<u8>),
    Other {
        identity_type: u8,
        identity: Vec<u8>,
    },
}

/// The data of a notification, by its type.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotifyData {
    /// A type that carries no data.
    None,
    /// INVALID_KE_PAYLOAD: the group the responder wants.
    Group(u16),
    /// SET_WINDOW_SIZE.
    WindowSize(u32),
    /// ADDITIONAL_IP4_ADDRESS and ADDITIONAL_IP6_ADDRESS.
    Address(IpAddr),
    /// SIGNATURE_HASH_ALGORITHMS.
    HashAlgorithms(Vec<u16>),
    /// NAT_DETECTION_SOURCE_IP and NAT_DETECTION_DESTINATION_IP: SHA-1 of SPIs, address and port.
    NatDetection([u8; 20]),
    /// COOKIE (1 to 64 octets) and COOKIE2 (8 to 64 octets).
    Cookie(Vec<u8>),
    /// REDIRECT; the nonce is present in an IKE_SA_INIT response only.
    Redirect { gateway: Gateway, nonce: Vec<u8> },
    /// REDIRECTED_FROM.
    RedirectedFrom(Gateway),
    /// A type without a structure known here.
    Other(Vec<u8>),
}

fn gateway(r: &mut Reader<'_>) -> Result<Gateway, Error> {
    let identity_type = r.u8("gateway identity type")?;
    let n = usize::from(r.u8("gateway identity length")?);
    let identity = r.bytes(n, "gateway identity")?;
    Ok(match identity_type {
        1 => Gateway::Address(IpAddr::from(exact::<4>(identity)?)),
        2 => Gateway::Address(IpAddr::from(exact::<16>(identity)?)),
        3 => Gateway::Fqdn(identity.to_vec()),
        _ => Gateway::Other {
            identity_type,
            identity: identity.to_vec(),
        },
    })
}

fn write_gateway(out: &mut Vec<u8>, g: &Gateway) -> Result<(), Error> {
    let (identity_type, identity) = match g {
        Gateway::Address(IpAddr::V4(a)) => (1, a.octets().to_vec()),
        Gateway::Address(IpAddr::V6(a)) => (2, a.octets().to_vec()),
        Gateway::Fqdn(n) => (3, n.clone()),
        Gateway::Other {
            identity_type,
            identity,
        } => (*identity_type, identity.clone()),
    };
    out.push(identity_type);
    out.push(len8(identity.len(), "gateway identity")?);
    out.extend(identity);
    Ok(())
}

fn exact<const N: usize>(data: &[u8]) -> Result<[u8; N], Error> {
    data.try_into()
        .map_err(|_| Error::Length("notification data"))
}

impl Notify {
    /// The data, read as the type says. Types outside this crate come back as [`NotifyData::Other`].
    pub fn value(&self) -> Result<NotifyData, Error> {
        let data = self.data.as_slice();
        Ok(match self.message_type {
            INITIAL_CONTACT
            | ADDITIONAL_TS_POSSIBLE
            | USE_TRANSPORT_MODE
            | HTTP_CERT_LOOKUP_SUPPORTED
            | REKEY_SA
            | ESP_TFC_PADDING_NOT_SUPPORTED
            | NON_FIRST_FRAGMENTS_ALSO
            | MOBIKE_SUPPORTED
            | NO_ADDITIONAL_ADDRESSES
            | UPDATE_SA_ADDRESSES
            | NO_NATS_ALLOWED
            | MULTIPLE_AUTH_SUPPORTED
            | ANOTHER_AUTH_FOLLOWS
            | REDIRECT_SUPPORTED
            | EAP_ONLY_AUTHENTICATION
            | IKEV2_FRAGMENTATION_SUPPORTED => {
                exact::<0>(data)?;
                NotifyData::None
            }
            INVALID_KE_PAYLOAD => NotifyData::Group(u16::from_be_bytes(exact(data)?)),
            SET_WINDOW_SIZE => NotifyData::WindowSize(u32::from_be_bytes(exact(data)?)),
            ADDITIONAL_IP4_ADDRESS => NotifyData::Address(IpAddr::from(exact::<4>(data)?)),
            ADDITIONAL_IP6_ADDRESS => NotifyData::Address(IpAddr::from(exact::<16>(data)?)),
            SIGNATURE_HASH_ALGORITHMS => {
                let (pairs, odd) = data.as_chunks::<2>();
                if !odd.is_empty() {
                    return Err(Error::Length("hash algorithm list"));
                }
                NotifyData::HashAlgorithms(pairs.iter().map(|p| u16::from_be_bytes(*p)).collect())
            }
            NAT_DETECTION_SOURCE_IP | NAT_DETECTION_DESTINATION_IP => {
                NotifyData::NatDetection(exact(data)?)
            }
            COOKIE | COOKIE2 => {
                let least = if self.message_type == COOKIE { 1 } else { 8 };
                if !(least..=64).contains(&data.len()) {
                    return Err(Error::Length("cookie"));
                }
                NotifyData::Cookie(data.to_vec())
            }
            REDIRECT => {
                let mut r = Reader::new(data);
                let gateway = gateway(&mut r)?;
                NotifyData::Redirect {
                    gateway,
                    nonce: r.rest().to_vec(),
                }
            }
            REDIRECTED_FROM => {
                let mut r = Reader::new(data);
                let g = gateway(&mut r)?;
                if !r.is_empty() {
                    return Err(Error::Length("notification data"));
                }
                NotifyData::RedirectedFrom(g)
            }
            _ => NotifyData::Other(data.to_vec()),
        })
    }
}

impl NotifyData {
    /// The notification data octets.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::None => {}
            Self::Group(g) => out.extend_from_slice(&g.to_be_bytes()),
            Self::WindowSize(w) => out.extend_from_slice(&w.to_be_bytes()),
            Self::Address(IpAddr::V4(a)) => out.extend_from_slice(&a.octets()),
            Self::Address(IpAddr::V6(a)) => out.extend_from_slice(&a.octets()),
            Self::HashAlgorithms(list) => out.extend(list.iter().flat_map(|h| h.to_be_bytes())),
            Self::NatDetection(d) => out.extend_from_slice(d),
            Self::Cookie(d) | Self::Other(d) => out.extend_from_slice(d),
            Self::Redirect { gateway, nonce } => {
                write_gateway(&mut out, gateway)?;
                out.extend_from_slice(nonce);
            }
            Self::RedirectedFrom(g) => write_gateway(&mut out, g)?,
        }
        Ok(out)
    }
}

/// The Authentication Data of the "Digital Signature" method (RFC 7427 clause 3): which algorithm, and the signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalSignature {
    /// The DER AlgorithmIdentifier.
    pub algorithm: Vec<u8>,
    pub signature: Vec<u8>,
}

impl DigitalSignature {
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let n = usize::from(r.u8("ASN.1 length")?);
        Ok(Self {
            algorithm: r.bytes(n, "AlgorithmIdentifier")?.to_vec(),
            signature: r.rest().to_vec(),
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![len8(self.algorithm.len(), "AlgorithmIdentifier")?];
        out.extend_from_slice(&self.algorithm);
        out.extend_from_slice(&self.signature);
        Ok(out)
    }
}
