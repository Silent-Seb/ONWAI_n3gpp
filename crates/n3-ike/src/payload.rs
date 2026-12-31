//! The payload bodies (RFC 7296 clauses 3.3 to 3.16), without their generic header.

use std::net::IpAddr;

use crate::wire::{Reader, len8, len16};
use crate::{Error, Proposal, payload_type as pt, sa};

/// Key Exchange (clause 3.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyExchange {
    pub group: u16,
    pub data: Vec<u8>,
}

/// Identification, IDi or IDr (clause 3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    pub id_type: u8,
    /// Zero when sent; kept because AUTH signs the payload body as received.
    pub reserved: [u8; 3],
    pub data: Vec<u8>,
}

impl Identification {
    pub const IPV4_ADDR: u8 = 1;
    pub const FQDN: u8 = 2;
    pub const RFC822_ADDR: u8 = 3;
    pub const IPV6_ADDR: u8 = 5;
    pub const DER_ASN1_DN: u8 = 9;
    pub const KEY_ID: u8 = 11;

    pub fn new(id_type: u8, data: Vec<u8>) -> Self {
        Self {
            id_type,
            reserved: [0; 3],
            data,
        }
    }

    /// The payload without its generic header: the "RestOfIDPayload" of clause 2.15.
    pub fn body(&self) -> Vec<u8> {
        let mut out = vec![self.id_type];
        out.extend_from_slice(&self.reserved);
        out.extend_from_slice(&self.data);
        out
    }
}

/// Certificate or Certificate Request content: the encoding and the data (clauses 3.6 and 3.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertData {
    pub encoding: u8,
    pub data: Vec<u8>,
}

impl CertData {
    pub const X509_SIGNATURE: u8 = 4;
}

/// Authentication (clause 3.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authentication {
    pub method: u8,
    pub data: Vec<u8>,
}

impl Authentication {
    pub const RSA_SIGNATURE: u8 = 1;
    pub const SHARED_KEY_MIC: u8 = 2;
    pub const DSS_SIGNATURE: u8 = 3;
    /// Any signature algorithm; the data is a [`crate::notify::DigitalSignature`] (RFC 7427).
    pub const DIGITAL_SIGNATURE: u8 = 14;
}

/// Notify (clause 3.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notify {
    /// 0 when no SPI is given.
    pub protocol_id: u8,
    pub spi: Vec<u8>,
    pub message_type: u16,
    pub data: Vec<u8>,
}

impl Notify {
    /// A notification about the IKE SA, without an SPI.
    pub fn new(message_type: u16, data: Vec<u8>) -> Self {
        Self {
            protocol_id: 0,
            spi: Vec::new(),
            message_type,
            data,
        }
    }

    /// Types below 16384 report errors (clause 3.10.1).
    pub fn is_error(&self) -> bool {
        self.message_type < 16384
    }
}

/// Delete (clause 3.11). All SPIs have `spi_size` octets; an IKE SA is deleted with none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delete {
    pub protocol_id: u8,
    pub spi_size: u8,
    pub spis: Vec<Vec<u8>>,
}

/// A traffic selector (clause 3.13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    /// TS_IPV4_ADDR_RANGE (7) or TS_IPV6_ADDR_RANGE (8), as the family of the addresses says.
    Range {
        /// 0 for any protocol.
        ip_protocol: u8,
        start_port: u16,
        end_port: u16,
        start: IpAddr,
        end: IpAddr,
    },
    /// Another selector type.
    Other {
        ts_type: u8,
        ip_protocol: u8,
        /// What follows the selector length.
        data: Vec<u8>,
    },
}

const TS_IPV4: u8 = 7;
const TS_IPV6: u8 = 8;

/// A configuration attribute (clause 3.15.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    /// 15 bits.
    pub kind: u16,
    pub value: Vec<u8>,
}

/// Configuration (clause 3.15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    pub cfg_type: u8,
    pub attributes: Vec<Attribute>,
}

impl Configuration {
    pub const REQUEST: u8 = 1;
    pub const REPLY: u8 = 2;
    pub const SET: u8 = 3;
    pub const ACK: u8 = 4;
}

/// The content of a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Body {
    SecurityAssociation(Vec<Proposal>),
    KeyExchange(KeyExchange),
    IdInitiator(Identification),
    IdResponder(Identification),
    Certificate(CertData),
    CertificateRequest(CertData),
    Authentication(Authentication),
    Nonce(Vec<u8>),
    Notify(Notify),
    Delete(Delete),
    VendorId(Vec<u8>),
    TsInitiator(Vec<Selector>),
    TsResponder(Vec<Selector>),
    /// Initialization vector, ciphertext and checksum (clause 3.14).
    Encrypted {
        /// The type of the first payload inside.
        first_payload: u8,
        data: Vec<u8>,
    },
    /// One fragment of an encrypted content (RFC 7383).
    EncryptedFragment {
        /// The type of the first payload inside, in fragment 1; 0 in the others.
        first_payload: u8,
        /// From 1 to `total`.
        number: u16,
        total: u16,
        /// Initialization vector, ciphertext and checksum.
        data: Vec<u8>,
    },
    Configuration(Configuration),
    /// One EAP packet (clause 3.16).
    Eap(Vec<u8>),
    Unknown {
        payload_type: u8,
        data: Vec<u8>,
    },
}

impl Body {
    pub fn payload_type(&self) -> u8 {
        match self {
            Self::SecurityAssociation(_) => pt::SA,
            Self::KeyExchange(_) => pt::KE,
            Self::IdInitiator(_) => pt::ID_I,
            Self::IdResponder(_) => pt::ID_R,
            Self::Certificate(_) => pt::CERT,
            Self::CertificateRequest(_) => pt::CERTREQ,
            Self::Authentication(_) => pt::AUTH,
            Self::Nonce(_) => pt::NONCE,
            Self::Notify(_) => pt::NOTIFY,
            Self::Delete(_) => pt::DELETE,
            Self::VendorId(_) => pt::VENDOR_ID,
            Self::TsInitiator(_) => pt::TS_I,
            Self::TsResponder(_) => pt::TS_R,
            Self::Encrypted { .. } => pt::ENCRYPTED,
            Self::EncryptedFragment { .. } => pt::ENCRYPTED_FRAGMENT,
            Self::Configuration(_) => pt::CONFIGURATION,
            Self::Eap(_) => pt::EAP,
            Self::Unknown { payload_type, .. } => *payload_type,
        }
    }

    /// `next` is the next payload field, which an Encrypted payload uses for its content.
    pub(crate) fn decode(kind: u8, next: u8, data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        Ok(match kind {
            pt::SA => Self::SecurityAssociation(sa::decode(data)?),
            pt::KE => {
                let group = r.u16("Diffie-Hellman group")?;
                r.u16("Key Exchange")?;
                Self::KeyExchange(KeyExchange {
                    group,
                    data: r.rest().to_vec(),
                })
            }
            pt::ID_I | pt::ID_R => {
                let id = Identification {
                    id_type: r.u8("ID type")?,
                    reserved: r.array("Identification")?,
                    data: r.rest().to_vec(),
                };
                if kind == pt::ID_I {
                    Self::IdInitiator(id)
                } else {
                    Self::IdResponder(id)
                }
            }
            pt::CERT | pt::CERTREQ => {
                let cert = CertData {
                    encoding: r.u8("certificate encoding")?,
                    data: r.rest().to_vec(),
                };
                if kind == pt::CERT {
                    Self::Certificate(cert)
                } else {
                    Self::CertificateRequest(cert)
                }
            }
            pt::AUTH => {
                let method = r.u8("authentication method")?;
                r.array::<3>("Authentication")?;
                Self::Authentication(Authentication {
                    method,
                    data: r.rest().to_vec(),
                })
            }
            pt::NONCE => Self::Nonce(data.to_vec()),
            pt::NOTIFY => {
                let protocol_id = r.u8("protocol ID")?;
                let spi_size = usize::from(r.u8("SPI size")?);
                let message_type = r.u16("notify message type")?;
                Self::Notify(Notify {
                    protocol_id,
                    message_type,
                    spi: r.bytes(spi_size, "notify SPI")?.to_vec(),
                    data: r.rest().to_vec(),
                })
            }
            pt::DELETE => {
                let protocol_id = r.u8("protocol ID")?;
                let spi_size = r.u8("SPI size")?;
                let count = usize::from(r.u16("number of SPIs")?);
                if r.len() != count * usize::from(spi_size) || (spi_size == 0 && count != 0) {
                    return Err(Error::Length("SPIs to delete"));
                }
                let spis = (0..count)
                    .map(|_| {
                        r.bytes(usize::from(spi_size), "SPI to delete")
                            .map(<[u8]>::to_vec)
                    })
                    .collect::<Result<_, _>>()?;
                Self::Delete(Delete {
                    protocol_id,
                    spi_size,
                    spis,
                })
            }
            pt::VENDOR_ID => Self::VendorId(data.to_vec()),
            pt::TS_I | pt::TS_R => {
                let count = usize::from(r.u8("number of traffic selectors")?);
                r.array::<3>("Traffic Selector")?;
                let mut list = Vec::new();
                while !r.is_empty() {
                    list.push(selector(&mut r)?);
                }
                if list.len() != count {
                    return Err(Error::Length("number of traffic selectors"));
                }
                if kind == pt::TS_I {
                    Self::TsInitiator(list)
                } else {
                    Self::TsResponder(list)
                }
            }
            pt::ENCRYPTED => Self::Encrypted {
                first_payload: next,
                data: data.to_vec(),
            },
            pt::ENCRYPTED_FRAGMENT => {
                let number = r.u16("fragment number")?;
                let total = r.u16("total fragments")?;
                if number == 0 || number > total {
                    return Err(Error::Invalid("fragment number"));
                }
                Self::EncryptedFragment {
                    first_payload: next,
                    number,
                    total,
                    data: r.rest().to_vec(),
                }
            }
            pt::CONFIGURATION => {
                let cfg_type = r.u8("CFG type")?;
                r.array::<3>("Configuration")?;
                let mut attributes = Vec::new();
                while !r.is_empty() {
                    let kind = r.u16("configuration attribute type")? & 0x7FFF;
                    let n = usize::from(r.u16("configuration attribute length")?);
                    let value = r.bytes(n, "configuration attribute")?.to_vec();
                    attributes.push(Attribute { kind, value });
                }
                Self::Configuration(Configuration {
                    cfg_type,
                    attributes,
                })
            }
            // the EAP length is that of the payload content
            pt::EAP => {
                r.u16("EAP header")?;
                if usize::from(r.u16("EAP length")?) != data.len() {
                    return Err(Error::Length("EAP packet"));
                }
                Self::Eap(data.to_vec())
            }
            payload_type => Self::Unknown {
                payload_type,
                data: data.to_vec(),
            },
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match self {
            Self::SecurityAssociation(p) => return sa::encode(p),
            Self::KeyExchange(k) => {
                out.extend_from_slice(&k.group.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&k.data);
            }
            Self::IdInitiator(id) | Self::IdResponder(id) => return Ok(id.body()),
            Self::Certificate(c) | Self::CertificateRequest(c) => {
                out.push(c.encoding);
                out.extend_from_slice(&c.data);
            }
            Self::Authentication(a) => {
                out.extend_from_slice(&[a.method, 0, 0, 0]);
                out.extend_from_slice(&a.data);
            }
            Self::Nonce(d) | Self::VendorId(d) | Self::Eap(d) => out.extend_from_slice(d),
            Self::Notify(n) => {
                out.push(n.protocol_id);
                out.push(len8(n.spi.len(), "notify SPI")?);
                out.extend_from_slice(&n.message_type.to_be_bytes());
                out.extend_from_slice(&n.spi);
                out.extend_from_slice(&n.data);
            }
            Self::Delete(d) => {
                let size = usize::from(d.spi_size);
                if d.spis.iter().any(|s| s.len() != size) || (size == 0 && !d.spis.is_empty()) {
                    return Err(Error::Length("SPIs to delete"));
                }
                out.push(d.protocol_id);
                out.push(d.spi_size);
                out.extend_from_slice(&len16(d.spis.len(), "number of SPIs")?);
                out.extend(d.spis.iter().flatten());
            }
            Self::TsInitiator(list) | Self::TsResponder(list) => {
                out.extend_from_slice(&[len8(list.len(), "number of traffic selectors")?, 0, 0, 0]);
                for s in list {
                    write_selector(&mut out, s)?;
                }
            }
            Self::Encrypted { data, .. } | Self::Unknown { data, .. } => {
                out.extend_from_slice(data);
            }
            Self::EncryptedFragment {
                number,
                total,
                data,
                ..
            } => {
                if *number == 0 || number > total {
                    return Err(Error::Invalid("fragment number"));
                }
                out.extend_from_slice(&number.to_be_bytes());
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(data);
            }
            Self::Configuration(c) => {
                out.extend_from_slice(&[c.cfg_type, 0, 0, 0]);
                for a in &c.attributes {
                    if a.kind > 0x7FFF {
                        return Err(Error::Invalid("configuration attribute type"));
                    }
                    out.extend_from_slice(&a.kind.to_be_bytes());
                    out.extend_from_slice(&len16(a.value.len(), "configuration attribute")?);
                    out.extend_from_slice(&a.value);
                }
            }
        }
        Ok(out)
    }
}

fn selector(r: &mut Reader<'_>) -> Result<Selector, Error> {
    let ts_type = r.u8("TS type")?;
    let ip_protocol = r.u8("IP protocol")?;
    let length = usize::from(r.u16("selector length")?);
    let data = r.bytes(
        length.checked_sub(4).ok_or(Error::Length("selector"))?,
        "traffic selector",
    )?;
    let address = match ts_type {
        TS_IPV4 => 4,
        TS_IPV6 => 16,
        _ => {
            return Ok(Selector::Other {
                ts_type,
                ip_protocol,
                data: data.to_vec(),
            });
        }
    };
    if data.len() != 4 + 2 * address {
        return Err(Error::Length("address range selector"));
    }
    let mut r = Reader::new(data);
    let start_port = r.u16("start port")?;
    let end_port = r.u16("end port")?;
    let ip = |r: &mut Reader<'_>| -> Result<IpAddr, Error> {
        Ok(if ts_type == TS_IPV4 {
            IpAddr::from(r.array::<4>("address")?)
        } else {
            IpAddr::from(r.array::<16>("address")?)
        })
    };
    Ok(Selector::Range {
        ip_protocol,
        start_port,
        end_port,
        start: ip(&mut r)?,
        end: ip(&mut r)?,
    })
}

fn write_selector(out: &mut Vec<u8>, s: &Selector) -> Result<(), Error> {
    match s {
        Selector::Range {
            ip_protocol,
            start_port,
            end_port,
            start,
            end,
        } => {
            let (ts_type, a, b) = match (start, end) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    (TS_IPV4, a.octets().to_vec(), b.octets().to_vec())
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    (TS_IPV6, a.octets().to_vec(), b.octets().to_vec())
                }
                _ => return Err(Error::Invalid("addresses of different families")),
            };
            out.extend_from_slice(&[ts_type, *ip_protocol]);
            out.extend_from_slice(&len16(8 + a.len() + b.len(), "traffic selector")?);
            out.extend_from_slice(&start_port.to_be_bytes());
            out.extend_from_slice(&end_port.to_be_bytes());
            out.extend(a);
            out.extend(b);
        }
        Selector::Other {
            ts_type,
            ip_protocol,
            data,
        } => {
            // the two address range types are written from their own form only
            if matches!(*ts_type, TS_IPV4 | TS_IPV6) {
                return Err(Error::Invalid("TS type"));
            }
            out.extend_from_slice(&[*ts_type, *ip_protocol]);
            out.extend_from_slice(&len16(4 + data.len(), "traffic selector")?);
            out.extend_from_slice(data);
        }
    }
    Ok(())
}
