//! EAP-3GPP-LimitedService (TS 24.302 clause 8.2.10): an EAP method of the Expanded type that carries EAP-AKA attributes.

use sec_eps::eap::Attribute;

use crate::Error;
use crate::eap5g::{TYPE_EXPANDED, VENDOR_ID_3GPP};

/// The Vendor-Type of the method (TS 33.402 annex C).
pub const VENDOR_TYPE: u32 = 2;

const INIT_INFO: u8 = 1;
const NOTIFICATION: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    InitInfoRequest {
        attributes: Vec<Attribute>,
        extensions: Vec<u8>,
    },
    InitInfoResponse {
        attributes: Vec<Attribute>,
        extensions: Vec<u8>,
    },
    NotificationRequest {
        attributes: Vec<Attribute>,
        extensions: Vec<u8>,
    },
    /// The figure has no spare octet and no attributes here.
    NotificationResponse { extensions: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub identifier: u8,
    pub message: Message,
}

/// The attribute length, the attributes and the extensions.
fn body(b: &[u8]) -> Result<(Vec<Attribute>, Vec<u8>), Error> {
    let short = Error::Truncated("EAP-AKA attributes");
    let (n, rest) = b.split_first_chunk().ok_or(short)?;
    let (mut list, extensions) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*n)))
        .ok_or(short)?;
    let mut attributes = Vec::new();
    while !list.is_empty() {
        let &[ty, units, ..] = list else {
            return Err(short);
        };
        let length = usize::from(units) * 4;
        if length == 0 {
            return Err(Error::Invalid("attribute length"));
        }
        let (a, rest) = list.split_at_checked(length).ok_or(short)?;
        attributes.push(Attribute {
            ty,
            value: a[2..].to_vec(),
        });
        list = rest;
    }
    Ok((attributes, extensions.to_vec()))
}

fn write_body(out: &mut Vec<u8>, attributes: &[Attribute], extensions: &[u8]) -> Result<(), Error> {
    let mut list = Vec::new();
    for a in attributes {
        let total = a.value.len() + 2;
        if !total.is_multiple_of(4) || total > 1020 {
            return Err(Error::Length("EAP attribute"));
        }
        list.extend_from_slice(&[a.ty, (total / 4) as u8]);
        list.extend_from_slice(&a.value);
    }
    let n = u16::try_from(list.len()).map_err(|_| Error::TooLong("EAP-AKA attributes"))?;
    out.push(0);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend(list);
    out.extend_from_slice(extensions);
    Ok(())
}

impl Packet {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let short = Error::Truncated("EAP-3GPP-LimitedService");
        let (head, b) = bytes.split_first_chunk::<13>().ok_or(short)?;
        let [code, identifier, l0, l1, ty, v0, v1, v2, t0, t1, t2, t3, id] = *head;
        if usize::from(u16::from_be_bytes([l0, l1])) != bytes.len() {
            return Err(Error::Length("EAP packet"));
        }
        if ty != TYPE_EXPANDED
            || u32::from_be_bytes([0, v0, v1, v2]) != VENDOR_ID_3GPP
            || u32::from_be_bytes([t0, t1, t2, t3]) != VENDOR_TYPE
        {
            return Err(Error::Invalid("EAP method"));
        }
        // a spare octet precedes the attributes
        let spared = || b.split_first().map(|(_, rest)| rest).ok_or(short);
        let message = match (code, id) {
            (1, INIT_INFO) => {
                let (attributes, extensions) = body(spared()?)?;
                Message::InitInfoRequest {
                    attributes,
                    extensions,
                }
            }
            (2, INIT_INFO) => {
                let (attributes, extensions) = body(spared()?)?;
                Message::InitInfoResponse {
                    attributes,
                    extensions,
                }
            }
            (1, NOTIFICATION) => {
                let (attributes, extensions) = body(spared()?)?;
                Message::NotificationRequest {
                    attributes,
                    extensions,
                }
            }
            (2, NOTIFICATION) => Message::NotificationResponse {
                extensions: b.to_vec(),
            },
            _ => return Err(Error::Invalid("Message-Id for this code")),
        };
        Ok(Self {
            identifier,
            message,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut rest = Vec::new();
        let (code, id) = match &self.message {
            Message::InitInfoRequest {
                attributes,
                extensions,
            } => {
                write_body(&mut rest, attributes, extensions)?;
                (1, INIT_INFO)
            }
            Message::InitInfoResponse {
                attributes,
                extensions,
            } => {
                write_body(&mut rest, attributes, extensions)?;
                (2, INIT_INFO)
            }
            Message::NotificationRequest {
                attributes,
                extensions,
            } => {
                write_body(&mut rest, attributes, extensions)?;
                (1, NOTIFICATION)
            }
            Message::NotificationResponse { extensions } => {
                rest.extend_from_slice(extensions);
                (2, NOTIFICATION)
            }
        };
        let length = u16::try_from(13 + rest.len()).map_err(|_| Error::TooLong("EAP packet"))?;
        let mut out = vec![code, self.identifier];
        out.extend_from_slice(&length.to_be_bytes());
        out.push(TYPE_EXPANDED);
        out.extend_from_slice(&VENDOR_ID_3GPP.to_be_bytes()[1..]);
        out.extend_from_slice(&VENDOR_TYPE.to_be_bytes());
        out.push(id);
        out.extend(rest);
        Ok(out)
    }
}
