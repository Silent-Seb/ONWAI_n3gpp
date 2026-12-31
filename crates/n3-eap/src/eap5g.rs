//! EAP-5G (TS 24.502 clause 9.3.2): an EAP method of the Expanded type with the 3GPP Vendor-Id, between the UE and the N3IWF or
//! TNGF. NAS messages and the values the NAS specification codes are carried as octets.
//!
//! EAP-Success and EAP-Failure, which end the session, are the plain packets of RFC 3748 and are not messages of this method.

use crate::Error;

/// EAP Type "Expanded".
pub const TYPE_EXPANDED: u8 = 254;
/// The 3GPP Vendor-Id.
pub const VENDOR_ID_3GPP: u32 = 10415;
/// The Vendor-Type of EAP-5G (TS 33.402 annex C).
pub const VENDOR_TYPE: u32 = 3;

const REQUEST: u8 = 1;
const RESPONSE: u8 = 2;
const ID_START: u8 = 1;
const ID_NAS: u8 = 2;
const ID_NOTIFICATION: u8 = 3;
const ID_STOP: u8 = 4;

/// A PLMN identity as the three octets of TS 24.502 figure 9.2.3-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plmn(pub [u8; 3]);

impl Plmn {
    /// MCC and MNC as decimal digits, five or six of them; `None` if a nibble is not a digit.
    pub fn digits(self) -> Option<String> {
        let [a, b, c] = self.0;
        let mut nibbles = vec![a & 0x0F, a >> 4, b & 0x0F, c & 0x0F, c >> 4];
        // a filler in the third MNC digit means a two-digit MNC
        if b >> 4 != 0x0F {
            nibbles.push(b >> 4);
        }
        nibbles
            .into_iter()
            .map(|n| char::from_digit(n.into(), 10))
            .collect()
    }
}

/// An AN-parameter of the 5G-NAS response.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnParameter {
    /// Clause 9.2.1.
    Guami {
        plmn: Plmn,
        amf_region_id: u8,
        /// 10 bits.
        amf_set_id: u16,
        /// 6 bits.
        amf_pointer: u8,
    },
    SelectedPlmn(Plmn),
    /// The value part of the NSSAI element of TS 24.501 clause 9.11.3.37.
    RequestedNssai(Vec<u8>),
    /// Clause 9.2.2, bits 1 to 4.
    EstablishmentCause(u8),
    /// Clause 9.2.7: assignment mode and NID digits.
    SelectedNid([u8; 6]),
    /// The value part of a 5GS mobile identity (5G-GUTI or SUCI).
    UeIdentity(Vec<u8>),
    OnboardingIndication,
    /// 1 native 5G-GUTI, 2 from a 4G-GUTI.
    GuamiType(u8),
    /// A spare type, or a known one whose value has the wrong length.
    Other {
        kind: u8,
        value: Vec<u8>,
    },
}

impl AnParameter {
    fn decode(kind: u8, v: &[u8]) -> Self {
        let other = || Self::Other {
            kind,
            value: v.to_vec(),
        };
        match (kind, v) {
            (1, &[a, b, c, region, set, last]) => Self::Guami {
                plmn: Plmn([a, b, c]),
                amf_region_id: region,
                amf_set_id: u16::from(set) << 2 | u16::from(last >> 6),
                amf_pointer: last & 0x3F,
            },
            (2, &[a, b, c]) => Self::SelectedPlmn(Plmn([a, b, c])),
            (3, _) => Self::RequestedNssai(v.to_vec()),
            // the spare bits are ignored
            (4, &[cause]) => Self::EstablishmentCause(cause & 0x0F),
            (5, _) => v.try_into().map_or_else(|_| other(), Self::SelectedNid),
            (6, [_, ..]) => Self::UeIdentity(v.to_vec()),
            (7, []) => Self::OnboardingIndication,
            (8, &[t]) => Self::GuamiType(t),
            _ => other(),
        }
    }

    fn encode(&self) -> Result<(u8, Vec<u8>), Error> {
        Ok(match self {
            Self::Guami {
                plmn,
                amf_region_id,
                amf_set_id,
                amf_pointer,
            } => {
                if *amf_set_id > 0x3FF || *amf_pointer > 0x3F {
                    return Err(Error::Invalid("GUAMI"));
                }
                let [a, b, c] = plmn.0;
                let set = (amf_set_id >> 2) as u8;
                let last = ((amf_set_id & 3) as u8) << 6 | amf_pointer;
                (1, vec![a, b, c, *amf_region_id, set, last])
            }
            Self::SelectedPlmn(p) => (2, p.0.to_vec()),
            Self::RequestedNssai(v) => (3, v.clone()),
            Self::EstablishmentCause(c) => (4, vec![c & 0x0F]),
            Self::SelectedNid(n) => (5, n.to_vec()),
            Self::UeIdentity(v) => (6, v.clone()),
            Self::OnboardingIndication => (7, Vec::new()),
            Self::GuamiType(t) => (8, vec![*t]),
            Self::Other { kind, value } => (*kind, value.clone()),
        })
    }
}

/// An AN-parameter of the 5G-Notification request: where a TNGF can be reached.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotificationParameter {
    TngfIpv4([u8; 4]),
    TngfIpv6([u8; 16]),
    Other { kind: u8, value: Vec<u8> },
}

/// An extended AN-parameter, with a two-octet length; type 6 is a long UE identity (SUCI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedAnParameter {
    pub kind: u8,
    pub value: Vec<u8>,
}

/// The EAP-5G messages. `extensions` are spare octets at the end, kept as received.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// EAP-Request/5G-Start.
    Start { extensions: Vec<u8> },
    /// EAP-Response/5G-NAS, from the UE.
    NasResponse {
        an_parameters: Vec<AnParameter>,
        nas_pdu: Vec<u8>,
        /// `None` if the message ends after the NAS-PDU.
        extended: Option<Vec<ExtendedAnParameter>>,
        extensions: Vec<u8>,
    },
    /// EAP-Request/5G-NAS, to the UE.
    NasRequest {
        nas_pdu: Vec<u8>,
        extensions: Vec<u8>,
    },
    /// EAP-Response/5G-Stop.
    Stop { extensions: Vec<u8> },
    /// EAP-Request/5G-Notification.
    NotificationRequest {
        parameters: Vec<NotificationParameter>,
        extensions: Vec<u8>,
    },
    /// EAP-Response/5G-Notification.
    NotificationResponse { extensions: Vec<u8> },
}

/// One EAP packet of the method.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub identifier: u8,
    pub message: Message,
}

fn take<'a>(b: &mut &'a [u8], n: usize, what: &'static str) -> Result<&'a [u8], Error> {
    let (head, tail) = b.split_at_checked(n).ok_or(Error::Truncated(what))?;
    *b = tail;
    Ok(head)
}

/// A field with a two-octet length in front.
fn field<'a>(b: &mut &'a [u8], what: &'static str) -> Result<&'a [u8], Error> {
    let n = take(b, 2, what)?;
    take(b, usize::from(u16::from_be_bytes([n[0], n[1]])), what)
}

/// Type, length of `width` octets and value, until the end.
fn parameters(mut b: &[u8], width: usize) -> Result<Vec<(u8, &[u8])>, Error> {
    let mut list = Vec::new();
    while !b.is_empty() {
        let kind = take(&mut b, 1, "AN-parameter")?[0];
        let length = take(&mut b, width, "AN-parameter")?
            .iter()
            .fold(0, |n, &o| n << 8 | usize::from(o));
        list.push((kind, take(&mut b, length, "AN-parameter")?));
    }
    Ok(list)
}

fn put_field(out: &mut Vec<u8>, value: &[u8], what: &'static str) -> Result<(), Error> {
    let n = u16::try_from(value.len()).map_err(|_| Error::TooLong(what))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn put_short(out: &mut Vec<u8>, kind: u8, value: &[u8]) -> Result<(), Error> {
    out.push(kind);
    out.push(u8::try_from(value.len()).map_err(|_| Error::TooLong("AN-parameter"))?);
    out.extend_from_slice(value);
    Ok(())
}

impl Packet {
    /// Reads an EAP-5G request or response that fills `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut b = bytes;
        let head = take(&mut b, 4, "EAP header")?;
        let (code, identifier) = (head[0], head[1]);
        if usize::from(u16::from_be_bytes([head[2], head[3]])) != bytes.len() {
            return Err(Error::Length("EAP packet"));
        }
        let method = take(&mut b, 8, "expanded type")?;
        let vendor = u32::from_be_bytes([0, method[1], method[2], method[3]]);
        let vendor_type = u32::from_be_bytes([method[4], method[5], method[6], method[7]]);
        if method[0] != TYPE_EXPANDED || vendor != VENDOR_ID_3GPP || vendor_type != VENDOR_TYPE {
            return Err(Error::Invalid("EAP method"));
        }
        // message identifier and a spare octet
        let id = take(&mut b, 2, "Message-Id")?[0];
        let message = match (code, id) {
            (REQUEST, ID_START) => Message::Start {
                extensions: b.to_vec(),
            },
            (REQUEST, ID_NAS) => Message::NasRequest {
                nas_pdu: field(&mut b, "NAS-PDU")?.to_vec(),
                extensions: b.to_vec(),
            },
            (RESPONSE, ID_NAS) => {
                let list = parameters(field(&mut b, "AN-parameters")?, 1)?;
                let an_parameters = list
                    .into_iter()
                    .map(|(k, v)| AnParameter::decode(k, v))
                    .collect();
                let nas_pdu = field(&mut b, "NAS-PDU")?.to_vec();
                // present if there is room for its length
                let extended = if b.len() >= 2 {
                    let list = parameters(field(&mut b, "extended-AN-parameters")?, 2)?;
                    Some(
                        list.into_iter()
                            .map(|(kind, v)| ExtendedAnParameter {
                                kind,
                                value: v.to_vec(),
                            })
                            .collect(),
                    )
                } else {
                    None
                };
                Message::NasResponse {
                    an_parameters,
                    nas_pdu,
                    extended,
                    extensions: b.to_vec(),
                }
            }
            (REQUEST, ID_NOTIFICATION) => {
                let list = parameters(field(&mut b, "AN-parameters")?, 1)?;
                let parameters = list
                    .into_iter()
                    .map(|(kind, v)| {
                        let other = || NotificationParameter::Other {
                            kind,
                            value: v.to_vec(),
                        };
                        match kind {
                            1 => v
                                .try_into()
                                .map_or_else(|_| other(), NotificationParameter::TngfIpv4),
                            2 => v
                                .try_into()
                                .map_or_else(|_| other(), NotificationParameter::TngfIpv6),
                            _ => other(),
                        }
                    })
                    .collect();
                Message::NotificationRequest {
                    parameters,
                    extensions: b.to_vec(),
                }
            }
            (RESPONSE, ID_NOTIFICATION) => Message::NotificationResponse {
                extensions: b.to_vec(),
            },
            (RESPONSE, ID_STOP) => Message::Stop {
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
        let mut body = Vec::new();
        let (code, id) = match &self.message {
            Message::Start { extensions } => {
                body.extend_from_slice(extensions);
                (REQUEST, ID_START)
            }
            Message::NasRequest {
                nas_pdu,
                extensions,
            } => {
                put_field(&mut body, nas_pdu, "NAS-PDU")?;
                body.extend_from_slice(extensions);
                (REQUEST, ID_NAS)
            }
            Message::NasResponse {
                an_parameters,
                nas_pdu,
                extended,
                extensions,
            } => {
                let mut list = Vec::new();
                for p in an_parameters {
                    let (kind, value) = p.encode()?;
                    put_short(&mut list, kind, &value)?;
                }
                put_field(&mut body, &list, "AN-parameters")?;
                put_field(&mut body, nas_pdu, "NAS-PDU")?;
                match extended {
                    Some(parameters) => {
                        let mut list = Vec::new();
                        for p in parameters {
                            list.push(p.kind);
                            put_field(&mut list, &p.value, "extended-AN-parameter")?;
                        }
                        put_field(&mut body, &list, "extended-AN-parameters")?;
                    }
                    // two or more octets here would be read as that field
                    None if extensions.len() >= 2 => {
                        return Err(Error::Invalid("extensions without extended parameters"));
                    }
                    None => {}
                }
                body.extend_from_slice(extensions);
                (RESPONSE, ID_NAS)
            }
            Message::Stop { extensions } => {
                body.extend_from_slice(extensions);
                (RESPONSE, ID_STOP)
            }
            Message::NotificationRequest {
                parameters,
                extensions,
            } => {
                let mut list = Vec::new();
                for p in parameters {
                    match p {
                        NotificationParameter::TngfIpv4(a) => put_short(&mut list, 1, a)?,
                        NotificationParameter::TngfIpv6(a) => put_short(&mut list, 2, a)?,
                        NotificationParameter::Other { kind, value } => {
                            put_short(&mut list, *kind, value)?;
                        }
                    }
                }
                put_field(&mut body, &list, "AN-parameters")?;
                body.extend_from_slice(extensions);
                (REQUEST, ID_NOTIFICATION)
            }
            Message::NotificationResponse { extensions } => {
                body.extend_from_slice(extensions);
                (RESPONSE, ID_NOTIFICATION)
            }
        };
        let length = u16::try_from(14 + body.len()).map_err(|_| Error::TooLong("EAP packet"))?;
        let mut out = vec![code, self.identifier];
        out.extend_from_slice(&length.to_be_bytes());
        out.push(TYPE_EXPANDED);
        out.extend_from_slice(&VENDOR_ID_3GPP.to_be_bytes()[1..]);
        out.extend_from_slice(&VENDOR_TYPE.to_be_bytes());
        out.extend_from_slice(&[id, 0]);
        out.extend(body);
        Ok(out)
    }
}
