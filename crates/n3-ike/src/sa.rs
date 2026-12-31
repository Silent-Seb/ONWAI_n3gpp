//! The Security Association payload: proposals, transforms and their attributes (RFC 7296 clause 3.3).

use crate::Error;
use crate::wire::{Reader, len8, len16};

/// The value of a transform attribute: two octets (AF bit set) or a counted string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransformValue {
    Short(u16),
    Long(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransformAttribute {
    /// 15 bits.
    pub kind: u16,
    pub value: TransformValue,
}

impl TransformAttribute {
    /// Key length in bits (clause 3.3.5).
    pub const KEY_LENGTH: u16 = 14;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    pub transform_type: u8,
    pub id: u16,
    pub attributes: Vec<TransformAttribute>,
}

impl Transform {
    pub const ENCR: u8 = 1;
    pub const PRF: u8 = 2;
    pub const INTEG: u8 = 3;
    pub const DH: u8 = 4;
    pub const ESN: u8 = 5;

    pub fn new(transform_type: u8, id: u16) -> Self {
        Self {
            transform_type,
            id,
            attributes: Vec::new(),
        }
    }

    pub fn with_key_length(transform_type: u8, id: u16, bits: u16) -> Self {
        Self {
            attributes: vec![TransformAttribute {
                kind: TransformAttribute::KEY_LENGTH,
                value: TransformValue::Short(bits),
            }],
            ..Self::new(transform_type, id)
        }
    }

    /// The Key Length attribute, in bits.
    pub fn key_length(&self) -> Option<u16> {
        self.attributes.iter().find_map(|a| match a.value {
            TransformValue::Short(v) if a.kind == TransformAttribute::KEY_LENGTH => Some(v),
            _ => None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    pub number: u8,
    pub protocol_id: u8,
    /// Empty in the first negotiation of an IKE SA.
    pub spi: Vec<u8>,
    pub transforms: Vec<Transform>,
}

impl Proposal {
    pub const IKE: u8 = 1;
    pub const AH: u8 = 2;
    pub const ESP: u8 = 3;
}

/// The "last substructure" values: none follows, or another proposal (2) or transform (3) does.
const LAST: u8 = 0;
const MORE_PROPOSALS: u8 = 2;
const MORE_TRANSFORMS: u8 = 3;

/// One substructure: its "last" octet and what follows its length.
fn substructure<'a>(
    r: &mut Reader<'a>,
    more: u8,
    what: &'static str,
) -> Result<(bool, &'a [u8]), Error> {
    let last = r.u8(what)?;
    if last != LAST && last != more {
        return Err(Error::Invalid(what));
    }
    r.u8(what)?;
    let length = usize::from(r.u16(what)?);
    let body = r.bytes(length.checked_sub(4).ok_or(Error::Length(what))?, what)?;
    // the flag and the enclosing length must agree
    if (last == LAST) != r.is_empty() {
        return Err(Error::Length(what));
    }
    Ok((last == LAST, body))
}

fn write_substructure(
    out: &mut Vec<u8>,
    last: bool,
    more: u8,
    body: &[u8],
    what: &'static str,
) -> Result<(), Error> {
    out.push(if last { LAST } else { more });
    out.push(0);
    out.extend_from_slice(&len16(body.len() + 4, what)?);
    out.extend_from_slice(body);
    Ok(())
}

pub(crate) fn decode(data: &[u8]) -> Result<Vec<Proposal>, Error> {
    let mut r = Reader::new(data);
    let mut proposals = Vec::new();
    while !r.is_empty() {
        let (_, body) = substructure(&mut r, MORE_PROPOSALS, "proposal")?;
        proposals.push(proposal(body)?);
    }
    Ok(proposals)
}

fn proposal(body: &[u8]) -> Result<Proposal, Error> {
    let mut r = Reader::new(body);
    let number = r.u8("proposal number")?;
    let protocol_id = r.u8("protocol ID")?;
    let spi_size = usize::from(r.u8("SPI size")?);
    let count = usize::from(r.u8("number of transforms")?);
    let spi = r.bytes(spi_size, "proposal SPI")?.to_vec();
    let mut transforms = Vec::new();
    while !r.is_empty() {
        let (_, body) = substructure(&mut r, MORE_TRANSFORMS, "transform")?;
        transforms.push(transform(body)?);
    }
    if transforms.len() != count {
        return Err(Error::Length("number of transforms"));
    }
    Ok(Proposal {
        number,
        protocol_id,
        spi,
        transforms,
    })
}

fn transform(body: &[u8]) -> Result<Transform, Error> {
    let mut r = Reader::new(body);
    let transform_type = r.u8("transform type")?;
    r.u8("transform")?;
    let id = r.u16("transform ID")?;
    let mut attributes = Vec::new();
    while !r.is_empty() {
        let head = r.u16("attribute type")?;
        let value = if head & 0x8000 != 0 {
            TransformValue::Short(r.u16("attribute value")?)
        } else {
            let n = usize::from(r.u16("attribute length")?);
            TransformValue::Long(r.bytes(n, "attribute value")?.to_vec())
        };
        attributes.push(TransformAttribute {
            kind: head & 0x7FFF,
            value,
        });
    }
    Ok(Transform {
        transform_type,
        id,
        attributes,
    })
}

pub(crate) fn encode(proposals: &[Proposal]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for (i, p) in proposals.iter().enumerate() {
        let mut body = vec![
            p.number,
            p.protocol_id,
            len8(p.spi.len(), "proposal SPI")?,
            len8(p.transforms.len(), "number of transforms")?,
        ];
        body.extend_from_slice(&p.spi);
        for (j, t) in p.transforms.iter().enumerate() {
            let mut inner = vec![t.transform_type, 0];
            inner.extend_from_slice(&t.id.to_be_bytes());
            for a in &t.attributes {
                if a.kind > 0x7FFF {
                    return Err(Error::Invalid("attribute type"));
                }
                match &a.value {
                    TransformValue::Short(v) => {
                        inner.extend_from_slice(&(a.kind | 0x8000).to_be_bytes());
                        inner.extend_from_slice(&v.to_be_bytes());
                    }
                    TransformValue::Long(v) => {
                        inner.extend_from_slice(&a.kind.to_be_bytes());
                        inner.extend_from_slice(&len16(v.len(), "attribute value")?);
                        inner.extend_from_slice(v);
                    }
                }
            }
            let last = j + 1 == p.transforms.len();
            write_substructure(&mut body, last, MORE_TRANSFORMS, &inner, "transform")?;
        }
        let last = i + 1 == proposals.len();
        write_substructure(&mut out, last, MORE_PROPOSALS, &body, "proposal")?;
    }
    Ok(out)
}
