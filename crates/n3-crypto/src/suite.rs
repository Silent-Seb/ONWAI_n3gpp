//! The algorithms of one SA (RFC 7296 §3.3.2; RFC 8247, RFC 4868, RFC 5282) and their key lengths.

use n3_ike::{Proposal, Transform};

use crate::{Error, Prf};

/// Encryption algorithm (transform type 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    /// ENCR_NULL (11), used on trusted access (TS 24.502 7.3A).
    Null,
    /// ENCR_AES_CBC (12) with the key length in octets.
    AesCbc(usize),
    /// ENCR_AES_GCM with the key length and the ICV length in octets (IDs 19 and 20 for 12 and 16). The 8-octet ICV of ID 18
    /// is not provided.
    AesGcm(usize, usize),
}

impl Encryption {
    /// From a transform; AES needs the Key Length attribute.
    pub fn from_transform(t: &Transform) -> Result<Self, Error> {
        let key = || match t.key_length() {
            Some(bits @ (128 | 192 | 256)) => Ok(usize::from(bits / 8)),
            _ => Err(Error::Unsupported),
        };
        Ok(match t.id {
            11 => Self::Null,
            12 => Self::AesCbc(key()?),
            19 => Self::AesGcm(key()?, 12),
            20 => Self::AesGcm(key()?, 16),
            _ => return Err(Error::Unsupported),
        })
    }

    /// Octets of keying material: for AES-GCM the key followed by the 4-octet salt (RFC 5282 §7.1).
    pub fn key_len(self) -> usize {
        match self {
            Self::Null => 0,
            Self::AesCbc(k) => k,
            Self::AesGcm(k, _) => k + 4,
        }
    }

    /// Whether it protects integrity itself, so that no integrity transform is used.
    pub fn is_aead(self) -> bool {
        matches!(self, Self::AesGcm(..))
    }
}

/// Integrity algorithm (transform type 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// NONE (0), with an AEAD or on ESP without integrity.
    None,
    /// AUTH_HMAC_SHA1_96 (2).
    HmacSha1_96,
    /// AUTH_HMAC_SHA2_256_128 (12).
    HmacSha256_128,
    /// AUTH_HMAC_SHA2_384_192 (13).
    HmacSha384_192,
    /// AUTH_HMAC_SHA2_512_256 (14).
    HmacSha512_256,
}

impl Integrity {
    /// From the transform ID.
    pub fn from_id(id: u16) -> Result<Self, Error> {
        Ok(match id {
            0 => Self::None,
            2 => Self::HmacSha1_96,
            12 => Self::HmacSha256_128,
            13 => Self::HmacSha384_192,
            14 => Self::HmacSha512_256,
            _ => return Err(Error::Unsupported),
        })
    }

    /// Key length in octets.
    pub fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::HmacSha1_96 => 20,
            Self::HmacSha256_128 => 32,
            Self::HmacSha384_192 => 48,
            Self::HmacSha512_256 => 64,
        }
    }

    /// Length of the checksum in octets.
    pub fn icv_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::HmacSha1_96 => 12,
            Self::HmacSha256_128 => 16,
            Self::HmacSha384_192 => 24,
            Self::HmacSha512_256 => 32,
        }
    }
}

/// The encryption and integrity algorithms chosen in a proposal (one transform of each type, as in a response).
pub fn protection(p: &Proposal) -> Result<(Encryption, Integrity), Error> {
    let find = |kind| p.transforms.iter().find(|t| t.transform_type == kind);
    let encr = Encryption::from_transform(find(Transform::ENCR).ok_or(Error::Missing)?)?;
    let integ = match find(Transform::INTEG) {
        Some(t) => Integrity::from_id(t.id)?,
        None => Integrity::None,
    };
    if encr.is_aead() && integ != Integrity::None {
        return Err(Error::Unsupported);
    }
    Ok((encr, integ))
}

/// The algorithms of an IKE SA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    /// Pseudorandom function.
    pub prf: Prf,
    /// Encryption.
    pub encryption: Encryption,
    /// Integrity.
    pub integrity: Integrity,
}

impl Suite {
    /// From the chosen IKE proposal. An IKE SA needs a PRF, and integrity unless the cipher is an AEAD (RFC 7296 §3.3.3).
    pub fn from_proposal(p: &Proposal) -> Result<Self, Error> {
        let (encryption, integrity) = protection(p)?;
        if !encryption.is_aead() && integrity == Integrity::None {
            return Err(Error::Missing);
        }
        let prf = p
            .transforms
            .iter()
            .find(|t| t.transform_type == Transform::PRF)
            .ok_or(Error::Missing)?;
        Ok(Self {
            prf: Prf::from_id(prf.id).ok_or(Error::Unsupported)?,
            encryption,
            integrity,
        })
    }
}
