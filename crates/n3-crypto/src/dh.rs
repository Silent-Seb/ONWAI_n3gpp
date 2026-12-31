//! Diffie-Hellman (RFC 7296 §3.4): the MODP groups of RFC 3526, the ECP groups of RFC 5903 and Curve25519 (RFC 8031).

use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
use crypto_bigint::{BoxedUint, Odd};
use zeroize::Zeroizing;

use crate::Error;
use crate::keys::Secret;
use crate::primes::{MODP_2048, MODP_3072, MODP_4096};

/// A Diffie-Hellman group (transform type 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// 2048-bit MODP, 14.
    Modp2048,
    /// 3072-bit MODP, 15.
    Modp3072,
    /// 4096-bit MODP, 16.
    Modp4096,
    /// 256-bit random ECP, 19.
    Ecp256,
    /// 384-bit random ECP, 20.
    Ecp384,
    /// Curve25519, 31.
    X25519,
}

/// Octets of a MODP private exponent: at least the sizes of RFC 3526 §8.
const EXPONENT: usize = 64;

impl Group {
    /// The IANA transform ID.
    pub fn id(self) -> u16 {
        match self {
            Self::Modp2048 => 14,
            Self::Modp3072 => 15,
            Self::Modp4096 => 16,
            Self::Ecp256 => 19,
            Self::Ecp384 => 20,
            Self::X25519 => 31,
        }
    }

    /// From the transform ID.
    pub fn from_id(id: u16) -> Result<Self, Error> {
        [
            Self::Modp2048,
            Self::Modp3072,
            Self::Modp4096,
            Self::Ecp256,
            Self::Ecp384,
            Self::X25519,
        ]
        .into_iter()
        .find(|g| g.id() == id)
        .ok_or(Error::Unsupported)
    }

    /// Octets of the Key Exchange Data field.
    pub fn public_len(self) -> usize {
        match self {
            Self::Modp2048 => 256,
            Self::Modp3072 => 384,
            Self::Modp4096 => 512,
            Self::Ecp256 => 64,
            Self::Ecp384 => 96,
            Self::X25519 => 32,
        }
    }

    /// Octets of the private value.
    pub fn private_len(self) -> usize {
        match self {
            Self::Modp2048 | Self::Modp3072 | Self::Modp4096 => EXPONENT,
            Self::Ecp256 | Self::X25519 => 32,
            Self::Ecp384 => 48,
        }
    }

    fn prime(self) -> Option<&'static str> {
        match self {
            Self::Modp2048 => Some(MODP_2048),
            Self::Modp3072 => Some(MODP_3072),
            Self::Modp4096 => Some(MODP_4096),
            _ => None,
        }
    }
}

/// One side's key pair.
pub struct KeyPair {
    group: Group,
    private: Secret,
    public: Vec<u8>,
}

impl core::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyPair")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    /// A new pair from the operating system's randomness.
    pub fn generate(group: Group) -> Result<Self, Error> {
        let mut private = Zeroizing::new(vec![0; group.private_len()]);
        // An ECP scalar of zero or above the order is refused; drawing again is then enough.
        for _ in 0..8 {
            getrandom::fill(&mut private).map_err(|_| Error::Random)?;
            match Self::from_private(group, &private) {
                Err(Error::PrivateValue) => {}
                other => return other,
            }
        }
        Err(Error::Random)
    }

    /// From a private value of [`Group::private_len`] octets: big endian, except for Curve25519 (RFC 7748).
    pub fn from_private(group: Group, private: &[u8]) -> Result<Self, Error> {
        if private.len() != group.private_len() {
            return Err(Error::Length);
        }
        let public = match group {
            Group::Ecp256 => {
                let k = p256::SecretKey::from_slice(private).map_err(|_| Error::PrivateValue)?;
                use p256::elliptic_curve::sec1::ToSec1Point;
                k.public_key().to_sec1_point(false).as_bytes()[1..].to_vec()
            }
            Group::Ecp384 => {
                let k = p384::SecretKey::from_slice(private).map_err(|_| Error::PrivateValue)?;
                use p384::elliptic_curve::sec1::ToSec1Point;
                k.public_key().to_sec1_point(false).as_bytes()[1..].to_vec()
            }
            Group::X25519 => {
                let k: [u8; 32] = private.try_into().map_err(|_| Error::Length)?;
                x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec()
            }
            _ => {
                if private.iter().all(|&b| b == 0) {
                    return Err(Error::PrivateValue);
                }
                let mut two = vec![0; group.public_len()];
                two[group.public_len() - 1] = 2;
                modp(group, &two, private)?.to_vec()
            }
        };
        Ok(Self {
            group,
            private: Zeroizing::new(private.to_vec()),
            public,
        })
    }

    /// The group.
    pub fn group(&self) -> Group {
        self.group
    }

    /// The Key Exchange Data to send.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// g^ir from the peer's Key Exchange Data, as RFC 7296 §2.14 uses it (for ECP the x coordinate, RFC 5903 §7).
    pub fn shared(&self, peer: &[u8]) -> Result<Secret, Error> {
        if peer.len() != self.group.public_len() {
            return Err(Error::Length);
        }
        let point = || [&[4u8][..], peer].concat();
        let out = match self.group {
            Group::Ecp256 => {
                let k =
                    p256::SecretKey::from_slice(&self.private).map_err(|_| Error::PrivateValue)?;
                let y =
                    p256::PublicKey::from_sec1_bytes(&point()).map_err(|_| Error::PublicValue)?;
                let s = p256::ecdh::diffie_hellman(k.to_nonzero_scalar(), y.as_affine());
                s.raw_secret_bytes().to_vec()
            }
            Group::Ecp384 => {
                let k =
                    p384::SecretKey::from_slice(&self.private).map_err(|_| Error::PrivateValue)?;
                let y =
                    p384::PublicKey::from_sec1_bytes(&point()).map_err(|_| Error::PublicValue)?;
                let s = p384::ecdh::diffie_hellman(k.to_nonzero_scalar(), y.as_affine());
                s.raw_secret_bytes().to_vec()
            }
            Group::X25519 => {
                let k: [u8; 32] = self.private[..].try_into().map_err(|_| Error::Length)?;
                let u: [u8; 32] = peer.try_into().map_err(|_| Error::Length)?;
                let s = Zeroizing::new(x25519_dalek::x25519(k, u));
                // RFC 8031 §2: an all-zero result must be rejected.
                if s.iter().all(|&b| b == 0) {
                    return Err(Error::PublicValue);
                }
                s.to_vec()
            }
            _ => return modp(self.group, peer, &self.private),
        };
        Ok(Zeroizing::new(out))
    }
}

/// `base ^ exponent mod p`, padded to the length of the modulus; the base must be in 2..=p-2.
fn modp(group: Group, base: &[u8], exponent: &[u8]) -> Result<Secret, Error> {
    let prime = group.prime().ok_or(Error::Unsupported)?;
    let bits = 8 * group.public_len() as u32;
    let p = BoxedUint::from_be_hex(prime, bits)
        .into_option()
        .ok_or(Error::Unsupported)?;
    let y = BoxedUint::from_be_slice(base, bits).map_err(|_| Error::Length)?;
    let one = BoxedUint::one_with_precision(bits);
    if y <= one || y >= p.wrapping_sub(&one) {
        return Err(Error::PublicValue);
    }
    let x = Zeroizing::new(
        BoxedUint::from_be_slice(exponent, 8 * exponent.len() as u32).map_err(|_| Error::Length)?,
    );
    let odd = Odd::new(p).into_option().ok_or(Error::Unsupported)?;
    let params = BoxedMontyParams::new(odd);
    let z = Zeroizing::new(BoxedMontyForm::new(y, &params).pow(&x).retrieve());
    Ok(Zeroizing::new(z.to_be_bytes().to_vec()))
}
