//! AUTH payloads (RFC 7296 §2.15, §3.8): the shared-key method, also used with the MSK after EAP, and signatures: RSA (method 1),
//! ECDSA of RFC 4754 (methods 9 and 10) and the Digital Signature method of RFC 7427 (14).
//!
//! The octets that are signed come from [`crate::signed_octets`]. Only the public key is taken from a certificate: the chain, the
//! validity period, the name and revocation are for the caller to check. RSA is verified only.

use n3_ike::Authentication;
use n3_ike::notify::DigitalSignature;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, Pss, PublicKey as RsaKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use zeroize::Zeroizing;

use crate::{Error, Prf, auth_value};

/// RSA Digital Signature.
pub const METHOD_RSA: u8 = 1;
/// Shared Key Message Integrity Code.
pub const METHOD_SHARED_KEY: u8 = 2;
/// ECDSA with SHA-256 on the P-256 curve (RFC 4754).
pub const METHOD_ECDSA_256: u8 = 9;
/// ECDSA with SHA-384 on the P-384 curve.
pub const METHOD_ECDSA_384: u8 = 10;
/// Digital Signature (RFC 7427).
pub const METHOD_DIGITAL_SIGNATURE: u8 = 14;

/// The DER AlgorithmIdentifiers of RFC 7427 Appendix A.
pub mod algorithm {
    /// sha1WithRSAEncryption.
    pub const RSA_SHA1: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
    ];
    /// sha256WithRSAEncryption.
    pub const RSA_SHA256: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    /// sha384WithRSAEncryption.
    pub const RSA_SHA384: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
    ];
    /// sha512WithRSAEncryption.
    pub const RSA_SHA512: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
    ];
    /// RSASSA-PSS with SHA-256, MGF1 with SHA-256 and a 32-octet salt.
    pub const RSA_PSS_SHA256: &[u8] = &[
        0x30, 0x46, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x39,
        0xa0, 0x0f, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x08, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0xa2, 0x03, 0x02, 0x01, 0x20, 0xa3, 0x03, 0x02, 0x01, 0x01,
    ];
    /// ecdsa-with-sha256.
    pub const ECDSA_SHA256: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    /// ecdsa-with-sha384.
    pub const ECDSA_SHA384: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
    ];
    /// ecdsa-with-sha512.
    pub const ECDSA_SHA512: &[u8] = &[
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04,
    ];
}

#[derive(Clone, Copy)]
enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn of(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// The AUTH payload of the shared-key method. `secret` is the pre-shared key, or the MSK after EAP.
pub fn shared_key(prf: Prf, secret: &[u8], signed_octets: &[u8]) -> Authentication {
    Authentication {
        method: METHOD_SHARED_KEY,
        data: auth_value(prf, secret, signed_octets),
    }
}

/// Checks a shared-key AUTH payload in constant time.
pub fn verify_shared_key(
    auth: &Authentication,
    prf: Prf,
    secret: &[u8],
    signed_octets: &[u8],
) -> Result<(), Error> {
    let expected = Zeroizing::new(auth_value(prf, secret, signed_octets));
    if auth.method == METHOD_SHARED_KEY && bool::from(expected.ct_eq(&auth.data)) {
        Ok(())
    } else {
        Err(Error::Authentication)
    }
}

/// The public key of the peer.
#[derive(Debug, Clone)]
pub enum PublicKey {
    /// RSA.
    Rsa(RsaKey),
    /// ECDSA on P-256.
    P256(p256::ecdsa::VerifyingKey),
    /// ECDSA on P-384.
    P384(p384::ecdsa::VerifyingKey),
}

impl PublicKey {
    /// From a DER SubjectPublicKeyInfo (certificate encoding 4 of RFC 7296 §3.6 carries a whole certificate).
    pub fn from_spki(der: &[u8]) -> Result<Self, Error> {
        if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(der) {
            Ok(Self::P256(k))
        } else if let Ok(k) = p384::ecdsa::VerifyingKey::from_public_key_der(der) {
            Ok(Self::P384(k))
        } else {
            RsaKey::from_public_key_der(der)
                .map(Self::Rsa)
                .map_err(|_| Error::Key)
        }
    }

    /// The key of a DER X.509 certificate.
    pub fn from_certificate(der: &[u8]) -> Result<Self, Error> {
        let certificate = Certificate::from_der(der).map_err(|_| Error::Key)?;
        let spki = certificate
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|_| Error::Key)?;
        Self::from_spki(&spki)
    }

    /// Checks a signature AUTH payload over `signed_octets`.
    pub fn verify(&self, auth: &Authentication, signed_octets: &[u8]) -> Result<(), Error> {
        match auth.method {
            // RFC 7296 names no hash and the signature block says which was used; SHA-1 is the common one.
            METHOD_RSA => [Hash::Sha1, Hash::Sha256, Hash::Sha384, Hash::Sha512]
                .into_iter()
                .find_map(|h| self.pkcs1(h, signed_octets, &auth.data).ok())
                .ok_or(Error::Authentication),
            METHOD_ECDSA_256 => match self {
                Self::P256(k) => {
                    let s = p256::ecdsa::Signature::from_slice(&auth.data)
                        .map_err(|_| Error::Authentication)?;
                    k.verify_prehash(&Hash::Sha256.of(signed_octets), &s)
                        .map_err(|_| Error::Authentication)
                }
                _ => Err(Error::Authentication),
            },
            METHOD_ECDSA_384 => match self {
                Self::P384(k) => {
                    let s = p384::ecdsa::Signature::from_slice(&auth.data)
                        .map_err(|_| Error::Authentication)?;
                    k.verify_prehash(&Hash::Sha384.of(signed_octets), &s)
                        .map_err(|_| Error::Authentication)
                }
                _ => Err(Error::Authentication),
            },
            METHOD_DIGITAL_SIGNATURE => {
                let d = DigitalSignature::decode(&auth.data)?;
                self.verify_digital(&d, signed_octets)
            }
            _ => Err(Error::Unsupported),
        }
    }

    fn pkcs1(&self, hash: Hash, data: &[u8], signature: &[u8]) -> Result<(), Error> {
        let Self::Rsa(k) = self else {
            return Err(Error::Authentication);
        };
        let digest = hash.of(data);
        match hash {
            Hash::Sha1 => k.verify(Pkcs1v15Sign::new::<Sha1>(), &digest, signature),
            Hash::Sha256 => k.verify(Pkcs1v15Sign::new::<Sha256>(), &digest, signature),
            Hash::Sha384 => k.verify(Pkcs1v15Sign::new::<Sha384>(), &digest, signature),
            Hash::Sha512 => k.verify(Pkcs1v15Sign::new::<Sha512>(), &digest, signature),
        }
        .map_err(|_| Error::Authentication)
    }

    fn verify_digital(&self, d: &DigitalSignature, data: &[u8]) -> Result<(), Error> {
        let (hash, ecdsa) = match d.algorithm.as_slice() {
            algorithm::RSA_SHA1 => (Hash::Sha1, false),
            algorithm::RSA_SHA256 => (Hash::Sha256, false),
            algorithm::RSA_SHA384 => (Hash::Sha384, false),
            algorithm::RSA_SHA512 => (Hash::Sha512, false),
            algorithm::ECDSA_SHA256 => (Hash::Sha256, true),
            algorithm::ECDSA_SHA384 => (Hash::Sha384, true),
            algorithm::ECDSA_SHA512 => (Hash::Sha512, true),
            algorithm::RSA_PSS_SHA256 => {
                let Self::Rsa(k) = self else {
                    return Err(Error::Authentication);
                };
                return k
                    .verify(Pss::<Sha256>::new(), &Hash::Sha256.of(data), &d.signature)
                    .map_err(|_| Error::Authentication);
            }
            _ => return Err(Error::Unsupported),
        };
        if !ecdsa {
            return self.pkcs1(hash, data, &d.signature);
        }
        let digest = hash.of(data);
        match self {
            Self::P256(k) => {
                let s = p256::ecdsa::Signature::from_der(&d.signature)
                    .map_err(|_| Error::Authentication)?;
                k.verify_prehash(&digest, &s)
            }
            Self::P384(k) => {
                let s = p384::ecdsa::Signature::from_der(&d.signature)
                    .map_err(|_| Error::Authentication)?;
                k.verify_prehash(&digest, &s)
            }
            Self::Rsa(_) => return Err(Error::Authentication),
        }
        .map_err(|_| Error::Authentication)
    }
}

/// An ECDSA private key, for the side that signs (a gateway or a test peer). The signatures are deterministic (RFC 6979).
pub enum PrivateKey {
    /// P-256.
    P256(p256::ecdsa::SigningKey),
    /// P-384.
    P384(p384::ecdsa::SigningKey),
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::P256(_) => "PrivateKey::P256",
            Self::P384(_) => "PrivateKey::P384",
        })
    }
}

impl PrivateKey {
    /// From the private scalar: 32 octets for P-256, 48 for P-384.
    pub fn from_scalar(scalar: &[u8]) -> Result<Self, Error> {
        match scalar.len() {
            32 => p256::ecdsa::SigningKey::from_slice(scalar)
                .map(Self::P256)
                .map_err(|_| Error::Key),
            48 => p384::ecdsa::SigningKey::from_slice(scalar)
                .map(Self::P384)
                .map_err(|_| Error::Key),
            _ => Err(Error::Length),
        }
    }

    /// The AUTH payload over `signed_octets` with method 9, 10 or 14 (the hash matching the curve).
    pub fn sign(&self, method: u8, signed_octets: &[u8]) -> Result<Authentication, Error> {
        let data = match (self, method) {
            (Self::P256(k), METHOD_ECDSA_256 | METHOD_DIGITAL_SIGNATURE) => {
                let s: p256::ecdsa::Signature = k
                    .sign_prehash(&Hash::Sha256.of(signed_octets))
                    .map_err(|_| Error::Key)?;
                if method == METHOD_ECDSA_256 {
                    s.to_bytes().to_vec()
                } else {
                    digital(algorithm::ECDSA_SHA256, s.to_der().as_bytes())?
                }
            }
            (Self::P384(k), METHOD_ECDSA_384 | METHOD_DIGITAL_SIGNATURE) => {
                let s: p384::ecdsa::Signature = k
                    .sign_prehash(&Hash::Sha384.of(signed_octets))
                    .map_err(|_| Error::Key)?;
                if method == METHOD_ECDSA_384 {
                    s.to_bytes().to_vec()
                } else {
                    digital(algorithm::ECDSA_SHA384, s.to_der().as_bytes())?
                }
            }
            _ => return Err(Error::Unsupported),
        };
        Ok(Authentication { method, data })
    }
}

fn digital(algorithm: &[u8], signature: &[u8]) -> Result<Vec<u8>, Error> {
    Ok(DigitalSignature {
        algorithm: algorithm.to_vec(),
        signature: signature.to_vec(),
    }
    .encode()?)
}
