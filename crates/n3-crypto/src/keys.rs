//! Keying material: prf+ (RFC 7296 §2.13), the IKE SA keys (§2.14, §2.18) and the Child SA keys (§2.17).

use zeroize::Zeroizing;

use crate::suite::{Encryption, Integrity, Suite};
use crate::{Error, Prf};

/// Secret octets, zeroized when dropped.
pub type Secret = Zeroizing<Vec<u8>>;

/// `prf+(key, seed)`, the first `len` octets.
pub fn prf_plus(prf: Prf, key: &[u8], seed: &[u8], len: usize) -> Result<Secret, Error> {
    let block = prf.output_len();
    if len > 255 * block {
        return Err(Error::TooLong);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len + block));
    let mut previous = Secret::default();
    let mut counter = 0u8;
    while out.len() < len {
        counter += 1;
        let mut input = Zeroizing::new(previous.to_vec());
        input.extend_from_slice(seed);
        input.push(counter);
        previous = Zeroizing::new(prf.compute(key, &input));
        out.extend_from_slice(&previous);
    }
    out.truncate(len);
    Ok(out)
}

/// The nonces and SPIs of the exchange that creates an IKE SA.
#[derive(Debug, Clone, Copy)]
pub struct Exchange<'a> {
    /// Initiator nonce, without the payload header.
    pub nonce_i: &'a [u8],
    /// Responder nonce.
    pub nonce_r: &'a [u8],
    /// Initiator SPI of the new SA.
    pub spi_i: [u8; 8],
    /// Responder SPI of the new SA.
    pub spi_r: [u8; 8],
}

/// The seven keys of an IKE SA.
#[derive(Clone)]
pub struct IkeKeys {
    /// The algorithms they are for.
    pub suite: Suite,
    /// Derives Child SA keys.
    pub sk_d: Secret,
    /// Integrity, initiator to responder.
    pub sk_ai: Secret,
    /// Integrity, responder to initiator.
    pub sk_ar: Secret,
    /// Encryption, initiator to responder.
    pub sk_ei: Secret,
    /// Encryption, responder to initiator.
    pub sk_er: Secret,
    /// AUTH of the initiator.
    pub sk_pi: Secret,
    /// AUTH of the responder.
    pub sk_pr: Secret,
}

impl core::fmt::Debug for IkeKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IkeKeys")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// Cuts keys off the front of a stream of keying material.
struct Stream<'a>(&'a [u8]);

impl Stream<'_> {
    fn take(&mut self, len: usize) -> Secret {
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Zeroizing::new(head.to_vec())
    }
}

impl IkeKeys {
    /// The keys of the SA made by IKE_SA_INIT: `SKEYSEED = prf(Ni | Nr, g^ir)`.
    pub fn derive(suite: Suite, shared: &[u8], x: &Exchange<'_>) -> Result<Self, Error> {
        let nonces = [x.nonce_i, x.nonce_r].concat();
        let seed = Zeroizing::new(suite.prf.compute(&nonces, shared));
        Self::expand(suite, &seed, x)
    }

    /// The keys of the SA made by rekeying this one: `SKEYSEED = prf(SK_d (old), g^ir (new) | Ni | Nr)` with the old PRF, the
    /// rest with the new suite. `x` carries the new nonces and the SPIs from the SA payloads.
    pub fn rekey(&self, suite: Suite, shared: &[u8], x: &Exchange<'_>) -> Result<Self, Error> {
        let mut input = Zeroizing::new(shared.to_vec());
        input.extend_from_slice(x.nonce_i);
        input.extend_from_slice(x.nonce_r);
        let seed = Zeroizing::new(self.suite.prf.compute(&self.sk_d, &input));
        Self::expand(suite, &seed, x)
    }

    fn expand(suite: Suite, skeyseed: &[u8], x: &Exchange<'_>) -> Result<Self, Error> {
        let p = suite.prf.output_len();
        let a = suite.integrity.key_len();
        let e = suite.encryption.key_len();
        let seed = [x.nonce_i, x.nonce_r, &x.spi_i, &x.spi_r].concat();
        let material = prf_plus(suite.prf, skeyseed, &seed, 3 * p + 2 * a + 2 * e)?;
        let mut s = Stream(&material);
        Ok(Self {
            suite,
            sk_d: s.take(p),
            sk_ai: s.take(a),
            sk_ar: s.take(a),
            sk_ei: s.take(e),
            sk_er: s.take(e),
            sk_pi: s.take(p),
            sk_pr: s.take(p),
        })
    }

    /// The keys of a Child SA: `KEYMAT = prf+(SK_d, [g^ir (new) |] Ni | Nr)`. The nonces are those of IKE_SA_INIT for the first
    /// Child SA and those of CREATE_CHILD_SA afterwards; `shared` is given only if that exchange had its own Diffie-Hellman.
    pub fn child(
        &self,
        algorithms: (Encryption, Integrity),
        shared: Option<&[u8]>,
        nonce_i: &[u8],
        nonce_r: &[u8],
    ) -> Result<ChildKeys, Error> {
        let (encr, integ) = algorithms;
        let mut seed = Zeroizing::new(shared.unwrap_or_default().to_vec());
        seed.extend_from_slice(nonce_i);
        seed.extend_from_slice(nonce_r);
        let len = 2 * (encr.key_len() + integ.key_len());
        let material = prf_plus(self.suite.prf, &self.sk_d, &seed, len)?;
        let mut s = Stream(&material);
        let mut direction = || DirectionKeys {
            encryption: s.take(encr.key_len()),
            integrity: s.take(integ.key_len()),
        };
        Ok(ChildKeys {
            initiator_to_responder: direction(),
            responder_to_initiator: direction(),
        })
    }
}

/// The keys of one direction of a Child SA.
#[derive(Clone)]
pub struct DirectionKeys {
    /// Encryption key, with the salt for AES-GCM.
    pub encryption: Secret,
    /// Integrity key, empty with an AEAD.
    pub integrity: Secret,
}

impl core::fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirectionKeys").finish_non_exhaustive()
    }
}

/// The keys of the SA pair of a Child SA.
#[derive(Clone)]
pub struct ChildKeys {
    /// For data from the initiator.
    pub initiator_to_responder: DirectionKeys,
    /// For data from the responder.
    pub responder_to_initiator: DirectionKeys,
}

impl core::fmt::Debug for ChildKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChildKeys").finish_non_exhaustive()
    }
}
