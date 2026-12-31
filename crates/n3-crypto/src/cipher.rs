//! The encryption and integrity algorithms applied to one direction of an SA, shared by the IKE Encrypted payload and ESP:
//! AES-CBC (RFC 3602) or NULL (RFC 2410) with a truncated HMAC (RFC 4868), and AES-GCM (RFC 4106, RFC 5282).

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::{U12, U16};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{AesGcm, Nonce, Tag};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

use crate::Error;
use crate::keys::{DirectionKeys, Secret};
use crate::suite::{Encryption, Integrity};

/// What the checksum covers besides the encrypted content, which differs between an AEAD and an HMAC.
#[derive(Debug, Clone, Copy)]
pub struct Authenticated<'a> {
    /// The associated data of AES-GCM.
    pub aad: &'a [u8],
    /// What the HMAC covers before the initialization vector.
    pub before: &'a [u8],
    /// What the HMAC covers after the ciphertext (the high half of an ESP extended sequence number).
    pub after: &'a [u8],
}

impl<'a> Authenticated<'a> {
    /// The same octets before the initialization vector for both, nothing after.
    pub fn all(head: &'a [u8]) -> Self {
        Self {
            aad: head,
            before: head,
            after: &[],
        }
    }
}

/// Algorithms and keys of one direction.
pub struct Cipher {
    encryption: Encryption,
    integrity: Integrity,
    sk_e: Secret,
    sk_a: Secret,
}

impl core::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cipher")
            .field("encryption", &self.encryption)
            .field("integrity", &self.integrity)
            .finish_non_exhaustive()
    }
}

impl Cipher {
    /// From the keys of a direction of a Child SA. Without an AEAD an integrity algorithm is required, and the key lengths must
    /// be those of the algorithms.
    pub fn new(algorithms: (Encryption, Integrity), keys: &DirectionKeys) -> Result<Self, Error> {
        let (encryption, integrity) = algorithms;
        if encryption.is_aead() != (integrity == Integrity::None) {
            return Err(Error::Unsupported);
        }
        if keys.encryption.len() != encryption.key_len()
            || keys.integrity.len() != integrity.key_len()
        {
            return Err(Error::Length);
        }
        Ok(Self::unchecked(
            encryption,
            integrity,
            keys.encryption.clone(),
            keys.integrity.clone(),
        ))
    }

    /// Wrong lengths and a missing integrity algorithm show as errors when used.
    pub(crate) fn unchecked(
        encryption: Encryption,
        integrity: Integrity,
        sk_e: Secret,
        sk_a: Secret,
    ) -> Self {
        Self {
            encryption,
            integrity,
            sk_e,
            sk_a,
        }
    }

    /// Octets of the initialization vector: 16 for AES-CBC, 8 for AES-GCM, none for NULL.
    pub fn iv_len(&self) -> usize {
        match self.encryption {
            Encryption::Null => 0,
            Encryption::AesCbc(_) => 16,
            Encryption::AesGcm(..) => 8,
        }
    }

    /// Octets of the checksum.
    pub fn icv_len(&self) -> usize {
        match self.encryption {
            Encryption::AesGcm(_, icv) => icv,
            _ => self.integrity.icv_len(),
        }
    }

    /// The content that is encrypted must be a multiple of this.
    pub fn block(&self) -> usize {
        match self.encryption {
            Encryption::AesCbc(_) => 16,
            _ => 1,
        }
    }

    /// A random initialization vector. For AES-GCM a value may be used only once per key, for which a counter of the caller is
    /// as good.
    pub fn random_iv(&self) -> Result<Vec<u8>, Error> {
        let mut iv = vec![0; self.iv_len()];
        getrandom::fill(&mut iv).map_err(|_| Error::Random)?;
        Ok(iv)
    }

    /// Encrypts `data` in place and returns the checksum.
    pub fn seal(
        &self,
        covered: Authenticated<'_>,
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<Vec<u8>, Error> {
        if iv.len() != self.iv_len() {
            return Err(Error::Length);
        }
        match self.encryption {
            Encryption::AesGcm(..) => self.gcm(covered.aad, iv, data, None),
            Encryption::AesCbc(_) => {
                self.cbc(iv, data, true)?;
                self.mac(&[covered.before, iv, data, covered.after])
            }
            Encryption::Null => self.mac(&[covered.before, data, covered.after]),
        }
    }

    /// Verifies `tag` and decrypts `data` in place. Nothing is decrypted before it has been verified.
    pub fn open(
        &self,
        covered: Authenticated<'_>,
        iv: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if iv.len() != self.iv_len() || tag.len() != self.icv_len() {
            return Err(Error::Length);
        }
        if let Encryption::AesGcm(..) = self.encryption {
            return self.gcm(covered.aad, iv, data, Some(tag)).map(|_| ());
        }
        let mac = self.mac(&[covered.before, iv, data, covered.after])?;
        if !bool::from(mac.ct_eq(tag)) {
            return Err(Error::Integrity);
        }
        if let Encryption::AesCbc(_) = self.encryption {
            self.cbc(iv, data, false)?;
        }
        Ok(())
    }

    /// The truncated HMAC of the negotiated integrity algorithm over the parts.
    fn mac(&self, parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
        fn run<M: Mac + hmac::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Result<Vec<u8>, Error> {
            let mut m = <M as hmac::KeyInit>::new_from_slice(key).map_err(|_| Error::Length)?;
            for part in parts {
                m.update(part);
            }
            Ok(m.finalize().into_bytes().to_vec())
        }
        let mut full = match self.integrity {
            // without integrity protection nothing may be accepted
            Integrity::None => return Err(Error::Missing),
            Integrity::HmacSha1_96 => run::<Hmac<Sha1>>(&self.sk_a, parts)?,
            Integrity::HmacSha256_128 => run::<Hmac<Sha256>>(&self.sk_a, parts)?,
            Integrity::HmacSha384_192 => run::<Hmac<Sha384>>(&self.sk_a, parts)?,
            Integrity::HmacSha512_256 => run::<Hmac<Sha512>>(&self.sk_a, parts)?,
        };
        full.truncate(self.integrity.icv_len());
        Ok(full)
    }

    /// AES-CBC in place; the length must be a whole number of blocks.
    fn cbc(&self, iv: &[u8], data: &mut [u8], encrypt: bool) -> Result<(), Error> {
        fn enc<C: KeyIvInit + BlockModeEncrypt>(
            k: &[u8],
            iv: &[u8],
            d: &mut [u8],
        ) -> Result<(), Error> {
            let c = C::new_from_slices(k, iv).map_err(|_| Error::Length)?;
            let len = d.len();
            c.encrypt_padded::<NoPadding>(d, len)
                .map_err(|_| Error::Length)?;
            Ok(())
        }
        fn dec<C: KeyIvInit + BlockModeDecrypt>(
            k: &[u8],
            iv: &[u8],
            d: &mut [u8],
        ) -> Result<(), Error> {
            let c = C::new_from_slices(k, iv).map_err(|_| Error::Length)?;
            c.decrypt_padded::<NoPadding>(d)
                .map_err(|_| Error::Length)?;
            Ok(())
        }
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(Error::Length);
        }
        let k = &self.sk_e[..];
        match (k.len(), encrypt) {
            (16, true) => enc::<cbc::Encryptor<Aes128>>(k, iv, data),
            (24, true) => enc::<cbc::Encryptor<Aes192>>(k, iv, data),
            (32, true) => enc::<cbc::Encryptor<Aes256>>(k, iv, data),
            (16, false) => dec::<cbc::Decryptor<Aes128>>(k, iv, data),
            (24, false) => dec::<cbc::Decryptor<Aes192>>(k, iv, data),
            (32, false) => dec::<cbc::Decryptor<Aes256>>(k, iv, data),
            _ => Err(Error::Length),
        }
    }

    /// AES-GCM in place with the nonce `salt | IV` (RFC 5282 §4): encrypts and returns the tag, or verifies `tag` and decrypts.
    fn gcm(
        &self,
        aad: &[u8],
        iv: &[u8],
        data: &mut [u8],
        tag: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let Encryption::AesGcm(key_len, icv) = self.encryption else {
            return Err(Error::Unsupported);
        };
        if self.sk_e.len() != key_len + 4 {
            return Err(Error::Length);
        }
        let (key, salt) = self.sk_e.split_at(key_len);
        let nonce = [salt, iv].concat();
        macro_rules! run {
            ($aes:ty, $size:ty) => {{
                type C = AesGcm<$aes, U12, $size>;
                let c = C::new_from_slice(key).map_err(|_| Error::Length)?;
                let nonce = Nonce::<U12>::try_from(&nonce[..]).map_err(|_| Error::Length)?;
                match tag {
                    None => c
                        .encrypt_inout_detached(&nonce, aad, data.into())
                        .map(|t| t.to_vec())
                        .map_err(|_| Error::Length),
                    Some(t) => {
                        let t = Tag::<$size>::try_from(t).map_err(|_| Error::Length)?;
                        c.decrypt_inout_detached(&nonce, aad, data.into(), &t)
                            .map(|()| Vec::new())
                            .map_err(|_| Error::Integrity)
                    }
                }
            }};
        }
        match (key_len, icv) {
            (16, 12) => run!(Aes128, U12),
            (16, 16) => run!(Aes128, U16),
            (24, 12) => run!(Aes192, U12),
            (24, 16) => run!(Aes192, U16),
            (32, 12) => run!(Aes256, U12),
            (32, 16) => run!(Aes256, U16),
            _ => Err(Error::Unsupported),
        }
    }
}
