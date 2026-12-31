//! The Encrypted payload (RFC 7296 §3.14, RFC 5282 for AES-GCM) and the Encrypted Fragment payload (RFC 7383).
//!
//! With AES-CBC or NULL encryption the checksum is over the whole message up to the checksum itself. With AES-GCM the associated
//! data is everything before the initialization vector; for a fragment that includes the Fragment Number and Total Fragments
//! fields (**verify**: RFC 5282 is older than fragmentation and RFC 7383 does not restate the rule).

use std::collections::BTreeMap;

use n3_ike::{Body, Header, Message, Payload, decode_payloads, encode_payloads};
use zeroize::Zeroizing;

use crate::Error;
use crate::cipher::{Authenticated, Cipher};
use crate::keys::{IkeKeys, Secret};

/// The keys that protect one direction of an IKE SA.
#[derive(Debug)]
pub struct Protection {
    cipher: Cipher,
}

/// A verified and decrypted message.
#[derive(Debug, Clone)]
pub struct Opened {
    /// The IKE header.
    pub header: Header,
    /// Payloads sent before the Encrypted payload, covered by the checksum but not encrypted.
    pub unprotected: Vec<Payload>,
    /// What was inside.
    pub content: Content,
}

/// The inside of an Encrypted payload or of one fragment.
#[derive(Debug, Clone)]
pub enum Content {
    /// All the inner payloads.
    Payloads(Vec<Payload>),
    /// A part of the content of a fragmented message, for [`Reassembly`].
    Fragment(Fragment),
}

/// One decrypted fragment.
#[derive(Clone)]
pub struct Fragment {
    /// From 1 to `total`.
    pub number: u16,
    /// Number of fragments of the message.
    pub total: u16,
    /// The type of the first inner payload, in fragment 1.
    pub first_payload: u8,
    /// The part of the inner payload chain.
    pub data: Secret,
}

impl core::fmt::Debug for Fragment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fragment")
            .field("number", &self.number)
            .field("total", &self.total)
            .finish_non_exhaustive()
    }
}

impl IkeKeys {
    /// The protection of messages sent by the original initiator (`true`: SK_ei, SK_ai) or by the responder.
    pub fn protection(&self, from_initiator: bool) -> Protection {
        let (e, a) = if from_initiator {
            (&self.sk_ei, &self.sk_ai)
        } else {
            (&self.sk_er, &self.sk_ar)
        };
        Protection {
            cipher: Cipher::unchecked(
                self.suite.encryption,
                self.suite.integrity,
                e.clone(),
                a.clone(),
            ),
        }
    }
}

impl Protection {
    /// Octets of the initialization vector: 16 for AES-CBC, 8 for AES-GCM, none for NULL.
    pub fn iv_len(&self) -> usize {
        self.cipher.iv_len()
    }

    fn icv_len(&self) -> usize {
        self.cipher.icv_len()
    }

    /// A random initialization vector. For AES-GCM a value may be used only once per key, for which a counter of the caller is
    /// as good.
    pub fn random_iv(&self) -> Result<Vec<u8>, Error> {
        self.cipher.random_iv()
    }

    /// The whole message `HDR, before..., SK {inner}`.
    pub fn seal(
        &self,
        header: Header,
        before: &[Payload],
        inner: &[Payload],
        iv: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let (first_payload, chain) = encode_payloads(inner)?;
        let plain = self.pad(&chain)?;
        let body = Body::Encrypted {
            first_payload,
            data: vec![0; self.iv_len() + plain.len() + self.icv_len()],
        };
        let mut payloads = before.to_vec();
        payloads.push(body.into());
        self.encrypt(Message { header, payloads }.encode()?, plain, iv)
    }

    /// The messages `HDR, SKF {part}` that carry `inner` with at most `part` octets of the payload chain each (RFC 7383 §2.5).
    /// `iv` gives the initialization vector of each fragment number.
    pub fn seal_fragments(
        &self,
        header: Header,
        inner: &[Payload],
        part: usize,
        mut iv: impl FnMut(u16) -> Result<Vec<u8>, Error>,
    ) -> Result<Vec<Vec<u8>>, Error> {
        let (first, chain) = encode_payloads(inner)?;
        let chain = Zeroizing::new(chain);
        if part == 0 || chain.is_empty() {
            return Err(Error::Length);
        }
        let parts: Vec<&[u8]> = chain.chunks(part).collect();
        let total = u16::try_from(parts.len()).map_err(|_| Error::TooLong)?;
        (1..=total)
            .zip(parts)
            .map(|(number, chunk)| {
                let plain = self.pad(chunk)?;
                let body = Body::EncryptedFragment {
                    first_payload: if number == 1 { first } else { 0 },
                    number,
                    total,
                    data: vec![0; self.iv_len() + plain.len() + self.icv_len()],
                };
                let message = Message {
                    header,
                    payloads: vec![body.into()],
                };
                self.encrypt(message.encode()?, plain, &iv(number)?)
            })
            .collect()
    }

    /// Content, padding and Pad Length.
    fn pad(&self, content: &[u8]) -> Result<Secret, Error> {
        let block = self.cipher.block();
        let pad = (block - (content.len() + 1) % block) % block;
        let mut plain = Zeroizing::new(Vec::with_capacity(content.len() + pad + 1));
        plain.extend_from_slice(content);
        plain.resize(content.len() + pad, 0);
        plain.push(u8::try_from(pad).map_err(|_| Error::Padding)?);
        Ok(plain)
    }

    /// Fills the IV, ciphertext and checksum at the end of `message`, which was built with room for them.
    fn encrypt(
        &self,
        mut message: Vec<u8>,
        mut plain: Secret,
        iv: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if iv.len() != self.iv_len() {
            return Err(Error::Length);
        }
        let icv = self.icv_len();
        let start = message.len() - (iv.len() + plain.len() + icv);
        let text = start + iv.len();
        let end = text + plain.len();
        message[start..text].copy_from_slice(iv);
        let (head, rest) = message.split_at_mut(start);
        let tag = self.cipher.seal(Authenticated::all(head), iv, &mut plain)?;
        rest[iv.len()..iv.len() + plain.len()].copy_from_slice(&plain);
        message[end..].copy_from_slice(&tag);
        Ok(message)
    }

    /// Verifies and decrypts a received message whose last payload is SK or SKF. The checksum is computed over the octets as
    /// received, and nothing is decrypted before it has been verified.
    pub fn open(&self, bytes: &[u8]) -> Result<Opened, Error> {
        let mut message = Message::decode(bytes)?;
        let (first_payload, part, data) = match message.payloads.pop().map(|p| p.body) {
            Some(Body::Encrypted {
                first_payload,
                data,
            }) => (first_payload, None, data),
            Some(Body::EncryptedFragment {
                first_payload,
                number,
                total,
                data,
            }) => (first_payload, Some((number, total)), data),
            _ => return Err(Error::NotEncrypted),
        };
        let (iv_len, icv) = (self.iv_len(), self.icv_len());
        if data.len() < iv_len + icv + 1 {
            return Err(Error::Length);
        }
        let start = bytes.len() - data.len();
        let (iv, rest) = data.split_at(iv_len);
        let (cipher, tag) = rest.split_at(rest.len() - icv);
        let mut plain = Zeroizing::new(cipher.to_vec());
        self.cipher
            .open(Authenticated::all(&bytes[..start]), iv, &mut plain, tag)?;
        let pad = usize::from(*plain.last().ok_or(Error::Padding)?);
        let length = plain.len().checked_sub(pad + 1).ok_or(Error::Padding)?;
        plain.truncate(length);
        let content = match part {
            None => Content::Payloads(decode_payloads(first_payload, &plain)?),
            Some((number, total)) => Content::Fragment(Fragment {
                number,
                total,
                first_payload,
                data: plain,
            }),
        };
        Ok(Opened {
            header: message.header,
            unprotected: message.payloads,
            content,
        })
    }
}

/// The largest payload chain [`Reassembly`] holds: an IKE payload chain far beyond any certificate exchange.
pub const REASSEMBLY_LIMIT: usize = 1 << 17;

/// Puts the fragments of one message together (RFC 7383 §2.6). Give it only fragments that [`Protection::open`] has verified.
#[derive(Debug, Default)]
pub struct Reassembly {
    message: Option<Header>,
    total: u16,
    first_payload: u8,
    parts: BTreeMap<u16, Secret>,
    size: usize,
}

impl Reassembly {
    /// Adds one fragment; the payloads come back when the last missing one arrives. A fragment of another message, or of a
    /// set with more fragments, starts again; one of a set with fewer fragments, or seen already, is ignored.
    pub fn push(&mut self, header: Header, f: Fragment) -> Result<Option<Vec<Payload>>, Error> {
        if f.number == 0 || f.number > f.total {
            return Err(Error::Fragment);
        }
        if self.message != Some(header) || f.total > self.total {
            *self = Self {
                message: Some(header),
                total: f.total,
                ..Self::default()
            };
        } else if f.total < self.total || self.parts.contains_key(&f.number) {
            return Ok(None);
        }
        if f.number == 1 {
            self.first_payload = f.first_payload;
        }
        self.size += f.data.len();
        // every part costs memory even when it is empty
        if self.size > REASSEMBLY_LIMIT || self.parts.len() >= 1024 {
            *self = Self::default();
            return Err(Error::Fragment);
        }
        self.parts.insert(f.number, f.data);
        if self.parts.len() < usize::from(self.total) {
            return Ok(None);
        }
        let mut chain = Zeroizing::new(Vec::with_capacity(self.size));
        for part in self.parts.values() {
            chain.extend_from_slice(part);
        }
        let first = self.first_payload;
        *self = Self::default();
        Ok(Some(decode_payloads(first, &chain)?))
    }
}
