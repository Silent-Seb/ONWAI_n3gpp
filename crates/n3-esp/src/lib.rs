//! ESP in user space: the packet format of RFC 4303 with sequence numbers, extended sequence numbers and the anti-replay window,
//! AES-CBC, AES-GCM (RFC 4106) and NULL encryption, and UDP encapsulation on port 4500 (RFC 3948).
//!
//! This is not a kernel data path: one call makes or opens one packet. What the payload is (an IP packet in tunnel mode, GRE for
//! the user plane of 3GPP non-3GPP access) is told by the Next Header value.
#![forbid(unsafe_code)]

pub mod udp;

use n3_crypto::cipher::{Authenticated, Cipher};

/// Next Header of an IPv4 packet (tunnel mode).
pub const NEXT_IPV4: u8 = 4;
/// Next Header of an IPv6 packet.
pub const NEXT_IPV6: u8 = 41;
/// Next Header of a GRE packet.
pub const NEXT_GRE: u8 = 47;
/// A dummy packet, to be discarded (RFC 4303 §2.6).
pub const NEXT_NONE: u8 = 59;

/// What can go wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The packet is too short or its parts do not add up.
    Length,
    /// Another SA's packet.
    Spi,
    /// A sequence number seen before, or left of the window.
    Replay,
    /// The padding is not the sequence 1, 2, 3.
    Padding,
    /// The sequence numbers are used up; the SA must be rekeyed.
    Exhausted,
    /// From the cryptography, a failed integrity check among them.
    Crypto(n3_crypto::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Length => f.write_str("wrong length"),
            Self::Spi => f.write_str("unknown SPI"),
            Self::Replay => f.write_str("replayed or too old"),
            Self::Padding => f.write_str("bad padding"),
            Self::Exhausted => f.write_str("sequence numbers used up"),
            Self::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<n3_crypto::Error> for Error {
    fn from(e: n3_crypto::Error) -> Self {
        Self::Crypto(e)
    }
}

/// The SPI of an ESP packet, to pick the SA.
pub fn spi(packet: &[u8]) -> Result<u32, Error> {
    packet
        .first_chunk::<4>()
        .map(|b| u32::from_be_bytes(*b))
        .ok_or(Error::Length)
}

/// The authenticated octets: SPI and Sequence Number, with the high half of an extended sequence number between them for the
/// AEAD (RFC 4106 §5) and after the ciphertext for an HMAC (RFC 4303 §2.2.1).
fn associated(spi: u32, sequence: u64, extended: bool) -> (Vec<u8>, [u8; 8], Vec<u8>) {
    let high = ((sequence >> 32) as u32).to_be_bytes();
    let mut header = [0; 8];
    header[..4].copy_from_slice(&spi.to_be_bytes());
    header[4..].copy_from_slice(&(sequence as u32).to_be_bytes());
    if extended {
        let aad = [&header[..4], &high, &header[4..]].concat();
        (aad, header, high.to_vec())
    } else {
        (header.to_vec(), header, Vec::new())
    }
}

/// The sending side of an SA.
#[derive(Debug)]
pub struct Outbound {
    spi: u32,
    cipher: Cipher,
    extended: bool,
    sent: u64,
}

impl Outbound {
    /// `spi` is the one the receiver chose; `extended` is the ESN transform.
    pub fn new(spi: u32, cipher: Cipher, extended: bool) -> Self {
        Self {
            spi,
            cipher,
            extended,
            sent: 0,
        }
    }

    /// The sequence number of the last packet sealed.
    pub fn sequence(&self) -> u64 {
        self.sent
    }

    /// The algorithms, for [`Cipher::random_iv`].
    pub fn cipher(&self) -> &Cipher {
        &self.cipher
    }

    /// The next packet. With AES-GCM an `iv` must not repeat under one key; [`Outbound::seal_counted`] takes care of that.
    pub fn seal(&mut self, next_header: u8, payload: &[u8], iv: &[u8]) -> Result<Vec<u8>, Error> {
        let limit = if self.extended {
            u64::MAX
        } else {
            u64::from(u32::MAX)
        };
        if self.sent >= limit {
            return Err(Error::Exhausted);
        }
        let sequence = self.sent + 1;
        // Pad Length and Next Header end on a 4-octet boundary (RFC 4303 §2.4), and the cipher on its block.
        let block = self.cipher.block().max(4);
        let pad = (block - (payload.len() + 2) % block) % block;
        let mut data = Vec::with_capacity(payload.len() + pad + 2);
        data.extend_from_slice(payload);
        data.extend((1..=pad).map(|i| i as u8));
        data.push(pad as u8);
        data.push(next_header);
        let (aad, header, after) = associated(self.spi, sequence, self.extended);
        let covered = Authenticated {
            aad: &aad,
            before: &header,
            after: &after,
        };
        let icv = self.cipher.seal(covered, iv, &mut data)?;
        self.sent = sequence;
        Ok([&header[..], iv, &data, &icv].concat())
    }

    /// The next packet with an initialization vector made here: the sequence number for AES-GCM, random otherwise.
    pub fn seal_counted(&mut self, next_header: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let iv = if self.cipher.iv_len() == 8 {
            (self.sent + 1).to_be_bytes().to_vec()
        } else {
            self.cipher.random_iv()?
        };
        self.seal(next_header, payload, &iv)
    }
}

/// An opened packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The full sequence number.
    pub sequence: u64,
    /// What the payload is.
    pub next_header: u8,
    /// The payload without padding.
    pub payload: Vec<u8>,
}

/// The largest anti-replay window.
pub const MAX_WINDOW: u32 = 4096;

/// The receiving side of an SA.
#[derive(Debug)]
pub struct Inbound {
    spi: u32,
    cipher: Cipher,
    extended: bool,
    window: u32,
    /// Highest sequence number accepted, 0 before the first.
    top: u64,
    /// One bit for each number of the window, at its position modulo the window.
    seen: Vec<u64>,
}

impl Inbound {
    /// `window` is the number of sequence numbers accepted out of order, brought into 64..=[`MAX_WINDOW`] and rounded up to a
    /// multiple of 64.
    pub fn new(spi: u32, cipher: Cipher, extended: bool, window: u32) -> Self {
        let window = window.clamp(64, MAX_WINDOW).next_multiple_of(64);
        Self {
            spi,
            cipher,
            extended,
            window,
            top: 0,
            seen: vec![0; window as usize / 64],
        }
    }

    /// The highest sequence number accepted.
    pub fn highest(&self) -> u64 {
        self.top
    }

    /// The full sequence number of a received low half: the high half is the one that puts it nearest the window
    /// (RFC 4303 Appendix A2).
    fn full(&self, low: u32) -> Result<u64, Error> {
        if !self.extended {
            return Ok(u64::from(low));
        }
        let (high, top) = (self.top >> 32, self.top as u32);
        let bottom = top.wrapping_sub(self.window - 1);
        let high = if top >= self.window - 1 {
            // the window lies in one subspace
            if low >= bottom { high } else { high + 1 }
        } else if low >= bottom {
            // the window reaches into the previous subspace
            high.checked_sub(1).ok_or(Error::Replay)?
        } else {
            high
        };
        u32::try_from(high)
            .map(|h| u64::from(h) << 32 | u64::from(low))
            .map_err(|_| Error::Exhausted)
    }

    fn bit(&self, sequence: u64) -> (usize, u64) {
        let i = (sequence % u64::from(self.window)) as usize;
        (i / 64, 1 << (i % 64))
    }

    fn is_fresh(&self, sequence: u64) -> bool {
        if sequence == 0 {
            return false;
        }
        if sequence > self.top {
            return true;
        }
        let (word, mask) = self.bit(sequence);
        self.top - sequence < u64::from(self.window) && self.seen[word] & mask == 0
    }

    fn accept(&mut self, sequence: u64) {
        if sequence > self.top {
            let moved = (sequence - self.top).min(u64::from(self.window));
            for n in 0..moved {
                let (word, mask) = self.bit(sequence - n);
                self.seen[word] &= !mask;
            }
            self.top = sequence;
        }
        let (word, mask) = self.bit(sequence);
        self.seen[word] |= mask;
    }

    /// Checks the window, verifies, decrypts and only then moves the window (RFC 4303 §3.4).
    pub fn open(&mut self, packet: &[u8]) -> Result<Opened, Error> {
        let (iv_len, icv_len) = (self.cipher.iv_len(), self.cipher.icv_len());
        if packet.len() < 8 + iv_len + 2 + icv_len {
            return Err(Error::Length);
        }
        if spi(packet)? != self.spi {
            return Err(Error::Spi);
        }
        let low = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        let sequence = self.full(low)?;
        if !self.is_fresh(sequence) {
            return Err(Error::Replay);
        }
        let (body, icv) = packet[8..].split_at(packet.len() - 8 - icv_len);
        let (iv, cipher_text) = body.split_at(iv_len);
        let (aad, header, after) = associated(self.spi, sequence, self.extended);
        let covered = Authenticated {
            aad: &aad,
            before: &header,
            after: &after,
        };
        let mut data = cipher_text.to_vec();
        self.cipher.open(covered, iv, &mut data, icv)?;
        let next_header = data.pop().ok_or(Error::Length)?;
        let pad = usize::from(data.pop().ok_or(Error::Length)?);
        let length = data.len().checked_sub(pad).ok_or(Error::Padding)?;
        if data[length..]
            .iter()
            .enumerate()
            .any(|(i, &b)| usize::from(b) != i + 1)
        {
            return Err(Error::Padding);
        }
        data.truncate(length);
        self.accept(sequence);
        Ok(Opened {
            sequence,
            next_header,
            payload: data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use n3_crypto::Zeroizing;
    use n3_crypto::keys::DirectionKeys;
    use n3_crypto::suite::{Encryption, Integrity};

    fn cipher() -> Cipher {
        Cipher::new(
            (Encryption::Null, Integrity::HmacSha1_96),
            &DirectionKeys {
                encryption: Zeroizing::new(Vec::new()),
                integrity: Zeroizing::new(vec![1; 20]),
            },
        )
        .unwrap()
    }

    #[test]
    fn extended_sequence_numbers_cross_the_boundary() {
        let mut out = Outbound::new(1, cipher(), true);
        out.sent = u64::from(u32::MAX) - 2;
        let packets: Vec<_> = (0..5).map(|_| out.seal(4, b"p", &[]).unwrap()).collect();
        let mut inbound = Inbound::new(1, cipher(), true, 64);
        inbound.top = u64::from(u32::MAX) - 3;
        // out of order, so that one arrives in the previous subspace of the window
        for (i, expected) in [(0, -1i64), (4, 3), (1, 0), (2, 1), (3, 2)] {
            let sequence = inbound.open(&packets[i]).unwrap().sequence;
            assert_eq!(sequence as i64, i64::from(u32::MAX) + expected);
        }
        let mut short = Outbound::new(1, cipher(), false);
        short.sent = u64::from(u32::MAX);
        assert_eq!(short.seal(4, b"p", &[]), Err(Error::Exhausted));
    }
}
