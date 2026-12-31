//! GRE encapsulated user data (TS 24.502 9.3.3): an 8-octet header of RFC 2784 and RFC 2890 whose Key carries the QFI and the
//! RQI, then one user packet.

use crate::Error;

/// The IP protocol number of GRE.
pub const PROTOCOL: u8 = 47;

/// Checksum Present, Key Present and Sequence Number Present in the first two octets.
const C: u16 = 0x8000;
const K: u16 = 0x2000;
const S: u16 = 0x1000;

/// A user data packet with its QoS marking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// QoS flow identifier, 0 to 63.
    pub qfi: u8,
    /// Reflective QoS is indicated; only set downlink.
    pub rqi: bool,
    /// The user packet.
    pub payload: &'a [u8],
}

impl<'a> Packet<'a> {
    /// The header as clause 9.3.3 sets it (K set, C and S clear, Protocol Type zero) and the payload.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.qfi > 63 {
            return Err(Error::Invalid);
        }
        let mut out = Vec::with_capacity(8 + self.payload.len());
        out.extend_from_slice(&K.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&[self.qfi, 0, 0, u8::from(self.rqi) << 7]);
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    /// Reads a received packet. The Protocol Type and the spare bits of the Key are ignored; a checksum or sequence number of
    /// another sender is skipped, unchecked. Without the Key there is no QFI.
    pub fn decode(data: &'a [u8]) -> Result<Self, Error> {
        let flags = data
            .first_chunk::<4>()
            .map(|h| u16::from_be_bytes([h[0], h[1]]))
            .ok_or(Error::Length)?;
        // version 0, and none of the bits RFC 2784 says to discard
        if flags & 0x4807 != 0 || flags & K == 0 {
            return Err(Error::Invalid);
        }
        let key_at = if flags & C != 0 { 8 } else { 4 };
        let key = data.get(key_at..key_at + 4).ok_or(Error::Length)?;
        let start = key_at + 4 + if flags & S != 0 { 4 } else { 0 };
        Ok(Self {
            qfi: key[0] & 0x3F,
            rqi: key[3] & 0x80 != 0,
            payload: data.get(start..).ok_or(Error::Length)?,
        })
    }
}
