//! The inner IP datagram of TS 24.502 8.3.2: enough of the IPv4 (RFC 791) and IPv6 (RFC 8200) headers to build one around a
//! GRE packet and to read a received one. IPv6 extension headers are not walked: `protocol` is the Next Header of the fixed one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::Error;

/// A datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// Source address, of the same family as the destination.
    pub source: IpAddr,
    /// Destination address.
    pub destination: IpAddr,
    /// Protocol or Next Header.
    pub protocol: u8,
    /// Differentiated services code point, 0 to 63.
    pub dscp: u8,
    /// IPv4 More Fragments or a fragment offset: the payload is only a part.
    pub fragment: bool,
    /// What follows the header.
    pub payload: &'a [u8],
}

/// The one's complement sum of the IPv4 header.
fn checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = header
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

impl<'a> Datagram<'a> {
    /// A datagram with a hop limit of 64, no options and, for IPv4, fragmentation allowed.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.dscp > 63 || self.fragment {
            return Err(Error::Invalid);
        }
        let mut out;
        match (self.source, self.destination) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let total = u16::try_from(20 + self.payload.len()).map_err(|_| Error::TooLong)?;
                out = vec![0x45, self.dscp << 2];
                out.extend_from_slice(&total.to_be_bytes());
                out.extend_from_slice(&[0, 0, 0, 0, 64, self.protocol, 0, 0]);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
                let sum = checksum(&out);
                out[10..12].copy_from_slice(&sum.to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let length = u16::try_from(self.payload.len()).map_err(|_| Error::TooLong)?;
                let first = 0x6000_0000u32 | u32::from(self.dscp) << 22;
                out = first.to_be_bytes().to_vec();
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(&[self.protocol, 64]);
                out.extend_from_slice(&s.octets());
                out.extend_from_slice(&d.octets());
            }
            _ => return Err(Error::Invalid),
        }
        out.extend_from_slice(self.payload);
        Ok(out)
    }

    /// Reads a datagram; octets after its total length are left out. A wrong IPv4 header checksum is refused.
    pub fn decode(data: &'a [u8]) -> Result<Self, Error> {
        Self::read(data, true)
    }

    /// Like [`Datagram::decode`] without looking at the IPv4 header checksum, which a capture taken on the sending host often
    /// has not been given yet.
    pub fn decode_captured(data: &'a [u8]) -> Result<Self, Error> {
        Self::read(data, false)
    }

    fn read(data: &'a [u8], verify: bool) -> Result<Self, Error> {
        let be = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);
        match data.first().map(|b| b >> 4) {
            Some(4) => {
                let header = usize::from(data[0] & 0x0F) * 4;
                if header < 20 || data.len() < header {
                    return Err(Error::Length);
                }
                let total = usize::from(be(2));
                if verify && checksum(&data[..header]) != 0 {
                    return Err(Error::Invalid);
                }
                let v4 = |at: usize| {
                    IpAddr::V4(Ipv4Addr::new(
                        data[at],
                        data[at + 1],
                        data[at + 2],
                        data[at + 3],
                    ))
                };
                Ok(Self {
                    source: v4(12),
                    destination: v4(16),
                    protocol: data[9],
                    dscp: data[1] >> 2,
                    fragment: be(6) & 0x3FFF != 0,
                    payload: data.get(header..total).ok_or(Error::Length)?,
                })
            }
            Some(6) => {
                if data.len() < 40 {
                    return Err(Error::Length);
                }
                let v6 = |at: usize| {
                    let mut a = [0; 16];
                    a.copy_from_slice(&data[at..at + 16]);
                    IpAddr::V6(Ipv6Addr::from(a))
                };
                Ok(Self {
                    source: v6(8),
                    destination: v6(24),
                    protocol: data[6],
                    dscp: (be(0) >> 6) as u8 & 0x3F,
                    // the Fragment extension header
                    fragment: data[6] == 44,
                    payload: data.get(40..40 + usize::from(be(4))).ok_or(Error::Length)?,
                })
            }
            _ => Err(Error::Invalid),
        }
    }
}
