//! What runs inside the IPsec tunnels of non-3GPP access to the 5GS (TS 24.502): NAS messages in an envelope over TCP (clause
//! 9.4) and user data in GRE with the QFI (clause 9.3.3), in an inner IPv4 or IPv6 datagram (clause 8.3).
//!
//! NAS messages stay octets. TCP itself, IP fragmentation and reassembly are the job of an IP stack.
#![forbid(unsafe_code)]

pub mod envelope;
pub mod gre;
pub mod ip;

/// What can go wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The octets end too early, or a length does not fit them.
    Length,
    /// A field has a value the format does not allow.
    Invalid,
    /// A value too large for its field.
    TooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Length => "wrong length",
            Self::Invalid => "invalid field",
            Self::TooLong => "value too large",
        })
    }
}

impl std::error::Error for Error {}
