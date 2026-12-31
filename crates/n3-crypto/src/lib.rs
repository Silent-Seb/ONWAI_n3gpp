//! The cryptography of IKEv2 (RFC 7296): algorithms, key derivation and Diffie-Hellman.
//!
//! No primitive is written here: they come from the RustCrypto and dalek crates. The PRF and the shared-key AUTH value are those
//! of `sec-5gs` (ONWAI_security), re-exported as [`Prf`] and [`auth`].
#![forbid(unsafe_code)]

pub mod dh;
pub mod keys;
mod primes;
pub mod suite;

pub use sec_5gs::n3gpp::ikev2::{KEY_PAD, Prf, auth, auth_value, signed_octets};
pub use zeroize::Zeroizing;

/// What can go wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// An algorithm, group or key length this library does not provide.
    Unsupported,
    /// A transform that a suite needs is missing.
    Missing,
    /// A key, public value or other input of the wrong size.
    Length,
    /// A Diffie-Hellman value outside the group.
    PublicValue,
    /// A private value outside its range.
    PrivateValue,
    /// prf+ was asked for more than 255 blocks.
    TooLong,
    /// The operating system gave no randomness.
    Random,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "algorithm not supported",
            Self::Missing => "transform missing",
            Self::Length => "wrong length",
            Self::PublicValue => "Diffie-Hellman public value not valid",
            Self::PrivateValue => "Diffie-Hellman private value not valid",
            Self::TooLong => "too much keying material requested",
            Self::Random => "no randomness",
        })
    }
}

impl std::error::Error for Error {}
