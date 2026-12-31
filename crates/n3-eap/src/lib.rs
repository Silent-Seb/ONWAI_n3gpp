//! EAP as 3GPP uses it on non-3GPP access.
//!
//! * [`eap5g`]: the vendor-specific method that carries NAS before the IPsec SA exists (TS 24.502 clause 9.3.2).
//! * [`attributes`]: what TS 24.302 adds to EAP-AKA and EAP-AKA', over the codec of `sec-eps` ([`sec_eps::eap`]).
//! * [`limited`]: EAP-3GPP-LimitedService (TS 24.302 clause 8.2.10).
#![forbid(unsafe_code)]

pub mod attributes;
pub mod eap5g;
pub mod limited;
pub use sec_eps;

/// Why octets are not the message they should be, or why a message cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    Truncated(&'static str),
    Length(&'static str),
    Invalid(&'static str),
    TooLong(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated(w) => write!(f, "{w}: truncated"),
            Self::Length(w) => write!(f, "{w}: inconsistent length"),
            Self::Invalid(w) => write!(f, "{w}: invalid value"),
            Self::TooLong(w) => write!(f, "{w}: too long to encode"),
        }
    }
}

impl std::error::Error for Error {}
