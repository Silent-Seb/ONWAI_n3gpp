//! What 3GPP adds to IKEv2: notify payloads and configuration attributes of TS 24.502 (N3IWF, TNGF) and TS 24.302 (ePDG).
//!
//! The private notify types of the two documents do not overlap, so [`Notification::decode`] needs only the Notify payload.
//! Values that are coded as NAS information elements (timers, QoS, TFT, S-NSSAI, ...) are given as their value octets.
#![forbid(unsafe_code)]

mod attribute;
mod epc;
mod error_types;
mod fivegs;
pub mod nai;

pub use attribute::Attribute3gpp;
pub use epc::EpcNotify;
pub use error_types::error_name;
pub use fivegs::{FivegsNotify, QosInfo, QosParameter};
use n3_ike::Notify;

/// Why the data of a notification is not what its type says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The named value has a length its coding does not allow.
    Length(&'static str),
    /// A field has a value that does not allow reading further.
    Invalid(&'static str),
    /// A value too large for its field.
    TooLong(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Length(w) => write!(f, "{w}: inconsistent length"),
            Self::Invalid(w) => write!(f, "{w}: invalid value"),
            Self::TooLong(w) => write!(f, "{w}: too long to encode"),
        }
    }
}

impl std::error::Error for Error {}

/// A 3GPP status notification.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notification {
    Fivegs(FivegsNotify),
    Epc(EpcNotify),
}

impl Notification {
    /// `None` if the type is not a 3GPP status type known here (error types carry no data, see [`error_name`]).
    pub fn decode(n: &Notify) -> Option<Result<Self, Error>> {
        FivegsNotify::decode(n)
            .map(|r| r.map(Self::Fivegs))
            .or_else(|| EpcNotify::decode(n).map(|r| r.map(Self::Epc)))
    }

    /// The Notify payload that carries this.
    pub fn encode(&self) -> Result<Notify, Error> {
        match self {
            Self::Fivegs(n) => n.encode(),
            Self::Epc(n) => n.encode(),
        }
    }
}

/// `data` as a field with a length of one octet in front, which must cover the rest exactly.
pub(crate) fn counted8<'a>(data: &'a [u8], what: &'static str) -> Result<&'a [u8], Error> {
    match data.split_first() {
        Some((&n, rest)) if usize::from(n) == rest.len() => Ok(rest),
        _ => Err(Error::Length(what)),
    }
}

/// The same with a length of two octets.
pub(crate) fn counted16<'a>(data: &'a [u8], what: &'static str) -> Result<&'a [u8], Error> {
    match data.split_first_chunk() {
        Some((n, rest)) if usize::from(u16::from_be_bytes(*n)) == rest.len() => Ok(rest),
        _ => Err(Error::Length(what)),
    }
}

pub(crate) fn with_len8(value: &[u8], what: &'static str) -> Result<Vec<u8>, Error> {
    let mut out = vec![u8::try_from(value.len()).map_err(|_| Error::TooLong(what))?];
    out.extend_from_slice(value);
    Ok(out)
}

pub(crate) fn with_len16(value: &[u8], what: &'static str) -> Result<Vec<u8>, Error> {
    let n = u16::try_from(value.len()).map_err(|_| Error::TooLong(what))?;
    let mut out = n.to_be_bytes().to_vec();
    out.extend_from_slice(value);
    Ok(out)
}

pub(crate) fn exact<const N: usize>(data: &[u8], what: &'static str) -> Result<[u8; N], Error> {
    data.try_into().map_err(|_| Error::Length(what))
}
