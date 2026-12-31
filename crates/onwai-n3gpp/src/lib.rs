//! Non-3GPP access to the 3GPP core network: IKEv2, EAP and IPsec between the UE and the N3IWF, TNGF or ePDG.
//!
//! The facade over the other crates of the repository; see the README for what exists.
#![forbid(unsafe_code)]

pub mod rules;

pub use n3_3gpp;
pub use n3_crypto;
pub use n3_data;
pub use n3_eap;
pub use n3_esp;
pub use n3_ike;
