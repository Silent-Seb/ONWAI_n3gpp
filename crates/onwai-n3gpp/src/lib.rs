//! Non-3GPP access to the 3GPP core network: IKEv2, EAP and IPsec between the UE and the N3IWF, TNGF or ePDG.
//!
//! The facade over the other crates of the repository, with the receive rules of [`rules`]. From key exchange to an opened
//! message:
//!
//! ```
//! use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
//! use onwai_n3gpp::n3_crypto::keys::{Exchange, IkeKeys};
//! use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity, Suite};
//! use onwai_n3gpp::n3_crypto::{Error, Prf};
//! use onwai_n3gpp::n3_ike::{Body, Header, exchange};
//! use onwai_n3gpp::rules::{Access, check};
//!
//! fn main() -> Result<(), Error> {
//!     // Each side makes a Diffie-Hellman pair and a nonce for IKE_SA_INIT.
//!     let ue = KeyPair::generate(Group::Ecp256)?;
//!     let gateway = KeyPair::generate(Group::Ecp256)?;
//!     let shared = ue.shared(gateway.public())?;
//!
//!     let suite = Suite {
//!         prf: Prf::HmacSha256,
//!         encryption: Encryption::AesGcm(16, 16),
//!         integrity: Integrity::None,
//!     };
//!     let nonces = Exchange {
//!         nonce_i: &[1; 32], // random in real use
//!         nonce_r: &[2; 32],
//!         spi_i: [3; 8],
//!         spi_r: [4; 8],
//!     };
//!     let keys = IkeKeys::derive(suite, &shared, &nonces)?;
//!
//!     // Protect a message of the UE, then open it as the gateway does.
//!     let header = Header {
//!         initiator_spi: [3; 8],
//!         responder_spi: [4; 8],
//!         minor_version: 0,
//!         exchange_type: exchange::INFORMATIONAL,
//!         flags: Header::INITIATOR,
//!         message_id: 2,
//!     };
//!     let protection = keys.protection(true);
//!     let wire = protection.seal(header, &[], &[Body::VendorId(vec![5; 4]).into()], &[0; 8])?;
//!     let opened = protection.open(&wire)?;
//!     if let onwai_n3gpp::n3_crypto::protect::Content::Payloads(payloads) = opened.content {
//!         assert!(check(Access::Untrusted5g, &opened.header, &payloads).is_empty());
//!     }
//!     Ok(())
//! }
//! ```
#![forbid(unsafe_code)]

pub mod nas;
pub mod rules;
pub mod suci;

pub use n3_3gpp;
pub use n3_crypto;
pub use n3_data;
pub use n3_eap;
pub use n3_esp;
pub use n3_ike;
