//! The key file: one SA per line, `#` starts a comment, `-` stands for no key.
//!
//! ```text
//! ike <SPIi> <SPIr> <encryption> <SK_ei> <SK_er> <integrity> <SK_ai> <SK_ar>
//! esp <SPI> <encryption> <key> <integrity> <key> [esn]
//! ```
//!
//! Encryption: `null`, `aes-cbc`, `aes-gcm-12`, `aes-gcm-16` (the GCM key includes the salt). Integrity: `none`, `sha1-96`,
//! `sha256-128`, `sha384-192`, `sha512-256`. The AES key size follows from the length of the key.

use onwai_n3gpp::n3_crypto::Prf;
use onwai_n3gpp::n3_crypto::Zeroizing;
use onwai_n3gpp::n3_crypto::cipher::Cipher;
use onwai_n3gpp::n3_crypto::keys::{DirectionKeys, IkeKeys, Secret};
use onwai_n3gpp::n3_crypto::protect::Protection;
use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity, Suite};

use crate::parse_hex;

/// The keys of an IKE SA: initiator to responder, and back.
#[derive(Debug)]
pub struct IkeSa {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    pub from_initiator: Protection,
    pub from_responder: Protection,
}

/// One direction of a Child SA.
#[derive(Debug)]
pub struct EspSa {
    pub spi: u32,
    pub cipher: Cipher,
    pub extended: bool,
}

/// What a key file holds.
#[derive(Debug, Default)]
pub struct Keys {
    pub ike: Vec<IkeSa>,
    pub esp: Vec<EspSa>,
}

fn secret(text: &str) -> Result<Secret, String> {
    let bytes = if text == "-" {
        Vec::new()
    } else {
        parse_hex(text)?
    };
    Ok(Zeroizing::new(bytes))
}

fn algorithms(
    encryption: &str,
    key: usize,
    integrity: &str,
) -> Result<(Encryption, Integrity), String> {
    let salted = |icv| {
        key.checked_sub(4)
            .map(|k| Encryption::AesGcm(k, icv))
            .ok_or("key too short")
    };
    let encryption = match encryption {
        "null" => Encryption::Null,
        "aes-cbc" => Encryption::AesCbc(key),
        "aes-gcm-12" => salted(12)?,
        "aes-gcm-16" => salted(16)?,
        other => return Err(format!("unknown encryption {other}")),
    };
    let integrity = match integrity {
        "none" => Integrity::None,
        "sha1-96" => Integrity::HmacSha1_96,
        "sha256-128" => Integrity::HmacSha256_128,
        "sha384-192" => Integrity::HmacSha384_192,
        "sha512-256" => Integrity::HmacSha512_256,
        other => return Err(format!("unknown integrity {other}")),
    };
    Ok((encryption, integrity))
}

impl Keys {
    /// Reads the text of a key file. The error names the line, never a key.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = Self::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or_default();
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.is_empty() {
                continue;
            }
            keys.line(&f)
                .map_err(|e| format!("key file line {}: {e}", number + 1))?;
        }
        Ok(keys)
    }

    fn line(&mut self, f: &[&str]) -> Result<(), String> {
        match f {
            [
                "ike",
                spi_i,
                spi_r,
                encryption,
                sk_ei,
                sk_er,
                integrity,
                sk_ai,
                sk_ar,
            ] => {
                let spi = |t: &str| {
                    <[u8; 8]>::try_from(parse_hex(t)?)
                        .map_err(|_| "IKE SPI is 8 octets".to_string())
                };
                let (sk_ei, sk_er) = (secret(sk_ei)?, secret(sk_er)?);
                let (encryption, integrity) = algorithms(encryption, sk_ei.len(), integrity)?;
                let sa = IkeKeys {
                    // the PRF plays no part in opening messages
                    suite: Suite {
                        prf: Prf::HmacSha256,
                        encryption,
                        integrity,
                    },
                    sk_d: secret("-")?,
                    sk_ai: secret(sk_ai)?,
                    sk_ar: secret(sk_ar)?,
                    sk_ei,
                    sk_er,
                    sk_pi: secret("-")?,
                    sk_pr: secret("-")?,
                };
                self.ike.push(IkeSa {
                    spi_i: spi(spi_i)?,
                    spi_r: spi(spi_r)?,
                    from_initiator: sa.protection(true),
                    from_responder: sa.protection(false),
                });
            }
            [
                "esp",
                spi,
                encryption,
                key,
                integrity,
                integrity_key,
                rest @ ..,
            ] => {
                let spi = u32::from_str_radix(spi.trim_start_matches("0x"), 16)
                    .map_err(|_| "SPI is up to 8 hexadecimal digits")?;
                let encryption_key = secret(key)?;
                let algorithms = algorithms(encryption, encryption_key.len(), integrity)?;
                let cipher = Cipher::new(
                    algorithms,
                    &DirectionKeys {
                        encryption: encryption_key,
                        integrity: secret(integrity_key)?,
                    },
                )
                .map_err(|e| e.to_string())?;
                let extended = match rest {
                    [] => false,
                    ["esn"] => true,
                    _ => return Err("only esn may follow".into()),
                };
                self.esp.push(EspSa {
                    spi,
                    cipher,
                    extended,
                });
            }
            _ => return Err("not an ike or esp line".into()),
        }
        Ok(())
    }
}
