//! The SUCI of a NAI username (TS 23.003 28.7.3), read with `sec-suci` of ONWAI_security.
//!
//! The realm of a NAI says what the access is (`5gc-nswo.…`, `nai.5gc-nn.…`), where `sec-suci` expects the home network domain
//! (`5gc.…`, 28.2). For those realms the domain is put in that form first. Any other realm is passed as written.
//!
//! A realm writes every MNC with 3 digits, but a SUCI also holds the length: give `mnc_len` as `Some(2)` for a 2-digit MNC.

use n3_3gpp::nai::{Nai, Realm, User};
pub use sec_suci::{Error, HomeNetwork, Scheme, Suci, SupiType};

/// The SUCI in `nai`, or `None` if its username is not one.
pub fn suci(nai: &Nai, mnc_len: Option<usize>) -> Option<Result<Suci, Error>> {
    let User::Suci(username) = nai.user() else {
        return None;
    };
    let realm = home_network_domain(nai.home_realm());
    Some(Suci::from_nai_with_mnc_len(
        &format!("{username}@{realm}"),
        mnc_len,
    ))
}

/// The NAI of a SUCI as `sec-suci` writes it, in the `5gc.` realm. For another access, give its username to
/// [`Nai::nswo`] or [`Nai::n5cw`].
pub fn nai(suci: &Suci) -> Result<Nai, Error> {
    let text = suci.to_nai()?;
    Nai::parse(&text).map_err(|_| Error::Malformed("SUCI NAI"))
}

fn home_network_domain(realm: &str) -> String {
    if !matches!(
        Realm::parse(realm),
        Realm::N5cw(_) | Realm::Nswo(_) | Realm::Trusted { .. }
    ) {
        return realm.to_owned();
    }
    // keep the case of the NID: cut the realm where the network labels start
    let labels: Vec<&str> = realm.split('.').collect();
    let network = labels.iter().position(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("nid") || l.starts_with("mnc")
    });
    match network {
        Some(at) => format!("5gc.{}", labels[at..].join(".")),
        None => realm.to_owned(),
    }
}
