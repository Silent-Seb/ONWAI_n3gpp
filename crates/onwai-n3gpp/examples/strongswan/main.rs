//! Exchanges with the strongSwan daemon of this host, the library being the other end. They test the library against a second
//! implementation; this is not an IKE client or server: no retransmission, no timers of our own, no state machine beyond the
//! scripts of the scenarios.
//!
//! ```text
//! sudo tools/strongswan_interop.sh up
//! cargo run -p onwai-n3gpp --example strongswan                  # both directions
//! cargo run -p onwai-n3gpp --example strongswan -- responder     # or `initiator`
//! sudo tools/strongswan_interop.sh down
//! ```
//!
//! As **initiator** ([`initiator`]) the library is the UE: IKE_SA_INIT and IKE_AUTH, an ICMP echo through the Child SA, rekeying
//! of the Child SA and of the IKE SA, deletion. As **responder** ([`responder`]) it is the gateway and strongSwan starts the
//! exchange, which a trap policy lets a user without privileges cause. Each end accepts the other's AUTH and packets only if the
//! keys of both agree.

mod common;
mod initiator;
mod responder;

use common::{Result, test_file, unhex};
use onwai_n3gpp::n3_crypto::Zeroizing;

fn main() -> Result<()> {
    let which = std::env::args().nth(1);
    if !matches!(which.as_deref(), None | Some("initiator" | "responder")) {
        return Err("usage: strongswan [initiator|responder]".into());
    }
    let psk = unhex(&Zeroizing::new(test_file("psk")?))?;
    let (mut passed, mut total) = (0, 0);
    for (role, run_all) in [
        (
            "initiator",
            initiator::run_all as fn(&[u8]) -> (usize, usize),
        ),
        ("responder", responder::run_all),
    ] {
        if which.as_deref().is_none_or(|w| w == role) {
            println!("== the library as {role}");
            let (p, t) = run_all(&psk);
            (passed, total) = (passed + p, total + t);
        }
    }
    println!("{passed} of {total} scenarios passed");
    if passed != total {
        std::process::exit(1);
    }
    Ok(())
}
