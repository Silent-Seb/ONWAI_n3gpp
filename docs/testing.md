# Testing

| what | how |
|---|---|
| vectors, round trips, receive rules, property tests | `cargo test --workspace --all-features` |
| fuzzing (nightly) | `cargo +nightly fuzz run decode`, `... authenticated`, `... capture` |
| against Wireshark | see [`verification.md`](verification.md) |
| against strongSwan (needs `sudo`) | `tools/strongswan_interop.sh`, then `cargo run -p onwai-n3gpp --example strongswan`; see [`verification.md`](verification.md) |

The fuzz targets:

* `decode`: what arrives unprotected (IKE messages, EAP-5G, GRE, IP, the NAS envelope); a decoded message must be written so
  that it reads the same.
* `authenticated`: content a peer with the keys could send, protected properly, so that the parsing behind the integrity check
  is reached; and arbitrary fragment sequences.
* `capture`: the command's capture and key file readers.

Seeds can be taken from `onwai-n3gpp sample`.

Last run (2026-12-31): `decode` 15.9 million executions in 7 minutes, `authenticated` 3.8 million in 7 minutes, `capture` 1.2
million in 5 minutes; no failure.
