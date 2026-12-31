# Verification

How the library is checked. The levels are below, followed by what has been run.

| level | what it shows | source |
|---|---|---|
| vectors written from the figures | the coding follows the specification as we read it | TS 24.502, TS 24.302, the RFCs |
| published test vectors | the primitives are used correctly (HMAC, AES-GCM, Diffie-Hellman) | the RFCs that carry vectors |
| round trips, property tests, fuzzing | nothing is lost and no input makes the code panic | this repository |
| Wireshark | a second reading of the messages; with the keys, that our encrypted payloads and ESP packets open | `tshark` |
| a second IKEv2 implementation, run as a black box | a whole exchange interoperates: keys, AUTH, ESP | not done |
| captures from real equipment | what N3IWF, TNGF, ePDG and UEs really send | none yet |

## Limits known in advance

* RFC 7296 gives no test vectors for the key schedule or AUTH. Until an exchange with another implementation is captured, those are
  only checked against our own reading of the text.
* The 3GPP parts (EAP-5G, the notify payloads of TS 24.502 and TS 24.302) are not expected to be known to a general IKEv2
  implementation, and no Wireshark fields for EAP-5G were found (version 4.6.9). For them there are only the vectors until captures
  of real equipment exist.
* Agreement with one peer shows interoperability with it, not conformance.

## Needed from outside

* A second IKEv2 implementation on this host (strongSwan is the candidate; installing it needs `sudo`), with the two ends in network
  namespaces and its keys logged, for PSK, certificate and EAP-AKA exchanges.
* Captures of an untrusted non-3GPP registration (N3IWF) or an ePDG attachment from a lab, with their keys.

## Gates of every commit

`cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo doc` with `-D warnings`; CI also runs `cargo deny check`.

## Key derivation and Diffie-Hellman

The ECP and Curve25519 exchanges are the examples of RFC 5903 and RFC 8031. The MODP 2048 values and the IKE, Child and rekeyed
keys were computed separately with the Python standard library from the formulas of RFC 7296; the 3072 and 4096-bit groups are
checked only for agreement between two pairs.

## Encrypted payloads

One message for each of AES-CBC with HMAC-SHA2-256, AES-GCM and NULL encryption with HMAC-SHA1 was built with Python's
`cryptography` and `hmac` and compared octet for octet. For fragments see Wireshark below.

## AUTH

RSA (PKCS#1 v1.5 with SHA-1, SHA-256, SHA-384, and PSS with SHA-256) and ECDSA signatures made with the OpenSSL command line
verify against the public key taken from its certificates (`crates/n3-crypto/tests/data/`; the private keys were not kept). The
shared-key value is that of `sec-5gs`.

## ESP

One packet each for AES-CBC with HMAC-SHA2-256 (with and without extended sequence numbers), AES-GCM (both) and NULL encryption
with HMAC-SHA1 was built with Python and compared octet for octet.

## Wireshark

TShark 4.6.9, given the keys in its IKEv2 decryption table and ESP SA table, was run over the capture of `onwai-n3gpp sample`:

* every IKE Encrypted payload (AES-CBC with HMAC-SHA2-256) has a correct checksum and decrypts, and the two fragments reassemble;
* the ESP packets with AES-CBC and with AES-GCM have correct ICVs and show the TCP and GRE inside;
* it names the 5G_QOS_INFO, NAS_IP4_ADDRESS and NAS_TCP_PORT notifications the same way.

A separate capture of IKE messages and fragments with AES-GCM-256 (12 and 16-octet ICVs) was accepted the same way. Wireshark
shows the GRE packet as a possible keepalive because TS 24.502 sets its protocol type to zero, and has no dissector for EAP-5G;
it does not check AUTH values.
