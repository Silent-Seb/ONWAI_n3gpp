# Verification

How the library is checked. The levels are below, followed by what has been run.

| level | what it shows | source |
|---|---|---|
| vectors written from the figures | the coding follows the specification as we read it | TS 24.502, TS 24.302, the RFCs |
| published test vectors | the primitives are used correctly (HMAC, AES-GCM, Diffie-Hellman) | the RFCs that carry vectors |
| round trips, property tests, fuzzing | nothing is lost and no input makes the code panic | this repository |
| Wireshark | a second reading of the messages; with the keys, that our encrypted payloads and ESP packets open | `tshark` |
| a second IKEv2 implementation, run as a black box | a whole exchange interoperates: keys, AUTH, ESP | strongSwan 6.0.4 |
| captures from real equipment | what N3IWF, TNGF, ePDG and UEs really send | none yet |

## Limits known in advance

* RFC 7296 gives no test vectors for the key schedule or AUTH. What the strongSwan exchange below does not cover is only checked
  against our own reading of the text.
* The 3GPP parts (EAP-5G, the notify payloads of TS 24.502 and TS 24.302) are not expected to be known to a general IKEv2
  implementation, and no Wireshark fields for EAP-5G were found (version 4.6.9). For them there are only the vectors until captures
  of real equipment exist.
* Agreement with one peer shows interoperability with it, not conformance.

## Needed from outside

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

## strongSwan

Run on 2027-01-03 against strongSwan 6.0.4 (Ubuntu), all 24 scenarios passing. The library is one end
(`crates/onwai-n3gpp/examples/strongswan/`), the daemon of the host the other, both on loopback addresses with ESP in UDP:

```sh
sudo tools/strongswan_interop.sh up
cargo run -p onwai-n3gpp --example strongswan     # both directions; `-- initiator` or `-- responder` for one
sudo tools/strongswan_interop.sh down
```

Root is needed only for the script. strongSwan starts an exchange when a datagram reaches the inner address of a trap policy,
which the program sends; a NAT rule of the script brings the daemon's packets to it. A scenario that is cut off can leave an SA
standing in the daemon, which then starts no other: run `up` again.

**The library as initiator** (15 scenarios, the UE): IKE_SA_INIT and IKE_AUTH, an ICMP echo through the Child SA answered by the
kernel, rekeying of the Child SA and of the IKE SA, an answer under the new keys, deletion.

**The library as responder** (9 scenarios, the gateway): strongSwan starts the exchange; the library answers, sends the echo,
answers the rekeyings strongSwan starts (in three scenarios) and deletes the IKE SA.

Covered:

* encryption and integrity of IKE and ESP: AES-CBC-128, 192 and 256 with HMAC-SHA1, SHA2-256, SHA2-384 or SHA2-512, and
  AES-GCM-128 and 256 (16-octet ICV), with and without extended sequence numbers;
* PRF HMAC-SHA1, SHA2-256, SHA2-384, SHA2-512; MODP 2048, ECP256, ECP384, Curve25519;
* AUTH with the shared key, made and checked in both roles;
* strongSwan's certificate signature checked by the library: RSA (methods 1 and 14) and ECDSA P-256 (methods 9 and 14);
* the library's signature checked by strongSwan, with the certificate in a CERT payload: as initiator ECDSA P-256 (methods 9 and
  14) and P-384 (methods 10 and 14), as responder P-256 (method 14) and P-384 (method 10); a signature made with another key is
  refused with AUTHENTICATION_FAILED in both roles;
* Child SA rekeying with and without its own Diffie-Hellman exchange and IKE SA rekeying, started by either end;
* fragments sent and received in both roles (RFC 7383).

Not covered: EAP (so no AUTH from an MSK), NULL encryption, cookies, MOBIKE, and everything specific to 3GPP.
