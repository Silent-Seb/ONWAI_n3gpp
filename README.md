# ONWAI_n3gpp

A Rust library for **non-3GPP access** to the 4G and 5G core: what runs between a UE on WLAN or a wired line and the **N3IWF** or
**TNGF** (5GS, TS 24.502) or the **ePDG** (EPS, TS 24.302). That is IKEv2 (RFC 7296), EAP inside it, IPsec ESP, and the framing of
NAS and user data inside the tunnels.

**Status:** the planned steps are done. IKEv2 and ESP interoperate with strongSwan in the exchanges tried, as initiator and as responder;
nothing has been run against real equipment. See
[`docs/open-items.md`](docs/open-items.md) and [`docs/verification.md`](docs/verification.md).

## Scope

* IKEv2 messages and payloads: decode and encode, with the 3GPP notify payloads and configuration attributes.
* The cryptography of an exchange: key derivation, protecting and opening encrypted payloads, checking and computing AUTH.
* EAP-5G, and the 3GPP parts of EAP-AKA and EAP-AKA'.
* ESP packets, also in UDP, in user space: enough to open and build packets, not a kernel data path.
* Inside the tunnels: the NAS message envelope over TCP and GRE with QFI.
* Verification: receive rules that need no state, and decryption of captured exchanges when the keys are given.

**Not in scope:** IKE SA state machines, retransmission and timers, the kernel IPsec data path, certificate chain validation and
revocation, Diameter and NGAP towards the core, network selection (ANDSP is already decoded by ONWAI_NAS).

## What is reused

| from | what |
|---|---|
| ONWAI_security | KN3IWF, KTNGF, KTIPSec; EAP, EAP-AKA and EAP-AKA'; the IKEv2 PRFs and AUTH value for shared keys; SUCI |

Sibling libraries are git dependencies pinned to a revision. No key derivation that exists there is written again.

## Layers

| crate | content | specification |
|---|---|---|
| `n3-ike` | IKE header, payload chain, all payloads, fragments | RFC 7296, 7383, 4555, 7427, 4739, 5998 |
| `n3-3gpp` | 3GPP notify payloads, error types, configuration attributes, NAI identities | TS 24.502 clause 9, TS 24.302 clause 8 |
| `n3-eap` | EAP-5G with AN parameters; 3GPP EAP-AKA attributes; EAP-3GPP-LimitedService | TS 24.502 9.3.2, TS 24.302 8.2, TS 33.402 |
| `n3-crypto` | transforms, Diffie-Hellman, SKEYSEED and KEYMAT, encrypted payloads, AUTH | RFC 7296, 8247, 5282, TS 33.501 7, TS 33.402 |
| `n3-esp` | ESP and UDP encapsulation | RFC 4303, 3948, 4106, 8221 |
| `n3-data` | NAS envelope, GRE, the inner IP header around them | TS 24.502 8, 9.3.3, 9.4; RFC 2784, 2890 |
| `onwai-n3gpp` | the facade over the others, with the receive rules | all |
| `n3-tool` | command line: decode a message, open a capture with keys | |

## Using the library

```rust
use onwai_n3gpp::n3_crypto::dh::{Group, KeyPair};
use onwai_n3gpp::n3_crypto::keys::{Exchange, IkeKeys};
use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity, Suite};
use onwai_n3gpp::n3_crypto::{Error, Prf};
use onwai_n3gpp::n3_ike::{Body, Header, exchange};
use onwai_n3gpp::rules::{Access, check};

fn main() -> Result<(), Error> {
    // Each side makes a Diffie-Hellman pair and a nonce for IKE_SA_INIT.
    let ue = KeyPair::generate(Group::Ecp256)?;
    let gateway = KeyPair::generate(Group::Ecp256)?;
    let shared = ue.shared(gateway.public())?;

    let suite = Suite {
        prf: Prf::HmacSha256,
        encryption: Encryption::AesGcm(16, 16),
        integrity: Integrity::None,
    };
    let nonces = Exchange {
        nonce_i: &[1; 32], // random in real use
        nonce_r: &[2; 32],
        spi_i: [3; 8],
        spi_r: [4; 8],
    };
    let keys = IkeKeys::derive(suite, &shared, &nonces)?;

    // Protect a message of the UE, then open it as the gateway does.
    let header = Header {
        initiator_spi: [3; 8],
        responder_spi: [4; 8],
        minor_version: 0,
        exchange_type: exchange::INFORMATIONAL,
        flags: Header::INITIATOR,
        message_id: 2,
    };
    let protection = keys.protection(true);
    let wire = protection.seal(header, &[], &[Body::VendorId(vec![5; 4]).into()], &[0; 8])?;
    let opened = protection.open(&wire)?;
    if let onwai_n3gpp::n3_crypto::protect::Content::Payloads(payloads) = opened.content {
        assert!(check(Access::Untrusted5g, &opened.header, &payloads).is_empty());
    }
    Ok(())
}
```

This is the example of the `onwai-n3gpp` crate documentation, which `cargo test` compiles and runs.

## NAS values

`onwai_n3gpp::nas` reads what the codec crates keep as octets, with ONWAI_NAS: the back-off timer, the QoS, TFT, APN-AMBR, S-NSSAI and
related notifications of TS 24.302, the NSSAI, NID and UE identity AN-parameters of EAP-5G, and NAS messages (`decode`, `summary`).
ONWAI_NAS is a git dependency pinned by revision.

## NAI identities

`n3_3gpp::nai` builds and reads the NAIs of TS 23.003 (clauses 19.3 and 28.7) that IDi and the EAP identity carry, and the APN of
IDr (TS 24.302 7.2). A NAI keeps its text, so it is written back as received.

```text
Nai::epc(Method::Aka, EpcIdentity::Permanent, imsi, &Network::plmn("234", "15")?)?
    -> 0<IMSI>@nai.epc.mnc015.mcc234.3gppnetwork.org
Nai::from_identification(idi)?.user()        // permanent, pseudonym, SUCI, 5G-GUTI, emergency, ...
Apn::from_identification(idr)?               // an APN name, or an emergency session
onwai_n3gpp::suci::suci(&nai, Some(2))       // the SUCI of a SUCI username, read with ONWAI_security
```

## The command

```sh
cargo run -p n3-tool -- sample exchange.pcap exchange.keys      # a made-up exchange and its keys
cargo run -p n3-tool -- pcap exchange.pcap --keys exchange.keys # decode and open it
cargo run -p n3-tool -- decode <hex of one IKE message>
```

`pcap` reads pcap and pcapng files, follows IKE on ports 500 and 4500, opens encrypted payloads and ESP for the SAs named in the
key file, and prints the NAS messages (octets and message name, without deciphering) and GRE packets inside.
Values that are coded as NAS information elements are printed decoded after their octets. The key file has one line per SA:

```text
ike <SPIi> <SPIr> <encryption> <SK_ei> <SK_er> <integrity> <SK_ai> <SK_ar>
esp <SPI> <encryption> <key> <integrity> <key> [esn]
```

`--access untrusted|trusted|epc` chooses which 3GPP receive rules are applied; lines starting with `!` are their findings.

## Plan

One commit for each step. Each step ends with its tests and the gates below.

- [x] **0. Repository**: workspace, CI, repo files, spec list ([`docs/specs.md`](docs/specs.md)), verification plan
  ([`docs/verification.md`](docs/verification.md)).
- [x] **1. `n3-ike`**: header, payload chain with the critical bit, the payloads of RFC 7296. Unknown payloads stay as octets.
- [x] **2. IKEv2 extensions**: MOBIKE, fragmentation, signature authentication, multiple authentication, EAP-only.
- [x] **3. `n3-3gpp`**: notify payloads and configuration attributes of TS 24.502 and TS 24.302.
- [x] **4. EAP-5G**: the messages and the AN parameters; NAS messages stay octets (see `docs/open-items.md`).
- [x] **5. EAP for EPS**: the 3GPP attributes of EAP-AKA and EAP-AKA', EAP-3GPP-LimitedService.
- [x] **6. Keys**: transforms, Diffie-Hellman (MODP, ECP, X25519), SKEYSEED, SK_*, KEYMAT, rekeying.
- [x] **7. Encrypted payloads**: AES-CBC with HMAC, AES-GCM, NULL encryption (trusted access); fragment reassembly.
- [x] **8. AUTH**: shared key and MSK; signatures (RSA, ECDSA) with the public key of the certificate.
- [x] **9. `n3-esp`**: ESP with sequence numbers, anti-replay window, UDP encapsulation.
- [x] **10. `n3-data`**: NAS envelope over TCP, GRE with QFI, inner IP headers.
- [x] **11. Receive rules**: RFC 7296 error handling and the contents TS 24.502 and TS 24.302 require of each message.
- [x] **12. Facade and tool**: `onwai-n3gpp decode | pcap`, opening captures with the keys.
- [x] **13. Verification against independent sources** (see [`docs/verification.md`](docs/verification.md)): Wireshark,
  OpenSSL and Python; strongSwan, added 2027-01-02.
- [x] **14. Hardening**: fuzz targets, property tests, documentation.

Steps 1 to 8 give an IKEv2 and EAP library that can read a real attachment; 9 and 10 add the traffic inside it.

## Building and testing

```
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
```

Fuzzing needs a nightly toolchain and `cargo-fuzz`; see [`docs/testing.md`](docs/testing.md).

## License

Apache-2.0, see [`LICENSE`](LICENSE) and [`NOTICE.md`](NOTICE.md).
