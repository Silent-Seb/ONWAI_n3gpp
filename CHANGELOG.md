# Changelog

## Unreleased
- Repository, plan and verification plan.
- `n3-ike`: the IKE header, payload chain and the payloads of RFC 7296.
- IKEv2 extensions: fragments, notification data (MOBIKE, redirect, cookies, NAT detection, hashes), signature data.
- `n3-3gpp`: notify payloads, error types and configuration attributes of TS 24.502 and TS 24.302.
- `n3-eap`: the EAP-5G messages and AN-parameters; NAS messages are carried as octets.
- `n3-eap`: the EAP-AKA attributes of TS 24.302 and EAP-3GPP-LimitedService, over `sec-eps`.
- Step 6: n3-crypto with the algorithm suites, prf+, IKE, Child and rekey keys, and Diffie-Hellman (MODP, ECP, Curve25519).
- Step 7: Encrypted and Encrypted Fragment payloads with AES-CBC, AES-GCM and NULL encryption, and fragment reassembly.
- Step 8: AUTH payloads: shared key, RSA and ECDSA signatures, the Digital Signature method and certificate public keys.
- Step 9: n3-esp with ESP packets, extended sequence numbers, the anti-replay window and UDP encapsulation; the ciphers moved to n3_crypto::cipher.
- Step 10: n3-data with the NAS message envelope, GRE with QFI and RQI and the inner IPv4 and IPv6 headers.
- Step 11: stateless receive rules of RFC 7296, TS 24.502 and TS 24.302 in the facade.
- Step 12: the onwai-n3gpp command (decode, pcap with a key file, sample).
- Step 13: AES-GCM fragments and the sample exchange checked with Wireshark; results in docs/verification.md.
- Step 14: fuzz targets, property tests of the ciphers, testing notes and a library example.
- `onwai_n3gpp::nas`: NAS-coded values and NAS messages are decoded with ONWAI_NAS, and the command prints them. The sample
  exchange now carries a well-formed Registration Request.
- `n3_3gpp::nai`: the NAIs of TS 23.003 in IDi and the EAP identity, and the APN in IDr; the command prints identities as text.
- `onwai_n3gpp::suci`: SUCI usernames are decoded with `sec-suci`; the ONWAI_security pin moved to fb2a9d4.
- Receive rules for the contents of IDi and IDr: the NAI and APN towards an ePDG, the 5G-GUTI or SUCI NAI towards a TNGF, and the
  gateway's identity.
- Interoperability run against strongSwan, as initiator and as responder: the `strongswan` example and `tools/strongswan_interop.sh`, including UE certificate
  authentication with signatures made by the library.
