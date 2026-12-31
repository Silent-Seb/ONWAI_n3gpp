# Open items

* The NAI formats of TS 23.003 used in IDi and IDr are carried as octets: nothing builds or parses them.
* No exchange with a second IKEv2 implementation has been run (strongSwan needs installing with administrator rights). Until then
  the key schedule and AUTH rest on our reading of RFC 7296, cross-checked with a separate Python computation of the keys.
* No capture of non-3GPP access exists yet (see [`verification.md`](verification.md)).
* ONWAI_security marks its EAP-5G envelope **verify**. Layout and message identifiers agree with TS 24.502 clause 9.3.2; the mark can
  be removed there.
* 3GPP values coded as NAS information elements (timers, QoS, TFT, S-NSSAI) and NAS messages are kept as octets: ONWAI_NAS is a
  private repository, so CI here cannot fetch it as a dependency.
* The parameters of the Additional QoS Information of 5G_QOS_INFO are not decoded.

## Encrypted payloads

* AES-GCM with an 8-octet ICV (transform 18) is not provided: the AES-GCM crate has no such tag size.

## AUTH

* Not provided: DSS (method 3), ECDSA on P-521, RSASSA-PSS with parameters other than SHA-256, and RSA signing.
* The certificate chain, validity, name and revocation are not checked: only the public key is read.

## User plane and signalling transport

* IPv6 extension headers are not walked, and IP fragments are not reassembled.
* TS 24.302 access to the EPC carries plain IP in its tunnels; nothing EPC-specific is needed there.

## Receive rules

* Only rules that one message can decide: matching a response to its request (offered proposals, address family asked for, SPIs)
  is for the caller.
* A final IKE_AUTH response is recognised by an AUTH payload without EAP.
* The rules for the 5G notifications a UE sends back, and for MOBIKE, redirect and multiple authentication exchanges, are not
  checked.
