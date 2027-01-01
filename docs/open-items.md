# Open items

* The ProSe PRUK ID NAIs (TS 23.003 28.7.10, 28.7.11) and the keyname NAI (19.3.8) have no builder.
* `onwai_n3gpp::suci` passes the realm of a network specific, GCI or GLI SUCI as the NAI writes it, and the caller says whether an MNC
  has 2 digits.
* TS 23.003 28.7.9.2 writes `5g-nswo` in its SNPN forms and `5gc-nswo` in its examples: both are read, `5gc-nswo` is written.
* No exchange with a second IKEv2 implementation has been run (strongSwan needs installing with administrator rights). Until then
  the key schedule and AUTH rest on our reading of RFC 7296, cross-checked with a separate Python computation of the keys.
* No capture of non-3GPP access exists yet (see [`verification.md`](verification.md)).
* NAS-coded values are decoded with ONWAI_NAS (`onwai_n3gpp::nas`), except the NBIFOM parameter list and the ATSSS response, which
  have no codec there and stay octets. NAS messages are named, not verified or deciphered.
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

* An IDi username is checked against its realm only for the realms of access to the EPC and `sos.invalid`: a realm the AAA server gave,
  or a service provider's, says nothing about it.
* Only rules that one message can decide: matching a response to its request (offered proposals, address family asked for, SPIs)
  is for the caller.
* A final IKE_AUTH response is recognised by an AUTH payload without EAP.
* The rules for the 5G notifications a UE sends back, and for MOBIKE, redirect and multiple authentication exchanges, are not
  checked.
