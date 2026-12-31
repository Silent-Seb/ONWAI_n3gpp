# Open items

* No capture of non-3GPP access exists yet (see [`verification.md`](verification.md)).
* ONWAI_security marks its EAP-5G envelope **verify**. The layout agrees with TS 24.502 clause 9.3.2; the mark is removed there
  when step 4 has checked the message identifiers too.
* 3GPP values coded as NAS information elements (timers, QoS, TFT, S-NSSAI) and NAS messages are kept as octets: ONWAI_NAS is a
  private repository, so CI here cannot fetch it as a dependency.
* The parameters of the Additional QoS Information of 5G_QOS_INFO are not decoded.
