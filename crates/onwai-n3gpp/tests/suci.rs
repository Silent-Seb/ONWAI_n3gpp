//! SUCI usernames, with the examples of TS 23.003 28.7.3 and 28.7.9.2.

use onwai_n3gpp::n3_3gpp::nai::{Nai, Network};
use onwai_n3gpp::suci::{HomeNetwork, Scheme, SupiType, nai, suci};

const NULL: &str = "type0.rid678.schid0.userid0999999999";

fn read(text: &str, mnc_len: Option<usize>) -> onwai_n3gpp::suci::Suci {
    suci(&Nai::parse(text).unwrap(), mnc_len).unwrap().unwrap()
}

#[test]
fn every_access_realm_gives_the_same_suci() {
    let home = Network::plmn("234", "15").unwrap();
    let plain = read(
        &format!("{NULL}@5gc.mnc015.mcc234.3gppnetwork.org"),
        Some(2),
    );
    assert_eq!(plain.supi_type, SupiType::Imsi);
    assert_eq!(plain.scheme, Scheme::Null);
    for n in [
        Nai::nswo(NULL, &home).unwrap(),
        Nai::n5cw(NULL, &home).unwrap(),
        Nai::trusted(NULL, &home, Some("a1")).unwrap(),
        // roaming: the home realm is the decoration
        Nai::nswo(NULL, &home)
            .unwrap()
            .decorated("5gc-nswo.mnc071.mcc610.3gppnetwork.org")
            .unwrap(),
    ] {
        assert_eq!(suci(&n, Some(2)).unwrap().unwrap(), plain, "{n}");
    }
    // the length of the MNC is part of the SUCI
    let three = read(&format!("{NULL}@5gc.mnc015.mcc234.3gppnetwork.org"), None);
    assert_ne!(three.to_mobile_identity(), plain.to_mobile_identity());
    // and it writes back as the NAI it came from
    assert_eq!(
        nai(&plain).unwrap().to_string(),
        format!("{NULL}@5gc.mnc015.mcc234.3gppnetwork.org")
    );
}

#[test]
fn snpn_nid_and_network_specific_identifier() {
    let s = read(
        &format!("{NULL}@5gc-nswo.nid000007ED9D5.mnc012.mcc345.3gppnetwork.org"),
        Some(2),
    );
    assert!(matches!(s.home_network, HomeNetwork::Snpn { ref nid, .. } if nid == "000007ED9D5"));

    let s = read("type1.rid678.schid0.useriduser17@example.com", None);
    assert_eq!(s.supi_type, SupiType::Nai);
    assert_eq!(s.home_network, HomeNetwork::Realm("example.com".into()));
}

#[test]
fn other_usernames_and_broken_ones() {
    let n = Nai::parse("anonymous@5gc.mnc015.mcc234.3gppnetwork.org").unwrap();
    assert!(suci(&n, None).is_none());
    for bad in [
        "type0.rid678.schid0.useridx@5gc.mnc015.mcc234.3gppnetwork.org",
        "type0.rid678.schid0.userid1@example.com",
        "type0.rid678.schid1.hnkey1@5gc.mnc015.mcc234.3gppnetwork.org",
    ] {
        assert!(
            suci(&Nai::parse(bad).unwrap(), None).unwrap().is_err(),
            "{bad}"
        );
    }
}
