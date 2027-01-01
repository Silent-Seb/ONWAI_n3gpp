//! The examples of TS 23.003 clauses 19.3 and 28.7.

use n3_3gpp::nai::{Apn, EpcIdentity, Guti, Method, Nai, Network, Realm, User};
use n3_ike::Identification;
use proptest::prelude::*;

const IMSI: &str = "234150999999999";

fn home() -> Network {
    Network::plmn("234", "15").unwrap()
}

/// The NAI is written as given and reads back to itself.
fn same(nai: &Nai, text: &str) {
    assert_eq!(nai.to_string(), text);
    assert_eq!(&Nai::parse(text).unwrap(), nai);
}

#[test]
fn root_pseudonym_and_reauthentication_nai() {
    use EpcIdentity::{Permanent, Pseudonym, Reauthentication};
    let cases = [
        (Method::Aka, Permanent, IMSI, "0234150999999999"),
        (Method::AkaPrime, Permanent, IMSI, "6234150999999999"),
        (Method::Aka, Pseudonym, "58405627015", "258405627015"),
        (Method::AkaPrime, Pseudonym, "58405627015", "758405627015"),
        (
            Method::Aka,
            Reauthentication,
            "358405627015",
            "4358405627015",
        ),
        (
            Method::AkaPrime,
            Reauthentication,
            "358405627015",
            "8358405627015",
        ),
    ];
    for (method, identity, value, username) in cases {
        let n = Nai::epc(method, identity, value, &home()).unwrap();
        same(
            &n,
            &format!("{username}@nai.epc.mnc015.mcc234.3gppnetwork.org"),
        );
        assert_eq!(
            n.user(),
            User::Epc {
                method,
                identity,
                value
            }
        );
        assert_eq!(n.realm_kind(), Realm::Epc(home()));
    }
    assert!(Nai::epc(Method::Aka, Permanent, "12a", &home()).is_err());
}

#[test]
fn emergency_and_priority() {
    let n = Nai::epc_emergency(Method::Aka, IMSI, &home()).unwrap();
    same(
        &n,
        "0234150999999999@sos.nai.epc.mnc015.mcc234.3gppnetwork.org",
    );
    assert_eq!(n.realm_kind(), Realm::EpcEmergency(home()));

    let n = Nai::emergency_imei("219551288888888").unwrap();
    same(&n, "imei219551288888888@sos.invalid");
    assert_eq!(n.user(), User::EmergencyImei("219551288888888"));

    let n = Nai::emergency_mac([0x44, 0x45, 0x53, 0x54, 0x00, 0xAB]);
    same(&n, "mac4445535400AB@sos.invalid");
    assert_eq!(n.user(), User::EmergencyMac("4445535400AB"));

    let n = Nai::epc(Method::AkaPrime, EpcIdentity::Permanent, IMSI, &home())
        .unwrap()
        .with_priority("hpa")
        .unwrap();
    same(
        &n,
        "6234150999999999#hpa@nai.epc.mnc015.mcc234.3gppnetwork.org",
    );
    assert_eq!(n.priority(), Some("hpa"));
    assert!(matches!(n.user(), User::Epc { value: IMSI, .. }));
    assert!(n.with_priority("mps").is_err());
}

#[test]
fn decorated_nai() {
    let root = Nai::epc(Method::Aka, EpcIdentity::Permanent, IMSI, &home()).unwrap();
    let n = root
        .clone()
        .decorated("nai.epc.mnc071.mcc610.3gppnetwork.org")
        .unwrap();
    same(
        &n,
        "nai.epc.mnc015.mcc234.3gppnetwork.org!0234150999999999@nai.epc.mnc071.mcc610.3gppnetwork.org",
    );
    assert_eq!(n.home_realm(), root.realm());
    assert_eq!(
        n.realm_kind(),
        Realm::Epc(Network::plmn("610", "71").unwrap())
    );

    // the username is read by the home realm, whatever the service provider's realm is; two decorations nest
    let n = root
        .decorated("realm.org")
        .unwrap()
        .decorated("other.example")
        .unwrap();
    assert_eq!(
        n.decoration(),
        ["realm.org", "nai.epc.mnc015.mcc234.3gppnetwork.org"]
    );
    assert!(matches!(n.user(), User::Epc { value: IMSI, .. }));
    assert_eq!(n.realm(), "other.example");
    assert_eq!(n.realm_kind(), Realm::Other);
}

#[test]
fn trusted_access() {
    let snpn = Network::snpn("345", "12", "000007ed9d5").unwrap();
    let n = Nai::trusted("ABCXYZ", &snpn, None)
        .unwrap()
        .with_priority("mps")
        .unwrap();
    same(
        &n,
        "ABCXYZ#mps@nai.5gc.nid000007ed9d5.mnc012.mcc345.3gppnetwork.org",
    );
    assert_eq!(n.user(), User::Other("ABCXYZ"));
    assert_eq!(
        n.realm_kind(),
        Realm::Trusted {
            network: snpn,
            tngf: None
        }
    );

    let n = Nai::trusted("any", &home(), Some("ab12")).unwrap();
    same(&n, "any@tngfidab12.nai.5gc.mnc015.mcc234.3gppnetwork.org");
    assert_eq!(
        n.realm_kind(),
        Realm::Trusted {
            network: home(),
            tngf: Some("ab12".into())
        }
    );
    assert!(Nai::trusted("", &home(), None).is_err());
    assert!(Nai::trusted("any", &home(), Some("a.b")).is_err());
}

#[test]
fn n5cw_guti_nswo_suci_and_anonymous() {
    let plmn = Network::plmn("345", "012").unwrap();
    let guti = Guti {
        tmsi: 0x0666_6666,
        pointer: 0x12,
        set: 1,
        region: 0x48,
    };
    let n = Nai::n5cw(&guti.username().unwrap(), &plmn).unwrap();
    same(
        &n,
        "tmsi06666666.pt12.set001.region48@nai.5gc-nn.mnc012.mcc345.3gppnetwork.org",
    );
    assert_eq!(n.user(), User::Guti(guti));
    assert_eq!(n.realm_kind(), Realm::N5cw(plmn));

    let suci = "type0.rid678.schid0.userid0999999999";
    let n = Nai::nswo(suci, &home()).unwrap();
    same(
        &n,
        &format!("{suci}@5gc-nswo.mnc015.mcc234.3gppnetwork.org"),
    );
    assert_eq!(n.user(), User::Suci(suci));
    assert_eq!(n.realm_kind(), Realm::Nswo(home()));

    let n = Nai::parse("@5gc-nswo.mnc015.mcc234.3gppnetwork.org").unwrap();
    assert_eq!(n.user(), User::Other(""));
    assert_eq!(
        Nai::alternative("x").unwrap().realm_kind(),
        Realm::Unreachable
    );
}

#[test]
fn ike_identification_payloads() {
    let n = Nai::epc(Method::Aka, EpcIdentity::Permanent, IMSI, &home()).unwrap();
    let id = n.to_identification();
    assert_eq!(id.id_type, Identification::RFC822_ADDR);
    assert_eq!(Nai::from_identification(&id).unwrap(), n);
    assert!(
        Nai::from_identification(&Identification::new(Identification::FQDN, b"a@b".to_vec()))
            .is_err()
    );

    for apn in [Apn::Name("internet"), Apn::Emergency] {
        let id = apn.to_identification().unwrap();
        assert_eq!(id.id_type, Identification::FQDN);
        assert_eq!(Apn::from_identification(&id).unwrap(), apn);
    }
    assert!(Apn::Name("").to_identification().is_err());
    for bad in ["", "user", "a@", "!u@r", "a@b@c"] {
        assert!(Nai::parse(bad).is_err(), "{bad}");
    }
}

proptest! {
    #[test]
    fn what_parses_is_written_back(text in "[a-z0-9#!@.\\-]{0,60}|\\PC{0,40}") {
        if let Ok(nai) = Nai::parse(&text) {
            let _ = (nai.user(), nai.realm_kind(), nai.priority());
            prop_assert_eq!(nai.to_string(), text);
        }
    }
}
