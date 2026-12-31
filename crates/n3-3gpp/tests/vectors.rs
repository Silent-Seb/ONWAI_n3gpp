//! Notification data written by hand from the figures of TS 24.502 clause 9.3.1 and TS 24.302 clause 8.2.9.

use n3_3gpp::{
    Attribute3gpp, EpcNotify, FivegsNotify, Notification, QosInfo, QosParameter, error_name,
};
use n3_ike::{Attribute, Notify};

fn check(message_type: u16, data: &[u8], expected: Notification) {
    let n = Notify::new(message_type, data.to_vec());
    assert_eq!(Notification::decode(&n), Some(Ok(expected.clone())));
    assert_eq!(expected.encode().unwrap(), n);
}

#[test]
fn qos_info() {
    // Length, PDU session 5, two QFIs, DSCP included and default SA, DSCP
    check(
        55501,
        &[6, 5, 2, 1, 9, 0b011, 0x2E],
        Notification::Fivegs(FivegsNotify::QosInfo(QosInfo {
            pdu_session_id: 5,
            qfis: vec![1, 9],
            default_child_sa: true,
            dscp: Some(0x2E),
            additional: None,
        })),
    );
    // additional QoS information with one parameter
    check(
        55501,
        &[8, 1, 0, 0b100, 1, 2, 2, 0xAA, 0xBB],
        Notification::Fivegs(FivegsNotify::QosInfo(QosInfo {
            pdu_session_id: 1,
            qfis: vec![],
            default_child_sa: false,
            dscp: None,
            additional: Some(vec![QosParameter {
                identifier: QosParameter::MFBR_DOWNLINK,
                contents: vec![0xAA, 0xBB],
            }]),
        })),
    );
}

#[test]
fn fivegs_addresses_and_values() {
    use FivegsNotify::*;
    let f = Notification::Fivegs;
    check(
        55502,
        &[10, 0, 0, 1],
        f(NasIp4Address([10, 0, 0, 1].into())),
    );
    check(55503, &[1; 16], f(NasIp6Address([1; 16].into())));
    check(55504, &[10, 0, 0, 2], f(UpIp4Address([10, 0, 0, 2].into())));
    check(55505, &[2; 16], f(UpIp6Address([2; 16].into())));
    check(55506, &[0x4E, 0x20], f(NasTcpPort(20000)));
    check(55507, &[0x21], f(BackoffTimer(0x21)));
    // UP_SA_INFO carries its SPI in the SPI field
    let n = Notify {
        protocol_id: 3,
        spi: vec![0, 0, 1, 2],
        message_type: 55508,
        data: vec![],
    };
    let v = f(UpSaInfo {
        spi: 0x102,
        extensions: vec![],
    });
    assert_eq!(Notification::decode(&n), Some(Ok(v.clone())));
    assert_eq!(v.encode().unwrap(), n);
}

#[test]
fn epc_payloads() {
    use EpcNotify::*;
    let e = Notification::Epc;
    check(41304, &[], e(PcscfReselectionSupport));
    check(41041, &[1, 0x21], e(BackoffTimer(vec![0x21])));
    check(
        41101,
        &[0, 2, 1, 0x53],
        e(DeviceIdentity {
            identity_type: 1,
            value: vec![0x53],
        }),
    );
    check(41288, &[0, 2, 7, 8], e(NbifomContainer(vec![7, 8])));
    check(
        41501,
        &[0, 4, 0, 0, 0, 9],
        e(Pti {
            related_message_id: 9,
        }),
    );
    check(
        41134,
        &[0x32, 0xF4, 3, 2, 1, 0x11],
        e(EmergencyCallNumbers {
            mcc: [0x32, 0xF4],
            numbers: vec![2, 1, 0x11],
        }),
    );
    check(42014, &[1, 9], e(EpsQos(vec![9])));
    check(51015, &[1, 5], e(N1ModeCapability(vec![5])));
    check(
        52216,
        &[3, 0x02, 0xF8, 0x39],
        e(N1ModeSNssaiPlmnId(vec![0x02, 0xF8, 0x39])),
    );
    check(52301, &[2, 1, 2], e(DnsSecurityProtocols(vec![1, 2])));
    check(
        52302,
        &[0, 7, 0, 1, 0xAA, 0, 2, 0xBB, 0xCC],
        e(DnsSecurityInfo(vec![vec![0xAA], vec![0xBB, 0xCC]])),
    );
    check(52332, &[0, 1, 5], e(AtsssResponse(vec![5])));
    check(
        55911,
        &[1, 0b10],
        e(HpaInfo {
            ac_priority: false,
            mps_priority: true,
        }),
    );
    let n = Notify {
        protocol_id: 3,
        spi: vec![0, 0, 0, 7],
        message_type: 42020,
        data: vec![],
    };
    assert_eq!(
        Notification::decode(&n),
        Some(Ok(e(ModifiedBearer { spi: 7 })))
    );
    assert_eq!(e(ModifiedBearer { spi: 7 }).encode().unwrap(), n);
}

#[test]
fn wrong_lengths_and_unknown_types() {
    for (t, data) in [
        (55501u16, &[5, 1, 0, 0][..]),
        (55501, &[3, 1, 1, 0]),
        (55502, &[1, 2, 3]),
        (55508, &[]),
        (41041, &[2, 0]),
        (41501, &[0, 3, 0, 0, 0]),
        (55911, &[1]),
        (41304, &[0]),
    ] {
        let n = Notify::new(t, data.to_vec());
        assert!(matches!(Notification::decode(&n), Some(Err(_))), "{t}");
    }
    assert_eq!(Notification::decode(&Notify::new(16384, vec![])), None);
    assert_eq!(error_name(15500), Some("CONGESTION"));
    assert_eq!(error_name(1), None);
}

#[test]
fn configuration_attributes() {
    for (kind, value, expected) in [
        (20, vec![], Attribute3gpp::PcscfIp4Address(None)),
        (
            20,
            vec![10, 0, 0, 9],
            Attribute3gpp::PcscfIp4Address(Some([10, 0, 0, 9].into())),
        ),
        (
            21,
            vec![3; 16],
            Attribute3gpp::PcscfIp6Address(Some([3; 16].into())),
        ),
        (
            24,
            vec![0, 0, 0, 60],
            Attribute3gpp::LivenessCheckTimeout(Some(60)),
        ),
        (
            19,
            vec![4; 16],
            Attribute3gpp::HomeAgentAddress {
                ipv6: [4; 16].into(),
                ipv4: None,
            },
        ),
    ] {
        let a = Attribute { kind, value };
        assert_eq!(Attribute3gpp::decode(&a), Some(Ok(expected.clone())));
        assert_eq!(expected.encode(), a);
    }
    let bad = Attribute {
        kind: 24,
        value: vec![1],
    };
    assert!(matches!(Attribute3gpp::decode(&bad), Some(Err(_))));
}
