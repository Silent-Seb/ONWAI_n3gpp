//! Expected values: RFC 5903 §8 and RFC 8031 Appendix A for the key exchanges; for the MODP group and the key derivation,
//! values computed separately with Python's `hmac`, `hashlib` and `pow` from the formulas of RFC 7296.

use n3_crypto::dh::{Group, KeyPair};
use n3_crypto::keys::{Exchange, IkeKeys, prf_plus};
use n3_crypto::suite::{Encryption, Integrity, Suite};
use n3_crypto::{Error, Prf};
use n3_ike::{Proposal, Transform};
use sha2::{Digest, Sha256};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn exchange(group: Group, i: &str, r: &str, ke_i: &str, ke_r: &str, shared: &str) {
    let a = KeyPair::from_private(group, &hex(i)).unwrap();
    let b = KeyPair::from_private(group, &hex(r)).unwrap();
    assert_eq!(a.public(), hex(ke_i));
    assert_eq!(b.public(), hex(ke_r));
    assert_eq!(a.shared(b.public()).unwrap().to_vec(), hex(shared));
    assert_eq!(b.shared(a.public()).unwrap().to_vec(), hex(shared));
}

#[test]
fn rfc5903_group_19() {
    exchange(
        Group::Ecp256,
        "C88F01F5 10D9AC3F 70A292DA A2316DE5 44E9AAB8 AFE84049 C62A9C57 862D1433",
        "C6EF9C5D 78AE012A 011164AC B397CE20 88685D8F 06BF9BE0 B283AB46 476BEE53",
        "DAD0B653 94221CF9 B051E1FE CA5787D0 98DFE637 FC90B9EF 945D0C37 72581180
         5271A046 1CDB8252 D61F1C45 6FA3E59A B1F45B33 ACCF5F58 389E0577 B8990BB3",
        "D12DFB52 89C8D4F8 1208B702 70398C34 2296970A 0BCCB74C 736FC755 4494BF63
         56FBF3CA 366CC23E 8157854C 13C58D6A AC23F046 ADA30F83 53E74F33 039872AB",
        "D6840F6B 42F6EDAF D13116E0 E1256520 2FEF8E9E CE7DCE03 812464D0 4B9442DE",
    );
}

#[test]
fn rfc5903_group_20() {
    exchange(
        Group::Ecp384,
        "099F3C70 34D4A2C6 99884D73 A375A67F 7624EF7C 6B3C0F16 0647B674 14DCE655 E35B5380 41E649EE 3FAEF896 783AB194",
        "41CB0779 B4BDB85D 47846725 FBEC3C94 30FAB46C C8DC5060 855CC9BD A0AA2942 E0308312 916B8ED2 960E4BD5 5A7448FC",
        "667842D7 D180AC2C DE6F74F3 7551F557 55C7645C 20EF73E3 1634FE72 B4C55EE6 DE3AC808 ACB4BDB4 C88732AE E95F41AA
         9482ED1F C0EEB9CA FC498462 5CCFC23F 65032149 E0E144AD A0241815 35A0F38E EB9FCFF3 C2C947DA E69B4C63 4573A81C",
        "E558DBEF 53EECDE3 D3FCCFC1 AEA08A89 A987475D 12FD950D 83CFA417 32BC509D 0D1AC43A 0336DEF9 6FDA41D0 774A3571
         DCFBEC7A ACF31964 72169E83 8430367F 66EEBE3C 6E70C416 DD5F0C68 759DD1FF F83FA401 42209DFF 5EAAD96D B9E6386C",
        "11187331 C279962D 93D60424 3FD592CB 9D0A926F 422E4718 7521287E 7156C5C4 D6031355 69B9E9D0 9CF5D4A2 70F59746",
    );
}

#[test]
fn rfc8031_curve25519() {
    exchange(
        Group::X25519,
        "75 1f b4 30 86 55 b4 76 b6 78 9b 73 25 f9 ea 8c dd d1 6a 58 53 3f f6 d9 e6 00 09 46 4a 5f 9d 94",
        "0a 54 64 52 53 29 0d 60 dd ad d0 e0 30 ba cd 9e 55 01 ef dc 22 07 55 a1 e9 78 f1 b8 39 a0 56 88",
        "48 d5 dd d4 06 12 57 ba 16 6f a3 f9 bb db 74 f1 a4 e8 1c 08 93 84 fa 77 f7 90 70 9f 0d fb c7 66",
        "0b e7 c1 f5 aa d8 7d 7e 44 86 62 67 32 98 a4 43 47 8b 85 97 45 17 9e af 56 4c 79 c0 ef 6e ee 25",
        "c7 49 50 60 7a 12 32 7f 32 04 d9 4b 68 25 bf b0 68 b7 f8 31 9a 9e 37 08 ed 3d 43 ce 81 30 c9 50",
    );
}

#[test]
fn modp_2048_against_python() {
    let a = KeyPair::from_private(Group::Modp2048, &[0x11; 64]).unwrap();
    let b = KeyPair::from_private(Group::Modp2048, &[0x22; 64]).unwrap();
    let digest = |v: &[u8]| Sha256::digest(v).to_vec();
    assert_eq!(
        digest(a.public()),
        hex("1d58b3b0cfb8213c0e7eb746f6c2e50f28137f7fd62f4d19a57ea6185b408dea")
    );
    assert_eq!(
        digest(b.public()),
        hex("e0ed03a39eb82f2613658a6c29da338e0d74f2008d4e5c2d24c8be6e7e7375e0")
    );
    assert_eq!(
        digest(&a.shared(b.public()).unwrap()),
        hex("7ee1b4ec726b1cecf1abcb65358d95b7f15a1201b41f0a13e999c62f5966b8bd")
    );
}

#[test]
fn every_group_agrees_and_refuses_bad_values() {
    for id in [14, 15, 16, 19, 20, 31] {
        let group = Group::from_id(id).unwrap();
        let a = KeyPair::generate(group).unwrap();
        let b = KeyPair::generate(group).unwrap();
        assert_eq!(a.public().len(), group.public_len());
        assert_eq!(
            a.shared(b.public()).unwrap().to_vec(),
            b.shared(a.public()).unwrap().to_vec()
        );
        assert_eq!(a.shared(&[1, 2]).unwrap_err(), Error::Length);
        // zero is in no group
        assert_eq!(
            a.shared(&vec![0; group.public_len()]).unwrap_err(),
            Error::PublicValue
        );
    }
    let a = KeyPair::generate(Group::Modp2048).unwrap();
    let mut one = vec![0; 256];
    one[255] = 1;
    assert_eq!(a.shared(&one).unwrap_err(), Error::PublicValue);
    assert_eq!(a.shared(&[0xff; 256]).unwrap_err(), Error::PublicValue);
    assert_eq!(
        KeyPair::from_private(Group::Ecp256, &[0; 32]).unwrap_err(),
        Error::PrivateValue
    );
    assert_eq!(Group::from_id(2), Err(Error::Unsupported));
}

fn suite(prf: u16, key_bits: u16, integ: u16) -> Suite {
    Suite::from_proposal(&Proposal {
        number: 1,
        protocol_id: 1,
        spi: Vec::new(),
        transforms: vec![
            Transform::with_key_length(Transform::ENCR, 12, key_bits),
            Transform::new(Transform::PRF, prf),
            Transform::new(Transform::INTEG, integ),
            Transform::new(Transform::DH, 19),
        ],
    })
    .unwrap()
}

#[test]
fn ike_child_and_rekey_derivation_against_python() {
    let ni: Vec<u8> = (0..32).collect();
    let nr: Vec<u8> = (32..64).collect();
    let shared: Vec<u8> = (64..96).collect();
    let x = Exchange {
        nonce_i: &ni,
        nonce_r: &nr,
        spi_i: [1; 8],
        spi_r: [2; 8],
    };
    let keys = IkeKeys::derive(suite(5, 256, 12), &shared, &x).unwrap();
    assert_eq!(
        keys.sk_d.to_vec(),
        hex("603cc50683940d27c8764065a9112c00b1eeeca90df079be6f0986e2de6f7e33")
    );
    assert_eq!(
        keys.sk_er.to_vec(),
        hex("17ba458a4976deb29017a0aed8fe7fb24ccbabdfcc57861e5a92e1989a4ad25c")
    );
    assert_eq!(
        keys.sk_pr.to_vec(),
        hex("ffcd56911aa58ac98a36f6ad10233b6c5ba1da9cd5ff6f4d2a9f43cd5cb71769")
    );

    let child = keys
        .child(
            (Encryption::AesGcm(32, 16), Integrity::None),
            None,
            &ni,
            &nr,
        )
        .unwrap();
    assert_eq!(
        child.initiator_to_responder.encryption.to_vec(),
        hex("6f310ec30abf646d9dcd508b21541c6c4d7863e19fd3bbf9926b90cec2524d040f721337")
    );
    assert_eq!(
        child.responder_to_initiator.encryption.to_vec(),
        hex("b7dbca0cc2f1adf77f3c84df5212c39605d97032359c5f5e7717fcae7fbdcb6f3937f092")
    );
    assert!(child.initiator_to_responder.integrity.is_empty());

    let new = keys.rekey(suite(6, 256, 13), &shared, &x).unwrap();
    assert_eq!(
        new.sk_d.to_vec(),
        hex(
            "440a258f4463c88cb57cfec79f29a702ff029f82d29aeae1c2fa3b6a997f73c6aeb5f3429c8a50776bb6cea5150aa322"
        )
    );
}

#[test]
fn limits_and_suites() {
    assert_eq!(
        prf_plus(Prf::HmacSha1, b"k", b"s", 255 * 20).unwrap().len(),
        5100
    );
    assert_eq!(
        prf_plus(Prf::HmacSha1, b"k", b"s", 255 * 20 + 1).unwrap_err(),
        Error::TooLong
    );
    let gcm = Proposal {
        number: 1,
        protocol_id: 1,
        spi: Vec::new(),
        transforms: vec![
            Transform::with_key_length(Transform::ENCR, 20, 128),
            Transform::new(Transform::PRF, 5),
        ],
    };
    let s = Suite::from_proposal(&gcm).unwrap();
    assert_eq!(s.encryption, Encryption::AesGcm(16, 16));
    assert_eq!(s.encryption.key_len(), 20);
    let mut bad = gcm.clone();
    bad.transforms.push(Transform::new(Transform::INTEG, 12));
    assert_eq!(Suite::from_proposal(&bad), Err(Error::Unsupported));
    bad = gcm;
    bad.transforms[0] = Transform::with_key_length(Transform::ENCR, 12, 128);
    assert_eq!(Suite::from_proposal(&bad), Err(Error::Missing));
}
