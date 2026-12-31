//! The expected packets were built with Python's `cryptography` and `hmac` from the layouts of RFC 4303 and RFC 4106.

use n3_crypto::Zeroizing;
use n3_crypto::cipher::Cipher;
use n3_crypto::keys::DirectionKeys;
use n3_crypto::suite::{Encryption, Integrity};
use n3_esp::udp::{Datagram, classify, ike};
use n3_esp::{Error, Inbound, NEXT_GRE, Outbound};

const SPI: u32 = 0x0102_0304;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[derive(Clone, Copy)]
enum Kind {
    Cbc,
    Gcm,
    Null,
}

fn cipher(kind: Kind) -> Cipher {
    let (algorithms, encryption, integrity): (_, Vec<u8>, Vec<u8>) = match kind {
        Kind::Cbc => (
            (Encryption::AesCbc(16), Integrity::HmacSha256_128),
            vec![0x33; 16],
            vec![0x44; 32],
        ),
        Kind::Gcm => (
            (Encryption::AesGcm(16, 16), Integrity::None),
            [[0x55; 16].as_slice(), &[9, 8, 7, 6]].concat(),
            Vec::new(),
        ),
        Kind::Null => (
            (Encryption::Null, Integrity::HmacSha1_96),
            Vec::new(),
            vec![0x66; 20],
        ),
    };
    Cipher::new(
        algorithms,
        &DirectionKeys {
            encryption: Zeroizing::new(encryption),
            integrity: Zeroizing::new(integrity),
        },
    )
    .unwrap()
}

#[test]
fn packets_match_the_expected_ones() {
    let cbc_iv: Vec<u8> = (0..16).collect();
    let gcm_iv = 1u64.to_be_bytes().to_vec();
    for (kind, extended, iv, expected) in [
        (
            Kind::Cbc,
            false,
            &cbc_iv,
            "0102030400000001000102030405060708090a0b0c0d0e0fcacf055be70706a6d44fc91831f34892a1f75d82e15fac3cc8d025cf72551f50",
        ),
        (
            Kind::Cbc,
            true,
            &cbc_iv,
            "0102030400000001000102030405060708090a0b0c0d0e0fcacf055be70706a6d44fc91831f34892a6b709bb6984d5547ffebe3889bfbd31",
        ),
        (
            Kind::Gcm,
            false,
            &gcm_iv,
            "01020304000000010000000000000001c73ace39466fe1cda992458a860449df689d557a3c877757d430c5408710abcd",
        ),
        (
            Kind::Gcm,
            true,
            &gcm_iv,
            "01020304000000010000000000000001c73ace39466fe1cda992458a860449df1216071ac91927d9cdf43230f5921364",
        ),
        (
            Kind::Null,
            false,
            &Vec::new(),
            "0102030400000001696e6e6572207061636b65740102022f77c1ca46a24472d856e4c2ae",
        ),
    ] {
        let mut out = Outbound::new(SPI, cipher(kind), extended);
        let packet = out.seal(NEXT_GRE, b"inner packet", iv).unwrap();
        assert_eq!(packet, hex(expected));
        let mut inbound = Inbound::new(SPI, cipher(kind), extended, 64);
        let opened = inbound.open(&packet).unwrap();
        assert_eq!(opened.sequence, 1);
        assert_eq!(opened.next_header, NEXT_GRE);
        assert_eq!(opened.payload, b"inner packet");
        assert_eq!(inbound.open(&packet), Err(Error::Replay));
    }
}

#[test]
fn every_length_round_trips_and_changed_bits_are_refused() {
    for kind in [Kind::Cbc, Kind::Gcm, Kind::Null] {
        let mut out = Outbound::new(SPI, cipher(kind), false);
        let mut inbound = Inbound::new(SPI, cipher(kind), false, 64);
        for n in 0..40 {
            let payload = vec![n; usize::from(n)];
            let packet = out.seal_counted(4, &payload).unwrap();
            assert_eq!(packet.len() % 4, 0);
            assert_eq!(inbound.open(&packet).unwrap().payload, payload);
        }
        let packet = out.seal_counted(4, b"x").unwrap();
        for i in 0..packet.len() * 8 {
            let mut bad = packet.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert!(inbound.open(&bad).is_err(), "bit {i}");
        }
        for n in 0..packet.len() {
            assert!(inbound.open(&packet[..n]).is_err());
        }
        // none of that moved the window
        assert_eq!(inbound.open(&packet).unwrap().sequence, 41);
    }
}

#[test]
fn window_accepts_late_packets_once() {
    let mut out = Outbound::new(SPI, cipher(Kind::Gcm), false);
    let packets: Vec<_> = (0..300)
        .map(|_| out.seal_counted(4, b"p").unwrap())
        .collect();
    let mut inbound = Inbound::new(SPI, cipher(Kind::Gcm), false, 64);
    let open = |i: &mut Inbound, n: usize| i.open(&packets[n - 1]).map(|o| o.sequence);
    assert_eq!(open(&mut inbound, 100), Ok(100));
    assert_eq!(open(&mut inbound, 37), Ok(37));
    assert_eq!(open(&mut inbound, 36), Err(Error::Replay));
    assert_eq!(open(&mut inbound, 37), Err(Error::Replay));
    assert_eq!(open(&mut inbound, 101), Ok(101));
    assert_eq!(open(&mut inbound, 100), Err(Error::Replay));
    // a jump of more than the window forgets everything left of it
    assert_eq!(open(&mut inbound, 300), Ok(300));
    assert_eq!(open(&mut inbound, 237), Ok(237));
    assert_eq!(open(&mut inbound, 236), Err(Error::Replay));
    assert_eq!(open(&mut inbound, 299), Ok(299));
    assert_eq!(inbound.highest(), 300);
}

#[test]
fn keys_and_sa_must_fit() {
    let short = DirectionKeys {
        encryption: Zeroizing::new(vec![0; 16]),
        integrity: Zeroizing::new(Vec::new()),
    };
    assert!(Cipher::new((Encryption::AesCbc(16), Integrity::None), &short).is_err());
    assert!(Cipher::new((Encryption::AesGcm(16, 16), Integrity::None), &short).is_err());
    let packet = Outbound::new(9, cipher(Kind::Null), false)
        .seal_counted(4, b"p")
        .unwrap();
    let mut other = Inbound::new(SPI, cipher(Kind::Null), false, 64);
    assert_eq!(other.open(&packet), Err(Error::Spi));
}

#[test]
fn port_4500() {
    assert_eq!(classify(&[0xFF]), Some(Datagram::Keepalive));
    assert_eq!(classify(&ike(b"message")), Some(Datagram::Ike(b"message")));
    assert_eq!(
        classify(&[0, 0, 0, 1, 2]),
        Some(Datagram::Esp(&[0, 0, 0, 1, 2]))
    );
    assert_eq!(classify(&[0, 0, 0]), None);
}
