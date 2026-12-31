//! Vectors written from the figures of TS 24.502 9.3.3 and 9.4 and of RFC 791 / RFC 8200.

use std::net::IpAddr;

use n3_data::Error;
use n3_data::envelope::{Stream, frame};
use n3_data::gre::{self, Packet};
use n3_data::ip::Datagram;
use proptest::prelude::*;

#[test]
fn nas_envelope_over_any_segmentation() {
    assert_eq!(frame(&[0x7e, 0x00, 0x41]).unwrap(), [0, 3, 0x7e, 0, 0x41]);
    assert_eq!(frame(&vec![0; 65536]).unwrap_err(), Error::TooLong);
    let stream = [0, 3, 0x7e, 0, 0x41, 0, 0, 0, 1, 9, 0, 2, 5];
    for size in 1..=stream.len() {
        let mut s = Stream::default();
        let messages: Vec<_> = stream.chunks(size).flat_map(|c| s.push(c)).collect();
        assert_eq!(messages, [vec![0x7e, 0, 0x41], vec![], vec![9]]);
        assert_eq!(s.pending(), 3);
    }
}

#[test]
fn gre_with_qfi_and_rqi() {
    let p = Packet {
        qfi: 9,
        rqi: true,
        payload: b"user",
    };
    let wire = p.encode().unwrap();
    assert_eq!(wire, [0x20, 0, 0, 0, 9, 0, 0, 0x80, b'u', b's', b'e', b'r']);
    assert_eq!(Packet::decode(&wire).unwrap(), p);
    // checksum and sequence number of another sender, a protocol type and spare bits set
    let other = [
        0xb0, 0, 0x08, 0, 1, 2, 3, 4, 0xc9, 1, 1, 1, 0, 0, 0, 7, b'x',
    ];
    let q = Packet::decode(&other).unwrap();
    assert_eq!((q.qfi, q.rqi, q.payload), (9, false, &b"x"[..]));
    assert_eq!(Packet::decode(&[0, 0, 0, 0]).unwrap_err(), Error::Invalid);
    assert_eq!(
        Packet::decode(&[0x20, 1, 0, 0]).unwrap_err(),
        Error::Invalid
    );
    assert_eq!(
        Packet::decode(&[0x20, 0, 0, 0, 1]).unwrap_err(),
        Error::Length
    );
    let big = Packet {
        qfi: 64,
        rqi: false,
        payload: &[],
    };
    assert_eq!(big.encode().unwrap_err(), Error::Invalid);
}

fn address(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn inner_ipv4_and_ipv6() {
    let d = Datagram {
        source: address("10.0.0.1"),
        destination: address("10.0.0.2"),
        protocol: gre::PROTOCOL,
        dscp: 46,
        fragment: false,
        payload: b"abcd",
    };
    let wire = d.encode().unwrap();
    assert_eq!(
        wire,
        [
            0x45, 0xb8, 0, 24, 0, 0, 0, 0, 64, 47, 0x65, 0xfd, 10, 0, 0, 1, 10, 0, 0, 2, b'a',
            b'b', b'c', b'd'
        ]
    );
    assert_eq!(Datagram::decode(&wire).unwrap(), d);
    let mut bad = wire.clone();
    bad[10] ^= 1;
    assert_eq!(Datagram::decode(&bad).unwrap_err(), Error::Invalid);

    let d6 = Datagram {
        source: address("fd00::1"),
        destination: address("fd00::2"),
        ..d
    };
    let wire = d6.encode().unwrap();
    assert_eq!(wire[..8], [0x6b, 0x80, 0, 0, 0, 4, 47, 64]);
    assert_eq!(wire.len(), 44);
    assert_eq!(Datagram::decode(&wire).unwrap(), d6);
    let mixed = Datagram {
        destination: address("10.0.0.2"),
        ..d6
    };
    assert_eq!(mixed.encode().unwrap_err(), Error::Invalid);
}

proptest! {
    #[test]
    fn decoders_never_panic(data in proptest::collection::vec(any::<u8>(), 0..80)) {
        let _ = Datagram::decode(&data);
        let _ = Packet::decode(&data);
        let _ = Stream::default().push(&data);
    }
}
