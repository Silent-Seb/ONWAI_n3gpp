//! What a peer that has the keys can send: the input is used as the decrypted content, protected properly and then opened,
//! so that the parsing behind the integrity check is reached. Also arbitrary fragment sequences.
#![no_main]

use libfuzzer_sys::fuzz_target;
use onwai_n3gpp::n3_crypto::Zeroizing;
use onwai_n3gpp::n3_crypto::cipher::{Authenticated, Cipher};
use onwai_n3gpp::n3_crypto::keys::DirectionKeys;
use onwai_n3gpp::n3_crypto::protect::{Fragment, Reassembly};
use onwai_n3gpp::n3_crypto::suite::{Encryption, Integrity};
use onwai_n3gpp::n3_esp::Inbound;
use onwai_n3gpp::n3_ike::{Header, decode_payloads};

fn cipher() -> Cipher {
    let keys = DirectionKeys {
        encryption: Zeroizing::new(Vec::new()),
        integrity: Zeroizing::new(vec![1; 20]),
    };
    Cipher::new((Encryption::Null, Integrity::HmacSha1_96), &keys).expect("the lengths fit")
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let _ = decode_payloads(first, rest);

    // ESP with NULL encryption: the input is padding, Pad Length, Next Header and all
    let mut packet = vec![0, 0, 0, 1, 0, 0, 0, 1];
    let mut body = rest.to_vec();
    let covered = Authenticated::all(&packet);
    let icv = cipher()
        .seal(covered, &[], &mut body)
        .expect("NULL takes any length");
    packet.extend_from_slice(&body);
    packet.extend_from_slice(&icv);
    let _ = Inbound::new(1, cipher(), false, 64).open(&packet);

    let header = Header {
        initiator_spi: [1; 8],
        responder_spi: [2; 8],
        minor_version: 0,
        exchange_type: 35,
        flags: 8,
        message_id: 1,
    };
    let mut reassembly = Reassembly::default();
    for part in rest.chunks(5) {
        let [number, total, data @ ..] = part else {
            break;
        };
        let _ = reassembly.push(
            header,
            Fragment {
                number: u16::from(*number),
                total: u16::from(*total % 8),
                first_payload: first,
                data: Zeroizing::new(data.to_vec()),
            },
        );
    }
});
