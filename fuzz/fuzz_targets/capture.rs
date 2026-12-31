//! The command's reader of captures, with the keys of the sample so that the content is reached, and of key files.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use n3_tool::keys::Keys;
use n3_tool::session::Session;
use n3_tool::{capture, sample};
use onwai_n3gpp::rules::Access;

static KEYS: LazyLock<String> =
    LazyLock::new(|| sample::exchange().expect("the sample builds").keys);

fuzz_target!(|data: &[u8]| {
    let _ = Keys::parse(&String::from_utf8_lossy(data));
    let keys = Keys::parse(&KEYS).expect("the sample keys read");
    let mut session = Session::new(Access::Untrusted5g, keys);
    if let Ok(packets) = capture::ip_packets(data) {
        for (_, packet) in packets {
            session.packet(packet, &mut Vec::new());
        }
    }
    session.packet(data, &mut Vec::new());
});
