//! What arrives unprotected: IKE messages, EAP packets, the user plane formats. Nothing may panic, and a message that
//! decodes must be written so that it decodes to the same again.
#![no_main]

use libfuzzer_sys::fuzz_target;
use n3_tool::print;
use onwai_n3gpp::n3_data::{envelope, gre, ip};
use onwai_n3gpp::n3_eap::{eap5g, limited};
use onwai_n3gpp::n3_ike::Message;
use onwai_n3gpp::rules::Access;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Message::decode(data) {
        let again = m.encode().expect("a decoded message is written");
        assert_eq!(Message::decode(&again).expect("and read again"), m);
        for access in [Access::Untrusted5g, Access::Trusted5g, Access::Epc] {
            print::payloads(access, &m.header, &m.payloads, &mut Vec::new());
        }
    }
    let _ = eap5g::Packet::decode(data);
    let _ = limited::Packet::decode(data);
    let _ = gre::Packet::decode(data);
    let _ = ip::Datagram::decode(data);
    let _ = envelope::Stream::default().push(data);
});
