use n3_tool::keys::Keys;
use n3_tool::session::Session;
use n3_tool::{capture, parse_hex, sample};
use onwai_n3gpp::rules::Access;

fn read(pcap: &[u8], keys: Keys) -> Vec<String> {
    let mut session = Session::new(Access::Untrusted5g, keys);
    let mut out = Vec::new();
    for (_, packet) in capture::ip_packets(pcap).unwrap() {
        session.packet(packet, &mut out);
    }
    out
}

#[test]
fn the_sample_exchange_opens_completely() {
    let s = sample::exchange().unwrap();
    let out = read(&s.pcap(), Keys::parse(&s.keys).unwrap());
    let text = out.join("\n");
    for expected in [
        "IKE_SA_INIT request",
        "IDi type 11 5c5c5c5c5c5c5c5c",
        "EAP-5G id=1 Start",
        "EAP-Response/5G-NAS id=1 an=[] nas=7e004179000d0100f110f0ff00001032547698 (5GS REGISTRATION REQUEST)",
        "protected, type 2, SN 1: ciphered",
        "fragment 2 of 2",
        "Notify NasTcpPort(20000)",
        "TCP 40000 > 20000",
        "NAS 7e0200000000017e005e",
        "NAS 7e0200000000017e0042",
        "GRE qfi=9 (9 octets)",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    // nothing fails to open, and the receive rules are content
    assert!(
        !text.contains("not opened") && !text.contains("no key"),
        "{text}"
    );
    assert!(!out.iter().any(|l| l.starts_with("  !")), "{text}");
}

#[test]
fn without_keys_only_the_outside_shows() {
    let s = sample::exchange().unwrap();
    let text = read(&s.pcap(), Keys::default()).join("\n");
    assert!(
        text.contains("Encrypted (") && text.contains("no key"),
        "{text}"
    );
    assert!(!text.contains("NAS "), "{text}");
}

#[test]
fn damaged_files_and_key_files() {
    let s = sample::exchange().unwrap();
    let pcap = s.pcap();
    for n in (0..pcap.len()).step_by(7) {
        let _ = capture::ip_packets(&pcap[..n]).map(|p| {
            let mut session = Session::new(Access::Epc, Keys::default());
            for (_, packet) in p {
                session.packet(packet, &mut Vec::new());
            }
        });
    }
    assert!(capture::ip_packets(b"text").is_err());
    let error = Keys::parse("# comment\nesp 1 aes-cbc 00112233 none -").unwrap_err();
    assert!(error.starts_with("key file line 2"), "{error}");
    assert!(!error.contains("00112233"));
    assert!(parse_hex("abc").is_err() && parse_hex("+1").is_err());
}
