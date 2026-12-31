//! `onwai-n3gpp`: decode IKE messages and captures of non-3GPP access.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use n3_tool::keys::Keys;
use n3_tool::session::Session;
use n3_tool::{capture, parse_hex, sample};
use onwai_n3gpp::n3_esp::udp::NON_ESP_MARKER;
use onwai_n3gpp::rules::Access;

const USAGE: &str = "usage:
  onwai-n3gpp decode <hex> [--access untrusted|trusted|epc] [--keys <file>]
  onwai-n3gpp pcap <file> [--access untrusted|trusted|epc] [--keys <file>]
  onwai-n3gpp sample <out.pcap> <out.keys>";

fn run(args: &[String]) -> Result<Vec<String>, String> {
    let mut access = Access::Untrusted5g;
    let mut keys = Keys::default();
    let mut positional = Vec::new();
    let mut args = args.iter();
    while let Some(a) = args.next() {
        match a.as_str() {
            "--access" => {
                access = match args.next().map(String::as_str) {
                    Some("untrusted") => Access::Untrusted5g,
                    Some("trusted") => Access::Trusted5g,
                    Some("epc") => Access::Epc,
                    _ => return Err(USAGE.into()),
                }
            }
            "--keys" => {
                let file = args.next().ok_or(USAGE)?;
                let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
                keys = Keys::parse(&text)?;
            }
            _ => positional.push(a.as_str()),
        }
    }
    let mut session = Session::new(access, keys);
    let mut out = Vec::new();
    match positional[..] {
        ["decode", ref hex @ ..] if !hex.is_empty() => {
            let bytes = parse_hex(&hex.concat())?;
            let message = bytes.strip_prefix(&NON_ESP_MARKER).unwrap_or(&bytes);
            session.ike(message, &mut out);
        }
        ["pcap", file] => {
            let data = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            for (number, packet) in capture::ip_packets(&data)? {
                let mut lines = Vec::new();
                session.packet(packet, &mut lines);
                if let Some(first) = lines.first_mut() {
                    *first = format!("{number}: {first}");
                }
                out.append(&mut lines);
            }
        }
        ["sample", pcap, key_file] => {
            let s = sample::exchange()?;
            std::fs::write(pcap, s.pcap()).map_err(|e| format!("{pcap}: {e}"))?;
            std::fs::write(key_file, &s.keys).map_err(|e| format!("{key_file}: {e}"))?;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(out)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
