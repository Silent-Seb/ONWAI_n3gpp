//! Follows the packets of a capture: IKE messages and ESP packets, opened with the keys that were given, and inside the
//! tunnels the NAS messages over TCP and the user data in GRE.

use std::collections::HashMap;
use std::net::IpAddr;

use onwai_n3gpp::n3_crypto::protect::{Content, Reassembly};
use onwai_n3gpp::n3_data::{envelope, gre, ip};
use onwai_n3gpp::nas;

use crate::print::nas_message;
use onwai_n3gpp::n3_esp::{self, Inbound, udp};
use onwai_n3gpp::n3_ike::{Body, Message};
use onwai_n3gpp::rules::Access;

use crate::keys::{IkeSa, Keys};
use crate::print;

const UDP: u8 = 17;
const TCP: u8 = 6;
const ESP: u8 = 50;

/// One direction of a TCP connection.
#[derive(Debug, Default)]
struct Flow {
    next: Option<u32>,
    stream: envelope::Stream,
}

/// The state of a capture being read.
#[derive(Debug)]
pub struct Session {
    access: Access,
    ike: Vec<IkeSa>,
    esp: HashMap<u32, Inbound>,
    fragments: HashMap<([u8; 8], bool), Reassembly>,
    flows: HashMap<(IpAddr, IpAddr, u16, u16), Flow>,
}

impl Session {
    pub fn new(access: Access, keys: Keys) -> Self {
        Self {
            access,
            ike: keys.ike,
            esp: keys
                .esp
                .into_iter()
                .map(|k| {
                    (
                        k.spi,
                        Inbound::new(k.spi, k.cipher, k.extended, n3_esp::MAX_WINDOW),
                    )
                })
                .collect(),
            fragments: HashMap::new(),
            flows: HashMap::new(),
        }
    }

    /// One IP packet of the capture; the lines it gives are appended to `out`. Other traffic gives none.
    pub fn packet(&mut self, data: &[u8], out: &mut Vec<String>) {
        let Ok(d) = ip::Datagram::decode_captured(data) else {
            return;
        };
        if d.fragment {
            out.push("IP fragment, not reassembled".into());
            return;
        }
        match d.protocol {
            ESP => self.esp(d.payload, out),
            UDP => {
                let [a, b, c, e, _, _, _, _, rest @ ..] = d.payload else {
                    return;
                };
                let ports = [u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *e])];
                if ports.contains(&4500) {
                    match udp::classify(rest) {
                        Some(udp::Datagram::Ike(m)) => self.ike(m, out),
                        Some(udp::Datagram::Esp(p)) => self.esp(p, out),
                        Some(udp::Datagram::Keepalive) => out.push("NAT keepalive".into()),
                        None => {}
                    }
                } else if ports.contains(&500) {
                    self.ike(rest, out);
                }
            }
            _ => {}
        }
    }

    /// One IKE message, without a non-ESP marker.
    pub fn ike(&mut self, bytes: &[u8], out: &mut Vec<String>) {
        let message = match Message::decode(bytes) {
            Ok(m) => m,
            Err(e) => {
                out.push(format!("IKE message not decoded: {e}"));
                return;
            }
        };
        let h = message.header;
        out.push(print::header(&h));
        let encrypted = message.payloads.iter().any(|p| {
            matches!(
                p.body,
                Body::Encrypted { .. } | Body::EncryptedFragment { .. }
            )
        });
        let sa = self
            .ike
            .iter()
            .find(|k| k.spi_i == h.initiator_spi && k.spi_r == h.responder_spi);
        let (true, Some(sa)) = (encrypted, sa) else {
            print::payloads(self.access, &h, &message.payloads, out);
            return;
        };
        let protection = if h.is_from_initiator() {
            &sa.from_initiator
        } else {
            &sa.from_responder
        };
        match protection.open(bytes) {
            Err(e) => out.push(format!("  not opened: {e}")),
            Ok(opened) => match opened.content {
                Content::Payloads(inner) => print::payloads(self.access, &h, &inner, out),
                Content::Fragment(f) => {
                    out.push(format!("  fragment {} of {}", f.number, f.total));
                    let key = (h.initiator_spi, h.is_from_initiator());
                    match self.fragments.entry(key).or_default().push(h, f) {
                        Ok(Some(inner)) => print::payloads(self.access, &h, &inner, out),
                        Ok(None) => {}
                        Err(e) => out.push(format!("  not reassembled: {e}")),
                    }
                }
            },
        }
    }

    fn esp(&mut self, packet: &[u8], out: &mut Vec<String>) {
        let Ok(spi) = n3_esp::spi(packet) else {
            return;
        };
        let Some(sa) = self.esp.get_mut(&spi) else {
            out.push(format!(
                "ESP spi={spi:08x} ({} octets), no key",
                packet.len()
            ));
            return;
        };
        match sa.open(packet) {
            Err(e) => out.push(format!("ESP spi={spi:08x} not opened: {e}")),
            Ok(o) => {
                out.push(format!("ESP spi={spi:08x} seq={}", o.sequence));
                if matches!(o.next_header, n3_esp::NEXT_IPV4 | n3_esp::NEXT_IPV6) {
                    self.inner(&o.payload, out);
                } else {
                    out.push(format!(
                        "  next header {} ({} octets)",
                        o.next_header,
                        o.payload.len()
                    ));
                }
            }
        }
    }

    /// The datagram inside a tunnel.
    fn inner(&mut self, data: &[u8], out: &mut Vec<String>) {
        let Ok(d) = ip::Datagram::decode_captured(data) else {
            out.push("  inner datagram not decoded".into());
            return;
        };
        let route = format!("  {} > {}", d.source, d.destination);
        match d.protocol {
            gre::PROTOCOL => match gre::Packet::decode(d.payload) {
                Ok(p) => out.push(format!(
                    "{route} GRE qfi={}{} ({} octets)",
                    p.qfi,
                    if p.rqi { " rqi" } else { "" },
                    p.payload.len()
                )),
                Err(e) => out.push(format!("{route} GRE not decoded: {e}")),
            },
            TCP => self.tcp(d.source, d.destination, d.payload, &route, out),
            other => out.push(format!(
                "{route} protocol {other} ({} octets)",
                d.payload.len()
            )),
        }
    }

    /// Every TCP connection inside a signalling tunnel carries NAS envelopes. Segments are taken in order; after a gap the
    /// stream starts again with the segment that follows it.
    fn tcp(
        &mut self,
        from: IpAddr,
        to: IpAddr,
        segment: &[u8],
        route: &str,
        out: &mut Vec<String>,
    ) {
        if segment.len() < 20 {
            return;
        }
        let be16 = |at: usize| u16::from_be_bytes([segment[at], segment[at + 1]]);
        let sequence = u32::from_be_bytes([segment[4], segment[5], segment[6], segment[7]]);
        let header = usize::from(segment[12] >> 4) * 4;
        let Some(data) = segment.get(header..).filter(|d| !d.is_empty()) else {
            return;
        };
        let (source, destination) = (be16(0), be16(2));
        out.push(format!(
            "{route} TCP {source} > {destination} ({} octets)",
            data.len()
        ));
        let flow = self
            .flows
            .entry((from, to, source, destination))
            .or_default();
        match flow.next {
            Some(next) if sequence != next => {
                // behind what was seen: a retransmission
                if next.wrapping_sub(sequence) < 1 << 31 {
                    return;
                }
                out.push("  segments missing".into());
                flow.stream = envelope::Stream::default();
            }
            _ => {}
        }
        flow.next = Some(sequence.wrapping_add(data.len() as u32));
        for nas in flow.stream.push(data) {
            // which end is the gateway is not known here: read it as from the UE, else as from the network
            let direction = match nas::decode(&nas, nas::Direction::Uplink) {
                Ok(_) => nas::Direction::Uplink,
                Err(_) => nas::Direction::Downlink,
            };
            out.push(format!("  NAS {}", nas_message(&nas, direction)));
        }
    }
}
