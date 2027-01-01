//! Messages as text.

use onwai_n3gpp::n3_3gpp::{Notification, error_name};
use onwai_n3gpp::n3_eap::eap5g;
use onwai_n3gpp::n3_eap::sec_eps::eap::Eap;
use onwai_n3gpp::n3_ike::{Body, Header, Identification, Notify, Payload, exchange, notify};
use onwai_n3gpp::nas;
use onwai_n3gpp::rules::{Access, check};

use crate::hex;

fn exchange_name(kind: u8) -> String {
    match kind {
        exchange::IKE_SA_INIT => "IKE_SA_INIT".into(),
        exchange::IKE_AUTH => "IKE_AUTH".into(),
        exchange::CREATE_CHILD_SA => "CREATE_CHILD_SA".into(),
        exchange::INFORMATIONAL => "INFORMATIONAL".into(),
        other => format!("exchange {other}"),
    }
}

/// One line for the header.
pub fn header(h: &Header) -> String {
    format!(
        "{} {} id={} spi_i={} spi_r={} from {}",
        exchange_name(h.exchange_type),
        if h.is_response() {
            "response"
        } else {
            "request"
        },
        h.message_id,
        hex(&h.initiator_spi),
        hex(&h.responder_spi),
        if h.is_from_initiator() {
            "initiator"
        } else {
            "responder"
        },
    )
}

/// The decoded NAS-coded value of something that has one, to follow its octets.
fn read(value: Option<Result<nas::Value, nas::ValueError>>) -> String {
    match value {
        Some(Ok(v)) => format!(" = {v:?}"),
        Some(Err(e)) => format!(" (value not decoded: {e})"),
        None => String::new(),
    }
}

/// A NAS message: its octets and what they are.
pub(crate) fn nas_message(octets: &[u8], direction: nas::Direction) -> String {
    format!("{} ({})", hex(octets), nas::summary(octets, direction))
}

fn notification(n: &Notify) -> String {
    if let Some(decoded) = Notification::decode(n) {
        return match decoded {
            Ok(Notification::Fivegs(f)) => {
                format!("Notify {f:?}{}", read(nas::fivegs_notify(&f)))
            }
            Ok(Notification::Epc(e)) => format!("Notify {e:?}{}", read(nas::epc_notify(&e))),
            // Notification grows with the specifications
            Ok(other) => format!("Notify {other:?}"),
            Err(e) => format!(
                "Notify {} not decoded ({e}): {}",
                n.message_type,
                hex(&n.data)
            ),
        };
    }
    let name = notify::name(n.message_type).or_else(|| error_name(n.message_type));
    let mut s = format!(
        "Notify {}",
        name.map_or_else(|| n.message_type.to_string(), str::to_string)
    );
    if !n.spi.is_empty() {
        s += &format!(" spi={}", hex(&n.spi));
    }
    if !n.data.is_empty() {
        s += &format!(" data={}", hex(&n.data));
    }
    s
}

fn eap(data: &[u8]) -> String {
    if let Ok(p) = eap5g::Packet::decode(data) {
        return match p.message {
            eap5g::Message::NasRequest { nas_pdu, .. } => {
                format!(
                    "EAP-Request/5G-NAS id={} nas={}",
                    p.identifier,
                    nas_message(&nas_pdu, nas::Direction::Downlink)
                )
            }
            eap5g::Message::NasResponse {
                an_parameters,
                extended,
                nas_pdu,
                ..
            } => {
                let values: String = an_parameters
                    .iter()
                    .filter_map(nas::an_parameter)
                    .chain(
                        extended
                            .iter()
                            .flatten()
                            .filter_map(nas::extended_an_parameter),
                    )
                    .map(|v| read(Some(v)))
                    .collect();
                format!(
                    "EAP-Response/5G-NAS id={} an={an_parameters:?}{values} nas={}",
                    p.identifier,
                    nas_message(&nas_pdu, nas::Direction::Uplink)
                )
            }
            other => format!("EAP-5G id={} {other:?}", p.identifier),
        };
    }
    match Eap::parse(data) {
        Ok(p) => format!("EAP {p:?}"),
        Err(e) => format!("EAP not decoded ({e}): {}", hex(data)),
    }
}

/// One line for a payload.
pub fn payload(p: &Payload) -> String {
    match &p.body {
        Body::SecurityAssociation(proposals) => {
            let list: Vec<String> = proposals
                .iter()
                .map(|p| {
                    let transforms: Vec<String> = p
                        .transforms
                        .iter()
                        .map(|t| {
                            let bits = t.key_length().map_or(String::new(), |b| format!("/{b}"));
                            format!("{}:{}{bits}", t.transform_type, t.id)
                        })
                        .collect();
                    format!(
                        "#{} protocol {} spi={} [{}]",
                        p.number,
                        p.protocol_id,
                        hex(&p.spi),
                        transforms.join(" ")
                    )
                })
                .collect();
            format!("SA {}", list.join("; "))
        }
        Body::KeyExchange(k) => format!("KE group {} ({} octets)", k.group, k.data.len()),
        Body::IdInitiator(i) => format!("IDi type {} {}", i.id_type, identity(i)),
        Body::IdResponder(i) => format!("IDr type {} {}", i.id_type, identity(i)),
        Body::Certificate(c) => format!("CERT encoding {} ({} octets)", c.encoding, c.data.len()),
        Body::CertificateRequest(c) => format!("CERTREQ encoding {}", c.encoding),
        Body::Authentication(a) => format!("AUTH method {} ({} octets)", a.method, a.data.len()),
        Body::Nonce(n) => format!("Nonce ({} octets)", n.len()),
        Body::Notify(n) => notification(n),
        Body::Delete(d) => format!("Delete protocol {} ({} SPIs)", d.protocol_id, d.spis.len()),
        Body::VendorId(v) => format!("Vendor ID {}", hex(v)),
        Body::TsInitiator(s) => format!("TSi {s:?}"),
        Body::TsResponder(s) => format!("TSr {s:?}"),
        Body::Encrypted { data, .. } => format!("Encrypted ({} octets)", data.len()),
        Body::EncryptedFragment { number, total, .. } => {
            format!("Encrypted fragment {number} of {total}")
        }
        Body::Configuration(c) => {
            let attributes: Vec<String> = c
                .attributes
                .iter()
                .map(|a| format!("{}={}", a.kind, hex(&a.value)))
                .collect();
            format!("CP type {} [{}]", c.cfg_type, attributes.join(" "))
        }
        Body::Eap(data) => eap(data),
        Body::Unknown { payload_type, data } => {
            format!("payload {payload_type} ({} octets)", data.len())
        }
        // Body grows with the specifications
        other => format!("payload {}", other.payload_type()),
    }
}

/// The payloads, indented, and what the receive rules find.
pub fn payloads(access: Access, h: &Header, list: &[Payload], out: &mut Vec<String>) {
    out.extend(list.iter().map(|p| format!("  {}", payload(p))));
    // an unopened message cannot be judged
    if !list.iter().any(|p| {
        matches!(
            p.body,
            Body::Encrypted { .. } | Body::EncryptedFragment { .. }
        )
    }) {
        out.extend(
            check(access, h, list)
                .iter()
                .map(|f| format!("  ! {}: {}", f.clause, f.text)),
        );
    }
}

/// The text of an FQDN or NAI identity without control characters, otherwise the octets.
fn identity(id: &Identification) -> String {
    let text = matches!(
        id.id_type,
        Identification::FQDN | Identification::RFC822_ADDR
    );
    match std::str::from_utf8(&id.data) {
        Ok(s) if text && !s.chars().any(char::is_control) => s.to_owned(),
        _ => hex(&id.data),
    }
}
