//! The values non-3GPP access takes from the NAS specifications, decoded with ONWAI_NAS.
//!
//! The codec crates keep these as octets, so that a payload re-encodes exactly as received. The functions here read them: each
//! returns `None` for a payload or parameter that holds no NAS-coded value, and an error if it holds one that does not decode.
//! NAS messages (EAP-5G and the envelope over TCP) are decoded by [`decode`]; nothing is verified or deciphered.

use n3_3gpp::{EpcNotify, FivegsNotify};
use n3_eap::eap5g::{AnParameter, ExtendedAnParameter};
use nas_atsss::pco::AtsssRequest;
pub use onwai_nas::{self, Direction, Error, Generation, Pdu, decode};
use onwai_nas::{
    IeValue,
    nas_5gs_ie::{FivegsMobileIdentity, Nid, slicing},
    nas_common::{GprsTimer3, PlmnId, Tft},
    nas_eps_ie::{ApnAmbr, EpsQos, ExtendedApnAmbr, ExtendedQos},
};

/// Why a NAS-coded value could not be read.
pub use nas_wire::Error as ValueError;

/// A decoded value of a NAS information element.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// A GPRS timer 3 (back-off timers).
    Timer(GprsTimer3),
    EpsQos(EpsQos),
    ExtendedEpsQos(ExtendedQos),
    Tft(Tft),
    ApnAmbr(ApnAmbr),
    ExtendedApnAmbr(ExtendedApnAmbr),
    PduSessionId(u8),
    SNssai(slicing::SNssai),
    Plmn(PlmnId),
    AtsssRequest(AtsssRequest),
    Nssai(slicing::Nssai),
    MobileIdentity(FivegsMobileIdentity),
    Nid(Nid),
}

fn value<T: IeValue>(octets: &[u8], wrap: fn(T) -> Value) -> Result<Value, ValueError> {
    T::decode(octets).map(wrap)
}

/// The NAS-coded value of a TS 24.502 status notification.
pub fn fivegs_notify(n: &FivegsNotify) -> Option<Result<Value, ValueError>> {
    match n {
        FivegsNotify::BackoffTimer(t) => Some(value(&[*t], Value::Timer)),
        _ => None,
    }
}

/// The NAS-coded value of a TS 24.302 status notification. NBIFOM and the ATSSS response have no codec and give `None`.
pub fn epc_notify(n: &EpcNotify) -> Option<Result<Value, ValueError>> {
    Some(match n {
        EpcNotify::BackoffTimer(v) => value(v, Value::Timer),
        EpcNotify::EpsQos(v) => value(v, Value::EpsQos),
        EpcNotify::ExtendedEpsQos(v) => value(v, Value::ExtendedEpsQos),
        EpcNotify::Tft(v) => value(v, Value::Tft),
        EpcNotify::ApnAmbr(v) => value(v, Value::ApnAmbr),
        EpcNotify::ExtendedApnAmbr(v) => value(v, Value::ExtendedApnAmbr),
        // TS 24.302 8.2.9.15: one octet, the PDU session ID
        EpcNotify::N1ModeCapability(v) => match v.as_slice() {
            &[id] => Ok(Value::PduSessionId(id)),
            _ => Err(ValueError::Length {
                what: "PDU session ID",
                length: v.len(),
            }),
        },
        EpcNotify::N1ModeInformation(v) => value(v, Value::SNssai),
        EpcNotify::N1ModeSNssaiPlmnId(v) => value(v, Value::Plmn),
        EpcNotify::AtsssRequest(v) => value(v, Value::AtsssRequest),
        _ => return None,
    })
}

/// The NAS-coded value of an AN-parameter of EAP-5G (TS 24.502 9.3.2.2.2).
pub fn an_parameter(p: &AnParameter) -> Option<Result<Value, ValueError>> {
    match p {
        AnParameter::RequestedNssai(v) => Some(value(v, Value::Nssai)),
        AnParameter::UeIdentity(v) => Some(value(v, Value::MobileIdentity)),
        AnParameter::SelectedNid(v) => Some(value(v, Value::Nid)),
        _ => None,
    }
}

/// The NAS-coded value of an extended AN-parameter: type 6, the UE identity.
pub fn extended_an_parameter(p: &ExtendedAnParameter) -> Option<Result<Value, ValueError>> {
    (p.kind == 6).then(|| value(&p.value, Value::MobileIdentity))
}

/// One line about a NAS message: its name, or for a protected one what can be read without the keys.
pub fn summary(message: &[u8], direction: Direction) -> String {
    match decode(message, direction) {
        Ok(Pdu::FiveGs(d)) => format!("5GS {}", d.message.body.name()),
        Ok(Pdu::Eps(d)) => format!("EPS {}", d.message.body.name()),
        Ok(Pdu::EpsServiceRequest(_)) => "EPS service request".into(),
        Ok(Pdu::Protected(p)) => {
            let inner = match p.unverified_plain(direction) {
                Some(Ok(Pdu::FiveGs(d))) => format!("unverified {}", d.message.body.name()),
                Some(Ok(Pdu::Eps(d))) => format!("unverified {}", d.message.body.name()),
                Some(_) => "not decoded".into(),
                None => "ciphered".into(),
            };
            format!(
                "{} protected, type {}, SN {}: {inner}",
                match p.generation {
                    Generation::FiveGs => "5GS",
                    Generation::Eps => "EPS",
                },
                p.security_header_type,
                p.sequence_number
            )
        }
        Err(e) => format!("not decoded: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epc_values_are_read_from_their_octets() {
        // TS 24.302 8.2.9.15, 8.2.9.17 (PLMN 001/01)
        let id = epc_notify(&EpcNotify::N1ModeCapability(vec![5]));
        assert_eq!(id, Some(Ok(Value::PduSessionId(5))));
        assert!(matches!(
            epc_notify(&EpcNotify::N1ModeCapability(vec![])),
            Some(Err(_))
        ));
        let plmn = epc_notify(&EpcNotify::N1ModeSNssaiPlmnId(vec![0x00, 0xF1, 0x10]));
        assert!(matches!(plmn, Some(Ok(Value::Plmn(_)))));
        // TS 24.501 9.11.2.8: SST 1 alone
        let slice = epc_notify(&EpcNotify::N1ModeInformation(vec![1]));
        assert!(matches!(slice, Some(Ok(Value::SNssai(_)))));
        assert_eq!(epc_notify(&EpcNotify::EmergencySupport), None);
    }

    #[test]
    fn five_gs_timer_and_messages() {
        let timer = fivegs_notify(&FivegsNotify::BackoffTimer(0x21));
        assert!(matches!(timer, Some(Ok(Value::Timer(_)))));
        assert_eq!(
            summary(&[0x7E, 0x02, 0, 0, 0, 0, 7, 0x99], Direction::Uplink),
            "5GS protected, type 2, SN 7: ciphered"
        );
        assert!(summary(&[0x7E], Direction::Uplink).starts_with("not decoded"));
    }
}
