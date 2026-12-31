//! The EAP-AKA and EAP-AKA' attributes of TS 24.302 clause 8.2, over the attribute type of `sec-eps`.
//!
//! All of them are skippable. The access network identity travels in AT_KDF_INPUT, which `sec-eps` already handles.

use sec_eps::eap::Attribute;

use crate::Error;

const IPMS_IND: u8 = 137;
const IPMS_RES: u8 = 138;
const TRUST_IND: u8 = 139;
const SHORT_NAME_FOR_NETWORK: u8 = 140;
const FULL_NAME_FOR_NETWORK: u8 = 141;
const TWAN_CONN_MODE: u8 = 144;
const DEVICE_IDENTITY: u8 = 151;

/// One 3GPP attribute. Reserved values are kept as the numbers they are.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attribute3gpp {
    /// AT_IPMS_IND: which IP mobility the network offers (clause 8.2.1.1).
    IpmsIndication(u8),
    /// AT_IPMS_RES: which the UE chose.
    IpmsResponse(u8),
    /// AT_TRUST_IND: 1 trusted, 2 untrusted.
    TrustIndication(u8),
    /// The name value as received (clause 8.2.5).
    FullNameForNetwork(Vec<u8>),
    ShortNameForNetwork(Vec<u8>),
    /// AT_TWAN_CONN_MODE: the message of clause 8.1.4.1, as octets.
    TwanConnectionMode(Vec<u8>),
    /// AT_DEVICE_IDENTITY: 1 IMEI, 2 IMEISV; BCD digits, empty in a request.
    DeviceIdentity {
        identity_type: u8,
        value: Vec<u8>,
    },
}

/// The octets a value of `length` needs after `prefix`, padded with zeros so that the attribute fills whole units of four.
fn padded(ty: u8, prefix: &[u8], data: &[u8]) -> Result<Attribute, Error> {
    let mut value = prefix.to_vec();
    value.extend_from_slice(data);
    value.resize((value.len() + 2).next_multiple_of(4) - 2, 0);
    Attribute::new(ty, value).map_err(|_| Error::TooLong("EAP attribute"))
}

fn length8(n: usize) -> Result<u8, Error> {
    u8::try_from(n).map_err(|_| Error::TooLong("EAP attribute"))
}

impl Attribute3gpp {
    /// `None` if the type is not one of TS 24.302.
    pub fn decode(a: &Attribute) -> Option<Result<Self, Error>> {
        let v = a.value.as_slice();
        let short = Error::Length("EAP attribute");
        // one reserved octet and the value
        let small = || match v {
            &[_, x] => Ok(x),
            _ => Err(short),
        };
        let name = || match v {
            [n, rest @ ..] => rest.get(..usize::from(*n)).map(<[u8]>::to_vec).ok_or(short),
            [] => Err(short),
        };
        Some(match a.ty {
            IPMS_IND => small().map(Self::IpmsIndication),
            IPMS_RES => small().map(Self::IpmsResponse),
            TRUST_IND => small().map(Self::TrustIndication),
            FULL_NAME_FOR_NETWORK => name().map(Self::FullNameForNetwork),
            SHORT_NAME_FOR_NETWORK => name().map(Self::ShortNameForNetwork),
            TWAN_CONN_MODE => match v {
                [padding, rest @ ..] => rest
                    .len()
                    .checked_sub(usize::from(*padding))
                    .map(|n| Self::TwanConnectionMode(rest[..n].to_vec()))
                    .ok_or(short),
                [] => Err(short),
            },
            DEVICE_IDENTITY => match v {
                [identity_type, n, rest @ ..] => rest
                    .get(..usize::from(*n))
                    .map(|value| Self::DeviceIdentity {
                        identity_type: *identity_type,
                        value: value.to_vec(),
                    })
                    .ok_or(short),
                _ => Err(short),
            },
            _ => return None,
        })
    }

    pub fn encode(&self) -> Result<Attribute, Error> {
        match self {
            Self::IpmsIndication(x) => padded(IPMS_IND, &[0, *x], &[]),
            Self::IpmsResponse(x) => padded(IPMS_RES, &[0, *x], &[]),
            Self::TrustIndication(x) => padded(TRUST_IND, &[0, *x], &[]),
            Self::FullNameForNetwork(n) => padded(FULL_NAME_FOR_NETWORK, &[length8(n.len())?], n),
            Self::ShortNameForNetwork(n) => padded(SHORT_NAME_FOR_NETWORK, &[length8(n.len())?], n),
            Self::TwanConnectionMode(m) => {
                // the padding length counts what follows the message
                let padding = (m.len() + 3).next_multiple_of(4) - (m.len() + 3);
                padded(TWAN_CONN_MODE, &[length8(padding)?], m)
            }
            Self::DeviceIdentity {
                identity_type,
                value,
            } => padded(
                DEVICE_IDENTITY,
                &[*identity_type, length8(value.len())?],
                value,
            ),
        }
    }
}
