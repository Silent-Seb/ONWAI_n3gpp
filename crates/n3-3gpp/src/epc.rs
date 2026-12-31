//! The status notifications of TS 24.302 (clauses 8.1.2.3 and 8.2.9).

use n3_ike::Notify;

use crate::{Error, counted8, counted16, exact, with_len8, with_len16};

/// Types whose payload has no data.
macro_rules! epc {
    (
        empty { $($empty:ident = $ev:literal,)* }
        counted8 { $($(#[$d8:meta])* $c8:ident = $v8:literal,)* }
        counted16 { $($(#[$d16:meta])* $c16:ident = $v16:literal,)* }
    ) => {
        /// A status notification of TS 24.302.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum EpcNotify {
            $($empty,)*
            $($(#[$d8])* $c8(Vec<u8>),)*
            $($(#[$d16])* $c16(Vec<u8>),)*
            /// DEVICE_IDENTITY: 1 IMEI, 2 IMEISV; the digits in BCD, absent in a request.
            DeviceIdentity { identity_type: u8, value: Vec<u8> },
            /// PTI: the message ID of the request that started the modification.
            Pti { related_message_id: u32 },
            /// EMERGENCY_CALL_NUMBERS: two octets of MCC and the emergency number list of TS 24.008.
            EmergencyCallNumbers { mcc: [u8; 2], numbers: Vec<u8> },
            /// MODIFIED_BEARER: the ESP SPI of the modified child SA.
            ModifiedBearer { spi: u32 },
            /// DNS_SRV_SEC_INFO_IND: the security protocol types the UE supports.
            DnsSecurityProtocols(Vec<u8>),
            /// DNS_SRV_SEC_INFO: one entry for each DNS server security parameter.
            DnsSecurityInfo(Vec<Vec<u8>>),
            /// HPA_INFO: whether the UE is configured for AC 11 to 15, and for access identity 1.
            HpaInfo { ac_priority: bool, mps_priority: bool },
        }

        impl EpcNotify {
            /// `None` if the type is not a status type of TS 24.302.
            pub fn decode(n: &Notify) -> Option<Result<Self, Error>> {
                let data = n.data.as_slice();
                Some(match n.message_type {
                    $($ev => exact::<0>(data, stringify!($empty)).map(|_| Self::$empty),)*
                    $($v8 => counted8(data, stringify!($c8)).map(|v| Self::$c8(v.to_vec())),)*
                    $($v16 => counted16(data, stringify!($c16)).map(|v| Self::$c16(v.to_vec())),)*
                    _ => return Self::decode_other(n),
                })
            }

            pub fn encode(&self) -> Result<Notify, Error> {
                let (message_type, data) = match self {
                    $(Self::$empty => ($ev, Vec::new()),)*
                    $(Self::$c8(v) => ($v8, with_len8(v, stringify!($c8))?),)*
                    $(Self::$c16(v) => ($v16, with_len16(v, stringify!($c16))?),)*
                    _ => return self.encode_other(),
                };
                Ok(Notify::new(message_type, data))
            }
        }
    };
}

epc! {
    empty {
        ReactivationRequestedCause = 40961,
        PdnTypeIpv4OnlyAllowed = 41050,
        PdnTypeIpv6OnlyAllowed = 41051,
        EmergencySupport = 41112,
        PcscfReselectionSupport = 41304,
        MultipleBearerPdnConnectivity = 42011,
    }
    counted8 {
        /// The value octet of a GPRS timer 3.
        BackoffTimer = 41041,
        /// EPS quality of service (TS 24.301 clause 9.9.4.3).
        EpsQos = 42014,
        /// Extended EPS quality of service (TS 24.301).
        ExtendedEpsQos = 42015,
        /// Traffic flow template (TS 24.008 clause 10.5.6.12).
        Tft = 42017,
        /// APN aggregate maximum bit rate (TS 24.301).
        ApnAmbr = 42094,
        /// Extended APN aggregate maximum bit rate (TS 24.301).
        ExtendedApnAmbr = 42095,
        /// The PDU session identity (TS 24.007 clause 11.2.3.1b).
        N1ModeCapability = 51015,
        /// The S-NSSAI value (TS 24.501 clause 9.11.2.8).
        N1ModeInformation = 51115,
        /// The PLMN of the S-NSSAI, three octets.
        N1ModeSNssaiPlmnId = 52216,
        /// ATSSS request parameters (TS 24.193 clause 6.1.6.2).
        AtsssRequest = 52331,
    }
    counted16 {
        /// NBIFOM parameter list (TS 24.161).
        NbifomContainer = 41288,
        /// ATSSS response parameters (TS 24.193 clause 6.1.6.3).
        AtsssResponse = 52332,
    }
}

const DEVICE_IDENTITY: u16 = 41101;
const EMERGENCY_CALL_NUMBERS: u16 = 41134;
const PTI: u16 = 41501;
const MODIFIED_BEARER: u16 = 42020;
const DNS_SRV_SEC_INFO_IND: u16 = 52301;
const DNS_SRV_SEC_INFO: u16 = 52302;
const HPA_INFO: u16 = 55911;

impl EpcNotify {
    fn decode_other(n: &Notify) -> Option<Result<Self, Error>> {
        let data = n.data.as_slice();
        Some(match n.message_type {
            DEVICE_IDENTITY => counted16(data, "DEVICE_IDENTITY").and_then(|v| {
                let (&identity_type, value) =
                    v.split_first().ok_or(Error::Length("DEVICE_IDENTITY"))?;
                Ok(Self::DeviceIdentity {
                    identity_type,
                    value: value.to_vec(),
                })
            }),
            PTI => counted16(data, "PTI")
                .and_then(|v| exact(v, "PTI"))
                .map(|v| Self::Pti {
                    related_message_id: u32::from_be_bytes(v),
                }),
            EMERGENCY_CALL_NUMBERS => match data {
                [a, b, rest @ ..] => counted8(rest, "EMERGENCY_CALL_NUMBERS").map(|numbers| {
                    Self::EmergencyCallNumbers {
                        mcc: [*a, *b],
                        numbers: numbers.to_vec(),
                    }
                }),
                _ => Err(Error::Length("EMERGENCY_CALL_NUMBERS")),
            },
            MODIFIED_BEARER => exact::<0>(data, "MODIFIED_BEARER")
                .and_then(|_| exact(&n.spi, "MODIFIED_BEARER SPI"))
                .map(|spi| Self::ModifiedBearer {
                    spi: u32::from_be_bytes(spi),
                }),
            DNS_SRV_SEC_INFO_IND => counted8(data, "DNS_SRV_SEC_INFO_IND")
                .map(|v| Self::DnsSecurityProtocols(v.to_vec())),
            DNS_SRV_SEC_INFO => counted16(data, "DNS_SRV_SEC_INFO").and_then(|mut list| {
                let mut entries = Vec::new();
                while !list.is_empty() {
                    let short = Error::Length("DNS server security parameter");
                    let (n, rest) = list.split_first_chunk().ok_or(short)?;
                    let (entry, rest) = rest
                        .split_at_checked(usize::from(u16::from_be_bytes(*n)))
                        .ok_or(short)?;
                    entries.push(entry.to_vec());
                    list = rest;
                }
                Ok(Self::DnsSecurityInfo(entries))
            }),
            HPA_INFO => counted8(data, "HPA_INFO")
                .and_then(|v| exact::<1>(v, "HPA_INFO"))
                .map(|[flags]| Self::HpaInfo {
                    ac_priority: flags & 1 != 0,
                    mps_priority: flags & 2 != 0,
                }),
            _ => return None,
        })
    }

    fn encode_other(&self) -> Result<Notify, Error> {
        let (message_type, data) = match self {
            Self::DeviceIdentity {
                identity_type,
                value,
            } => {
                let mut v = vec![*identity_type];
                v.extend_from_slice(value);
                (DEVICE_IDENTITY, with_len16(&v, "DEVICE_IDENTITY")?)
            }
            Self::Pti { related_message_id } => {
                (PTI, with_len16(&related_message_id.to_be_bytes(), "PTI")?)
            }
            Self::EmergencyCallNumbers { mcc, numbers } => {
                let mut v = mcc.to_vec();
                v.extend(with_len8(numbers, "EMERGENCY_CALL_NUMBERS")?);
                (EMERGENCY_CALL_NUMBERS, v)
            }
            Self::ModifiedBearer { spi } => {
                return Ok(Notify {
                    protocol_id: n3_ike::Proposal::ESP,
                    spi: spi.to_be_bytes().to_vec(),
                    message_type: MODIFIED_BEARER,
                    data: Vec::new(),
                });
            }
            Self::DnsSecurityProtocols(p) => {
                (DNS_SRV_SEC_INFO_IND, with_len8(p, "DNS_SRV_SEC_INFO_IND")?)
            }
            Self::DnsSecurityInfo(entries) => {
                let mut list = Vec::new();
                for e in entries {
                    list.extend(with_len16(e, "DNS server security parameter")?);
                }
                (DNS_SRV_SEC_INFO, with_len16(&list, "DNS_SRV_SEC_INFO")?)
            }
            Self::HpaInfo {
                ac_priority,
                mps_priority,
            } => (
                HPA_INFO,
                vec![1, u8::from(*ac_priority) | u8::from(*mps_priority) << 1],
            ),
            _ => return Err(Error::Invalid("notification")),
        };
        Ok(Notify::new(message_type, data))
    }
}
