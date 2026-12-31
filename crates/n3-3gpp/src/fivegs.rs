//! The private status notifications of TS 24.502 (clauses 9.2.4.3 and 9.3.1).

use std::net::{Ipv4Addr, Ipv6Addr};

use n3_ike::Notify;

use crate::{Error, counted8, exact, with_len8};

const QOS_INFO: u16 = 55501;
const NAS_IP4_ADDRESS: u16 = 55502;
const NAS_IP6_ADDRESS: u16 = 55503;
const UP_IP4_ADDRESS: u16 = 55504;
const UP_IP6_ADDRESS: u16 = 55505;
const NAS_TCP_PORT: u16 = 55506;
const N3GPP_BACKOFF_TIMER: u16 = 55507;
const UP_SA_INFO: u16 = 55508;

/// One parameter of the Additional QoS Information (table 9.3.1.1-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosParameter {
    pub identifier: u8,
    pub contents: Vec<u8>,
}

impl QosParameter {
    pub const QOS_CHARACTERISTICS: u8 = 1;
    pub const MFBR_DOWNLINK: u8 = 2;
    pub const MFBR_UPLINK: u8 = 3;
}

/// 5G_QOS_INFO (clause 9.3.1.1): the QoS flows a user plane child SA carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QosInfo {
    pub pdu_session_id: u8,
    pub qfis: Vec<u8>,
    /// Whether this is the default child SA (DCSI).
    pub default_child_sa: bool,
    /// The DSCP octet, if included.
    pub dscp: Option<u8>,
    /// The Additional QoS Information, if included.
    pub additional: Option<Vec<QosParameter>>,
}

impl QosInfo {
    const DSCPI: u8 = 0x01;
    const DCSI: u8 = 0x02;
    const QOSI: u8 = 0x04;

    /// Reads the notification data, from the Length octet (octet 5) on.
    fn decode(data: &[u8]) -> Result<Self, Error> {
        let short = Error::Length("5G_QOS_INFO");
        let body = counted8(data, "5G_QOS_INFO")?;
        let &[pdu_session_id, count, ref rest @ ..] = body else {
            return Err(short);
        };
        let (qfis, rest) = rest.split_at_checked(usize::from(count)).ok_or(short)?;
        let (&flags, mut rest) = rest.split_first().ok_or(short)?;
        let dscp = if flags & Self::DSCPI != 0 {
            let (&d, r) = rest.split_first().ok_or(short)?;
            rest = r;
            Some(d)
        } else {
            None
        };
        let additional = if flags & Self::QOSI != 0 {
            let (&n, mut list) = rest.split_first().ok_or(short)?;
            let mut parameters = Vec::new();
            for _ in 0..n {
                let &[identifier, length, ref r @ ..] = list else {
                    return Err(short);
                };
                let (contents, r) = r.split_at_checked(usize::from(length)).ok_or(short)?;
                parameters.push(QosParameter {
                    identifier,
                    contents: contents.to_vec(),
                });
                list = r;
            }
            rest = list;
            Some(parameters)
        } else {
            None
        };
        if !rest.is_empty() {
            return Err(short);
        }
        Ok(Self {
            pdu_session_id,
            qfis: qfis.to_vec(),
            default_child_sa: flags & Self::DCSI != 0,
            dscp,
            additional,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, Error> {
        let count = u8::try_from(self.qfis.len()).map_err(|_| Error::TooLong("QFI list"))?;
        let mut body = vec![self.pdu_session_id, count];
        body.extend_from_slice(&self.qfis);
        let mut flags = 0;
        if self.dscp.is_some() {
            flags |= Self::DSCPI;
        }
        if self.default_child_sa {
            flags |= Self::DCSI;
        }
        if self.additional.is_some() {
            flags |= Self::QOSI;
        }
        body.push(flags);
        body.extend(self.dscp);
        if let Some(parameters) = &self.additional {
            body.push(
                u8::try_from(parameters.len()).map_err(|_| Error::TooLong("QoS parameters"))?,
            );
            for p in parameters {
                body.push(p.identifier);
                body.extend(with_len8(&p.contents, "QoS parameter")?);
            }
        }
        with_len8(&body, "5G_QOS_INFO")
    }
}

/// A status notification of TS 24.502.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FivegsNotify {
    QosInfo(QosInfo),
    /// The inner address of the N3IWF or TNGF for NAS over TCP.
    NasIp4Address(Ipv4Addr),
    NasIp6Address(Ipv6Addr),
    /// The inner address for GRE user data.
    UpIp4Address(Ipv4Addr),
    UpIp6Address(Ipv6Addr),
    NasTcpPort(u16),
    /// The value octet of a GPRS timer 3 (TS 24.008 clause 10.5.7.4a).
    BackoffTimer(u8),
    /// The SPI of the inbound ESP packets of the user plane SA, from the SPI field of the payload.
    UpSaInfo {
        spi: u32,
        extensions: Vec<u8>,
    },
}

impl FivegsNotify {
    /// `None` if the type is not one of TS 24.502.
    pub fn decode(n: &Notify) -> Option<Result<Self, Error>> {
        let data = n.data.as_slice();
        Some(match n.message_type {
            QOS_INFO => QosInfo::decode(data).map(Self::QosInfo),
            NAS_IP4_ADDRESS => {
                exact::<4>(data, "NAS_IP4_ADDRESS").map(|a| Self::NasIp4Address(a.into()))
            }
            NAS_IP6_ADDRESS => {
                exact::<16>(data, "NAS_IP6_ADDRESS").map(|a| Self::NasIp6Address(a.into()))
            }
            UP_IP4_ADDRESS => {
                exact::<4>(data, "UP_IP4_ADDRESS").map(|a| Self::UpIp4Address(a.into()))
            }
            UP_IP6_ADDRESS => {
                exact::<16>(data, "UP_IP6_ADDRESS").map(|a| Self::UpIp6Address(a.into()))
            }
            NAS_TCP_PORT => {
                exact(data, "NAS_TCP_PORT").map(|p| Self::NasTcpPort(u16::from_be_bytes(p)))
            }
            N3GPP_BACKOFF_TIMER => {
                exact::<1>(data, "N3GPP_BACKOFF_TIMER").map(|[t]| Self::BackoffTimer(t))
            }
            UP_SA_INFO => exact(&n.spi, "UP_SA_INFO SPI").map(|spi| Self::UpSaInfo {
                spi: u32::from_be_bytes(spi),
                extensions: data.to_vec(),
            }),
            _ => return None,
        })
    }

    pub fn encode(&self) -> Result<Notify, Error> {
        let (message_type, data) = match self {
            Self::QosInfo(q) => (QOS_INFO, q.encode()?),
            Self::NasIp4Address(a) => (NAS_IP4_ADDRESS, a.octets().to_vec()),
            Self::NasIp6Address(a) => (NAS_IP6_ADDRESS, a.octets().to_vec()),
            Self::UpIp4Address(a) => (UP_IP4_ADDRESS, a.octets().to_vec()),
            Self::UpIp6Address(a) => (UP_IP6_ADDRESS, a.octets().to_vec()),
            Self::NasTcpPort(p) => (NAS_TCP_PORT, p.to_be_bytes().to_vec()),
            Self::BackoffTimer(t) => (N3GPP_BACKOFF_TIMER, vec![*t]),
            Self::UpSaInfo { spi, extensions } => {
                return Ok(Notify {
                    protocol_id: n3_ike::Proposal::ESP,
                    spi: spi.to_be_bytes().to_vec(),
                    message_type: UP_SA_INFO,
                    data: extensions.clone(),
                });
            }
        };
        Ok(Notify::new(message_type, data))
    }
}
