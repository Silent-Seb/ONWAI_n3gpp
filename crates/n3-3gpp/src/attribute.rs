//! Configuration attributes 3GPP uses beyond those of RFC 7296: TS 24.302 clause 8.2.4 and the P-CSCF addresses of RFC 7651.

use std::net::{Ipv4Addr, Ipv6Addr};

use n3_ike::Attribute;

use crate::{Error, exact};

const HOME_AGENT_ADDRESS: u16 = 19;
const P_CSCF_IP4_ADDRESS: u16 = 20;
const P_CSCF_IP6_ADDRESS: u16 = 21;
const TIMEOUT_PERIOD_FOR_LIVENESS_CHECK: u16 = 24;

/// One such attribute. `None` stands for the empty form a request uses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attribute3gpp {
    HomeAgentAddress {
        ipv6: Ipv6Addr,
        ipv4: Option<Ipv4Addr>,
    },
    PcscfIp4Address(Option<Ipv4Addr>),
    PcscfIp6Address(Option<Ipv6Addr>),
    /// In seconds.
    LivenessCheckTimeout(Option<u32>),
}

impl Attribute3gpp {
    /// `None` if the attribute type is not one of these.
    pub fn decode(a: &Attribute) -> Option<Result<Self, Error>> {
        let v = a.value.as_slice();
        Some(match a.kind {
            HOME_AGENT_ADDRESS => match v.split_first_chunk::<16>() {
                Some((v6, [])) => Ok(Self::HomeAgentAddress {
                    ipv6: (*v6).into(),
                    ipv4: None,
                }),
                Some((v6, v4)) => {
                    exact::<4>(v4, "HOME_AGENT_ADDRESS").map(|v4| Self::HomeAgentAddress {
                        ipv6: (*v6).into(),
                        ipv4: Some(v4.into()),
                    })
                }
                None => Err(Error::Length("HOME_AGENT_ADDRESS")),
            },
            P_CSCF_IP4_ADDRESS => optional::<4>(v, "P_CSCF_IP4_ADDRESS")
                .map(|a| Self::PcscfIp4Address(a.map(Into::into))),
            P_CSCF_IP6_ADDRESS => optional::<16>(v, "P_CSCF_IP6_ADDRESS")
                .map(|a| Self::PcscfIp6Address(a.map(Into::into))),
            TIMEOUT_PERIOD_FOR_LIVENESS_CHECK => optional(v, "TIMEOUT_PERIOD_FOR_LIVENESS_CHECK")
                .map(|a| Self::LivenessCheckTimeout(a.map(u32::from_be_bytes))),
            _ => return None,
        })
    }

    pub fn encode(&self) -> Attribute {
        let (kind, value) = match self {
            Self::HomeAgentAddress { ipv6, ipv4 } => {
                let mut v = ipv6.octets().to_vec();
                v.extend(ipv4.iter().flat_map(|a| a.octets()));
                (HOME_AGENT_ADDRESS, v)
            }
            Self::PcscfIp4Address(a) => (
                P_CSCF_IP4_ADDRESS,
                a.map_or_else(Vec::new, |a| a.octets().to_vec()),
            ),
            Self::PcscfIp6Address(a) => (
                P_CSCF_IP6_ADDRESS,
                a.map_or_else(Vec::new, |a| a.octets().to_vec()),
            ),
            Self::LivenessCheckTimeout(t) => (
                TIMEOUT_PERIOD_FOR_LIVENESS_CHECK,
                t.map_or_else(Vec::new, |t| t.to_be_bytes().to_vec()),
            ),
        };
        Attribute { kind, value }
    }
}

fn optional<const N: usize>(v: &[u8], what: &'static str) -> Result<Option<[u8; N]>, Error> {
    if v.is_empty() {
        Ok(None)
    } else {
        exact(v, what).map(Some)
    }
}
