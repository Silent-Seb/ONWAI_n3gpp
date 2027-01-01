//! Receive rules that need no state: what RFC 7296, TS 24.502 and TS 24.302 require a message to contain. The rules look at one
//! message, after it has been opened; what depends on earlier messages (which proposal was offered, which SPI is known) is for
//! the caller.

use n3_3gpp::nai::{Apn, Nai, Realm, User};
use n3_3gpp::{FivegsNotify, Notification};
use n3_ike::{
    Body, Configuration, Header, Identification, Notify, Payload, Proposal, exchange, notify,
};

/// The kind of access, which decides which 3GPP rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Untrusted non-3GPP access to the 5GS through an N3IWF (TS 24.502 7.3).
    Untrusted5g,
    /// Trusted non-3GPP access through a TNGF (TS 24.502 7.3A).
    Trusted5g,
    /// Untrusted access to the EPC through an ePDG (TS 24.302 7).
    Epc,
}

/// One thing wrong with a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// Where the rule is.
    pub clause: &'static str,
    /// What is wrong.
    pub text: &'static str,
    /// The error Notify type to answer a request with, where RFC 7296 names one.
    pub notify: Option<u16>,
}

/// The protocol ID of an IKE SA (RFC 7296 §3.3.1).
const IKE: u8 = 1;

/// Configuration attribute types INTERNAL_IP4_ADDRESS and INTERNAL_IP6_ADDRESS.
const INTERNAL_ADDRESS: [u16; 2] = [1, 8];

struct Seen<'a> {
    payloads: &'a [Payload],
    findings: Vec<Finding>,
}

impl<'a> Seen<'a> {
    fn any(&self, test: impl Fn(&Body) -> bool) -> bool {
        self.payloads.iter().any(|p| test(&p.body))
    }

    fn notifies(&self) -> impl Iterator<Item = &'a Notify> {
        self.payloads.iter().filter_map(|p| match &p.body {
            Body::Notify(n) => Some(n),
            _ => None,
        })
    }

    fn notified(&self, message_type: u16) -> bool {
        self.notifies().any(|n| n.message_type == message_type)
    }

    fn proposals(&self) -> Option<&'a [Proposal]> {
        self.payloads.iter().find_map(|p| match &p.body {
            Body::SecurityAssociation(s) => Some(&s[..]),
            _ => None,
        })
    }

    fn configuration(&self, cfg_type: u8) -> Option<&'a Configuration> {
        self.payloads.iter().find_map(|p| match &p.body {
            Body::Configuration(c) if c.cfg_type == cfg_type => Some(c),
            _ => None,
        })
    }

    fn has_address(&self, cfg_type: u8) -> bool {
        self.configuration(cfg_type).is_some_and(|c| {
            c.attributes
                .iter()
                .any(|a| INTERNAL_ADDRESS.contains(&a.kind))
        })
    }

    fn require(&mut self, ok: bool, clause: &'static str, text: &'static str) {
        if !ok {
            self.findings.push(Finding {
                clause,
                text,
                notify: Some(notify::INVALID_SYNTAX),
            });
        }
    }

    /// SA, TSi and TSr, which make a Child SA.
    fn require_child(&mut self, clause: &'static str) {
        let sa = self.proposals().is_some();
        self.require(sa, clause, "SA payload missing");
        let tsi = self.any(|b| matches!(b, Body::TsInitiator(_)));
        let tsr = self.any(|b| matches!(b, Body::TsResponder(_)));
        self.require(tsi && tsr, clause, "TSi and TSr payloads missing");
    }
}

fn identification(b: &Body, responder: bool) -> Option<&Identification> {
    match b {
        Body::IdInitiator(i) if !responder => Some(i),
        Body::IdResponder(i) if responder => Some(i),
        _ => None,
    }
}

/// The IDr a gateway identifies itself with (ePDG, TS 24.302 7.4.1.1), or the APN it returns there.
fn epdg_identity(m: &mut Seen<'_>, idr: &Identification) {
    const CLAUSE: &str = "TS 24.302 7.4.1.1";
    m.require(
        idr.id_type == Identification::FQDN,
        CLAUSE,
        "IDr is not ID_FQDN",
    );
    m.require(!idr.data.is_empty(), CLAUSE, "IDr is empty");
}

/// The IDr of an N3IWF or TNGF: its IP address or FQDN (TS 24.502 7.3.2.1).
fn gateway_identity(m: &mut Seen<'_>, idr: &Identification) {
    let ok = match idr.id_type {
        Identification::IPV4_ADDR => idr.data.len() == 4,
        Identification::IPV6_ADDR => idr.data.len() == 16,
        Identification::FQDN => !idr.data.is_empty(),
        _ => false,
    };
    m.require(ok, "TS 24.502 7.3.2.1", "IDr is not an IP address or FQDN");
}

/// IDi towards a TNGF: a NAI with a 5G-GUTI or a SUCI.
fn trusted_identity(m: &mut Seen<'_>, idi: &Identification) {
    let ok = Nai::from_identification(idi)
        .is_ok_and(|n| matches!(n.user(), User::Guti(_) | User::Suci(_)));
    m.require(
        ok,
        "TS 24.502 7.3A.3.1",
        "IDi is not the NAI of a 5G-GUTI or SUCI",
    );
}

/// IDi and IDr towards an ePDG: a NAI, and the APN or an emergency request.
fn epc_identities(m: &mut Seen<'_>, idi: Option<&Identification>, idr: Option<&Identification>) {
    const CLAUSE: &str = "TS 24.302 7.2.2.1";
    let mut emergency = false;
    if let Some(idr) = idr {
        if idr.id_type == Identification::FQDN {
            let apn = Apn::from_identification(idr);
            emergency = apn == Ok(Apn::Emergency);
            m.require(apn.is_ok(), CLAUSE, "IDr does not hold an APN");
        } else {
            m.require(false, CLAUSE, "IDr with the APN is not ID_FQDN");
        }
    }
    let Some(idi) = idi else { return };
    let Ok(nai) = Nai::from_identification(idi) else {
        m.require(false, CLAUSE, "IDi is not a NAI");
        return;
    };
    // a realm given by the AAA server, or of a service provider, says nothing about the username
    let home = Realm::parse(nai.home_realm());
    if matches!(
        home,
        Realm::Epc(_) | Realm::EpcEmergency(_) | Realm::SosInvalid
    ) {
        m.require(
            matches!(
                nai.user(),
                User::Epc { .. } | User::EmergencyImei(_) | User::EmergencyMac(_)
            ),
            "TS 23.003 19.3",
            "IDi username does not fit its realm",
        );
    }
    if emergency {
        m.require(
            !matches!(home, Realm::Epc(_)),
            "TS 24.302 4.4.1",
            "IDi is not an emergency NAI in an emergency session",
        );
    }
}

/// Checks one message: its header and its payloads, those inside the Encrypted payload for every exchange after IKE_SA_INIT.
pub fn check(access: Access, header: &Header, payloads: &[Payload]) -> Vec<Finding> {
    let mut m = Seen {
        payloads,
        findings: Vec::new(),
    };
    let response = header.is_response();
    for p in payloads {
        match &p.body {
            Body::Unknown { .. } if p.critical => m.findings.push(Finding {
                clause: "RFC 7296 2.5",
                text: "unknown payload marked critical",
                notify: Some(notify::UNSUPPORTED_CRITICAL_PAYLOAD),
            }),
            Body::Nonce(n) => m.require(
                (16..=256).contains(&n.len()),
                "RFC 7296 3.9",
                "nonce not 16 to 256 octets",
            ),
            Body::Notify(n) => m.require(
                !matches!(Notification::decode(n), Some(Err(_))),
                "TS 24.502 9, TS 24.302 8",
                "3GPP Notify data does not decode",
            ),
            Body::Delete(d) => {
                let ok = match d.protocol_id {
                    IKE => d.spi_size == 0 && d.spis.is_empty(),
                    _ => d.spi_size == 4,
                };
                m.require(ok, "RFC 7296 3.11", "Delete SPIs do not fit the protocol");
            }
            _ => {}
        }
    }
    m.require(
        header.initiator_spi != [0; 8],
        "RFC 7296 3.1",
        "initiator SPI is zero",
    );
    // An error Notify (types below 16384) makes a response a refusal, which carries little else.
    let refused = response && m.notifies().any(|n| n.message_type < 16384);
    match header.exchange_type {
        exchange::IKE_SA_INIT => sa_init(&mut m, header, refused),
        _ if refused => {}
        exchange::IKE_AUTH => ike_auth(&mut m, access, header),
        exchange::CREATE_CHILD_SA => create_child(&mut m, access, header),
        _ => {}
    }
    m.findings
}

fn sa_init(m: &mut Seen<'_>, header: &Header, refused: bool) {
    const CLAUSE: &str = "RFC 7296 1.2";
    m.require(
        header.message_id == 0,
        "RFC 7296 2.2",
        "message ID not zero",
    );
    let response = header.is_response();
    if !response {
        m.require(
            header.responder_spi == [0; 8],
            "RFC 7296 3.1",
            "responder SPI in the first request",
        );
    }
    // a response may only ask for the request again, with a cookie
    if refused || (response && m.notified(notify::COOKIE)) {
        return;
    }
    let sa = m.proposals();
    m.require(sa.is_some(), CLAUSE, "SA payload missing");
    let ke = m.payloads.iter().find_map(|p| match &p.body {
        Body::KeyExchange(k) => Some(k.group),
        _ => None,
    });
    m.require(ke.is_some(), CLAUSE, "KE payload missing");
    let nonce = m.any(|b| matches!(b, Body::Nonce(_)));
    m.require(nonce, CLAUSE, "Nonce payload missing");
    if response {
        m.require(
            header.responder_spi != [0; 8],
            "RFC 7296 3.1",
            "responder SPI is zero",
        );
        chosen(m);
    }
    if let (Some(group), Some(proposals)) = (ke, sa) {
        m.require(
            proposals
                .iter()
                .flat_map(|p| &p.transforms)
                .any(|t| t.transform_type == n3_ike::Transform::DH && t.id == group),
            "RFC 7296 3.4",
            "KE group is not in the SA payload",
        );
    }
}

/// A response chooses one proposal with one transform of each type.
fn chosen(m: &mut Seen<'_>) {
    if let Some(proposals) = m.proposals() {
        let one = proposals.len() == 1 && {
            let mut types: Vec<u8> = proposals[0]
                .transforms
                .iter()
                .map(|t| t.transform_type)
                .collect();
            types.sort_unstable();
            types.windows(2).all(|w| w[0] != w[1])
        };
        m.require(one, "RFC 7296 2.7", "response does not choose one proposal");
    }
}

fn ike_auth(m: &mut Seen<'_>, access: Access, header: &Header) {
    let eap = m.any(|b| matches!(b, Body::Eap(_)));
    let auth = m.any(|b| matches!(b, Body::Authentication(_)));
    let first = header.message_id == 1;
    if header.is_response() {
        let idr = m
            .payloads
            .iter()
            .find_map(|p| identification(&p.body, true));
        if let Some(idr) = idr {
            match access {
                Access::Epc => epdg_identity(m, idr),
                _ if first => gateway_identity(m, idr),
                _ => {}
            }
        }
        if first && access != Access::Trusted5g {
            let clause = match access {
                Access::Epc => "TS 24.302 7.4.1.1",
                _ => "TS 24.502 7.3.2.1",
            };
            m.require(
                m.any(|b| identification(b, true).is_some()),
                clause,
                "IDr payload missing",
            );
            m.require(eap, clause, "EAP payload missing");
            m.require(
                auth,
                "RFC 7296 2.16",
                "AUTH payload of the responder missing",
            );
        }
        // the response that completes the SA carries the Child SA
        if auth && !eap {
            chosen(m);
            m.require_child("RFC 7296 1.2");
            let clause = match access {
                Access::Epc => "TS 24.302 7.4.1.1",
                _ => "TS 24.502 7.3.2.2",
            };
            m.require(
                m.has_address(Configuration::REPLY),
                clause,
                "CFG_REPLY with an inner address missing",
            );
            if access != Access::Epc {
                let nas = m.notifies().any(|n| {
                    matches!(
                        Notification::decode(n),
                        Some(Ok(Notification::Fivegs(
                            FivegsNotify::NasIp4Address(_) | FivegsNotify::NasIp6Address(_)
                        )))
                    )
                });
                m.require(nas, clause, "NAS_IP4_ADDRESS or NAS_IP6_ADDRESS missing");
                let port = m.notifies().any(|n| {
                    matches!(
                        Notification::decode(n),
                        Some(Ok(Notification::Fivegs(FivegsNotify::NasTcpPort(_))))
                    )
                });
                m.require(port, clause, "NAS_TCP_PORT missing");
            }
        }
        return;
    }
    if !first {
        return;
    }
    let idi = m
        .payloads
        .iter()
        .find_map(|p| identification(&p.body, false));
    m.require(idi.is_some(), "RFC 7296 1.2", "IDi payload missing");
    m.require_child("RFC 7296 1.2");
    let address = m.has_address(Configuration::REQUEST);
    match access {
        Access::Untrusted5g => {
            const CLAUSE: &str = "TS 24.502 7.3.2.1";
            m.require(!auth, CLAUSE, "AUTH payload, but EAP is to be used");
            m.require(
                idi.is_none_or(|i| i.id_type == Identification::KEY_ID),
                CLAUSE,
                "IDi is not ID_KEY_ID",
            );
            m.require(
                idi.is_none_or(|i| !i.data.is_empty()),
                CLAUSE,
                "IDi is empty",
            );
        }
        Access::Trusted5g => {
            const CLAUSE: &str = "TS 24.502 7.3A.3";
            m.require(auth, CLAUSE, "AUTH payload missing");
            m.require(address, CLAUSE, "CFG_REQUEST for an inner address missing");
            if let Some(idi) = idi {
                trusted_identity(m, idi);
            }
        }
        Access::Epc => {
            const CLAUSE: &str = "TS 24.302 7.2.2.1";
            m.require(!auth, CLAUSE, "AUTH payload, but EAP is to be used");
            m.require(address, CLAUSE, "CFG_REQUEST for an inner address missing");
            let idr = m
                .payloads
                .iter()
                .find_map(|p| identification(&p.body, true));
            epc_identities(m, idi, idr);
        }
    }
}

fn create_child(m: &mut Seen<'_>, access: Access, header: &Header) {
    const CLAUSE: &str = "RFC 7296 1.3";
    let nonce = m.any(|b| matches!(b, Body::Nonce(_)));
    m.require(nonce, CLAUSE, "Nonce payload missing");
    let ike = m
        .proposals()
        .is_some_and(|p| p.iter().all(|p| p.protocol_id == IKE));
    if ike {
        let ke = m.any(|b| matches!(b, Body::KeyExchange(_)));
        m.require(ke, "RFC 7296 2.18", "KE payload missing in an IKE SA rekey");
    } else {
        m.require_child(CLAUSE);
    }
    if header.is_response() {
        chosen(m);
        if access != Access::Epc && !ike {
            m.require(
                !m.notified(notify::USE_TRANSPORT_MODE),
                "TS 24.502 7.5.5",
                "USE_TRANSPORT_MODE in the response",
            );
        }
        return;
    }
    // a new user plane SA, asked for by the network, which did not initiate the IKE SA
    let new_child = !ike && !m.notified(notify::REKEY_SA);
    if access != Access::Epc && new_child && !header.is_from_initiator() {
        const CLAUSE: &str = "TS 24.502 7.5.2";
        let decoded: Vec<_> = m
            .notifies()
            .filter_map(|n| match Notification::decode(n) {
                Some(Ok(Notification::Fivegs(f))) => Some(f),
                _ => None,
            })
            .collect();
        m.require(
            decoded.iter().any(|f| {
                matches!(
                    f,
                    FivegsNotify::UpIp4Address(_) | FivegsNotify::UpIp6Address(_)
                )
            }),
            CLAUSE,
            "UP_IP4_ADDRESS or UP_IP6_ADDRESS missing",
        );
        m.require(
            decoded
                .iter()
                .any(|f| matches!(f, FivegsNotify::QosInfo(_))),
            CLAUSE,
            "5G_QOS_INFO missing",
        );
    }
}
