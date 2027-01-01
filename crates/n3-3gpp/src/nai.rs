//! The Network Access Identifiers of TS 23.003 carried in the IDi payload (TS 24.302 7.2.2, TS 33.402) and used as the EAP identity
//! of non-3GPP access, and the APN carried in IDr (TS 24.302 7.2.2.1, 7.2.5).
//!
//! [`Nai`] keeps the text as written, so that it re-encodes identically. What the realm and the username say is read from it on
//! demand by [`Nai::realm_kind`] and [`Nai::user`].
//!
//! A SUCI username (TS 23.003 28.7.3) is recognised but not read: `sec-suci` of ONWAI_security does that. The N3IWF access of TS 24.502
//! 7.3.2 has no NAI in IDi, which is an ID_KEY_ID with a random value.

use std::fmt;

use n3_ike::Identification;

use crate::Error;

/// The IDr data of an emergency session (TS 24.302 7.2.5): ID_FQDN, capital letters only.
const EMERGENCY_APN: &str = "EMERGENCY";
const SUFFIX: &str = ".3gppnetwork.org";

/// A PLMN, or an SNPN when it has a NID, as a realm writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    mcc: String,
    mnc: String,
    nid: Option<String>,
}

fn digits(s: &str, lengths: std::ops::RangeInclusive<usize>) -> bool {
    lengths.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn hex_digits(s: &str, length: usize) -> bool {
    s.len() == length && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl Network {
    /// A PLMN from its MCC (3 digits) and MNC (2 or 3 digits; a realm writes 3, clause 19.2).
    pub fn plmn(mcc: &str, mnc: &str) -> Result<Self, Error> {
        if !digits(mcc, 3..=3) || !digits(mnc, 2..=3) {
            return Err(Error::Invalid("MCC or MNC"));
        }
        Ok(Self {
            mcc: mcc.into(),
            mnc: format!("{mnc:0>3}"),
            nid: None,
        })
    }

    /// An SNPN: the PLMN ID and the NID as 11 hexadecimal digits (clause 12.7).
    pub fn snpn(mcc: &str, mnc: &str, nid: &str) -> Result<Self, Error> {
        if !hex_digits(nid, 11) {
            return Err(Error::Invalid("NID"));
        }
        Ok(Self {
            nid: Some(nid.into()),
            ..Self::plmn(mcc, mnc)?
        })
    }

    pub fn mcc(&self) -> &str {
        &self.mcc
    }

    /// Three digits: a 2-digit MNC has a leading zero, which the realm does not tell apart.
    pub fn mnc(&self) -> &str {
        &self.mnc
    }

    pub fn nid(&self) -> Option<&str> {
        self.nid.as_deref()
    }

    /// `[nid<NID>.]mnc<MNC>.mcc<MCC>.3gppnetwork.org`
    fn domain(&self) -> String {
        let nid = self
            .nid
            .as_ref()
            .map(|n| format!("nid{n}."))
            .unwrap_or_default();
        format!("{nid}mnc{}.mcc{}{SUFFIX}", self.mnc, self.mcc)
    }

    /// Reads what [`Self::domain`] writes, from a lower-cased realm.
    fn from_domain(domain: &str) -> Option<Self> {
        let body = domain.strip_suffix(SUFFIX)?;
        let (nid, body) = match body.strip_prefix("nid") {
            Some(rest) => {
                let (nid, body) = rest.split_once('.')?;
                (Some(nid), body)
            }
            None => (None, body),
        };
        let (mnc, mcc) = body.split_once('.')?;
        let (mnc, mcc) = (mnc.strip_prefix("mnc")?, mcc.strip_prefix("mcc")?);
        if !digits(mnc, 3..=3) {
            return None;
        }
        match nid {
            Some(nid) => Self::snpn(mcc, mnc, nid).ok(),
            None => Self::plmn(mcc, mnc).ok(),
        }
    }
}

/// What a realm stands for. The NID is given in lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Realm {
    /// `nai.epc.…`: the root NAI of access to the EPC (19.3.2).
    Epc(Network),
    /// `sos.nai.epc.…`: IMSI-based emergency access to the EPC (19.3.9).
    EpcEmergency(Network),
    /// `5gc.…`: the realm of a SUPI or SUCI (28.2).
    FiveGc(Network),
    /// `[tngfid<ID>.]nai.5gc.…`: registration over trusted access (28.7.6).
    Trusted {
        network: Network,
        /// Lower case.
        tngf: Option<String>,
    },
    /// `nai.5gc-nn.…`: a device without 5G NAS over trusted access (28.7.7).
    N5cw(Network),
    /// `5gc-nswo.…`: 5G non-seamless WLAN offload (28.7.12). `5g-nswo`, as 28.7.9.2 writes it for an SNPN, is read too.
    Nswo(Network),
    /// `unreachable.3gppnetwork.org`: the alternative NAI (28.7.5).
    Unreachable,
    /// `sos.invalid`: emergency access without an IMSI (28.7.4).
    SosInvalid,
    Other,
}

impl Realm {
    pub fn parse(realm: &str) -> Self {
        let lower = realm.to_ascii_lowercase();
        match lower.as_str() {
            "unreachable.3gppnetwork.org" => return Self::Unreachable,
            "sos.invalid" => return Self::SosInvalid,
            _ => {}
        }
        type Kind = fn(Network) -> Realm;
        let kinds: [(&str, Kind); 6] = [
            ("sos.nai.epc.", Self::EpcEmergency),
            ("nai.epc.", Self::Epc),
            ("nai.5gc-nn.", Self::N5cw),
            ("5gc-nswo.", Self::Nswo),
            ("5g-nswo.", Self::Nswo),
            ("5gc.", Self::FiveGc),
        ];
        for (prefix, kind) in kinds {
            if let Some(network) = lower.strip_prefix(prefix).and_then(Network::from_domain) {
                return kind(network);
            }
        }
        let (tngf, rest) = match lower.strip_prefix("tngfid") {
            Some(r) => match r.split_once('.') {
                Some((id, rest)) if !id.is_empty() => (Some(id.to_owned()), rest),
                _ => return Self::Other,
            },
            None => (None, lower.as_str()),
        };
        match rest.strip_prefix("nai.5gc.").and_then(Network::from_domain) {
            Some(network) => Self::Trusted { network, tngf },
            None => Self::Other,
        }
    }
}

/// The EAP method a root, pseudonym or re-authentication username is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Aka,
    AkaPrime,
}

/// The temporary or permanent identity a username of access to the EPC holds, after its leading digit (19.3.2, 19.3.4, 19.3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpcIdentity {
    Permanent,
    Pseudonym,
    Reauthentication,
}

/// A 5G-GUTI as a username (28.7.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guti {
    pub tmsi: u32,
    pub pointer: u8,
    /// 10 bits.
    pub set: u16,
    pub region: u8,
}

impl Guti {
    /// `tmsi<8 hex>.pt<2 hex>.set<3 hex>.region<2 hex>`
    pub fn username(&self) -> Result<String, Error> {
        if self.pointer > 0x3F || self.set > 0x3FF {
            return Err(Error::Invalid("AMF pointer or set ID"));
        }
        Ok(format!(
            "tmsi{:08x}.pt{:02x}.set{:03x}.region{:02x}",
            self.tmsi, self.pointer, self.set, self.region
        ))
    }

    fn parse(username: &str) -> Option<Self> {
        let lower = username.to_ascii_lowercase();
        let mut parts = lower.split('.');
        let mut field = |label: &str, length| {
            let v = parts.next()?.strip_prefix(label)?;
            hex_digits(v, length)
                .then(|| u32::from_str_radix(v, 16).ok())
                .flatten()
        };
        let guti = Self {
            tmsi: field("tmsi", 8)?,
            pointer: u8::try_from(field("pt", 2)?).ok()?,
            set: u16::try_from(field("set", 3)?).ok()?,
            region: u8::try_from(field("region", 2)?).ok()?,
        };
        (parts.next().is_none() && guti.pointer <= 0x3F && guti.set <= 0x3FF).then_some(guti)
    }
}

/// What a username says. The priority suffix (`#hpa`, `#mps`) is not part of it: see [`Nai::priority`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum User<'a> {
    /// Only read when the home realm is one of access to the EPC. `value` is the IMSI of a permanent identity.
    Epc {
        method: Method,
        identity: EpcIdentity,
        value: &'a str,
    },
    /// `imei<IMEI>`, in the `sos.invalid` realm.
    EmergencyImei(&'a str),
    /// `mac<12 hex digits>`, in the `sos.invalid` realm.
    EmergencyMac(&'a str),
    Guti(Guti),
    /// `type….rid….schid….…`: read it with `sec-suci`.
    Suci(&'a str),
    /// Any other, the empty username of an anonymous identity included.
    Other(&'a str),
}

/// A NAI: `[realm!…]username@realm` (RFC 7542). Several leading realms are the decoration of 19.3.3 and 28.7.9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nai {
    decoration: Vec<String>,
    username: String,
    realm: String,
}

impl Nai {
    /// Reads a NAI. The username may be empty; the realm and the decoration realms may not.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let (user, realm) = text.rsplit_once('@').ok_or(Error::Invalid("NAI realm"))?;
        let mut parts: Vec<String> = user.split('!').map(str::to_owned).collect();
        let username = parts.pop().unwrap_or_default();
        if realm.is_empty() || parts.iter().any(String::is_empty) || username.contains('@') {
            return Err(Error::Invalid("NAI"));
        }
        Ok(Self {
            decoration: parts,
            username,
            realm: realm.into(),
        })
    }

    /// A NAI without decoration. The username and realm must not hold the separators.
    pub fn new(username: &str, realm: &str) -> Result<Self, Error> {
        if username.contains(['@', '!']) || realm.contains(['@', '!']) {
            return Err(Error::Invalid("NAI"));
        }
        Self::parse(&format!("{username}@{realm}"))
    }

    fn epc_username(method: Method, identity: EpcIdentity, value: &str) -> Result<String, Error> {
        let digit = match (identity, method) {
            (EpcIdentity::Permanent, Method::Aka) => '0',
            (EpcIdentity::Permanent, Method::AkaPrime) => '6',
            (EpcIdentity::Pseudonym, Method::Aka) => '2',
            (EpcIdentity::Pseudonym, Method::AkaPrime) => '7',
            (EpcIdentity::Reauthentication, Method::Aka) => '4',
            (EpcIdentity::Reauthentication, Method::AkaPrime) => '8',
        };
        let ok = match identity {
            EpcIdentity::Permanent => digits(value, 6..=15),
            _ => !value.is_empty() && !value.contains('#'),
        };
        if !ok {
            return Err(Error::Invalid("EPC identity"));
        }
        Ok(format!("{digit}{value}"))
    }

    /// The root, pseudonym or re-authentication NAI of access to the EPC (19.3.2, 19.3.4, 19.3.5). `value` is the IMSI of a
    /// permanent identity, otherwise the identity the AAA server gave.
    pub fn epc(
        method: Method,
        identity: EpcIdentity,
        value: &str,
        home: &Network,
    ) -> Result<Self, Error> {
        let user = Self::epc_username(method, identity, value)?;
        Self::new(&user, &format!("nai.epc.{}", home.domain()))
    }

    /// The IMSI-based emergency NAI (19.3.9).
    pub fn epc_emergency(method: Method, imsi: &str, home: &Network) -> Result<Self, Error> {
        let user = Self::epc_username(method, EpcIdentity::Permanent, imsi)?;
        Self::new(&user, &format!("sos.nai.epc.{}", home.domain()))
    }

    /// The emergency NAI of a UE without an IMSI (19.3.6, 28.7.4).
    pub fn emergency_imei(imei: &str) -> Result<Self, Error> {
        if !digits(imei, 14..=16) {
            return Err(Error::Invalid("IMEI"));
        }
        Self::new(&format!("imei{imei}"), "sos.invalid")
    }

    /// The same for a UE without an IMEI: the MAC address.
    pub fn emergency_mac(mac: [u8; 6]) -> Self {
        let hex: String = mac.iter().map(|b| format!("{b:02X}")).collect();
        Self {
            decoration: Vec::new(),
            username: format!("mac{hex}"),
            realm: "sos.invalid".into(),
        }
    }

    /// The NAI of registration over trusted access (28.7.6). The username is any non-empty string.
    pub fn trusted(username: &str, network: &Network, tngf: Option<&str>) -> Result<Self, Error> {
        if username.is_empty() {
            return Err(Error::Invalid("username"));
        }
        let tngf = match tngf {
            Some(id)
                if !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                format!("tngfid{id}.")
            }
            Some(_) => return Err(Error::Invalid("TNGF ID")),
            None => String::new(),
        };
        Self::new(username, &format!("{tngf}nai.5gc.{}", network.domain()))
    }

    /// The NAI of a device without 5G NAS (28.7.7): `username` is that of a SUCI NAI or of [`Guti::username`].
    pub fn n5cw(username: &str, network: &Network) -> Result<Self, Error> {
        Self::new(username, &format!("nai.5gc-nn.{}", network.domain()))
    }

    /// The NAI of 5G non-seamless WLAN offload (28.7.12): a SUCI, SUPI or anonymous username.
    pub fn nswo(username: &str, network: &Network) -> Result<Self, Error> {
        Self::new(username, &format!("5gc-nswo.{}", network.domain()))
    }

    /// The alternative NAI (28.7.5).
    pub fn alternative(username: &str) -> Result<Self, Error> {
        if username.is_empty() {
            return Err(Error::Invalid("username"));
        }
        Self::new(username, "unreachable.3gppnetwork.org")
    }

    /// `realm!username@other_realm` (19.3.3, 28.7.9): the realm this NAI has becomes the home realm inside the username part.
    /// Decorating twice gives the double decoration of 19.3.3.
    pub fn decorated(mut self, other_realm: &str) -> Result<Self, Error> {
        if other_realm.is_empty() || other_realm.contains(['@', '!']) {
            return Err(Error::Invalid("realm"));
        }
        let home = std::mem::replace(&mut self.realm, other_realm.into());
        self.decoration.insert(0, home);
        Ok(self)
    }

    /// The realms before the username, outermost first; the last is the home realm.
    pub fn decoration(&self) -> &[String] {
        &self.decoration
    }

    /// The username as written, a priority suffix included.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The realm after `@`: where the NAI is routed to.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The realm of the subscriber: the last decoration realm, or the realm itself.
    pub fn home_realm(&self) -> &str {
        self.decoration.last().unwrap_or(&self.realm)
    }

    pub fn realm_kind(&self) -> Realm {
        Realm::parse(&self.realm)
    }

    /// `hpa` (19.3.10) or `mps` (28.7.6) if the username ends in it.
    pub fn priority(&self) -> Option<&str> {
        let (_, suffix) = self.username.rsplit_once('#')?;
        matches!(suffix, "hpa" | "mps").then_some(suffix)
    }

    pub fn user(&self) -> User<'_> {
        let name = match self.priority() {
            Some(p) => &self.username[..self.username.len() - p.len() - 1],
            None => &self.username,
        };
        if name.starts_with("type") && name.contains(".schid") {
            return User::Suci(name);
        }
        if let Some(guti) = Guti::parse(name) {
            return User::Guti(guti);
        }
        match Realm::parse(self.home_realm()) {
            Realm::SosInvalid => {
                if let Some(imei) = name.strip_prefix("imei").filter(|v| digits(v, 14..=16)) {
                    return User::EmergencyImei(imei);
                }
                if let Some(mac) = name.strip_prefix("mac").filter(|v| hex_digits(v, 12)) {
                    return User::EmergencyMac(mac);
                }
            }
            Realm::Epc(_) | Realm::EpcEmergency(_) => {
                use EpcIdentity::{Permanent, Pseudonym, Reauthentication};
                use Method::{Aka, AkaPrime};
                let read = match name.bytes().next() {
                    Some(b'0') => Some((Aka, Permanent)),
                    Some(b'6') => Some((AkaPrime, Permanent)),
                    Some(b'2') => Some((Aka, Pseudonym)),
                    Some(b'7') => Some((AkaPrime, Pseudonym)),
                    Some(b'4') => Some((Aka, Reauthentication)),
                    Some(b'8') => Some((AkaPrime, Reauthentication)),
                    _ => None,
                };
                if let Some((method, identity)) = read {
                    let value = &name[1..];
                    if identity != Permanent || digits(value, 6..=15) {
                        return User::Epc {
                            method,
                            identity,
                            value,
                        };
                    }
                }
            }
            _ => {}
        }
        User::Other(name)
    }

    /// Appends `#hpa` or `#mps`.
    pub fn with_priority(mut self, suffix: &str) -> Result<Self, Error> {
        if !matches!(suffix, "hpa" | "mps") || self.priority().is_some() {
            return Err(Error::Invalid("priority suffix"));
        }
        self.username.push('#');
        self.username.push_str(suffix);
        Ok(self)
    }

    /// The IDi payload holding this NAI: ID_RFC822_ADDR, as RFC 7296 3.5 says for a NAI with a realm.
    pub fn to_identification(&self) -> Identification {
        Identification::new(Identification::RFC822_ADDR, self.to_string().into_bytes())
    }

    /// Reads the NAI of an IDi payload of type ID_RFC822_ADDR or ID_KEY_ID.
    pub fn from_identification(id: &Identification) -> Result<Self, Error> {
        if !matches!(
            id.id_type,
            Identification::RFC822_ADDR | Identification::KEY_ID
        ) {
            return Err(Error::Invalid("ID type of a NAI"));
        }
        Self::parse(std::str::from_utf8(&id.data).map_err(|_| Error::Invalid("NAI"))?)
    }
}

impl fmt::Display for Nai {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for realm in &self.decoration {
            write!(f, "{realm}!")?;
        }
        write!(f, "{}@{}", self.username, self.realm)
    }
}

/// What the IDr payload of a UE asks the ePDG for (TS 24.302 7.2.2.1, 7.2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Apn<'a> {
    Name(&'a str),
    Emergency,
}

impl<'a> Apn<'a> {
    /// The IDr payload: ID_FQDN.
    pub fn to_identification(&self) -> Result<Identification, Error> {
        let name = match self {
            Self::Name(n) if !n.is_empty() && *n != EMERGENCY_APN => n,
            Self::Name(_) => return Err(Error::Invalid("APN")),
            Self::Emergency => EMERGENCY_APN,
        };
        Ok(Identification::new(
            Identification::FQDN,
            name.as_bytes().to_vec(),
        ))
    }

    /// Reads the IDr payload of a UE.
    pub fn from_identification(id: &'a Identification) -> Result<Self, Error> {
        if id.id_type != Identification::FQDN {
            return Err(Error::Invalid("ID type of an APN"));
        }
        match std::str::from_utf8(&id.data) {
            Ok(EMERGENCY_APN) => Ok(Self::Emergency),
            Ok(name) if !name.is_empty() => Ok(Self::Name(name)),
            _ => Err(Error::Invalid("APN")),
        }
    }
}
