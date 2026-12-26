//! Invitations (`contact.md#invitations`) and `contact` service messages.

use cardinal_crypto::random_bytes;
use cardinal_encoding::{Record, Value};

use crate::endpoint::EndpointAddr;
use crate::ContactError;

/// The invitation kind.
pub const KIND_INVITATION: u64 = 6;

/// An invitation. It is used once (D125): field 6, `uses`, is retired,
/// as field 5 is (D107). A retired key is read as any unknown key is, and
/// is never written (`encoding.md#unknown-fields`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    /// The inviter's identity.
    pub inviter: [u8; 32],
    /// X25519 key of the endpoint.
    pub responder_static: [u8; 32],
    /// An inviter device, or a host. Left out only where the device has no
    /// address anyone nearby can use, beside [`through`](Self::through)
    /// (D344).
    pub endpoint: Option<EndpointAddr>,
    /// The secret mixed into the handshake.
    pub secret: [u8; 16],
    /// The name the inviter suggests for themselves.
    pub name: Option<String>,
    /// Only this identity may use it.
    pub for_identity: Option<[u8; 32]>,
    /// The invitation is between a recovery helper and a guardian of this
    /// identity (`identity.md#how-guardians-act`).
    pub recovery_of: Option<[u8; 32]>,
    /// It is a contact's help for the person `for_identity` names, who has
    /// lost every device (`hosts.md#with-a-contacts-help`, D341).
    pub restore: bool,
    /// A host that passes the session on, for someone far away
    /// (`contact.md#an-invitation-used-from-far-away`, D348;
    /// `hosts.md#a-helper-who-is-far-away`, D343).
    pub through: Option<Through>,
    /// Where else the device [`endpoint`](Self::endpoint) names can be
    /// reached, as inside the house beside its address outside (D387): 0 to
    /// [`MOST_ALSO`].
    pub also: Vec<EndpointAddr>,
}

/// The most further endpoints an [`Invitation`] gives.
pub const MOST_ALSO: usize = 4;

/// The most endpoints a [`Through`] gives.
pub const MOST_THROUGH: usize = 4;

/// A host that passes an invitation's session on to the device that made it
/// (D343).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Through {
    /// Where the host is, 1 to [`MOST_THROUGH`] of them.
    pub endpoints: Vec<EndpointAddr>,
    /// Its X25519 static key.
    pub host: [u8; 32],
    /// A delivery token made for this invitation alone.
    pub token: [u8; 16],
}

impl Through {
    fn to_record(&self) -> Record {
        let at = self.endpoints.iter().map(|e| Value::Record(e.to_record()));
        Record::new()
            .with(1, Value::list(at))
            .with(2, self.host)
            .with(3, self.token)
    }

    fn from_record(r: &Record) -> Result<Through, ContactError> {
        let bad = |_| ContactError::Malformed("a host that passes an invitation on");
        let at = r.record_list(1).map_err(bad)?;
        if at.is_empty() || at.len() > MOST_THROUGH {
            return Err(ContactError::Malformed("how many addresses a host has"));
        }
        Ok(Through {
            endpoints: at.into_iter().map(EndpointAddr::from_record).collect(),
            host: r.bytes_n(2).map_err(bad)?,
            token: r.bytes_n(3).map_err(bad)?,
        })
    }
}

impl Invitation {
    /// A new invitation with a fresh secret.
    pub fn new(
        inviter: [u8; 32],
        responder_static: [u8; 32],
        endpoint: EndpointAddr,
    ) -> Invitation {
        Invitation {
            inviter,
            responder_static,
            endpoint: Some(endpoint),
            secret: random_bytes(),
            name: None,
            for_identity: None,
            recovery_of: None,
            restore: false,
            through: None,
            also: Vec::new(),
        }
    }

    /// The record.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(0, KIND_INVITATION)
            .with(1, self.inviter)
            .with(2, self.responder_static)
            .with_opt(3, self.endpoint.as_ref().map(EndpointAddr::to_record))
            .with(4, self.secret)
            .with_opt(7, self.name.as_deref())
            .with_opt(8, self.for_identity)
            .with_opt(9, self.recovery_of)
            .with_opt(10, self.restore.then_some(true))
            .with_opt(11, self.through.as_ref().map(Through::to_record))
            .with_opt(
                12,
                (!self.also.is_empty()).then(|| {
                    let at = self.also.iter().map(|e| Value::Record(e.to_record()));
                    Value::list(at)
                }),
            )
    }

    /// Reads the record.
    pub fn from_record(r: &Record) -> Result<Invitation, ContactError> {
        let bad = |_| ContactError::Malformed("invitation");
        if r.uint(0).map_err(bad)? != KIND_INVITATION {
            return Err(ContactError::Malformed("not an invitation"));
        }
        let for_identity = r.opt_bytes_n(8).map_err(bad)?;
        let recovery_of = r.opt_bytes_n(9).map_err(bad)?;
        // true or left out: a 0 there is malformed
        let restore = match r.opt_bool(10).map_err(bad)? {
            Some(false) => return Err(ContactError::Malformed("an invitation to restore")),
            is => is.is_some(),
        };
        // a contact's help is for one person, and is no guardians' recovery
        if restore && (for_identity.is_none() || recovery_of.is_some()) {
            return Err(ContactError::Malformed("an invitation to restore"));
        }
        let through = match r.get(11) {
            Some(Value::Record(t)) => Some(Through::from_record(t)?),
            Some(_) => return Err(ContactError::Malformed("invitation")),
            None => None,
        };
        // a guardian's friend's host would say whose persona it is (D348)
        if through.is_some() && recovery_of.is_some() {
            return Err(ContactError::Malformed("an invitation passed on"));
        }
        // and only beside a host may the device's own address be left out
        let endpoint = match r.get(3) {
            None if through.is_some() => None,
            _ => Some(EndpointAddr::from_record(r.record(3).map_err(bad)?)),
        };
        // beside field 3, whose device it is about; left out where there is none
        let also = match r.contains(12) {
            true => r.record_list(12).map_err(bad)?,
            false => Vec::new(),
        };
        if r.contains(12) && (also.is_empty() || also.len() > MOST_ALSO || endpoint.is_none()) {
            return Err(ContactError::Malformed("where else an invitation leads"));
        }
        let also = also.into_iter().map(EndpointAddr::from_record).collect();
        Ok(Invitation {
            inviter: r.bytes_n(1).map_err(bad)?,
            responder_static: r.bytes_n(2).map_err(bad)?,
            endpoint,
            secret: r.bytes_n(4).map_err(bad)?,
            name: match r.opt_text(7).map_err(bad)? {
                // a name that travels is at most 256 bytes (D181)
                Some(n) if !cardinal_encoding::name_fits(n) => {
                    return Err(ContactError::Malformed("a name of more than 256 bytes"))
                }
                n => n.map(str::to_string),
            },
            for_identity,
            recovery_of,
            restore,
            through,
            also,
        })
    }

    /// `cardinal:` followed by the unpadded lowercase base32 of the record.
    pub fn to_text(&self) -> String {
        format!("cardinal:{}", base32_encode(&self.to_record().encode()))
    }

    /// Parses the text form: as written, or all in upper case, as a QR
    /// code's alphanumeric mode carries it, with white space around it;
    /// nothing else (`contact.md#invitations`, D168).
    pub fn from_text(s: &str) -> Result<Invitation, ContactError> {
        let s = s.trim();
        let lower = s.to_ascii_lowercase();
        let s = if s == lower.to_ascii_uppercase() {
            lower.as_str()
        } else {
            s
        };
        let body = s
            .strip_prefix("cardinal:")
            .ok_or(ContactError::Malformed("invitation prefix"))?;
        if body.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(ContactError::Malformed("invitation base32"));
        }
        let bytes = base32_decode(body).ok_or(ContactError::Malformed("invitation base32"))?;
        let r = Record::decode(&bytes).map_err(|_| ContactError::Malformed("invitation"))?;
        Invitation::from_record(&r)
    }
}

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// RFC 4648 base32, lowercase, without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 8 / 5 + 1);
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &b in data {
        acc = (acc << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes [`base32_encode`]'s output (case-insensitive). Rejects
/// non-zero trailing bits.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u64 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let c = c.to_ascii_lowercase();
        let v = ALPHABET.iter().position(|&a| a == c)? as u64;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// `contact` service messages (`contact.md`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactMessage {
    /// `{0: 1, 1: identity id, 2: suggested name}`.
    Hello {
        /// Identity id.
        identity: [u8; 32],
        /// Suggested name.
        name: String,
    },
    /// `{0: 2, 1: sealed genesis entry of the relationship space}`.
    Genesis(Vec<u8>),
    /// `{0: 3}`.
    Done,
    /// `{0: 4, 1: whole device key, 2: proof}`: what a device with no
    /// identity sends first in the session of pairing's step 6 (D201).
    Device {
        /// The whole key, ML-DSA-44.
        key: Vec<u8>,
        /// Its proof of possession, for joining at the power of step 5.
        proof: Vec<u8>,
    },
}

impl ContactMessage {
    /// The record.
    pub fn to_record(&self) -> Record {
        match self {
            ContactMessage::Hello { identity, name } => Record::new()
                .with(0, 1u64)
                .with(1, *identity)
                .with(2, name.as_str()),
            ContactMessage::Genesis(g) => Record::new().with(0, 2u64).with(1, g.clone()),
            ContactMessage::Done => Record::new().with(0, 3u64),
            ContactMessage::Device { key, proof } => Record::new()
                .with(0, 4u64)
                .with(1, key.clone())
                .with(2, proof.clone()),
        }
    }

    /// Reads the record.
    pub fn from_record(r: &Record) -> Result<ContactMessage, ContactError> {
        let bad = |_| ContactError::Malformed("contact message");
        Ok(match r.uint(0).map_err(bad)? {
            1 => ContactMessage::Hello {
                identity: r.bytes_n(1).map_err(bad)?,
                name: {
                    let n = r.opt_text(2).map_err(bad)?.unwrap_or_default();
                    // a name that travels is at most 256 bytes (D181)
                    if !cardinal_encoding::name_fits(n) {
                        return Err(ContactError::Malformed("a name of more than 256 bytes"));
                    }
                    n.to_string()
                },
            },
            2 => ContactMessage::Genesis(r.bytes(1).map_err(bad)?.to_vec()),
            3 => ContactMessage::Done,
            4 => ContactMessage::Device {
                key: r.bytes(1).map_err(bad)?.to_vec(),
                proof: r.bytes(2).map_err(bad)?.to_vec(),
            },
            _ => return Err(ContactError::Malformed("contact op")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_link::CarrierKind;

    #[test]
    fn base32() {
        // RFC 4648 test vectors, lowercased and unpadded.
        for (i, o) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(base32_encode(i.as_bytes()), o);
            assert_eq!(base32_decode(o).unwrap(), i.as_bytes());
        }
        assert!(base32_decode("mz").is_none(), "non-zero trailing bits");
        assert!(base32_decode("m1").is_none());
    }

    #[test]
    fn invitation_text_round_trip() {
        let mut inv = Invitation::new(
            [1; 32],
            [2; 32],
            EndpointAddr::new(CarrierKind::Udp, "192.0.2.9:4433".parse().unwrap()),
        );
        inv.name = Some("Ana".into());
        inv.for_identity = Some([3; 32]);
        inv.recovery_of = Some([5; 32]);
        let t = inv.to_text();
        assert!(t.starts_with("cardinal:"));
        assert!(t.len() < 320, "{}", t.len());
        assert_eq!(Invitation::from_text(&t).unwrap(), inv);
        for m in [
            ContactMessage::Hello {
                identity: [4; 32],
                name: "Ben".into(),
            },
            ContactMessage::Genesis(vec![1, 2, 3]),
            ContactMessage::Done,
        ] {
            assert_eq!(ContactMessage::from_record(&m.to_record()).unwrap(), m);
        }
    }

    /// D341: field 10 is true only with field 8 and without field 9; an
    /// invitation that is not a contact's help does not carry it.
    #[test]
    fn a_contacts_help_is_for_one_person_and_no_recovery() {
        let mut inv = Invitation::new(
            [1; 32],
            [2; 32],
            EndpointAddr::new(CarrierKind::Udp, "192.0.2.9:4433".parse().unwrap()),
        );
        assert!(inv.to_record().get(10).is_none());
        inv.restore = true;
        assert!(Invitation::from_text(&inv.to_text()).is_err(), "for nobody");
        inv.for_identity = Some([3; 32]);
        assert_eq!(Invitation::from_text(&inv.to_text()).unwrap(), inv);
        inv.recovery_of = Some([5; 32]);
        assert!(Invitation::from_text(&inv.to_text()).is_err());
        // true or left out: written false it is malformed
        inv.recovery_of = None;
        inv.restore = false;
        assert_eq!(Invitation::from_record(&inv.to_record()).unwrap(), inv);
        let said = inv.to_record().with(10, false);
        assert!(Invitation::from_record(&said).is_err());
    }

    /// D387: field 12 gives 1 to 4 more endpoints of the device field 3
    /// names, and stands only beside it. A reader from before it passes over
    /// it, as over any key it does not know.
    #[test]
    fn an_invitation_says_where_else_its_device_is() {
        let at = |a: [u8; 4]| {
            let addr = std::net::SocketAddr::from((a, 7171));
            EndpointAddr::new(CarrierKind::Udp, addr)
        };
        let mut inv = Invitation::new([1; 32], [2; 32], at([192, 0, 2, 9]));
        assert!(
            !inv.to_record().contains(12),
            "left out where there is none"
        );
        inv.also = vec![at([10, 0, 0, 9])];
        let back = |i: &Invitation| Invitation::from_text(&i.to_text());
        assert_eq!(back(&inv).unwrap(), inv);
        inv.also = vec![at([10, 0, 0, 9]); MOST_ALSO];
        assert_eq!(back(&inv).unwrap(), inv);
        inv.also.push(at([10, 0, 0, 8]));
        assert!(back(&inv).is_err(), "too many");
        inv.also.clear();
        let none = inv.to_record().with(12, Value::list(Vec::<Value>::new()));
        assert!(Invitation::from_record(&none).is_err(), "written empty");
        assert!(Invitation::from_record(&inv.to_record().with(12, 1u64)).is_err());
        // no address of its own, and so nowhere else either
        inv.endpoint = None;
        inv.through = Some(Through {
            endpoints: vec![at([192, 0, 2, 7])],
            host: [6; 32],
            token: [7; 16],
        });
        assert!(back(&inv).is_ok());
        inv.also = vec![at([10, 0, 0, 9])];
        assert!(back(&inv).is_err());
    }

    /// D343, D344: field 11 stands only beside field 10, gives 1 to 4
    /// endpoints, and lets field 3 be left out; nothing else does.
    #[test]
    fn a_host_passes_on_all_but_a_recoverys_invitation() {
        let at = |n: u8| {
            let addr = std::net::SocketAddr::from(([192, 0, 2, n], 7171));
            EndpointAddr::new(CarrierKind::Udp, addr)
        };
        let mut inv = Invitation::new([1; 32], [2; 32], at(9));
        inv.for_identity = Some([3; 32]);
        inv.restore = true;
        inv.through = Some(Through {
            endpoints: vec![at(7)],
            host: [6; 32],
            token: [7; 16],
        });
        let back = |i: &Invitation| Invitation::from_text(&i.to_text());
        assert_eq!(back(&inv).unwrap(), inv);
        inv.endpoint = None;
        assert_eq!(back(&inv).unwrap(), inv, "no address of its own");
        let mut wrong = inv.clone();
        wrong.restore = false;
        assert_eq!(back(&wrong).unwrap(), wrong, "an ordinary one");
        wrong.for_identity = None;
        assert_eq!(back(&wrong).unwrap(), wrong, "for anyone");
        wrong.recovery_of = Some([5; 32]);
        assert!(back(&wrong).is_err(), "a recovery's");
        wrong = inv.clone();
        wrong.through = None;
        assert!(back(&wrong).is_err(), "no way to it at all");
        for n in [0, MOST_THROUGH + 1] {
            let mut wrong = inv.clone();
            wrong.through.as_mut().unwrap().endpoints = vec![at(7); n];
            assert!(back(&wrong).is_err(), "{n} addresses");
        }
        for (key, value) in [(2u64, vec![6u8; 31]), (3, vec![7u8; 15])] {
            let t = inv.through.as_ref().unwrap().to_record().with(key, value);
            let r = inv.to_record().with(11, t);
            assert!(Invitation::from_record(&r).is_err());
        }
        assert!(Invitation::from_record(&inv.to_record().with(11, 1u64)).is_err());
    }

    /// D181: a name that travels, in an invitation or a hello, is at most
    /// 256 bytes of UTF-8; a longer one is malformed, never cut short.
    #[test]
    fn a_name_of_more_than_256_bytes_is_malformed() {
        let mut inv = Invitation::new(
            [1; 32],
            [2; 32],
            EndpointAddr::new(CarrierKind::Udp, "192.0.2.9:4433".parse().unwrap()),
        );
        // 85 characters of three bytes each, and one more of one
        let at_most = "\u{0E01}".repeat(85) + "a";
        assert_eq!(at_most.len(), 256);
        let over = at_most.clone() + "b";
        inv.name = Some(at_most.clone());
        assert!(Invitation::from_record(&inv.to_record()).is_ok());
        inv.name = Some(over.clone());
        assert!(Invitation::from_record(&inv.to_record()).is_err());
        for (name, ok) in [(at_most, true), (over, false)] {
            let hello = ContactMessage::Hello {
                identity: [4; 32],
                name,
            };
            assert_eq!(ContactMessage::from_record(&hello.to_record()).is_ok(), ok);
        }
    }

    /// D168 #9 (`contact.md#invitations`): the text is also read in upper
    /// case, as a QR code's alphanumeric mode carries it, and with white
    /// space around it; nothing else, so a mix of cases is not read.
    #[test]
    fn invitation_text_is_read_in_upper_case_and_trimmed_and_nothing_else() {
        let inv = Invitation::new(
            [1; 32],
            [2; 32],
            EndpointAddr::new(CarrierKind::Udp, "192.0.2.9:4433".parse().unwrap()),
        );
        let t = inv.to_text();
        assert_eq!(Invitation::from_text(&t.to_ascii_uppercase()).unwrap(), inv);
        let spaced = format!(" \n\t{}\r\n ", t.to_ascii_uppercase());
        assert_eq!(Invitation::from_text(&spaced).unwrap(), inv);
        assert_eq!(Invitation::from_text(&format!("  {t}\n")).unwrap(), inv);
        // a mix of cases, in the prefix or the rest, is neither form
        let at = 9 + t[9..].find(|c: char| c.is_ascii_lowercase()).unwrap();
        let mut mixed = t.clone();
        mixed.replace_range(at..at + 1, &t[at..at + 1].to_ascii_uppercase());
        assert!(Invitation::from_text(&mixed).is_err());
        let prefix = format!("CARDINAL:{}", &t["cardinal:".len()..]);
        assert!(Invitation::from_text(&prefix).is_err());
        let rest = format!("cardinal:{}", t["cardinal:".len()..].to_ascii_uppercase());
        assert!(Invitation::from_text(&rest).is_err());
        // white space inside is no part of either
        let inside = format!("{} {}", &t[..20], &t[20..]);
        assert!(Invitation::from_text(&inside).is_err());
    }

    /// D125 (`contact.md#invitations`): an invitation is used once, and
    /// field 6, `uses`, is retired. One that carries it, or the retired
    /// field 5, reads as if it did not; neither is ever written.
    #[test]
    fn retired_fields_are_read_as_unknown_and_never_written() {
        let inv = Invitation::new(
            [1; 32],
            [2; 32],
            EndpointAddr::new(CarrierKind::Udp, "192.0.2.9:4433".parse().unwrap()),
        );
        let r = inv.to_record();
        assert_eq!(r.keys().collect::<Vec<_>>(), [0, 1, 2, 3, 4]);
        let old = r.clone().with(5, [9u8; 16]).with(6, 5u64);
        assert_eq!(Invitation::from_record(&old).unwrap(), inv);
        assert_eq!(Invitation::from_record(&old).unwrap().to_record(), r);
    }

    /// D68 (`hosts.md#grants`). An invitation whose endpoint this version
    /// cannot use is not malformed: it reads, says so by giving no address,
    /// and is passed on as it came.
    #[test]
    fn an_endpoint_that_cannot_be_used_does_not_make_an_invitation_malformed() {
        let radio = Record::new()
            .with(1, [0x52u8; 8])
            .with(2, "anything its document says");
        let other_network = Record::new()
            .with(1, 1u64)
            .with(2, vec![7u8; 6])
            .with(3, 7171u64);
        for endpoint in [radio, other_network] {
            let r = Record::new()
                .with(0, KIND_INVITATION)
                .with(1, [1u8; 32])
                .with(2, [2u8; 32])
                .with(3, endpoint)
                .with(4, [4u8; 16]);
            let inv = Invitation::from_record(&r).expect("it is taken for malformed");
            assert_eq!(inv.endpoint.as_ref().unwrap().socket_addr(), None);
            assert_eq!(inv.to_record(), r);
        }
    }
}
