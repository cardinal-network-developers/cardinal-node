//! Reaching a device of this person's that cannot be reached directly
//! (`hosts.md#rendezvous`, `hosts.md#relay`,
//! `hosts.md#help-from-a-persons-own-devices`).
//!
//! Devices are known by their keys, and any of them may move or sit behind a
//! NAT. Each one presents itself to the others it has a session with. A
//! device looking for another asks them, and whichever has a session with
//! both tells each where it sees the other. They send to each other at the
//! same moment, which opens a way through most NATs. If nothing comes of that
//! in three seconds, one of them asks a device to relay. The session is end to
//! end either way, and a direct one takes over as soon as there is one.
//!
//! None of this needs a host, only a device with a session to both. A host is
//! what is there when nothing else is, for a device with no session at all, and
//! a device reaches one only at an address it has seen: names stay on the
//! recovery sheet.
//!
//! A trusted contact's device does the same through the hosts that contact's
//! reach node names, with the token it gives. The host asks the person's
//! devices first, and names only those that agree, so a token says nothing of
//! who is online to anyone they would not talk to.
//!
//! Contacts are looked for hard while in use (`sync.md#neighbours`): when
//! this person turns to them, or has news for them, and a while after; the
//! rest of the time a known path to each of their devices is kept
//! (`known.rs`, D86). A
//! person's own devices help with them too, the ones they are in touch with,
//! so someone with no host of their own stays in touch with a few contacts'
//! always-on devices and is found through those.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_crypto::{derive, random_bytes, HybridPublicKey, Purpose};
use cardinal_encoding::{Record, Value};
use cardinal_identity::KeyId;
use cardinal_link::{CarrierKind, LinkError, Priority, Service, Session, Stream, Target};
use cardinal_space::relationship::Reach;
use cardinal_space::SpaceId;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::core::short;
use crate::daemon::{Daemon, PeerKind};
use crate::mailbox::Token;

/// How long two devices get to reach each other before they relay.
const PUNCH_WITHIN: Duration = Duration::from_secs(3);
/// How long a host gets to answer.
const CALL_WITHIN: Duration = Duration::from_secs(5);
/// How often a device tells a host its addresses again: they can change.
const PRESENT_EVERY: Duration = Duration::from_secs(120);
/// How often a device asks its hosts about devices it cannot reach.
const ASK_EVERY: Duration = Duration::from_secs(10);
/// How often it looks for a direct way to one it reaches through a host.
const ASK_RELAYED_EVERY: Duration = Duration::from_secs(60);
/// The longest message here: a device's addresses, for each device present.
const MAX_MESSAGE: usize = 64 * 1024;
/// The most local addresses a device can report.
const MAX_LOCAL: usize = 8;
/// The most devices a device can tell of in one message.
const MAX_DEVICES: usize = 64;
/// How long a host waits for a person's devices to agree to a token holder:
/// anything but a yes in that time is a no.
const ANSWER_WITHIN: Duration = Duration::from_secs(1);
/// How long a device's agreement lets a token holder ask for a relay to it.
const AGREED_FOR: Duration = Duration::from_secs(60);
/// The least time between asks with one token: each one wakes the person's
/// devices.
const TOKEN_ASK_GAP: Duration = Duration::from_secs(1);
/// How often to look for a trusted contact this device cannot reach.
const REACH_EVERY: Duration = Duration::from_secs(30);
/// The person turning to a contact dials them at most this often.
const TURNED_EVERY: Duration = Duration::from_secs(30);
/// How long a contact stays in use after this person last turned to them,
/// or they rang: while they are, their devices are looked for.
const IN_USE_FOR: Duration = Duration::from_secs(600);
/// How many contacts' always-on devices a person with no host of their own
/// stays in touch with (`hosts.md#staying-reachable`).
const STANDING: usize = 3;
/// The most devices a contact's host may name: a log can name any number,
/// and each one named is sent to.
const MAX_FOUND: usize = 8;
/// The least time between looks for one contact, when a call wants them now.
const REACH_GAP: Duration = Duration::from_secs(5);
/// How long a call waits for a contact to be found.
const REACH_WITHIN: Duration = Duration::from_secs(12);
/// How far apart a contact's devices can have this one send to an address
/// they name: each time is a few handshake packets to wherever they say.
const PUNCH_FOR_CONTACT_EVERY: Duration = Duration::from_secs(5);
/// How lately a session must have been heard from to count as alive when
/// someone says the device at its other end is looking for this one.
const HEARD_LATELY: Duration = Duration::from_secs(5);
/// How often a contact is tried at one address their tag was seen at.
const NEARBY_EVERY: Duration = Duration::from_secs(10);
/// How many tries nearby one contact gets in a minute, at any addresses.
const NEARBY_PER_MINUTE: usize = 3;
/// The most nearby tries kept for each contact's trail.
const NEARBY_KEPT: usize = 20;
/// How long a look waits for a host in use for something else.
const HOST_IN_USE_FOR: Duration = Duration::from_secs(5);

const OP_ERROR: u64 = 0;
const OP_PRESENT: u64 = 1;
const OP_CONNECT: u64 = 2;
const OP_INCOMING: u64 = 3;
const OP_ADDRESSES: u64 = 4;
const OP_ANSWER: u64 = 5;
const OP_RELAY: u64 = 1;
const OP_RELAYED: u64 = 2;
// Error codes (`hosts.md#service-messages`): 1 not permitted, 2 full,
// 3 unknown, 4 malformed, and no others. A device that is not there, or
// that did not agree, is one unknown here (`hosts.md#relay`); a host that
// carries nothing more now, or has been asked too often, is full.
const NOT_PERMITTED: u64 = 1;
const FULL: u64 = 2;
const UNKNOWN: u64 = 3;
const MALFORMED: u64 = 4;

/// An endpoint's carrier: `hosts.md#grants`.
const UDP: u64 = 1;
const TCP: u64 = 2;
/// The field of a device's local addresses, in what is said of it.
const LOCAL: u64 = 4;
/// The field of `answer` that says the device agrees to be relayed to
/// through the host and no more: the host gives neither its address nor
/// the holder's (D327; proposed for `hosts.md#rendezvous`).
const ANSWER_THROUGH: u64 = 3;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A static key: who a session is with.
type Static = [u8; 32];

/// What a device answered a token holder: itself, yes or no, and whether
/// only through the host (D327).
type Answer = (Static, bool, bool);

/// The asks waiting for answers, each with its number.
type Waiting = Vec<(u64, mpsc::UnboundedSender<Answer>)>;

/// What this device keeps about rendezvous, as a device and as a host.
#[derive(Default)]
pub struct Rendezvous {
    /// As a host: the devices present, by static key.
    present: Mutex<HashMap<[u8; 32], Presence>>,
    /// As a host: the channels it forwards, and the two devices of each.
    /// One for each pair, so at most as many as a person has pairs.
    channels: Mutex<HashMap<u32, [[u8; 32]; 2]>>,
    /// When this device last presented itself to each of its devices.
    presented: Mutex<HashMap<[u8; 32], Instant>>,
    /// The devices being reached right now, and at what addresses. A device
    /// that moved meanwhile has others, and those must not wait.
    meeting: Mutex<HashSet<(KeyId, Vec<SocketAddr>)>>,
    /// When this device last asked its hosts.
    asked: Mutex<Option<Instant>>,
    /// As a host: the token holders waiting for a person's devices to agree,
    /// by the holder's static key, and where the answers go.
    answers: Mutex<HashMap<Static, Waiting>>,
    /// As a host: a number for each ask, so two from one holder keep apart.
    asks: std::sync::atomic::AtomicU64,
    /// As a host: which device agreed to which token holder, and when.
    agreed: Mutex<HashMap<(Static, Static), Instant>>,
    /// As a host: when each holder last asked with each token. Per holder, so
    /// someone else with the same token cannot keep the holder waiting; a
    /// token holds only so many sessions at once.
    token_asked: Mutex<HashMap<(Token, Static), Instant>>,
    /// As this person's own host: what is left today of each token's relay
    /// bytes (`hosts.md#relay`), by token and day.
    token_relay: Mutex<HashMap<(Token, u64), Arc<std::sync::atomic::AtomicU64>>>,
    /// Sessions with contacts' hosts that relays to them run through, by
    /// host, and whose host each is.
    paths: Mutex<HashMap<Static, (Static, Session)>>,
    /// The hosts of others' that this device has a session with to be
    /// passed on by, until it is or cannot be ([`AtHost`]).
    asked_at: Mutex<HashSet<Static>>,
    /// When each contact was last looked for.
    looked: Mutex<HashMap<[u8; 32], Instant>>,
    /// What the last look for a contact went without ([`look_again`]).
    lacked: Mutex<HashMap<[u8; 32], Lacked>>,
    /// The contacts being looked for right now.
    looking: Mutex<HashSet<[u8; 32]>>,
    /// When this person last turned to each contact, and when that was last
    /// saved, as seconds since 1970.
    pub(crate) in_use: Mutex<HashMap<[u8; 32], (Instant, u64)>>,
    /// The contacts this person turned to since the reconnect loop last
    /// looked, and the loop's wakeup: they are dialled at once, also by a
    /// device that dials nothing on a timer (D86).
    pub(crate) turned_to: Mutex<HashSet<[u8; 32]>>,
    pub(crate) turned: tokio::sync::Notify,
    /// When each contact was last dialled for being turned to: a
    /// conversation left open turns to them again and again, and that is
    /// one dial in [`TURNED_EVERY`].
    turned_at: Mutex<HashMap<[u8; 32], Instant>>,
    /// Where that is kept, so a device restarted mid-conversation still
    /// looks for whom it was talking to.
    in_use_path: Option<PathBuf>,
    /// The contacts this device has known of: one it learns of, made on
    /// another of the person's devices or before this one joined, is in use
    /// for a while, as one met here is.
    known: Mutex<HashSet<[u8; 32]>>,
    /// Contacts' devices whose session did not answer when asked, by static
    /// key: looked for as if there were none, until a new one opens.
    suspect: Mutex<HashSet<[u8; 32]>>,
    /// When a contact's device last had this one send to an address it named.
    punched_for: Mutex<HashMap<[u8; 32], Instant>>,
    /// How each contact was last looked for, and their sessions coming and
    /// going: what `contact-status` shows.
    trails: Mutex<HashMap<[u8; 32], Trail>>,
    /// When each contact was last tried at an address whose advertisement
    /// carried their tag (D74): at most once in [`NEARBY_EVERY`].
    nearby: Mutex<HashMap<([u8; 32], String), Instant>>,
    /// When each contact was tried nearby in the last minute, whatever the
    /// address, by carrier: at most [`NEARBY_PER_MINUTE`] on each. A tag can
    /// be replayed anywhere, and that is to cost a try and no more, and a
    /// tag replayed over Bluetooth does not use up the tries on the LAN.
    nearby_tries: Mutex<HashMap<([u8; 32], Carrier), Tries>>,
    /// The contacts being tried nearby right now, by carrier: apart from the
    /// looks through hosts, which a replayed tag must not keep from running.
    nearby_going: Mutex<HashSet<([u8; 32], Carrier)>>,
    /// Places where a contact's tag led to a session: tried again there
    /// whatever the minute's tries, at most [`NEARBY_REACHED`] kept.
    nearby_reached: Mutex<std::collections::VecDeque<([u8; 32], String)>>,
}

/// When something was tried in the last minute.
type Tries = std::collections::VecDeque<Instant>;

/// Which way a contact's tag was seen: each has its own tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Carrier {
    /// The local network.
    Lan,
    /// Bluetooth.
    Ble,
}

/// The most places kept where a tag led to a session.
const NEARBY_REACHED: usize = 64;

/// The most sessions opening and closing kept for each contact.
const EVENTS: usize = 20;
/// The most steps kept of one look.
const STEPS: usize = 40;

/// One thing that happened in reaching a contact.
#[derive(Clone, Debug)]
pub struct Step {
    /// When, in milliseconds since 1970.
    pub at: u64,
    /// Whether it worked, where that means anything.
    pub ok: Option<bool>,
    /// What happened, in words.
    pub text: String,
}

/// What is kept of reaching one contact.
#[derive(Clone, Debug, Default)]
pub struct Trail {
    /// The steps of the latest look, in order.
    pub look: Vec<Step>,
    /// How many looks since a session with them last opened.
    pub looks: u64,
    /// When the first of those was, in milliseconds since 1970.
    pub looking_since: Option<u64>,
    /// Their sessions opening and closing, the newest last.
    pub events: std::collections::VecDeque<Step>,
    /// Tries at an address where their tag was seen on the local network
    /// (D74), the newest last: apart from the looks, which a tag seen does
    /// not overwrite.
    pub nearby: std::collections::VecDeque<Step>,
}

fn unix_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |t| t.as_millis() as u64)
}

fn in_use_for() -> Duration {
    std::env::var("CARDINAL2_TEST_IN_USE_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(IN_USE_FOR, Duration::from_secs)
}

/// What is kept of the contacts in use, and of those this device knows.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct InUseFile {
    #[serde(default)]
    in_use: HashMap<String, u64>,
    #[serde(default)]
    known: Vec<String>,
}

fn unix_now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |t| t.as_secs())
}

/// How often one contact's use is saved: only roughly, for after a restart.
const SAVE_USE_EVERY: u64 = 60;

impl Rendezvous {
    /// Whether a contact may be tried where their tag was seen, noting the
    /// try: once in [`NEARBY_EVERY`] at one place, and, at places not
    /// `known` (where no session was reached before), [`NEARBY_PER_MINUTE`]
    /// times a minute on each carrier.
    fn may_try_nearby(&self, who: [u8; 32], carrier: Carrier, place: &str, known: bool) -> bool {
        let mut tried = lock(&self.nearby);
        let recent = tried
            .get(&(who, place.to_owned()))
            .is_some_and(|t| t.elapsed() < NEARBY_EVERY);
        if recent {
            return false;
        }
        if !known {
            let mut tries = lock(&self.nearby_tries);
            tries.retain(|_, q| {
                q.back()
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
            });
            let mine = tries.entry((who, carrier)).or_default();
            while mine
                .front()
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
            {
                mine.pop_front();
            }
            if mine.len() >= NEARBY_PER_MINUTE {
                return false;
            }
            mine.push_back(Instant::now());
        }
        tried.retain(|_, t| t.elapsed() < NEARBY_EVERY);
        tried.insert((who, place.to_owned()), Instant::now());
        true
    }

    /// With what was saved at `path` of the contacts in use.
    pub fn load(path: PathBuf) -> Rendezvous {
        let file: InUseFile = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let known = file
            .known
            .iter()
            .filter_map(|w| hex::decode(w).ok()?.try_into().ok())
            .collect();
        let saved = file.in_use;
        let (now, at) = (Instant::now(), unix_now());
        let in_use = saved
            .into_iter()
            .filter_map(|(who, when)| {
                let who: [u8; 32] = hex::decode(who).ok()?.try_into().ok()?;
                let ago = Duration::from_secs(at.checked_sub(when)?);
                let since = now.checked_sub(ago)?;
                (ago < in_use_for()).then_some((who, (since, when)))
            })
            .collect();
        Rendezvous {
            in_use: Mutex::new(in_use),
            in_use_path: Some(path),
            known: Mutex::new(known),
            ..Default::default()
        }
    }

    /// Notes the contacts this device knows of now, and uses each it did
    /// not know before.
    pub fn knows(&self, contacts: impl IntoIterator<Item = [u8; 32]>) {
        let new: Vec<[u8; 32]> = {
            let mut known = lock(&self.known);
            contacts.into_iter().filter(|c| known.insert(*c)).collect()
        };
        if new.is_empty() {
            return;
        }
        let at = unix_now();
        {
            let mut used = lock(&self.in_use);
            for who in &new {
                used.insert(*who, (Instant::now(), at));
            }
        }
        self.save();
        // and dialled at once, as one turned to is
        lock(&self.turned_to).extend(new);
        self.turned.notify_one();
    }

    /// Saves the contacts in use and those this device knows of.
    fn save(&self) {
        let Some(path) = &self.in_use_path else {
            return;
        };
        let in_use = lock(&self.in_use)
            .iter()
            .filter(|(_, (t, _))| t.elapsed() < in_use_for())
            .map(|(w, (_, s))| (hex::encode(w), *s))
            .collect();
        let known = lock(&self.known).iter().map(hex::encode).collect();
        let b = serde_json::to_vec(&InUseFile { in_use, known }).unwrap_or_default();
        if let Err(e) = crate::paths::write_private(path, &b, 0o600) {
            tracing::debug!("saving the contacts in use: {e}");
        }
    }

    /// This person turned to a contact: opened their conversation, wrote to
    /// them, called, or was rung by them.
    pub fn use_contact(&self, who: &[u8; 32]) {
        let at = unix_now();
        let save = {
            let mut used = lock(&self.in_use);
            let saved = used.get(who).map_or(0, |(_, s)| *s);
            let save = at.saturating_sub(saved) >= SAVE_USE_EVERY;
            used.insert(*who, (Instant::now(), if save { at } else { saved }));
            save
        };
        let again = {
            let mut at = lock(&self.turned_at);
            at.retain(|_, t| t.elapsed() < TURNED_EVERY);
            at.insert(*who, Instant::now()).is_none()
        };
        if again {
            lock(&self.turned_to).insert(*who);
            self.turned.notify_one();
        }
        if save {
            self.save();
        }
    }

    /// A contact's device whose session did not answer: it may be one left
    /// on a network that device has since left.
    pub fn suspect(&self, device: &[u8; 32]) {
        lock(&self.suspect).insert(*device);
    }

    /// A session opened with a device, which answers for it now.
    pub fn opened(&self, device: &[u8; 32]) {
        lock(&self.suspect).remove(device);
    }

    /// Starts a new look for a contact, forgetting the steps of the last.
    fn look_begins(&self, who: &[u8; 32], text: String) {
        let mut trails = lock(&self.trails);
        let t = trails.entry(*who).or_default();
        let at = unix_ms();
        t.look = vec![Step { at, ok: None, text }];
        t.looks += 1;
        t.looking_since.get_or_insert(at);
    }

    /// A step of the look for a contact under way.
    pub(crate) fn step(&self, who: &[u8; 32], ok: Option<bool>, text: String) {
        let mut trails = lock(&self.trails);
        let t = trails.entry(*who).or_default();
        if t.look.len() < STEPS {
            t.look.push(Step {
                at: unix_ms(),
                ok,
                text,
            });
        }
    }

    /// A session with one of a contact's devices opened or closed.
    pub fn event(&self, who: &[u8; 32], opened: bool, text: String) {
        let mut trails = lock(&self.trails);
        let t = trails.entry(*who).or_default();
        if opened {
            t.looks = 0;
            t.looking_since = None;
        }
        t.events.push_back(Step {
            at: unix_ms(),
            ok: Some(opened),
            text,
        });
        while t.events.len() > EVENTS {
            t.events.pop_front();
        }
    }

    /// A try at an address where a contact's tag was seen.
    fn nearby_step(&self, who: &[u8; 32], ok: Option<bool>, text: String) {
        let mut trails = lock(&self.trails);
        let t = trails.entry(*who).or_default();
        t.nearby.push_back(Step {
            at: unix_ms(),
            ok,
            text,
        });
        while t.nearby.len() > NEARBY_KEPT {
            t.nearby.pop_front();
        }
    }

    /// What is kept of reaching a contact.
    pub fn trail(&self, who: &[u8; 32]) -> Trail {
        lock(&self.trails).get(who).cloned().unwrap_or_default()
    }

    /// How long ago a contact was last looked for, and whether a look is
    /// under way.
    pub fn looked(&self, who: &[u8; 32]) -> (Option<Duration>, bool) {
        let ago = lock(&self.looked).get(who).map(Instant::elapsed);
        (ago, lock(&self.looking).contains(who))
    }

    /// How much longer a contact stays in use, if they are.
    pub fn in_use_left(&self, who: &[u8; 32]) -> Option<Duration> {
        let used = lock(&self.in_use);
        let (t, _) = used.get(who)?;
        in_use_for().checked_sub(t.elapsed())
    }

    /// How often a contact in use is looked for, while no session with each
    /// of their devices is open.
    pub fn look_every() -> Duration {
        REACH_EVERY
    }

    /// When this person last turned to each contact.
    pub fn used_at(&self) -> HashMap<[u8; 32], Instant> {
        lock(&self.in_use)
            .iter()
            .map(|(w, (t, _))| (*w, *t))
            .collect()
    }

    /// Whether a contact is in use, and so to be looked for.
    pub fn in_use(&self, who: &[u8; 32]) -> bool {
        let used = lock(&self.in_use);
        used.get(who)
            .is_some_and(|(t, _)| t.elapsed() < in_use_for())
    }

    /// Whether a session with this host is in use to be passed on by.
    pub(crate) fn asks_at(&self, host: &[u8; 32]) -> bool {
        lock(&self.asked_at).contains(host)
    }

    /// Whether a relay to a contact runs through a session with this host,
    /// or is about to, which a second session would end.
    pub fn holds(&self, host: &[u8; 32]) -> bool {
        if self.asks_at(host) {
            return true;
        }
        lock(&self.paths)
            .get(host)
            .is_some_and(|(_, s)| !s.is_closed())
    }

    /// Whether a relay to a contact runs through `host`, or ran through a
    /// session `host` took the place of: then it goes on over this one.
    pub(crate) fn relays_over(&self, host: &Session) -> bool {
        let mut paths = lock(&self.paths);
        let Some((_, s)) = paths.get_mut(&host.peer_static()) else {
            return false;
        };
        if s.is_closed() {
            *s = host.clone();
        }
        true
    }
}

/// A session with a contact's host, opened to be passed on by. Another
/// one there would end it, so while this lasts nothing opens one: trying the
/// ways past two routers takes seconds, and a message to leave there, which
/// comes at the same time, ended the relay before it began.
pub(crate) struct AtHost<'a> {
    d: &'a Daemon,
    host: Static,
}

impl Drop for AtHost<'_> {
    fn drop(&mut self) {
        lock(&self.d.rendezvous.asked_at).remove(&self.host);
    }
}

/// Waits a while for a session with `host` to have done its passing on
/// ([`AtHost`]).
pub(crate) async fn until_asked(d: &Daemon, host: &[u8; 32]) {
    let since = Instant::now();
    while d.rendezvous.asks_at(host) && since.elapsed() < HOST_IN_USE_FOR {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct Presence {
    session: Session,
    local: Vec<SocketAddr>,
}

/// Where another device can be tried.
struct Found {
    device: [u8; 32],
    observed: Option<SocketAddr>,
    local: Vec<SocketAddr>,
}

impl Found {
    /// Local addresses first: they work if the two share a network.
    fn addresses(&self) -> Vec<SocketAddr> {
        let mut v = self.local.clone();
        v.extend(self.observed.filter(|o| !self.local.contains(o)));
        v
    }
}

fn address_record(a: &SocketAddr) -> Record {
    let ip = match a.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    Record::new()
        .with(1, UDP)
        .with(2, ip)
        .with(3, a.port() as u64)
}

fn read_address(v: &Value) -> Option<SocketAddr> {
    let r = v.as_record()?;
    // A carrier this version does not know says itself what its other
    // fields hold: such an address is skipped (`hosts.md#grants`).
    if !matches!(r.get(1)?.as_uint()?, UDP | TCP) {
        return None;
    }
    let ip: IpAddr = match r.get(2)?.as_bytes()?.len() {
        4 => <[u8; 4]>::try_from(r.get(2)?.as_bytes()?).ok()?.into(),
        16 => <[u8; 16]>::try_from(r.get(2)?.as_bytes()?).ok()?.into(),
        _ => return None,
    };
    let port = u16::try_from(r.get(3)?.as_uint()?).ok()?;
    Some(SocketAddr::new(ip, port))
}

pub(crate) fn address_list(addresses: &[SocketAddr]) -> Value {
    Value::list(addresses.iter().map(|a| Value::Record(address_record(a))))
}

pub(crate) fn read_addresses(v: Option<&Value>) -> Vec<SocketAddr> {
    v.and_then(Value::as_list)
        .unwrap_or_default()
        .iter()
        .take(MAX_LOCAL)
        .filter_map(read_address)
        .collect()
}

fn found_record(f: &Found) -> Record {
    Record::new()
        .with(1, f.device)
        .with_opt(
            2,
            f.observed
                .as_ref()
                .map(|a| Value::Record(address_record(a))),
        )
        .with(LOCAL, address_list(&f.local))
}

fn read_found(r: &Record) -> Option<Found> {
    Some(Found {
        device: r.get(1)?.as_bytes()?.try_into().ok()?,
        observed: r.get(2).and_then(read_address),
        local: read_addresses(r.get(LOCAL)),
    })
}

/// Where a host sees a device, if a packet can be sent back there: over TCP
/// the port says nothing about the device's UDP socket.
fn observed(s: &Session) -> Option<SocketAddr> {
    let udp = s.carrier() == Some(CarrierKind::Udp) && !s.is_relayed();
    s.remote_addr().filter(|_| udp)
}

/// The addresses this device has on its own networks, and the one its
/// router gave it outside, if it gave one.
pub(crate) fn local_addresses(d: &Daemon) -> Vec<SocketAddr> {
    let Some(udp) = d.endpoint.udp_addr() else {
        return Vec::new();
    };
    let mut all: Vec<SocketAddr> = if udp.ip().is_unspecified() {
        let ips = crate::daemon::local_ips();
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, udp.port()))
            .collect()
    } else {
        vec![udp]
    };
    all.extend(crate::portmap::external(d).filter(|e| !all.contains(e)));
    all
}

/// The sessions with this person's devices that can help: one hop, so not
/// one that itself goes through a device.
fn helpers(d: &Daemon) -> Vec<Session> {
    let sessions = d.own_sessions().into_iter();
    sessions.filter(|s| !s.is_relayed()).collect()
}

/// The sessions that can help this device to another of its person's:
/// their own devices, and the contacts' devices that host them (D87). One
/// hop, as for [`helpers`].
fn own_helpers(d: &Daemon) -> Vec<Session> {
    let mut out = helpers(d);
    for h in crate::hosting::my_hosts(d) {
        let s = d.session(h.grant.link_key.x25519());
        if let Some(s) = s.filter(|s| !s.is_relayed()) {
            if !out.iter().any(|o| o.peer_static() == s.peer_static()) {
                out.push(s);
            }
        }
    }
    out
}

/// The devices of this person's with no direct session, by static key.
fn wanted(d: &Daemon) -> HashMap<[u8; 32], (KeyId, HybridPublicKey)> {
    let devices: Vec<(KeyId, HybridPublicKey)> = {
        let core = d.core();
        let Some(ident) = core.identity.as_ref() else {
            return HashMap::new();
        };
        ident
            .state()
            .keys
            .values()
            .filter(|k| k.key != d.keys.key())
            .filter_map(|k| Some((k.key, k.link_key.clone()?)))
            .collect()
    };
    devices
        .into_iter()
        .filter(|(_, link)| !d.is_direct_ip(link.x25519()))
        .map(|(key, link)| (*link.x25519(), (key, link)))
        .collect()
}

/// A session with one of this person's devices opened: this device presents
/// itself, and asks after the ones it cannot reach.
pub async fn session_opened(d: Arc<Daemon>, s: Session) {
    if !s.is_relayed() {
        present(&d, &s).await;
        ask(&d, &s).await;
        look_again(&d);
    }
}

/// Tells one of this person's devices that this one is here, at what
/// addresses, and where the others have been reached.
async fn present(d: &Daemon, s: &Session) {
    let ask = Record::new()
        .with(0, OP_PRESENT)
        .with(1, address_list(&local_addresses(d)));
    // Whatever the answer: a device on an older version knows nothing of
    // this, and would be asked on every pass of the reconnect loop.
    lock(&d.rendezvous.presented).insert(s.peer_static(), Instant::now());
    match call(s, Service::RENDEZVOUS, ask).await {
        Ok(r) if r.get(0).and_then(Value::as_uint) == Some(OP_PRESENT) => {}
        Ok(_) => tracing::debug!("{} refused", short(&s.peer_static())),
        Err(e) => tracing::debug!("presenting to {}: {e:#}", short(&s.peer_static())),
    }
    let known: Vec<Value> = d
        .addresses_to_share()
        .iter()
        .take(MAX_DEVICES)
        .map(|(device, addresses)| {
            let r = Record::new().with(1, *device);
            Value::Record(r.with(2, address_list(addresses)))
        })
        .collect();
    let tell = Record::new()
        .with(0, OP_ADDRESSES)
        .with(1, Value::list(known));
    tell_device(s.clone(), Service::RENDEZVOUS, tell);
}

/// Sends a message that has no reply.
pub(crate) fn tell_device(s: Session, service: Service, message: Record) {
    tokio::spawn(async move {
        if let Ok(mut st) = s.open_stream(service, Priority::Interactive) {
            let _ = st.send_message(&Value::Record(message)).await;
            let _ = st.shutdown().await;
        }
    });
}

/// Presents this device where it has not lately: addresses change.
async fn stay_present(d: &Daemon) {
    for s in helpers(d) {
        let due = lock(&d.rendezvous.presented)
            .get(&s.peer_static())
            .is_none_or(|t| t.elapsed() >= PRESENT_EVERY);
        if due {
            present(d, &s).await;
        }
    }
}

/// Asks a device something and waits a while for its answer.
pub(crate) async fn call(s: &Session, service: Service, ask: Record) -> anyhow::Result<Record> {
    let exchange = async {
        let mut st = s.open_stream(service, Priority::Interactive)?;
        st.send_message(&Value::Record(ask)).await?;
        st.shutdown().await?;
        let v = st
            .recv_message_max(MAX_MESSAGE)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no reply"))?;
        v.as_record()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("not a record"))
    };
    tokio::time::timeout(CALL_WITHIN, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("no answer in time"))?
}

/// Asks this person's devices after those it cannot reach directly. It costs
/// a message each, so not on every pass of the reconnect loop.
pub async fn ask_helpers(d: Arc<Daemon>) {
    stay_present(&d).await;
    let every = {
        let wanted = wanted(&d);
        if wanted.is_empty() {
            return;
        }
        if wanted.keys().any(|x| !d.is_online(x)) {
            ASK_EVERY
        } else {
            ASK_RELAYED_EVERY
        }
    };
    {
        let mut asked = lock(&d.rendezvous.asked);
        if asked.is_some_and(|t| t.elapsed() < every) {
            return;
        }
        *asked = Some(Instant::now());
    }
    for s in own_helpers(&d) {
        ask(&d, &s).await;
    }
}

/// Asks `s` after each of this person's devices this one has no direct
/// session with, once for each (D151): the helper says where that one is,
/// if it is there, and tells it of this one.
async fn ask(d: &Arc<Daemon>, s: &Session) {
    let wanted = wanted(d);
    let peer = s.peer_static();
    let devices: Vec<KeyId> = wanted
        .iter()
        .filter(|(x, _)| **x != peer)
        .map(|(_, (k, _))| *k)
        .collect();
    if devices.is_empty() {
        return;
    }
    for reply in call_each(s, connect_asks(&devices, None)).await {
        let reply = match reply {
            Ok(r) => r,
            Err(e) => {
                tracing::debug!("asking {}: {e:#}", short(&peer));
                continue;
            }
        };
        for r in reply.record_list(1).unwrap_or_default() {
            let Some(found) = read_found(r) else {
                continue;
            };
            if let Some((device, link)) = wanted.get(&found.device) {
                let addresses = found.addresses();
                let (d, device, link) = (d.clone(), *device, link.clone());
                tokio::spawn(async move { meet(d, device, link, addresses).await });
            }
        }
    }
}

/// Reaches a device from what another said of it: directly if that can be
/// done, and through one of them if not.
async fn meet(d: Arc<Daemon>, device: KeyId, link: HybridPublicKey, addresses: Vec<SocketAddr>) {
    let meeting = (device, addresses.clone());
    if !lock(&d.rendezvous.meeting).insert(meeting.clone()) {
        return;
    }
    punch(&d, &link, addresses).await;
    // One of the two asks, and either can tell which.
    let mine = *d.keys.link.public_key().x25519();
    if mine < *link.x25519() {
        for helper in own_helpers(&d) {
            if d.is_online(link.x25519()) {
                break;
            }
            if helper.peer_static() == *link.x25519() {
                continue;
            }
            let ask = Record::new().with(0, OP_RELAY).with(2, device);
            match relay(&d, &helper, ask, &device, &link).await {
                Ok(()) => break,
                Err(e) => tracing::debug!("relaying to {}: {e:#}", short(&device)),
            }
        }
    }
    lock(&d.rendezvous.meeting).remove(&meeting);
}

/// Sends to every address at once. The other device is doing the same, so
/// that each one's packets open its own NAT to the other's.
async fn punch(d: &Arc<Daemon>, link: &HybridPublicKey, addresses: Vec<SocketAddr>) {
    // A session through a relay takes a direct path beside it, and keeps
    // what runs on it (`hosts.md#relay`, `link.md#paths-and-roaming`).
    if let Some(s) = d.session(link.x25519()).filter(Session::is_relayed) {
        return move_off_relay(&s, d, link, &addresses).await;
    }
    let (done, give_up) = watch::channel(false);
    let mut tries = JoinSet::new();
    for addr in addresses {
        let target = Target::new(addr, CarrierKind::Udp, link)
            .within(PUNCH_WITHIN)
            .unless(give_up.clone());
        let d = d.clone();
        tries.spawn(async move { d.endpoint.connect(target).await });
    }
    while let Some(tried) = tries.join_next().await {
        match tried {
            // The first to complete wins; a later one would replace it.
            Ok(Ok(s)) => {
                let _ = done.send(true);
                tracing::info!("reached {} at {:?}", short(link.x25519()), s.remote_addr());
                d.on_session(s);
            }
            Ok(Err(LinkError::Closed(_))) | Err(_) => {}
            Ok(Err(e)) => tracing::debug!("punching to {}: {e}", short(link.x25519())),
        }
    }
}

/// Tries each address as a direct path for `s`, a session through a
/// relay, and waits a moment for it to move to one. The other device is
/// doing the same, which opens each one's NAT to the other.
async fn move_off_relay(s: &Session, d: &Daemon, link: &HybridPublicKey, addresses: &[SocketAddr]) {
    let tried = addresses
        .iter()
        .filter(|a| d.endpoint.add_path(s, **a, None).unwrap_or(false))
        .count();
    if tried == 0 {
        return;
    }
    let moved = tokio::time::timeout(PUNCH_WITHIN, async {
        while s.is_relayed() && !s.is_closed() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    if moved.is_ok() && !s.is_closed() {
        tracing::info!(
            "reached {} directly at {:?}, leaving the relay",
            short(link.x25519()),
            s.remote_addr()
        );
    }
}

async fn relay(
    d: &Arc<Daemon>,
    helper: &Session,
    ask: Record,
    device: &KeyId,
    link: &HybridPublicKey,
) -> anyhow::Result<()> {
    let reply = call(helper, Service::RELAY, ask).await?;
    anyhow::ensure!(
        reply.get(0).and_then(Value::as_uint) == Some(OP_RELAY),
        "refused"
    );
    let channel = reply
        .get(1)
        .and_then(Value::as_uint)
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(|| anyhow::anyhow!("no channel"))?;
    if reached(d, link.x25519()) {
        return Ok(());
    }
    let at = helper
        .remote_addr()
        .ok_or_else(|| anyhow::anyhow!("no address"))?;
    let target = Target::new(at, CarrierKind::Udp, link)
        .through(helper, channel)
        .within(PUNCH_WITHIN);
    match d.endpoint.connect(target).await {
        Ok(s) => {
            tracing::info!("reached {} through a relay", short(device));
            d.on_session(s);
            Ok(())
        }
        // One the other device opened at the same moment won.
        Err(LinkError::Closed(cardinal_link::CloseReason::Replaced))
            if reached(d, link.x25519()) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Serves the rendezvous and relay services on a stream from one of this
/// person's devices, or from someone with a token this device serves.
pub async fn serve(d: &Arc<Daemon>, s: &Session, mut st: Stream) -> anyhow::Result<()> {
    let Some(v) = st.recv_message_max(MAX_MESSAGE).await? else {
        return Ok(());
    };
    let Some(r) = v.as_record() else {
        return Ok(());
    };
    let op = r.get(0).and_then(Value::as_uint);
    let kind = d.classify(s);
    // As a host of a contact's (D87).
    if let Some(reply) = crate::hosting::serve_rendezvous(d, s, &kind, st.service(), r).await {
        if let Some(reply) = reply {
            st.send_message(&Value::Record(reply)).await?;
            st.shutdown().await?;
        }
        return Ok(());
    }
    if let PeerKind::Contact(who, _) = kind {
        // One of their devices helps another of theirs to this one.
        let rendezvous = st.service() == Service::RENDEZVOUS;
        if rendezvous && op == Some(OP_INCOMING) && r.get(3).is_none() {
            contact_incoming(d, &who, r);
            return Ok(());
        }
        // A contact's device that hosts this person says a token holder is
        // looking for this device (D87).
        if rendezvous && op == Some(OP_INCOMING) && crate::hosting::hosts_me(d, &who) {
            incoming(d, s, r);
            return Ok(());
        }
        if !rendezvous && op == Some(OP_RELAYED) {
            return Ok(());
        }
    }
    let reply = if !matches!(kind, PeerKind::Own(_)) {
        let rendezvous = st.service() == Service::RENDEZVOUS;
        match holder_token(d, &kind, r) {
            None => Some(error(NOT_PERMITTED)),
            Some(token) if rendezvous && op == Some(OP_CONNECT) => {
                Some(connect_holder(d, s, token).await)
            }
            Some(token) if !rendezvous && op == Some(OP_RELAY) => {
                // Only a device that helps others now: plugged in, and not
                // on a metered network (`hosts.md#relay`).
                if !d.conditions.helps() {
                    Some(error(FULL))
                } else {
                    Some(relay_holder(d, s, r, token_relay(d, &token)))
                }
            }
            // an op the service has, but not one for a token holder: not
            // permitted; one it does not have: unknown (D163)
            Some(_) => {
                let known = match rendezvous {
                    true => (OP_PRESENT..=OP_ANSWER).contains(&op.unwrap_or(0)),
                    false => matches!(op, Some(OP_RELAY | OP_RELAYED)),
                };
                Some(error(if known { NOT_PERMITTED } else { UNKNOWN }))
            }
        }
    } else if st.service() == Service::RENDEZVOUS {
        match op {
            Some(OP_INCOMING) => {
                incoming(d, s, r);
                None
            }
            Some(OP_ANSWER) => {
                answered(d, s, r);
                None
            }
            Some(OP_ADDRESSES) => {
                heard_addresses(d, r);
                None
            }
            Some(OP_PRESENT) => {
                let local = read_addresses(r.get(1));
                if let PeerKind::Own(device) = &kind {
                    d.keep_outside(device, &local);
                }
                let session = s.clone();
                let presence = Presence { session, local };
                lock(&d.rendezvous.present).insert(s.peer_static(), presence);
                Some(Record::new().with(0, OP_PRESENT))
            }
            Some(OP_CONNECT) => Some(match (device_field(r), r.get(3)) {
                (None, _) => error(MALFORMED),
                (Some(device), None) => connect(s, d, &device),
                (Some(device), Some(who)) => match identity_field(Some(who)) {
                    Some(who) => connect_contact(s, d, &who, &device),
                    None => error(MALFORMED),
                },
            }),
            _ => Some(error(UNKNOWN)),
        }
    } else {
        match op {
            Some(OP_RELAYED) => None,
            Some(OP_RELAY) if !d.conditions.helps() => Some(error(FULL)),
            Some(OP_RELAY) => Some(open_relay(d, s, r)),
            _ => Some(error(UNKNOWN)),
        }
    };
    if let Some(reply) = reply {
        st.send_message(&Value::Record(reply)).await?;
        st.shutdown().await?;
    }
    Ok(())
}

fn error(code: u64) -> Record {
    Record::new().with(0, OP_ERROR).with(1, code)
}

/// Tells the device `s` names, if it is present, of `s`, and `s` of it
/// (D151).
fn connect(s: &Session, d: &Daemon, device: &KeyId) -> Record {
    let present: Vec<([u8; 32], Session, Vec<SocketAddr>)> = {
        let mut present = lock(&d.rendezvous.present);
        present.retain(|_, p| !p.session.is_closed());
        present
            .iter()
            .map(|(k, p)| (*k, p.session.clone(), p.local.clone()))
            .collect()
    };
    connect_among(s, present, device)
}

/// Whether a requester and an owner device are behind the same router:
/// their observed IP addresses are the same, the port aside, as two
/// devices behind one router never share a port (`hosts.md#rendezvous`,
/// D163). Only then are the owner device's local addresses passed on.
fn same_router(requester: Option<SocketAddr>, owner: Option<SocketAddr>) -> bool {
    requester.zip(owner).is_some_and(|(a, b)| a.ip() == b.ip())
}

/// [`connect`], among the devices `present`: this person's, or those of a
/// contact this device hosts, where one of theirs asks (D87). Only the one
/// `device` names is told, and named in the reply (D151).
pub(crate) fn connect_among(
    s: &Session,
    present: Vec<([u8; 32], Session, Vec<SocketAddr>)>,
    device: &KeyId,
) -> Record {
    let me = s.peer_static();
    let keys = present.iter().map(|(x, o, _)| {
        let key = o.peer_identity().map(|p| p.signing_key);
        (*x, key.filter(|_| !o.is_closed()))
    });
    let named = named_devices(keys.collect::<Vec<_>>(), &me, device);
    let asker = Found {
        device: me,
        observed: observed(s),
        local: present
            .iter()
            .find(|(k, ..)| *k == me)
            .map(|(_, _, l)| l.clone())
            .unwrap_or_default(),
    };
    let tell = found_record(&asker).with(0, OP_INCOMING);
    let mut found = Vec::new();
    for (device, session, local) in present.iter().filter(|(k, ..)| named.contains(k)) {
        found.push(Value::Record(found_record(&Found {
            device: *device,
            observed: observed(session),
            local: local.clone(),
        })));
        tell_device(session.clone(), Service::RENDEZVOUS, tell.clone());
    }
    Record::new()
        .with(0, OP_CONNECT)
        .with(1, Value::list(found))
}

/// Opens a channel between `s` and `other`, within `budget`, or says it is
/// not present: for a contact this device hosts, to another of their own
/// devices (D87).
pub(crate) fn relay_to(
    d: &Daemon,
    s: &Session,
    other: Option<Session>,
    budget: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Record {
    match other {
        Some(other) => open_channel_within(d, s, &other, budget),
        None => error(UNKNOWN),
    }
}

/// Another of this person's devices says one is looking for this one: one
/// of the person's own, or someone with a token.
fn incoming(d: &Arc<Daemon>, s: &Session, r: &Record) {
    let token = r.get(3).and_then(Value::as_bytes);
    if let Some(token) = token.and_then(|t| Token::try_from(t).ok()) {
        return holder_incoming(d, s, r, &token);
    }
    let Some(found) = read_found(r) else {
        return;
    };
    if let Some((device, link)) = wanted(d).remove(&found.device) {
        tokio::spawn(meet(d.clone(), device, link, found.addresses()));
    }
}

/// Another of this person's devices says where it has reached the others.
fn heard_addresses(d: &Daemon, r: &Record) {
    for r in r
        .record_list(1)
        .unwrap_or_default()
        .iter()
        .take(MAX_DEVICES)
    {
        let device: Option<KeyId> = r
            .get(1)
            .and_then(Value::as_bytes)
            .and_then(|b| b.try_into().ok());
        if let Some(device) = device {
            d.hear_addresses(&device, &read_addresses(r.get(2)));
        }
    }
}

/// Opens a channel between `s` and the device it names. Neither may itself
/// go through a device: help goes one hop.
fn open_relay(d: &Daemon, s: &Session, r: &Record) -> Record {
    let Some(device) = r.get(2).and_then(Value::as_bytes) else {
        return error(MALFORMED);
    };
    match present_device(d, device).or_else(|| contact_session(d, device)) {
        Some(other) => open_channel(d, s, &other),
        None => error(UNKNOWN),
    }
}

/// The `connect` requests that look for `devices` (D151,
/// `hosts.md#rendezvous`): one for each, field 2 the signing key of the
/// device to reach, as in `relay`, with field 3 `who` where they are a
/// contact's. The session's device proof already says who asks.
fn connect_asks(devices: &[KeyId], who: Option<&[u8; 32]>) -> Vec<Record> {
    let ask = |k: &KeyId| {
        let ask = Record::new().with(0, OP_CONNECT).with(2, *k);
        match who {
            Some(who) => ask.with(3, *who),
            None => ask,
        }
    };
    devices.iter().map(ask).collect()
}

/// Of the devices `present`, each by its static key with the signing key
/// its device proof names, the one a `connect` without a token names in
/// field 2 (D151): the request is about that device alone, and never about
/// the asker. Empty where it is not there.
fn named_devices(
    present: impl IntoIterator<Item = ([u8; 32], Option<KeyId>)>,
    asker: &[u8; 32],
    device: &[u8],
) -> Vec<[u8; 32]> {
    let named = |(x, k): &([u8; 32], Option<KeyId>)| {
        x != asker && k.is_some_and(|k| k.as_slice() == device)
    };
    present
        .into_iter()
        .filter(named)
        .map(|(x, _)| x)
        .take(1)
        .collect()
}

/// The device a `connect` without a token names, field 2, where it is a
/// signing key.
fn device_field(r: &Record) -> Option<KeyId> {
    r.get(2)?.as_bytes()?.try_into().ok()
}

/// Asks `s` with each of `asks` at once: the replies, in the same order.
async fn call_each(s: &Session, asks: Vec<Record>) -> Vec<anyhow::Result<Record>> {
    let mut set = JoinSet::new();
    for (i, ask) in asks.into_iter().enumerate() {
        let s = s.clone();
        set.spawn(async move { (i, call(&s, Service::RENDEZVOUS, ask).await) });
    }
    let mut out: Vec<(usize, anyhow::Result<Record>)> = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            out.push(r);
        }
    }
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

fn identity_field(v: Option<&Value>) -> Option<[u8; 32]> {
    v?.as_bytes()?.try_into().ok()
}

/// Whether a contact's device has a session that answers for it: one that
/// may be left behind is no session when looking for them.
///
/// A session over Bluetooth alone is not: it holds while the two are in
/// range, and the looks go on for a way that does not end there; one found
/// replaces it (`Endpoint` prefers a direct session over IP).
fn reached(d: &Daemon, device: &[u8; 32]) -> bool {
    d.is_online(device)
        && !d.is_bluetooth_only(device)
        && !lock(&d.rendezvous.suspect).contains(device)
}

/// A direct session with a trusted contact's device, by its signing key, for
/// one of this person's own devices to be helped to.
fn contact_session(d: &Daemon, device: &[u8]) -> Option<Session> {
    let theirs = d.contacts_in_touch().into_iter();
    theirs.map(|(_, s)| s).find(|o| {
        !o.is_relayed()
            && o.peer_identity()
                .is_some_and(|p| p.signing_key.as_slice() == device)
    })
}

/// One of this person's devices looks for a contact's, `device`: where it is
/// one of theirs in touch here, it is told where the asker is, and the
/// asker where it is (D151). Only a device with a direct session here: help
/// goes one hop.
fn connect_contact(s: &Session, d: &Daemon, who: &[u8; 32], device: &KeyId) -> Record {
    let asker = observed(s);
    let mut found = Vec::new();
    let theirs = d.contacts_in_touch().into_iter();
    let named = |o: &Session| o.peer_identity().is_some_and(|p| p.signing_key == *device);
    let theirs = theirs.filter(|(i, o)| i == who && !o.is_relayed() && named(o));
    for (_, o) in theirs.take(1) {
        found.push(Value::Record(found_record(&Found {
            device: o.peer_static(),
            observed: observed(&o),
            local: Vec::new(),
        })));
        let mut tell = Record::new().with(0, OP_INCOMING).with(1, s.peer_static());
        if let Some(at) = asker {
            tell = tell.with(2, Value::Record(address_record(&at)));
        }
        tell_device(o, Service::RENDEZVOUS, tell);
    }
    tracing::debug!("helping to {} of {}'s devices", found.len(), short(who));
    Record::new()
        .with(0, OP_CONNECT)
        .with(1, Value::list(found))
}

/// A trusted contact's device says another of that person's devices is
/// looking for this one, and where it is. Only a device of the same person:
/// nobody can aim this one at a third party.
fn contact_incoming(d: &Arc<Daemon>, who: &[u8; 32], r: &Record) {
    let Some(x) = identity_field(r.get(1)) else {
        return;
    };
    // A contact's device that hosts this person says another device of
    // this person's own is looking for this one (D87): as one of their own
    // devices would.
    if crate::hosting::hosts_me(d, who) {
        if let Some((device, link)) = wanted(d).remove(&x) {
            let at = read_found(r).map(|f| f.addresses()).unwrap_or_default();
            tracing::debug!("a host says {} is looking for this device", short(&x));
            tokio::spawn(meet(d.clone(), device, link, at));
            return;
        }
    }
    let Some(at) = r.get(2).and_then(read_address) else {
        return;
    };
    let Some((device, link)) = contact_device(d, who, &x) else {
        return;
    };
    let trusted = d
        .core()
        .contacts()
        .iter()
        .any(|c| c.identity == *who && c.connects());
    if !trusted {
        return;
    }
    // A session that was heard from a moment ago is alive, whatever they
    // think: a second would only end it, and a call on it. One that has gone
    // quiet may be left on a network theirs has left.
    // One through a relay is tried directly beside it: that ends nothing.
    if let Some(s) = d.session(link.x25519()).filter(|s| !s.is_relayed()) {
        if s.last_heard().elapsed() < HEARD_LATELY {
            return;
        }
        d.rendezvous.suspect(link.x25519());
    }
    // Packets to an address only they vouch for: not as often as they like.
    {
        let mut punched = lock(&d.rendezvous.punched_for);
        punched.retain(|_, t| t.elapsed() < PUNCH_FOR_CONTACT_EVERY);
        if punched.contains_key(who) {
            return;
        }
        punched.insert(*who, Instant::now());
    }
    // They turned to this person: look for them again if this goes.
    d.rendezvous.use_contact(who);
    d.known.heard(&device);
    tracing::debug!("{} is looking for this device", short(&x));
    let d = d.clone();
    tokio::spawn(async move { punch(&d, &link, vec![at]).await });
}

/// The session of a device present here, by its signing key.
fn present_device(d: &Daemon, device: &[u8]) -> Option<Session> {
    let present = lock(&d.rendezvous.present);
    present.values().map(|p| p.session.clone()).find(|o| {
        !o.is_closed()
            && o.peer_identity()
                .is_some_and(|p| p.signing_key.as_slice() == device)
    })
}

/// Opens a channel between `s` and `other`, or finds the one they have.
fn open_channel(d: &Daemon, s: &Session, other: &Session) -> Record {
    open_channel_within(d, s, other, None)
}

/// [`open_channel`], forwarding at most what is left of `budget`, in bytes,
/// where there is one: a token's relay bytes for the day.
fn open_channel_within(
    d: &Daemon,
    s: &Session,
    other: &Session,
    budget: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Record {
    if s.is_closed() || s.is_relayed() || other.is_relayed() {
        return error(UNKNOWN);
    }
    // Nothing left of the quota today: full, rather than a channel that
    // carries nothing.
    let spent = |b: &Budget| b.load(std::sync::atomic::Ordering::Relaxed) == 0;
    if budget.as_ref().is_some_and(spent) {
        tracing::info!("no relay bytes left today for {}", short(&s.peer_static()));
        return error(FULL);
    }
    let (mine, theirs) = (s.peer_static(), other.peer_static());
    let channel = {
        let mut channels = lock(&d.rendezvous.channels);
        let known = channels
            .iter()
            .find(|(_, v)| v.contains(&mine) && v.contains(&theirs))
            .map(|(c, _)| *c);
        let channel = known.unwrap_or_else(|| loop {
            let c = u32::from_le_bytes(random_bytes::<4>());
            if !channels.contains_key(&c) {
                break c;
            }
        });
        channels.insert(channel, [mine, theirs]);
        channel
    };
    d.endpoint.relay_open_within(channel, s, other, budget);
    let tell = Record::new()
        .with(0, OP_RELAYED)
        .with(1, channel as u64)
        .with(2, s.peer_static());
    tell_device(other.clone(), Service::RELAY, tell);
    Record::new().with(0, OP_RELAY).with(1, channel as u64)
}

/// The token a request names, if whoever asks may use it here: on a session
/// opened with that token, or with another this person gave out, as the one
/// session two devices keep is when it links two members for more than one
/// space (round 1220f, [`crate::members`]), or a trusted contact's, and
/// only while it is active.
fn holder_token(d: &Daemon, kind: &PeerKind, r: &Record) -> Option<Token> {
    let token = Token::try_from(r.get(1)?.as_bytes()?).ok()?;
    let allowed = match kind {
        PeerKind::Token(t, _) => *t == token || d.mailbox.is_active(t),
        PeerKind::Contact(..) => true,
        _ => false,
    };
    (allowed && d.mailbox.is_active(&token)).then_some(token)
}

/// Someone with a token looks for the devices of the person this host is
/// theirs. Each device present is asked, and only those that agree in time
/// are named, so nothing tells the holder whether the others are online. The
/// ones named are then told where the holder is, and each side tries the other.
async fn connect_holder(d: &Arc<Daemon>, s: &Session, token: Token) -> Record {
    let present: Vec<([u8; 32], Session, Vec<SocketAddr>)> = {
        let mut present = lock(&d.rendezvous.present);
        present.retain(|_, p| !p.session.is_closed());
        present
            .iter()
            .map(|(k, p)| (*k, p.session.clone(), p.local.clone()))
            .collect()
    };
    // This device is its person's as well as their host: a member's device
    // in session with it already, linked for another space they share, is
    // agreed to by this one itself, and the session carries this token's
    // space too (round 1220f, [`crate::members`]).
    let here = *d.keys.link.public_key().x25519();
    let itself = matches!(d.classify(s), PeerKind::Token(_, Some(_)))
        && d.core()
            .relayed_member(&token, &here, &s.peer_static())
            .is_some();
    let reply = connect_holder_among(d, s, token, present).await;
    if !itself || reply.get(0).and_then(Value::as_uint) != Some(OP_CONNECT) {
        return reply;
    }
    d.mailbox.carry(s, token);
    tracing::info!(
        "linked with {} for one more space, on the session it has with this host",
        short(&s.peer_static())
    );
    let mut found: Vec<Value> = reply
        .record_list(1)
        .unwrap_or_default()
        .into_iter()
        .map(|r| Value::Record(r.clone()))
        .collect();
    found.push(Value::Record(found_record(&Found {
        device: here,
        observed: None,
        local: Vec::new(),
    })));
    Record::new()
        .with(0, OP_CONNECT)
        .with(1, Value::list(found))
}

/// [`connect_holder`], among the devices `present`: this person's, or a
/// contact's this device hosts.
pub(crate) async fn connect_holder_among(
    d: &Arc<Daemon>,
    s: &Session,
    token: Token,
    present: Vec<([u8; 32], Session, Vec<SocketAddr>)>,
) -> Record {
    let holder = s.peer_static();
    {
        let mut asked = lock(&d.rendezvous.token_asked);
        let when = asked.get(&(token, holder));
        if when.is_some_and(|t| t.elapsed() < TOKEN_ASK_GAP) {
            return error(FULL);
        }
        asked.retain(|_, t| t.elapsed() < TOKEN_ASK_GAP);
        asked.insert((token, holder), Instant::now());
    }
    let present: Vec<_> = present.into_iter().filter(|(k, ..)| *k != holder).collect();
    tracing::debug!("a token holder looks for {} devices here", present.len());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let ask_id = d
        .rendezvous
        .asks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    lock(&d.rendezvous.answers)
        .entry(holder)
        .or_default()
        .push((ask_id, tx));
    let ask = Record::new()
        .with(0, OP_INCOMING)
        .with(1, holder)
        .with(3, token);
    for (_, session, _) in &present {
        tell_device(session.clone(), Service::RENDEZVOUS, ask.clone());
    }
    let (mut heard, mut agreed) = (HashSet::new(), HashSet::new());
    // the devices that agreed to be relayed to and no more: a member who is
    // not their person's contact is told of no address of theirs, nor they
    // of the holder's (D327)
    let mut relayed_only = HashSet::new();
    let deadline = tokio::time::sleep(ANSWER_WITHIN);
    tokio::pin!(deadline);
    while heard.len() < present.len() {
        tokio::select! {
            got = rx.recv() => match got {
                Some((device, yes, through)) => {
                    heard.insert(device);
                    if yes {
                        agreed.insert(device);
                    }
                    if yes && through {
                        relayed_only.insert(device);
                    }
                }
                None => break,
            },
            _ = &mut deadline => break,
        }
    }
    {
        let mut answers = lock(&d.rendezvous.answers);
        if let Some(mine) = answers.get_mut(&holder) {
            mine.retain(|(id, _)| *id != ask_id);
            if mine.is_empty() {
                answers.remove(&holder);
            }
        }
    }
    // Nobody agreed: the reply comes when it would with no device here, so
    // how long it took says nothing of who is.
    if agreed.is_empty() {
        deadline.await;
    }

    let theirs = observed(s);
    let mut found = Vec::new();
    for (device, session, local) in present.iter().filter(|(k, ..)| agreed.contains(k)) {
        {
            let mut agreed = lock(&d.rendezvous.agreed);
            agreed.retain(|_, t| t.elapsed() < AGREED_FOR);
            agreed.insert((holder, *device), Instant::now());
        }
        if relayed_only.contains(device) {
            found.push(Value::Record(found_record(&Found {
                device: *device,
                observed: None,
                local: Vec::new(),
            })));
            continue;
        }
        let seen = observed(session);
        let together = same_router(theirs, seen);
        found.push(Value::Record(found_record(&Found {
            device: *device,
            observed: seen,
            local: if together { local.clone() } else { Vec::new() },
        })));
        if let Some(at) = theirs {
            let go = Record::new()
                .with(0, OP_INCOMING)
                .with(1, holder)
                .with(2, Value::Record(address_record(&at)))
                .with(3, token);
            tell_device(session.clone(), Service::RENDEZVOUS, go);
        }
    }
    Record::new()
        .with(0, OP_CONNECT)
        .with(1, Value::list(found))
}

/// One of this person's devices says whether a token holder may reach it.
pub(crate) fn answered(d: &Daemon, s: &Session, r: &Record) {
    let who = r.get(1).and_then(Value::as_bytes);
    let Some(who) = who.and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return;
    };
    let yes = r.get(2).and_then(Value::as_bool) == Some(true);
    let through = r.get(ANSWER_THROUGH).and_then(Value::as_bool) == Some(true);
    if let Some(waiting) = lock(&d.rendezvous.answers).get(&who) {
        for (_, tx) in waiting {
            let _ = tx.send((s.peer_static(), yes, through));
        }
    }
}

/// Opens a channel between a token holder and a device of this person's that
/// agreed to them lately, within the token's `budget`. To the holder, any
/// other is simply not present.
fn relay_holder(d: &Daemon, s: &Session, r: &Record, budget: Budget) -> Record {
    let other = match RelayTo::of(r) {
        Some(RelayTo::Device(key)) => present_device(d, &key),
        Some(RelayTo::Static(x)) => {
            let present = lock(&d.rendezvous.present);
            let it = present.get(&x).map(|p| p.session.clone());
            it.filter(|s| !s.is_closed())
        }
        None => return error(MALFORMED),
    };
    relay_holder_to(d, s, other, Some(budget))
}

/// The device a token holder asks to be relayed to (`hosts.md#relay`): by
/// its device key, or, where the holder has no log to know that by, by the
/// static key the host named it by in its reply to `connect` (D344).
pub(crate) enum RelayTo {
    Device(KeyId),
    Static([u8; 32]),
}

impl RelayTo {
    /// Exactly one of the two, or it is malformed.
    pub(crate) fn of(r: &Record) -> Option<RelayTo> {
        let whole = |v: &Value| <[u8; 32]>::try_from(v.as_bytes()?).ok();
        match (r.get(2), r.get(3)) {
            (Some(k), None) => whole(k).map(RelayTo::Device),
            (None, Some(x)) => whole(x).map(RelayTo::Static),
            _ => None,
        }
    }
}

/// Relay bytes left.
type Budget = Arc<std::sync::atomic::AtomicU64>;

/// Relay bytes a day for `token`, as this person's own host: the quota it
/// sets itself (`hosts.md#a-persons-own-host`). For a contact who may reach
/// this person directly, what the settings say, enough for calls; for any
/// other, as much as a contact's host gives a whole person by default.
pub(crate) fn token_relay_bytes(d: &Daemon, token: &Token) -> u64 {
    match given_to_a_contact(d, token) {
        true => d.config().relay_mb_a_day.saturating_mul(1_000_000),
        false => crate::hosting::RELAY_BYTES,
    }
}

/// Whether this person gave `token` to a contact who may reach them
/// directly, in the relationship the two share.
fn given_to_a_contact(d: &Daemon, token: &Token) -> bool {
    let core = d.core();
    let Some(me) = core.identity.as_ref().map(|i| i.id()) else {
        return false;
    };
    let contacts = core.contacts();
    let mut direct = contacts.iter().filter(|c| c.connects());
    direct.any(|c| {
        core.reach_of(&c.space, &me)
            .iter()
            .any(|r| r.token == *token)
    })
}

/// What is left of `token`'s relay bytes today, shared by every channel
/// opened under it.
fn token_relay(d: &Daemon, token: &Token) -> Budget {
    let day = unix_now() / (24 * 60 * 60);
    let kept = |all: &mut HashMap<(Token, u64), Budget>| {
        all.retain(|(_, at), _| *at == day);
        all.get(&(*token, day)).cloned()
    };
    if let Some(left) = kept(&mut lock(&d.rendezvous.token_relay)) {
        return left;
    }
    // asked with nothing else locked: it reads the person's contacts
    let new = Arc::new(std::sync::atomic::AtomicU64::new(token_relay_bytes(
        d, token,
    )));
    let mut all = lock(&d.rendezvous.token_relay);
    all.entry((*token, day)).or_insert(new).clone()
}

/// Opens a channel between a token holder and `other`, if that device agreed
/// to them lately, within `budget`.
pub(crate) fn relay_holder_to(
    d: &Daemon,
    s: &Session,
    other: Option<Session>,
    budget: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Record {
    let other = other.filter(|o| {
        let agreed = lock(&d.rendezvous.agreed);
        let when = agreed.get(&(s.peer_static(), o.peer_static()));
        when.is_some_and(|t| t.elapsed() < AGREED_FOR)
    });
    match other {
        Some(other) => open_channel_within(d, s, &other, budget),
        None => error(UNKNOWN),
    }
}

/// A host of this person's says a token holder is looking for this device:
/// first to ask whether they may, and then, once this device agreed, where
/// they are.
fn holder_incoming(d: &Arc<Daemon>, s: &Session, r: &Record, token: &Token) {
    let who = r.get(1).and_then(Value::as_bytes);
    let Some(who) = who.and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return;
    };
    let theirs = trusted_holder(d, token, &s.peer_static(), &who);
    // A member who is not this person's contact is relayed through the
    // host, and told of no address of this device's (D327).
    let member = match theirs {
        Some(_) => None,
        None => d.core().relayed_member(token, &s.peer_static(), &who),
    };
    match r.get(2).and_then(read_address) {
        None => {
            // someone with a code shown here to help a contact come back,
            // who has proved nothing yet (D343)
            let helped = crate::helped::shows_through(d, token, &s.peer_static());
            let mut answer = Record::new()
                .with(0, OP_ANSWER)
                .with(1, who)
                .with(2, theirs.is_some() || member.is_some() || helped);
            if helped {
                tracing::info!("agreeing to someone with the code shown here, through the host");
                answer = answer.with(ANSWER_THROUGH, true);
            }
            if let Some((identity, _, link)) = member {
                crate::members::admit_relayed(d, token, &link);
                crate::members::carry_on_session(d, &who, &identity, token);
                tracing::info!(
                    "agreeing to {} through the host at {} alone, as a member of a space with \
                     this person",
                    short(&identity),
                    short(&s.peer_static())
                );
                answer = answer.with(ANSWER_THROUGH, true);
            }
            tell_device(s.clone(), Service::RENDEZVOUS, answer);
        }
        Some(at) => {
            if let Some(link) = theirs.filter(|l| !d.is_direct_ip(l.x25519())) {
                let d = d.clone();
                tokio::spawn(async move { punch(&d, &link, vec![at]).await });
            }
        }
    }
}

/// The link key of a trusted contact's device with static key `who`, if this
/// person gave that contact `token` for the host `host`.
fn trusted_holder(
    d: &Daemon,
    token: &Token,
    host: &[u8; 32],
    who: &[u8; 32],
) -> Option<HybridPublicKey> {
    let core = d.core();
    let me = core.identity.as_ref()?.id();
    for c in core.contacts().iter().filter(|c| c.connects()) {
        let reach = core.reach_of(&c.space, &me);
        let gave = reach.iter().any(|r| r.token == *token && r.host == *host);
        if !gave {
            continue;
        }
        let Some(o) = core.others.get(&c.identity) else {
            continue;
        };
        let st = o.log.state();
        // A frozen identity's keys open nothing (`identity.md`).
        if st.frozen {
            continue;
        }
        let links = st.keys.values().filter_map(|k| k.link_key.clone());
        if let Some(link) = links.into_iter().find(|l| l.x25519() == who) {
            return Some(link);
        }
    }
    None
}

/// A contact's device, by the X25519 half of its link key.
fn contact_device(d: &Daemon, who: &[u8; 32], x: &[u8; 32]) -> Option<(KeyId, HybridPublicKey)> {
    let core = d.core();
    let st = core.others.get(who)?.log.state();
    if st.frozen {
        return None;
    }
    let found = st.keys.values().find_map(|k| {
        let link = k.link_key.clone()?;
        (link.x25519() == x).then_some((k.key, link))
    });
    found
}

/// Looks, through the hosts their reach nodes name, for the trusted contacts
/// in use with a device this one has no session with. A session with one
/// device is not enough: it may be their host, and a call rings the devices a
/// person uses. Each is looked for now and then, and a call looks at once.
pub async fn reach_contacts(d: Arc<Daemon>) {
    let wanted: Vec<([u8; 32], SpaceId)> = {
        let core = d.core();
        let contacts = core.contacts();
        let missing = |who: &[u8; 32]| {
            let Some(o) = core.others.get(who) else {
                return false;
            };
            let st = o.log.state();
            // one that could not be read waits its turn (`unreadable.rs`)
            let links = st
                .keys
                .values()
                .filter_map(|k| Some((k.key, k.link_key.as_ref()?)));
            links
                .into_iter()
                .any(|(k, l)| !d.is_online(l.x25519()) && d.unreadable.due(&k, l.x25519()))
        };
        let ones = contacts.iter().filter(|c| c.connects());
        let ones = ones.filter(|c| d.rendezvous.in_use(&c.identity));
        ones.filter(|c| missing(&c.identity))
            .map(|c| (c.identity, c.space))
            .collect()
    };
    let unused: Vec<Session> = {
        let mut paths = lock(&d.rendezvous.paths);
        let mut unused = Vec::new();
        paths.retain(|_, (who, host)| {
            let relayed = d.sessions_of(who).iter().any(Session::is_relayed);
            if !relayed && !host.is_closed() {
                unused.push(host.clone());
            }
            relayed && !host.is_closed()
        });
        unused
    };
    for host in unused {
        crate::members::let_go(&d, host, "no longer relaying");
    }
    for (who, space) in wanted {
        let due = lock(&d.rendezvous.looked)
            .get(&who)
            .is_none_or(|t| t.elapsed() >= REACH_EVERY);
        if due {
            let d = d.clone();
            tokio::spawn(async move { reach(&d, who, space).await });
        }
    }
}

/// Looks for a contact now, unless that was done a moment ago, and says
/// whether there is a session with them after. A look under way already is
/// waited for, as long from its beginning as one that begins here.
pub async fn reach_now(d: &Arc<Daemon>, who: [u8; 32], space: SpaceId) -> bool {
    let recent = lock(&d.rendezvous.looked)
        .get(&who)
        .is_some_and(|t| t.elapsed() < REACH_GAP);
    if !recent {
        // Waited for, not cut short: a look stopped halfway would leave a
        // session with the host open.
        let looking = tokio::spawn({
            let d = d.clone();
            async move { reach(&d, who, space).await }
        });
        let _ = tokio::time::timeout(REACH_WITHIN, looking).await;
    }
    // One may have begun just before: turning to someone looks for them too.
    let under_way = || {
        let begun = lock(&d.rendezvous.looked).get(&who).copied();
        lock(&d.rendezvous.looking).contains(&who)
            && begun.is_some_and(|t| t.elapsed() < REACH_WITHIN)
    };
    while under_way() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !d.sessions_of(&who).is_empty()
}

/// What a look for a contact went without.
#[derive(Clone, Copy)]
struct Lacked {
    /// None of this person's other devices was in session here, to be asked.
    helpers: bool,
    /// Their space was not here, or it named no host of theirs.
    hosts: bool,
}

/// Looks once more for each contact in use whose last look went without
/// someone to ask who is there now. A device that does not help looks for a
/// contact new to it once, and never on a timer (D86). One just added learns
/// of its person's contacts between two sessions with the device that added
/// it, and before their spaces have come: that one look had nobody to ask
/// and nowhere to go, and the device stayed out of touch until its person
/// turned to them. Nothing is sent to find that out, and a look that had
/// both is not made again here.
pub(crate) fn look_again(d: &Arc<Daemon>) {
    let lacked = lock(&d.rendezvous.lacked).clone();
    if lacked.is_empty() {
        return;
    }
    let helped = !helpers(d).is_empty();
    let mut again = Vec::new();
    let mut over = Vec::new();
    {
        let core = d.core();
        let contacts = core.contacts();
        for (who, l) in lacked {
            let c = contacts.iter().find(|c| c.identity == who && c.connects());
            let c = c.filter(|_| d.rendezvous.in_use(&who) && d.sessions_of(&who).is_empty());
            let Some(c) = c else {
                over.push(who);
                continue;
            };
            let named = || !core.reach_of(&c.space, &who).is_empty();
            if (l.helpers && helped) || (l.hosts && named()) {
                again.push((who, c.space));
            }
        }
    }
    let mut lacked = lock(&d.rendezvous.lacked);
    for who in over {
        lacked.remove(&who);
    }
    for (who, space) in again {
        // one under way may have passed that by: asked about next time
        if lock(&d.rendezvous.looking).contains(&who) {
            continue;
        }
        lacked.remove(&who);
        tracing::debug!(
            "looking for {} again: there is more to ask now",
            short(&who)
        );
        let d = d.clone();
        tokio::spawn(async move { reach(&d, who, space).await });
    }
}

/// A contact being looked for, until this goes.
struct Looking<'a> {
    d: &'a Daemon,
    who: [u8; 32],
}

impl Drop for Looking<'_> {
    fn drop(&mut self) {
        lock(&self.d.rendezvous.looking).remove(&self.who);
    }
}

async fn reach(d: &Arc<Daemon>, who: [u8; 32], space: SpaceId) {
    if !lock(&d.rendezvous.looking).insert(who) {
        return;
    }
    let _looking = Looking { d, who };
    lock(&d.rendezvous.looked).insert(who, Instant::now());
    let reach = d.core().reach_of(&space, &who);
    let lacked = Lacked {
        helpers: helpers(d).is_empty(),
        hosts: reach.is_empty(),
    };
    {
        let mut all = lock(&d.rendezvous.lacked);
        match lacked.helpers || lacked.hosts {
            true => all.insert(who, lacked),
            false => all.remove(&who),
        };
    }
    let usable = crate::mailbox::addresses(d, &reach, false).await;
    let names = reach
        .iter()
        .flat_map(|r| &r.endpoints)
        .filter(|e| e.is_name());
    let names = match names.count() {
        0 => String::new(),
        n => format!(", then {} to look up", plural(n, "name")),
    };
    d.rendezvous.look_begins(
        &who,
        format!(
            "looking for them: {} named in your space, {} address{} to try{names}",
            plural(reach.len(), "host"),
            usable.len(),
            if usable.len() == 1 { "" } else { "es" }
        ),
    );
    // Their own devices first: an anchor of this person's may be in touch.
    through_helpers(d, &who).await;
    // Then their known paths, beside their hosts, so neither waits on the
    // other.
    let paths = (!all_reached(d, &who)).then(|| {
        let d = d.clone();
        tokio::spawn(async move { crate::known::try_paths(&d, &who).await })
    });
    tracing::debug!("looking for {} at {} hosts", short(&who), reach.len());
    // The addresses first, and the names only when none answered (D142).
    for names in [false, true] {
        if names && all_reached(d, &who) {
            break;
        }
        let addrs = match names {
            false => usable.clone(),
            true => crate::mailbox::addresses(d, &reach, true).await,
        };
        for (r, addr) in addrs {
            if all_reached(d, &who) {
                break;
            }
            // A host that is a device of theirs, as one that named itself
            // (D72), is theirs to reach directly, as a trusted contact's.
            if let Some((_, link)) = contact_device(d, &who, &r.host) {
                if !reached(d, link.x25519()) {
                    match d.dial(|c| Target::new(addr, c, &link)).await {
                        Ok(s) => {
                            d.on_session(s);
                            d.rendezvous.step(
                                &who,
                                Some(true),
                                format!("their device at {addr}, named as their host: reached"),
                            );
                        }
                        Err(e) => d.rendezvous.step(
                            &who,
                            Some(false),
                            format!("their device at {addr}, named as their host: {e}"),
                        ),
                    }
                }
            }
            if let Err(e) = through_host(d, &who, r, addr).await {
                d.rendezvous
                    .step(&who, Some(false), format!("their host at {addr}: {e:#}"));
                tracing::debug!("looking for {} at {addr}: {e:#}", short(&who));
            }
        }
    }
    if let Some(p) = paths {
        let _ = p.await;
    }
    // Last, when nothing found any of theirs: this device's own network,
    // where multicast may not carry (`hosts.md#looking-for-someone`).
    if !any_reached(d, &who) {
        crate::known::sweep(d, who).await;
    }
}

/// Whether any device of a contact's has a session that answers for it.
fn any_reached(d: &Daemon, who: &[u8; 32]) -> bool {
    let core = d.core();
    let Some(o) = core.others.get(who) else {
        return false;
    };
    let links: Vec<[u8; 32]> = o
        .log
        .state()
        .keys
        .values()
        .filter_map(|k| Some(*k.link_key.as_ref()?.x25519()))
        .collect();
    drop(core);
    links.iter().any(|x| reached(d, x))
}

fn plural(n: usize, what: &str) -> String {
    format!("{n} {what}{}", if n == 1 { "" } else { "s" })
}

/// Whether every device of a contact's has a session here.
fn all_reached(d: &Daemon, who: &[u8; 32]) -> bool {
    let core = d.core();
    let Some(o) = core.others.get(who) else {
        return false;
    };
    let st = o.log.state();
    let links: Vec<[u8; 32]> = st
        .keys
        .values()
        .filter_map(|k| Some(*k.link_key.as_ref()?.x25519()))
        .collect();
    drop(core);
    links.iter().all(|x| reached(d, x))
}

/// A contact's device as `contact-status` names it: the start of its key.
fn device_label(device: &KeyId) -> String {
    hex::encode(&device[..8])
}

/// One of this person's devices, by its session, as a person names it.
fn own_label(d: &Daemon, s: &Session) -> String {
    let own = d.core().is_own_device(&s.peer_static());
    own.map_or_else(|| short(&s.peer_static()), |k| d.device_name(&k))
}

fn addr_list(a: &[SocketAddr]) -> String {
    if a.is_empty() {
        return "no address".into();
    }
    a.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Asks this person's own devices for a contact's devices they are in touch
/// with, tries each directly, and relays through the helper to any that cannot
/// be reached that way. Without a host, this is how such a contact is found.
/// Each helper is asked once for each of their devices not reached
/// (D151).
async fn through_helpers(d: &Arc<Daemon>, who: &[u8; 32]) {
    // Every device of theirs reached already: nothing to ask, and asking
    // would have theirs try this one again.
    let missing: Vec<KeyId> = {
        let core = d.core();
        let theirs = core.others.get(who).map(|o| o.log.state());
        let devices: Vec<(KeyId, [u8; 32])> = theirs
            .iter()
            .flat_map(|st| {
                st.keys
                    .values()
                    .filter_map(|k| Some((k.key, *k.link_key.as_ref()?.x25519())))
            })
            .collect();
        drop(core);
        let unreached = devices.into_iter().filter(|(_, x)| !reached(d, x));
        unreached.map(|(k, _)| k).collect()
    };
    if missing.is_empty() {
        d.rendezvous.step(
            who,
            Some(true),
            "every device of theirs reached already".into(),
        );
        return;
    }
    let helpers = helpers(d);
    if helpers.is_empty() {
        d.rendezvous.step(
            who,
            None,
            "no other device of yours to ask: none is connected directly here".into(),
        );
    }
    for helper in helpers {
        let name = own_label(d, &helper);
        let mut found: Vec<Found> = Vec::new();
        let mut answered = false;
        let mut why = None;
        for reply in call_each(&helper, connect_asks(&missing, Some(who))).await {
            match reply {
                Ok(r) if r.get(0).and_then(Value::as_uint) == Some(OP_CONNECT) => {
                    answered = true;
                    let list = r.record_list(1).unwrap_or_default();
                    let room = MAX_FOUND.saturating_sub(found.len());
                    found.extend(list.into_iter().take(room).filter_map(read_found));
                }
                Ok(_) => why = Some("it refused".to_owned()),
                Err(e) => {
                    tracing::debug!(
                        "asking {} for {}: {e:#}",
                        short(&helper.peer_static()),
                        short(who)
                    );
                    why = Some(format!("{e:#}"));
                }
            }
        }
        if !answered {
            let why = why.unwrap_or_else(|| "no answer".to_owned());
            d.rendezvous
                .step(who, Some(false), format!("asked your {name}: {why}"));
            continue;
        }
        d.rendezvous.step(
            who,
            Some(!found.is_empty()),
            format!(
                "asked your {name}: in touch with {} of their devices",
                found.len()
            ),
        );
        for f in found {
            let Some((device, link)) = contact_device(d, who, &f.device) else {
                continue;
            };
            d.known.heard(&device);
            if reached(d, link.x25519()) {
                continue;
            }
            try_found(d, who, &device, &link, &f, &helper, &name, None).await;
        }
    }
}

/// The always-on devices of trusted contacts this device stays in touch with
/// when its person has no host of their own, with where each listens: the
/// hosts their reach nodes name that are their own devices. Those of the
/// contacts last in use come first, and only a few (`hosts.md#staying-reachable`).
pub fn standing(d: &Daemon) -> Vec<(KeyId, HybridPublicKey)> {
    let core = d.core();
    if core.identity.is_none() || !core.mailboxes().is_empty() {
        return Vec::new();
    }
    let used: HashMap<[u8; 32], Instant> = lock(&d.rendezvous.in_use)
        .iter()
        .map(|(w, (t, _))| (*w, *t))
        .collect();
    let mut contacts: Vec<_> = core
        .contacts()
        .into_iter()
        .filter(|c| c.connects())
        .collect();
    contacts.sort_by_key(|c| std::cmp::Reverse(used.get(&c.identity).copied()));
    let mut out = Vec::new();
    let mut kept = 0;
    for c in contacts {
        if kept >= STANDING {
            break;
        }
        let Some(o) = core.others.get(&c.identity) else {
            continue;
        };
        let st = o.log.state();
        if st.frozen {
            continue;
        }
        let hosts: Vec<[u8; 32]> = core
            .reach_of(&c.space, &c.identity)
            .iter()
            .map(|r| r.host)
            .collect();
        let theirs: Vec<_> = st
            .keys
            .values()
            .filter_map(|k| Some((k.key, k.link_key.clone()?)))
            .filter(|(_, l)| hosts.contains(l.x25519()))
            .collect();
        if !theirs.is_empty() {
            kept += 1;
            out.extend(theirs);
        }
    }
    out
}

/// Tries each of a trusted contact's devices at an address the person
/// gives, as a step of a look: the way out when neither side names anything
/// the other can use.
pub async fn try_at(d: &Arc<Daemon>, who: [u8; 32], addr: SocketAddr) {
    let theirs: Vec<(KeyId, HybridPublicKey)> = {
        let core = d.core();
        let Some(o) = core.others.get(&who) else {
            return;
        };
        let st = o.log.state();
        st.keys
            .values()
            .filter_map(|k| Some((k.key, k.link_key.clone()?)))
            .collect()
    };
    // Beside a look under way, not instead of it: what a person asks for is
    // tried, and said.
    let first = lock(&d.rendezvous.looking).insert(who);
    let _looking = first.then(|| Looking { d, who });
    let text = format!("trying their devices at {addr}, as you asked");
    match first {
        true => d.rendezvous.look_begins(&who, text),
        false => d.rendezvous.step(&who, None, text),
    }
    for (device, link) in theirs {
        if reached(d, link.x25519()) {
            continue;
        }
        punch(d, &link, vec![addr]).await;
        if reached(d, link.x25519()) {
            d.rendezvous.step(
                &who,
                Some(true),
                format!("their {}: reached at {addr}", device_label(&device)),
            );
            return;
        }
    }
    d.rendezvous.step(
        &who,
        Some(false),
        format!("none of their devices answered at {addr}"),
    );
}

/// Where a trusted contact's tag was seen (D74).
#[derive(Clone)]
pub enum Near {
    /// On the local network, in an advertisement for this address.
    Lan(SocketAddr),
    /// Over Bluetooth (`carriers/ble.md`), from this device.
    Ble(crate::bluetooth::Seen),
}

impl Near {
    fn carrier(&self) -> Carrier {
        match self {
            Near::Lan(_) => Carrier::Lan,
            Near::Ble(_) => Carrier::Ble,
        }
    }

    fn key(&self) -> String {
        match self {
            Near::Lan(a) => a.to_string(),
            Near::Ble(s) => format!("bluetooth {}", s.addr),
        }
    }

    fn said(&self) -> String {
        match self {
            Near::Lan(a) => format!("on the local network at {a}"),
            Near::Ble(s) => format!("over Bluetooth, at {}", s.addr),
        }
    }
}

/// An advertisement on the local network carried a trusted contact's tag
/// (D74, `hosts.md#local-discovery`): each of their devices without a
/// session is tried at its address, as at one their host named. A tag is a
/// hint to try and nothing more: only a session says they are near, and
/// the trail says which. Each address is tried at most once in
/// [`NEARBY_EVERY`].
pub async fn found_nearby(d: &Arc<Daemon>, who: [u8; 32], addr: SocketAddr) {
    found_near(d, who, Near::Lan(addr)).await
}

/// A trusted contact's tag was seen, on the local network or over
/// Bluetooth: [`found_nearby`], wherever it was.
pub async fn found_near(d: &Arc<Daemon>, who: [u8; 32], near: Near) {
    let trusted = crate::presence::by_identity(&d.core())
        .get(&who)
        .is_some_and(|(t, _)| *t);
    if !trusted {
        return;
    }
    let theirs: Vec<(KeyId, HybridPublicKey)> = {
        let core = d.core();
        let Some(o) = core.others.get(&who) else {
            return;
        };
        let st = o.log.state();
        if st.frozen {
            return;
        }
        st.keys
            .values()
            .filter_map(|k| Some((k.key, k.link_key.clone()?)))
            .collect()
    };
    // Their tag seen: their known paths are checked as usual again (D86).
    for (k, _) in &theirs {
        d.known.heard(k);
    }
    // Over Bluetooth a device with any session is left alone; on the LAN
    // one reached only over Bluetooth is tried, for something better.
    let carrier = near.carrier();
    let have = |l: &HybridPublicKey| match carrier {
        Carrier::Lan => reached(d, l.x25519()),
        Carrier::Ble => d.is_online(l.x25519()),
    };
    if theirs.iter().all(|(_, l)| have(l)) {
        return;
    }
    let place = near.key();
    // Where a session was reached before, or an address the book has for
    // one of their devices, the minute's tries are not spent.
    let known_place = lock(&d.rendezvous.nearby_reached).contains(&(who, place.clone()))
        || match &near {
            Near::Lan(addr) => {
                let book = lock(&d.book);
                let there = book.at(addr);
                theirs
                    .iter()
                    .any(|(k, _)| there.iter().any(|x| **x == hex::encode(k)))
            }
            Near::Ble(_) => false,
        };
    if !d
        .rendezvous
        .may_try_nearby(who, carrier, &place, known_place)
    {
        return;
    }
    // One try at a time for a contact on each carrier, apart from the
    // looks through hosts.
    if !lock(&d.rendezvous.nearby_going).insert((who, carrier)) {
        return;
    }
    struct Going<'a>(&'a Daemon, ([u8; 32], Carrier));
    impl Drop for Going<'_> {
        fn drop(&mut self) {
            lock(&self.0.rendezvous.nearby_going).remove(&self.1);
        }
    }
    let _going = Going(d, (who, carrier));
    let remember = || {
        let mut held = lock(&d.rendezvous.nearby_reached);
        if !held.contains(&(who, place.clone())) {
            if held.len() >= NEARBY_REACHED {
                held.pop_front();
            }
            held.push_back((who, place.clone()));
        }
    };
    let at = near.said();
    let found = |device: &KeyId| {
        d.rendezvous.nearby_step(
            &who,
            Some(true),
            format!("their {}: found {at}", device_label(device)),
        );
        tracing::info!("found {} {at}", short(&who));
    };
    let theirs: Vec<(KeyId, HybridPublicKey)> =
        theirs.into_iter().filter(|(_, l)| !have(l)).collect();
    match &near {
        Near::Lan(addr) => {
            for (device, link) in theirs {
                if have(&link) {
                    continue;
                }
                match d.dial(|c| Target::new(*addr, c, &link)).await {
                    Ok(s) => {
                        d.on_session(s);
                        remember();
                        found(&device);
                        // the first that answers: the tag was one device's
                        return;
                    }
                    Err(e) => tracing::debug!("{} at {addr}: {e}", short(&device)),
                }
            }
        }
        // One channel, and every device of theirs tried on it at once:
        // only the one at the other end answers.
        Near::Ble(seen) => {
            let links: Vec<HybridPublicKey> = theirs.iter().map(|(_, l)| l.clone()).collect();
            match crate::bluetooth::dial(d, seen, &links).await {
                Ok(s) => {
                    let ps = s.peer_static();
                    d.on_session(s);
                    remember();
                    if let Some((device, _)) = theirs.iter().find(|(_, l)| *l.x25519() == ps) {
                        found(device);
                    }
                    return;
                }
                Err(e) => tracing::debug!("{} {at}: {e:#}", short(&who)),
            }
        }
    }
    d.rendezvous.nearby_step(
        &who,
        Some(false),
        format!("their tag seen {at}: none of their devices answered"),
    );
}

/// Tries a contact's device where a helper says it is, and else relays
/// through the helper, noting each step.
#[allow(clippy::too_many_arguments)]
async fn try_found(
    d: &Arc<Daemon>,
    who: &[u8; 32],
    device: &KeyId,
    link: &HybridPublicKey,
    f: &Found,
    helper: &Session,
    helper_name: &str,
    token: Option<[u8; 16]>,
) {
    let addresses = f.addresses();
    let label = device_label(device);
    punch(d, link, addresses.clone()).await;
    if reached(d, link.x25519()) {
        d.rendezvous.step(
            who,
            Some(true),
            format!(
                "their {label}: reached directly, tried {}",
                addr_list(&addresses)
            ),
        );
        return;
    }
    d.rendezvous.step(
        who,
        Some(false),
        format!(
            "their {label}: no answer directly at {}",
            addr_list(&addresses)
        ),
    );
    let mut ask = Record::new().with(0, OP_RELAY);
    if let Some(t) = token {
        ask = ask.with(1, t);
    }
    let ask = ask.with(2, *device);
    match relay(d, helper, ask, device, link).await {
        Ok(()) => d.rendezvous.step(
            who,
            Some(true),
            format!("their {label}: relayed through {helper_name}"),
        ),
        Err(e) => {
            d.rendezvous.step(
                who,
                Some(false),
                format!("their {label}: relay through {helper_name}: {e:#}"),
            );
            tracing::debug!("relaying to {}: {e:#}", short(device));
        }
    }
}

/// Asks a contact's host for their devices, tries each directly, and relays
/// to any that cannot be reached that way. The session with the host stays
/// open while a relay runs through it.
async fn through_host(
    d: &Arc<Daemon>,
    who: &[u8; 32],
    r: &Reach,
    addr: SocketAddr,
) -> anyhow::Result<()> {
    let (mut host, mut asks) = host_session(d, r, addr, false).await?;
    let ask = Record::new().with(0, OP_CONNECT).with(1, r.token);
    let mut reply = call(&host, Service::RENDEZVOUS, ask.clone()).await;
    if reply.is_err() && asks.is_none() {
        // The session it found may have been one the host was ending, as
        // a direct one from someone it does not take for a trusted
        // contact ("prove first"), and another such may be open by now:
        // once more, on a session of its own with the token.
        (host, asks) = host_session(d, r, addr, true).await?;
        reply = call(&host, Service::RENDEZVOUS, ask).await;
    }
    let found = match reply {
        Ok(reply) if reply.get(0).and_then(Value::as_uint) == Some(OP_CONNECT) => {
            let list = reply.record_list(1).unwrap_or_default();
            list.into_iter()
                .take(MAX_FOUND)
                .filter_map(read_found)
                .collect()
        }
        Ok(_) => Vec::new(),
        Err(e) => {
            if asks.is_some() {
                crate::members::let_go(d, host, "no answer");
            }
            return Err(e);
        }
    };
    tracing::debug!(
        "{}'s host named {} of their devices",
        short(who),
        found.len()
    );
    d.rendezvous.step(
        who,
        Some(!found.is_empty()),
        format!(
            "their host at {addr}: {} of their devices there, and agreeing",
            found.len()
        ),
    );
    for f in found {
        let Some((device, link)) = contact_device(d, who, &f.device) else {
            continue;
        };
        if reached(d, link.x25519()) {
            continue;
        }
        let name = format!("their host at {addr}");
        try_found(d, who, &device, &link, &f, &host, &name, Some(r.token)).await;
    }
    let relayed = d.sessions_of(who).iter().any(Session::is_relayed);
    if asks.is_some() {
        if relayed {
            lock(&d.rendezvous.paths).insert(r.host, (*who, host));
        } else {
            crate::members::let_go(d, host, "done");
        }
    } else if d.session(&r.host).is_none() {
        // one kept for another relay, which must not end with that
        for s in d.sessions_of(who).iter().filter(|s| s.is_relayed()) {
            crate::members::keep_relay(d, host.clone(), s.peer_static());
        }
    }
    Ok(())
}

/// A session with a contact's host: one already open, or a new one opened
/// with the token, which says nothing of who is asking. A new one comes with
/// what keeps it the only one there. With `fresh`, always a new one.
async fn host_session<'a>(
    d: &'a Arc<Daemon>,
    r: &Reach,
    addr: SocketAddr,
    fresh: bool,
) -> anyhow::Result<(Session, Option<AtHost<'a>>)> {
    let there = |fresh| match fresh {
        true => None,
        false => d.session(&r.host).or_else(|| held(d, &r.host)),
    };
    session_at(d, r.host, &r.token, addr, || there(fresh)).await
}

/// The session a relay to someone runs through at `host`, open still.
pub(crate) fn held(d: &Daemon, host: &[u8; 32]) -> Option<Session> {
    let path = lock(&d.rendezvous.paths).get(host).map(|(_, s)| s.clone());
    let path = path.filter(|s| !s.is_closed());
    path.or_else(|| crate::members::kept(d, host))
}

/// A session with someone else's host: the one `there` gives, or else a new
/// one opened with `token` at `addr`, which says nothing of who is asking,
/// with what keeps it the only one there while it is asked on.
pub(crate) async fn session_at<'a>(
    d: &'a Arc<Daemon>,
    host: [u8; 32],
    token: &Token,
    addr: SocketAddr,
    there: impl Fn() -> Option<Session>,
) -> anyhow::Result<(Session, Option<AtHost<'a>>)> {
    anyhow::ensure!(
        host != *d.keys.link.public_key().x25519(),
        "that host is this device"
    );
    // Another errand there, a mailbox's say, is quick: this waits for it
    // rather than give up on a call.
    let asked = Instant::now();
    loop {
        if let Some(s) = there() {
            return Ok((s, None));
        }
        // in this order: it is said to be asked at before its turn is over
        let going = crate::mailbox::going_to(d, host);
        if let Some(_going) = going.filter(|_| !d.rendezvous.asks_at(&host)) {
            let secret = derive(Purpose::Token, token);
            let target = |c| Target::invitation(addr, c, host, &secret[..]).anonymous();
            let s = d.dial(target).await?;
            // said while nothing else can go there
            lock(&d.rendezvous.asked_at).insert(host);
            let asks = AtHost { d, host };
            return Ok((s, Some(asks)));
        }
        anyhow::ensure!(asked.elapsed() < HOST_IN_USE_FOR, "that host is in use");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Asks a host, on `host`, for the devices of whoever gave out `token`
/// that agree to this one, with `connect` (`hosts.md#rendezvous`): each
/// by its static key, and where it is said to be. A member who is not
/// their contact is told of no address (D327), and none is tried here.
pub(crate) async fn found_with_token(
    host: &Session,
    token: Token,
) -> anyhow::Result<Vec<[u8; 32]>> {
    let ask = Record::new().with(0, OP_CONNECT).with(1, token);
    let reply = call(host, Service::RENDEZVOUS, ask).await?;
    anyhow::ensure!(
        reply.get(0).and_then(Value::as_uint) == Some(OP_CONNECT),
        "refused"
    );
    let list = reply.record_list(1).unwrap_or_default();
    Ok(list
        .into_iter()
        .take(MAX_FOUND)
        .filter_map(read_found)
        .map(|f| f.device)
        .collect())
}

/// Asks a host, on `host`, for a channel to `device` with `token`
/// (`hosts.md#relay`): the channel's number.
pub(crate) async fn channel_with_token(
    host: &Session,
    token: Token,
    device: &KeyId,
) -> anyhow::Result<u32> {
    let ask = Record::new()
        .with(0, OP_RELAY)
        .with(1, token)
        .with(2, *device);
    let reply = call(host, Service::RELAY, ask).await?;
    anyhow::ensure!(
        reply.get(0).and_then(Value::as_uint) == Some(OP_RELAY),
        "refused"
    );
    reply
        .get(1)
        .and_then(Value::as_uint)
        .and_then(|c| u32::try_from(c).ok())
        .ok_or_else(|| anyhow::anyhow!("no channel"))
}

/// [`channel_with_token`], to a device known only by the static key `x`
/// the host just named it by (D344).
pub(crate) async fn channel_to_static(
    host: &Session,
    token: Token,
    x: &[u8; 32],
) -> anyhow::Result<u32> {
    let ask = Record::new().with(0, OP_RELAY).with(1, token).with(3, *x);
    let reply = call(host, Service::RELAY, ask).await?;
    let code = reply.get(1).and_then(Value::as_uint);
    match reply.get(0).and_then(Value::as_uint) {
        Some(OP_RELAY) => code
            .and_then(|c| u32::try_from(c).ok())
            .ok_or_else(|| anyhow::anyhow!("no channel")),
        Some(OP_ERROR) if code == Some(FULL) => {
            anyhow::bail!("the host is too busy to pass this on now; try again later")
        }
        _ => anyhow::bail!("the host does not pass this on"),
    }
}

/// How long the channels of a device whose session was replaced wait for
/// the newer one to be served here. It is there already, or a round trip
/// away: past this, no newer one came.
const NEWER_WITHIN: Duration = Duration::from_secs(10);

/// A session with this device ended, and what went through it is over. Not
/// so where a newer one with the same device took its place: a channel is
/// between two devices, and the link moves it to the newer session
/// (`hosts.md#relay`).
pub fn session_closed(d: &Arc<Daemon>, peer_static: &[u8; 32], replaced: bool) {
    lock(&d.rendezvous.present).remove(peer_static);
    lock(&d.rendezvous.presented).remove(peer_static);
    if !replaced {
        close_channels(d, peer_static);
        return;
    }
    let relays_for = |v: &[[u8; 32]; 2]| v.contains(peer_static);
    if !lock(&d.rendezvous.channels).values().any(relays_for) {
        return;
    }
    let (d2, peer) = (d.clone(), *peer_static);
    d.rt.spawn(async move {
        tokio::time::sleep(NEWER_WITHIN).await;
        if !d2.is_online(&peer) {
            close_channels(&d2, &peer);
        }
    });
}

/// Stops forwarding for a device.
fn close_channels(d: &Daemon, peer_static: &[u8; 32]) {
    lock(&d.rendezvous.channels).retain(|channel, devices| {
        let keep = !devices.contains(peer_static);
        if !keep {
            d.endpoint.relay_close(*channel);
        }
        keep
    });
}

#[cfg(test)]
mod nearby_tests {
    use super::*;

    /// D163: local addresses pass to a requester whose observed IP
    /// address, the port aside, is the owner device's.
    #[test]
    fn behind_one_router_is_the_same_ip_whatever_the_port() {
        let at = |s: &str| Some(s.parse::<SocketAddr>().unwrap());
        assert!(same_router(at("203.0.113.5:40001"), at("203.0.113.5:7171")));
        assert!(!same_router(at("203.0.113.5:7171"), at("203.0.113.6:7171")));
        assert!(!same_router(None, at("203.0.113.5:7171")));
    }

    #[test]
    fn tags_replayed_over_bluetooth_leave_the_lan_its_tries() {
        let r = Rendezvous::default();
        let who = [7u8; 32];
        // Played again from address after address over Bluetooth.
        let ble: Vec<bool> = (0..6)
            .map(|i| r.may_try_nearby(who, Carrier::Ble, &format!("bluetooth {i}"), false))
            .collect();
        assert_eq!(ble.iter().filter(|x| **x).count(), NEARBY_PER_MINUTE);
        // The local network has its own.
        assert!(r.may_try_nearby(who, Carrier::Lan, "192.168.1.9:7171", false));
        // A place a session was reached is tried whatever the minute's
        // tries, but not twice in ten seconds.
        assert!(r.may_try_nearby(who, Carrier::Ble, "bluetooth known", true));
        assert!(!r.may_try_nearby(who, Carrier::Ble, "bluetooth known", true));
        // Someone else's tries are theirs.
        assert!(r.may_try_nearby([8; 32], Carrier::Ble, "bluetooth 0", false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A device on battery looks for a contact new to it once. Where that
    /// look had nobody to ask and no host to go to, as on a device just
    /// added, it is made again once there is one, and not before, nor after.
    #[tokio::test]
    async fn a_look_that_went_without_is_made_again_once_there_is_more() {
        let mut t = crate::hosting::tests::Two::new().await;
        let (d, bo, rel) = (t.d.clone(), t.bo_id, t.rel);
        d.rendezvous.knows([bo]);
        let looks = || d.rendezvous.trail(&bo).looks;
        reach(&d, bo, rel).await;
        assert_eq!(looks(), 1);
        for _ in 0..3 {
            look_again(&d);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(looks(), 1, "nothing new to ask");

        let host = Reach {
            endpoints: vec![cardinal_space::grant::Endpoint::parse("127.0.0.1:9").unwrap()],
            host: [9; 32],
            token: [9; 16],
            extra: Record::new(),
        };
        t.bo_writes(vec![cardinal_space::relationship::set_reach(&bo, &[host])]);
        look_again(&d);
        let made = async {
            while looks() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let made = tokio::time::timeout(Duration::from_secs(10), made).await;
        assert!(made.is_ok(), "a host to go to now");
        for _ in 0..3 {
            look_again(&d);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(looks(), 2, "and that is all");
    }

    /// Turning to someone looks for them in the background, and a call looks
    /// for them itself. Whichever begins first, the call waits until it is
    /// over: it once said at once that they cannot be reached.
    #[tokio::test]
    async fn a_call_waits_for_a_look_that_began_before_it() {
        let t = crate::hosting::tests::Two::new().await;
        let (d, bo, rel) = (t.d.clone(), t.bo_id, t.rel);
        for since in [Duration::ZERO, REACH_GAP] {
            lock(&d.rendezvous.looking).insert(bo);
            let at = Instant::now().checked_sub(since).unwrap();
            lock(&d.rendezvous.looked).insert(bo, at);
            let under_way = Looking { d: &d, who: bo };
            let d2 = d.clone();
            let call = tokio::spawn(async move { reach_now(&d2, bo, rel).await });
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(!call.is_finished(), "it did not wait");
            drop(under_way);
            let over = tokio::time::timeout(Duration::from_secs(5), call).await;
            assert!(!over.expect("waits on").unwrap(), "nobody was found");
        }
        // one that takes as long as a call waits is not waited for afresh
        {
            let asked = Instant::now();
            lock(&d.rendezvous.looking).insert(bo);
            let _under_way = Looking { d: &d, who: bo };
            let at = asked.checked_sub(REACH_WITHIN).unwrap();
            lock(&d.rendezvous.looked).insert(bo, at);
            assert!(!reach_now(&d, bo, rel).await);
            assert!(asked.elapsed() < Duration::from_secs(1));
        }
        // one just over is not made again at once, nor waited for
        let asked = Instant::now();
        lock(&d.rendezvous.looked).insert(bo, asked);
        assert!(!reach_now(&d, bo, rel).await);
        assert!(asked.elapsed() < Duration::from_secs(1));
    }

    /// D151 (`hosts.md#rendezvous`): field 2 of `connect` is the signing
    /// key of the device to reach, as in `relay`, never the asker's own: a
    /// device looking for several asks once for each, with field 3 where
    /// they are a contact's. The device asked is about that one alone: it
    /// tells it and names it, or nothing where it is not there, and never
    /// the asker.
    #[test]
    fn connect_names_the_one_device_to_reach() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let asks = connect_asks(&[a, b], None);
        assert_eq!(asks.len(), 2);
        for (r, k) in asks.iter().zip([a, b]) {
            assert_eq!(r.get(0).and_then(Value::as_uint), Some(OP_CONNECT));
            assert_eq!(r.get(2).and_then(Value::as_bytes), Some(&k[..]));
            assert!(r.get(1).is_none() && r.get(3).is_none());
        }
        let who = [9u8; 32];
        let asks = connect_asks(&[b], Some(&who));
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].get(2).and_then(Value::as_bytes), Some(&b[..]));
        assert_eq!(asks[0].get(3).and_then(Value::as_bytes), Some(&who[..]));

        let asker = [10u8; 32];
        let present = [(asker, Some(a)), ([11; 32], Some(b)), ([12; 32], None)];
        assert_eq!(named_devices(present, &asker, &b), [[11; 32]]);
        assert!(named_devices(present, &asker, &a).is_empty(), "the asker");
        assert!(named_devices(present, &asker, &[7; 32]).is_empty());
        assert!(named_devices(present, &asker, &[7; 5]).is_empty());
    }

    /// D344: `relay` names the device by its key or by the static key
    /// `connect` gave, never both, and neither is no request.
    #[test]
    fn relay_names_a_device_one_way() {
        let ask = Record::new().with(0, OP_RELAY).with(1, [7u8; 16]);
        let by = |r: &Record| match RelayTo::of(r) {
            Some(RelayTo::Device(k)) => Some((2, k)),
            Some(RelayTo::Static(x)) => Some((3, x)),
            None => None,
        };
        for f in [2u64, 3] {
            assert_eq!(by(&ask.clone().with(f, [5u8; 32])), Some((f, [5; 32])));
            assert_eq!(by(&ask.clone().with(f, [5u8; 31])), None);
        }
        assert_eq!(by(&ask), None);
        assert_eq!(by(&ask.with(2, [5u8; 32]).with(3, [5u8; 32])), None);
    }

    #[test]
    fn an_address_reads_back() {
        for a in ["172.20.1.20:7171", "[2001:db8::1]:9"] {
            let a: SocketAddr = a.parse().unwrap();
            assert_eq!(read_address(&Value::Record(address_record(&a))), Some(a));
        }
        let wrong = Record::new().with(2, vec![1u8; 5]).with(3, 1u64);
        assert_eq!(read_address(&Value::Record(wrong)), None);
    }

    #[test]
    fn what_a_host_says_of_a_device_reads_back() {
        let f = Found {
            device: [7; 32],
            observed: Some("203.0.113.9:40000".parse().unwrap()),
            local: vec!["192.168.1.5:7171".parse().unwrap()],
        };
        let back = read_found(&found_record(&f)).unwrap();
        assert_eq!(back.device, f.device);
        assert_eq!(back.observed, f.observed);
        assert_eq!(back.local, f.local);
        assert_eq!(back.addresses()[0], f.local[0], "local first");
        assert_eq!(back.addresses()[1], f.observed.unwrap());

        // One seen over TCP has no address to punch to.
        let f = Found {
            device: [7; 32],
            observed: None,
            local: Vec::new(),
        };
        assert!(read_found(&found_record(&f))
            .unwrap()
            .addresses()
            .is_empty());
    }

    #[test]
    fn a_device_cannot_report_any_number_of_addresses() {
        let many: Vec<SocketAddr> = (0..100)
            .map(|n| SocketAddr::from(([10, 0, 0, n], 7171)))
            .collect();
        let v = address_list(&many);
        assert_eq!(read_addresses(Some(&v)).len(), MAX_LOCAL);
    }
}
