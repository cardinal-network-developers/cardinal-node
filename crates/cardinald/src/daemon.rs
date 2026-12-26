//! The daemon: holds everything, keeps sessions with this person's other
//! devices, syncs, serves the mount and the control socket.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_blob::{FsStore, Fsync};
use cardinal_identity::KeyId;
use cardinal_link::{
    Bind, CarrierKind, Endpoint, EndpointConfig, EndpointEvent, LocalIdentity, Session,
    SessionConfig, Target,
};
use cardinal_space::account;
use cardinal_space::files::created_node;
use cardinal_space::SpaceId;
use cardinal_sync::Label;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::config::Config;
use crate::core::{short, Core, Ingested};
use crate::directory::Directory;
use crate::keys::Keys;
use crate::net::{self, Access};
use crate::order;
use crate::paths::{write_private, Paths};

/// Who a session's peer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// One of this person's devices (its signing key).
    Own(KeyId),
    /// The admin device this device is pairing with, before it belongs to
    /// the identity (the identity id).
    PairingAdmin([u8; 32]),
    /// A device this one does not know, in a restore session, before it
    /// proved it holds the root key (`host.rs`).
    Restoring,
    /// The same device after it did.
    Proven,
    /// The same, where the root key is of someone this person's device
    /// stores for (`returning.rs`), until it is in their log: from then on
    /// it is a device of theirs as any.
    Returning([u8; 32]),
    /// A new device of a contact's in the first session of the code this
    /// person showed them (`helped.rs`, D341), which proved their root key:
    /// their identity log to read, and nothing else.
    Helped([u8; 32]),
    /// A device of someone this person has a relationship with (their
    /// identity, and the device's signing key).
    Contact([u8; 32], KeyId),
    /// A session opened with an invitation, before they have a relationship:
    /// the identity that used it or gave it, which is only a claim until
    /// that person's log says otherwise, and the space made for it, once
    /// there is one.
    Inviting([u8; 32], Option<SpaceId>),
    /// A session opened with a delivery token, by someone this device need
    /// not know (`hosts.md#delivery-tokens`), and who its device proof says
    /// asks, where it carries one: what the token's space is served by
    /// (D150, [`Core::token_member`](crate::core::Core::token_member)).
    Token(crate::mailbox::Token, Option<crate::core::Asker>),
    /// Anyone else.
    Stranger,
}

/// A session with one of this person's devices.
#[derive(Clone)]
pub struct Conn {
    /// The session.
    pub session: Session,
    /// Who the peer is.
    pub kind: PeerKind,
    /// Registration number.
    pub gen: u64,
    /// Since when.
    pub since: Instant,
}

/// How long a device gets to answer over UDP before TCP is tried. Most of a
/// failed attempt is an older device that does not listen there.
const UDP_WITHIN: Duration = Duration::from_secs(2);
/// How often a session kept for reachability pings (`link.md#keepalive-and-idle`).
pub const KEEPALIVE: Duration = Duration::from_secs(20);
/// How long it then gets over TCP. A device that does not answer is usually
/// the wrong one, so what an address costs should stay small.
const TCP_WITHIN: Duration = Duration::from_secs(3);

/// The most addresses kept for a device.
const BOOK_LEN: usize = 6;
/// A trusted contact, and the key their `c=` tags are made with.
type TagKey = ([u8; 32], zeroize::Zeroizing<[u8; 32]>);
/// The window for [`NEARBY_PER_SOURCE`].
const NEARBY_WINDOW: Duration = Duration::from_secs(10);
/// How many `c=` tags from one address are checked in a window: a device
/// refreshes every 30 s, and a flood is not worth a keyed hash each.
const NEARBY_PER_SOURCE: u32 = 8;
/// How often the LAN advertisement is made again, with fresh nonces.
const ADVERTISE_EVERY: Duration = Duration::from_secs(30);
/// How long LAN discovery waits to open its sockets again when it could
/// not, unless the network changes first.
const DISCOVERY_RETRY: Duration = Duration::from_secs(10);

/// Addresses of this person's devices, learned from pairing, discovery,
/// successful connections, and each other.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerBook {
    /// Device signing key (hex) -> addresses.
    pub addrs: HashMap<String, Vec<String>>,
    /// Manual peer (`host:port`) -> the device found there (hex key).
    pub manual: HashMap<String, String>,
}

impl PeerBook {
    fn add(&mut self, device: &KeyId, addr: SocketAddr) -> bool {
        let v = self.addrs.entry(hex::encode(device)).or_default();
        let a = addr.to_string();
        if let Some(i) = v.iter().position(|x| *x == a) {
            if i == 0 {
                return false;
            }
            v.remove(i);
        }
        v.insert(0, a);
        v.truncate(BOOK_LEN);
        true
    }

    /// Keeps what another device said of `device`, after what this one
    /// found out for itself. Returns whether that added anything.
    fn hear(&mut self, device: &KeyId, addrs: &[SocketAddr]) -> bool {
        let v = self.addrs.entry(hex::encode(device)).or_default();
        let before = v.len();
        for a in addrs {
            let a = a.to_string();
            if v.len() < BOOK_LEN && !v.contains(&a) {
                v.push(a);
            }
        }
        v.len() > before
    }

    /// Keeps the outside address a device says its router gave it, after
    /// the one this device last reached it at: a device that leaves home
    /// takes it along, to reach the other from elsewhere. Returns whether
    /// that changed anything.
    fn keep_outside(&mut self, device: &KeyId, addr: SocketAddr) -> bool {
        let v = self.addrs.entry(hex::encode(device)).or_default();
        let a = addr.to_string();
        let at = v.len().min(1);
        if v.iter().position(|x| *x == a).is_some_and(|i| i <= at) {
            return false;
        }
        v.retain(|x| *x != a);
        v.insert(at.min(v.len()), a);
        v.truncate(BOOK_LEN);
        true
    }

    /// A device connected from `ip`, so that is where it is now. It came
    /// from a port of the moment, so this keeps the port it was last
    /// reached at. A device never reached has none to keep.
    fn moved(&mut self, device: &KeyId, ip: IpAddr) -> bool {
        let port = self
            .addrs
            .get(&hex::encode(device))
            .and_then(|v| v.first())
            .and_then(|a| a.parse::<SocketAddr>().ok())
            .map(|a| a.port());
        match port {
            Some(port) => self.add(device, SocketAddr::new(ip, port)),
            None => false,
        }
    }

    /// The devices known at `addr`, by key (hex).
    pub(crate) fn at(&self, addr: &SocketAddr) -> Vec<&String> {
        let a = addr.to_string();
        self.addrs
            .iter()
            .filter(|(_, v)| v.contains(&a))
            .map(|(k, _)| k)
            .collect()
    }
}

/// Where pairing stands on this device.
#[derive(Clone, Debug, Default)]
pub enum PairState {
    /// Not pairing.
    #[default]
    Idle,
    /// Showing a code, waiting for an admin device to type it.
    Showing {
        /// The code.
        code: String,
        /// Where its pairing socket listens, as `pair-show` gave them.
        addrs: Vec<String>,
    },
    /// Paired with an admin device; waiting for its identity log.
    Joining {
        /// The identity this device is joining.
        identity: [u8; 32],
        /// The admin device's link static key.
        admin_static: [u8; 32],
        /// Its name.
        admin_name: String,
        /// The fingerprint of its key, where known: a host restored from
        /// names it; an admin device paired with names it in the session's
        /// device claim, since pairing carries no key (D201).
        admin_key: Option<[u8; 32]>,
        /// Its link endpoint, as it told us (the IP may be unspecified).
        admin_addr: Option<SocketAddr>,
        /// The power this device joins at, as the admin device named it
        /// and this one signed: what its person is shown.
        power: Option<cardinal_identity::Power>,
    },
    /// Joined.
    Joined {
        /// The admin device's name.
        admin_name: String,
        /// The power it joined at.
        power: Option<cardinal_identity::Power>,
    },
    /// Failed.
    Failed(String),
}

/// Whether a FUSE mount can work here: `/dev/fuse` and `fusermount3`
/// present, and `/dev/fuse` openable (containers often lack it, or deny
/// it, and `fusermount3` then fails obscurely).
pub fn fuse_usable() -> Result<(), String> {
    crate::fs::available()?;
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .map(|_| ())
        .map_err(|e| format!("cannot open /dev/fuse: {e}"))
}

/// Background fetching progress.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Progress {
    /// Files whose content is not all on this device yet.
    pub files_pending: u64,
    /// Bytes of content this device keeps (its retention's share of the
    /// current files).
    pub bytes_wanted: u64,
    /// Bytes of that content still missing (files not examined yet count
    /// in full; partly fetched ones only for what they lack).
    pub bytes_pending: u64,
    /// Bytes fetched since the daemon started.
    pub bytes_fetched: u64,
    /// Bytes per second fetched, over the last few seconds.
    pub rate: u64,
    /// The last fetch error.
    pub last_error: Option<String>,
}

/// A space key refused by its suite, told of: identity, device key, suite.
pub type KeyRefused = ([u8; 32], [u8; 32], [u8; 32]);

/// The daemon.
pub struct Daemon {
    /// Paths.
    pub paths: Paths,
    /// Settings.
    pub config: Mutex<Config>,
    /// Keys.
    pub keys: Arc<Keys>,
    core: Mutex<Core>,
    /// Chunks and indexes.
    pub store: Arc<FsStore>,
    /// The link endpoint.
    pub endpoint: Endpoint,
    /// The link's view of the identity log.
    pub directory: Arc<Directory>,
    /// Held while that view is read from the core and written.
    directory_turn: Mutex<()>,
    /// The tokio runtime.
    pub rt: tokio::runtime::Handle,
    sessions: Mutex<HashMap<[u8; 32], Conn>>,
    /// Addresses of devices.
    pub book: Mutex<PeerBook>,
    backoff: Mutex<HashMap<KeyId, (Instant, Duration)>>,
    /// The slow rounds of a device that does not help and is in touch
    /// with nobody (`redial.rs`).
    sparing: Mutex<crate::redial::Sparing>,
    /// How often each device was dialled since this one started.
    dials: Mutex<HashMap<KeyId, u64>>,
    /// Devices whose sessions closed on something one side could not read
    /// (`unreadable.rs`).
    pub unreadable: crate::unreadable::Unreadables,
    pub(crate) connecting: Mutex<HashSet<KeyId>>,
    /// The spaces with an epoch this device cannot open, for which it is
    /// bringing its person's own log up to date before it takes itself to
    /// be locked out (`locked_out.rs`).
    pub(crate) own_log_asked: Mutex<HashSet<Label>>,
    /// Bumped on every change to the identity or a space.
    pub changed: watch::Sender<u64>,
    /// What a `watch` tells beside `changed`, as it happens ([`Daemon::tell`]).
    pub notices: tokio::sync::broadcast::Sender<crate::api::Event>,
    /// The windows watching now, and what was told while none was, kept for
    /// the next one (`interface.md`, Watching): in memory only.
    told: Mutex<Kept>,
    /// Invitations this device refused, silently, because whoever used
    /// them is contested or frozen: whom, and what the person is shown
    /// (`contact.md#accepting`, D139). In memory, the latest few, until an
    /// event can carry them.
    pub refused_invitations: Mutex<std::collections::VecDeque<([u8; 32], String)>>,
    /// The codes on show that help a contact come back (`helped.rs`).
    pub(crate) helping: Mutex<Vec<crate::helped::Help>>,
    /// The sessions such codes were used in, through a host (D343).
    pub(crate) helping_now: Mutex<crate::helped::Using>,
    /// How many such codes are being made: a token noted then is not shown
    /// yet, and has not ended either.
    pub(crate) help_being_made: std::sync::atomic::AtomicUsize,
    /// The contacts' devices asked for what they keep of an account this
    /// person had before ([`crate::old`]).
    pub(crate) old_asked: crate::old::Asked,
    /// Invitations a contact sent as a message to move a relationship, by
    /// secret, and when this device last tried to use one while it runs
    /// (D206).
    pub moves_tried: Mutex<HashMap<[u8; 16], std::time::Instant>>,
    /// Space keys refused by their suites that whoever watches was told of
    /// while the service runs (event 6, D206): identity, device key, suite.
    pub keys_refused_told: Mutex<std::collections::HashSet<KeyRefused>>,
    /// News waiting to be passed on.
    pub news: Mutex<crate::news::Waiting>,
    /// Static keys of restore sessions that proved the root key.
    proven: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    /// The recovery helper of a recovery through guardians under way on
    /// this new device (`helper.rs`).
    pub helper: Mutex<Option<Arc<crate::helper::Helper>>>,
    /// The services of this person's personas this device acts as
    /// (`helper.rs`), by persona id.
    pub personas: Mutex<HashMap<[u8; 32], Arc<crate::helper::Helper>>>,
    /// The pictures this person's contacts give (`cards.rs`).
    pub cards: crate::cards::Cards,
    saving_book: Mutex<()>,
    /// Rendezvous and relay, as a device and as a host.
    pub rendezvous: crate::rendezvous::Rendezvous,
    /// The known paths to trusted contacts' devices (D86).
    pub known: crate::known::Known,
    /// What the host names in endpoints this device dials resolve to.
    pub names: crate::resolved::Names,
    /// The trusted contacts' devices kept in touch with (`sync.md#neighbours`).
    pub neighbours: crate::neighbours::Neighbours,
    /// What this device, as a host, holds for its owner.
    pub mailbox: crate::mailbox::Mailbox,
    /// Pairing.
    pub pairing: Mutex<PairState>,
    /// The code on show, by the number its showing was given, and how to
    /// end it (D315): taken only with `pairing` held, after it.
    pub shown: Mutex<Option<crate::pair::OnShow>>,
    /// The call under way.
    pub call: Mutex<Option<crate::calls::Call>>,
    /// How the last call here ended, for whoever looks after it has gone.
    pub call_ended: Mutex<Option<crate::api::CallEnded>>,
    /// The last thing copied on any of this person's devices (`clipboard.rs`).
    pub clip: Mutex<Option<crate::clipboard::Clip>>,
    /// The port the router gave, if it gave one (`portmap.rs`).
    pub portmap: Mutex<crate::portmap::State>,
    /// The outside addresses this device names itself at (`outside.rs`).
    pub outside: Mutex<crate::outside::Outside>,
    /// The group calls this device is on or carries, by call.
    pub group_calls: Mutex<HashMap<[u8; 16], crate::calls::Group>>,
    /// This device's call keys on group calls of space suite 2 it left
    /// lately, with when it last sent a statement: one taken up again
    /// within 10 seconds keeps its key (`calls.md#call-keys`).
    pub call_keys_left: Mutex<HashMap<[u8; 16], (crate::callkeys::OwnKeys, std::time::Instant)>>,
    /// The group calls this device rang for lately, or its person made.
    pub rung_calls: Mutex<std::collections::VecDeque<[u8; 16]>>,
    /// The calls this device was told lately had ended, whose `ring` may
    /// come after.
    pub ended_calls: Mutex<crate::calls::Ended>,
    /// The group calls whose ring this device passed on lately.
    pub passed_rings: Mutex<std::collections::VecDeque<[u8; 16]>>,
    /// A `ring` in a group offered to this person that came before the
    /// offer, or before the group opened: the last from each contact, kept
    /// for no longer than a call rings (`calls.md#someone-only-offered-the-group`).
    pub kept_rings: Mutex<HashMap<[u8; 32], crate::calls::Kept>>,
    /// A group's `ring` from the person this device is on a call between
    /// two with, waiting for that call to end: only the last, by how many
    /// came before it (`calls.md#a-ring-that-comes-before-a-call-has-ended`, "A ring that comes
    /// before a call has ended").
    pub after_call: Mutex<crate::calls::AfterCall>,
    /// Whether this device can help others now (`conditions.rs`).
    pub conditions: crate::conditions::Conditions,
    /// Whether this service goes on once its person logs out (`stays.rs`).
    pub stays: crate::stays::Stays,
    /// When each contact rang lately, so they can ring only so often.
    pub rang: Mutex<HashMap<[u8; 32], std::collections::VecDeque<Instant>>>,
    /// What this device lacks of each set, which peers hold it and which
    /// is being asked, so `want`s spread across peers (`sync.md#fetching-objects`).
    pub spread: Mutex<cardinal_sync::Spread<[u8; 32]>>,
    /// Told when something asked for came, or is to be asked for again.
    pub spread_moved: tokio::sync::Notify,
    /// Tests: fetches held up, and made to fail.
    #[cfg(test)]
    pub(crate) fetch_trouble: crate::net::FetchTrouble,
    /// The exchanges open, for stripes and what waits on a push, and the
    /// devices seen running software from before D113 (`exchange.rs`).
    pub exchanges: crate::exchange::Exchanges,
    /// The person's grant to inspect what this device holds, if any
    /// (`inspect.rs`): in memory only, so a restart ends it.
    pub inspection: crate::inspect::Inspection,
    /// The application interface's questions, handles and sequence
    /// numbers (`apps.rs`).
    pub apps: crate::apps::Apps,
    /// The data directory, held for as long as the service runs.
    _lock: crate::lock::Lock,
    /// Audio heard on calls, for a client, by call.
    /// A call's audio as it comes in: the call, whose voice it is in a group
    /// call, and the frame.
    pub call_audio: tokio::sync::broadcast::Sender<([u8; 16], Option<[u8; 8]>, bytes::Bytes)>,
    /// Frames of a call's other formats, such as video, for clients: the
    /// call, the format, and in a group, whose picture it is and its size
    /// (`basics/video.md#groups`).
    pub call_video: tokio::sync::broadcast::Sender<crate::calls::Shown>,
    /// What a group call asks of this device's window: the sizes of its
    /// pictures asked for, or a key picture.
    pub call_wants: tokio::sync::broadcast::Sender<([u8; 16], crate::pictures::Want)>,
    /// A receiver's viewport as it comes (`basics/video.md`): the call, whose
    /// it is in a group call, and its width and height.
    pub call_viewport:
        tokio::sync::broadcast::Sender<([u8; 16], Option<[u8; 8]>, crate::calls::Viewport)>,
    /// An identity made for a client, until its person has written the words
    /// down.
    pub setting_up: Mutex<Option<(crate::setup::Prepared, [usize; 2])>>,
    /// The mount, if mounted.
    pub mount: Mutex<Option<crate::fs::Mounted>>,
    /// The files space the mount shows.
    mounted: Mutex<Option<SpaceId>>,
    /// Why mounting is impossible here (no FUSE), if it is.
    pub mount_unavailable: Mutex<Option<String>>,
    /// Held while mounting or unmounting, so concurrent housekeeping
    /// mounts once and a stop never races a mount.
    mount_lock: Mutex<()>,
    /// Background fetching.
    pub progress: Mutex<Progress>,
    /// How fast each device has been sending blob objects
    /// (`sched.rs`), kept across fetches.
    pub blob_stats: Mutex<HashMap<[u8; 32], crate::sched::PeerStats>>,
    /// Copies of the files space seen on the person's devices
    /// (`copies.rs`).
    pub copies: crate::copies::Tracker,
    /// Freeing deleted files and old versions (`cleanup.rs`).
    pub cleanup: crate::cleanup::Cleaner,
    /// The time this device has seen pass, for what is kept for a while.
    pub elapsed: crate::elapsed::Elapsed,
    /// What this device stores for contacts (`stored.rs`).
    pub(crate) stored: crate::stored::Stored,
    /// The contacts' devices that store for this person (`filling.rs`).
    pub(crate) storing: crate::filling::Hosts,
    /// Deleted spaces, and when they are erased (`deleted.rs`).
    pub(crate) deleted: crate::deleted::Deleted,
    /// Sessions with hosts that members of this person's spaces name, for
    /// pieces nobody in touch holds (`through.rs`).
    pub(crate) through: crate::through::Through,
    /// Objects being dropped: answered as not held until they are gone or
    /// kept (`blobs.md#dropping-a-chunk`).
    pub leaving: Arc<Mutex<HashSet<[u8; 32]>>>,
    /// Which pieces this device keeps, where it does not keep everything
    /// (`keeping.rs`).
    pub keeping: crate::keeping::Marks,
    /// The indexes it can look beneath to say so.
    pub indexes: Mutex<crate::keeping::Indexes>,
    /// What the person's other devices said they hold (`spread.rs`).
    pub elsewhere: crate::spread::Elsewhere,
    /// Speed tests this device serves (`speedtest.rs`).
    pub speedtest: crate::speedtest::Limiter,
    /// Bluetooth Low Energy (`bluetooth.rs`).
    pub bluetooth: crate::bluetooth::Bluetooth,
    /// How the person will regard whoever uses each outstanding invitation,
    /// by its secret's id.
    invitations: Mutex<HashMap<u64, account::Regard>>,
    /// The account's outstanding invitations this device lets in.
    admitted: Mutex<HashMap<[u8; 16], u64>>,
    /// Exchanges under way on each invitation's secret.
    using: Mutex<HashMap<u64, u32>>,
    /// The space made for each invitation's session, by the peer's static
    /// key.
    invited: Mutex<HashMap<[u8; 32], SpaceId>>,
    /// The peers, by static key, of invitation sessions that have begun
    /// their one exchange.
    exchanging: Mutex<HashSet<[u8; 32]>>,
    /// Held while this device's own account nodes are checked and
    /// written, so concurrent housekeeping writes them once; and while
    /// pairing again keeps its removed key (D270).
    pub(crate) placement_lock: Mutex<()>,
    /// Held while the guardians in office are given what is theirs
    /// (`guardians.rs`, `tend_person`).
    pub(crate) guardians_lock: Mutex<()>,
    /// Set when the daemon should stop.
    pub stopping: watch::Sender<bool>,
    next_gen: AtomicU64,
    started: Instant,
    discovery_started: AtomicBool,
    /// Whether the first look for a journal is still to come
    /// ([`crate::journal::ensure`]).
    journal_unchecked: AtomicBool,
    /// Told when the network changes: LAN discovery opens its sockets
    /// again, on the network this device is on now.
    rediscover: tokio::sync::Notify,
}

/// Saved link counters (`link.md#handshake`).
#[derive(Default, Serialize, Deserialize)]
struct LinkState {
    last_counter: u64,
    /// The last counter taken from each static key (`confirmed` before D336,
    /// and read so still).
    #[serde(alias = "confirmed")]
    taken: HashMap<String, u64>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The windows watching, and the events told while none was
/// (`interface.md`, Watching).
#[derive(Default)]
struct Kept {
    windows: usize,
    events: std::collections::VecDeque<crate::api::Event>,
}

impl Kept {
    /// The most kept: past it the oldest is forgotten, so that nothing
    /// grows without end on a device no window opens.
    const MOST: usize = 64;
}

/// A window watching ([`Daemon::window`]), until dropped.
pub struct Watching(Arc<Daemon>);

impl Drop for Watching {
    fn drop(&mut self) {
        lock(&self.0.told).windows -= 1;
    }
}

/// Waits for the system to ask this process to end.
#[cfg(unix)]
async fn asked_to_end() -> anyhow::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    term.recv().await;
    Ok(())
}

/// Windows ends a service by other means, so this never happens.
#[cfg(not(unix))]
async fn asked_to_end() -> anyhow::Result<()> {
    std::future::pending().await
}

#[cfg(not(unix))]
fn raise_fd_limit() {}

/// Raises the open-file limit to the hard limit. The soft default (often
/// 1024) is too low for a file server with many peers and open files.
#[cfg(unix)]
fn raise_fd_limit() {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write `l`.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < l.rlim_max {
            l.rlim_cur = l.rlim_max;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &l) != 0 {
                tracing::warn!("cannot raise the open-file limit");
            }
        }
    }
}

/// Why the daemon cannot listen, and how to choose another port. The
/// service reads its port from the settings, so the hint is the setting,
/// not a flag only a daemon started by hand would see.
fn cannot_listen(paths: &Paths, listen: SocketAddr, e: &std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::AddrInUse {
        anyhow::anyhow!(
            "cannot listen on {listen}: another program uses port {port}, perhaps another \
             person's Cardinal on this machine. Choose another port: set `listen = \
             \"0.0.0.0:PORT\"` under [daemon] in {config} and start again.",
            port = listen.port(),
            config = paths.config().display()
        )
    } else {
        anyhow::anyhow!("cannot listen on {listen}: {e}")
    }
}

impl Daemon {
    /// Loads everything and binds the link endpoint.
    pub async fn start(paths: Paths, config: Config) -> anyhow::Result<Arc<Daemon>> {
        let lock = Self::take(&paths)?;
        Self::start_holding(paths, config, lock).await
    }

    /// Takes the data directory for a service. It is this process's from
    /// here on, before anything in it is read or written, its settings
    /// too: a second service would empty what the first is still writing
    /// and save its own settings over the first's, and a store must not
    /// be cleared under one.
    pub fn take(paths: &Paths) -> anyhow::Result<crate::lock::Lock> {
        let taken = crate::lock::take(paths);
        let taken = taken.map_err(|e| anyhow::anyhow!("{}", crate::lock::cannot(paths, &e)))?;
        taken.ok_or_else(|| {
            anyhow::anyhow!(
                "Cardinal is already running on {}. Nothing was changed.",
                paths.home.display()
            )
        })
    }

    /// [`start`](Self::start), on a directory already taken.
    pub async fn start_holding(
        mut paths: Paths,
        mut config: Config,
        lock: crate::lock::Lock,
    ) -> anyhow::Result<Arc<Daemon>> {
        raise_fd_limit();
        crate::format::check(&paths)?;
        // the secret files, under the platform's key where it can keep one
        // (D147); a store inside another's has them opened already
        // a device set to start before anyone signs in keeps files (D147,
        // amended again 2026-12-09)
        let choice = crate::secrets::Choice::of(&config.secrets)?.for_device(config.starts_at_boot);
        paths.secrets = paths.secrets.open_waiting(&paths.home, choice).await?;
        let keys = Arc::new(Keys::open(&paths)?);
        let mut core = Core::load(&paths, keys.clone())?;
        core.takes_recovery_copies = config.this_run.helper;
        let store = Arc::new(FsStore::open(paths.blobs(), Fsync::Deferred)?);
        std::fs::create_dir_all(paths.staging())?;
        let directory = Arc::new(Directory::default());
        directory.update(
            core.identity.as_ref().map(|i| i.state()).as_deref(),
            &core.connectable_states(),
        );
        directory.set_removed(core.removed_claims());
        let mut ec = EndpointConfig::new(keys.link.clone(), directory.clone());
        ec.udp_gateway = std::env::var("CARDINAL2_TEST_UDP_GATEWAY")
            .ok()
            .and_then(|a| a.parse().ok());
        ec.identity = core.identity.as_ref().map(|i| LocalIdentity {
            identity: i.id(),
            signing_key: keys.key(),
        });
        ec.connect_timeout = Duration::from_secs(5);
        ec.allow_restore = config.host;
        ec.session = SessionConfig {
            keepalive: Some(KEEPALIVE),
            software: Some(crate::unreadable::software()),
            ..SessionConfig::default()
        };
        let listen: SocketAddr = config.listen.parse().map_err(|_| {
            anyhow::anyhow!(
                "the listen address {:?} is not ip:port (fix it in {})",
                config.listen,
                paths.config().display()
            )
        })?;
        // Nothing gets to a device behind a NAT, in the tests.
        let gateway_free = ec.udp_gateway.is_none();
        let bind = |at: SocketAddr| Bind {
            udp: config.uses_udp().then_some(at),
            tcp: gateway_free.then_some(at),
        };
        let endpoint = match Endpoint::bind(ec.clone(), bind(listen)).await {
            Ok(e) => e,
            // The port is taken, by another person's Cardinal on this
            // machine or any other program: the device moves to the next
            // free one and keeps it, and tells its devices and contacts as
            // it reaches them (a host also rewrites its grant). Only a port
            // asked for on the command line is held to.
            Err(e)
                if e.kind() == std::io::ErrorKind::AddrInUse && !config.this_run.listen_given =>
            {
                let mut found = None;
                for port in listen.port().saturating_add(1)..listen.port().saturating_add(100) {
                    let at = SocketAddr::new(listen.ip(), port);
                    if let Ok(e) = Endpoint::bind(ec.clone(), bind(at)).await {
                        found = Some((e, at));
                        break;
                    }
                }
                let (endpoint, at) = found.ok_or_else(|| cannot_listen(&paths, listen, &e))?;
                tracing::warn!(
                    "port {} is in use; listening on {at} instead",
                    listen.port()
                );
                config.listen = at.to_string();
                config.save(&paths.config())?;
                config.this_run.moved_from = Some(listen.port());
                endpoint
            }
            Err(e) => return Err(cannot_listen(&paths, listen, &e)),
        };
        let book: PeerBook = std::fs::read(paths.peers())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let copies_path = paths.copies();
        let old_versions = paths.old_versions();
        let elapsed = crate::elapsed::Elapsed::load(paths.elapsed());
        let kept = paths.kept();
        let held_elsewhere = paths.held_elsewhere();
        let stored = paths.stored();
        let storing = paths.storing();
        let deleted = crate::deleted::Deleted::load(paths.deleted());
        let mailbox = crate::mailbox::Mailbox::load(paths.mailbox());
        let rendezvous = crate::rendezvous::Rendezvous::load(paths.in_use());
        let names = crate::resolved::Names::new(paths.resolved());
        let apps = crate::apps::Apps::new(paths.asked());
        // Each device asks for what it lacks in an order of its own
        // (`exchange.rs`, `Flow`).
        let own_order = *blake3::hash(&keys.key()).as_bytes();
        let d = Arc::new(Daemon {
            paths,
            config: Mutex::new(config),
            keys,
            core: Mutex::new(core),
            store,
            endpoint,
            directory,
            directory_turn: Mutex::new(()),
            rt: tokio::runtime::Handle::current(),
            sessions: Mutex::new(HashMap::new()),
            book: Mutex::new(book),
            backoff: Mutex::new(HashMap::new()),
            sparing: Mutex::new(crate::redial::Sparing::new(Instant::now())),
            dials: Mutex::new(HashMap::new()),
            unreadable: Default::default(),
            connecting: Mutex::new(HashSet::new()),
            own_log_asked: Mutex::new(HashSet::new()),
            changed: watch::channel(0).0,
            notices: tokio::sync::broadcast::channel(16).0,
            refused_invitations: Mutex::new(Default::default()),
            helping: Mutex::new(Vec::new()),
            helping_now: Mutex::new(Vec::new()),
            help_being_made: Default::default(),
            old_asked: Default::default(),
            moves_tried: Mutex::new(Default::default()),
            keys_refused_told: Mutex::new(Default::default()),
            told: Mutex::new(Kept::default()),
            pairing: Mutex::new(PairState::Idle),
            shown: Mutex::new(None),
            call: Mutex::new(None),
            call_ended: Mutex::new(None),
            clip: Mutex::new(None),
            portmap: Mutex::new(crate::portmap::State::default()),
            outside: Mutex::new(crate::outside::Outside::default()),
            group_calls: Mutex::new(HashMap::new()),
            call_keys_left: Mutex::new(HashMap::new()),
            rung_calls: Mutex::new(std::collections::VecDeque::new()),
            ended_calls: Mutex::new(crate::calls::Ended::new()),
            passed_rings: Mutex::new(std::collections::VecDeque::new()),
            kept_rings: Mutex::new(HashMap::new()),
            after_call: Mutex::new(crate::calls::AfterCall::default()),
            conditions: crate::conditions::Conditions::default(),
            stays: crate::stays::Stays::default(),
            rang: Mutex::new(HashMap::new()),
            spread: Mutex::new(cardinal_sync::Spread::new().in_own_order(own_order)),
            spread_moved: tokio::sync::Notify::new(),
            #[cfg(test)]
            fetch_trouble: Default::default(),
            exchanges: Default::default(),
            inspection: Default::default(),
            apps,
            _lock: lock,
            call_audio: tokio::sync::broadcast::channel(64).0,
            call_video: tokio::sync::broadcast::channel(512).0,
            call_wants: tokio::sync::broadcast::channel(16).0,
            call_viewport: tokio::sync::broadcast::channel(64).0,
            setting_up: Mutex::new(None),
            mount: Mutex::new(None),
            mounted: Mutex::new(None),
            mount_unavailable: Mutex::new(None),
            mount_lock: Mutex::new(()),
            progress: Mutex::new(Progress::default()),
            blob_stats: Mutex::new(HashMap::new()),
            news: Mutex::new(HashMap::new()),
            proven: Mutex::new(HashMap::new()),
            helper: Mutex::new(None),
            personas: Mutex::new(HashMap::new()),
            cards: Default::default(),
            saving_book: Mutex::new(()),
            rendezvous,
            known: Default::default(),
            names,
            neighbours: Default::default(),
            mailbox,
            copies: crate::copies::Tracker::load(copies_path, crate::copies::Rules::from_env()),
            cleanup: crate::cleanup::Cleaner::load(old_versions),
            elapsed,
            stored: crate::stored::Stored::new(stored),
            storing: crate::filling::Hosts::new(storing),
            deleted,
            through: crate::through::Through::default(),
            leaving: Arc::default(),
            keeping: crate::keeping::Marks::load(kept),
            indexes: Mutex::default(),
            elsewhere: crate::spread::Elsewhere::load(held_elsewhere),
            speedtest: crate::speedtest::Limiter::default(),
            bluetooth: crate::bluetooth::Bluetooth::default(),
            invitations: Mutex::new(HashMap::new()),
            admitted: Mutex::new(HashMap::new()),
            using: Mutex::new(HashMap::new()),
            invited: Mutex::new(HashMap::new()),
            exchanging: Mutex::new(HashSet::new()),
            placement_lock: Mutex::new(()),
            guardians_lock: Mutex::new(()),
            stopping: watch::channel(false).0,
            next_gen: AtomicU64::new(1),
            started: Instant::now(),
            discovery_started: AtomicBool::new(false),
            journal_unchecked: AtomicBool::new(true),
            rediscover: tokio::sync::Notify::new(),
        });
        d.restore_counters();
        crate::outside::load(&d);
        d.exchanges.load(d.paths.old_software());
        if crate::outside::serving(&d) {
            crate::mailbox::open(&d);
        }
        Ok(d)
    }

    /// The core, locked.
    #[track_caller]
    pub(crate) fn core(&self) -> order::Held<'_, Core> {
        order::take(&self.core, order::Rank::Core)
    }

    /// Waits for what another device is asked, on a thread that may wait:
    /// never under one of the large locks (`order.rs`).
    #[track_caller]
    pub(crate) fn wait_for<F: std::future::Future>(&self, asking: F) -> F::Output {
        order::may_wait();
        self.rt.block_on(asking)
    }

    /// The settings, locked.
    pub fn config(&self) -> MutexGuard<'_, Config> {
        lock(&self.config)
    }

    /// Saves the settings.
    pub fn save_config(&self) -> anyhow::Result<()> {
        self.config().save(&self.paths.config())
    }

    /// How long the daemon has been running.
    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// Signals that the identity or a space changed.
    pub fn bump(&self) {
        self.changed.send_modify(|v| *v += 1);
    }

    /// Who a session's peer is.
    pub fn classify(&self, s: &Session) -> PeerKind {
        let ps = s.peer_static();
        if s.role() == cardinal_link::Role::Responder
            && s.admission() == cardinal_link::Admission::Restore
        {
            let proven = lock(&self.proven).get(&ps).copied();
            return match proven {
                None => PeerKind::Restoring,
                Some(who) => crate::returning::kind(self, who, &ps),
            };
        }
        if let Some(who) = crate::helped::session_of(self, s) {
            let proven = lock(&self.proven).get(&ps).copied();
            return match proven == Some(who) {
                true => PeerKind::Helped(who),
                false => PeerKind::Restoring,
            };
        }
        // Before anything else: a session opened with a token is for that,
        // whoever opened it.
        if let Some(token) = self.mailbox.token_of(s) {
            let asker = s.peer_identity().map(|p| crate::core::Asker {
                identity: p.identity,
                key: p.signing_key,
                link: ps,
            });
            return PeerKind::Token(token, asker);
        }
        let known = self.core().is_own_device(&ps);
        if let Some(k) = known {
            return PeerKind::Own(k);
        }
        // By who proved themselves in this session. A log can name any key,
        // so finding this one in a log says nothing. Two nodes for one
        // contact, made at once on two devices, are one contact: trusted
        // only where every one says so and none refuses them (`presence.rs`).
        let contact = s.peer_identity().and_then(|p| {
            let core = self.core();
            let contacts = core.contacts();
            let connects = account::connects(&contacts, &p.identity);
            (connects && core.has_device(&p.identity, &p.signing_key, &ps))
                .then_some((p.identity, p.signing_key))
        });
        if let Some((identity, key)) = contact {
            return PeerKind::Contact(identity, key);
        }
        if let PairState::Joining {
            identity,
            admin_static,
            ..
        } = &*lock(&self.pairing)
        {
            if *admin_static == ps {
                return PeerKind::PairingAdmin(*identity);
            }
        }
        if self.is_invitation(s) {
            if let Some(p) = s.peer_identity() {
                let shut_out = {
                    let core = self.core();
                    let contacts = core.contacts();
                    core.identity.as_ref().map(|i| i.id()) == Some(p.identity)
                        || account::refused(&contacts, &p.identity)
                };
                if !shut_out {
                    let space = lock(&self.invited).get(&ps).copied();
                    return PeerKind::Inviting(p.identity, space);
                }
            }
        }
        PeerKind::Stranger
    }

    /// Whether a restore session with this static key proved the root key.
    pub fn is_proven(&self, peer_static: &[u8; 32]) -> bool {
        lock(&self.proven).contains_key(peer_static)
    }

    /// Records that a restore session proved the root key of `who`.
    pub fn set_proven(&self, peer_static: [u8; 32], who: [u8; 32]) {
        lock(&self.proven).insert(peer_static, who);
    }

    /// Sessions with this person's devices.
    /// The device's network changed, as a phone moving off Wi-Fi does: every
    /// session is asked for an answer, those over the old network end within
    /// seconds, and then this device looks again for its own devices and its
    /// contacts', through hosts where it must. Said by whatever sees the
    /// change, since a phone asleep keeps no timers of its own running.
    pub fn network_changed(self: &Arc<Self>, why: &str) -> usize {
        let sessions = self.endpoint.sessions();
        tracing::info!(
            "{why}: checking {} sessions, then looking again",
            sessions.len()
        );
        for s in &sessions {
            s.check();
        }
        self.unreadable.network_changed();
        self.known.woke();
        // What was not reached on the old network may be on this one.
        lock(&self.backoff).clear();
        lock(&self.sparing).start_over(Instant::now());
        crate::hosting::network_changed(self);
        // A permit is kept if discovery is between rounds.
        self.rediscover.notify_one();
        // and the services of the personas this device acts as, which
        // listen on the same network
        let inside: Vec<Arc<crate::helper::Helper>> = lock(&self.helper)
            .iter()
            .cloned()
            .chain(lock(&self.personas).values().cloned())
            .collect();
        for h in inside {
            let (hd, why) = (h.d.clone(), why.to_owned());
            h.d.rt.spawn(async move {
                hd.network_changed(&why);
            });
        }
        let d = self.clone();
        tokio::spawn(async move {
            // At once what has no session, and those whose sessions were
            // over the old network once they have had time to say so:
            // long enough for an answer to be missed (`answer_timeout`).
            d.connect_all().await;
            tokio::time::sleep(Duration::from_secs(11)).await;
            d.connect_all().await;
            crate::rendezvous::reach_contacts(d.clone()).await;
        });
        sessions.len()
    }

    /// `network_changed` as main had it, by name: kept only to show the typed
    /// handler sends the same bytes.
    #[cfg(any(test, debug_assertions, feature = "by-name"))]
    pub fn network_changed_by_name(self: &Arc<Self>, why: &str) -> serde_json::Value {
        let sessions = self.endpoint.sessions();
        tracing::info!(
            "{why}: checking {} sessions, then looking again",
            sessions.len()
        );
        for s in &sessions {
            s.check();
        }
        self.unreadable.network_changed();
        self.known.woke();
        // What was not reached on the old network may be on this one.
        lock(&self.backoff).clear();
        lock(&self.sparing).start_over(Instant::now());
        crate::hosting::network_changed(self);
        // A permit is kept if discovery is between rounds.
        self.rediscover.notify_one();
        // and the services of the personas this device acts as, which
        // listen on the same network
        let inside: Vec<Arc<crate::helper::Helper>> = lock(&self.helper)
            .iter()
            .cloned()
            .chain(lock(&self.personas).values().cloned())
            .collect();
        for h in inside {
            let (hd, why) = (h.d.clone(), why.to_owned());
            h.d.rt.spawn(async move {
                hd.network_changed(&why);
            });
        }
        let d = self.clone();
        tokio::spawn(async move {
            // At once what has no session, and those whose sessions were
            // over the old network once they have had time to say so:
            // long enough for an answer to be missed (`answer_timeout`).
            d.connect_all().await;
            tokio::time::sleep(Duration::from_secs(11)).await;
            d.connect_all().await;
            crate::rendezvous::reach_contacts(d.clone()).await;
        });
        serde_json::json!({"checking": sessions.len()})
    }

    pub fn own_sessions(&self) -> Vec<Session> {
        // Never locks the core: callers may hold the mount's tree.
        let mut v: Vec<Conn> = lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed() && matches!(c.kind, PeerKind::Own(_)))
            .cloned()
            .collect();
        v.sort_by_key(|c| c.since);
        v.into_iter().map(|c| c.session).collect()
    }

    /// [`own_sessions`](Self::own_sessions), each with the device's signing
    /// key.
    pub fn own_sessions_keyed(&self) -> Vec<(KeyId, Session)> {
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                PeerKind::Own(k) => Some((k, c.session.clone())),
                _ => None,
            })
            .collect()
    }

    /// The sessions with contacts entitled to `label`. A contact's session
    /// hears of nothing else (`spaces.md#holding-a-space`).
    pub fn contact_sessions(&self, label: &[u8; 32]) -> Vec<Session> {
        let open: Vec<([u8; 32], Session)> = lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                PeerKind::Contact(identity, _) => Some((identity, c.session.clone())),
                _ => None,
            })
            .collect();
        let core = self.core();
        open.into_iter()
            // and a copy given them to hold (D80)
            .filter(|(identity, _)| {
                core.shares(identity, label) || core.held_given(identity).contains(label)
            })
            .map(|(_, s)| s)
            .collect()
    }

    /// The open session with a device, by its static key.
    pub fn session(&self, peer_static: &[u8; 32]) -> Option<Session> {
        lock(&self.sessions)
            .get(peer_static)
            .map(|c| c.session.clone())
            .filter(|s| !s.is_closed())
    }

    /// Who a session's peer was last found to be. Takes no lock on the core,
    /// so it is fit for a path as busy as serving blobs.
    pub fn session_kind(&self, peer_static: &[u8; 32]) -> Option<PeerKind> {
        lock(&self.sessions).get(peer_static).map(|c| c.kind)
    }

    /// The open sessions with `person`'s devices that are contacts' sessions,
    /// and those still an invitation's, which reach nothing but the log and
    /// the relationship (`contact.md#accepting`).
    pub fn contact_and_inviting(&self, person: &[u8; 32]) -> (Vec<Session>, Vec<Session>) {
        let (mut contact, mut inviting) = (Vec::new(), Vec::new());
        for c in lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
        {
            match c.kind {
                PeerKind::Contact(identity, _) if identity == *person => {
                    contact.push(c.session.clone())
                }
                PeerKind::Inviting(identity, _) if identity == *person => {
                    inviting.push(c.session.clone())
                }
                _ => {}
            }
        }
        (contact, inviting)
    }

    /// The open sessions with a contact's devices. The session an invitation
    /// opened counts, since it carries what the two share until it ends.
    pub fn sessions_of(&self, person: &[u8; 32]) -> Vec<Session> {
        let theirs = |kind: &PeerKind| match kind {
            PeerKind::Contact(identity, _) | PeerKind::Inviting(identity, Some(_)) => {
                identity == person
            }
            _ => false,
        };
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed() && theirs(&c.kind))
            .map(|c| c.session.clone())
            .collect()
    }

    /// The open sessions that link this device with another member's for
    /// `label`, a space both are in, through a token (round 1220d,
    /// [`crate::members`]): each with whose device it is. Whoever opened
    /// it, it carries that space, and what stands in its place, both ways:
    /// by the token it was opened with, or one it was reached with since
    /// (round 1220f).
    pub fn member_sessions(&self, label: &[u8; 32]) -> Vec<([u8; 32], Session)> {
        let open = self.open_member_sessions();
        if open.is_empty() {
            return Vec::new();
        }
        let core = self.core();
        let here = core.current(label);
        open.into_iter()
            .filter(|(tokens, a, _)| tokens.iter().any(|t| core.member_link(t, a) == Some(here)))
            .map(|(_, a, s)| (a.identity, s))
            .collect()
    }

    /// Every session that links this device with another member's for a
    /// space through a token, whatever the space.
    pub fn all_member_sessions(&self) -> Vec<([u8; 32], Session)> {
        let open = self.open_member_sessions();
        if open.is_empty() {
            return Vec::new();
        }
        let core = self.core();
        open.into_iter()
            .filter(|(tokens, a, _)| tokens.iter().any(|t| core.member_link(t, a).is_some()))
            .map(|(_, a, s)| (a.identity, s))
            .collect()
    }

    /// The open sessions opened with a token by a device that says whose
    /// it is: each with every token it was reached with, the one it was
    /// opened with first.
    fn open_member_sessions(
        &self,
    ) -> Vec<(Vec<crate::mailbox::Token>, crate::core::Asker, Session)> {
        let open: Vec<(crate::mailbox::Token, crate::core::Asker, Session)> = lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                PeerKind::Token(t, Some(a)) => Some((t, a, c.session.clone())),
                _ => None,
            })
            .collect();
        open.into_iter()
            .map(|(t, a, s)| {
                let mut tokens = vec![t];
                tokens.extend(self.mailbox.carried_by(&s));
                (tokens, a, s)
            })
            .collect()
    }

    /// The spaces the session opened with `token` by `asker`'s device links
    /// this device with theirs for, each as what stands in its place now:
    /// the token's, and those of the tokens it was reached with since
    /// (round 1220f, [`crate::members`]). None where it links nothing.
    /// The core must not be locked here.
    pub fn member_spaces(
        &self,
        token: &crate::mailbox::Token,
        asker: &crate::core::Asker,
    ) -> Vec<SpaceId> {
        let more = self
            .session(&asker.link)
            .map(|s| self.mailbox.carried_by(&s))
            .unwrap_or_default();
        let core = self.core();
        let mut out = Vec::new();
        for t in std::iter::once(*token).chain(more) {
            if let Some(space) = core.member_link(&t, asker) {
                if !out.contains(&space) {
                    out.push(space);
                }
            }
        }
        out
    }

    /// Whether a device of `member`'s is in session with this one through
    /// a token, as two members' are for a space they share
    /// ([`member_sessions`](Self::member_sessions)).
    pub fn member_in_touch(&self, member: &[u8; 32]) -> bool {
        lock(&self.sessions).values().any(|c| {
            !c.session.is_closed()
                && matches!(c.kind, PeerKind::Token(_, Some(a)) if a.identity == *member)
        })
    }

    /// Every open session's peer, by its static key, and who it was last
    /// found to be.
    pub fn open_sessions(&self) -> Vec<([u8; 32], PeerKind)> {
        lock(&self.sessions)
            .iter()
            .filter(|(_, c)| !c.session.is_closed())
            .map(|(k, c)| (*k, c.kind))
            .collect()
    }

    /// The open sessions with contacts' devices, with whose each is.
    pub fn contacts_in_touch(&self) -> Vec<([u8; 32], Session)> {
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                PeerKind::Contact(identity, _) => Some((identity, c.session.clone())),
                _ => None,
            })
            .collect()
    }

    /// The people reached only through a relay.
    pub fn relayed_people(&self) -> HashSet<[u8; 32]> {
        let sessions = lock(&self.sessions);
        let open = sessions.values().filter(|c| !c.session.is_closed());
        let mut relayed = HashSet::new();
        let mut direct = HashSet::new();
        for c in open {
            if let PeerKind::Contact(identity, _) = c.kind {
                if c.session.is_relayed() {
                    relayed.insert(identity);
                } else {
                    direct.insert(identity);
                }
            }
        }
        relayed.retain(|i| !direct.contains(i));
        relayed
    }

    /// The people with a session open to one of their devices.
    pub fn connected_people(&self) -> HashSet<[u8; 32]> {
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                PeerKind::Contact(identity, _) => Some(identity),
                _ => None,
            })
            .collect()
    }

    /// The people with any session here, an invitation's included. The link
    /// keeps one session between two devices, so nothing else may be opened
    /// to them meanwhile, or it would end that one.
    pub fn people_in_touch(&self) -> HashSet<[u8; 32]> {
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed())
            .filter_map(|c| match c.kind {
                // An invitation only once proven: until then it is a claim,
                // and a claim must not hold up delivery to the real person.
                PeerKind::Contact(identity, _) | PeerKind::Inviting(identity, Some(_)) => {
                    Some(identity)
                }
                _ => None,
            })
            .collect()
    }

    /// Notes how to regard whoever uses an invitation.
    pub fn invitation_made(&self, secret: u64, regard: account::Regard) {
        lock(&self.invitations).insert(secret, regard);
    }

    /// An invitation that is no longer outstanding.
    pub fn invitation_done(&self, secret: u64) {
        lock(&self.invitations).remove(&secret);
    }

    /// How many exchanges are under way on each invitation's secret.
    pub fn invitations_using(&self) -> MutexGuard<'_, HashMap<u64, u32>> {
        lock(&self.using)
    }

    /// The invitations this device lets in, by their secret, with the id of
    /// that secret at the endpoint.
    pub fn admitted_invitations(&self) -> MutexGuard<'_, HashMap<[u8; 16], u64>> {
        lock(&self.admitted)
    }

    /// How to regard whoever opened `s` with an outstanding invitation.
    pub fn invitation_of(&self, s: &Session) -> Option<account::Regard> {
        match s.admission() {
            cardinal_link::Admission::Secret { id, .. } => {
                lock(&self.invitations).get(&id).copied()
            }
            _ => None,
        }
    }

    /// Whether `s` may begin an exchange. One invitation is one contact,
    /// however many streams ask.
    pub fn exchange_begins(&self, s: &Session) -> bool {
        lock(&self.exchanging).insert(s.peer_static())
    }

    /// `space` is what `s`'s invitation was for: all of a session it opens.
    pub fn invited_to(&self, s: &Session, space: SpaceId) {
        lock(&self.invited).insert(s.peer_static(), space);
    }

    /// `s` has done what its invitation was for.
    pub fn invitation_finished(&self, s: &Session) {
        if let cardinal_link::Admission::Secret { id, .. } = s.admission() {
            lock(&self.invitations).remove(&id);
        }
    }

    /// Whether `s` is an invitation's: this device used one, or one it made
    /// is outstanding. Any other secret is no invitation, or a token that
    /// was revoked would pass for one.
    fn is_invitation(&self, s: &Session) -> bool {
        match s.role() {
            cardinal_link::Role::Initiator => {
                matches!(s.admission(), cardinal_link::Admission::Secret { .. })
            }
            cardinal_link::Role::Responder => self.invitation_of(s).is_some(),
        }
    }

    /// Ends the sessions opened with a token, without a word.
    pub fn end_token_sessions(&self, token: &crate::mailbox::Token) {
        let sessions: Vec<Session> = lock(&self.sessions)
            .values()
            .filter(|c| matches!(c.kind, PeerKind::Token(t, _) if t == *token))
            .map(|c| c.session.clone())
            .collect();
        for s in sessions {
            s.abandon();
        }
    }

    /// Whether a device has an open session.
    pub fn is_online(&self, link_x25519: &[u8; 32]) -> bool {
        lock(&self.sessions)
            .get(link_x25519)
            .is_some_and(|c| !c.session.is_closed())
    }

    /// A device's open session, and how long it has been open.
    pub fn session_since(&self, link_x25519: &[u8; 32]) -> Option<(Session, Duration)> {
        let sessions = lock(&self.sessions);
        let c = sessions
            .get(link_x25519)
            .filter(|c| !c.session.is_closed())?;
        Some((c.session.clone(), c.since.elapsed()))
    }

    /// What a device's session runs over.
    pub fn session_carrier(&self, link_x25519: &[u8; 32]) -> Option<&'static str> {
        let sessions = lock(&self.sessions);
        let s = &sessions.get(link_x25519)?.session;
        if s.is_relayed() {
            return Some("relay");
        }
        Some(match s.carrier()? {
            CarrierKind::Udp => "UDP",
            CarrierKind::Tcp => "TCP",
            CarrierKind::Ble => "Bluetooth",
        })
    }

    /// Whether a device has an open session that does not go through a host.
    pub fn is_direct(&self, link_x25519: &[u8; 32]) -> bool {
        lock(&self.sessions)
            .get(link_x25519)
            .is_some_and(|c| !c.session.is_closed() && !c.session.is_relayed())
    }

    /// Whether a device has an open session over IP that does not go
    /// through a host: what is tried for while it has none, even with a
    /// session over Bluetooth, which holds only while the two are in range.
    pub fn is_direct_ip(&self, link_x25519: &[u8; 32]) -> bool {
        lock(&self.sessions).get(link_x25519).is_some_and(|c| {
            !c.session.is_closed()
                && !c.session.is_relayed()
                && c.session.carrier() != Some(CarrierKind::Ble)
        })
    }

    /// Whether an open session runs over `on`.
    pub fn carried_on(&self, on: &cardinal_link::Attached) -> bool {
        lock(&self.sessions)
            .values()
            .any(|c| !c.session.is_closed() && on.carries(&c.session))
    }

    /// Whether a device's only session is over Bluetooth.
    pub fn is_bluetooth_only(&self, link_x25519: &[u8; 32]) -> bool {
        lock(&self.sessions).get(link_x25519).is_some_and(|c| {
            !c.session.is_closed() && c.session.carrier() == Some(CarrierKind::Ble)
        })
    }

    /// The device a relayed session runs through, by link key.
    pub fn relayed_through(&self, link_x25519: &[u8; 32]) -> Option<[u8; 32]> {
        let sessions = lock(&self.sessions);
        let s = &sessions.get(link_x25519)?.session;
        if !s.is_relayed() {
            return None;
        }
        // A path with no address, as over Bluetooth, is nobody's relay.
        let at = s.remote_addr()?;
        relay_of(
            sessions
                .iter()
                .filter(|(_, c)| !c.session.is_relayed())
                .map(|(x, c)| (*x, c.session.remote_addr())),
            at,
        )
    }

    /// Where the devices this one has a direct session with are seen,
    /// for [`crate::addresses::offered`].
    pub fn direct_peer_ips(&self) -> Vec<std::net::IpAddr> {
        lock(&self.sessions)
            .values()
            .filter(|c| !c.session.is_closed() && !c.session.is_relayed())
            .filter_map(|c| c.session.remote_addr())
            .map(|a| a.ip())
            .collect()
    }

    /// The remote address of a device's session.
    pub fn session_addr(&self, link_x25519: &[u8; 32]) -> Option<SocketAddr> {
        lock(&self.sessions)
            .get(link_x25519)
            .and_then(|c| c.session.remote_addr())
    }

    /// Takes on a new session: serves it and syncs everything.
    pub fn on_session(self: &Arc<Self>, s: Session) {
        // A removed device's: it is sent its removal, and nothing else
        // (`link.md#identity-binding`, D287).
        if s.peer_removed() {
            let d = self.clone();
            self.rt.spawn(crate::net::tell_removed(d, s));
            return;
        }
        // A newer session with a device closes the one before, and may come
        // here before that one's close does, which then finds it in its
        // place and ends nothing. It ends first: what it did is kept by the
        // device's key (its one exchange, the space its invitation was for)
        // and would otherwise pass to this one, which would then refuse
        // its own exchange as begun.
        let ended = lock(&self.sessions)
            .get(&s.peer_static())
            .filter(|c| c.session.is_closed())
            .map(|c| c.gen);
        if let Some(gen) = ended {
            self.session_closed(&s.peer_static(), gen);
        }
        self.rendezvous.opened(&s.peer_static());
        let kind = self.classify(&s);
        if kind == PeerKind::Stranger {
            // Someone refused may hold an invitation still. They hear what
            // anyone hears from a device that is off.
            if self.is_invitation(&s) {
                s.abandon();
                return;
            }
            tracing::info!("closing a session with an unknown device");
            s.close("unknown device");
            return;
        }
        if let PeerKind::Token(token, asker) = kind {
            let open = lock(&self.sessions)
                .values()
                .filter(|c| {
                    matches!(c.kind, PeerKind::Token(t, _) if t == token) && !c.session.is_closed()
                })
                .count();
            // A token is given to every member of a space: its members'
            // devices, each linked for it, are as many as they are, and
            // anyone else as few as ever (round 1220d).
            let member = asker.is_some_and(|a| self.core().member_link(&token, &a).is_some());
            let most = if member {
                crate::members::MOST_LINKS
            } else {
                crate::mailbox::TOKEN_SESSIONS
            };
            if open >= most {
                s.abandon();
                return;
            }
        }
        let gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
        let ps = s.peer_static();
        {
            let mut m = lock(&self.sessions);
            // Replaced already by a simultaneous session with the same
            // device: that one is (or will be) here instead. Checked under
            // the lock, since the replacement arrives only after it closed
            // this one.
            if s.is_closed() {
                tracing::debug!("session with {} replaced before use", short(&ps));
                return;
            }
            m.insert(
                ps,
                Conn {
                    session: s.clone(),
                    kind,
                    gen,
                    since: Instant::now(),
                },
            );
        }
        let name = match kind {
            PeerKind::Own(k) => self.device_name(&k),
            PeerKind::Restoring
            | PeerKind::Proven
            | PeerKind::Returning(_)
            | PeerKind::Helped(_) => "a device restoring".into(),
            PeerKind::Contact(_, _) => "a contact's device".into(),
            PeerKind::Inviting(..) => "someone with an invitation".into(),
            PeerKind::Token(..) => "someone with a token".into(),
            _ => "the device being paired".into(),
        };
        tracing::info!(
            "connected to {name} ({:?}, {})",
            s.remote_addr(),
            if s.role() == cardinal_link::Role::Initiator {
                "outgoing"
            } else {
                "incoming"
            }
        );
        self.bump();
        if let PeerKind::Contact(who, k) = kind {
            // reached again, after a recovery by guardians (D242)
            crate::recovering::reached(self, &who);
            // and told of one under way of them that this person guards (D292)
            crate::guardians::alert_soon(self, who);
            self.rendezvous.event(
                &who,
                true,
                format!("{} opened: {}", hex::encode(&k[..8]), route(&s)),
            );
        }
        if let PeerKind::Own(k) | PeerKind::Contact(_, k) = kind {
            lock(&self.backoff).remove(&k);
            if s.role() == cardinal_link::Role::Responder && !s.is_relayed() {
                if let Some(a) = s.remote_addr() {
                    if lock(&self.book).moved(&k, a.ip()) {
                        self.save_book();
                    }
                }
            }
        }
        self.save_counters();
        let d = self.clone();
        let s2 = s.clone();
        tokio::spawn(net::serve(d, s2, gen));
        // A new device sends its key and proof first in the session with
        // the admin device that typed its code (D201).
        if let PeerKind::PairingAdmin(identity) = kind {
            let power = match &*lock(&self.pairing) {
                PairState::Joining { power, .. } => power.map(|p| p.value()),
                _ => None,
            };
            let (d, s2) = (self.clone(), s.clone());
            tokio::spawn(async move {
                let power = power.unwrap_or(cardinal_contact::pairing::POWER_DEVICE);
                if let Err(e) = crate::pair::send_device(&d, &s2, identity, power).await {
                    tracing::warn!("sending this device's key to the admin device: {e:#}");
                }
            });
        }
        if matches!(kind, PeerKind::Own(_)) {
            tokio::spawn(crate::rendezvous::session_opened(self.clone(), s.clone()));
        }
        let d = self.clone();
        if kind == PeerKind::Restoring {
            tokio::spawn(async move {
                tokio::time::sleep(crate::host::PROVE_WITHIN).await;
                if crate::host::is_unproven(&d, &s) {
                    s.close("did not prove anything");
                }
            });
            return;
        }
        if matches!(kind, PeerKind::Inviting(..) | PeerKind::Token(..)) {
            return;
        }
        tokio::spawn(async move { net::sync_all(&d, &s).await });
    }

    /// Forgets a closed session.
    pub fn session_closed(self: &Arc<Self>, peer_static: &[u8; 32], gen: u64) {
        let mut m = lock(&self.sessions);
        if m.get(peer_static).is_some_and(|c| c.gen == gen) {
            let mut refused = None;
            let mut unread = None;
            let mut replaced = false;
            if let Some(c) = m.remove(peer_static) {
                replaced = c.session.close_reason().is_some_and(|r| r.is_replaced());
                if let PeerKind::Own(k) | PeerKind::Contact(_, k) = c.kind {
                    if is_prove_first(c.session.close_reason().as_ref()) {
                        refused = Some(k);
                    }
                    if let Some(r) = c.session.close_reason() {
                        unread = self
                            .unreadable
                            .closed(k, *peer_static, &r)
                            .map(|_| (c.kind, k));
                    }
                }
                if let PeerKind::Contact(who, k) = c.kind {
                    let why = c
                        .session
                        .close_reason()
                        .map_or_else(|| "closed".to_owned(), |r| closed_why(&r));
                    let lasted = crate::contacts::span(c.since.elapsed());
                    self.rendezvous.event(
                        &who,
                        false,
                        format!("{} closed after {lasted}: {why}", hex::encode(&k[..8])),
                    );
                }
            }
            drop(m);
            // A host of theirs that does not take this device for anyone
            // it serves answers every session so, at once: dialling again
            // each round would only be told the same (connecting cleared
            // the backoff).
            if let Some(k) = refused {
                let next = Instant::now() + PROVE_FIRST_BACKOFF;
                lock(&self.backoff).insert(k, (next, PROVE_FIRST_BACKOFF));
            }
            // Said once, not at each session that closes the same way.
            if let Some((kind, k)) = unread {
                let name = self.unreadable_name(&kind);
                if let Some(u) = self.unreadable.of(&k, &name) {
                    tracing::warn!(
                        "{} ({}; they do not sync until then, and this device dials \
                         them less often)",
                        u.says,
                        u.reason
                    );
                }
            }
            lock(&self.proven).remove(peer_static);
            lock(&self.invited).remove(peer_static);
            lock(&self.exchanging).remove(peer_static);
            tracing::info!("disconnected from {}", short(peer_static));
            crate::rendezvous::session_closed(self, peer_static, replaced);
            // A device has one session with another, so a fetch may have
            // been waiting for this one to end.
            self.bump();
        }
    }

    /// Who a device that could not be read is to the person: their own
    /// device's name, or a contact's device.
    /// A device of `kind`, under link key `link`, said it does not know
    /// a service (`reason` 1) or a message (2) of this device's
    /// (`link.md#streams`), or sent one this device does not know: its
    /// person is told, in `status` or `contacts`, what this device knows
    /// (D158, D132), and it is logged once. `what` names it for the log.
    pub fn not_known(&self, kind: &PeerKind, link: [u8; 32], reason: u64, what: &str) {
        let (PeerKind::Own(k) | PeerKind::Contact(_, k)) = *kind else {
            return;
        };
        if self.unreadable.not_known(k, link, reason) {
            let says = crate::unreadable::speaks_something(&self.unreadable_name(kind));
            tracing::info!("{says} ({what}, reason {reason})");
        }
    }

    pub fn unreadable_name(&self, kind: &PeerKind) -> String {
        match kind {
            PeerKind::Own(k) => self.device_name(k),
            PeerKind::Contact(who, _) => {
                let name = self
                    .core()
                    .contacts()
                    .into_iter()
                    .find(|c| c.identity == *who)
                    .map(|c| c.petname);
                match name {
                    Some(n) => format!("One of {n}'s devices"),
                    None => "A contact's device".into(),
                }
            }
            _ => "A device".into(),
        }
    }

    /// A device's name from the account space.
    pub fn device_name(&self, key: &KeyId) -> String {
        self.core()
            .device_names()
            .get(key)
            .cloned()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| account::short_key(key))
    }

    /// Ingests objects of a set (blocking: evaluation can take a while).
    pub fn ingest(
        self: &Arc<Self>,
        label: Label,
        objects: Vec<Vec<u8>>,
        access: Access,
    ) -> anyhow::Result<Ingested> {
        let mut core = self.core();
        // Another person's log: from one of this person's devices, one
        // under its own label that this device does not know yet included,
        // such as a persona's or a contact's that comes before the account
        // node that names it. Never taken for a space.
        let other = net::log_owner(&core, &label, access, &objects);
        if let Some(identity) = other {
            let changed = core.ingest_other(identity, &objects)?;
            // Entries whose parents are not here yet, as a notice that named
            // only the heads brings: the rest is asked for.
            let missing_parents = core.is_waiting(&label);
            drop(core);
            if !changed {
                return Ok(Ingested {
                    missing_parents,
                    ..Ingested::default()
                });
            }
            // a recovery of someone this person guards may be pending now,
            // which their devices are told of (D292)
            crate::guardians::observe(self);
            crate::guardians::alert_soon(self, identity);
            // and when their policy was first seen here, for the date shown
            crate::contacts::note_policies(self, &identity);
            // a space key of theirs that its suite refuses is told (D206)
            crate::contacts::tell_refused_space_keys(self, &identity);
            // what waited for a listing their log may give now (D207)
            self.take_late();
            // and a succession judged with this log may be checked now
            crate::following::follow(self);
            // a member learned to be contested is left out at once
            crate::contest::settle(self);
            self.refresh_directory();
            self.endpoint.recheck_peers();
            return Ok(Ingested {
                new: objects.len(),
                complete: objects.len(),
                objects,
                missing_parents,
                unlisted: Vec::new(),
            });
        }
        if Some(label) == core.identity_label() {
            let ch = core.ingest_identity(&objects, None)?;
            let missing_parents = core.is_waiting(&label);
            drop(core);
            if !ch.changed {
                return Ok(Ingested {
                    missing_parents,
                    ..Ingested::default()
                });
            }
            self.identity_changed();
            // a device of theirs may have been removed, by another one
            crate::recovering::keep_for_others(self);
            return Ok(Ingested {
                new: objects.len(),
                missing_parents,
                complete: objects.len(),
                objects,
                unlisted: Vec::new(),
            });
        }
        if let Access::Join(identity) = access {
            let ch = core.ingest_identity(&objects, Some(identity))?;
            drop(core);
            if ch.joined {
                self.joined();
            }
            return Ok(Ingested::default());
        }
        if core.identity.is_none() {
            return Ok(Ingested::default());
        }
        let out = core.ingest_space(label, &objects)?;
        // Judged once it is in: the account space a device just added
        // takes in its catch-up is the account only from its first entries
        // on, and its contacts' devices may reach this one from then on
        // (node round 1219g).
        let account = core.account_id() == Some(label);
        drop(core);
        if out.new > 0 {
            tracing::debug!("space {}: {} new entries", short(&label), out.new);
            self.entries_arrived(&[label], account);
        }
        self.take_late();
        Ok(out)
    }

    /// Does what arriving entries call for in every space where some came
    /// to count since, though none arrived there ([`Core::take_late`]): as
    /// the logs changed, what waited for a listing is taken (D207), and
    /// what came before the entry of its author's log it cites counts.
    /// After every change of a log held.
    pub fn take_late(self: &Arc<Self>) {
        let (took, account) = {
            let mut core = self.core();
            (core.take_late(), core.account_id())
        };
        if !took.is_empty() {
            let account = account.is_some_and(|a| took.contains(&a));
            self.entries_arrived(&took, account);
        }
    }

    /// What new entries in the spaces `labels` call for, the account among
    /// them or not.
    fn entries_arrived(self: &Arc<Self>, labels: &[Label], account: bool) {
        if account {
            self.peers_changed();
            // one of their devices may have deleted a space (D369)
            self.deleted.poke();
        }
        // or a contact offered one again
        self.deleted.poke_if_refusing();
        for label in labels {
            // this person may have left it, on another of their devices
            crate::mailbox::revoke_left(self, label);
            // a copy given this person to hold may be named in it (D80)
            crate::guardians::held_named(self, label);
            // a guardian's alert carried in a relationship (D298)
            crate::guardians::take_alert(self, label);
        }
        // one may have ended, or brought what stands in its place
        crate::following::follow(self);
        // after a recovery, what the removed devices wrote: kept up to the
        // time lost, but for their successions, which fall
        crate::recovering::tend_recovered(self);
        for label in labels {
            // a key that came may end this device's being locked out
            crate::locked_out::judge(self, label, false);
        }
        // a space joined before it could be opened, open now (D170)
        crate::groups::write_owed_joins(self);
        for label in labels {
            // someone this person refuses added to a group with them (D179)
            self.core().note_refused_added(label);
            // a contact's move of the relationship, sent as a message (D206)
            crate::contacts::take_moves_offered(self, label);
            // what this person had standing in a relationship moved from
            crate::contacts::carry_standing_after(self, label);
        }
        self.bump();
        self.housekeeping();
    }

    /// After the identity log changed.
    /// Tells the windows watching now (`watch`) of something that happened,
    /// such as a contact reached again (`reached`). With no window watching
    /// (`window`), it is kept for the next one to watch ([`Daemon::window`]).
    pub fn tell(&self, event: crate::api::Event) {
        let mut told = lock(&self.told);
        if told.windows == 0 {
            if told.events.len() == Kept::MOST {
                told.events.pop_front();
            }
            told.events.push_back(event.clone());
        }
        // whoever watches now hears it; a watch that is no window may
        // hear it too, and it is still kept
        let _ = self.notices.send(event);
    }

    /// A window starting to watch: it hears from now on what is told, and
    /// is handed what was kept while no window watched, which is then
    /// forgotten. It watches until the [`Watching`] is dropped.
    pub fn window(
        self: &Arc<Self>,
    ) -> (
        Watching,
        tokio::sync::broadcast::Receiver<crate::api::Event>,
        Vec<crate::api::Event>,
    ) {
        let mut told = lock(&self.told);
        told.windows += 1;
        // subscribed under the lock: an event is either kept, before
        // this, or heard, after it, and never both
        let hears = self.notices.subscribe();
        let kept = told.events.drain(..).collect();
        (Watching(self.clone()), hears, kept)
    }

    pub fn identity_changed(self: &Arc<Self>) {
        self.core().identity_updated();
        self.peers_changed();
        // what waited for a listing this person's log may give now (D207)
        self.take_late();
        // and a succession judged with this log may be checked now: one
        // a device of theirs made, followed here, falls when that device
        // is removed as lost, and is noted as not standing (D252), though
        // nothing arrives after (node round 1217c)
        crate::following::follow(self);
    }

    /// Tells the link who may reach this device, as things stand now. Read
    /// and written in one turn: read before another change and written after
    /// it, the older list would stand, and turn away a contact this device
    /// had just learned of, or let in one it had just lost, until the next
    /// change. Not to be called while the core is held.
    pub(crate) fn refresh_directory(&self) {
        let _turn = lock(&self.directory_turn);
        let (own, others, removed) = {
            let core = self.core();
            (
                core.identity.as_ref().map(|i| i.state()),
                core.connectable_states(),
                core.removed_claims(),
            )
        };
        self.directory.update(own.as_deref(), &others);
        self.directory.set_removed(removed);
    }

    /// After who may reach this device changed: its person's devices, or how
    /// they regard someone.
    pub fn peers_changed(&self) {
        self.refresh_directory();
        crate::mailbox::revoke_refused(self);
        let conns: Vec<Conn> = lock(&self.sessions).values().cloned().collect();
        for c in conns {
            let kind = self.classify(&c.session);
            // Without a word: a contact no longer trusted must not be able
            // to tell this from a device being off.
            if matches!(c.kind, PeerKind::Contact(..)) && !matches!(kind, PeerKind::Contact(..)) {
                c.session.abandon();
            }
            // Refused while still using an invitation.
            if matches!(c.kind, PeerKind::Inviting(..))
                && kind == PeerKind::Stranger
                && self.is_invitation(&c.session)
            {
                c.session.abandon();
            }
            if let (PeerKind::Contact(who, k), false) =
                (kind, matches!(c.kind, PeerKind::Contact(..)))
            {
                if !c.session.is_closed() {
                    let how = route(&c.session);
                    let text = format!("{} opened: {how}", hex::encode(&k[..8]));
                    self.rendezvous.event(&who, true, text);
                }
            }
            if let Some(x) = lock(&self.sessions).get_mut(&c.session.peer_static()) {
                x.kind = kind;
            }
        }
        self.endpoint.recheck_peers();
        self.bump();
    }

    /// Lists this device's space key of every space suite this software
    /// implements in its log, each alone in an entry it signs itself, where
    /// the log as held here gives it none: once it holds the log after
    /// pairing or a restore, and on a start, so that software that brought
    /// a suite lists it (`identity.md#space-keys`, D187). Until one is in
    /// effect it writes in no space of that suite.
    pub fn list_own_space_key(self: &Arc<Self>) {
        let mut entries = Vec::new();
        {
            let mut core = self.core();
            let Some(ident) = core.identity.as_mut() else {
                return;
            };
            for suite in cardinal_identity::suites::space_suites() {
                let st = ident.state();
                let me = self.keys.key();
                let Some(mine) = self.keys.device.space_key_in(&suite) else {
                    continue;
                };
                let has = st.space_key_of(&me, &suite).as_deref() == Some(&mine[..]);
                if has || st.power(&me).is_none() || st.held_unjudged() {
                    continue;
                }
                match ident.log.list_space_key_in(&self.keys.device, &suite) {
                    Ok(e) => {
                        if let Err(err) = ident.record_own(&e) {
                            tracing::warn!("keeping this device's space key listing: {err:#}");
                        }
                        entries.push(e.encode());
                    }
                    Err(err) => {
                        tracing::warn!("listing this device's space key: {err}");
                        break;
                    }
                }
            }
        }
        if entries.is_empty() {
            return;
        }
        self.identity_changed();
        self.push_identity(entries);
    }

    /// After this device joined an identity by pairing.
    fn joined(self: &Arc<Self>) {
        self.list_own_space_key();
        let id = self.core().identity.as_ref().expect("joined").id();
        self.endpoint.set_identity(Some(LocalIdentity {
            identity: id,
            signing_key: self.keys.key(),
        }));
        self.refresh_directory();
        let prev = std::mem::take(&mut *lock(&self.pairing));
        let (admin_name, power) = match &prev {
            PairState::Joining {
                admin_name, power, ..
            } => (admin_name.clone(), *power),
            _ => (String::new(), None),
        };
        *lock(&self.pairing) = PairState::Joined { admin_name, power };
        // Reconnect as a member: the pairing session carried no proof of
        // this device, so the admin will treat a new session normally.
        if let PairState::Joining {
            admin_static,
            admin_key,
            admin_addr,
            ..
        } = prev
        {
            let old = lock(&self.sessions).remove(&admin_static);
            let admin_key = admin_key.or_else(|| {
                old.as_ref()
                    .and_then(|c| c.session.peer_identity())
                    .map(|p| p.signing_key)
            });
            if let (Some(admin_key), Some(mut a)) = (admin_key, admin_addr) {
                if a.ip().is_unspecified() {
                    if let Some(r) = old.as_ref().and_then(|c| c.session.remote_addr()) {
                        a.set_ip(r.ip());
                    }
                }
                if !a.ip().is_unspecified() {
                    self.learn_addr(&admin_key, a);
                }
            }
            if let Some(c) = old {
                c.session.close("joined; reconnecting");
            }
        }
        self.bump();
        let d = self.clone();
        tokio::spawn(async move { d.connect_all().await });
    }

    /// Writes ops to a space and sends the new entries to online devices.
    pub fn write_and_push(
        self: &Arc<Self>,
        space: &SpaceId,
        ops: Vec<cardinal_space::SpaceOp>,
    ) -> anyhow::Result<Vec<cardinal_identity::EntryId>> {
        let written = self.core().write(space, ops)?;
        let ids: Vec<_> = written.iter().map(|(i, _)| *i).collect();
        self.push(space, written.into_iter().map(|(_, b)| b).collect());
        self.bump();
        Ok(ids)
    }

    /// [`write_and_push`](Self::write_and_push), if `still` holds of the
    /// core at the moment of writing: for what was decided before waiting
    /// on something else, as on a host for a token, while entries kept
    /// arriving. `None` if it holds no longer, and nothing is written.
    pub fn write_and_push_if(
        self: &Arc<Self>,
        space: &SpaceId,
        ops: Vec<cardinal_space::SpaceOp>,
        still: impl FnOnce(&Core) -> bool,
    ) -> anyhow::Result<Option<Vec<cardinal_identity::EntryId>>> {
        self.write_and_push_with(space, |core| Ok(still(core).then_some(ops)))
    }

    /// [`write_and_push`](Self::write_and_push) of what `ops` makes of the
    /// core at the moment of writing, so that nothing arrives between what
    /// it looked at and the entry. With `None`, nothing is written.
    pub fn write_and_push_with(
        self: &Arc<Self>,
        space: &SpaceId,
        ops: impl FnOnce(&Core) -> anyhow::Result<Option<Vec<cardinal_space::SpaceOp>>>,
    ) -> anyhow::Result<Option<Vec<cardinal_identity::EntryId>>> {
        let written = {
            let mut core = self.core();
            let Some(ops) = ops(&core)? else {
                return Ok(None);
            };
            core.write(space, ops)?
        };
        let ids: Vec<_> = written.iter().map(|(i, _)| *i).collect();
        self.push(space, written.into_iter().map(|(_, b)| b).collect());
        self.bump();
        Ok(Some(ids))
    }

    /// Tells peers of new entries of a space.
    pub fn push(self: &Arc<Self>, space: &SpaceId, entries: Vec<Vec<u8>>) {
        if !entries.is_empty() {
            self.notify(*space, entries, &HashSet::new());
        }
    }

    /// Tells peers of new identity entries.
    pub fn push_identity(self: &Arc<Self>, entries: Vec<Vec<u8>>) {
        let label = self.core().identity_label();
        if let Some(label) = label {
            self.notify(label, entries, &HashSet::new());
        }
    }

    /// Whether this is the first look for a journal since the service
    /// started ([`crate::journal::ensure`]): true once, then never.
    pub fn journal_unchecked(&self) -> bool {
        self.journal_unchecked.swap(false, Ordering::SeqCst)
    }

    /// As if the service had just started: the next look checks for a
    /// journal again ([`crate::journal::ensure`]).
    #[cfg(test)]
    pub(crate) fn journal_unchecked_again(&self) {
        self.journal_unchecked.store(true, Ordering::SeqCst);
    }

    /// Keeps the account space describing this device, and the mount up.
    pub fn housekeeping(self: &Arc<Self>) {
        let d = self.clone();
        self.rt.spawn(async move {
            if let Err(e) = d.ensure_placement() {
                tracing::debug!("housekeeping: {e:#}");
            }
            crate::journal::ensure(&d);
            crate::journal::tend(&d);
            if let Err(e) = crate::host::refresh(&d) {
                tracing::debug!("housekeeping: {e:#}");
            }
            if let Err(e) = crate::host::follow_port(&d) {
                tracing::warn!("cannot give the new port in the grant: {e:#}");
            }
            // A month without any address it names, or port mapping
            // turned off while it was not running, is acted on.
            crate::outside::tick(&d);
            crate::contacts::admit_invitations(&d);
            // light holders: started, fetching, or started again
            crate::light::tick(&d);
            // Mounting blocks, and may wait for another mount or unmount.
            let d2 = d.clone();
            let _ = tokio::task::spawn_blocking(move || d2.ensure_mounted()).await;
            d.start_discovery();
            crate::bluetooth::start(&d);
        });
    }

    /// Keeps this device's device node and its placement of the files
    /// space in the account space, with its current retention, so the
    /// person's other devices know what it means to keep
    /// (`blobs.md#counting-copies`).
    fn ensure_placement(self: &Arc<Self>) -> anyhow::Result<()> {
        let _one = lock(&self.placement_lock);
        // After a recovery by guardians the files may come only once an old
        // device is paired again, or never: this one is in the account, by
        // its name, all the same. Otherwise the two come together, and a
        // device just paired waits for both, its node among them.
        let recovered = crate::recovering::recovered_by_guardians(self);
        let (acc, files, has_device, space_node, mine, others, named, forget) = {
            let core = self.core();
            let files = core.files_id();
            let Some(acc) = core.account_id().filter(|_| files.is_some() || recovered) else {
                return Ok(());
            };
            let st = core.spaces[&acc].space.as_ref().expect("open").state();
            let me = self.keys.key();
            let has_device = account::devices(st).iter().any(|d| d.key == me);
            // What the person's devices call this one, renamed from any of them.
            let named = account::devices(st)
                .into_iter()
                .find(|d| d.key == me)
                .map(|d| d.name);
            // A device paired again (D268) that named its removed key in
            // field 6 (D270) gets its node from the admin device that adds
            // it: it writes none of its own meanwhile, from the account it
            // held before.
            let waits = !has_device && crate::pair::removed_key(&self.paths).is_some();
            let forget = has_device;
            let has_device = has_device || waits;
            let others: Vec<String> = account::devices(st)
                .into_iter()
                .filter(|d| d.key != me)
                .map(|d| d.name)
                .collect();
            let mut all = account::spaces(st).into_iter();
            let rec = files.and_then(|files| all.find(|r| r.space == files));
            let space_node = rec.as_ref().map(|r| r.node);
            let mine: Vec<account::PlacementRecord> = rec
                .map(|r| {
                    r.placements
                        .into_iter()
                        .filter(|p| p.device == me)
                        .collect()
                })
                .unwrap_or_default();
            (
                acc, files, has_device, space_node, mine, others, named, forget,
            )
        };
        if forget && !self.paths.pair_again().exists() {
            crate::pair::forget_removed_key(&self.paths);
        }
        if let Some(named) = named.filter(|n| !n.is_empty() && *n != self.config().name) {
            tracing::info!("this device is called {named:?} now");
            let mut saved = crate::config::Config::load(&self.paths.config())?;
            saved.name = named.clone();
            saved.save(&self.paths.config())?;
            self.config().name = named;
        }
        let me = self.keys.key();
        let cfg = self.config().clone();
        let mut ops = Vec::new();
        if !has_device {
            // A device is also found by its name, so no two of a person's
            // share one: a second "carbonite" becomes "carbonite 2".
            let name = unique_name(&cfg.name, &others);
            if name != cfg.name {
                tracing::info!(
                    "another of your devices is called {:?}: this one is {name:?}",
                    cfg.name
                );
                let mut saved = crate::config::Config::load(&self.paths.config())?;
                saved.name = name.clone();
                saved.save(&self.paths.config())?;
                self.config().name = name.clone();
            }
            ops.push(account::create_device(&me, &name, false, false));
        }
        match (files, space_node) {
            (None, _) => {}
            (Some(files), Some(node)) if mine.is_empty() => {
                ops.push(crate::setup::placement_op(node, &files, &me, &cfg));
            }
            (Some(files), None) => {
                let ids = self.write_and_push(
                    &acc,
                    vec![account::create_space(&files, crate::setup::FILES_NAMED)],
                )?;
                let node = created_node(&ids[0], 0);
                ops.push(crate::setup::placement_op(node, &files, &me, &cfg));
            }
            (Some(files), Some(_)) => {
                let want = crate::setup::retention(&cfg, &files);
                let days = crate::setup::history_days(&cfg, &files);
                for p in mine
                    .iter()
                    .filter(|p| p.retention != want || p.days != days)
                {
                    tracing::info!(
                        "recording this device's retention ({}, old versions kept {}) in the \
                         account space",
                        cfg.retention,
                        cfg.keep_old
                    );
                    // the days first: a placement saying history for a
                    // number of days without one is malformed
                    if let Some(n) = days.filter(|n| p.days != Some(*n)) {
                        ops.push(account::set_field(p.node, account::PLACEMENT_DAYS, n));
                    }
                    if p.retention != want {
                        ops.push(account::set_field(p.node, 2, want as u32));
                    }
                }
            }
        }
        if !ops.is_empty() {
            self.write_and_push(&acc, ops)?;
        }
        Ok(())
    }

    /// Mounts the files space if it is held, a mount point is configured,
    /// it is not mounted yet, and the daemon is not stopping.
    pub fn ensure_mounted(self: &Arc<Self>) {
        let _one_at_a_time = lock(&self.mount_lock);
        if *self.stopping.borrow() {
            return;
        }
        // An old device paired again shows the files it held until the
        // person's account comes, and then those of that (D341).
        let now = self.core().files_id();
        if lock(&self.mount).is_some() {
            if now.is_none() || now == *lock(&self.mounted) {
                return;
            }
            tracing::info!("your files are another space now: mounting them");
            let old = lock(&self.mount).take();
            if let Some(m) = old {
                m.unmount();
            }
        }
        let Some(path) = self.config().mount_here().cloned() else {
            *lock(&self.mount_unavailable) = None;
            return;
        };
        let Some(files) = self.core().files_id() else {
            return;
        };
        if let Err(why) = fuse_usable() {
            let why = format!("FUSE is not available here ({why}).");
            let mut prev = lock(&self.mount_unavailable);
            if prev.as_ref() != Some(&why) {
                tracing::warn!(
                    "{why} Syncing without a mount. Turning the mount off stops trying for good."
                );
                *prev = Some(why);
            }
            return;
        }
        *lock(&self.mount_unavailable) = None;
        match crate::fs::mount(self.clone(), files, &path) {
            Ok(m) => {
                tracing::info!("mounted your files at {}", path.display());
                *lock(&self.mount) = Some(m);
                *lock(&self.mounted) = Some(files);
            }
            Err(e) => {
                tracing::error!("cannot mount at {}: {e:#}", path.display());
                *lock(&self.mount_unavailable) = Some(format!("{e:#}"));
            }
        }
    }

    /// Unmounts, committing pending changes first.
    pub fn unmount(&self) {
        let _one_at_a_time = lock(&self.mount_lock);
        let m = lock(&self.mount).take();
        if let Some(m) = m {
            m.unmount();
        }
    }

    // ---- connections ----

    /// Tries to connect to every own device that is not online, and to the
    /// devices of the contacts in use and the neighbours
    /// (`sync.md#neighbours`), and of those this device stays in touch with
    /// because its person has no host.
    pub async fn connect_all(self: &Arc<Self>) {
        self.connect_to(Dial::All).await;
    }

    /// A pass of the reconnect loop, every few seconds (`redial.rs`). A
    /// device that helps others dials what [`connect_all`](Self::connect_all)
    /// does, each device it does not reach less and less often. One that
    /// does not help dials nothing on a timer: it dials when it wakes,
    /// when its network changes and when its person turns to someone, and
    /// between, its anchors and the sessions others open to it keep it in
    /// touch (D86). On a call it dials as one that helps does: its person
    /// is using those they talk to all along. Only while it is in touch
    /// with nobody does it dial its own devices and its neighbours, a few
    /// times an hour.
    pub async fn reconnect(self: &Arc<Self>) {
        if let Some(what) = self.pass(Instant::now()) {
            self.connect_to(what).await;
        }
        crate::rendezvous::look_again(self);
    }

    /// What a pass of the reconnect loop at `now` dials, if anything.
    pub(crate) fn pass(&self, now: Instant) -> Option<Dial> {
        // A contact new here is turned to (`rendezvous.rs`), once there is
        // a device of theirs to dial: their log may come after the record.
        let contacts: Vec<[u8; 32]> = {
            let core = self.core();
            let dialable = |w: &[u8; 32]| {
                core.others
                    .get(w)
                    .is_some_and(|o| o.log.state().keys.values().any(|k| k.link_key.is_some()))
            };
            let all = core.contacts();
            all.iter()
                .map(|c| c.identity)
                .filter(|w| dialable(w))
                .collect()
        };
        self.rendezvous.knows(contacts);
        // On a call, the person is using those they talk to all along.
        let on_call = lock(&self.call).is_some();
        let on_call = on_call || !lock(&self.group_calls).is_empty();
        if self.conditions.helps() || on_call {
            // and when it stops helping, its slow rounds start then
            lock(&self.sparing).start_over(now);
            return Some(Dial::All);
        }
        let alone = self.own_sessions().is_empty() && !self.known.anchored();
        lock(&self.sparing).due(now, alone).then_some(Dial::Sparing)
    }

    /// This person turned to contacts: their devices are dialled at once,
    /// whatever they were waiting for, and the rest as on waking.
    pub async fn turned_to(self: &Arc<Self>, who: HashSet<[u8; 32]>) {
        let theirs: Vec<KeyId> = {
            let core = self.core();
            who.iter()
                .filter_map(|w| core.others.get(w))
                .flat_map(|o| o.log.state().keys.keys().copied().collect::<Vec<_>>())
                .collect()
        };
        {
            let mut b = lock(&self.backoff);
            for k in &theirs {
                b.remove(k);
            }
        }
        lock(&self.sparing).start_over(Instant::now());
        self.connect_all().await;
    }

    /// How often this device dialled `device`, and how long it waits before
    /// the next try, if it does.
    pub fn dialled(&self, device: &KeyId) -> (u64, Option<Duration>) {
        let n = lock(&self.dials).get(device).copied().unwrap_or(0);
        let wait = lock(&self.backoff).get(device).map(|(_, w)| *w);
        (n, wait)
    }

    /// When the reconnect loop dials next (`redial.rs`).
    pub fn redial(&self) -> crate::api::Redial {
        let helps = self.conditions.helps();
        crate::api::Redial {
            helps,
            alone: self.own_sessions().is_empty() && !self.known.anchored(),
            sparing: (!helps).then(|| lock(&self.sparing).shown(Instant::now())),
        }
    }

    /// [`Daemon::redial`] as main had it, by name.
    #[cfg(any(test, debug_assertions, feature = "by-name"))]
    pub fn redial_json(&self) -> serde_json::Value {
        let helps = self.conditions.helps();
        serde_json::json!({
            "helps": helps,
            "alone": self.own_sessions().is_empty() && !self.known.anchored(),
            "sparing": (!helps).then(|| lock(&self.sparing).json(Instant::now())),
        })
    }

    /// The devices to dial: own devices and the neighbours, and, for
    /// [`Dial::All`], those of the contacts in use and those this device
    /// stays in touch with.
    pub(crate) fn to_dial(&self, what: Dial) -> Vec<(KeyId, cardinal_crypto::HybridPublicKey)> {
        let all = what == Dial::All;
        let standing = if all {
            crate::rendezvous::standing(self)
        } else {
            Vec::new()
        };
        let devices: Vec<(KeyId, cardinal_crypto::HybridPublicKey)> = {
            let core = self.core();
            let Some(ident) = core.identity.as_ref() else {
                return Vec::new();
            };
            let st = ident.state();
            let own = st.keys.values().filter(|k| k.key != self.keys.key());
            let mut devices: Vec<_> = own
                .filter_map(|k| Some((k.key, k.link_key.clone()?)))
                .collect();
            let contacts = core.contacts();
            // as `pass` does: only those with a device to dial
            let dialable = |w: &[u8; 32]| {
                core.others
                    .get(w)
                    .is_some_and(|o| o.log.state().keys.values().any(|k| k.link_key.is_some()))
            };
            let ids = contacts.iter().map(|c| c.identity);
            self.rendezvous.knows(ids.filter(|w| dialable(w)));
            let wanted = contacts.iter().filter(|c| all && c.connects());
            for c in wanted.filter(|c| self.rendezvous.in_use(&c.identity)) {
                let Some(o) = core.others.get(&c.identity) else {
                    continue;
                };
                let st = o.log.state();
                devices.extend(
                    st.keys
                        .values()
                        .filter_map(|k| Some((k.key, k.link_key.clone()?))),
                );
            }
            for (key, link) in standing {
                if !devices.iter().any(|(k, _)| *k == key) {
                    devices.push((key, link));
                }
            }
            // and the neighbours (`sync.md#neighbours`)
            let neighbours = self.neighbours.devices();
            for c in contacts.iter().filter(|c| c.connects()) {
                let Some(o) = core.others.get(&c.identity) else {
                    continue;
                };
                for k in o.log.state().keys.values() {
                    if neighbours.contains(&k.key) && !devices.iter().any(|(d, _)| *d == k.key) {
                        if let Some(l) = k.link_key.clone() {
                            devices.push((k.key, l));
                        }
                    }
                }
            }
            devices
        };
        devices
    }

    async fn connect_to(self: &Arc<Self>, what: Dial) {
        let devices = self.to_dial(what);
        for (key, link) in devices {
            if self.is_direct_ip(link.x25519()) {
                continue;
            }
            // A slow round is a wait of its own.
            if what == Dial::All {
                let b = lock(&self.backoff);
                if let Some((next, _)) = b.get(&key) {
                    if Instant::now() < *next {
                        continue;
                    }
                }
            }
            if !self.unreadable.due(&key, link.x25519()) {
                continue;
            }
            if !lock(&self.connecting).insert(key) {
                continue;
            }
            self.neighbours.dialling(&key);
            *lock(&self.dials).entry(key).or_default() += 1;
            let d = self.clone();
            tokio::spawn(async move {
                let ok = d.try_device(key, link).await;
                lock(&d.connecting).remove(&key);
                if !ok {
                    let mut b = lock(&d.backoff);
                    let delay = crate::redial::after(b.get(&key).map(|(_, w)| *w));
                    b.insert(key, (Instant::now() + delay, delay));
                }
            });
        }
        tokio::spawn(crate::rendezvous::ask_helpers(self.clone()));
        tokio::spawn(crate::rendezvous::reach_contacts(self.clone()));
    }

    /// Opens a session at an address, over UDP if something answers there,
    /// and over TCP if not: an older device, or a network that blocks UDP.
    pub async fn dial(
        &self,
        target: impl Fn(CarrierKind) -> Target,
    ) -> Result<Session, cardinal_link::LinkError> {
        if self.endpoint.udp_addr().is_some() {
            let udp = target(CarrierKind::Udp).within(UDP_WITHIN);
            match self.endpoint.connect(udp).await {
                Err(e @ cardinal_link::LinkError::Closed(_)) => return Err(e),
                Err(e) => tracing::debug!("over UDP: {e}"),
                ok => return ok,
            }
        }
        let tcp = target(CarrierKind::Tcp).within(TCP_WITHIN);
        self.endpoint.connect(tcp).await
    }

    /// Where to try `key`: with `names` false, the addresses known as they
    /// are, which are dialled first; with `names` true, what the host names
    /// among them resolve to, dialled only when none of those answered
    /// (`hosts.md#grants`, D142). Each pair carries the manual peer it came
    /// from, if any.
    async fn candidate_addrs(&self, key: &KeyId, names: bool) -> Vec<(SocketAddr, Option<String>)> {
        let (known, manual): (Vec<String>, Vec<(String, Option<String>)>) = {
            let book = lock(&self.book);
            let known = book
                .addrs
                .get(&hex::encode(key))
                .cloned()
                .unwrap_or_default();
            // Manual peers are this person's own: no use for a contact.
            let own = self
                .core()
                .identity
                .as_ref()
                .is_some_and(|i| i.state().keys.contains_key(key));
            let peers = if own {
                self.config().peers.clone()
            } else {
                Vec::new()
            };
            let manual = peers
                .into_iter()
                .filter_map(|p| match book.manual.get(&p) {
                    Some(k) if *k != hex::encode(key) => None,
                    Some(_) => Some((p, None)),
                    None => Some((p.clone(), Some(p))),
                })
                .collect();
            (known, manual)
        };
        // What a host's grant or a contact's reach node gives.
        let hosting = {
            let core = self.core();
            let mut v = core.host_endpoints(key);
            v.extend(core.contact_host_endpoints(key));
            v
        };
        let mut out: Vec<(SocketAddr, Option<String>)> = Vec::new();
        let mut add = |sa: SocketAddr, tag: Option<String>| {
            if !out.iter().any(|(x, _)| *x == sa) {
                out.push((sa, tag));
            }
        };
        if !names {
            for sa in known.iter().filter_map(|a| a.parse().ok()) {
                add(sa, None);
            }
            for sa in crate::resolved::literal(&hosting) {
                add(sa, None);
            }
            for (p, tag) in manual {
                if let Ok(sa) = p.parse() {
                    add(sa, tag.or(Some(p)));
                }
            }
            return out;
        }
        for sa in self.names.looked_up(&hosting, &[]).await {
            add(sa, None);
        }
        for (p, tag) in manual {
            if p.parse::<SocketAddr>().is_ok() {
                continue;
            }
            // what the name gave before, where it gives nothing now (D107)
            for sa in crate::resolved::lookup(&self.paths.resolved(), &p).await {
                add(sa, tag.clone().or(Some(p.clone())));
            }
        }
        out
    }

    /// Tries every known address at once: most of them are old, and each
    /// one tried in turn would keep a returning device waiting. Host names
    /// are looked up only when none of the addresses answered (D142).
    pub(crate) async fn try_device(
        self: &Arc<Self>,
        key: KeyId,
        link: cardinal_crypto::HybridPublicKey,
    ) -> bool {
        let first = self.candidate_addrs(&key, false).await;
        if self.try_addrs(&key, &link, first.clone()).await {
            return true;
        }
        let named: Vec<_> = self.candidate_addrs(&key, true).await;
        let named: Vec<_> = named
            .into_iter()
            .filter(|(a, _)| !first.iter().any(|(b, _)| a == b))
            .collect();
        if !named.is_empty() && self.try_addrs(&key, &link, named).await {
            return true;
        }
        self.is_direct_ip(link.x25519())
    }

    /// Dials `key` at every one of `addrs` at once; says whether one
    /// answered.
    async fn try_addrs(
        self: &Arc<Self>,
        key: &KeyId,
        link: &cardinal_crypto::HybridPublicKey,
        addrs: Vec<(SocketAddr, Option<String>)>,
    ) -> bool {
        let key = *key;
        let (done, give_up) = tokio::sync::watch::channel(false);
        let mut tries = tokio::task::JoinSet::new();
        for (addr, manual) in addrs {
            let (d, link, give_up) = (self.clone(), link.clone(), give_up.clone());
            tries.spawn(async move {
                let target = |c| Target::new(addr, c, &link).unless(give_up.clone());
                (addr, manual, d.dial(target).await)
            });
        }
        let mut reached = false;
        while let Some(tried) = tries.join_next().await {
            let Ok((addr, manual, result)) = tried else {
                continue;
            };
            match result {
                Ok(s) => {
                    let _ = done.send(true);
                    {
                        let mut book = lock(&self.book);
                        book.add(&key, addr);
                        if let Some(m) = manual {
                            book.manual.insert(m, hex::encode(key));
                        }
                    }
                    self.save_book();
                    self.on_session(s);
                    reached = true;
                }
                // The device's own simultaneous session won: connected.
                Err(cardinal_link::LinkError::Closed(cardinal_link::CloseReason::Replaced)) => {
                    let _ = done.send(true);
                    reached = true;
                }
                Err(e) => {
                    tracing::debug!("connect to {} at {addr}: {e}", short(&key));
                }
            }
        }
        reached
    }

    /// Where this device has reached its own devices, for the others.
    pub fn addresses_to_share(&self) -> Vec<(KeyId, Vec<SocketAddr>)> {
        let own: Vec<KeyId> = {
            let core = self.core();
            let Some(ident) = core.identity.as_ref() else {
                return Vec::new();
            };
            ident.state().keys.keys().copied().collect()
        };
        let book = lock(&self.book);
        own.into_iter()
            .filter_map(|key| {
                let known = book.addrs.get(&hex::encode(key))?;
                let addrs = known.iter().filter_map(|a| a.parse().ok()).collect();
                Some((key, addrs))
            })
            .collect()
    }

    /// Another of this person's devices says where it reached `device`.
    pub fn hear_addresses(&self, device: &KeyId, addrs: &[SocketAddr]) {
        let own = {
            let core = self.core();
            core.identity
                .as_ref()
                .is_some_and(|i| i.state().keys.contains_key(device))
        };
        if own && *device != self.keys.key() && lock(&self.book).hear(device, addrs) {
            self.save_book();
        }
    }

    /// Where this device knows another of its person's to be reached.
    pub fn known_addrs(&self, device: &KeyId) -> Vec<SocketAddr> {
        let book = lock(&self.book);
        let known = book.addrs.get(&hex::encode(device));
        known
            .into_iter()
            .flatten()
            .filter_map(|a| a.parse().ok())
            .collect()
    }

    /// One of this person's devices presented an outside address, one its
    /// router gave it: it is kept with what this device saves of it
    /// (`later.md`: a device leaving home took nothing of what was only
    /// presented).
    pub fn keep_outside(&self, device: &KeyId, addrs: &[SocketAddr]) {
        if *device == self.keys.key() {
            return;
        }
        let mut changed = false;
        {
            let mut book = lock(&self.book);
            for a in addrs.iter().filter(|a| crate::outside::is_outside(a.ip())) {
                changed |= book.keep_outside(device, *a);
            }
        }
        if changed {
            self.save_book();
        }
    }

    /// Records where a device was seen.
    pub fn learn_addr(&self, key: &KeyId, addr: SocketAddr) {
        if lock(&self.book).add(key, addr) {
            self.save_book();
        }
    }

    fn save_book(&self) {
        // Several addresses can answer at once, and a save goes by way of
        // one temporary file.
        let _one = lock(&self.saving_book);
        let b = serde_json::to_vec_pretty(&*lock(&self.book)).unwrap_or_default();
        if let Err(e) = write_private(&self.paths.peers(), &b, 0o600) {
            tracing::warn!("cannot save peers: {e}");
        }
    }

    /// Starts LAN discovery once the discovery secret is known: `t=` for
    /// this person's own devices, and `c=` for their trusted contacts
    /// (D74, `hosts.md#local-discovery`).
    pub fn start_discovery(self: &Arc<Self>) {
        if !self.config().discovers() {
            return;
        }
        let Some(secret) = self.core().discovery_secret() else {
            return;
        };
        if self.discovery_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let Some(port) = self.endpoint.tcp_addr().map(|a| a.port()) else {
            return;
        };
        let Some(cfg) = self.mdns_config() else {
            tracing::warn!(
                "LAN discovery: not running (it needs an IPv4 address to listen on, and this \
                 device listens on {})",
                self.config().listen
            );
            return;
        };
        let d = self.clone();
        tokio::spawn(async move {
            use cardinal_contact::discovery::{self as disc, check_tag_txt, CONTACTS};
            let mut secret = secret;
            let mut own = disc::discovery_key(&secret);
            // The advertisement is made again when the presence secret
            // given changes, so `c=` follows it within a few seconds; and
            // when the discovery secret does (renewed after a recovery).
            let advertise = |secret: &[u8; 32], presence: Option<[u8; 32]>| {
                // The advertised port is the TCP link port (see README).
                disc::advertise_tags(cfg, secret, presence.as_ref(), port, ADVERTISE_EVERY)
                    .map_err(|e| format!("cannot advertise: {e}"))
            };
            let mut presence = crate::presence::advertised(&d.core());
            let mut stop = d.stopping.subscribe();
            let mut look = tokio::time::interval(Duration::from_secs(2));
            // The keys of the contacts' tags, derived once for the state
            // they were read from (review M3).
            let mut keys: (u64, Vec<TagKey>) = (u64::MAX, Vec::new());
            // c= work per source, at most so much in a window (M3).
            let mut by_source: HashMap<std::net::IpAddr, (Instant, u32)> = HashMap::new();
            // What went wrong last, said at WARN once and not at each try.
            let mut failed: Option<String> = None;
            // Each round opens the sockets afresh: a socket joins the group
            // on the interface the system chose when it opened, so one
            // opened before the network was up, or on the network this
            // device has since left, hears nothing (2026-11-22). A round
            // ends when the network changes, or when the sockets fail, and
            // one that could not open is tried again after a while.
            'rounds: loop {
                let opened = advertise(&secret, presence).and_then(|ad| {
                    disc::browse_devices(cfg, Duration::from_secs(15))
                        .map(|b| (ad, b))
                        .map_err(|e| format!("cannot browse: {e}"))
                });
                let (mut _ad, mut browser) = match opened {
                    Ok((ad, browser)) => {
                        if failed.take().is_some() {
                            tracing::info!("LAN discovery: running again");
                        }
                        (Some(ad), browser)
                    }
                    Err(e) => {
                        if failed.as_ref() != Some(&e) {
                            tracing::warn!(
                                "LAN discovery: {e}; trying again every {} s, and when the \
                                 network changes",
                                DISCOVERY_RETRY.as_secs()
                            );
                        } else {
                            tracing::debug!("LAN discovery: {e}");
                        }
                        failed = Some(e);
                        tokio::select! {
                            _ = tokio::time::sleep(DISCOVERY_RETRY) => {}
                            _ = d.rediscover.notified() => {}
                            _ = stop.changed() => break 'rounds,
                        }
                        presence = crate::presence::advertised(&d.core());
                        continue 'rounds;
                    }
                };
                loop {
                    tokio::select! {
                        f = browser.next() => {
                            let Some(f) = f else {
                                failed = Some("browsing stopped".into());
                                tokio::select! {
                                    _ = tokio::time::sleep(DISCOVERY_RETRY) => {}
                                    _ = stop.changed() => break 'rounds,
                                }
                                continue 'rounds;
                            };
                            // Only from the local link, and only its source is
                            // dialled, whatever its records say (L1).
                            if !crate::networks::on_local_link(f.from) {
                                continue;
                            }
                            let at = SocketAddr::new(f.from, f.addr.port());
                            if Some(at.port()) == d.endpoint.tcp_addr().map(|a| a.port())
                                && is_local_ip(&at.ip()) {
                                continue;
                            }
                            // Own devices first: one hash, never held up by
                            // the work for contacts.
                            if f.txt.iter().any(|t| disc::check_device_txt(&own, t)) {
                                d.discovered(at).await;
                                continue;
                            }
                            // Only the first c= is looked at.
                            let Some(tag) = f.txt.iter().find(|t| t.starts_with(CONTACTS)) else {
                                continue;
                            };
                            let now = Instant::now();
                            by_source.retain(|_, (since, _)| now.duration_since(*since) < NEARBY_WINDOW);
                            let seen = by_source.entry(f.from).or_insert((now, 0));
                            seen.1 += 1;
                            if seen.1 > NEARBY_PER_SOURCE {
                                continue;
                            }
                            let version = d.core().state_version();
                            if keys.0 != version {
                                let theirs = crate::presence::of_contacts(&d.core());
                                let derived = theirs.iter().map(|(who, s)| (*who, disc::presence_key(s)));
                                keys = (version, derived.collect());
                            }
                            let found = keys.1.iter().find(|(_, k)| check_tag_txt(CONTACTS, k, tag));
                            if let Some((who, _)) = found {
                                let (d, who) = (d.clone(), *who);
                                tokio::spawn(async move {
                                    crate::rendezvous::found_nearby(&d, who, at).await
                                });
                            }
                        }
                        _ = look.tick() => {
                            let now = crate::presence::advertised(&d.core());
                            let mine = d.core().discovery_secret();
                            let renewed = mine.is_some_and(|m| m != secret);
                            if now != presence || renewed {
                                if let Some(m) = mine.filter(|_| renewed) {
                                    secret = m;
                                    own = disc::discovery_key(&secret);
                                }
                                presence = now;
                                _ad = None;
                                match advertise(&secret, presence) {
                                    Ok(a) => _ad = Some(a),
                                    Err(e) => {
                                        tracing::warn!("LAN discovery: {e}");
                                        continue 'rounds;
                                    }
                                }
                            }
                        }
                        _ = d.rediscover.notified() => {
                            tracing::debug!("LAN discovery: the network changed, opening again");
                            continue 'rounds;
                        }
                        _ = stop.changed() => break 'rounds,
                    }
                }
            }
        });
    }

    /// The address this device listens on, every one (unspecified) or one
    /// in particular.
    pub fn listen_ip(&self) -> Option<std::net::IpAddr> {
        let e = &self.endpoint;
        e.tcp_addr().or(e.udp_addr()).map(|a| a.ip())
    }

    /// The multicast DNS configuration, for everything that announces or
    /// looks on the local network, pairing included: `None` where this run
    /// does neither (`--no-discovery`, or a listen address multicast does
    /// not go with). It follows the address this device listens on
    /// ([`multicast_on`]). `CARDINAL2_TEST_MDNS_INTERFACE` names the
    /// interface address to use instead, as tests on loopback do.
    pub fn mdns_config(&self) -> Option<cardinal_contact::mdns::MdnsConfig> {
        let config = self.config();
        if !config.discovers() {
            return None;
        }
        let named = std::env::var("CARDINAL2_TEST_MDNS_INTERFACE").ok();
        Some(cardinal_contact::mdns::MdnsConfig {
            port: config.mdns(),
            interface: multicast_on(self.listen_ip()?, named.as_deref())?,
            ..Default::default()
        })
    }

    pub(crate) async fn discovered(self: &Arc<Self>, addr: SocketAddr) {
        let devices: Vec<(KeyId, cardinal_crypto::HybridPublicKey)> = {
            let core = self.core();
            let Some(ident) = core.identity.as_ref() else {
                return;
            };
            ident
                .state()
                .keys
                .values()
                .filter(|k| k.key != self.keys.key())
                .filter_map(|k| Some((k.key, k.link_key.clone()?)))
                .collect()
        };
        // A sighting does not say which device it is, so an offline one
        // could be there, unless a device already online is.
        let known: Vec<String> = lock(&self.book).at(&addr).into_iter().cloned().collect();
        let taken = devices
            .iter()
            .any(|(k, l)| known.contains(&hex::encode(k)) && self.is_direct_ip(l.x25519()));
        if taken {
            return;
        }
        for (key, link) in devices {
            if self.is_direct_ip(link.x25519()) {
                continue;
            }
            if !lock(&self.connecting).insert(key) {
                continue;
            }
            let r = self.dial(|c| Target::new(addr, c, &link)).await;
            lock(&self.connecting).remove(&key);
            if let Ok(s) = r {
                tracing::info!(
                    "found {} on the local network at {addr}",
                    self.device_name(&key)
                );
                self.learn_addr(&key, addr);
                self.on_session(s);
                return;
            }
        }
    }

    // ---- link counters ----

    fn restore_counters(&self) {
        let Ok(b) = std::fs::read(self.paths.link_state()) else {
            return;
        };
        let Ok(ls) = serde_json::from_slice::<LinkState>(&b) else {
            return;
        };
        // A margin covers initiations made after the last save.
        self.endpoint.set_last_counter(ls.last_counter + 1024);
        for (k, c) in ls.taken {
            if let Ok(v) = hex::decode(&k) {
                if let Ok(a) = <[u8; 32]>::try_from(&v[..]) {
                    self.endpoint.set_taken_counter(a, c);
                }
            }
        }
    }

    /// Saves the link counters.
    pub fn save_counters(&self) {
        // of contacts' devices too: a recorded initiation of theirs must
        // stay without an answer after a restart (D336)
        let taken = self.endpoint.taken_counters();
        let ls = LinkState {
            last_counter: self.endpoint.last_counter(),
            taken: taken.iter().map(|(k, c)| (hex::encode(k), *c)).collect(),
        };
        if let Ok(b) = serde_json::to_vec(&ls) {
            let _ = write_private(&self.paths.link_state(), &b, 0o600);
        }
    }

    // ---- running ----

    /// Runs until stopped.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        self.list_own_space_key();
        // A recovery helper is driven by the service it runs in.
        let helper = self.config().this_run.inside();
        let control = match helper {
            true => None,
            false => Some(crate::control::serve(self.clone())?),
        };
        // the application interface (`apps.md#the-application-interface`)
        let apps = match helper {
            true => None,
            false => Some(crate::apps::serve(self.clone())?),
        };
        tracing::info!(
            "{} {} daemon started: data in {}, listening on {}, control socket {}",
            cardinal_update::LINE,
            cardinal_update::VERSION,
            self.paths.home.display(),
            self.endpoint
                .tcp_addr()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            self.paths.socket.display()
        );
        if self.core().identity.is_none() && !helper {
            tracing::info!("{}", crate::pair::BELONGS_TO_NO_ONE);
        }
        // what stopped half way: a successor not followed yet, work not
        // posted again yet
        crate::following::follow(&self);
        // what a device removed before this run left for others, where it
        // was not gone through yet (D338), before anything new comes
        if !helper {
            crate::recovering::keep_for_others(&self);
        }
        // accept sessions
        let d = self.clone();
        tokio::spawn(async move {
            while let Some(s) = d.endpoint.accept().await {
                d.on_session(s);
            }
        });
        // endpoint events
        let d = self.clone();
        let mut ev = self.endpoint.events();
        tokio::spawn(async move {
            loop {
                match ev.recv().await {
                    Ok(EndpointEvent::Closed {
                        peer_static,
                        reason,
                    }) => {
                        tracing::debug!("session with {} closed: {reason}", short(&peer_static));
                        let gen = lock(&d.sessions).get(&peer_static).map(|c| c.gen);
                        if let Some(g) = gen {
                            let closed = lock(&d.sessions)
                                .get(&peer_static)
                                .is_some_and(|c| c.session.is_closed());
                            if closed {
                                d.session_closed(&peer_static, g);
                            }
                        }
                    }
                    Ok(EndpointEvent::NotKnown {
                        peer_static,
                        service,
                        reason,
                    }) => {
                        let kind = lock(&d.sessions).get(&peer_static).map(|c| c.kind);
                        if let Some(kind) = kind {
                            d.not_known(&kind, peer_static, reason, &format!("{service:?}"));
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                }
            }
        });
        // reconnect loop
        let d = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(2));
            // Starting is waking.
            t.tick().await;
            d.connect_all().await;
            loop {
                tokio::select! {
                    _ = t.tick() => d.reconnect().await,
                    _ = d.rendezvous.turned.notified() => {
                        let who = std::mem::take(&mut *lock(&d.rendezvous.turned_to));
                        d.turned_to(who).await;
                    }
                }
            }
        });
        // counters
        let d = self.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(30));
            loop {
                t.tick().await;
                d.save_counters();
            }
        });
        crate::fetch::start(self.clone());
        crate::copies::start(self.clone());
        crate::cleanup::start(self.clone());
        crate::deleted::start(self.clone());
        crate::spread::start(self.clone());
        // Objects put without a sync (chunks read on demand) are flushed
        // within a second, so a killed process does not leave them in tmp.
        {
            let d = self.clone();
            tokio::spawn(async move {
                let mut stop = d.stopping.subscribe();
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                        _ = stop.changed() => {}
                    }
                    if *d.stopping.borrow() {
                        break;
                    }
                    if d.store.has_pending() {
                        let s = d.store.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            use cardinal_blob::ObjectStore;
                            if let Err(e) = s.sync() {
                                tracing::warn!("cannot flush stored objects: {e}");
                            }
                        })
                        .await;
                    }
                }
            });
        }
        crate::mailbox::start(self.clone());
        crate::net::fetch_logs_wanted(self.clone());
        crate::members::start(self.clone());
        crate::through::start(self.clone());
        crate::groups::start(self.clone());
        crate::invited::start(self.clone());
        crate::calls::ring_kept(self.clone());
        crate::introductions::start(self.clone());
        crate::names::start(self.clone());
        crate::cards::start(self.clone());
        // Report (never install) new releases, if the person allows it.
        let cfg_path = self.paths.config();
        // The unit tests' services never do: no test reaches the internet.
        let looks = !helper && !cfg!(test);
        tokio::spawn(async move {
            if !looks {
                return;
            }
            loop {
                let p = cfg_path.clone();
                let r = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<String>> {
                    let c = cardinal_update::config::UpdateConfig::load(&p)?;
                    if !c.auto_check {
                        return Ok(None);
                    }
                    cardinal_update::check_for_update()
                })
                .await;
                match r {
                    Ok(Ok(Some(v))) => tracing::info!(
                        "{} {v} is available (this is {}); run `cardinal2 update`",
                        cardinal_update::LINE,
                        cardinal_update::VERSION
                    ),
                    Ok(Err(e)) => tracing::debug!("update check: {e:#}"),
                    _ => {}
                }
                tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
            }
        });
        self.housekeeping();
        if !helper {
            // Always, but for a helper: switched off now, on another
            // device it may be turned on.
            tokio::spawn(crate::portmap::keep(self.clone()));
            // known paths to trusted contacts' devices, and probes (D86)
            crate::known::start(self.clone());
            // a recovery through guardians under way goes on
            crate::recovering::resume(&self);
            // and this person's guardian personas act
            crate::guardians::start_personas(&self);
        }

        let mut stop = self.stopping.subscribe();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => tracing::info!("interrupted"),
            _ = asked_to_end() => tracing::info!("terminated"),
            _ = stop.wait_for(|v| *v) => tracing::info!("stop requested"),
        }
        let _ = self.stopping.send(true);
        let d = self.clone();
        tokio::task::spawn_blocking(move || d.unmount()).await?;
        self.save_counters();
        // Tell the other devices, so they drop the session now rather
        // than keep a dead one that a restart's new session must beat.
        self.endpoint
            .close_gracefully(Duration::from_millis(500))
            .await;
        if control.is_some() {
            drop(control);
            let _ = std::fs::remove_file(&self.paths.socket);
        }
        if let Some(apps) = apps {
            apps.abort();
            #[cfg(unix)]
            let _ = std::fs::remove_file(self.paths.app_socket());
        }
        if !helper {
            crate::helper::stop_all(&self).await;
        }
        tracing::info!("stopped");
        Ok(())
    }
}

/// The interface address multicast DNS (IPv4 only) runs on, unspecified for
/// the system's default, for a device listening on `listen`: an address it
/// does not listen on is not announced, so one that listens on a single
/// address joins and sends there alone, and one that listens on a single
/// IPv6 address not at all. `named` is a test's interface address, in place
/// of that; one that is no address is none, and not the default.
fn multicast_on(listen: std::net::IpAddr, named: Option<&str>) -> Option<std::net::Ipv4Addr> {
    use std::net::{IpAddr, Ipv4Addr};
    if let Some(named) = named {
        return named.parse().ok();
    }
    match listen.to_canonical() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(ip) if ip.is_unspecified() => Some(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => None,
    }
}

/// Whether an address is one of this machine's.
pub fn is_local_ip(ip: &std::net::IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    local_ips().contains(ip)
}

/// This machine's addresses, best effort: the address used to reach the
/// internet, and loopback.
pub fn local_ips() -> Vec<std::net::IpAddr> {
    let mut v = Vec::new();
    if let Ok(s) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if s.connect("192.0.2.1:9").is_ok() {
            if let Ok(a) = s.local_addr() {
                v.push(a.ip());
            }
        }
    }
    v
}

#[cfg(test)]
mod multicast_tests {
    use super::multicast_on;
    use std::net::Ipv4Addr;

    /// Multicast DNS runs where the device listens, and nowhere else.
    #[test]
    fn multicast_follows_the_listen_address() {
        let on = |listen: &str, named| multicast_on(listen.parse().unwrap(), named);
        assert_eq!(on("0.0.0.0", None), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(on("::", None), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(on("127.0.0.1", None), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            on("::ffff:192.0.2.7", None),
            Some(Ipv4Addr::new(192, 0, 2, 7))
        );
        assert_eq!(on("::1", None), None, "no IPv4 address listens");
        assert_eq!(on("2001:db8::7", None), None);
        assert_eq!(on("0.0.0.0", Some("127.0.0.1")), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(
            on("0.0.0.0", Some("loopback")),
            None,
            "a test's interface mistyped is none, not the real one"
        );
    }
}

#[cfg(test)]
mod book_tests {
    use super::*;

    const D: KeyId = [1; 32];

    fn book(addrs: &[&str]) -> PeerBook {
        let mut b = PeerBook::default();
        b.addrs.insert(
            hex::encode(D),
            addrs.iter().map(|a| (*a).to_owned()).collect(),
        );
        b
    }

    #[test]
    fn a_device_that_moved_keeps_its_port_at_the_new_address() {
        let mut b = book(&["172.20.0.240:7171", "10.0.0.1:9000"]);
        assert!(b.moved(&D, "172.20.1.20".parse().unwrap()));
        assert_eq!(
            b.addrs[&hex::encode(D)],
            ["172.20.1.20:7171", "172.20.0.240:7171", "10.0.0.1:9000"]
        );
        assert!(!b.moved(&D, "172.20.1.20".parse().unwrap()), "no news");
    }

    #[test]
    fn what_a_device_is_told_comes_after_what_it_found_out() {
        let told: Vec<SocketAddr> = vec![
            "10.0.0.1:1".parse().unwrap(),
            "172.20.0.240:7171".parse().unwrap(),
        ];
        let mut b = book(&["172.20.0.240:7171"]);
        assert!(b.hear(&D, &told));
        assert_eq!(
            b.addrs[&hex::encode(D)],
            ["172.20.0.240:7171", "10.0.0.1:1"]
        );
        assert!(!b.hear(&D, &told), "no news");

        // It never pushes out what is already there.
        let many: Vec<SocketAddr> = (0..20)
            .map(|n| SocketAddr::from(([10, 0, 1, n], 7171)))
            .collect();
        b.hear(&D, &many);
        assert_eq!(b.addrs[&hex::encode(D)].len(), BOOK_LEN);
        assert_eq!(b.addrs[&hex::encode(D)][0], "172.20.0.240:7171");
    }

    #[test]
    fn a_device_never_reached_has_no_port_to_keep() {
        let mut b = PeerBook::default();
        assert!(!b.moved(&D, "172.20.1.20".parse().unwrap()));
        assert!(b.addrs.is_empty());
    }

    #[test]
    fn an_address_names_the_devices_known_there() {
        let b = book(&["172.20.0.251:7171"]);
        assert_eq!(b.at(&"172.20.0.251:7171".parse().unwrap()).len(), 1);
        assert!(b.at(&"172.20.0.251:7172".parse().unwrap()).is_empty());
    }
}

/// `name`, or the first of "name 2", "name 3", ... that none of `others`
/// is called, ignoring case.
pub fn unique_name(name: &str, others: &[String]) -> String {
    let taken = |n: &str| others.iter().any(|o| o.to_lowercase() == n.to_lowercase());
    if !taken(name) {
        return name.to_owned();
    }
    (2..)
        .map(|i| format!("{name} {i}"))
        .find(|n| !taken(n))
        .expect("some number is free")
}

#[cfg(test)]
mod unique_name_tests {
    #[test]
    fn a_path_with_no_address_is_nobodys_relay() {
        let host: std::net::SocketAddr = "192.0.2.1:7171".parse().unwrap();
        let direct = vec![([1u8; 32], None), ([2u8; 32], Some(host))];
        assert_eq!(
            super::relay_of(direct.clone().into_iter(), host),
            Some([2; 32])
        );
        let only_radio = vec![([1u8; 32], None)];
        assert_eq!(super::relay_of(only_radio.into_iter(), host), None);
    }

    #[test]
    fn a_name_another_device_has_gets_the_next_number() {
        let others = vec!["Carbonite".to_owned(), "carbonite 2".to_owned()];
        assert_eq!(super::unique_name("desk", &others), "desk");
        assert_eq!(super::unique_name("carbonite", &others), "carbonite 3");
        assert_eq!(super::unique_name("CARBONITE", &[]), "CARBONITE");
    }
}

/// Of direct sessions, by link key and remote address, the one at `at`.
fn relay_of(
    direct: impl Iterator<Item = ([u8; 32], Option<SocketAddr>)>,
    at: SocketAddr,
) -> Option<[u8; 32]> {
    direct
        .filter(|(_, a)| *a == Some(at))
        .map(|(x, _)| x)
        .next()
}

/// How a session runs, and who opened it, in words.
fn route(s: &Session) -> String {
    let by = if s.role() == cardinal_link::Role::Initiator {
        "you reached them"
    } else {
        "they reached you"
    };
    match (s.is_relayed(), s.remote_addr(), s.carrier()) {
        (true, _, _) => format!("relayed, {by}"),
        (false, Some(a), Some(CarrierKind::Tcp)) => format!("direct at {a} over TCP, {by}"),
        (false, None, Some(CarrierKind::Ble)) => format!("direct over Bluetooth, {by}"),
        (false, Some(a), _) => format!("direct at {a}, {by}"),
        (false, None, _) => by.to_owned(),
    }
}

/// Why a session closed, in words.
/// How long a device that closed a session with "prove first" is left
/// before it is dialled again.
/// What a round of dialling reaches for (`redial.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dial {
    /// Own devices, the contacts in use, those this device stays in touch
    /// with and the neighbours: on waking, on a network change, when the
    /// person turns to someone, and on each pass of a device that helps.
    All,
    /// Own devices and the neighbours, whatever they wait for: the slow
    /// round of a device that does not help and is in touch with nobody.
    Sparing,
}

const PROVE_FIRST_BACKOFF: Duration = Duration::from_secs(60);

/// Whether a session was closed by the other end because this device is
/// not one it serves (`host.rs`).
fn is_prove_first(r: Option<&cardinal_link::CloseReason>) -> bool {
    matches!(r, Some(cardinal_link::CloseReason::Remote(w)) if w == crate::host::PROVE_FIRST)
}

pub(crate) fn closed_why(r: &cardinal_link::CloseReason) -> String {
    use cardinal_link::CloseReason as R;
    match r {
        R::Local(w) => format!("closed here ({w})"),
        R::Remote(w) => format!("closed by them ({w})"),
        R::Idle => "nothing heard from them for too long".into(),
        R::Timeout => "not set up in time".into(),
        R::Protocol(w) => format!("broke the protocol ({w})"),
        R::Carrier => "the network failed".into(),
        R::Identity => "their device's proof no longer counts".into(),
        R::Replaced => "replaced by a newer session".into(),
        R::EndpointClosed => "this service stopped".into(),
        #[allow(unreachable_patterns)]
        _ => format!("{r:?}"),
    }
}
