//! The session core: a synchronous state machine for one session. It
//! decrypts and processes packets, builds outgoing packets, and keeps
//! streams, flow control, acknowledgements, retransmission, rekeys, device
//! proofs, and paths. The [`Session`](crate::Session) driver and the
//! carriers move bytes in and out; nothing here performs I/O.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cardinal_crypto::{kem::KemSecretKey, random_bytes, HybridPublicKey, KemPublicKey};
use tokio::sync::{mpsc, Notify};
use zeroize::Zeroizing;

use crate::carrier::Path;
use crate::cc::{Acked, Class, Controller};
use crate::directory::{ExpectedPeer, LocalIdentity, PeerDirectory, PeerIdentity};
use crate::frame::{
    decode_frames, encode_stream_frame, encode_stream_frame_parts, stream_frame_overhead, AckRange,
    DeviceClaim, Frame, Priority, Service, StreamFrame,
};
use crate::handshake::{self, Keys};
use crate::keys::{DirKey, RangeSet, ReplayWindow};
use crate::packet::{self, DATA_HEADER_LEN, DATA_MAX_LEN, DATA_MIN_LEN, MAX_PLAINTEXT, TAG_LEN};
use crate::LinkError;

/// Initial per-stream window (`link.md#streams`).
pub const STREAM_WINDOW: u64 = 256 * 1024;
/// Initial per-session window.
pub const SESSION_WINDOW: u64 = 1024 * 1024;
/// The most a session's receive window grows to. Windows start at the
/// initial sizes and double, as data is read, whenever the last raise was
/// less than two round trips ago: so a window grows to about twice what the
/// path carries in a round trip, and no further. 16 MiB covers 100 kbit/s
/// at a 20-minute round trip, or 1 Gbit/s at 130 ms.
pub const MAX_SESSION_WINDOW: u64 = 16 * 1024 * 1024;
/// What the sessions of this process may grow their windows by, together,
/// beyond the initial 1 MiB each: what unread data could take if no reader
/// kept up. A phone holding forty sessions has 40 MiB in initial windows
/// already; growth adds at most this much more, enough for two sessions on
/// the longest paths, or many on ordinary ones, which need little.
pub const WINDOW_BUDGET: u64 = 32 * 1024 * 1024;

/// Window growth granted so far, over every session of this process.
static WINDOW_GROWN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Takes up to `want` bytes of window growth from the process's budget.
fn reserve_window(want: u64) -> u64 {
    reserve_from(&WINDOW_GROWN, WINDOW_BUDGET, want)
}

/// Takes up to `want` from what `grown` may still grow by under `budget`.
fn reserve_from(grown: &std::sync::atomic::AtomicU64, budget: u64, want: u64) -> u64 {
    use std::sync::atomic::Ordering;
    let mut cur = grown.load(Ordering::Relaxed);
    loop {
        let got = want.min(budget.saturating_sub(cur));
        if got == 0 {
            return 0;
        }
        match grown.compare_exchange_weak(cur, cur + got, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return got,
            Err(now) => cur = now,
        }
    }
}

/// Gives window growth back to the process's budget.
fn release_window(n: u64) {
    WINDOW_GROWN.fetch_sub(n, std::sync::atomic::Ordering::AcqRel);
}
/// A reader waiting for more than this is woken once this much is ready.
const WAKE_LOWAT: usize = 32 * 1024;
/// Bytes an application may buffer in one stream before writes wait.
const SEND_BUFFER: usize = 1024 * 1024;
/// How long the previous key phase is accepted after a switch.
const PREV_KEY_LIFETIME: Duration = Duration::from_secs(5);
/// Longest an acknowledgement is delayed.
const MAX_ACK_DELAY: Duration = Duration::from_millis(10);
/// Ranges kept for acknowledgements.
const MAX_ACK_RANGES: usize = 32;
/// The most streams of the peer's own that may be open at once: with one
/// more, the session closes. A stream refused instead would still have to be
/// kept until the peer ends it, and a peer that ends none would be kept
/// without end.
const MAX_INCOMING_STREAMS: usize = 4096;
/// The most streams of this side's own it has open at once. Well under what
/// the peer closes the session at, since it may still count streams whose
/// end this side knows of and it does not yet.
pub(crate) const MAX_LOCAL_STREAMS: usize = 1024;
/// Timeouts in a row that mean the path has stopped working.
const PERSISTENT_PTOS: u32 = 3;
/// How often a session asks again while nothing it sent has been answered.
const ASK_AGAIN: Duration = Duration::from_secs(1);
/// Queued outgoing datagrams per priority class before the oldest drop.
const MAX_DATAGRAM_QUEUE: usize = 1024;
/// Queued incoming datagrams per channel before new ones drop.
pub(crate) const CHANNEL_QUEUE: usize = 1024;
/// Paths a session keeps to its peer, the one traffic goes on included
/// (`link.md#paths-and-roaming` names three kinds: LAN, internet, relay).
const MAX_PATHS: usize = 4;
/// How often each validated path is checked again, while there are several
/// and the session is in use: the round trips compared are this fresh.
const PATH_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// A path challenge unanswered this long is sent again, three times in all.
const CHALLENGE_RETRY: Duration = Duration::from_secs(1);
/// Challenges sent before a path is given up.
const CHALLENGE_TRIES: u32 = 3;
/// Probe timeouts in a row after which the current path is checked at
/// once, when there are others to move to.
const PATH_SUSPECT_PTOS: u32 = 2;
/// How long a session whose direct path stopped working stays on a relay
/// before it goes to a direct path again: one that comes and goes is left
/// alone until it has held for this long beside the relay.
const RELAY_HOLD: Duration = Duration::from_secs(30);

/// Which side of the handshake this device was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Sent the initiation.
    Initiator,
    /// Answered it.
    Responder,
}

/// Timing parameters of a session.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    /// The initiator rekeys after this much time with activity
    /// (`link.md`: two minutes).
    pub rekey_interval: Duration,
    /// ... or after this many packets (`link.md`: 2^40).
    pub rekey_packets: u64,
    /// A session is closed after this long without traffic (`link.md`:
    /// three minutes).
    pub idle_timeout: Duration,
    /// If set, a ping is sent after this long without sending, to hold NAT
    /// mappings open (`link.md`: 25 seconds for reachability sessions).
    pub keepalive: Option<Duration>,
    /// With `keepalive` set, how long something that wants an answer may go
    /// with nothing heard back. A path that has stopped working says
    /// nothing, as when a device changes networks.
    pub answer_timeout: Duration,
    /// How long the handshake, proofs, and first rekey may take.
    pub establish_timeout: Duration,
    /// The software and its version, said in a `close` frame for a
    /// protocol violation (`; cardinal2 0.2.0`), so a peer that sent what
    /// this one cannot read can say which release it speaks to.
    pub software: Option<String>,
    /// Send each packet that carries real-time traffic on the two
    /// validated paths with the lowest round trips, when there are two
    /// (`link.md#paths-and-roaming`: it MAY be duplicated).
    pub duplicate_real_time: bool,
}

impl Default for SessionConfig {
    fn default() -> SessionConfig {
        SessionConfig {
            rekey_interval: Duration::from_secs(120),
            rekey_packets: 1 << 40,
            idle_timeout: Duration::from_secs(180),
            keepalive: None,
            answer_timeout: Duration::from_secs(10),
            establish_timeout: Duration::from_secs(15),
            software: None,
            duplicate_real_time: true,
        }
    }
}

/// How the session was admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The peer's static key is known to the directory.
    Known,
    /// The handshake used a secret (invitation, pairing, token); the value
    /// is the secret's id at the endpoint that issued it, or 0 on the
    /// initiator's side.
    Secret {
        /// Secret id.
        id: u64,
        /// Who may complete it.
        expected: ExpectedPeer,
    },
    /// A restore session without a secret (`hosts.md#restore`).
    Restore,
}

/// Session counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionStats {
    /// Data packets sent.
    pub packets_sent: u64,
    /// Data packets received and authenticated.
    pub packets_received: u64,
    /// Bytes of data packets sent.
    pub bytes_sent: u64,
    /// Bytes of data packets received.
    pub bytes_received: u64,
    /// Packets dropped: failed authentication, replays, malformed.
    pub packets_dropped: u64,
    /// Completed rekeys, including the mandatory first one.
    pub rekeys: u64,
    /// Packets declared lost (unreliable carriers only).
    pub packets_lost: u64,
    /// Packets of real-time traffic also sent on a second path.
    pub packets_duplicated: u64,
    /// The current key phase (0 or 1).
    pub key_phase: u8,
    /// Smoothed round-trip time, unreliable carriers only.
    pub srtt: Option<Duration>,
    /// The congestion window in bytes, unreliable carriers only.
    pub window: Option<u64>,
    /// The session's receive window: its flow-control limit on what the
    /// peer may have sent and this side not yet read.
    pub recv_window: u64,
}

/// Why a session closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// Closed by this device, with a reason.
    Local(String),
    /// Closed by the peer, with its reason.
    Remote(String),
    /// Nothing heard for the idle timeout, or for the answer timeout with
    /// an answer due.
    Idle,
    /// The session was not established in time.
    Timeout,
    /// The peer violated the protocol.
    Protocol(String),
    /// The carrier failed.
    Carrier,
    /// The peer's device proof was not acceptable, or its key is no
    /// longer effective.
    Identity,
    /// Replaced by a newer session with the same peer.
    Replaced,
    /// The endpoint shut down.
    EndpointClosed,
}

impl CloseReason {
    /// Whether a newer session with the same peer took this one's place,
    /// whichever end closed it for that.
    pub fn is_replaced(&self) -> bool {
        match self {
            CloseReason::Replaced => true,
            CloseReason::Remote(why) => *why == CloseReason::Replaced.to_string(),
            _ => false,
        }
    }
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CloseReason::Local(r) => write!(f, "closed locally: {r}"),
            CloseReason::Remote(r) => write!(f, "closed by peer: {r}"),
            CloseReason::Idle => f.write_str("idle"),
            CloseReason::Timeout => f.write_str("not established in time"),
            CloseReason::Protocol(r) => write!(f, "protocol violation: {r}"),
            CloseReason::Carrier => f.write_str("carrier failed"),
            CloseReason::Identity => f.write_str("device proof rejected"),
            CloseReason::Replaced => f.write_str("replaced by a newer session"),
            CloseReason::EndpointClosed => f.write_str("endpoint closed"),
        }
    }
}

/// Things the owner of a session must act on, drained after each call.
#[derive(Debug)]
pub(crate) enum ConnEvent {
    /// The responder saw its first authenticated data packet: the
    /// initiator has its answer, and a use of the secret it came with
    /// counts.
    Confirmed,
    /// Both proofs verified and the first rekey completed.
    Established,
    /// The session closed.
    Closed(CloseReason),
    /// The peer reset a stream this side opened saying it does not know
    /// the stream's service (reason 1) or its message (reason 2)
    /// (`link.md#streams`, D158).
    NotKnown { service: Service, reason: u64 },
}

/// Wakeups shared between the core and its handles.
#[derive(Default)]
pub(crate) struct Signals {
    /// Something to send, or timers changed (single waiter: the driver).
    pub driver: Notify,
    /// Established, closed, or a new incoming stream (many waiters).
    pub state: Notify,
}

enum RekeyState {
    Idle,
    /// Initiator: sent `rekey`, waiting for the reply.
    Sent {
        kem: Box<KemSecretKey>,
        pk: Vec<u8>,
    },
    /// Responder: replied, waiting for the first packet in the new phase.
    Replied {
        pk_hash: [u8; 32],
        ct: Vec<u8>,
    },
}

/// A frame that may need resending if its packet is lost.
#[derive(Clone, Debug)]
enum Retx {
    Stream {
        id: u64,
        off: u64,
        len: u64,
        fin: bool,
    },
    Window(u64),
    Control(Frame),
}

struct SentPacket {
    time: Instant,
    frames: Vec<Retx>,
    bytes: u64,
    /// Carrying only background traffic.
    background: bool,
}

/// A `reset`'s field 2, the reason (`link.md#streams`, D158). A reason
/// not known is read as [`NONE`](reset::NONE).
pub mod reset {
    /// No reason given: refused, or ended by its sender.
    pub const NONE: u64 = 0;
    /// The stream named a service the device does not know.
    pub const SERVICE_NOT_KNOWN: u64 = 1;
    /// An op or kind the device does not know, on a service whose messages
    /// have no error reply of their own.
    pub const MESSAGE_NOT_KNOWN: u64 = 2;
    /// Malformed.
    pub const MALFORMED: u64 = 3;
}

#[derive(Default)]
struct StreamState {
    service: Option<Service>,
    priority: Option<Priority>,
    local: bool,
    // Send side.
    send_buf: VecDeque<u8>,
    send_base: u64,
    send_next: u64,
    send_max: u64,
    fin_requested: bool,
    fin_sent: bool,
    fin_acked: bool,
    retx_fin: bool,
    acked: RangeSet,
    retx: RangeSet,
    write_waker: Option<Waker>,
    // Receive side.
    recv_ready: VecDeque<Bytes>,
    recv_read: u64,
    recv_contig: u64,
    recv_highest: u64,
    recv_ooo: BTreeMap<u64, Bytes>,
    recv_max: u64,
    /// When the receive window was last raised, and to how much past what
    /// had been read (0: the initial window).
    recv_raised: Option<Instant>,
    recv_window: u64,
    recv_fin: Option<u64>,
    read_waker: Option<Waker>,
    /// Bytes the reader asked for when it last had to wait.
    read_want: usize,
    // Lifecycle.
    reset_remote: Option<u64>,
    reset_local: bool,
    handle_dropped: bool,
    announced: bool,
}

impl StreamState {
    fn send_end(&self) -> u64 {
        self.send_base + self.send_buf.len() as u64
    }

    fn priority(&self) -> Priority {
        self.priority.unwrap_or(Priority::Interactive)
    }

    fn send_done(&self, reliable: bool) -> bool {
        self.reset_local
            || self.reset_remote.is_some()
            || (self.fin_sent && (reliable || self.fin_acked) && self.send_buf.is_empty())
    }

    fn recv_done(&self) -> bool {
        // A stream reset only locally is kept until the peer's fin or
        // reset says how much it sent: data the peer sent before it
        // learned of the reset counts against the session window, as
        // consumed when it arrives, and what never arrives once the final
        // size is known (else the peer's credit leaks away and the
        // session stalls).
        self.reset_remote.is_some() || self.recv_fin.is_some_and(|f| self.recv_read >= f)
    }

    /// Everything received so far is discarded; returns how many bytes
    /// that consumes.
    fn discard_received(&mut self) -> u64 {
        let n = self.recv_highest.saturating_sub(self.recv_read);
        self.recv_read = self.recv_highest;
        self.recv_ready.clear();
        self.recv_ooo.clear();
        n
    }
}

/// A path challenge waiting for its response.
struct Challenge {
    data: [u8; 8],
    /// When it was last sent; `None` while it waits to go (again).
    sent_at: Option<Instant>,
    /// When it was first sent: the round trip is measured from here, so a
    /// path that lost a challenge does not look faster than it is.
    first_sent: Option<Instant>,
    tries: u32,
}

impl Challenge {
    fn new() -> Challenge {
        Challenge {
            data: random_bytes::<8>(),
            sent_at: None,
            first_sent: None,
            tries: 0,
        }
    }
}

/// A path to the peer (`link.md#paths-and-roaming`): the one traffic goes
/// on, one being validated, or a validated one kept beside it.
struct PathState {
    path: Path,
    /// Answered a path challenge, and has not since stopped answering.
    validated: bool,
    /// The peer sent more than probes on it before it was validated: it
    /// has moved there, and the session goes with it once it validates.
    peer_moved: bool,
    /// The smoothed round trip of the challenges answered on it. Every path
    /// is measured the same way, so the round trips compare.
    srtt: Option<Duration>,
    challenge: Option<Challenge>,
    /// When it last answered (or was added).
    checked_at: Instant,
}

/// Parameters for a new session core.
pub(crate) struct ConnParams {
    pub role: Role,
    pub local_index: u32,
    pub remote_index: u32,
    pub keys: Keys,
    pub peer_static: [u8; 32],
    pub peer_link_key: Option<HybridPublicKey>,
    /// Whether the handshake encapsulated to the ML-KEM half of
    /// `peer_link_key` (D191).
    pub encapsulated: bool,
    pub local_identity: Option<LocalIdentity>,
    pub directory: Arc<dyn PeerDirectory>,
    pub admission: Admission,
    pub path: Path,
    pub initiation_counter: u64,
    pub config: SessionConfig,
    pub signals: Arc<Signals>,
}

pub(crate) struct Conn {
    pub role: Role,
    #[allow(dead_code)]
    pub local_index: u32,
    remote_index: u32,
    pub peer_static: [u8; 32],
    pub peer_link_key: Option<HybridPublicKey>,
    encapsulated: bool,
    pub handshake_hash: [u8; 32],
    /// [`handshake::restore_binding`] of the mandatory rekey, once made.
    restore_binding: Option<[u8; 32]>,
    pub admission: Admission,
    pub initiation_counter: u64,
    ck: Zeroizing<[u8; 32]>,
    config: SessionConfig,
    directory: Arc<dyn PeerDirectory>,
    pub signals: Arc<Signals>,
    events: Vec<ConnEvent>,

    // Keys.
    send_key: DirKey,
    recv_cur: DirKey,
    recv_prev: Option<(DirKey, Instant)>,
    recv_next: Option<DirKey>,
    send_next_key: Option<DirKey>,
    send_counter: u64,
    replay: ReplayWindow,
    rekey: RekeyState,
    last_rekey: Instant,
    activity_since_rekey: bool,
    packets_since_rekey: u64,

    // Identity.
    local_identity: Option<LocalIdentity>,
    own_claim_sent: bool,
    peer_proof_done: bool,
    pub peer_identity: Option<PeerIdentity>,
    /// The peer's claim names a key its identity's log, as this device
    /// holds it, removed (D287): the session is for sending it the
    /// removal, and nothing else.
    pub peer_removed: bool,
    confirmed: bool,
    initial_rekey_done: bool,
    pub established: bool,
    pub established_at: Option<Instant>,
    /// The endpoint kept this session after comparing it with any other
    /// session with the same peer (set after `established`).
    pub admitted: bool,
    created: Instant,

    // Reliability.
    reliable: bool,
    control: VecDeque<Frame>,
    pending_window: HashSet<u64>,
    /// Readers to wake once the carrier's batch of packets is processed.
    deferred_wakes: Vec<Waker>,
    sent: BTreeMap<u64, SentPacket>,
    largest_acked: Option<u64>,
    srtt: Option<Duration>,
    rttvar: Duration,
    pto_count: u32,
    cc: Controller,
    recv_ranges: RangeSet,
    largest_recv_time: Option<Instant>,
    unacked_eliciting: u32,
    ack_due: Option<Instant>,

    // Streams.
    streams: BTreeMap<u64, StreamState>,
    next_local_stream: u64,
    highest_peer_stream: u64,
    /// Peer stream ids below the highest seen whose first frame has not
    /// arrived yet: streams are opened in id order but their frames can
    /// arrive in any order (a later stream may write first).
    peer_unopened: BTreeSet<u64>,
    incoming: VecDeque<u64>,
    rr_cursor: [u64; 3],
    session_send_max: u64,
    session_sent: u64,
    session_recv_max: u64,
    session_recv_total: u64,
    session_consumed: u64,
    /// The session's receive window, and when it was last raised.
    session_window: u64,
    session_raised: Option<Instant>,
    /// The window a stream's receive side is raised to: grown, like the
    /// session's, when one stream needs more, and at most the session's.
    stream_window: u64,

    // Datagrams.
    channels: HashMap<[u8; 16], (Priority, mpsc::Sender<Bytes>)>,
    dgram_out: [VecDeque<([u8; 16], Bytes)>; 3],

    // Paths.
    pub path: Path,
    /// Every path the session has to the peer, the current one included.
    paths: Vec<PathState>,
    /// Until when the session stays on the relay it fell back to
    /// ([`RELAY_HOLD`]).
    relay_until: Option<Instant>,
    path_responses: Vec<(Path, [u8; 8])>,
    /// A copy of the last packet of real-time traffic, for the second path.
    duplicate: Option<(Path, Bytes)>,
    pub observed_by_peer: Option<std::net::SocketAddr>,

    // Lifecycle.
    pub close: Option<CloseReason>,
    close_frame: Option<String>,
    last_recv: Instant,
    last_send: Instant,
    /// When something more than acks and path checks was last sent or
    /// received: the paths are checked again only while the session is in
    /// use.
    last_activity: Instant,
    /// When the peer's last two pings came, the latest first.
    pinged: [Option<Instant>; 2],
    /// Since when something sent has wanted an answer, with none come.
    unanswered: Option<Instant>,
    /// The number of the first packet sent since then: an ack of it or a
    /// later one answers, even of a packet already taken for lost.
    unanswered_from: u64,
    /// When to ask again if there is still nothing.
    ask_again: Instant,
    pub stats: SessionStats,
    scratch: Vec<u8>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        // What the window grew by goes back to the process's budget.
        release_window(self.session_window - SESSION_WINDOW);
    }
}

impl Conn {
    pub fn new(p: ConnParams, now: Instant) -> Conn {
        let (send, recv) = match p.role {
            Role::Initiator => (
                &p.keys.initiator_to_responder,
                &p.keys.responder_to_initiator,
            ),
            Role::Responder => (
                &p.keys.responder_to_initiator,
                &p.keys.initiator_to_responder,
            ),
        };
        let reliable = p.path.is_reliable();
        let mut c = Conn {
            role: p.role,
            local_index: p.local_index,
            remote_index: p.remote_index,
            peer_static: p.peer_static,
            peer_link_key: p.peer_link_key,
            encapsulated: p.encapsulated,
            handshake_hash: p.keys.h,
            restore_binding: None,
            admission: p.admission,
            initiation_counter: p.initiation_counter,
            ck: p.keys.ck.clone(),
            config: p.config,
            directory: p.directory,
            signals: p.signals,
            events: Vec::new(),
            send_key: DirKey::new(send, 0),
            recv_cur: DirKey::new(recv, 0),
            recv_prev: None,
            recv_next: None,
            send_next_key: None,
            send_counter: 0,
            replay: ReplayWindow::new(),
            rekey: RekeyState::Idle,
            last_rekey: now,
            activity_since_rekey: false,
            packets_since_rekey: 0,
            local_identity: p.local_identity,
            own_claim_sent: false,
            peer_proof_done: false,
            peer_identity: None,
            peer_removed: false,
            confirmed: p.role == Role::Initiator,
            initial_rekey_done: false,
            established: false,
            established_at: None,
            admitted: false,
            created: now,
            reliable,
            control: VecDeque::new(),
            pending_window: HashSet::new(),
            deferred_wakes: Vec::new(),
            sent: BTreeMap::new(),
            largest_acked: None,
            srtt: None,
            rttvar: Duration::from_millis(50),
            pto_count: 0,
            cc: Controller::new(now),
            recv_ranges: RangeSet::new(),
            largest_recv_time: None,
            unacked_eliciting: 0,
            ack_due: None,
            streams: BTreeMap::new(),
            next_local_stream: if p.role == Role::Initiator { 1 } else { 2 },
            highest_peer_stream: 0,
            peer_unopened: BTreeSet::new(),
            incoming: VecDeque::new(),
            rr_cursor: [0; 3],
            session_send_max: SESSION_WINDOW,
            session_sent: 0,
            session_recv_max: SESSION_WINDOW,
            session_recv_total: 0,
            session_consumed: 0,
            session_window: SESSION_WINDOW,
            session_raised: None,
            stream_window: STREAM_WINDOW,
            channels: HashMap::new(),
            dgram_out: Default::default(),
            paths: vec![PathState {
                path: p.path.clone(),
                validated: true,
                peer_moved: false,
                srtt: None,
                challenge: None,
                checked_at: now,
            }],
            relay_until: None,
            path: p.path,
            path_responses: Vec::new(),
            duplicate: None,
            observed_by_peer: None,
            close: None,
            close_frame: None,
            last_recv: now,
            last_activity: now,
            pinged: [None, None],
            last_send: now,
            unanswered: None,
            unanswered_from: 0,
            ask_again: now,
            stats: SessionStats::default(),
            scratch: Vec::with_capacity(packet::MAX_DATAGRAM),
        };
        if c.role == Role::Initiator {
            // Device proof first, then the mandatory post-quantum rekey.
            let proof = c.own_claim();
            c.control.push_back(proof);
            c.start_rekey(now);
        }
        c
    }

    fn own_claim(&self) -> Frame {
        Frame::DeviceClaim(self.local_identity.as_ref().map(|id| DeviceClaim {
            identity: id.identity,
            key: id.signing_key,
        }))
    }

    /// The ML-KEM half of the peer's link key this session's handshake
    /// encapsulated to, if it encapsulated to one (D191).
    fn peer_kem(&self) -> Option<&KemPublicKey> {
        self.peer_link_key
            .as_ref()
            .filter(|_| self.encapsulated)
            .map(|k| k.kem())
    }

    fn start_rekey(&mut self, now: Instant) {
        let kem = KemSecretKey::generate();
        let pk = kem.public_key().as_bytes().to_vec();
        self.control.push_back(Frame::Rekey(pk.clone()));
        self.rekey = RekeyState::Sent {
            kem: Box::new(kem),
            pk,
        };
        self.last_rekey = now;
        self.activity_since_rekey = false;
    }

    pub fn drain_events(&mut self) -> Vec<ConnEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn is_closed(&self) -> bool {
        self.close.is_some()
    }

    /// Whether everything that must go out before the session ends (the
    /// close frame) has gone.
    pub fn is_drained(&self) -> bool {
        self.close.is_some() && self.close_frame.is_none()
    }

    #[cfg(test)]
    pub fn key_phase(&self) -> u8 {
        self.send_key.phase
    }

    pub fn stats(&self) -> SessionStats {
        let mut s = self.stats;
        s.key_phase = self.send_key.phase;
        s.srtt = self.srtt;
        s.window = (!self.reliable).then(|| self.cc.window());
        s.recv_window = self.session_window;
        s
    }

    fn wake_all(&mut self) {
        for s in self.streams.values_mut() {
            if let Some(w) = s.read_waker.take() {
                w.wake();
            }
            if let Some(w) = s.write_waker.take() {
                w.wake();
            }
        }
        self.signals.state.notify_waiters();
        self.signals.driver.notify_one();
    }

    /// Closes the session, sending a `close` frame.
    pub fn close_local(&mut self, reason: CloseReason) {
        if self.close.is_some() {
            return;
        }
        let text = match (&reason, &self.config.software) {
            (CloseReason::Local(r), _) => r.clone(),
            (CloseReason::Protocol(_), Some(sw)) => format!("{reason}; {sw}"),
            (other, _) => other.to_string(),
        };
        // Before confirmation the responder may not send at all.
        if self.confirmed {
            self.close_frame = Some(text);
        }
        self.close = Some(reason.clone());
        self.channels.clear();
        self.events.push(ConnEvent::Closed(reason));
        self.wake_all();
    }

    fn close_silently(&mut self, reason: CloseReason) {
        if self.close.is_some() {
            return;
        }
        self.close = Some(reason.clone());
        self.channels.clear();
        self.events.push(ConnEvent::Closed(reason));
        self.wake_all();
    }

    /// Ends the session without telling the peer.
    pub fn abandon(&mut self) {
        self.close_silently(CloseReason::Local("abandoned".into()));
    }

    fn maybe_establish(&mut self, now: Instant) {
        if self.established
            || self.close.is_some()
            || !self.peer_proof_done
            || !self.own_claim_sent
            || !self.initial_rekey_done
        {
            return;
        }
        self.established = true;
        self.established_at = Some(now);
        if let Some(addr) = self.path.remote_addr() {
            self.control.push_back(Frame::ObservedAddress(addr));
        }
        self.events.push(ConnEvent::Established);
        self.signals.state.notify_waiters();
        self.signals.driver.notify_one();
    }

    // ------------------------------------------------------------------
    // Receiving.

    /// Processes a data packet. Returns whether it authenticated.
    pub fn recv_packet(&mut self, pkt: &mut [u8], path: &Path, now: Instant) -> bool {
        if self.close.is_some() {
            return false;
        }
        if pkt.len() < DATA_MIN_LEN
            || pkt.len() > DATA_MAX_LEN
            || pkt[0] != packet::TYPE_DATA
            || pkt[1] > 1
            || pkt[2..4] != [0, 0]
        {
            self.stats.packets_dropped += 1;
            return false;
        }
        let counter = packet::read_u64(pkt, 8);
        if !self.replay.check(counter) {
            self.stats.packets_dropped += 1;
            return false;
        }
        let phase = pkt[1];
        let mut opened = None;
        let mut via_next = false;
        if phase == self.recv_cur.phase {
            opened = self.recv_cur.open(counter, pkt);
        }
        if opened.is_none() {
            if let Some(next) = &self.recv_next {
                if next.phase == phase {
                    opened = next.open(counter, pkt);
                    via_next = opened.is_some();
                }
            }
        }
        if opened.is_none() {
            if let Some((prev, exp)) = &self.recv_prev {
                if prev.phase == phase && now < *exp {
                    opened = prev.open(counter, pkt);
                }
            }
        }
        let Some(range) = opened else {
            self.stats.packets_dropped += 1;
            return false;
        };
        self.replay.update(counter);
        self.stats.packets_received += 1;
        self.stats.bytes_received += pkt.len() as u64;
        self.last_recv = now;
        // Over a carrier with acknowledgements, only an ack of a packet sent
        // since the asking answers it (`on_ack`): a packet the peer sent
        // before then, still on its way, says nothing of whether it is there
        // now. A reliable carrier has none, and any packet does.
        if self.reliable {
            self.unanswered = None;
        }
        self.activity_since_rekey = true;

        if via_next {
            // Responder: the initiator has switched; switch too.
            let next = self.recv_next.take().expect("next key");
            let old = std::mem::replace(&mut self.recv_cur, next);
            self.recv_prev = Some((old, now + PREV_KEY_LIFETIME));
            if let Some(sk) = self.send_next_key.take() {
                self.send_key = sk;
            }
            self.rekey = RekeyState::Idle;
            self.stats.rekeys += 1;
            self.last_rekey = now;
            self.packets_since_rekey = 0;
            self.initial_rekey_done = true;
        }

        if !self.confirmed {
            // The first authenticated data packet shows the initiator has
            // the response: answer with our own device proof.
            self.confirmed = true;
            self.events.push(ConnEvent::Confirmed);
            let proof = self.own_claim();
            self.control.push_front(proof);
        }

        let frames = match decode_frames(&pkt[range]) {
            Ok(f) => f,
            Err(e) => {
                self.close_local(CloseReason::Protocol(e.to_string()));
                return true;
            }
        };
        // A packet of nothing but path challenges and responses only checks
        // a path: it does not move the session. Nor, with acks, is it use
        // that calls for checking the paths again.
        let probing = frames.iter().all(|f| {
            matches!(
                f,
                Frame::PathChallenge(_) | Frame::PathResponse(_) | Frame::Padding(_)
            )
        });
        if frames.iter().any(|f| {
            !matches!(
                f,
                Frame::PathChallenge(_)
                    | Frame::PathResponse(_)
                    | Frame::Padding(_)
                    | Frame::Ack { .. }
            )
        }) {
            self.last_activity = now;
        }
        self.maybe_establish(now);
        // Both claims are checked once this side's is sent and the peer's has
        // held: the peer may then send anything, though the first rekey, which
        // this side waits for before it sends more, is not done yet.
        let claims_done = self.peer_proof_done && self.own_claim_sent;
        if !claims_done && frames.iter().any(|f| !f.allowed_before_proofs()) {
            // Data that overtook a device proof on an unreliable carrier.
            // Not acknowledged, so it will be resent.
            if self.reliable {
                self.close_local(CloseReason::Protocol("frame before device proof".into()));
            }
            self.maybe_establish(now);
            return true;
        }

        let eliciting = frames.iter().any(Frame::is_ack_eliciting);
        let mut urgent = false;
        for f in frames {
            if matches!(
                f,
                Frame::Rekey(_)
                    | Frame::RekeyReply(_)
                    | Frame::DeviceClaim(_)
                    | Frame::PathChallenge(_)
                    | Frame::Ping
            ) {
                urgent = true;
            }
            self.on_frame(f, path, now);
            if self.close.is_some() {
                return true;
            }
        }

        // Acknowledgement state.
        self.recv_ranges.insert(counter, counter + 1);
        while self.recv_ranges.len() > MAX_ACK_RANGES {
            self.recv_ranges.pop_lowest();
        }
        if self.recv_ranges.iter_desc().next().map(|(_, e)| e - 1) == Some(counter) {
            self.largest_recv_time = Some(now);
        }
        if eliciting {
            self.unacked_eliciting += 1;
            let every = if self.reliable { 32 } else { 2 };
            if urgent || self.unacked_eliciting >= every {
                self.ack_due = Some(now);
            } else if self.ack_due.is_none() {
                self.ack_due = Some(now + MAX_ACK_DELAY);
            }
        }

        // A packet from a new address: validate the path before using it.
        if !path.same(&self.path) {
            self.saw_path(path, !probing, now);
        }
        self.maybe_establish(now);
        // Wake the driver only when there is something for it: an ack due
        // now, a newly armed ack timer, or queued frames.
        if self.ack_due.is_some_and(|d| d <= now)
            || (eliciting && self.unacked_eliciting == 1)
            || !self.control.is_empty()
            || !self.pending_window.is_empty()
            || !self.path_responses.is_empty()
            || self.challenge_to_send()
            || !self.sent.is_empty()
            || self.has_stream_work()
        {
            self.signals.driver.notify_one();
        }
        true
    }

    fn on_frame(&mut self, f: Frame, path: &Path, now: Instant) {
        match f {
            Frame::Ping => self.pinged = [Some(now), self.pinged[0]],
            Frame::Padding(_) | Frame::Unknown(_) => {}
            Frame::Ack {
                largest,
                delay_us,
                ranges,
            } => self.on_ack(largest, delay_us, &ranges, now),
            Frame::Stream(s) => {
                if let Err(e) = self.on_stream_frame(s) {
                    self.close_local(CloseReason::Protocol(e.into()));
                }
            }
            Frame::Reset {
                id,
                reason,
                final_size,
            } => {
                if let Err(e) = self.on_reset(id, reason, final_size) {
                    self.close_local(CloseReason::Protocol(e.into()));
                }
            }
            Frame::Window { id, max } => {
                if id == 0 {
                    self.session_send_max = self.session_send_max.max(max);
                } else if let Some(s) = self.streams.get_mut(&id) {
                    s.send_max = s.send_max.max(max);
                }
            }
            Frame::Datagram { channel, data } => {
                if let Some((_, tx)) = self.channels.get(&channel) {
                    let _ = tx.try_send(data);
                }
            }
            Frame::PathChallenge(d) => self.path_responses.push((path.clone(), d)),
            Frame::PathResponse(d) => self.on_path_response(d, path, now),
            Frame::ObservedAddress(a) => self.observed_by_peer = Some(a),
            Frame::Rekey(pk) => self.on_rekey(pk),
            Frame::RekeyReply(ct) => self.on_rekey_reply(&ct, now),
            Frame::Close(reason) => {
                self.close_silently(CloseReason::Remote(reason));
            }
            Frame::DeviceClaim(p) => self.on_device_claim(p),
        }
    }

    // ------------------------------------------------------------------
    // Paths (`link.md#paths-and-roaming`).

    fn active_path(&self) -> Option<usize> {
        self.paths.iter().position(|p| p.path.same(&self.path))
    }

    pub fn validated_paths(&self) -> usize {
        self.paths.iter().filter(|p| p.validated).count()
    }

    /// Every path the session has, to close when it ends.
    pub fn all_paths(&self) -> Vec<Path> {
        self.paths.iter().map(|p| p.path.clone()).collect()
    }

    fn challenge_to_send(&self) -> bool {
        self.paths
            .iter()
            .any(|p| p.challenge.as_ref().is_some_and(|c| c.sent_at.is_none()))
    }

    /// An authenticated packet came on `path`, which traffic does not go
    /// on. A new path is challenged; `moved` says the packet carried more
    /// than probes, so the peer has moved there.
    fn saw_path(&mut self, path: &Path, moved: bool, now: Instant) {
        if let Some(p) = self.paths.iter_mut().find(|p| p.path.same(path)) {
            if moved && !p.validated {
                p.peer_moved = true;
            }
            return;
        }
        self.add_path(path.clone(), moved, now);
    }

    /// Adds a path to be validated, making room if the session has as many
    /// as it keeps: a path not validated goes first, then the oldest.
    fn add_path(&mut self, path: Path, moved: bool, now: Instant) {
        if self.paths.len() >= MAX_PATHS {
            let active = self.active_path();
            let spare = |i: &usize| Some(*i) != active;
            let drop = (0..self.paths.len())
                .filter(spare)
                .find(|&i| !self.paths[i].validated)
                .or_else(|| (0..self.paths.len()).find(spare));
            match drop {
                Some(i) => {
                    self.paths.remove(i);
                }
                None => return,
            }
        }
        self.paths.push(PathState {
            path,
            validated: false,
            peer_moved: moved,
            srtt: None,
            challenge: Some(Challenge::new()),
            checked_at: now,
        });
        self.signals.driver.notify_one();
    }

    /// Validates another path to the peer, which this device found on its
    /// own (a relay through a host, a LAN address): it is kept beside the
    /// current path, and traffic moves to it only if it is direct and the
    /// current one a relay, or of the same kind with a lower round trip.
    /// Returns false for the current path.
    pub fn probe_path(&mut self, path: Path, now: Instant) -> bool {
        if path.same(&self.path)
            || self.close.is_some()
            || path.is_reliable() != self.path.is_reliable()
        {
            return false;
        }
        match self.paths.iter_mut().find(|p| p.path.same(&path)) {
            Some(p) => {
                if p.challenge.is_none() {
                    p.challenge = Some(Challenge::new());
                    self.signals.driver.notify_one();
                }
            }
            None => self.add_path(path, false, now),
        }
        true
    }

    fn on_path_response(&mut self, data: [u8; 8], from: &Path, now: Instant) {
        let Some(i) = self.paths.iter().position(|p| {
            p.path.same(from) && p.challenge.as_ref().is_some_and(|c| c.data == data)
        }) else {
            return;
        };
        let p = &mut self.paths[i];
        let c = p.challenge.take().expect("challenge");
        let sample = now.saturating_duration_since(c.first_sent.unwrap_or(now));
        p.srtt = Some(p.srtt.map_or(sample, |s| (s * 7 + sample) / 8));
        let peer_moved = !p.validated && p.peer_moved;
        let direct = self.path.is_relayed() && !p.path.is_relayed();
        let moved = match direct {
            true => !self.held(now),
            false => peer_moved,
        };
        let moved = moved || self.path.is_closed();
        let p = &mut self.paths[i];
        p.validated = true;
        p.peer_moved = false;
        p.checked_at = now;
        if moved {
            // The peer is there now (a laptop that left one network for
            // another), or this one needs no relay: the session moves at
            // once.
            self.switch_path(i, now);
            return;
        }
        // Measure the current path the same way before comparing.
        if let Some(a) = self.active_path() {
            let cur = &mut self.paths[a];
            if cur.srtt.is_none() {
                if cur.challenge.is_none() {
                    cur.challenge = Some(Challenge::new());
                }
                return;
            }
        }
        self.choose_path(now);
    }

    /// How good a path is, the best first: a direct one before a relay,
    /// which takes from what a host has to give (D363), and then the lowest
    /// smoothed round trip.
    fn rank(&self, i: usize) -> (bool, Duration) {
        let p = &self.paths[i];
        (p.path.is_relayed(), p.srtt.unwrap_or(Duration::MAX))
    }

    /// Whether the session stays on its relay for now, its direct path
    /// having stopped working a moment ago.
    fn held(&self, now: Instant) -> bool {
        self.path.is_relayed() && self.relay_until.is_some_and(|t| now < t)
    }

    /// Traffic goes on the best validated path ([`rank`](Self::rank)).
    fn choose_path(&mut self, now: Instant) {
        let Some(a) = self.active_path() else {
            return;
        };
        let best = (0..self.paths.len())
            .filter(|&i| self.paths[i].validated && self.paths[i].srtt.is_some())
            .filter(|&i| self.paths[i].path.is_relayed() || !self.held(now))
            .min_by_key(|&i| self.rank(i));
        if let Some(b) = best {
            if b != a && self.rank(b) < self.rank(a) {
                self.switch_path(b, now);
            }
        }
    }

    /// The best validated path other than the current one.
    fn best_other_path(&self) -> Option<usize> {
        let active = self.active_path();
        (0..self.paths.len())
            .filter(|&i| Some(i) != active)
            .filter(|&i| self.paths[i].validated && !self.paths[i].path.is_closed())
            .min_by_key(|&i| self.rank(i))
    }

    fn switch_path(&mut self, i: usize, now: Instant) {
        let p = &self.paths[i];
        if p.path.is_relayed() && !self.path.is_relayed() {
            self.relay_until = Some(now + RELAY_HOLD);
        }
        self.path = p.path.clone();
        // Nothing learned of the old path's queue holds on this one; its
        // challenges give a first round trip.
        self.cc = Controller::new(now);
        self.srtt = p.srtt;
        self.rttvar = p.srtt.map_or(Duration::from_millis(50), |s| s / 2);
        self.pto_count = 0;
        if let Some(addr) = self.path.remote_addr() {
            self.control.push_back(Frame::ObservedAddress(addr));
        }
        self.signals.driver.notify_one();
    }

    /// Whether the paths need checking again: there is more than one
    /// validated path to choose from, and the session is in use.
    fn path_check_due(&self, p: &PathState) -> Option<Instant> {
        let several = self.paths.iter().filter(|p| p.validated).count() > 1;
        (several && p.validated && p.challenge.is_none() && self.last_activity > p.checked_at)
            .then_some(p.checked_at + PATH_CHECK_INTERVAL)
    }

    /// Path timers: challenges sent again or given up, and validated paths
    /// checked again so their round trips stay current.
    fn check_paths(&mut self, now: Instant) {
        // A path whose carrier closed is gone, unless traffic is on it.
        let current = self.path.clone();
        self.paths
            .retain(|p| !p.path.is_closed() || p.path.same(&current));
        // The time on the relay is over: a direct path kept beside it takes
        // over with its next answer.
        if self.relay_until.is_some_and(|t| now >= t) {
            self.relay_until = None;
            if self.path.is_relayed() {
                for p in &mut self.paths {
                    if p.validated && !p.path.is_relayed() && p.challenge.is_none() {
                        p.challenge = Some(Challenge::new());
                    }
                }
            }
        }
        let mut failed = Vec::new();
        for i in 0..self.paths.len() {
            if let Some(due) = self.path_check_due(&self.paths[i]) {
                if now >= due {
                    self.paths[i].challenge = Some(Challenge::new());
                }
            }
            let p = &mut self.paths[i];
            if let Some(c) = &mut p.challenge {
                if c.sent_at.is_some_and(|s| now >= s + CHALLENGE_RETRY) {
                    if c.tries >= CHALLENGE_TRIES {
                        failed.push(i);
                    } else {
                        c.sent_at = None;
                    }
                }
            }
        }
        let active = self.active_path();
        let mut current_failed = false;
        for &i in failed.iter().rev() {
            if Some(i) == active {
                current_failed = true;
                let p = &mut self.paths[i];
                p.challenge = None;
                p.checked_at = now;
            } else {
                self.paths.remove(i);
            }
        }
        if current_failed {
            // The current path stopped working: traffic moves to the best
            // path left, and the dead one is given up. Alone, it stays.
            if let Some(b) = self.best_other_path() {
                let dead = self.path.clone();
                self.switch_path(b, now);
                self.paths.retain(|p| !p.path.same(&dead));
            }
        }
    }

    fn on_device_claim(&mut self, p: Option<DeviceClaim>) {
        if self.peer_proof_done {
            // A peer that left its proof out has none in this session: a
            // proof it sends later is a protocol error (D156). The same
            // empty proof again, or a proof again, is a resend.
            if p.is_some() && self.peer_identity.is_none() {
                self.close_local(CloseReason::Protocol("device proof after none".into()));
            }
            return;
        }
        let expected = match &self.admission {
            Admission::Secret { expected, .. } => Some(expected.clone()),
            Admission::Restore => Some(ExpectedPeer::default()),
            Admission::Known => None,
        };
        let ok = match p {
            // An empty proof: the peer has no identity yet. Acceptable only
            // in a session opened with a secret that did not name one.
            None => expected.as_ref().is_some_and(|e| e.identity.is_none()),
            Some(p) => {
                if self.directory.verify_device(
                    &p.identity,
                    &p.key,
                    &self.peer_static,
                    self.peer_kem(),
                ) {
                    self.peer_identity = Some(PeerIdentity {
                        identity: p.identity,
                        signing_key: p.key,
                        verified_by_log: true,
                    });
                    true
                } else if expected.is_none()
                    && self.directory.removed_device(
                        &p.identity,
                        &p.key,
                        &self.peer_static,
                        self.peer_kem(),
                    )
                {
                    // A removed device: told of its removal before the
                    // session closes (`link.md#identity-binding`, D287).
                    self.peer_identity = Some(PeerIdentity {
                        identity: p.identity,
                        signing_key: p.key,
                        verified_by_log: false,
                    });
                    self.peer_removed = true;
                    true
                } else if let Some(e) = expected {
                    let ok = !e.no_identity
                        && e.identity.is_none_or(|i| i == p.identity)
                        && e.signing_key.is_none_or(|k| k == p.key);
                    if ok {
                        self.peer_identity = Some(PeerIdentity {
                            identity: p.identity,
                            signing_key: p.key,
                            verified_by_log: false,
                        });
                    }
                    ok
                } else {
                    false
                }
            }
        };
        if ok {
            self.peer_proof_done = true;
        } else {
            self.close_local(CloseReason::Identity);
        }
    }

    /// Re-checks the peer's device proof against the directory (after the
    /// peer's log changed). Returns false if the session was closed.
    pub fn recheck_identity(&mut self) -> bool {
        let Some(pi) = self.peer_identity else {
            return true;
        };
        let ok = self.directory.verify_device(
            &pi.identity,
            &pi.signing_key,
            &self.peer_static,
            self.peer_kem(),
        );
        if ok {
            if let Some(p) = &mut self.peer_identity {
                p.verified_by_log = true;
            }
        } else if pi.verified_by_log {
            self.close_local(CloseReason::Identity);
            return false;
        }
        true
    }

    /// Takes the chaining key a rekey made; the first gives the binding a
    /// restore `prove` signs, which later rekeys do not change.
    fn set_ck(&mut self, ck: Zeroizing<[u8; 32]>) {
        self.restore_binding
            .get_or_insert_with(|| handshake::restore_binding(&ck));
        self.ck = ck;
    }

    /// What a restore `prove` signs in this session; none until the
    /// mandatory rekey has completed.
    pub fn restore_binding(&self) -> Option<[u8; 32]> {
        self.restore_binding.filter(|_| self.initial_rekey_done)
    }

    fn on_rekey(&mut self, pk: Vec<u8>) {
        if self.role != Role::Responder {
            self.close_local(CloseReason::Protocol("rekey from responder".into()));
            return;
        }
        let pk_hash = cardinal_crypto::hash(&pk);
        match &self.rekey {
            RekeyState::Replied { pk_hash: h, ct } if *h == pk_hash => {
                // A retransmitted rekey: resend the same reply.
                let ct = ct.clone();
                self.control.push_back(Frame::RekeyReply(ct));
                return;
            }
            RekeyState::Replied { .. } => return,
            _ => {}
        }
        let Ok(kem) = KemPublicKey::from_bytes(&pk) else {
            self.close_local(CloseReason::Protocol("rekey key".into()));
            return;
        };
        let (ct, ss) = kem.encapsulate();
        let (i2r, r2i, ck) = handshake::rekey(&self.ck, &ss);
        self.set_ck(ck);
        self.recv_next = Some(DirKey::new(&i2r, self.recv_cur.phase ^ 1));
        self.send_next_key = Some(DirKey::new(&r2i, self.send_key.phase ^ 1));
        self.rekey = RekeyState::Replied {
            pk_hash,
            ct: ct.to_vec(),
        };
        self.control.push_back(Frame::RekeyReply(ct.to_vec()));
    }

    fn on_rekey_reply(&mut self, ct: &[u8], now: Instant) {
        let RekeyState::Sent { kem, .. } = &self.rekey else {
            return; // A duplicate.
        };
        let Ok(ss) = kem.decapsulate(ct) else {
            self.close_local(CloseReason::Protocol("rekey reply".into()));
            return;
        };
        let (i2r, r2i, ck) = handshake::rekey(&self.ck, &ss);
        self.set_ck(ck);
        let phase = self.send_key.phase ^ 1;
        self.send_key = DirKey::new(&i2r, phase);
        let old = std::mem::replace(&mut self.recv_cur, DirKey::new(&r2i, phase));
        // The responder switches as soon as it sees our next packet; its
        // packets in the old phase are accepted for five seconds.
        self.recv_prev = Some((old, now + PREV_KEY_LIFETIME));
        self.rekey = RekeyState::Idle;
        self.stats.rekeys += 1;
        self.last_rekey = now;
        self.packets_since_rekey = 0;
        self.initial_rekey_done = true;
        // Answer at once in the new phase so the responder switches.
        self.ack_due = Some(now);
    }

    fn on_ack(&mut self, largest: u64, delay_us: u64, ranges: &[AckRange], now: Instant) {
        if self.reliable {
            return;
        }
        // The peer acked something sent since the asking: it is there. A
        // packet given up for lost while the round trip grew still counts
        // when its ack comes, so the number decides, not what is in `sent`.
        if self.unanswered.is_some() && largest >= self.unanswered_from {
            self.unanswered = None;
        }
        if self.sent.is_empty() {
            return;
        }
        // Expand ranges.
        let mut acked: Vec<(u64, u64)> = Vec::new(); // inclusive
        let mut prev_low = largest.saturating_add(1);
        for r in ranges {
            if r.length == 0 {
                break;
            }
            let Some(top) = prev_low.checked_sub(r.gap + 1) else {
                break;
            };
            let Some(low) = (top + 1).checked_sub(r.length) else {
                break;
            };
            acked.push((low, top));
            prev_low = low;
        }
        let mut newly = Vec::new();
        for &(lo, hi) in &acked {
            let keys: Vec<u64> = self.sent.range(lo..=hi).map(|(k, _)| *k).collect();
            for k in keys {
                if let Some(p) = self.sent.remove(&k) {
                    newly.push((k, p));
                }
            }
        }
        if newly.is_empty() {
            return;
        }
        if self.largest_acked.is_none_or(|l| largest > l) {
            self.largest_acked = Some(largest);
        }
        let mut acked = Acked::default();
        for (_, p) in &newly {
            acked.bytes += p.bytes;
            if p.background {
                acked.background += p.bytes;
            }
        }
        if let Some((k, p)) = newly.iter().max_by_key(|(k, _)| *k) {
            let mut rtt = None;
            if *k == largest {
                let sample = now
                    .saturating_duration_since(p.time)
                    .saturating_sub(Duration::from_micros(delay_us.min(1_000_000)));
                rtt = Some(sample);
                match self.srtt {
                    None => {
                        self.srtt = Some(sample);
                        self.rttvar = sample / 2;
                    }
                    Some(s) => {
                        let diff = s.abs_diff(sample);
                        self.rttvar = (self.rttvar * 3 + diff) / 4;
                        self.srtt = Some((s * 7 + sample) / 8);
                    }
                }
            }
            self.cc.on_ack(acked, rtt, p.time, now);
        }
        self.pto_count = 0;
        for (_, p) in newly {
            for r in p.frames {
                if let Retx::Stream { id, off, len, fin } = r {
                    if let Some(s) = self.streams.get_mut(&id) {
                        s.acked.insert(off, off + len);
                        if fin {
                            s.fin_acked = true;
                        }
                        advance_send_base(s);
                    }
                }
            }
        }
        self.detect_lost(now);
        self.gc_streams();
    }

    fn pto(&self) -> Duration {
        let srtt = self.srtt.unwrap_or(Duration::from_millis(100));
        let base = srtt + (self.rttvar * 4).max(Duration::from_millis(1)) + MAX_ACK_DELAY;
        base.max(Duration::from_millis(10)) * (1u32 << self.pto_count.min(6))
    }

    fn detect_lost(&mut self, now: Instant) {
        if self.sent.is_empty() {
            return;
        }
        let srtt = self.srtt.unwrap_or(Duration::from_millis(100));
        let time_thresh = (srtt * 9 / 8).max(Duration::from_millis(1));
        let pto = self.pto();
        let largest = self.largest_acked;
        // Packets are in the order they were sent, so what is lost comes
        // first: the window can hold thousands, and this runs on every ack.
        let lost: Vec<u64> = self
            .sent
            .iter()
            .take_while(|(k, p)| {
                let by_ack = largest
                    .is_some_and(|l| **k < l && (l - **k >= 3 || p.time + time_thresh <= now));
                by_ack || p.time + pto <= now
            })
            .map(|(k, _)| *k)
            .collect();
        let any_pto = self
            .sent
            .values()
            .next()
            .is_some_and(|p| p.time + pto <= now);
        if any_pto {
            self.pto_count += 1;
            // Nothing acknowledged for a while: if there are other paths,
            // check this one now rather than at its turn.
            if self.pto_count >= PATH_SUSPECT_PTOS && self.validated_paths() > 1 {
                if let Some(a) = self.active_path() {
                    if self.paths[a].challenge.is_none() {
                        self.paths[a].challenge = Some(Challenge::new());
                    }
                }
            }
            if self.pto_count == PERSISTENT_PTOS {
                self.cc.on_timeout(now);
            }
        }
        for k in lost {
            let p = self.sent.remove(&k).expect("sent");
            self.stats.packets_lost += 1;
            self.cc.on_lost(p.bytes, p.background, p.time, now);
            for r in p.frames {
                self.requeue(r);
            }
        }
    }

    fn requeue(&mut self, r: Retx) {
        match r {
            Retx::Stream { id, off, len, fin } => {
                if let Some(s) = self.streams.get_mut(&id) {
                    if s.reset_local || s.reset_remote.is_some() {
                        return;
                    }
                    let start = off.max(s.send_base);
                    if start < off + len {
                        s.retx.insert(start, off + len);
                    }
                    if fin && !s.fin_acked {
                        s.retx_fin = true;
                    }
                }
            }
            Retx::Window(id) => {
                self.pending_window.insert(id);
            }
            Retx::Control(f) => {
                let relevant = match &f {
                    Frame::Rekey(pk) => {
                        matches!(&self.rekey, RekeyState::Sent { pk: p, .. } if p == pk)
                    }
                    Frame::RekeyReply(ct) => {
                        matches!(&self.rekey, RekeyState::Replied { ct: c, .. } if c == ct)
                    }
                    Frame::Reset { id, .. } => self.streams.contains_key(id),
                    _ => true,
                };
                if relevant {
                    self.control.push_back(f);
                }
            }
        }
    }

    /// Whether a frame for peer stream `id`, not held now, opens it: one
    /// never seen, or a lower id a higher one opened (as in QUIC). An id
    /// seen and gone is a stream that has ended. Notes the id as seen.
    fn opens_peer_stream(&mut self, id: u64) -> Result<bool, &'static str> {
        if id <= self.highest_peer_stream {
            return Ok(self.peer_unopened.remove(&id));
        }
        let first = if self.highest_peer_stream == 0 {
            if id % 2 == 1 {
                1
            } else {
                2
            }
        } else {
            self.highest_peer_stream + 2
        };
        if (id - first) / 2 > MAX_INCOMING_STREAMS as u64 {
            return Err("stream id skips too many streams");
        }
        self.peer_unopened.extend((first..id).step_by(2));
        if self.peer_unopened.len() > MAX_INCOMING_STREAMS {
            return Err("too many streams not yet opened");
        }
        self.highest_peer_stream = id;
        Ok(true)
    }

    fn is_local_stream(&self, id: u64) -> bool {
        let local_parity = if self.role == Role::Initiator { 1 } else { 0 };
        id % 2 == local_parity
    }

    /// `n` more bytes of the peer's, received and consumed at once: they
    /// will never be read, and count against the session window all the
    /// same, so that the peer's credit comes back.
    fn count_unread(&mut self, n: u64) -> Result<(), &'static str> {
        self.session_recv_total += n;
        if self.session_recv_total > self.session_recv_max {
            return Err("session flow control");
        }
        self.session_consumed += n;
        Ok(())
    }

    /// The peer reset a stream, having sent `final_size` bytes on it
    /// (`link.md#frames`, as QUIC's RESET_STREAM): whatever of that has not
    /// arrived counts against the session window now, and anything
    /// arriving later is dropped. A side still sending answers with its
    /// own reset, so the other learns its final size too.
    fn on_reset(&mut self, id: u64, reason: u64, final_size: u64) -> Result<(), &'static str> {
        if id == 0 {
            return Err("stream id 0");
        }
        // a reason not known is read as 0 (`link.md#streams`)
        let reason = if reason <= reset::MALFORMED {
            reason
        } else {
            reset::NONE
        };
        if !self.streams.contains_key(&id) {
            // Ours and gone, or the peer's and ended: counted already.
            if self.is_local_stream(id) || !self.opens_peer_stream(id)? {
                return Ok(());
            }
            // Reset before any of its data arrived: all of it counts, and
            // the stream has ended. This side sent nothing on it.
            if final_size > STREAM_WINDOW {
                return Err("stream flow control");
            }
            self.count_unread(final_size)?;
            self.control.push_back(Frame::Reset {
                id,
                reason,
                final_size: 0,
            });
            self.signals.driver.notify_one();
            self.update_session_window();
            return Ok(());
        }
        let reliable = self.reliable;
        let s = self.streams.get_mut(&id).expect("stream");
        if s.reset_remote.is_some() {
            return Ok(());
        }
        if final_size < s.recv_highest {
            return Err("reset below data received");
        }
        if s.recv_fin.is_some_and(|f| f != final_size) {
            return Err("reset and fin differ");
        }
        if final_size > s.recv_max {
            return Err("stream flow control");
        }
        let late = final_size - s.recv_highest;
        s.recv_highest = final_size;
        s.recv_fin = Some(final_size);
        s.reset_remote = Some(reason);
        // Hearing "not known" of a stream this side opened: its person is
        // told what it knows (D158).
        if s.local && matches!(reason, reset::SERVICE_NOT_KNOWN | reset::MESSAGE_NOT_KNOWN) {
            if let Some(service) = s.service {
                self.events.push(ConnEvent::NotKnown { service, reason });
            }
        }
        if !s.local && !s.announced {
            // Its first frame, which names its service, will not come now:
            // nobody is told of it, and it goes once done.
            s.announced = true;
            s.handle_dropped = true;
        }
        let unread = s.discard_received();
        // Answer if this side was still sending, with how much it sent:
        // not where its fin went out and arrives as surely as this reset.
        let delivered = s.fin_sent && (reliable || s.fin_acked);
        let echo = (!s.reset_local && !delivered).then_some(s.send_next);
        if echo.is_some() {
            s.reset_local = true;
        }
        s.send_buf.clear();
        s.retx = RangeSet::new();
        if let Some(w) = s.read_waker.take() {
            w.wake();
        }
        if let Some(w) = s.write_waker.take() {
            w.wake();
        }
        self.session_recv_total += late;
        if self.session_recv_total > self.session_recv_max {
            return Err("session flow control");
        }
        self.session_consumed += unread;
        if let Some(sent) = echo {
            self.control.push_back(Frame::Reset {
                id,
                reason,
                final_size: sent,
            });
            self.signals.driver.notify_one();
        }
        self.update_session_window();
        self.gc_streams();
        Ok(())
    }

    fn on_stream_frame(&mut self, f: StreamFrame) -> Result<(), &'static str> {
        if f.id == 0 {
            return Err("stream id 0");
        }
        let is_local = self.is_local_stream(f.id);
        if !self.streams.contains_key(&f.id) {
            if is_local || !self.opens_peer_stream(f.id)? {
                return Ok(()); // A stream that has ended.
            }
            if self.streams.len() - self.open_local_streams() >= MAX_INCOMING_STREAMS {
                return Err("too many streams open");
            }
            self.streams.insert(
                f.id,
                StreamState {
                    send_max: STREAM_WINDOW,
                    recv_max: STREAM_WINDOW,
                    ..Default::default()
                },
            );
        }
        let s = self.streams.get_mut(&f.id).expect("stream");
        if s.reset_remote.is_some() {
            // Counted when the reset came, up to the final size it gave.
            let end = f
                .offset
                .checked_add(f.data.len() as u64)
                .ok_or("offset overflow")?;
            if s.recv_fin.is_some_and(|fin| end > fin) {
                return Err("data after the final size");
            }
            return Ok(());
        }
        if s.reset_local {
            // Data sent before the peer saw the reset: consumed at once.
            let end = f
                .offset
                .checked_add(f.data.len() as u64)
                .ok_or("offset overflow")?;
            if end > s.recv_max {
                return Err("stream flow control");
            }
            if s.recv_fin
                .is_some_and(|fin| end > fin || (f.fin && end != fin))
            {
                return Err("data after fin");
            }
            if end > s.recv_highest {
                let n = end - s.recv_highest;
                s.recv_highest = end;
                s.recv_read = end;
                self.session_recv_total += n;
                self.session_consumed += n;
            }
            if f.fin {
                s.recv_fin = Some(end);
            }
            self.update_session_window();
            self.gc_streams();
            return Ok(());
        }
        let len = f.data.len() as u64;
        let end = f.offset.checked_add(len).ok_or("offset overflow")?;
        if end > s.recv_max {
            return Err("stream flow control");
        }
        if let Some(fin) = s.recv_fin {
            if end > fin || (f.fin && end != fin) {
                return Err("data after fin");
            }
        }
        if f.fin {
            if end < s.recv_highest {
                return Err("fin below received data");
            }
            s.recv_fin = Some(end);
        }
        if end > s.recv_highest {
            self.session_recv_total += end - s.recv_highest;
            s.recv_highest = end;
            if self.session_recv_total > self.session_recv_max {
                return Err("session flow control");
            }
        }
        if f.offset == 0 && s.service.is_none() {
            s.service = f.service;
            if s.priority.is_none() {
                s.priority = f.priority;
            }
        }
        // Insert the data.
        let mut readable = false;
        if end > s.recv_contig {
            if f.offset <= s.recv_contig {
                let skip = (s.recv_contig - f.offset) as usize;
                s.recv_ready.push_back(f.data.slice(skip..));
                s.recv_contig = end;
                readable = true;
                while let Some((&o, _)) = s.recv_ooo.first_key_value() {
                    if o > s.recv_contig {
                        break;
                    }
                    let d = s.recv_ooo.remove(&o).expect("entry");
                    let dend = o + d.len() as u64;
                    if dend > s.recv_contig {
                        let skip = (s.recv_contig - o) as usize;
                        s.recv_ready.push_back(d.slice(skip..));
                        s.recv_contig = dend;
                    }
                }
            } else {
                let keep = s
                    .recv_ooo
                    .get(&f.offset)
                    .is_none_or(|old| old.len() < f.data.len());
                if keep {
                    s.recv_ooo.insert(f.offset, f.data);
                }
            }
        }
        if f.fin || readable {
            readable = true;
        }
        if s.handle_dropped {
            let n: u64 = s.recv_ready.iter().map(|b| b.len() as u64).sum();
            s.recv_ready.clear();
            s.recv_read += n;
            self.session_consumed += n;
            self.update_session_window();
        } else if readable {
            // Wake the reader at once if what it asked for (or a good
            // amount) is ready, or at the end of the stream; otherwise
            // when the carrier has handed over all it has read
            // ([`Conn::take_deferred_wakes`]). Waking per packet costs
            // some 900 task switches per MiB.
            let ready = s.recv_contig - s.recv_read;
            let lowat = s.read_want.clamp(1, WAKE_LOWAT) as u64;
            if let Some(w) = s.read_waker.take() {
                if f.fin || ready >= lowat {
                    w.wake();
                } else {
                    self.deferred_wakes.push(w);
                }
            }
        }
        let s = self.streams.get_mut(&f.id).expect("stream");
        if !is_local && !s.announced && s.service.is_some() {
            s.announced = true;
            self.incoming.push_back(f.id);
            self.signals.state.notify_waiters();
        }
        self.gc_streams();
        Ok(())
    }

    /// Flow-control state, for diagnosing stalls.
    pub fn debug_flow(&self) -> String {
        let mut out = format!(
            "session: sent {} / max {}; recv total {} consumed {} max {}; control {} pending_window {}\n",
            self.session_sent,
            self.session_send_max,
            self.session_recv_total,
            self.session_consumed,
            self.session_recv_max,
            self.control.len(),
            self.pending_window.len()
        );
        for (id, s) in &self.streams {
            out += &format!(
                "  stream {id}: local {} send next {} end {} max {} fin_req {} fin_sent {} | recv read {} contig {} highest {} max {} fin {:?} | reset l {} r {:?} dropped {} waker {}\n",
                s.local,
                s.send_next,
                s.send_end(),
                s.send_max,
                s.fin_requested,
                s.fin_sent,
                s.recv_read,
                s.recv_contig,
                s.recv_highest,
                s.recv_max,
                s.recv_fin,
                s.reset_local,
                s.reset_remote,
                s.handle_dropped,
                s.read_waker.is_some()
            );
        }
        out
    }

    /// Whether readers wait for [`take_deferred_wakes`](Self::take_deferred_wakes).
    pub fn has_deferred_wakes(&self) -> bool {
        !self.deferred_wakes.is_empty()
    }

    /// Readers whose wake-up was deferred to the end of a carrier batch.
    pub fn take_deferred_wakes(&mut self) -> Vec<Waker> {
        std::mem::take(&mut self.deferred_wakes)
    }

    fn update_session_window(&mut self) {
        if self.session_recv_max - self.session_consumed < self.session_window / 2 {
            let now = self.last_recv;
            if self.raised_lately(self.session_raised, now) {
                self.grow_session_window();
            }
            self.session_raised = Some(now);
            self.session_recv_max = self.session_consumed + self.session_window;
            self.pending_window.insert(0);
            self.signals.driver.notify_one();
        }
    }

    /// Whether a window last raised at `raised` is being used up faster
    /// than once in two round trips, and so is smaller than the path.
    fn raised_lately(&self, raised: Option<Instant>, now: Instant) -> bool {
        match (raised, self.srtt) {
            (Some(r), Some(srtt)) => now.saturating_duration_since(r) < srtt * 2,
            _ => false,
        }
    }

    /// Doubles the session's window, up to [`MAX_SESSION_WINDOW`] and as
    /// far as the process's [`WINDOW_BUDGET`] allows.
    fn grow_session_window(&mut self) {
        let want = (self.session_window * 2).min(MAX_SESSION_WINDOW);
        let got = reserve_window(want.saturating_sub(self.session_window));
        self.session_window += got;
    }

    fn gc_streams(&mut self) {
        let reliable = self.reliable;
        let dead: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                s.handle_dropped
                    && s.send_done(reliable)
                    && s.recv_done()
                    && (s.announced || s.local)
            })
            .map(|(k, _)| *k)
            .collect();
        for k in dead {
            self.streams.remove(&k);
        }
    }

    // ------------------------------------------------------------------
    // Application side.

    /// Streams of this side's own that have not ended.
    fn open_local_streams(&self) -> usize {
        self.streams.values().filter(|s| s.local).count()
    }

    pub fn open_stream(&mut self, service: Service, priority: Priority) -> Result<u64, LinkError> {
        if !self.established || self.close.is_some() {
            return Err(LinkError::NotEstablished);
        }
        if self.open_local_streams() >= MAX_LOCAL_STREAMS {
            return Err(LinkError::TooManyStreams);
        }
        let id = self.next_local_stream;
        self.next_local_stream += 2;
        self.streams.insert(
            id,
            StreamState {
                service: Some(service),
                priority: Some(priority),
                local: true,
                send_max: STREAM_WINDOW,
                recv_max: STREAM_WINDOW,
                announced: true,
                ..Default::default()
            },
        );
        Ok(id)
    }

    pub fn accept_stream(&mut self) -> Option<(u64, Service, Priority)> {
        while let Some(id) = self.incoming.pop_front() {
            if let Some(s) = self.streams.get(&id) {
                return Some((id, s.service.expect("announced"), s.priority()));
            }
        }
        None
    }

    pub fn stream_read(
        &mut self,
        id: u64,
        cx: &mut Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let closed = self.close.clone();
        let Some(s) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(std::io::ErrorKind::NotConnected.into()));
        };
        if s.reset_remote.is_some() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        let mut n = 0u64;
        while out.remaining() > 0 {
            let Some(front) = s.recv_ready.front_mut() else {
                break;
            };
            let take = front.len().min(out.remaining());
            out.put_slice(&front[..take]);
            n += take as u64;
            if take == front.len() {
                s.recv_ready.pop_front();
            } else {
                *front = front.slice(take..);
            }
        }
        if n > 0 {
            s.recv_read += n;
            if s.recv_fin.is_none()
                && s.recv_max - s.recv_read < s.recv_window.max(STREAM_WINDOW) / 2
            {
                let now = self.last_recv;
                let lately = match (s.recv_raised, self.srtt) {
                    (Some(r), Some(srtt)) => now.saturating_duration_since(r) < srtt * 2,
                    _ => false,
                };
                if lately && self.stream_window < self.session_window {
                    self.stream_window = (self.stream_window * 2).min(self.session_window);
                }
                s.recv_raised = Some(now);
                s.recv_window = self.stream_window;
                s.recv_max = s.recv_read + self.stream_window;
                self.pending_window.insert(id);
                self.signals.driver.notify_one();
            }
            self.session_consumed += n;
            self.update_session_window();
            self.gc_streams();
            return Poll::Ready(Ok(()));
        }
        if s.recv_fin.is_some_and(|f| s.recv_read >= f) {
            return Poll::Ready(Ok(())); // End of stream.
        }
        if closed.is_some() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        s.read_waker = Some(cx.waker().clone());
        s.read_want = out.remaining();
        Poll::Pending
    }

    pub fn stream_write(
        &mut self,
        id: u64,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.close.is_some() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return Poll::Ready(Err(std::io::ErrorKind::NotConnected.into()));
        };
        if s.reset_remote.is_some() || s.reset_local {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
        }
        if s.fin_requested {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        // Unacknowledged data stays buffered, so the buffer bounds what is
        // in flight on the stream: it may hold as much as the peer's window
        // lets go out, when that is more than the usual 1 MiB.
        let granted = s
            .send_max
            .saturating_sub(s.send_base)
            .min(MAX_SESSION_WINDOW) as usize;
        let space = SEND_BUFFER.max(granted).saturating_sub(s.send_buf.len());
        if space == 0 {
            s.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = space.min(data.len());
        s.send_buf.extend(&data[..n]);
        self.signals.driver.notify_one();
        Poll::Ready(Ok(n))
    }

    /// Waits until everything written has been handed to the carrier.
    pub fn stream_flush(&mut self, id: u64, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.close.is_some() {
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return Poll::Ready(Ok(()));
        };
        if s.reset_remote.is_some() || s.send_next >= s.send_end() {
            return Poll::Ready(Ok(()));
        }
        s.write_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    pub fn stream_finish(&mut self, id: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            if !s.fin_requested && !s.reset_local && s.reset_remote.is_none() {
                s.fin_requested = true;
                self.signals.driver.notify_one();
            }
        }
    }

    pub fn stream_reset(&mut self, id: u64, reason: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            if s.reset_local || s.reset_remote.is_some() {
                return;
            }
            s.reset_local = true;
            let unread = s.discard_received();
            let final_size = s.send_next;
            s.send_buf.clear();
            s.retx = RangeSet::new();
            self.session_consumed += unread;
            self.update_session_window();
            self.control.push_back(Frame::Reset {
                id,
                reason,
                final_size,
            });
            self.signals.driver.notify_one();
        }
        self.gc_streams();
    }

    /// The reason the peer gave for resetting stream `id`, if it did.
    pub fn stream_reset_by_peer(&self, id: u64) -> Option<u64> {
        self.streams.get(&id).and_then(|s| s.reset_remote)
    }

    pub fn stream_dropped(&mut self, id: u64) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.handle_dropped = true;
        let unfinished_send = !s.fin_requested && !s.reset_local && s.reset_remote.is_none();
        if unfinished_send {
            self.stream_reset(id, 0);
        } else {
            // Discard what will never be read.
            let unread: u64 = s.recv_ready.iter().map(|b| b.len() as u64).sum();
            s.recv_ready.clear();
            s.recv_read += unread;
            self.session_consumed += unread;
            self.update_session_window();
        }
        self.gc_streams();
    }

    pub fn subscribe(&mut self, label: [u8; 16], priority: Priority) -> mpsc::Receiver<Bytes> {
        let (tx, rx) = mpsc::channel(CHANNEL_QUEUE);
        self.channels.insert(label, (priority, tx));
        rx
    }

    pub fn send_datagram(
        &mut self,
        label: [u8; 16],
        priority: Priority,
        data: Bytes,
    ) -> Result<(), crate::LinkError> {
        if self.close.is_some() {
            return Err(crate::LinkError::Closed(
                self.close.clone().expect("closed"),
            ));
        }
        if data.len() > crate::MAX_DATAGRAM_PAYLOAD {
            return Err(crate::LinkError::TooLarge);
        }
        let q = &mut self.dgram_out[priority as usize];
        if q.len() >= MAX_DATAGRAM_QUEUE {
            q.pop_front();
        }
        q.push_back((label, data));
        self.signals.driver.notify_one();
        Ok(())
    }

    // ------------------------------------------------------------------
    // Timers.

    /// Sends a ping after this long without sending, or none: a device that
    /// does not help others leaves a contact's session to the other side
    /// (`hosts.md#devices-that-help`).
    pub fn set_keepalive(&mut self, keepalive: Option<Duration>) {
        if self.config.keepalive != keepalive {
            self.config.keepalive = keepalive;
            self.signals.driver.notify_one();
        }
    }

    /// Whether this session sends keepalives.
    pub fn keepalive(&self) -> Option<Duration> {
        self.config.keepalive
    }

    /// Asks the peer for an answer now. On a session that watches for answers
    /// (`keepalive`), one that does not come within `answer_timeout` ends it:
    /// after the network changed, a session over the old one ends in seconds
    /// rather than at the next keepalive or later.
    pub fn check(&mut self) {
        if self.established && self.close.is_none() {
            self.control.push_back(Frame::Ping);
            self.signals.driver.notify_one();
        }
    }

    /// When an authenticated packet last came from the peer.
    pub fn last_heard(&self) -> Instant {
        self.last_recv
    }

    /// Whether the peer has pinged twice within the last `within`: it is
    /// keeping this session alive.
    pub fn pinged_twice_within(&self, within: Duration, now: Instant) -> bool {
        self.pinged[1].is_some_and(|t| now.saturating_duration_since(t) < within)
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.is_drained() {
            return None;
        }
        let mut t: Vec<Instant> = Vec::new();
        if !self.established {
            t.push(self.created + self.config.establish_timeout);
        }
        t.push(self.last_recv + self.config.idle_timeout);
        if let Some(since) = self.waiting_since() {
            t.push(since + self.config.answer_timeout);
            t.push(self.ask_again);
        }
        if let Some(a) = self.ack_due {
            t.push(a);
        }
        if let Some(k) = self.config.keepalive {
            if self.established {
                t.push(self.last_send + k);
            }
        }
        // Only what `handle_timeout` would act on: a time already past that
        // does nothing would spin the driver.
        if self.role == Role::Initiator
            && self.established
            && matches!(self.rekey, RekeyState::Idle)
            && self.activity_since_rekey
        {
            t.push(self.last_rekey + self.config.rekey_interval);
        }
        if let Some(p) = self.sent.values().next() {
            t.push(p.time + self.pto());
        }
        if !self.reliable && (0..3).any(|class| self.has_work_in(class)) {
            t.extend(self.cc.next_paced());
        }
        for p in &self.paths {
            if let Some(s) = p.challenge.as_ref().and_then(|c| c.sent_at) {
                t.push(s + CHALLENGE_RETRY);
            }
            t.extend(self.path_check_due(p));
        }
        t.extend(self.relay_until);
        t.into_iter().min()
    }

    /// Since when an answer has been due, on a session that watches for one.
    fn waiting_since(&self) -> Option<Instant> {
        self.unanswered
            .filter(|_| self.established && self.config.keepalive.is_some())
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.close.is_some() {
            return;
        }
        if !self.established && now >= self.created + self.config.establish_timeout {
            self.close_local(CloseReason::Timeout);
            return;
        }
        if now >= self.last_recv + self.config.idle_timeout {
            self.close_local(CloseReason::Idle);
            return;
        }
        if let Some(since) = self.waiting_since() {
            if now >= since + self.config.answer_timeout {
                self.close_local(CloseReason::Idle);
                return;
            }
            if now >= self.ask_again {
                self.ask_again = now + ASK_AGAIN;
                self.control.push_back(Frame::Ping);
            }
        }
        if self.path.is_closed() {
            // Another validated path takes over; one still being validated
            // is waited for.
            match self.best_other_path() {
                Some(i) => self.switch_path(i, now),
                None if self.paths.len() <= 1 => {
                    self.close_silently(CloseReason::Carrier);
                    return;
                }
                None => {}
            }
        }
        if let Some(k) = self.config.keepalive {
            if self.established && now >= self.last_send + k {
                self.control.push_back(Frame::Ping);
            }
        }
        if self.role == Role::Initiator
            && self.established
            && matches!(self.rekey, RekeyState::Idle)
            && ((now >= self.last_rekey + self.config.rekey_interval && self.activity_since_rekey)
                || self.packets_since_rekey >= self.config.rekey_packets)
        {
            self.start_rekey(now);
        }
        self.check_paths(now);
        self.detect_lost(now);
    }

    // ------------------------------------------------------------------
    // Sending.

    fn has_stream_work(&self) -> bool {
        (0..3).any(|class| self.has_stream_work_in(class))
    }

    fn has_stream_work_in(&self, class: usize) -> bool {
        if !self.established {
            return false;
        }
        let session_credit = self.session_send_max.saturating_sub(self.session_sent);
        self.streams
            .values()
            .filter(|s| s.priority() as usize == class)
            .any(|s| {
                !s.retx.is_empty()
                    || s.retx_fin
                    || (s.send_next < s.send_end()
                        && s.send_next < s.send_max
                        && session_credit > 0)
                    || (s.fin_requested && !s.fin_sent && s.send_next == s.send_end())
            })
    }

    fn has_work_in(&self, class: usize) -> bool {
        (self.established && !self.dgram_out[class].is_empty()) || self.has_stream_work_in(class)
    }

    /// How many of the priority classes may send now, from the highest.
    /// Real-time traffic always may.
    fn open_classes(&mut self, now: Instant) -> usize {
        if self.reliable {
            return 3;
        }
        let pace = if self.has_work_in(1) {
            Class::Interactive
        } else {
            Class::Background
        };
        if !self.cc.is_paced_now(pace, now) || !self.cc.has_room(Class::Interactive) {
            1
        } else if !self.cc.has_room(Class::Background) {
            2
        } else {
            3
        }
    }

    /// Builds the next packet to send, if any.
    pub fn poll_transmit(&mut self, now: Instant) -> Option<(Path, Bytes)> {
        if !self.confirmed {
            return None;
        }
        if let Some(reason) = self.close_frame.take() {
            let frames = [Frame::Close(reason)];
            let path = self.path.clone();
            return Some((path, self.seal_frames(&frames, now)));
        }
        if self.close.is_some() {
            return None;
        }
        if let Some(copy) = self.duplicate.take() {
            return Some(copy);
        }
        // Path challenges go on the path they check.
        if let Some(p) = self
            .paths
            .iter_mut()
            .find(|p| p.challenge.as_ref().is_some_and(|c| c.sent_at.is_none()))
        {
            let c = p.challenge.as_mut().expect("challenge");
            c.sent_at = Some(now);
            c.first_sent.get_or_insert(now);
            c.tries += 1;
            let frame = Frame::PathChallenge(c.data);
            let path = p.path.clone();
            return Some((path, self.seal_frames(&[frame], now)));
        }
        if let Some((path, d)) = self.path_responses.pop() {
            return Some((path, self.seal_frames(&[Frame::PathResponse(d)], now)));
        }

        let classes = self.open_classes(now);
        let ack_wanted = self.ack_due.is_some_and(|d| d <= now);
        let other_work = !self.control.is_empty()
            || (classes > 1 && !self.pending_window.is_empty())
            || (0..classes).any(|class| self.has_work_in(class));
        if !ack_wanted && !other_work {
            return None;
        }

        let mut buf = std::mem::take(&mut self.scratch);
        buf.clear();
        buf.resize(DATA_HEADER_LEN, 0);
        let budget = MAX_PLAINTEXT;
        let mut retx: Vec<Retx> = Vec::new();
        let mut eliciting = false;
        let mut top_class = None;

        // A `rekey` frame (1190 bytes) fills a packet on its own (D135):
        // when it is next, the acknowledgement waits for the packet after.
        let rekey_now = matches!(self.control.front(), Some(Frame::Rekey(_)));

        // Acknowledgement, whenever there is something to acknowledge.
        if !rekey_now && (self.unacked_eliciting > 0 || ack_wanted) {
            if let Some(f) = self.ack_frame(now) {
                f.encode_into(&mut buf);
                self.unacked_eliciting = 0;
                self.ack_due = None;
            }
        }

        // Control frames, in order.
        while let Some(f) = self.control.front() {
            if !self.established && !f.allowed_before_proofs() {
                break;
            }
            let len = f.encoded_len();
            let used = buf.len() - DATA_HEADER_LEN;
            if used + len > budget {
                break;
            }
            let f = self.control.pop_front().expect("front");
            f.encode_into(&mut buf);
            if f.is_ack_eliciting() {
                eliciting = true;
            }
            if matches!(f, Frame::DeviceClaim(_)) {
                self.own_claim_sent = true;
            }
            match &f {
                Frame::Ping
                | Frame::PathChallenge(_)
                | Frame::PathResponse(_)
                | Frame::Close(_) => {}
                _ => retx.push(Retx::Control(f)),
            }
        }

        if self.established {
            // Window updates.
            let ids: Vec<u64> = if classes > 1 {
                self.pending_window.iter().copied().collect()
            } else {
                Vec::new()
            };
            for id in ids {
                let max = if id == 0 {
                    self.session_recv_max
                } else if let Some(s) = self.streams.get(&id) {
                    s.recv_max
                } else {
                    self.pending_window.remove(&id);
                    continue;
                };
                let f = Frame::Window { id, max };
                if buf.len() - DATA_HEADER_LEN + f.encoded_len() > budget {
                    break;
                }
                f.encode_into(&mut buf);
                self.pending_window.remove(&id);
                eliciting = true;
                retx.push(Retx::Window(id));
            }
            // Priority classes in order: datagrams, then streams.
            for class in 0..classes {
                let before = buf.len();
                while let Some((label, data)) = self.dgram_out[class].front() {
                    let f = Frame::Datagram {
                        channel: *label,
                        data: data.clone(),
                    };
                    let len = f.encoded_len();
                    if buf.len() - DATA_HEADER_LEN + len > budget {
                        break;
                    }
                    f.encode_into(&mut buf);
                    self.dgram_out[class].pop_front();
                    eliciting = true;
                }
                self.fill_streams(class, &mut buf, budget, &mut retx, &mut eliciting);
                if buf.len() > before && top_class.is_none() {
                    top_class = Some(class);
                }
            }
        }

        if buf.len() == DATA_HEADER_LEN {
            self.scratch = buf;
            return None;
        }
        let pkt = self.seal_buf(&mut buf, now);
        self.scratch = buf;
        if !self.reliable && eliciting {
            let bytes = pkt.len() as u64;
            let background = top_class.is_some_and(|c| Class::from_index(c) == Class::Background);
            self.cc.on_sent(bytes, background);
            self.sent.insert(
                self.send_counter - 1,
                SentPacket {
                    time: now,
                    frames: retx,
                    bytes,
                    background,
                },
            );
        }
        if eliciting {
            self.last_activity = now;
            self.packets_since_rekey += 1;
            self.activity_since_rekey = true;
            if self.unanswered.is_none() {
                self.unanswered = Some(now);
                self.unanswered_from = self.send_counter - 1;
                self.ask_again = now + ASK_AGAIN;
            }
        }
        self.maybe_establish(now);
        // Real-time traffic goes on a second path too: the peer takes the
        // first copy to arrive and drops the other as a replay. The copy
        // is not counted against congestion control, as real-time traffic
        // never waits for it.
        if top_class == Some(0) && self.config.duplicate_real_time {
            if let Some(b) = self.best_other_path() {
                self.duplicate = Some((self.paths[b].path.clone(), pkt.clone()));
                self.stats.packets_duplicated += 1;
            }
        }
        Some((self.path.clone(), pkt))
    }

    fn fill_streams(
        &mut self,
        class: usize,
        buf: &mut Vec<u8>,
        budget: usize,
        retx: &mut Vec<Retx>,
        eliciting: &mut bool,
    ) {
        let reliable = self.reliable;
        let ids: Vec<u64> = {
            let cursor = self.rr_cursor[class];
            let after = self.streams.range(cursor + 1..).map(|(k, _)| *k);
            let before = self.streams.range(..=cursor).map(|(k, _)| *k);
            after
                .chain(before)
                .filter(|k| self.streams[k].priority() as usize == class)
                .collect()
        };
        for id in ids {
            loop {
                let room = budget.saturating_sub(buf.len() - DATA_HEADER_LEN);
                if room < 24 {
                    return;
                }
                let session_credit = self.session_send_max.saturating_sub(self.session_sent);
                let s = self.streams.get_mut(&id).expect("stream");
                if s.reset_local || s.reset_remote.is_some() {
                    break;
                }
                // Retransmissions first.
                let first_retx = s.retx.iter().next();
                if let Some((start, end)) = first_retx {
                    let svc = (start == 0).then_some(s.service).flatten();
                    let pri = (start == 0).then_some(s.priority).flatten();
                    let fin_here = s.fin_sent && s.retx_fin && end == s.send_end();
                    let over = stream_frame_overhead(
                        id,
                        start,
                        (end - start) as usize,
                        fin_here,
                        svc,
                        pri,
                    );
                    let len = ((end - start) as usize).min(room.saturating_sub(over + 2));
                    if len == 0 {
                        return;
                    }
                    let fin = fin_here && start + len as u64 == end;
                    let (d1, d2) = range_slices(&s.send_buf, (start - s.send_base) as usize, len);
                    encode_stream_frame_parts(buf, id, start, d1, d2, fin, svc, pri);
                    s.retx.remove(start, start + len as u64);
                    if fin {
                        s.retx_fin = false;
                    }
                    retx.push(Retx::Stream {
                        id,
                        off: start,
                        len: len as u64,
                        fin,
                    });
                    *eliciting = true;
                    self.rr_cursor[class] = id;
                    continue;
                }
                if s.retx_fin && s.fin_sent && s.send_next == s.send_end() {
                    let off = s.send_end();
                    encode_stream_frame(buf, id, off, &[], true, None, None);
                    s.retx_fin = false;
                    retx.push(Retx::Stream {
                        id,
                        off,
                        len: 0,
                        fin: true,
                    });
                    *eliciting = true;
                    continue;
                }
                // New data.
                let avail = s.send_end() - s.send_next;
                let credit = s.send_max.saturating_sub(s.send_next).min(session_credit);
                let want_fin = s.fin_requested && !s.fin_sent;
                if (avail == 0 || credit == 0) && !(want_fin && avail == 0) {
                    break;
                }
                let start = s.send_next;
                let svc = (start == 0).then_some(s.service).flatten();
                let pri = (start == 0).then_some(s.priority).flatten();
                let over = stream_frame_overhead(
                    id,
                    start,
                    avail.min(credit) as usize,
                    want_fin,
                    svc,
                    pri,
                );
                let len = (avail.min(credit) as usize).min(room.saturating_sub(over + 2));
                if len == 0 && avail > 0 {
                    return;
                }
                let fin = want_fin && start + len as u64 == s.send_end();
                let (d1, d2) = range_slices(&s.send_buf, (start - s.send_base) as usize, len);
                encode_stream_frame_parts(buf, id, start, d1, d2, fin, svc, pri);
                s.send_next += len as u64;
                self.session_sent += len as u64;
                if fin {
                    s.fin_sent = true;
                }
                if reliable {
                    // The carrier delivers it; nothing to keep.
                    s.send_buf.drain(..len);
                    s.send_base += len as u64;
                    if s.send_buf.len() <= SEND_BUFFER / 2 {
                        if let Some(w) = s.write_waker.take() {
                            w.wake();
                        }
                    }
                } else {
                    retx.push(Retx::Stream {
                        id,
                        off: start,
                        len: len as u64,
                        fin,
                    });
                }
                *eliciting = true;
                self.rr_cursor[class] = id;
                if fin {
                    break;
                }
                // One frame per stream per pass, for fairness.
                break;
            }
        }
        if reliable {
            self.gc_streams();
        }
    }

    fn ack_frame(&self, now: Instant) -> Option<Frame> {
        let mut it = self.recv_ranges.iter_desc();
        let (s0, e0) = it.next()?;
        let largest = e0 - 1;
        let mut ranges = vec![AckRange {
            gap: 0,
            length: e0 - s0,
        }];
        let mut prev_low = s0;
        for (s, e) in it {
            ranges.push(AckRange {
                gap: prev_low - e,
                length: e - s,
            });
            prev_low = s;
        }
        let delay = self
            .largest_recv_time
            .map(|t| now.saturating_duration_since(t).as_micros() as u64)
            .unwrap_or(0);
        Some(Frame::Ack {
            largest,
            delay_us: delay,
            ranges,
        })
    }

    fn seal_frames(&mut self, frames: &[Frame], now: Instant) -> Bytes {
        let mut buf = Vec::with_capacity(packet::MAX_DATAGRAM);
        buf.resize(DATA_HEADER_LEN, 0);
        for f in frames {
            f.encode_into(&mut buf);
        }
        self.seal_buf(&mut buf, now)
    }

    fn seal_buf(&mut self, buf: &mut Vec<u8>, now: Instant) -> Bytes {
        buf.resize(buf.len() + TAG_LEN, 0);
        let counter = self.send_counter;
        self.send_counter += 1;
        self.send_key.seal(self.remote_index, counter, buf);
        self.stats.packets_sent += 1;
        self.stats.bytes_sent += buf.len() as u64;
        self.last_send = now;
        Bytes::copy_from_slice(buf)
    }
}

fn advance_send_base(s: &mut StreamState) {
    if let Some(end) = s.acked.end_of_run(s.send_base) {
        let n = (end - s.send_base) as usize;
        let n = n.min(s.send_buf.len());
        s.send_buf.drain(..n);
        s.send_base += n as u64;
        s.acked.remove_below(s.send_base);
        s.retx.remove_below(s.send_base);
        if let Some(w) = s.write_waker.take() {
            w.wake();
        }
    }
}

/// The bytes `[start, start + len)` of a deque as at most two slices.
fn range_slices(buf: &VecDeque<u8>, start: usize, len: usize) -> (&[u8], &[u8]) {
    let (a, b) = buf.as_slices();
    if start >= a.len() {
        let s = start - a.len();
        (&b[s..s + len], &[])
    } else if start + len <= a.len() {
        (&a[start..start + len], &[])
    } else {
        (&a[start..], &b[..start + len - a.len()])
    }
}

#[cfg(test)]
fn copy_range(buf: &VecDeque<u8>, start: usize, len: usize) -> Vec<u8> {
    let (a, b) = range_slices(buf, start, len);
    [a, b].concat()
}

#[cfg(test)]
mod tests;
