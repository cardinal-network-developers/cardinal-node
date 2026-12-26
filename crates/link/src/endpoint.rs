//! The endpoint: binds carriers, answers handshakes (or stays silent),
//! opens sessions, and routes packets to sessions by index.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cardinal_crypto::{random_bytes, HybridKeyPair, HybridPublicKey, KemPublicKey};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use crate::carrier::{
    spawn_stream, spawn_tcp, spawn_udp, CarrierKind, CarrierStream, Ingress, Path, Udp,
};
use crate::conn::{
    Admission, CloseReason, Conn, ConnEvent, ConnParams, Role, SessionConfig, Signals,
};
use crate::directory::{ExpectedPeer, LocalIdentity, PeerDirectory, PeerIdentity};
use crate::handshake::{self, InitiationParams, PendingInitiation};
use crate::packet::{self, init, resp, INITIATION_LEN, RESPONSE_LEN};
use crate::session::{drive, Session, SessionInner};
use crate::LinkError;

/// Endpoint configuration.
#[derive(Clone)]
pub struct EndpointConfig {
    /// This device's link key pair.
    pub link_key: Arc<HybridKeyPair>,
    /// The identity layer.
    pub directory: Arc<dyn PeerDirectory>,
    /// This device's identity, if it has one yet.
    pub identity: Option<LocalIdentity>,
    /// Session timing.
    pub session: SessionConfig,
    /// Accept handshakes from unknown keys without a secret: a host, for a
    /// restore (`hosts.md#restore`). Such sessions report
    /// [`Admission::Restore`].
    pub allow_restore: bool,
    /// For tests: a simulated NAT to send all UDP through.
    pub udp_gateway: Option<SocketAddr>,
    /// How often an unanswered initiation is resent over UDP.
    pub handshake_retry: Duration,
    /// How long [`Endpoint::connect`] tries before giving up.
    pub connect_timeout: Duration,
}

impl EndpointConfig {
    /// A configuration with defaults.
    pub fn new(link_key: Arc<HybridKeyPair>, directory: Arc<dyn PeerDirectory>) -> EndpointConfig {
        EndpointConfig {
            link_key,
            directory,
            identity: None,
            session: SessionConfig::default(),
            allow_restore: false,
            udp_gateway: None,
            handshake_retry: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(10),
        }
    }
}

/// Addresses to listen on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Bind {
    /// UDP (personal devices listen only on UDP).
    pub udp: Option<SocketAddr>,
    /// TCP (hosts may also listen on TCP).
    pub tcp: Option<SocketAddr>,
}

/// Where and to whom to connect.
#[derive(Clone)]
pub struct Target {
    /// The peer's address.
    pub addr: SocketAddr,
    /// The carrier.
    pub carrier: CarrierKind,
    /// The peer's X25519 static key.
    pub peer_x25519: [u8; 32],
    /// The peer's ML-KEM key; `None` when connecting with an invitation
    /// that carries only the X25519 key.
    pub peer_kem: Option<KemPublicKey>,
    /// The secret of handshake step 5, if any.
    pub secret: Option<Zeroizing<Vec<u8>>>,
    /// Who the peer must prove to be when its log is not known yet.
    pub expected: ExpectedPeer,
    /// How long this attempt may take, if not the endpoint's
    /// [`connect_timeout`](EndpointConfig::connect_timeout).
    pub within: Option<Duration>,
    /// Go through a host: its session, and the channel it gave.
    pub through: Option<(Session, u32)>,
    /// Stop trying when this turns true.
    pub give_up: Option<watch::Receiver<bool>>,
    /// A restore session: nothing but the address and X25519 key is known
    /// of the peer, and this device has no secret.
    pub restore: bool,
    /// Do not say which identity this device belongs to.
    pub anonymous: bool,
}

impl Target {
    /// Gives this attempt its own time limit.
    pub fn within(mut self, limit: Duration) -> Target {
        self.within = Some(limit);
        self
    }

    /// Stops trying when `give_up` turns true: another attempt got there.
    pub fn unless(mut self, give_up: watch::Receiver<bool>) -> Target {
        self.give_up = Some(give_up);
        self
    }

    /// Goes through a host, on a channel it gave (`hosts.md#relay`).
    pub fn through(mut self, host: &Session, channel: u32) -> Target {
        self.through = Some((host.clone(), channel));
        self
    }

    /// A peer whose full link key is known.
    pub fn new(addr: SocketAddr, carrier: CarrierKind, peer: &HybridPublicKey) -> Target {
        Target {
            addr,
            carrier,
            peer_x25519: *peer.x25519(),
            peer_kem: Some(peer.kem().clone()),
            secret: None,
            expected: ExpectedPeer::default(),
            within: None,
            through: None,
            give_up: None,
            restore: false,
            anonymous: false,
        }
    }

    /// A restore session (`hosts.md#restore`): only the X25519 key, and no
    /// secret. The first rekey is what gives it post-quantum protection.
    pub fn restore(addr: SocketAddr, carrier: CarrierKind, peer_x25519: [u8; 32]) -> Target {
        Target {
            addr,
            carrier,
            peer_x25519,
            peer_kem: None,
            secret: None,
            expected: ExpectedPeer::default(),
            within: None,
            through: None,
            give_up: None,
            restore: true,
            anonymous: false,
        }
    }

    /// An invitation: only the X25519 key and a secret.
    pub fn invitation(
        addr: SocketAddr,
        carrier: CarrierKind,
        peer_x25519: [u8; 32],
        secret: &[u8],
    ) -> Target {
        Target {
            addr,
            carrier,
            peer_x25519,
            peer_kem: None,
            secret: Some(Zeroizing::new(secret.to_vec())),
            expected: ExpectedPeer::default(),
            within: None,
            through: None,
            give_up: None,
            restore: false,
            anonymous: false,
        }
    }

    /// Does not say which identity this device belongs to, to a peer that
    /// asks only for a secret.
    pub fn anonymous(mut self) -> Target {
        self.anonymous = true;
        self
    }

    /// Adds a secret.
    pub fn with_secret(mut self, secret: &[u8]) -> Target {
        self.secret = Some(Zeroizing::new(secret.to_vec()));
        self
    }

    /// Sets who the peer must prove to be.
    pub fn expect(mut self, expected: ExpectedPeer) -> Target {
        self.expected = expected;
        self
    }
}

/// A secret this endpoint accepts in handshakes (an invitation, a pairing
/// key, a delivery token's derived secret).
#[derive(Clone)]
pub struct SecretEntry {
    /// The bytes mixed in at handshake step 5.
    pub secret: Zeroizing<Vec<u8>>,
    /// Remaining uses; `None` for unlimited. A use is counted when a
    /// session's first data packet authenticates.
    pub uses: Option<u32>,
    /// The initiator's full link key, if known (pairing), so the response
    /// encapsulates to it. If set, only this key may use the secret.
    pub peer_link_key: Option<HybridPublicKey>,
    /// Who the initiator must prove to be.
    pub expected: ExpectedPeer,
}

impl SecretEntry {
    /// A single-use secret.
    pub fn new(secret: &[u8]) -> SecretEntry {
        SecretEntry {
            secret: Zeroizing::new(secret.to_vec()),
            uses: Some(1),
            peer_link_key: None,
            expected: ExpectedPeer::default(),
        }
    }
}

/// Endpoint events.
#[derive(Clone, Debug)]
pub enum EndpointEvent {
    /// A session completed its handshake, proofs, and first rekey.
    Established {
        /// Peer static key.
        peer_static: [u8; 32],
        /// Peer identity, if it has one.
        identity: Option<PeerIdentity>,
        /// Whether this device initiated it.
        initiator: bool,
    },
    /// A session closed.
    Closed {
        /// Peer static key.
        peer_static: [u8; 32],
        /// Why.
        reason: CloseReason,
    },
    /// The peer reset a stream this device opened, saying it does not know
    /// its service (reason 1) or its message (reason 2): its person is
    /// told what this device knows (`link.md#streams`, D158).
    NotKnown {
        /// Peer static key.
        peer_static: [u8; 32],
        /// The stream's service.
        service: crate::frame::Service,
        /// 1 or 2.
        reason: u64,
    },
}

struct Attempt {
    target: Target,
    path: Path,
    tx: Mutex<Option<oneshot::Sender<Arc<SessionInner>>>>,
    resend: Notify,
}

struct PendingEntry {
    init: PendingInitiation,
    attempt: Arc<Attempt>,
}

#[derive(Default)]
struct State {
    sessions: HashMap<u32, Arc<SessionInner>>,
    pending: HashMap<u32, PendingEntry>,
    secrets: BTreeMap<u64, SecretEntry>,
    next_secret_id: u64,
    /// The last counter taken from each static key (`link.md#handshake`).
    taken: HashMap<[u8; 32], u64>,
    last_counter: u64,
}

pub(crate) struct EndpointInner {
    config: EndpointConfig,
    allow_restore: AtomicBool,
    identity: RwLock<Option<LocalIdentity>>,
    mac1_key: [u8; 32],
    state: Mutex<State>,
    accept_tx: mpsc::UnboundedSender<Session>,
    accept_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Session>>,
    events: broadcast::Sender<EndpointEvent>,
    udp: Option<Arc<Udp>>,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    tasks: Mutex<Vec<AbortHandle>>,
    closed: AtomicBool,
    weak: Weak<EndpointInner>,
    /// Sessions with readers to wake at the end of a carrier batch.
    deferred: Mutex<Vec<Arc<SessionInner>>>,
    /// The channels this device forwards, as a host.
    relays: Mutex<HashMap<u32, Relay>>,
    /// Where probes and their answers go (`hosts.md#probe`), if anyone
    /// takes them.
    probes: Mutex<Option<mpsc::Sender<Probe>>>,
}

/// A probe or probe answer as it came, and where from.
pub type Probe = (Vec<u8>, SocketAddr);

/// How many probes may wait to be looked at; more are dropped.
const PROBES_WAITING: usize = 256;

/// Waits until an attempt should stop, if it can be told to.
async fn given_up(give_up: &mut Option<watch::Receiver<bool>>) {
    match give_up {
        Some(g) => {
            let _ = g.wait_for(|stop| *stop).await;
        }
        None => std::future::pending().await,
    }
}

/// A channel a host forwards.
struct Relay {
    a: Session,
    b: Session,
    /// Bytes it may still forward, if it has a limit.
    budget: Option<Arc<AtomicU64>>,
}

impl Relay {
    /// Takes `n` bytes from the budget, if there is room for them.
    // The newest Rust calls `fetch_update` `try_update`, which the oldest
    // one this builds with does not have.
    #[allow(deprecated)]
    fn spend(&self, n: usize) -> bool {
        let Some(b) = &self.budget else {
            return true;
        };
        let n = n as u64;
        b.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
            left.checked_sub(n)
        })
        .is_ok()
    }

    /// Where a packet from `from` goes, by the paths the two sessions are on
    /// now: a device behind a NAT can move. Nothing goes on from a path that
    /// does not belong to the channel.
    fn other_side(&self, from: &Path) -> Option<Path> {
        if self.a.is_closed() || self.b.is_closed() {
            return None;
        }
        let (a, b) = (self.a.path(), self.b.path());
        if a.same(from) {
            Some(b)
        } else if b.same(from) {
            Some(a)
        } else {
            None
        }
    }
}

/// Forwards carrier packets to the endpoint without keeping it alive.
struct WeakIngress(Weak<EndpointInner>);

impl Ingress for WeakIngress {
    fn ingress(&self, packet: &mut [u8], path: &Path) {
        if let Some(ep) = self.0.upgrade() {
            ep.handle_packet(packet, path);
        }
    }

    fn flush(&self) {
        if let Some(ep) = self.0.upgrade() {
            let list = std::mem::take(&mut *lock(&ep.deferred));
            for s in list {
                s.flush_wakes();
            }
        }
    }
}

/// A stream another carrier opened, carrying packets for an endpoint
/// ([`Endpoint::attach`]).
#[derive(Clone)]
pub struct Attached {
    path: Path,
}

impl Attached {
    /// Ends the stream, once what was sent has gone.
    pub fn close(&self) {
        self.path.close();
    }

    /// Whether the stream has ended.
    pub fn is_closed(&self) -> bool {
        self.path.is_closed()
    }

    /// Whether `s` runs over this stream now.
    pub fn carries(&self, s: &Session) -> bool {
        s.path().same(&self.path)
    }
}

/// A link endpoint: one device's listening and connecting point.
#[derive(Clone)]
pub struct Endpoint {
    inner: Arc<EndpointInner>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("udp", &self.inner.udp_addr)
            .field("tcp", &self.inner.tcp_addr)
            .finish()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Endpoint {
    /// Binds the carriers and starts answering handshakes.
    pub async fn bind(config: EndpointConfig, bind: Bind) -> std::io::Result<Endpoint> {
        let udp = match bind.udp {
            Some(a) => Some(Arc::new(Udp::new(
                UdpSocket::bind(a).await?,
                config.udp_gateway,
            ))),
            None => None,
        };
        let tcp = match bind.tcp {
            Some(a) => Some(TcpListener::bind(a).await?),
            None => None,
        };
        let udp_addr = udp.as_ref().map(|u| u.local_addr()).transpose()?;
        let tcp_addr = tcp.as_ref().map(|t| t.local_addr()).transpose()?;
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (events, _) = broadcast::channel(256);
        let mac1_key = packet::mac1_key(config.link_key.public_key().x25519());
        let identity = RwLock::new(config.identity.clone());
        let inner = Arc::new_cyclic(|weak| EndpointInner {
            allow_restore: AtomicBool::new(config.allow_restore),
            config,
            identity,
            mac1_key,
            state: Mutex::new(State {
                next_secret_id: 1,
                ..Default::default()
            }),
            accept_tx,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            events,
            udp: udp.clone(),
            udp_addr,
            tcp_addr,
            tasks: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            weak: weak.clone(),
            deferred: Mutex::new(Vec::new()),
            relays: Mutex::new(HashMap::new()),
            probes: Mutex::new(None),
        });
        if let Some(u) = udp {
            let h = spawn_udp(u, Arc::new(WeakIngress(Arc::downgrade(&inner))));
            lock(&inner.tasks).push(h.abort_handle());
        }
        if let Some(l) = tcp {
            let weak = Arc::downgrade(&inner);
            let h = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = l.accept().await else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let Some(ep) = weak.upgrade() else { break };
                    let (_, abort) = spawn_tcp(stream, Arc::new(WeakIngress(weak.clone())));
                    ep.track(abort);
                }
            });
            lock(&inner.tasks).push(h.abort_handle());
        }
        Ok(Endpoint { inner })
    }

    /// Probes and probe answers that come in over UDP, with where each came
    /// from (`hosts.md#probe`). Only the latest receiver gets them; until
    /// one is taken they are dropped, as are any beyond what waits.
    pub fn probes(&self) -> mpsc::Receiver<Probe> {
        let (tx, rx) = mpsc::channel(PROBES_WAITING);
        *lock(&self.inner.probes) = Some(tx);
        rx
    }

    /// Sends a probe or an answer over UDP, outside any session.
    pub fn send_probe(&self, packet: &[u8], to: SocketAddr) {
        if let Some(u) = &self.inner.udp {
            u.try_send_to(packet, to);
        }
    }

    /// The bound UDP address.
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.inner.udp_addr
    }

    /// The bound TCP address.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.inner.tcp_addr
    }

    /// This device's link public key.
    pub fn link_key(&self) -> &HybridPublicKey {
        self.inner.config.link_key.public_key()
    }

    /// Sets (or clears) this device's identity for future sessions, e.g.
    /// once a newly paired device has been added to a log.
    pub fn set_identity(&self, identity: Option<LocalIdentity>) {
        *self
            .inner
            .identity
            .write()
            .unwrap_or_else(|e| e.into_inner()) = identity;
    }

    /// Sets [`EndpointConfig::allow_restore`]. Sessions open now stay
    /// open.
    pub fn set_allow_restore(&self, allow: bool) {
        self.inner.allow_restore.store(allow, Ordering::Relaxed);
    }

    /// Registers a secret (invitation, pairing key, token secret).
    /// Returns its id.
    pub fn add_secret(&self, entry: SecretEntry) -> u64 {
        let mut s = lock(&self.inner.state);
        let id = s.next_secret_id;
        s.next_secret_id += 1;
        s.secrets.insert(id, entry);
        id
    }

    /// Withdraws a secret.
    pub fn remove_secret(&self, id: u64) {
        lock(&self.inner.state).secrets.remove(&id);
    }

    /// The last counter taken from a static key (`link.md#handshake`): an
    /// initiation with one no greater is dropped. A daemon keeps these and
    /// restores them with [`set_taken_counter`](Endpoint::set_taken_counter).
    pub fn taken_counter(&self, static_x25519: &[u8; 32]) -> Option<u64> {
        lock(&self.inner.state).taken.get(static_x25519).copied()
    }

    /// The last counter taken from every static key the directory knows, to
    /// be kept: without them a recorded initiation would be answered once
    /// more after a restart.
    pub fn taken_counters(&self) -> Vec<([u8; 32], u64)> {
        let taken = lock(&self.inner.state).taken.clone();
        let dir = &self.inner.config.directory;
        let known = |k: &[u8; 32]| dir.link_key(k).is_some();
        taken.into_iter().filter(|(k, _)| known(k)).collect()
    }

    /// Restores the last counter taken from a static key.
    pub fn set_taken_counter(&self, static_x25519: [u8; 32], counter: u64) {
        let mut s = lock(&self.inner.state);
        let e = s.taken.entry(static_x25519).or_insert(0);
        *e = (*e).max(counter);
    }

    /// The last initiation counter used; persist it and restore with
    /// [`set_last_counter`](Endpoint::set_last_counter).
    pub fn last_counter(&self) -> u64 {
        lock(&self.inner.state).last_counter
    }

    /// Restores the last initiation counter.
    pub fn set_last_counter(&self, c: u64) {
        let mut s = lock(&self.inner.state);
        s.last_counter = s.last_counter.max(c);
    }

    /// Subscribes to endpoint events.
    pub fn events(&self) -> broadcast::Receiver<EndpointEvent> {
        self.inner.events.subscribe()
    }

    /// Waits for the next session a peer opened (after its handshake,
    /// proofs, and first rekey). `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<Session> {
        let mut rx = self.inner.accept_rx.lock().await;
        loop {
            let s = rx.recv().await?;
            if !s.is_closed() {
                return Some(s);
            }
        }
    }

    /// The open sessions.
    pub fn sessions(&self) -> Vec<Session> {
        lock(&self.inner.state)
            .sessions
            .values()
            .filter(|s| s.lock().established)
            .map(|s| Session { inner: s.clone() })
            .collect()
    }

    /// Re-checks every session's peer proof against the directory, closing
    /// sessions whose peer key is no longer effective
    /// (`link.md#identity-binding`).
    pub fn recheck_peers(&self) {
        for s in self.sessions() {
            s.recheck_identity();
        }
    }

    /// As a host, forwards what arrives on `channel` from either session's
    /// path to the other's (`hosts.md#relay`). The sessions are the two
    /// devices' sessions with this one; what they send each other through
    /// it is end to end, and this device cannot read it.
    pub fn relay_open(&self, channel: u32, a: &Session, b: &Session) {
        self.relay_open_within(channel, a, b, None);
    }

    /// [`relay_open`](Self::relay_open), forwarding at most what is left of
    /// `budget`, in bytes, where there is one: a packet it has no room for
    /// is dropped. The budget may be shared by several channels.
    pub fn relay_open_within(
        &self,
        channel: u32,
        a: &Session,
        b: &Session,
        budget: Option<Arc<AtomicU64>>,
    ) {
        let relay = Relay {
            a: a.clone(),
            b: b.clone(),
            budget,
        };
        lock(&self.inner.relays).insert(channel, relay);
    }

    /// Stops forwarding `channel`.
    pub fn relay_close(&self, channel: u32) {
        lock(&self.inner.relays).remove(&channel);
    }

    /// Opens a session: handshake, device proofs, and the first rekey.
    pub async fn connect(&self, target: Target) -> Result<Session, LinkError> {
        let ep = &self.inner;
        if ep.closed.load(Ordering::Relaxed) {
            return Err(LinkError::Closed(CloseReason::EndpointClosed));
        }
        let limit = target.within.unwrap_or(ep.config.connect_timeout);
        let deadline = tokio::time::Instant::now() + limit;
        let path = match (&target.through, target.carrier) {
            (Some((host, channel)), _) => Path::Relayed {
                via: Box::new(host.path()),
                channel: *channel,
            },
            (None, CarrierKind::Udp) => {
                let socket = ep.udp.clone().ok_or(LinkError::NoCarrier)?;
                Path::Udp {
                    socket,
                    addr: target.addr,
                }
            }
            (None, CarrierKind::Tcp) => {
                let stream = tokio::time::timeout_at(deadline, TcpStream::connect(target.addr))
                    .await
                    .map_err(|_| LinkError::Timeout)??;
                let (path, abort) = spawn_tcp(stream, Arc::new(WeakIngress(Arc::downgrade(ep))));
                ep.track(abort);
                path
            }
            // A stream another carrier opened goes through `connect_on`.
            (None, CarrierKind::Ble) => return Err(LinkError::NoCarrier),
        };
        self.handshake_on(path, target, deadline, true).await
    }

    /// Adds a path to an established session (`link.md#paths-and-roaming`):
    /// over UDP to `addr`, or, with `through`, through a host's relay
    /// channel. The path is validated and kept beside the session's others,
    /// and traffic goes on whichever has the lowest round trip. A path over
    /// a carrier that delivers reliably when the session's does not (TCP
    /// beside UDP), or the other way, is not taken: returns false.
    pub fn add_path(
        &self,
        session: &Session,
        addr: SocketAddr,
        through: Option<(&Session, u32)>,
    ) -> Result<bool, LinkError> {
        let path = match through {
            Some((host, channel)) => Path::Relayed {
                via: Box::new(host.path()),
                channel,
            },
            None => Path::Udp {
                socket: self.inner.udp.clone().ok_or(LinkError::NoCarrier)?,
                addr,
            },
        };
        Ok(session.probe_path(path))
    }

    /// Starts carrying packets on a stream another carrier opened, an
    /// L2CAP channel (`carriers/ble.md`), each prefixed by its length as
    /// over TCP. A peer may open a session over it, as over any carrier,
    /// and this device may with [`connect_on`](Self::connect_on).
    /// `label` names the other end in logs.
    pub fn attach<S: CarrierStream>(
        &self,
        stream: S,
        carrier: CarrierKind,
        label: impl Into<String>,
    ) -> Attached {
        let ingress = Arc::new(WeakIngress(Arc::downgrade(&self.inner)));
        let (path, abort) = spawn_stream(stream, None, carrier, label.into(), ingress);
        self.inner.track(abort);
        Attached { path }
    }

    /// Opens a session over a stream [`attach`](Self::attach)ed: the
    /// target's address and carrier are not used. Several attempts may
    /// share one stream, to devices whose keys are known but not which of
    /// them is at the other end: only the one whose key it is answers. A
    /// failure leaves the stream open, for the others.
    pub async fn connect_on(&self, on: &Attached, target: Target) -> Result<Session, LinkError> {
        if self.inner.closed.load(Ordering::Relaxed) {
            return Err(LinkError::Closed(CloseReason::EndpointClosed));
        }
        if on.path.is_closed() {
            return Err(LinkError::Closed(CloseReason::Carrier));
        }
        let limit = target.within.unwrap_or(self.inner.config.connect_timeout);
        let deadline = tokio::time::Instant::now() + limit;
        self.handshake_on(on.path.clone(), target, deadline, false)
            .await
    }

    async fn handshake_on(
        &self,
        path: Path,
        target: Target,
        deadline: tokio::time::Instant,
        own_path: bool,
    ) -> Result<Session, LinkError> {
        let ep = &self.inner;
        let mut give_up = target.give_up.clone();
        let (tx, mut rx) = oneshot::channel();
        let attempt = Arc::new(Attempt {
            target,
            path: path.clone(),
            tx: Mutex::new(Some(tx)),
            resend: Notify::new(),
        });
        let mut indexes = Vec::new();
        let result = loop {
            let (index, pkt) = match ep.new_initiation(&attempt) {
                Ok(x) => x,
                Err(e) => break Err(e),
            };
            indexes.push(index);
            let _ = path.send(bytes::Bytes::copy_from_slice(&pkt[..])).await;
            // Nothing is lost on a reliable path, but an initiation that
            // comes after a later one of this device's, by another path, is
            // dropped for its counter (`link.md#handshake`).
            let wait = match path.is_reliable() {
                true => ep.config.handshake_retry * 4,
                false => ep.config.handshake_retry,
            };
            let retry = (tokio::time::Instant::now() + wait).min(deadline);
            tokio::select! {
                r = &mut rx => break r.map_err(|_| LinkError::Timeout),
                _ = attempt.resend.notified() => continue,
                _ = given_up(&mut give_up) => break Err(LinkError::Timeout),
                _ = tokio::time::sleep_until(retry) => {
                    if tokio::time::Instant::now() >= deadline {
                        break Err(LinkError::Timeout);
                    }
                }
            }
        };
        {
            let mut s = lock(&ep.state);
            for i in indexes {
                s.pending.remove(&i);
            }
        }
        let inner = match result {
            Ok(inner) => inner,
            Err(e) => {
                if own_path {
                    path.close();
                }
                return Err(e);
            }
        };
        let session = Session { inner };
        match tokio::time::timeout_at(deadline, session.wait_admitted()).await {
            Ok(Ok(())) => Ok(session),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                session.close("timeout");
                Err(LinkError::Timeout)
            }
        }
    }

    /// Closes every session and stops listening.
    pub fn close(&self) {
        self.inner.shutdown();
    }

    /// Closes like [`close`](Self::close), but first waits, at most
    /// `limit`, for every session to hand its `close` frame to its
    /// carrier, and a moment for the carrier to write it. A process that
    /// exits right after `close` sends nothing, and its peers keep a dead
    /// session until it times out.
    pub async fn close_gracefully(&self, limit: Duration) {
        let inner = &self.inner;
        if inner.close_sessions() {
            let deadline = tokio::time::Instant::now() + limit;
            // A session leaves the table once its driver has sent the
            // close frame.
            while !lock(&inner.state).sessions.is_empty() && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Carrier writers flush as soon as their queues drain.
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        inner.stop_carriers();
    }
}

impl Drop for EndpointInner {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl EndpointInner {
    fn shutdown(&self) {
        if self.close_sessions() {
            self.stop_carriers();
        }
    }

    /// Stops taking packets and closes every session, each sending its
    /// peer a `close` frame. False if the endpoint was closed already.
    /// Keeps a connection's task to stop with the endpoint.
    fn track(&self, task: AbortHandle) {
        let mut tasks = lock(&self.tasks);
        tasks.retain(|t| !t.is_finished());
        tasks.push(task);
    }

    fn close_sessions(&self) -> bool {
        if self.closed.swap(true, Ordering::Relaxed) {
            return false;
        }
        let sessions: Vec<Arc<SessionInner>> =
            lock(&self.state).sessions.values().cloned().collect();
        for s in sessions {
            let events = {
                let mut c = s.lock();
                c.close_local(CloseReason::EndpointClosed);
                c.drain_events()
            };
            s.handle_events(events);
        }
        true
    }

    fn stop_carriers(&self) {
        // Give drivers a moment to send close frames, then stop carriers.
        let tasks: Vec<AbortHandle> = std::mem::take(&mut *lock(&self.tasks));
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                for t in tasks {
                    t.abort();
                }
            });
        } else {
            for t in tasks {
                t.abort();
            }
        }
    }

    fn identity(&self) -> Option<LocalIdentity> {
        self.identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn new_index(s: &State) -> u32 {
        loop {
            let i = u32::from_le_bytes(random_bytes::<4>());
            if i != 0 && !s.sessions.contains_key(&i) && !s.pending.contains_key(&i) {
                return i;
            }
        }
    }

    fn new_initiation(
        &self,
        attempt: &Arc<Attempt>,
    ) -> Result<(u32, Box<[u8; INITIATION_LEN]>), LinkError> {
        let mut s = lock(&self.state);
        let index = Self::new_index(&s);
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let counter = (s.last_counter + 1).max(now_ms);
        s.last_counter = counter;
        let t = &attempt.target;
        let params = InitiationParams {
            local: &self.config.link_key,
            remote_x25519: t.peer_x25519,
            remote_kem: t.peer_kem.as_ref(),
            secret: t.secret.as_deref().map(|v| &v[..]),
            counter,
            sender_index: index,
        };
        let e = Zeroizing::new(random_bytes::<32>());
        let init = handshake::initiate(&params, &e, random_bytes(), |k| k.encapsulate())
            .map_err(|_| LinkError::Rejected)?;
        let pkt = Box::new(*init.packet());
        s.pending.insert(
            index,
            PendingEntry {
                init,
                attempt: attempt.clone(),
            },
        );
        Ok((index, pkt))
    }

    pub(crate) fn remove_session(&self, index: u32) {
        lock(&self.state).sessions.remove(&index);
    }

    fn handle_packet(&self, pkt: &mut [u8], path: &Path) {
        if self.closed.load(Ordering::Relaxed) || pkt.is_empty() {
            return;
        }
        match pkt[0] {
            packet::TYPE_DATA => {
                if pkt.len() < packet::DATA_MIN_LEN {
                    return;
                }
                let idx = packet::read_u32(pkt, 4);
                let s = lock(&self.state).sessions.get(&idx).cloned();
                if let Some(s) = s {
                    if s.recv(pkt, path) {
                        let mut d = lock(&self.deferred);
                        if !d.iter().any(|x| Arc::ptr_eq(x, &s)) {
                            d.push(s);
                        }
                    }
                }
            }
            packet::TYPE_INITIATION => self.on_initiation(pkt, path),
            packet::TYPE_RESPONSE => self.on_response(pkt, path),
            packet::TYPE_PROBE | packet::TYPE_PROBE_ANSWER => {
                // Over UDP only: never relayed, never over TCP.
                if let Path::Udp { addr, .. } = path {
                    if let Some(tx) = lock(&self.probes).as_ref() {
                        let _ = tx.try_send((pkt.to_vec(), *addr));
                    }
                }
            }
            packet::TYPE_RELAYED => {
                if let Some((channel, _)) = packet::parse_relayed(pkt) {
                    // As the host: on to the other side, as it came.
                    if let Some(relay) = lock(&self.relays).get(&channel) {
                        if let Some(to) = relay.other_side(path) {
                            if relay.spend(pkt.len()) {
                                to.try_send(bytes::Bytes::copy_from_slice(pkt));
                            }
                        }
                        return;
                    }
                    let relayed = Path::Relayed {
                        via: Box::new(path.clone()),
                        channel,
                    };
                    let inner = &mut pkt[packet::RELAY_HEADER_LEN..];
                    if inner.first() != Some(&packet::TYPE_RELAYED) {
                        self.handle_packet(inner, &relayed);
                    }
                }
            }
            _ => {}
        }
    }

    fn on_initiation(&self, pkt: &mut [u8], path: &Path) {
        if pkt.len() != INITIATION_LEN || !packet::check_mac1(pkt, init::MAC1, &self.mac1_key) {
            return; // Silence.
        }
        let now = Instant::now();
        // Candidate secrets.
        let secrets: Vec<(u64, SecretEntry)> = lock(&self.state)
            .secrets
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        let secret_bytes: Vec<&[u8]> = secrets.iter().map(|(_, e)| &e.secret[..]).collect();
        let dir = &self.config.directory;
        let allow_restore = self.allow_restore.load(Ordering::Relaxed);
        let Ok(recv) = handshake::receive_initiation(
            &self.config.link_key,
            pkt,
            |k| allow_restore || dir.link_key(k).is_some() || dir.removed_link_key(k).is_some(),
            &secret_bytes,
            allow_restore,
        ) else {
            return; // Silence.
        };
        let secret = recv.secret.map(|i| &secrets[i]);
        // Admission and the initiator's full key.
        // a removed device is let make its claim, to be told (D287)
        let known = dir
            .link_key_to_answer(&recv.initiator_static)
            .or_else(|| dir.removed_link_key(&recv.initiator_static));
        let (admission, initiator_key) = match secret {
            Some((id, entry)) => {
                if let Some(k) = &entry.peer_link_key {
                    if *k.x25519() != recv.initiator_static {
                        return;
                    }
                }
                (
                    Admission::Secret {
                        id: *id,
                        expected: entry.expected.clone(),
                    },
                    entry.peer_link_key.clone().or(known),
                )
            }
            None if known.is_some() && recv.initiation_kem => (Admission::Known, known),
            None => (Admission::Restore, known),
        };
        // The counter must exceed the last one taken, and is taken: it is
        // the initiator's own (D336).
        let mut st = lock(&self.state);
        let taken = st.taken.get(&recv.initiator_static);
        if taken.is_some_and(|c| recv.counter <= *c) {
            return;
        }
        st.taken.insert(recv.initiator_static, recv.counter);
        let index = Self::new_index(&st);
        let counter = recv.counter;
        let initiator_static = recv.initiator_static;
        let remote_index = recv.sender_index;
        let f = Zeroizing::new(random_bytes::<32>());
        let Ok((keys, response)) = handshake::respond(
            recv,
            initiator_key.as_ref().map(|k| k.kem()),
            index,
            &f,
            |k| k.encapsulate(),
        ) else {
            return;
        };
        let signals = Arc::new(Signals::default());
        let conn = Conn::new(
            ConnParams {
                role: Role::Responder,
                local_index: index,
                remote_index,
                keys,
                peer_static: initiator_static,
                encapsulated: initiator_key.is_some(),
                peer_link_key: initiator_key,
                local_identity: self.identity(),
                directory: self.config.directory.clone(),
                admission,
                path: path.clone(),
                initiation_counter: counter,
                config: self.config.session.clone(),
                signals: signals.clone(),
            },
            now,
        );
        let inner = Arc::new(SessionInner {
            conn: Mutex::new(conn),
            signals,
            local_index: index,
            peer_static: initiator_static,
            role: Role::Responder,
            endpoint: self.weak.clone(),
        });
        st.sessions.insert(index, inner.clone());
        drop(st);
        tokio::spawn(drive(inner));
        path.try_send(bytes::Bytes::copy_from_slice(&response[..]));
    }

    fn on_response(&self, pkt: &mut [u8], path: &Path) {
        if pkt.len() != RESPONSE_LEN || !packet::check_mac1(pkt, resp::MAC1, &self.mac1_key) {
            return;
        }
        let idx = packet::read_u32(pkt, resp::RECEIVER);
        let entry = {
            let mut s = lock(&self.state);
            // Only the first response for an attempt counts.
            match s.pending.get(&idx) {
                Some(e) if lock(&e.attempt.tx).is_some() => s.pending.remove(&idx),
                _ => None,
            }
        };
        let Some(PendingEntry { init, attempt }) = entry else {
            return;
        };
        let counter = packet::read_u64(init.packet(), init::COUNTER);
        let Ok(done) = handshake::finish_initiation(init, &self.config.link_key, pkt) else {
            return;
        };
        let t = &attempt.target;
        let admission = if t.secret.is_some() {
            Admission::Secret {
                id: 0,
                expected: t.expected.clone(),
            }
        } else if t.restore {
            Admission::Restore
        } else {
            Admission::Known
        };
        let peer_link_key = t
            .peer_kem
            .clone()
            .map(|k| HybridPublicKey::new(t.peer_x25519, k))
            .or_else(|| self.config.directory.link_key(&t.peer_x25519));
        let now = Instant::now();
        let signals = Arc::new(Signals::default());
        // The path the response came on (equal to the attempt's path).
        let path = if path.same(&attempt.path) {
            attempt.path.clone()
        } else {
            path.clone()
        };
        let conn = Conn::new(
            ConnParams {
                role: Role::Initiator,
                local_index: idx,
                remote_index: done.remote_index,
                keys: done.keys,
                peer_static: t.peer_x25519,
                peer_link_key,
                encapsulated: t.peer_kem.is_some(),
                local_identity: self.identity().filter(|_| !t.anonymous),
                directory: self.config.directory.clone(),
                admission,
                path,
                initiation_counter: counter,
                config: self.config.session.clone(),
                signals: signals.clone(),
            },
            now,
        );
        let inner = Arc::new(SessionInner {
            conn: Mutex::new(conn),
            signals,
            local_index: idx,
            peer_static: t.peer_x25519,
            role: Role::Initiator,
            endpoint: self.weak.clone(),
        });
        lock(&self.state).sessions.insert(idx, inner.clone());
        tokio::spawn(drive(inner.clone()));
        let tx = lock(&attempt.tx).take();
        if let Some(tx) = tx {
            let _ = tx.send(inner);
        }
    }

    pub(crate) fn on_session_event(&self, s: &Arc<SessionInner>, e: ConnEvent) {
        match e {
            ConnEvent::Confirmed => {
                let admission = s.lock().admission.clone();
                let mut st = lock(&self.state);
                if let Admission::Secret { id, .. } = admission {
                    if let Some(entry) = st.secrets.get_mut(&id) {
                        if let Some(u) = &mut entry.uses {
                            *u = u.saturating_sub(1);
                            if *u == 0 {
                                st.secrets.remove(&id);
                            }
                        }
                    }
                }
            }
            ConnEvent::Established => {
                if !self.supersede(s) {
                    return;
                }
                // Only now may `connect` return it: a session that loses
                // to a simultaneous one must never reach the caller.
                s.lock().admitted = true;
                s.signals.state.notify_waiters();
                let identity = s.lock().peer_identity;
                let _ = self.events.send(EndpointEvent::Established {
                    peer_static: s.peer_static,
                    identity,
                    initiator: s.role == Role::Initiator,
                });
                if s.role == Role::Responder {
                    let _ = self.accept_tx.send(Session { inner: s.clone() });
                }
            }
            ConnEvent::NotKnown { service, reason } => {
                let _ = self.events.send(EndpointEvent::NotKnown {
                    peer_static: s.peer_static,
                    service,
                    reason,
                });
            }
            ConnEvent::Closed(reason) => {
                let _ = self.events.send(EndpointEvent::Closed {
                    peer_static: s.peer_static,
                    reason,
                });
            }
        }
    }

    /// When a session with a peer is established while another is open:
    /// a newer session from the same initiator (by its counter, which is the
    /// same at both ends) replaces the older one; of
    /// two simultaneous sessions (established within 10 seconds of each
    /// other), the one initiated by the device with the smaller static key
    /// survives (`link.md#identity-binding`), unless one of them was opened
    /// with a secret. Its initiator opened it on purpose while the other
    /// was open, to take up an invitation (D109, two contacts reaching each
    /// other again), and both ends know a secret was used: of one such and
    /// an ordinary one, it survives, whatever the keys; of two, the one
    /// whose initiation came later by its counter (milliseconds since 1970
    /// by its initiator's clock), as both ends read it, and of two with one
    /// counter, the smaller key's.
    /// Returns whether `new` survives.
    fn supersede(&self, new: &Arc<SessionInner>) -> bool {
        let others: Vec<Arc<SessionInner>> = lock(&self.state)
            .sessions
            .values()
            .filter(|o| o.local_index != new.local_index && o.peer_static == new.peer_static)
            .cloned()
            .collect();
        let local_static = *self.config.link_key.public_key().x25519();
        let initiator_static = |s: &SessionInner| match s.role {
            Role::Initiator => local_static,
            Role::Responder => s.peer_static,
        };
        // Through a host, over Bluetooth (which holds only while the two
        // are in range), direct over IP: the better wins.
        let rank = |p: &Path| {
            if p.is_relayed() {
                0
            } else if p.carrier() == Some(CarrierKind::Ble) {
                1
            } else {
                2
            }
        };
        let secret = |c: &Conn| matches!(c.admission, Admission::Secret { .. });
        let (new_at, new_rank, new_secret, new_counter) = {
            let c = new.lock();
            (
                c.established_at,
                rank(&c.path),
                secret(&c),
                c.initiation_counter,
            )
        };
        let mut survives = true;
        for o in &others {
            let o = o.clone();
            let (o_est, o_at, o_rank, o_secret, o_counter) = {
                let c = o.lock();
                let established = c.established && !c.is_closed();
                let at = c.established_at;
                (
                    established,
                    at,
                    rank(&c.path),
                    secret(&c),
                    c.initiation_counter,
                )
            };
            if !o_est {
                continue;
            }
            let simultaneous = o.role != new.role
                && match (o_at, new_at) {
                    (Some(a), Some(b)) => {
                        a.max(b).duration_since(a.min(b)) < Duration::from_secs(10)
                    }
                    _ => false,
                };
            let loser = if o_rank != new_rank {
                // A direct session beats one through a host, and one over IP
                // one over Bluetooth, whichever came first, and both ends can
                // tell which that is.
                if new_rank < o_rank {
                    new.clone()
                } else {
                    o.clone()
                }
            } else if simultaneous && o_secret != new_secret {
                // A session opened with a secret is not one of two that
                // crossed: an ordinary one set up just before it would
                // otherwise close it, and the invitation it carries with
                // it, by the order of the keys.
                if new_secret {
                    o.clone()
                } else {
                    new.clone()
                }
            } else if simultaneous && new_secret && o_counter != new_counter {
                // Two invitations taken up one after the other, each way:
                // the later is the one its person is waiting on.
                if o_counter < new_counter {
                    o.clone()
                } else {
                    new.clone()
                }
            } else if simultaneous {
                if initiator_static(&o) < initiator_static(new) {
                    new.clone()
                } else {
                    o.clone()
                }
            } else if o.role == new.role && new_counter < o_counter {
                // Two from one initiator, as when it tries several paths at
                // once: the newer is the one it began later, by its counter,
                // which both ends read. The one established last need not be
                // the same at both, and each would then close the other's.
                new.clone()
            } else {
                o.clone()
            };
            if loser.local_index == new.local_index {
                survives = false;
            }
            let events = {
                let mut c = loser.lock();
                c.close_local(CloseReason::Replaced);
                c.drain_events()
            };
            for e in events {
                if let ConnEvent::Closed(reason) = e {
                    let _ = self.events.send(EndpointEvent::Closed {
                        peer_static: loser.peer_static,
                        reason,
                    });
                }
            }
            if !survives {
                break;
            }
        }
        if survives {
            self.relay_over(new);
            // Those the other end closed first for this one, too.
            for old in others {
                let reason = old.lock().close.clone();
                if reason.is_some_and(|r| r.is_replaced()) {
                    self.go_through(&old, new);
                }
            }
        }
        survives
    }

    /// The channels this device forwards for the peer of `new` go on over
    /// it: a channel is between two devices, not between the sessions it
    /// was opened on, and what runs through it must not end because one of
    /// them made a newer session with this one. A device reached through a
    /// host itself is not relayed for (`hosts.md#help-from-a-persons-own-devices`).
    fn relay_over(&self, new: &Arc<SessionInner>) {
        if new.lock().path.is_relayed() {
            return;
        }
        for relay in lock(&self.relays).values_mut() {
            for end in [&mut relay.a, &mut relay.b] {
                if end.inner.peer_static == new.peer_static
                    && end.inner.local_index != new.local_index
                {
                    *end = Session { inner: new.clone() };
                }
            }
        }
    }

    /// The other end of [`relay_over`](Self::relay_over): what this device
    /// sends through the host `old` was with goes by the way `new` goes,
    /// where that is another (a new TCP stream, or UDP after TCP).
    fn go_through(&self, old: &Arc<SessionInner>, new: &Arc<SessionInner>) {
        let was = old.lock().path.clone();
        let is = new.lock().path.clone();
        if is.is_relayed() || is.same(&was) {
            return;
        }
        let all: Vec<Arc<SessionInner>> = lock(&self.state).sessions.values().cloned().collect();
        for s in all {
            let mut c = s.lock();
            let channel = match &c.path {
                Path::Relayed { via, channel } if via.same(&was) => *channel,
                _ => continue,
            };
            let via = Box::new(is.clone());
            c.probe_path(Path::Relayed { via, channel }, Instant::now());
        }
    }
}
