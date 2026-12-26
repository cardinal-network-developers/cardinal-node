//! Exchanges of rateless reconciliation with push (`sync.md#reconciliation`,
//! D113), over a session's `sync` streams: the opener's side
//! ([`open`]) and the responder's ([`answer`]). The protocol's rules are
//! `cardinal_sync::exchange`'s; what this side chooses is here:
//!
//! - **Stripes.** An opener names each peer it reconciles a set with a
//!   different stripe: of the open sessions that share the set, sorted by
//!   key, this peer's place. With one such peer, stripe 0 of 1 capped at what
//!   this side takes unasked from that peer; with several, capped at about a
//!   round trip of the link (its congestion window), so a slow peer's push
//!   is a small head start and the bulk goes by `want`, following who
//!   answers (`sync.md#fetching-objects`).
//! - **Deferral.** An id one peer listed, in the stripe another peer is
//!   pushing, is fetched only once that push has ended, and only if still
//!   lacking.
//! - **What it pushes.** A push is an offer: a device that does not help
//!   others now (`conditions.rs`: not plugged in, or on a metered network)
//!   pushes nothing, and lists the rest, as it does for `push me`.
//!   Otherwise it pushes the stripe up to the cap, what it holds in full.
//! - **What it asks to be pushed.** `push me` only where this peer is the
//!   only one this side shares the set with; with several, what it lacks is
//!   spread over them as `want`s.
//!
//! A peer that sends op 1 or 5 runs software from before D113: this device
//! notes it ([`Exchanges::old_software`]) and ignores the message, as any
//! op it does not know, without ending the stream. So does one that resets,
//! as its software gave up on it (reason 0), an exchange this device opened
//! before saying anything: what software from before D113 does with op 6,
//! and the only sign of it a device being added gives, since it opens no
//! exchange until it has the log. The note is kept on disk
//! ([`Exchanges::load`]), so that it is said across a restart, until the
//! peer is seen speaking D113 (op 6 or 7).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cardinal_link::{Priority, Service, Session, Stream};
use cardinal_sync::exchange::{choose_push, first_symbols, Opener, Responder, Step, Tuning};
use cardinal_sync::{Id, Label, MemSet, Message, Status, Stripe, SyncError, RETIRED_OPS};
use tokio::io::AsyncWriteExt;

use crate::core::short;
use crate::daemon::{Daemon, PeerKind};
use crate::net::{
    from_value, ingest_from, is_someone_else, object_ids, patience, to_value, Access, Fetcher,
    INGEST_BATCH, MAX_MESSAGE,
};

/// What this side takes unasked in one exchange, as the push of a stripe
/// with no other peer: from someone else's device as many bytes as a list of
/// `MAX_WANTED` ordinary entries; from this person's own, 16 times that.
const PUSH_FROM_OTHERS: u64 = 256 << 20;
const PUSH_FROM_OWN: u64 = 4 << 30;

/// The most ids one `push me` names; the rest go by `want`.
const MOST_ASKED: usize = 16 * 1024;

/// What a round trip of a link is worth, in bytes, at least and at most,
/// for weighing lists against symbols.
const RTT_BYTES: (u64, u64) = (16 << 10, 256 << 10);

/// A stripe's cap with several peers: about a round trip of the link, its
/// congestion window, within these.
const STRIPE_CAP: (u64, u64) = (16 << 10, 8 << 20);

/// The exchanges this device has open, by set: which peers are pushing
/// which stripe to it, and the ids waiting for those pushes to end; and the
/// devices seen running software from before D113.
#[derive(Default)]
pub struct Exchanges {
    state: Mutex<State>,
    changed: tokio::sync::Notify,
    /// Where the devices seen running older software are kept.
    old_file: Mutex<Option<std::path::PathBuf>>,
}

/// An id an exchange listed, and the peer whose push it waits for.
type Waiting = (Id, [u8; 32]);

#[derive(Default)]
struct State {
    /// Per set: peers whose push to this device has not ended, by stripe.
    pushing: HashMap<Label, HashMap<[u8; 32], Stripe>>,
    /// Per exchange: the set, and ids its peer listed, each waiting for
    /// the push of the peer named beside it.
    deferred: HashMap<u64, (Label, Vec<Waiting>)>,
    /// The next exchange's number.
    next: u64,
    /// Devices seen running software from before D113, by link key.
    old: HashSet<[u8; 32]>,
    /// How each peer is asked for what this device lacks.
    flows: HashMap<[u8; 32], Flow>,
}

/// How a peer is asked for what this device lacks (`sync.md#fetching-objects`,
/// "the load follows who answers"): small batches, one at a time, until its
/// answers show it can take more. While each answer comes within [`QUICK`]
/// and two round trips, or at least half as fast as the best peer's lately,
/// the batch doubles up to 256 ids and then the window doubles up to the
/// most for its kind; an answer that does neither halves the batch and
/// leaves one in flight. So a peer on a slow link is asked for a little at
/// a time, and what it is not asked for yet comes from faster ones, as
/// their answers show they have it.
#[derive(Clone, Copy, Debug)]
pub struct Flow {
    /// Ids per batch.
    pub batch: usize,
    /// Batches in flight.
    pub window: usize,
    /// Bytes a second its answers came at, lately; 0 before any.
    rate: f64,
}

/// An answer this quick, beyond two round trips, shows a peer can be asked
/// for more.
const QUICK: Duration = Duration::from_millis(250);

/// The smallest batch.
const SMALL_BATCH: usize = 8;

impl Default for Flow {
    fn default() -> Self {
        Flow {
            batch: SMALL_BATCH,
            window: 1,
            rate: 0.0,
        }
    }
}

impl Exchanges {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `peer` pushes `stripe` of `label` to this device until
    /// [`push_ended`](Exchanges::push_ended).
    fn push_begins(&self, label: Label, peer: [u8; 32], stripe: Stripe) {
        self.lock()
            .pushing
            .entry(label)
            .or_default()
            .insert(peer, stripe);
    }

    /// `peer`'s push of `label` has ended, with its `decoded` or its
    /// stream: what waited on it may be fetched.
    fn push_ended(&self, label: &Label, peer: &[u8; 32]) {
        let mut s = self.lock();
        if let Some(p) = s.pushing.get_mut(label) {
            p.remove(peer);
            if p.is_empty() {
                s.pushing.remove(label);
            }
        }
        drop(s);
        self.changed.notify_waiters();
    }

    /// A number for an exchange, for what waits on it.
    fn number(&self) -> u64 {
        let mut s = self.lock();
        s.next += 1;
        s.next
    }

    /// Of `ids` that exchange `key` listed, those to fetch now; the rest, in
    /// the stripe a peer is pushing to this device (another peer, or the
    /// same one on another exchange), wait for that push to end.
    fn now_or_later(&self, label: Label, key: u64, ids: Vec<Id>) -> Vec<Id> {
        let mut s = self.lock();
        let Some(pushing) = s.pushing.get(&label) else {
            return ids;
        };
        let mut now = Vec::new();
        let mut later = Vec::new();
        for id in ids {
            match pushing
                .iter()
                .find(|(_, st)| st.holds(&id))
                .map(|(p, _)| *p)
            {
                Some(pusher) => later.push((id, pusher)),
                None => now.push(id),
            }
        }
        if !later.is_empty() {
            s.deferred
                .entry(key)
                .or_insert_with(|| (label, Vec::new()))
                .1
                .extend(later);
        }
        now
    }

    /// What exchange `key` listed whose pusher has finished since; and
    /// whether any of what it listed still waits.
    fn ready(&self, key: u64) -> (Vec<Id>, bool) {
        let mut s = self.lock();
        let Some((label, _)) = s.deferred.get(&key) else {
            return (Vec::new(), false);
        };
        let pushing: HashSet<[u8; 32]> = s
            .pushing
            .get(label)
            .map(|p| p.keys().copied().collect())
            .unwrap_or_default();
        let d = &mut s.deferred.get_mut(&key).expect("held").1;
        let (wait, go): (Vec<_>, Vec<_>) = d.drain(..).partition(|(_, p)| pushing.contains(p));
        *d = wait;
        let waiting = !d.is_empty();
        if !waiting {
            s.deferred.remove(&key);
        }
        (go.into_iter().map(|(id, _)| id).collect(), waiting)
    }

    /// Forgets what exchange `key` listed that still waits: it is over.
    fn forget(&self, key: u64) {
        self.lock().deferred.remove(&key);
    }

    /// How `peer` is asked now: ids per batch, and batches in flight, at
    /// most `most`.
    pub fn flow(&self, peer: &[u8; 32], most: usize) -> (usize, usize) {
        let f = self.lock().flows.get(peer).copied().unwrap_or_default();
        (f.batch, f.window.min(most).max(1))
    }

    /// `peer` answered a batch with `bytes` of objects in `took`, over a link
    /// whose round trip is `rtt`; or failed to (`None`).
    pub fn answered(
        &self,
        peer: [u8; 32],
        bytes: Option<usize>,
        took: Duration,
        rtt: Duration,
        most: usize,
    ) {
        let mut s = self.lock();
        let best = s.flows.values().map(|f| f.rate).fold(0.0, f64::max);
        let f = s.flows.entry(peer).or_default();
        let quick = match bytes {
            None => false,
            Some(n) => {
                let rate = n as f64 / took.as_secs_f64().max(1e-6);
                f.rate = if f.rate == 0.0 {
                    rate
                } else {
                    0.5 * f.rate + 0.5 * rate
                };
                took <= QUICK + 2 * rtt || f.rate >= best.max(f.rate) / 2.0
            }
        };
        if quick {
            if f.batch < cardinal_sync::MAX_WANT {
                f.batch = (f.batch * 2).min(cardinal_sync::MAX_WANT);
            } else {
                f.window = (f.window * 2).min(most.max(1));
            }
        } else {
            f.batch = (f.batch / 2).max(SMALL_BATCH);
            f.window = 1;
        }
    }

    /// Reads the devices seen running older software, kept in `path`, and
    /// keeps them there from now on. Called once, at start.
    pub fn load(&self, path: std::path::PathBuf) {
        let saved = std::fs::read(&path)
            .ok()
            .and_then(|b| cardinal_encoding::Record::decode(&b).ok())
            .and_then(|r| r.opt_list(1).ok().flatten().map(<[_]>::to_vec))
            .unwrap_or_default();
        let keys = saved
            .iter()
            .filter_map(|v| <[u8; 32]>::try_from(v.as_bytes()?).ok());
        self.lock().old.extend(keys);
        *self.old_file.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    fn save(&self) {
        let path = self
            .old_file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(path) = path else { return };
        let mut keys: Vec<[u8; 32]> = self.lock().old.iter().copied().collect();
        keys.sort_unstable();
        let rec = cardinal_encoding::Record::new().with(
            1,
            cardinal_encoding::Value::List(keys.iter().map(|k| (*k).into()).collect()),
        );
        if let Err(e) = crate::paths::write_private(&path, &rec.encode(), 0o600) {
            tracing::warn!("cannot keep which devices run older software: {e}");
        }
    }

    /// `peer` runs software from before D113: it sent op 1 or 5, or reset
    /// an exchange this device opened before answering.
    fn note_old(&self, peer: [u8; 32]) {
        if self.lock().old.insert(peer) {
            tracing::info!("{} runs software from before D113", short(&peer));
            self.save();
        }
    }

    /// `peer` spoke D113 (op 6 or 7): it no longer runs older software.
    pub(crate) fn note_new(&self, peer: [u8; 32]) {
        if self.lock().old.remove(&peer) {
            self.save();
        }
    }

    /// Whether `peer` (its link key) was seen running software from before
    /// D113, and not since seen running newer: it reconciles nothing with
    /// this one.
    pub fn old_software(&self, peer: &[u8; 32]) -> bool {
        self.lock().old.contains(peer)
    }
}

/// What a peer may push or ask of this side's own sets: the open sessions
/// this side shares `label` with, by key, sorted.
fn sharing(d: &Daemon, label: &Label) -> Vec<[u8; 32]> {
    let mut v: Vec<[u8; 32]> = d
        .open_sessions()
        .into_iter()
        .filter(|(_, kind)| {
            matches!(
                d.access(*kind, label),
                Access::Full | Access::Other(_) | Access::Offered | Access::Join(_)
            )
        })
        .map(|(k, _)| k)
        .collect();
    v.sort_unstable();
    v
}

/// A round trip of the link to `s`, in bytes: its congestion window, which
/// grows to what the path carries in a round trip.
fn rtt_bytes(s: &Session) -> u64 {
    s.stats().window.unwrap_or(64 << 10)
}

pub(crate) fn tuning(s: &Session) -> Tuning {
    Tuning {
        rtt_bytes: rtt_bytes(s).clamp(RTT_BYTES.0, RTT_BYTES.1) as f64,
    }
}

/// The stripe to name `peer` for `label`, with its cap.
fn stripe_for(d: &Daemon, s: &Session, label: &Label, kind: PeerKind) -> Stripe {
    let peer = s.peer_static();
    let peers = sharing(d, label);
    let most = if is_someone_else(kind) {
        PUSH_FROM_OTHERS
    } else {
        PUSH_FROM_OWN
    };
    match peers.iter().position(|p| *p == peer) {
        Some(i) if peers.len() > 1 => Stripe {
            index: (i % 256) as u32,
            of: peers.len().min(256) as u32,
            at_most: Some(rtt_bytes(s).clamp(STRIPE_CAP.0, STRIPE_CAP.1).min(most)),
        },
        _ => Stripe {
            at_most: Some(most),
            ..Stripe::ALL
        },
    }
}

/// Whether this device pushes at all now: a push is an offer, and a device
/// that does not help others (on battery, or a metered network) makes none.
fn pushes(d: &Daemon) -> bool {
    d.conditions.helps()
}

/// Sends the objects of `ids` (ascending) this side holds, in `objects`
/// messages.
async fn push(d: &Daemon, st: &mut Stream, label: Label, ids: &[Id]) -> anyhow::Result<()> {
    for chunk in ids.chunks(cardinal_sync::MAX_WANT) {
        let msgs = {
            let core = d.core();
            cardinal_sync::objects_messages(
                label,
                chunk.iter().filter_map(|id| core.get(&label, id)),
            )
        };
        for m in msgs {
            st.send_message(&to_value(&m)).await?;
        }
    }
    Ok(())
}

/// Objects that came on an exchange's stream, waiting to be taken in.
struct Arrived {
    objects: Vec<Vec<u8>>,
    bytes: usize,
}

impl Arrived {
    fn new() -> Arrived {
        Arrived {
            objects: Vec::new(),
            bytes: 0,
        }
    }

    async fn take_in(
        &mut self,
        d: &Arc<Daemon>,
        s: &Session,
        label: Label,
        access: Access,
        all: bool,
    ) -> anyhow::Result<()> {
        if self.objects.is_empty() || (!all && self.bytes < INGEST_BATCH) {
            return Ok(());
        }
        self.bytes = 0;
        let objects = std::mem::take(&mut self.objects);
        if access.takes_objects() {
            ingest_from(d, s, label, objects, access, all).await?;
        }
        Ok(())
    }
}

/// The next message on an exchange's stream: `None` where the other's half
/// has ended. Unknown and retired ops are skipped (a retired one noted);
/// a message that breaks a rule resets the stream.
pub(crate) async fn next(
    d: &Daemon,
    s: &Session,
    st: &mut Stream,
    wait: Duration,
) -> anyhow::Result<Option<Message>> {
    loop {
        let v = tokio::time::timeout(wait, st.recv_message_max(MAX_MESSAGE))
            .await
            .map_err(|_| anyhow::anyhow!("timed out"))??;
        let Some(v) = v else { return Ok(None) };
        match from_value(v) {
            Ok(m) => {
                if matches!(m, Message::Symbols(_) | Message::Answer(_)) {
                    d.exchanges.note_new(s.peer_static());
                }
                return Ok(Some(m));
            }
            Err(e) => match e.downcast_ref::<SyncError>() {
                Some(SyncError::UnknownOp(op)) => {
                    if RETIRED_OPS.contains(op) {
                        d.exchanges.note_old(s.peer_static());
                    }
                }
                _ => {
                    st.reset(cardinal_link::reset::MALFORMED);
                    return Err(e);
                }
            },
        }
    }
}

/// The ids and sizes of objects, for the exchange's checks.
fn sized(
    d: &Daemon,
    label: Label,
    access: Access,
    objects: &[Vec<u8>],
) -> Vec<(Option<Id>, usize)> {
    object_ids(d, label, access, objects)
        .into_iter()
        .zip(objects)
        .map(|(id, o)| (id, o.len()))
        .collect()
}

/// Sends `msgs` of an answer: the `push me` messages, then the objects of
/// `pushed`, then the rest.
async fn send_answer(
    d: &Daemon,
    st: &mut Stream,
    label: Label,
    msgs: Vec<Message>,
    pushed: &[Id],
) -> anyhow::Result<()> {
    let (push_me, rest): (Vec<Message>, Vec<Message>) = msgs
        .into_iter()
        .partition(|m| matches!(m, Message::Answer(a) if a.status == Status::PushMe));
    for m in &push_me {
        st.send_message(&to_value(m)).await?;
    }
    push(d, st, label, pushed).await?;
    for m in &rest {
        st.send_message(&to_value(m)).await?;
    }
    Ok(())
}

/// What this side asks the other to push, of what it lacks: everything,
/// up to [`MOST_ASKED`], where the other is the only peer it shares the
/// set with; else nothing, for `want`s to spread.
fn to_ask(d: &Daemon, s: &Session, label: &Label, access: Access, lack: &[Id]) -> Vec<Id> {
    if !access.takes_objects() || lack.is_empty() {
        return Vec::new();
    }
    let peers = sharing(d, label);
    if peers.len() > 1 || peers.first().is_some_and(|p| *p != s.peer_static()) {
        return Vec::new();
    }
    lack[..lack.len().min(MOST_ASKED)].to_vec()
}

/// Ids of `all` not in `asked` (both ascending).
fn minus(all: Vec<Id>, asked: &[Id]) -> Vec<Id> {
    let asked: HashSet<&Id> = asked.iter().collect();
    all.into_iter().filter(|i| !asked.contains(i)).collect()
}

/// Opens an exchange of `label` with `s`'s peer and fetches what this side
/// lacks: what is pushed, what is listed, and what was asked for and did
/// not come.
pub async fn open(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    access: Access,
    kind: PeerKind,
) -> anyhow::Result<()> {
    let peer = s.peer_static();
    let set = d.core().set(&label);
    let tuning = tuning(s);
    let stripe = access
        .takes_objects()
        .then(|| stripe_for(d, s, &label, kind));
    let (mut opener, first) =
        Opener::new(label, set, None, first_symbols(tuning.rtt_bytes), stripe);
    let mut st = s.open_stream(Service::SYNC, Priority::Background)?;
    if let Some(stripe) = stripe {
        d.exchanges.push_begins(label, peer, stripe);
    }
    tracing::trace!(
        "exchange {} with {}: opening, stripe {:?}",
        short(&label),
        short(&peer),
        stripe
    );
    let mut fetcher = Fetcher::start(d, s, label, access);
    let key = d.exchanges.number();
    let r = opening(d, s, &mut st, &mut opener, first, access, &mut fetcher, key).await;
    d.exchanges.push_ended(&label, &peer);
    let _ = st.shutdown().await;
    if r.is_ok() {
        fetcher.learn(opener.unanswered());
        wait_for_pushes(d, s, key, &mut fetcher).await;
    }
    d.exchanges.forget(key);
    r?;
    fetcher.finish().await
}

/// What exchange `key` listed in a stripe a peer was pushing: once that
/// push ends, what is still lacking is fetched.
async fn wait_for_pushes(d: &Daemon, s: &Session, key: u64, fetcher: &mut Fetcher) {
    let until = Instant::now() + patience(s);
    loop {
        let changed = d.exchanges.changed.notified();
        let (ids, waiting) = d.exchanges.ready(key);
        fetcher.learn(ids);
        if !waiting || Instant::now() >= until {
            break;
        }
        let _ = tokio::time::timeout(until - Instant::now(), changed).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn opening(
    d: &Arc<Daemon>,
    s: &Session,
    st: &mut Stream,
    opener: &mut Opener,
    first: Vec<Message>,
    access: Access,
    fetcher: &mut Fetcher,
    key: u64,
) -> anyhow::Result<()> {
    let label = *opener.label();
    let peer = s.peer_static();
    for m in &first {
        st.send_message(&to_value(m)).await?;
    }
    let wait = patience(s);
    let mut arrived = Arrived::new();
    let mut asked_of_me = false;
    // whether the peer said anything on this exchange
    let mut heard = false;
    let r: anyhow::Result<()> = async {
        while let Some(m) = next(d, s, st, wait).await? {
            heard = true;
            if let Message::Objects { objects, .. } = m {
                if let Err(e) = opener.on_objects(&sized(d, label, access, &objects)) {
                    // malformed, a message out of its place included (D170)
                    st.reset(cardinal_link::reset::MALFORMED);
                    return Err(e.into());
                }
                arrived.bytes += objects.iter().map(Vec::len).sum::<usize>();
                arrived.objects.extend(objects);
                arrived.take_in(d, s, label, access, false).await?;
                continue;
            }
            let step = match opener.on_message(&m) {
                Ok(step) => step,
                Err(e) => {
                    // malformed, a message out of its place included (D170)
                    st.reset(cardinal_link::reset::MALFORMED);
                    return Err(e.into());
                }
            };
            match step {
                Step::Send(ms) => {
                    for m in &ms {
                        st.send_message(&to_value(m)).await?;
                    }
                }
                Step::PushAsked(ids) => {
                    asked_of_me = true;
                    if access.may_fetch() && pushes(d) {
                        push(d, st, label, &ids).await?;
                    }
                    st.shutdown().await?;
                }
                Step::Lacks(ids) => {
                    d.exchanges.push_ended(&label, &peer);
                    let now = d.exchanges.now_or_later(label, key, ids);
                    fetcher.learn(now);
                    if !asked_of_me {
                        st.shutdown().await?;
                    }
                }
                Step::Difference { lack, .. } => {
                    // After `my ids`: what the responder lacks is listed,
                    // not pushed unasked.
                    d.exchanges.push_ended(&label, &peer);
                    let ask = to_ask(d, s, &label, access, &lack);
                    let msgs = opener.found(ask.clone());
                    for m in &msgs {
                        st.send_message(&to_value(m)).await?;
                    }
                    st.shutdown().await?;
                    let now = d.exchanges.now_or_later(label, key, minus(lack, &ask));
                    fetcher.learn(now);
                }
                Step::Nothing => {}
            }
        }
        Ok(())
    }
    .await;
    // Reset by the peer's software (reason 0) before it said anything: an
    // exchange it cannot read, as software from before D113 does with op 6.
    if r.is_err() && !heard && st.reset_by_peer() == Some(0) {
        d.exchanges.note_old(peer);
    }
    let taken = arrived.take_in(d, s, label, access, true).await;
    r?;
    taken
}

/// Answers an exchange a peer opened with `first`, and fetches what this
/// side lacks.
pub async fn answer(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    kind: PeerKind,
    first: Message,
) -> anyhow::Result<()> {
    let label = *first.label();
    let access = d.access(kind, &label);
    let set = if access == Access::None {
        MemSet::new()
    } else {
        d.core().set(&label)
    };
    let mut r = Responder::new(label, set, tuning(s));
    let mut fetcher = Fetcher::start(d, s, label, access);
    let key = d.exchanges.number();
    let res = answering(d, s, &mut st, &mut r, first, access, &mut fetcher, key).await;
    let _ = st.shutdown().await;
    if res.is_ok() {
        fetcher.learn(r.unanswered());
        wait_for_pushes(d, s, key, &mut fetcher).await;
    }
    d.exchanges.forget(key);
    res?;
    fetcher.finish().await
}

#[allow(clippy::too_many_arguments)]
async fn answering(
    d: &Arc<Daemon>,
    s: &Session,
    st: &mut Stream,
    r: &mut Responder,
    first: Message,
    access: Access,
    fetcher: &mut Fetcher,
    key: u64,
) -> anyhow::Result<()> {
    let label = *r.label();
    let wait = patience(s);
    let mut arrived = Arrived::new();
    let mut first = Some(first);
    let mut asked_of_me = false;
    let res: anyhow::Result<()> = async {
        loop {
            let m = match first.take() {
                Some(m) => m,
                None => match next(d, s, st, wait).await? {
                    Some(m) => m,
                    None => break,
                },
            };
            if let Message::Objects { objects, .. } = m {
                if let Err(e) = r.on_objects(&sized(d, label, access, &objects)) {
                    // malformed, a message out of its place included (D170)
                    st.reset(cardinal_link::reset::MALFORMED);
                    return Err(e.into());
                }
                arrived.bytes += objects.iter().map(Vec::len).sum::<usize>();
                arrived.objects.extend(objects);
                arrived.take_in(d, s, label, access, false).await?;
                continue;
            }
            let step = match r.on_message(&m) {
                Ok(step) => step,
                Err(e) => {
                    // malformed, a message out of its place included (D170)
                    st.reset(cardinal_link::reset::MALFORMED);
                    return Err(e.into());
                }
            };
            match step {
                Step::Send(ms) => {
                    for m in &ms {
                        st.send_message(&to_value(m)).await?;
                    }
                }
                Step::Difference {
                    lack,
                    they_lack,
                    stripe,
                } => {
                    let ask = to_ask(d, s, &label, access, &lack);
                    let pushed = match stripe {
                        Some(stripe) if access.may_fetch() && pushes(d) => {
                            let core = d.core();
                            choose_push(&they_lack, stripe, |id| {
                                core.get(&label, id).map(|o| o.len())
                            })
                        }
                        _ => Vec::new(),
                    };
                    tracing::debug!(
                        "exchange {} from {}: {} lacked here, {} there, {} pushed, {} asked",
                        short(&label),
                        short(&s.peer_static()),
                        lack.len(),
                        they_lack.len(),
                        pushed.len(),
                        ask.len()
                    );
                    if access.takes_objects() {
                        let now = d.exchanges.now_or_later(label, key, minus(lack, &ask));
                        fetcher.learn(now);
                    }
                    let asked = !ask.is_empty();
                    let msgs = r.answer(ask, pushed.clone());
                    send_answer(d, st, label, msgs, &pushed).await?;
                    st.shutdown().await?;
                    if !asked {
                        break;
                    }
                }
                Step::PushAsked(ids) => {
                    asked_of_me = true;
                    if access.may_fetch() && pushes(d) {
                        push(d, st, label, &ids).await?;
                    }
                    st.shutdown().await?;
                }
                Step::Lacks(ids) => {
                    if access.takes_objects() {
                        let now = d.exchanges.now_or_later(label, key, ids);
                        fetcher.learn(now);
                    }
                    if !asked_of_me {
                        st.shutdown().await?;
                    }
                }
                Step::Nothing => {}
            }
        }
        Ok(())
    }
    .await;
    let taken = arrived.take_in(d, s, label, access, true).await;
    res?;
    taken
}

/// A stream whose first message is an op this device does not know, a
/// retired one included: ignored, as is what follows, until the peer ends
/// it or goes quiet.
pub async fn ignore(d: &Daemon, s: &Session, mut st: Stream, op: u64) {
    if RETIRED_OPS.contains(&op) {
        d.exchanges.note_old(s.peer_static());
        tracing::debug!(
            "{} sent sync op {op}: software from before D113, ignored",
            short(&s.peer_static())
        );
    }
    let wait = patience(s);
    while let Ok(Ok(Some(_))) = tokio::time::timeout(wait, st.recv_message_max(MAX_MESSAGE)).await {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_waits_for_a_push() {
        let x = Exchanges::default();
        let label = [1u8; 32];
        let b = [0xb; 32];
        let odd = Stripe {
            index: 1,
            of: 2,
            at_most: None,
        };
        x.push_begins(label, b, odd);
        let even_id = [2u8; 32];
        let odd_id = [3u8; 32];
        // An exchange lists both: the odd one waits for b's push, whoever
        // listed it (b too, on its other exchange).
        let (k1, k2) = (x.number(), x.number());
        assert_eq!(
            x.now_or_later(label, k1, vec![even_id, odd_id]),
            vec![even_id]
        );
        assert_eq!(x.now_or_later(label, k2, vec![odd_id]), Vec::<Id>::new());
        assert_eq!(x.ready(k1), (vec![], true));
        x.push_ended(&label, &b);
        assert_eq!(x.ready(k1), (vec![odd_id], false));
        assert_eq!(x.ready(k1), (vec![], false));
        x.forget(k2);
        assert_eq!(x.ready(k2), (vec![], false));
    }

    #[test]
    fn old_software_is_noted() {
        let x = Exchanges::default();
        assert!(!x.old_software(&[1; 32]));
        x.note_old([1; 32]);
        assert!(x.old_software(&[1; 32]));
        x.note_new([1; 32]);
        assert!(!x.old_software(&[1; 32]));
    }

    /// What is noted is kept, across a start, until the peer is seen
    /// speaking D113.
    #[test]
    fn old_software_is_kept_until_seen_newer() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("old-software");
        let x = Exchanges::default();
        x.load(file.clone());
        x.note_old([1; 32]);
        x.note_old([2; 32]);
        let y = Exchanges::default();
        y.load(file.clone());
        assert!(y.old_software(&[1; 32]) && y.old_software(&[2; 32]));
        y.note_new([1; 32]);
        let z = Exchanges::default();
        z.load(file);
        assert!(!z.old_software(&[1; 32]) && z.old_software(&[2; 32]));
    }
}
