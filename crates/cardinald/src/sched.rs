//! Which device to ask for which blob object: a local, adaptive policy
//! (no protocol involved; objects verify by hash whoever sends them).
//!
//! - Per device, a decaying estimate of throughput (bytes per second
//!   while it has requests outstanding) and of request latency (typical
//!   and best).
//! - Requests go to the device expected to finish them first, given what
//!   it already has outstanding, so work spreads in proportion to
//!   throughput. Each device's window (requests outstanding) is sized to
//!   keep its link busy: about throughput × best latency, doubled.
//! - A device new to the scheduler gets a small probe window until it
//!   has answered.
//! - New objects are asked in order of their rank (the caller's order),
//!   then of arrival.
//! - Objects a device turned out not to have are remembered for a while
//!   (devices keep fetching) and asked of the others at once. An object
//!   every live device lacks is reported unavailable. Before such an
//!   object goes to a much slower device, a device that lacked it more
//!   than a moment ago is asked again: devices fetching the same content
//!   at once then take it from each other rather than all from the slow
//!   one.
//! - No fixed time is waited (`sync.md#blob-transfer`: there is no reply
//!   for busy). Each device's time per chunk is learned as TCP learns a
//!   round trip (RFC 6298): a smoothed time and its variation, per chunk
//!   outstanding at that device when a request went, so a request of
//!   `n` chunks behind `m` others is expected within `(n + m) × (srtt + 4 ×
//!   rttvar)`. A device not measured yet is given a patient
//!   [`INITIAL_PER_CHUNK`]. A request well past that is hedged: its ids are
//!   asked of another holder too, whichever copy arrives first is kept,
//!   and the late device's expectation doubles until it answers again
//!   (TCP's backoff). Where no other holder has room, it is waited for,
//!   and looked at again after the longer expectation. A late request is
//!   never a failure and never makes its device lack anything: only a
//!   reply without an id says not held. Once every id of a request came
//!   from elsewhere, the request is dropped ([`Scheduler::moot`]).
//! - Silence costs the silent: a late device's window halves with each
//!   doubling of its expectation, a hedge late in turn is hedged again,
//!   to a holder not asked yet, and a request late twice over no longer
//!   holds a place among the [`MAX_TOTAL`] or in its device's window
//!   (it is still taken if it comes; a device holds at most
//!   [`MAX_WINDOW`] such). So holders that stop answering, however many,
//!   never keep the work from one that answers.
//!
//! The scheduler does no I/O and takes the time as an argument, so it is
//! tested on its own; `net.rs` drives it.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// An object id.
pub type Id = [u8; 32];
/// A device (its link static key).
pub type Peer = [u8; 32];
/// Where a new id stands in the queue: lower ranks are asked first, ids
/// of one rank in the order they came.
pub type Rank = [u8; 32];

/// Ids per request: 16 chunks of at most 256 KiB.
pub const BATCH: usize = 16;
/// Requests outstanding over all devices (bounds memory: replies are at
/// most 4 MiB, about 1 MiB typically).
pub const MAX_TOTAL: usize = 24;
/// Most requests outstanding on one device.
pub const MAX_WINDOW: usize = 12;
/// Requests a device that has not answered yet may have outstanding.
pub const PROBE_WINDOW: usize = 1;
/// How long a device's "does not have it" is believed.
pub const LACK_MEMORY: Duration = Duration::from_secs(30);
/// An object a device lacked longer ago than this is asked of it again
/// before it goes to a device [`QUICKER`] times slower or more: devices
/// fetch too, so it may have the object by now, and asking costs a quick
/// round trip, while a slow source's capacity is best kept for what no
/// other device has.
pub const RECHECK_AFTER: Duration = Duration::from_millis(250);
/// See [`RECHECK_AFTER`] (a ratio of typical latencies).
pub const QUICKER: f64 = 2.0;
/// A request is hedged no sooner than this, however quick its device.
pub const HEDGE_MIN: Duration = Duration::from_millis(750);
/// The time per chunk expected of a device not measured yet: patient, as
/// TCP's first retransmission timeout is, so that a slow first answer
/// over Bluetooth is not passed over.
pub const INITIAL_PER_CHUNK: Duration = Duration::from_secs(1);
/// How many times a late device's expectation doubles at most.
pub const MAX_BACKOFF: u32 = 6;
/// Times a request may be found past what its device is expected to take
/// before it stops holding a place ([`MAX_TOTAL`], its device's window).
pub const STALE_AFTER: u32 = 2;
/// Consecutive failures (errors, a closed stream or session, a bad reply;
/// never lateness) before a device is left out (until it reconnects).
pub const MAX_FAILURES: u32 = 3;
/// How long a device whose session a newer one replaced is waited for: it is
/// there, and the newer session is about to be known here.
pub const RETURNS_WITHIN: Duration = Duration::from_secs(2);
/// Throughput samples cover at least this much busy time (or one typical
/// latency): replies come in bursts.
const RATE_SPAN: Duration = Duration::from_millis(250);
/// Weight of a new sample in the decaying estimates.
const ALPHA: f64 = 0.25;
/// Throughput assumed for a device not measured yet (bytes/s).
const PRIOR_RATE: f64 = 1e6;
/// Bytes assumed for a request whose size is unknown.
const PRIOR_REQUEST: f64 = 1024.0 * 1024.0;

/// What is known of one device's performance; kept across fetches.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerStats {
    /// Bytes per second while busy (decaying average); 0 if unmeasured.
    pub rate: f64,
    /// Typical request latency, seconds (decaying average).
    pub latency: f64,
    /// Best recent request latency, seconds (creeps up over time so it
    /// follows a link that got slower).
    pub min_latency: f64,
    /// Bytes per reply (decaying average).
    pub reply_bytes: f64,
    /// Replies measured.
    pub samples: u64,
    /// Bytes received from this device since the daemon started,
    /// including late duplicates of hedged requests.
    pub bytes_total: u64,
    /// Smoothed time per chunk outstanding, seconds (RFC 6298's SRTT);
    /// 0 if unmeasured.
    pub per_chunk: f64,
    /// Its variation (RFC 6298's RTTVAR).
    pub per_chunk_var: f64,
    /// Times in a row a request of this device's went past what was
    /// expected of it: each doubles what is expected next.
    pub backoff: u32,
}

impl PeerStats {
    fn rate_or_prior(&self) -> f64 {
        if self.samples == 0 || self.rate <= 0.0 {
            PRIOR_RATE
        } else {
            self.rate
        }
    }

    /// Requests to keep outstanding so the link stays busy; halved for
    /// each time in a row the device was late, down to one.
    pub fn window(&self) -> usize {
        if self.samples == 0 {
            return PROBE_WINDOW;
        }
        let per = self.reply_bytes.max(64.0 * 1024.0);
        let bdp = self.rate * self.min_latency.max(0.001);
        let w = (2.0 * bdp / per).ceil() as usize + 1;
        (w.clamp(2, MAX_WINDOW) >> self.backoff.min(MAX_BACKOFF)).max(1)
    }

    /// How long a request is expected to take when `chunks` chunks are
    /// outstanding at this device, its own included: past that, it is well
    /// past what this device does, and another holder is asked.
    pub fn expect(&self, chunks: usize) -> Duration {
        let per = if self.per_chunk > 0.0 {
            self.per_chunk + 4.0 * self.per_chunk_var
        } else {
            INITIAL_PER_CHUNK.as_secs_f64()
        };
        let backoff = f64::from(1u32 << self.backoff.min(MAX_BACKOFF));
        Duration::from_secs_f64(per * chunks.max(1) as f64 * backoff).max(HEDGE_MIN)
    }

    /// A reply came `latency` after it was asked, with `chunks` chunks
    /// outstanding at the device then, its own included (RFC 6298).
    fn sample_per_chunk(&mut self, latency: Duration, chunks: usize) {
        let r = latency.as_secs_f64() / chunks.max(1) as f64;
        if self.per_chunk <= 0.0 {
            self.per_chunk = r;
            self.per_chunk_var = r / 2.0;
        } else {
            self.per_chunk_var = 0.75 * self.per_chunk_var + 0.25 * (self.per_chunk - r).abs();
            self.per_chunk = 0.875 * self.per_chunk + 0.125 * r;
        }
        self.backoff = 0;
    }

    /// One reply: its size and latency. The first reply also gives a
    /// first throughput (one request alone).
    fn sample_reply(&mut self, bytes: u64, latency: Duration) {
        let lat = latency.as_secs_f64();
        if self.samples == 0 {
            self.rate = bytes as f64 / lat.max(1e-4);
            self.latency = lat;
            self.min_latency = lat;
            self.reply_bytes = bytes as f64;
        } else {
            self.latency += ALPHA * (lat - self.latency);
            self.reply_bytes += ALPHA * (bytes as f64 - self.reply_bytes);
            // the best latency drifts up 2% a sample so it can recover
            self.min_latency = (self.min_latency * 1.02).min(lat);
        }
        self.samples += 1;
        self.bytes_total += bytes;
    }

    /// Throughput over a stretch of time with requests outstanding.
    fn sample_rate(&mut self, rate: f64) {
        self.rate += ALPHA * (rate - self.rate);
    }

    /// A failed or very slow request: the device looks slower.
    fn penalize(&mut self, waited: Duration) {
        if self.samples == 0 {
            return;
        }
        self.rate *= 0.5;
        let lat = waited.as_secs_f64();
        if lat > self.latency {
            self.latency += ALPHA * (lat - self.latency);
        }
    }
}

struct PeerState {
    stats: PeerStats,
    outstanding: usize,
    /// Of those, the requests late twice over ([`STALE_AFTER`]): they hold
    /// no place in its window.
    stale: usize,
    /// Chunks asked of it and not answered yet.
    chunks_out: usize,
    /// Bytes expected from the outstanding requests.
    expected: f64,
    failures: u32,
    live: bool,
    /// Not live, but its session was replaced by a newer one, over which it
    /// is expected until then ([`RETURNS_WITHIN`]).
    returns: Option<Instant>,
    /// Throughput is measured over time with requests outstanding: the
    /// last time that was accounted, and the busy time and bytes since
    /// the last rate sample.
    busy_mark: Option<Instant>,
    busy: f64,
    busy_bytes: u64,
    lacks: HashMap<Id, Instant>,
}

impl PeerState {
    fn new(stats: PeerStats) -> PeerState {
        PeerState {
            stats,
            outstanding: 0,
            stale: 0,
            chunks_out: 0,
            expected: 0.0,
            failures: 0,
            live: true,
            returns: None,
            busy_mark: None,
            busy: 0.0,
            busy_bytes: 0,
            lacks: HashMap::new(),
        }
    }

    fn lacks(&self, id: &Id, now: Instant) -> bool {
        self.lacks
            .get(id)
            .is_some_and(|t| now.saturating_duration_since(*t) < LACK_MEMORY)
    }

    /// Whether it can be asked now or is about to be.
    fn here(&self, now: Instant) -> bool {
        self.live || self.returns.is_some_and(|t| now < t)
    }

    /// Accounts busy time up to `now`; call before `outstanding` changes.
    fn tick(&mut self, now: Instant) {
        if self.outstanding > 0 {
            if let Some(m) = self.busy_mark {
                self.busy += now.saturating_duration_since(m).as_secs_f64();
            }
        }
        self.busy_mark = Some(now);
    }

    /// Bytes received; a throughput sample once enough busy time passed.
    fn received(&mut self, bytes: u64) {
        self.busy_bytes += bytes;
        let span = RATE_SPAN.as_secs_f64().max(self.stats.latency);
        if self.stats.samples > 1 && self.busy >= span {
            self.stats.sample_rate(self.busy_bytes as f64 / self.busy);
            self.busy = 0.0;
            self.busy_bytes = 0;
        }
    }

    fn has_room(&self) -> bool {
        self.live && self.stale < MAX_WINDOW && self.outstanding - self.stale < self.stats.window()
    }

    /// When a request of `bytes` given to it now would be done.
    fn finish_estimate(&self, bytes: f64) -> f64 {
        (self.expected + bytes) / self.stats.rate_or_prior()
    }
}

/// A request to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// Pass back to [`Scheduler::reply`] or [`Scheduler::failed`].
    pub id: u64,
    /// The device to ask.
    pub peer: Peer,
    /// The objects to ask for.
    pub ids: Vec<Id>,
    /// Whether this duplicates a slow request.
    pub hedge: bool,
}

struct Outstanding {
    peer: Peer,
    ids: Vec<Id>,
    sent: Instant,
    expected: f64,
    hedged: bool,
    /// Chunks outstanding at its device when it went, its own included.
    ahead: usize,
    /// When it is next looked at as late.
    due: Instant,
    /// Times it was found late.
    late: u32,
    /// Late [`STALE_AFTER`] times: it holds no place.
    stale: bool,
}

/// What a reply means.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReplyOutcome {
    /// Ids received for the first time: keep these objects (the others
    /// are duplicates of a hedged request).
    pub accepted: Vec<Id>,
}

/// Assigns object requests to devices. See the module documentation.
#[derive(Default)]
pub struct Scheduler {
    peers: HashMap<Peer, PeerState>,
    order: Vec<Peer>,
    /// Ids not asked yet, by rank and arrival.
    fresh: BTreeMap<(Rank, u64), Id>,
    pushed: u64,
    /// Ids to ask again (a device lacked them, or a request failed).
    retry: VecDeque<Id>,
    /// Ids pushed and not yet delivered or given up, with how many
    /// outstanding requests name them.
    wanted: HashMap<Id, u32>,
    requests: HashMap<u64, Outstanding>,
    next_request: u64,
    unavailable: Vec<Id>,
}

impl Scheduler {
    /// An empty scheduler.
    pub fn new() -> Scheduler {
        Scheduler::default()
    }

    /// Sets the devices that are online now, with what is known of each.
    /// Devices not named are left out until named again.
    pub fn set_peers(&mut self, peers: &[(Peer, PeerStats)]) {
        let now: HashSet<Peer> = peers.iter().map(|(p, _)| *p).collect();
        for (k, p) in self.peers.iter_mut() {
            if !now.contains(k) {
                p.live = false;
            }
        }
        for (k, stats) in peers {
            match self.peers.get_mut(k) {
                Some(p) if !p.live => {
                    // reconnected: start over, keeping what it lacked
                    let lacks = std::mem::take(&mut p.lacks);
                    let (outstanding, expected) = (p.outstanding, p.expected);
                    let (chunks_out, stale) = (p.chunks_out, p.stale);
                    *p = PeerState::new(*stats);
                    p.lacks = lacks;
                    p.stale = stale;
                    p.outstanding = outstanding;
                    p.chunks_out = chunks_out;
                    p.expected = expected;
                }
                Some(_) => {}
                None => {
                    self.peers.insert(*k, PeerState::new(*stats));
                    self.order.push(*k);
                }
            }
        }
    }

    /// What is known of a device now.
    pub fn stats(&self, peer: &Peer) -> Option<PeerStats> {
        self.peers.get(peer).map(|p| p.stats)
    }

    /// Adds an object to fetch, after those added before (ignored if
    /// already wanted).
    pub fn push(&mut self, id: Id) {
        self.push_ranked(id, [0; 32]);
    }

    /// Adds an object to fetch, before those of a higher rank (ignored if
    /// already wanted).
    pub fn push_ranked(&mut self, id: Id, rank: Rank) {
        if let std::collections::hash_map::Entry::Vacant(e) = self.wanted.entry(id) {
            e.insert(0);
            self.fresh.insert((rank, self.pushed), id);
            self.pushed += 1;
        }
    }

    /// Objects wanted and not yet delivered.
    pub fn wanted(&self) -> usize {
        self.wanted.len()
    }

    /// Requests outstanding.
    pub fn outstanding(&self) -> usize {
        self.requests.len()
    }

    /// Requests outstanding that hold a place: those not late twice over.
    fn holding(&self) -> usize {
        self.requests.values().filter(|r| !r.stale).count()
    }

    /// Whether nothing is wanted or outstanding.
    pub fn is_idle(&self) -> bool {
        self.wanted.is_empty() && self.requests.is_empty()
    }

    /// Ids found unavailable since the last call: every live device
    /// lacks them (or there is none).
    pub fn take_unavailable(&mut self) -> Vec<Id> {
        std::mem::take(&mut self.unavailable)
    }

    fn give_up(&mut self, id: Id) {
        if self.wanted.remove(&id).is_some() {
            self.unavailable.push(id);
        }
    }

    /// The device to give a request of `bytes` with `id` in it: live,
    /// with room, not known to lack it, expected to finish first.
    fn best_peer(&self, id: &Id, bytes: f64, now: Instant, exclude: &[Peer]) -> Option<Peer> {
        self.order
            .iter()
            .filter(|k| !exclude.contains(k))
            .filter_map(|k| self.peers.get(k).map(|p| (k, p)))
            .filter(|(_, p)| p.has_room() && !p.lacks(id, now))
            .min_by(|a, b| {
                a.1.finish_estimate(bytes)
                    .total_cmp(&b.1.finish_estimate(bytes))
            })
            .map(|(k, _)| *k)
    }

    fn any_live_without_lack(&self, id: &Id, now: Instant) -> bool {
        self.peers
            .values()
            .any(|p| p.here(now) && !p.lacks(id, now))
    }

    fn issue(&mut self, peer: Peer, ids: Vec<Id>, now: Instant, hedge: bool) -> Request {
        let p = self.peers.get_mut(&peer).expect("peer");
        let expected = if p.stats.samples > 0 {
            p.stats.reply_bytes
        } else {
            PRIOR_REQUEST
        } * ids.len() as f64
            / BATCH as f64;
        p.tick(now);
        p.outstanding += 1;
        p.chunks_out += ids.len();
        let ahead = p.chunks_out;
        let due = now + p.stats.expect(ahead);
        p.expected += expected;
        for id in &ids {
            if let Some(n) = self.wanted.get_mut(id) {
                *n += 1;
            }
        }
        let id = self.next_request;
        self.next_request += 1;
        self.requests.insert(
            id,
            Outstanding {
                peer,
                ids: ids.clone(),
                sent: now,
                expected,
                hedged: hedge,
                ahead,
                due,
                late: 0,
                stale: false,
            },
        );
        Request {
            id,
            peer,
            ids,
            hedge,
        }
    }

    /// Requests to send now: hedges of slow requests first, then new
    /// work while devices have room.
    pub fn poll(&mut self, now: Instant) -> Vec<Request> {
        let mut out = Vec::new();
        // Requests well past what their devices are expected to take:
        // asked of another holder too, a hedge as well as the request it
        // hedged, so that two silent holders cannot hold ids between them.
        let mut slow: Vec<u64> = self
            .requests
            .iter()
            .filter(|(_, r)| now > r.due)
            .map(|(k, _)| *k)
            .collect();
        slow.sort_unstable();
        for rid in slow {
            // Late: what is expected of its device doubles, and its window
            // halves, until it answers. It has not failed, and lacks
            // nothing. Late twice over, it holds no place.
            let (peer, ahead) = {
                let r = &self.requests[&rid];
                (r.peer, r.ahead)
            };
            let became_stale = {
                let r = self.requests.get_mut(&rid).expect("request");
                r.late += 1;
                let now_stale = !r.stale && r.late >= STALE_AFTER;
                r.stale |= now_stale;
                now_stale
            };
            if let Some(p) = self.peers.get_mut(&peer) {
                p.stats.backoff = (p.stats.backoff + 1).min(MAX_BACKOFF);
                p.stale += usize::from(became_stale);
                let again = now + p.stats.expect(ahead);
                self.requests.get_mut(&rid).expect("request").due = again;
            }
            if self.holding() >= MAX_TOTAL + MAX_TOTAL / 2 {
                continue;
            }
            // what nothing else that holds a place asks for, and who was
            // asked for it already
            let r = &self.requests[&rid];
            let mut asked: Vec<Peer> = vec![peer];
            let mut covered: HashSet<Id> = HashSet::new();
            for (k, o) in &self.requests {
                if *k == rid || !o.ids.iter().any(|i| r.ids.contains(i)) {
                    continue;
                }
                asked.push(o.peer);
                if !o.stale {
                    covered.extend(o.ids.iter().copied());
                }
            }
            let ids: Vec<Id> = r
                .ids
                .iter()
                .filter(|i| self.wanted.contains_key(*i) && !covered.contains(*i))
                .copied()
                .collect();
            if ids.is_empty() {
                continue;
            }
            let bytes = ids.len() as f64 * PRIOR_REQUEST / BATCH as f64;
            let Some(other) = self.best_peer(&ids[0], bytes, now, &asked) else {
                // No other holder with room: waited for, and looked at
                // again after the longer wait.
                continue;
            };
            let first = !self.requests[&rid].hedged;
            self.requests.get_mut(&rid).expect("request").hedged = true;
            if first {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.stats
                        .penalize(now.saturating_duration_since(self.requests[&rid].sent));
                }
            }
            let ids: Vec<Id> = ids
                .into_iter()
                .filter(|i| !self.peers[&other].lacks(i, now))
                .collect();
            if ids.is_empty() {
                continue;
            }
            out.push(self.issue(other, ids, now, true));
        }
        self.drop_unreachable(now);
        // New work, retries first, to the devices expected to finish
        // first. A device busy or lacking the ids at the head of the
        // queue does not hold up the others.
        while self.holding() < MAX_TOTAL && self.queued() > 0 {
            let mut candidates: Vec<Peer> = self
                .order
                .iter()
                .filter(|k| self.peers.get(*k).is_some_and(|p| p.has_room()))
                .copied()
                .collect();
            candidates.sort_by(|a, b| {
                self.peers[a]
                    .finish_estimate(PRIOR_REQUEST)
                    .total_cmp(&self.peers[b].finish_estimate(PRIOR_REQUEST))
            });
            let mut issued = false;
            for peer in candidates {
                let (ids, first) = self.take_batch(&peer, now);
                if let Some((quick, again)) = first {
                    out.push(self.issue(quick, again, now, false));
                    issued = true;
                }
                if !ids.is_empty() {
                    if self.holding() < MAX_TOTAL {
                        out.push(self.issue(peer, ids, now, false));
                        issued = true;
                    } else {
                        for id in ids.into_iter().rev() {
                            self.retry.push_front(id);
                        }
                    }
                }
                if issued {
                    break;
                }
            }
            if !issued {
                break;
            }
        }
        // Ids every live device is known to lack (fresh ones found so
        // while making batches), or no device at all.
        self.drop_unreachable(now);
        if !self.peers.values().any(|p| p.here(now)) {
            while let Some((_, id)) = self.fresh.pop_first() {
                self.give_up(id);
            }
            while let Some(id) = self.retry.pop_front() {
                if self.wanted.get(&id) == Some(&0) {
                    self.give_up(id);
                }
            }
        }
        out
    }

    /// Ids to ask again that no live device may have: gives up on them
    /// (or, if a request for one is still out, waits for its answer).
    fn drop_unreachable(&mut self, now: Instant) {
        let mut keep = VecDeque::with_capacity(self.retry.len());
        while let Some(id) = self.retry.pop_front() {
            match self.wanted.get(&id) {
                None => {} // delivered meanwhile
                Some(_) if self.any_live_without_lack(&id, now) => keep.push_back(id),
                Some(0) => self.give_up(id),
                Some(_) => {} // outstanding elsewhere; requeued if that fails
            }
        }
        self.retry = keep;
    }

    fn queued(&self) -> usize {
        self.fresh.len() + self.retry.len()
    }

    /// Up to [`BATCH`] ids for `peer`: ids to ask again that it may have,
    /// then fresh ones. Also up to a batch of ids to ask again of a
    /// quicker device first (see [`RECHECK_AFTER`]); those are not given
    /// to `peer` now.
    fn take_batch(&mut self, peer: &Peer, now: Instant) -> (Vec<Id>, Option<(Peer, Vec<Id>)>) {
        let p = &self.peers[peer];
        let mut ids = Vec::with_capacity(BATCH);
        let mut first: Option<(Peer, Vec<Id>)> = None;
        if !self.retry.is_empty() {
            let mut keep = VecDeque::with_capacity(self.retry.len());
            while let Some(id) = self.retry.pop_front() {
                if !self.wanted.contains_key(&id) {
                    continue;
                }
                if ids.len() < BATCH && !p.lacks(&id, now) {
                    match self.ask_first(peer, &id, now) {
                        None => {
                            ids.push(id);
                            continue;
                        }
                        // asked of the quicker device now, or once it has
                        // room (it answers soon)
                        Some((q, true)) => {
                            let (fq, again) = first.get_or_insert_with(|| (q, Vec::new()));
                            if *fq == q && again.len() < BATCH {
                                again.push(id);
                                continue;
                            }
                        }
                        Some((_, false)) => {}
                    }
                }
                keep.push_back(id);
            }
            self.retry = keep;
        }
        while ids.len() < BATCH {
            let Some((_, id)) = self.fresh.pop_first() else {
                break;
            };
            if !self.wanted.contains_key(&id) {
                continue;
            }
            if p.lacks(&id, now) {
                self.retry.push_back(id);
                continue;
            }
            ids.push(id);
        }
        (ids, first)
    }

    /// A device to ask for `id` again before `peer`, and whether it has
    /// room now: one that lacked it longer ago than [`RECHECK_AFTER`] and
    /// answers sooner than `peer`.
    fn ask_first(&self, peer: &Peer, id: &Id, now: Instant) -> Option<(Peer, bool)> {
        let slow = self.peers[peer].stats.latency;
        let mut found = None;
        for k in &self.order {
            let Some(q) = self.peers.get(k).filter(|_| k != peer) else {
                continue;
            };
            if q.live
                && q.stats.samples > 0
                && q.stats.latency * QUICKER < slow
                && q.lacks
                    .get(id)
                    .is_some_and(|t| now.saturating_duration_since(*t) >= RECHECK_AFTER)
            {
                if q.has_room() {
                    return Some((*k, true));
                }
                found = Some((*k, false));
            }
        }
        found
    }

    /// The next time [`poll`](Self::poll) may hedge a request.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.requests.values().map(|r| r.due).min()
    }

    /// Requests none of whose ids is wanted any more: everything they ask
    /// for came from elsewhere. Drop them ([`cancel`](Self::cancel)).
    pub fn moot(&self) -> Vec<u64> {
        self.requests
            .iter()
            .filter(|(_, r)| r.ids.iter().all(|i| !self.wanted.contains_key(i)))
            .map(|(k, _)| *k)
            .collect()
    }

    /// A request given up on because it is moot: no failure, no sample.
    pub fn cancel(&mut self, rid: u64, now: Instant) {
        self.finish(rid, now);
    }

    fn finish(&mut self, rid: u64, now: Instant) -> Option<Outstanding> {
        let r = self.requests.remove(&rid)?;
        if let Some(p) = self.peers.get_mut(&r.peer) {
            p.tick(now);
            p.outstanding = p.outstanding.saturating_sub(1);
            if r.stale {
                p.stale = p.stale.saturating_sub(1);
            }
            p.chunks_out = p.chunks_out.saturating_sub(r.ids.len());
            p.expected = (p.expected - r.expected).max(0.0);
        }
        for id in &r.ids {
            if let Some(n) = self.wanted.get_mut(id) {
                *n = n.saturating_sub(1);
            }
        }
        Some(r)
    }

    /// A reply arrived: `got` are the ids whose objects came (verified),
    /// `bytes` their total size. The other ids asked are ones the device
    /// does not have.
    pub fn reply(&mut self, rid: u64, got: &[Id], bytes: u64, now: Instant) -> ReplyOutcome {
        let Some(r) = self.finish(rid, now) else {
            return ReplyOutcome::default();
        };
        let got: HashSet<Id> = got.iter().copied().collect();
        if let Some(p) = self.peers.get_mut(&r.peer) {
            p.failures = 0;
            let latency = now.saturating_duration_since(r.sent);
            p.stats.sample_reply(bytes, latency);
            p.stats.sample_per_chunk(latency, r.ahead);
            p.received(bytes);
            for id in &r.ids {
                if !got.contains(id) {
                    p.lacks.insert(*id, now);
                }
            }
            if p.lacks.len() > 100_000 {
                p.lacks
                    .retain(|_, t| now.saturating_duration_since(*t) < LACK_MEMORY);
            }
        }
        let mut accepted = Vec::new();
        for id in &r.ids {
            if got.contains(id) {
                if self.wanted.remove(id).is_some() {
                    accepted.push(*id);
                }
            } else if self.wanted.get(id) == Some(&0) {
                // nothing else outstanding for it: ask another device now
                self.retry.push_front(*id);
            }
        }
        ReplyOutcome { accepted }
    }

    /// The session a request was asked over was replaced by a newer one with
    /// the same device: no failure of its, and what was asked is asked again
    /// once the newer one is known ([`set_peers`](Self::set_peers)).
    pub fn replaced(&mut self, rid: u64, now: Instant) {
        let Some(r) = self.finish(rid, now) else {
            return;
        };
        if let Some(p) = self.peers.get_mut(&r.peer) {
            p.live = false;
            p.returns = Some(now + RETURNS_WITHIN);
        }
        self.ask_again(&r.ids);
    }

    /// Puts back the ids of a request that brought nothing, but those a
    /// request still out asks for too.
    fn ask_again(&mut self, ids: &[Id]) {
        for id in ids.iter().rev() {
            if self.wanted.get(id) == Some(&0) {
                self.retry.push_front(*id);
            }
        }
    }

    /// A request failed (the stream or session closed, a bad reply): never
    /// for being late, which [`poll`](Self::poll) deals with.
    pub fn failed(&mut self, rid: u64, now: Instant) {
        let Some(r) = self.finish(rid, now) else {
            return;
        };
        if let Some(p) = self.peers.get_mut(&r.peer) {
            p.failures += 1;
            p.stats.penalize(now.saturating_duration_since(r.sent));
            if p.failures >= MAX_FAILURES {
                p.live = false;
            }
        }
        self.ask_again(&r.ids);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32) -> Id {
        let mut i = [0u8; 32];
        i[..4].copy_from_slice(&n.to_le_bytes());
        i
    }

    const A: Peer = [1; 32];
    const B: Peer = [2; 32];
    const C: Peer = [3; 32];

    fn measured(rate: f64, latency: f64) -> PeerStats {
        PeerStats {
            rate,
            latency,
            min_latency: latency,
            reply_bytes: 1024.0 * 1024.0,
            samples: 10,
            bytes_total: 0,
            per_chunk: latency / BATCH as f64,
            per_chunk_var: 0.0,
            backoff: 0,
        }
    }

    /// Runs a simulation: each device serves its requests one after
    /// another at its own rate (1 MiB per request); returns the objects
    /// each device delivered.
    fn simulate(s: &mut Scheduler, rates: &[(Peer, f64)], n: u32) -> HashMap<Peer, usize> {
        let t0 = Instant::now();
        for i in 0..n {
            s.push(id(i));
        }
        let mut now = t0;
        // per device: queue of (finish time, request)
        let mut busy: HashMap<Peer, Instant> = HashMap::new();
        let mut pending: Vec<(Instant, Request)> = Vec::new();
        let mut delivered: HashMap<Peer, usize> = HashMap::new();
        let mut steps = 0;
        while !s.is_idle() {
            steps += 1;
            assert!(steps < 100_000, "no progress");
            for r in s.poll(now) {
                let rate = rates.iter().find(|(p, _)| *p == r.peer).unwrap().1;
                let per_id = 1024.0 * 1024.0 / BATCH as f64;
                let secs = r.ids.len() as f64 * per_id / rate;
                let start = busy.get(&r.peer).copied().unwrap_or(now).max(now);
                let done = start + Duration::from_secs_f64(secs) + Duration::from_millis(2);
                busy.insert(r.peer, done);
                pending.push((done, r));
            }
            pending.sort_by_key(|(t, _)| *t);
            let (t, r) = pending.remove(0);
            now = t;
            let bytes = (r.ids.len() * 1024 * 1024 / BATCH) as u64;
            let out = s.reply(r.id, &r.ids, bytes, now);
            *delivered.entry(r.peer).or_default() += out.accepted.len();
        }
        delivered
    }

    #[test]
    fn work_follows_throughput() {
        let mut s = Scheduler::new();
        s.set_peers(&[(A, PeerStats::default()), (B, PeerStats::default())]);
        // A is 8 times faster than B.
        let got = simulate(&mut s, &[(A, 80e6), (B, 10e6)], 16 * 400);
        let (a, b) = (got[&A] as f64, got[&B] as f64);
        assert!(a / (a + b) > 0.75, "A {a} B {b}");
        assert!(b > 0.0, "B gets some work: {a} {b}");
        let sa = s.stats(&A).unwrap();
        let sb = s.stats(&B).unwrap();
        assert!(sa.rate > 4.0 * sb.rate, "{sa:?} {sb:?}");
    }

    #[test]
    fn estimates_keep_adapting() {
        let mut s = Scheduler::new();
        s.set_peers(&[(A, PeerStats::default()), (B, PeerStats::default())]);
        simulate(&mut s, &[(A, 80e6), (B, 10e6)], 16 * 200);
        // Now B improves and A degrades.
        let got = simulate(&mut s, &[(A, 5e6), (B, 80e6)], 16 * 400);
        let (a, b) = (got[&A] as f64, got[&B] as f64);
        assert!(b / (a + b) > 0.7, "A {a} B {b}");
    }

    #[test]
    fn new_device_gets_a_probe_share() {
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.02)), (B, PeerStats::default())]);
        for i in 0..16 * 100 {
            s.push(id(i));
        }
        let reqs = s.poll(Instant::now());
        let to_b = reqs.iter().filter(|r| r.peer == B).count();
        let to_a = reqs.iter().filter(|r| r.peer == A).count();
        assert_eq!(to_b, PROBE_WINDOW);
        assert!(to_a >= 2, "{to_a}");
    }

    #[test]
    fn lacking_objects_go_elsewhere_at_once() {
        let now = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.02)), (B, measured(10e6, 0.02))]);
        s.push(id(1));
        s.push(id(2));
        let r = s.poll(now);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].peer, A);
        // A has only id 1.
        let out = s.reply(r[0].id, &[id(1)], 1000, now);
        assert_eq!(out.accepted, vec![id(1)]);
        let r = s.poll(now);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].peer, B);
        assert_eq!(r[0].ids, vec![id(2)]);
        // B lacks it too: unavailable (no other device).
        s.reply(r[0].id, &[], 0, now);
        assert!(s.poll(now).is_empty());
        assert_eq!(s.take_unavailable(), vec![id(2)]);
        assert!(s.is_idle());
        // Asked again soon: not asked of devices known to lack it.
        s.push(id(2));
        assert!(s.poll(now).is_empty());
        assert_eq!(s.take_unavailable(), vec![id(2)]);
        // A third device comes online: asked of it.
        s.set_peers(&[
            (A, measured(50e6, 0.02)),
            (B, measured(10e6, 0.02)),
            (C, PeerStats::default()),
        ]);
        s.push(id(2));
        let r = s.poll(now);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].peer, C);
        // Later, the memory expires and A is asked again.
        s.failed(r[0].id, now);
        s.set_peers(&[(A, measured(50e6, 0.02))]);
        let later = now + LACK_MEMORY + Duration::from_secs(1);
        let r = s.poll(later);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].peer, A);
    }

    #[test]
    fn a_busy_device_does_not_hold_up_the_others() {
        let now = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(1e6, 0.3)), (B, measured(50e6, 0.02))]);
        // B lacks ids 0..64; they wait for A, whose window is full.
        for i in 0..64 {
            s.push(id(i));
        }
        let first = s.poll(now);
        for r in first.iter().filter(|r| r.peer == B) {
            s.reply(r.id, &[], 0, now);
        }
        // Fresh ids arrive: B takes them although A is busy and the
        // ids at the head of the queue are A's only.
        for i in 64..128 {
            s.push(id(i));
        }
        let r = s.poll(now);
        assert!(
            r.iter()
                .any(|r| r.peer == B && r.ids.iter().all(|i| i[0] >= 64)),
            "{r:?}"
        );
    }

    #[test]
    fn slow_requests_are_hedged() {
        let now = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.05)), (B, measured(40e6, 0.05))]);
        for i in 0..4 {
            s.push(id(i));
        }
        let r = s.poll(now);
        assert_eq!(r.len(), 1);
        let first = r[0].clone();
        assert!(s.poll(now + Duration::from_millis(100)).is_empty());
        let deadline = s.next_deadline().unwrap();
        assert_eq!(deadline, now + HEDGE_MIN);
        // Past the deadline: the same ids are asked of the other device.
        let h = s.poll(deadline + Duration::from_millis(1));
        assert_eq!(h.len(), 1);
        assert!(h[0].hedge);
        assert_ne!(h[0].peer, first.peer);
        assert_eq!(h[0].ids, first.ids);
        // Hedged once only.
        assert!(s.poll(deadline + Duration::from_secs(5)).is_empty());
        // The hedge answers first; the late original is a duplicate.
        let t = deadline + Duration::from_millis(50);
        let out = s.reply(h[0].id, &h[0].ids, 4000, t);
        assert_eq!(out.accepted.len(), 4);
        let out = s.reply(first.id, &first.ids, 4000, t + Duration::from_secs(1));
        assert!(out.accepted.is_empty());
        assert!(s.is_idle());
        // The slow device's estimate dropped.
        let slow = s.stats(&first.peer).unwrap();
        assert!(slow.rate < 40e6, "{slow:?}");
    }

    #[test]
    fn hedge_lacking_does_not_lose_the_original() {
        let now = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.05)), (B, measured(40e6, 0.05))]);
        s.push(id(7));
        let first = s.poll(now).remove(0);
        let later = now + Duration::from_secs(2);
        let h = s.poll(later).remove(0);
        // The other device lacks it; the original is still outstanding.
        s.reply(h.id, &[], 0, later);
        assert!(s.poll(later).is_empty());
        assert!(s.take_unavailable().is_empty());
        let out = s.reply(first.id, &[id(7)], 100, later);
        assert_eq!(out.accepted, vec![id(7)]);
        assert!(s.is_idle());
    }

    #[test]
    fn failures_retry_then_drop_the_device() {
        let now = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.05))]);
        s.push(id(1));
        for _ in 0..MAX_FAILURES {
            let r = s.poll(now);
            assert_eq!(r.len(), 1);
            s.failed(r[0].id, now);
        }
        assert!(s.poll(now).is_empty());
        assert_eq!(s.take_unavailable(), vec![id(1)]);
    }

    /// Every request on a session that a newer one replaces ends at once:
    /// the device is asked again over the newer one, and what it was asked
    /// for is given up only if that does not come.
    #[test]
    fn a_device_whose_session_was_replaced_is_waited_for() {
        let now = Instant::now();
        let a = [(A, measured(50e6, 0.05))];
        let mut s = Scheduler::new();
        s.set_peers(&a);
        for n in 0..200 {
            s.push(id(n));
        }
        let r = s.poll(now);
        assert!(r.len() as u32 >= 2, "several at once");
        for r in &r {
            s.replaced(r.id, now);
        }
        // not known yet: nobody to ask, and nothing given up
        s.set_peers(&[]);
        assert!(s.poll(now).is_empty() && s.take_unavailable().is_empty());
        assert_eq!(s.wanted(), 200);
        // here again
        s.set_peers(&a);
        let again = s.poll(now);
        let asked: Vec<Id> = r.iter().flat_map(|r| r.ids.clone()).collect();
        assert!(!again.is_empty() && again[0].ids.iter().all(|i| asked.contains(i)));
        assert_eq!(s.peers[&A].failures, 0);
        // replaced once more, and gone
        for r in &again {
            s.replaced(r.id, now);
        }
        s.set_peers(&[]);
        assert!(s.poll(now + RETURNS_WITHIN).is_empty());
        assert_eq!(s.take_unavailable().len(), 200);
        assert!(s.is_idle());
    }

    #[test]
    fn ranked_ids_go_lowest_rank_first() {
        let mut s = Scheduler::new();
        s.set_peers(&[(A, measured(50e6, 0.02))]);
        let n = BATCH as u32;
        for i in 0..n {
            s.push_ranked(id(100 + i), [9; 32]);
        }
        for i in 0..n {
            s.push_ranked(id(i), [1; 32]);
        }
        let r = s.poll(Instant::now());
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].ids, (0..n).map(id).collect::<Vec<_>>());
        assert_eq!(r[1].ids, (100..100 + n).map(id).collect::<Vec<_>>());
    }

    #[test]
    fn a_quick_device_is_asked_again_before_a_slow_one() {
        let t0 = Instant::now();
        let mut s = Scheduler::new();
        // A: a slow source; B: a quick device fetching the same content.
        s.set_peers(&[(A, measured(5e6, 0.5)), (B, measured(50e6, 0.01))]);
        s.push(id(1));
        let r = s.poll(t0);
        assert_eq!((r.len(), r[0].peer), (1, B));
        s.reply(r[0].id, &[], 0, t0);
        // A while later, B may have it by now: asked again, not A.
        let t1 = t0 + Duration::from_secs(1);
        let r = s.poll(t1);
        assert_eq!((r.len(), r[0].peer), (1, B), "{r:?}");
        // It still lacks it: A is asked at once.
        s.reply(r[0].id, &[], 0, t1);
        let r = s.poll(t1);
        assert_eq!((r.len(), r[0].peer), (1, A), "{r:?}");
        let out = s.reply(r[0].id, &[id(1)], 100, t1 + Duration::from_millis(500));
        assert_eq!(out.accepted, vec![id(1)]);
        assert!(s.is_idle());
    }

    #[test]
    fn window_follows_bandwidth_delay() {
        let slow = measured(1e6, 0.05);
        let fast = measured(100e6, 0.03);
        assert_eq!(slow.window(), 2);
        assert!(fast.window() > 4, "{}", fast.window());
        assert!(fast.window() <= MAX_WINDOW);
        assert_eq!(PeerStats::default().window(), PROBE_WINDOW);
    }

    /// One device measured at `per_chunk` seconds a chunk, steadily.
    fn steady(per_chunk: f64) -> PeerStats {
        PeerStats {
            per_chunk,
            per_chunk_var: 0.0,
            ..measured(1e6, per_chunk * BATCH as f64)
        }
    }

    #[test]
    fn a_new_device_is_given_patience_and_then_what_it_showed() {
        let new = PeerStats::default();
        assert_eq!(new.expect(BATCH), INITIAL_PER_CHUNK * BATCH as u32);
        // A first reply: 2 s for 16 chunks.
        let mut p = new;
        p.sample_per_chunk(Duration::from_secs(2), BATCH);
        assert_eq!(p.expect(BATCH), Duration::from_secs(6), "{p:?}");
        // Steady replies narrow it to about what it takes.
        for _ in 0..40 {
            p.sample_per_chunk(Duration::from_secs(2), BATCH);
        }
        let e = p.expect(BATCH).as_secs_f64();
        assert!((2.0..2.1).contains(&e), "{e}");
        // Late, it doubles, and an answer brings it back.
        p.backoff = 2;
        assert!((p.expect(BATCH).as_secs_f64() - 4.0 * e).abs() < 1e-6);
        p.sample_per_chunk(Duration::from_secs(2), BATCH);
        assert_eq!(p.backoff, 0);
    }

    #[test]
    fn a_slow_device_is_passed_over_when_well_past_what_it_does() {
        let t0 = Instant::now();
        let mut s = Scheduler::new();
        // A: half a second a chunk; it is the only one at first.
        s.set_peers(&[(A, steady(0.5))]);
        for i in 0..BATCH as u32 {
            s.push(id(i));
        }
        let first = s.poll(t0).remove(0);
        assert_eq!(first.peer, A);
        // B comes; what A takes, 8 s for these 16, is not past yet.
        s.set_peers(&[(A, steady(0.5)), (B, steady(0.01))]);
        assert_eq!(s.next_deadline(), Some(t0 + Duration::from_secs(8)));
        assert!(s.poll(t0 + Duration::from_secs(7)).is_empty());
        // Past it, well short of any fixed 20 s, B is asked too.
        let h = s.poll(t0 + Duration::from_millis(8_001));
        assert_eq!(h.len(), 1, "{h:?}");
        assert!(h[0].hedge && h[0].peer == B && h[0].ids == first.ids);
        // A is late, not gone: it lacks nothing and has not failed, and
        // is given twice as long next time.
        let a = &s.peers[&A];
        assert!(a.live && a.failures == 0 && a.lacks.is_empty());
        assert_eq!(a.stats.backoff, 1);
        // B's answer is kept, and A's request is moot: dropped, no failure.
        let t = t0 + Duration::from_millis(8_100);
        let out = s.reply(h[0].id, &h[0].ids, 1 << 20, t);
        assert_eq!(out.accepted.len(), BATCH);
        assert_eq!(s.moot(), vec![first.id]);
        s.cancel(first.id, t);
        assert!(s.is_idle());
        assert_eq!(s.peers[&A].failures, 0);
        assert_eq!(s.peers[&A].chunks_out, 0);
    }

    #[test]
    fn with_no_other_holder_a_late_request_is_waited_for_and_never_fails() {
        let t0 = Instant::now();
        let mut s = Scheduler::new();
        s.set_peers(&[(A, steady(0.1))]);
        s.push(id(1));
        let r = s.poll(t0).remove(0);
        let mut deadline = s.next_deadline().unwrap();
        // An hour of silence: nothing given up on, nothing marked lacking;
        // it is looked at again, later each time.
        let mut now = t0;
        for _ in 0..20 {
            now = deadline + Duration::from_millis(1);
            assert!(s.poll(now).is_empty());
            let next = s.next_deadline().unwrap();
            assert!(next > deadline);
            deadline = next;
        }
        now += Duration::from_secs(3600);
        assert!(s.poll(now).is_empty());
        assert!(s.take_unavailable().is_empty());
        assert!(s.peers[&A].lacks.is_empty() && s.peers[&A].live);
        assert_eq!(s.peers[&A].stats.backoff, MAX_BACKOFF);
        // It answers at last: kept, and its device is trusted again.
        let out = s.reply(r.id, &[id(1)], 100, now);
        assert_eq!(out.accepted, vec![id(1)]);
        assert_eq!(s.peers[&A].stats.backoff, 0);
        assert!(s.is_idle());
    }
}

#[cfg(test)]
mod silent {
    use super::*;

    fn id(n: u32) -> Id {
        let mut i = [0u8; 32];
        i[..4].copy_from_slice(&n.to_le_bytes());
        i
    }

    fn measured(latency: f64) -> PeerStats {
        PeerStats {
            rate: 1e9,
            latency,
            min_latency: latency,
            reply_bytes: 1024.0 * 1024.0,
            samples: 10,
            bytes_total: 0,
            per_chunk: latency / BATCH as f64,
            per_chunk_var: 0.0,
            backoff: 0,
        }
    }

    /// The review of 2026-11-22: two holders that stop answering, each
    /// quick when last measured, and one honest one. However the silent
    /// two take requests and each other's hedges, the honest one always
    /// gets work, and everything comes.
    #[test]
    fn two_silent_holders_do_not_stall_an_honest_one() {
        let (s1, s2, h) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let t0 = Instant::now();
        let mut s = Scheduler::new();
        // the silent two look quicker than the honest one
        s.set_peers(&[
            (s1, measured(0.05)),
            (s2, measured(0.05)),
            (h, measured(0.2)),
        ]);
        assert_eq!(measured(0.05).window(), MAX_WINDOW);
        let n = 16 * 60;
        for i in 0..n {
            s.push(id(i));
        }
        let mut now = t0;
        let mut pending: Vec<(Instant, Request)> = Vec::new();
        let mut got = 0;
        let mut steps = 0;
        while s.wanted() > 0 {
            steps += 1;
            assert!(steps < 200_000, "no progress: {} wanted", s.wanted());
            assert!(
                now < t0 + Duration::from_secs(3600),
                "an hour, and {} still wanted",
                s.wanted()
            );
            for rid in s.moot() {
                s.cancel(rid, now);
            }
            for r in s.poll(now) {
                if r.peer == h {
                    // one after another, 0.2 s each
                    let last = pending.iter().map(|(t, _)| *t).max().unwrap_or(now);
                    pending.push((last.max(now) + Duration::from_millis(200), r));
                }
            }
            // bounded, whatever the silent ones hold
            assert!(
                s.outstanding() <= 3 * 2 * MAX_WINDOW + MAX_TOTAL,
                "{}",
                s.outstanding()
            );
            pending.sort_by_key(|(t, _)| *t);
            let next_reply = pending.first().map(|(t, _)| *t);
            let next = [next_reply, s.next_deadline()]
                .into_iter()
                .flatten()
                .min()
                .unwrap_or(now + Duration::from_secs(1));
            now = next.max(now + Duration::from_millis(1));
            while pending.first().is_some_and(|(t, _)| *t <= now) {
                let (_, r) = pending.remove(0);
                let bytes = (r.ids.len() * (1 << 20) / BATCH) as u64;
                got += s.reply(r.id, &r.ids, bytes, now).accepted.len();
            }
        }
        assert_eq!(got, n as usize);
        assert!(s.take_unavailable().is_empty());
        // the silent ones failed nothing and lack nothing: they are late
        for p in [s1, s2] {
            let st = &s.peers[&p];
            assert!(st.live && st.failures == 0 && st.lacks.is_empty());
            assert!(st.stats.window() < MAX_WINDOW, "its window shrank");
        }
    }
}
