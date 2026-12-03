//! One device's side of reconciling one set with its peers, without I/O:
//! messages in, messages out.
//!
//! - The drill-down and the summary follow node main's daemon before D113
//!   (`crates/cardinald/src/net.rs` there: `converse`, `answer_summary`),
//!   with the retired code kept in [`crate::legacy`].
//! - RIBLT runs the daemon's own exchange (`cardinal_sync::exchange`), with
//!   the choices `crates/cardinald/src/exchange.rs` makes: a stripe per
//!   peer, capped at about a round trip of its link where there are several
//!   peers (or not, to measure against); `push me` only with one peer;
//!   ids listed in a stripe another peer is pushing deferred until that push
//!   ends; and a device marked slow pushes nothing.
//! - Wants follow `Fetcher`/`fetch_worker`: a [`Spread`], several batches in
//!   flight per peer, the next asked as one is answered.
//! - Notices, where on: a device that takes new objects tells its other
//!   peers its newest (`heads`), and a peer that lacks it reconciles with
//!   that device, as one that finds parents missing does.

use std::collections::{HashMap, HashSet};

use cardinal_sync::exchange::{choose_push, Opener, Responder, Step, Tuning};
use cardinal_sync::riblt::Kept;
use cardinal_sync::{
    objects_messages, want_messages, Id, Label, MemSet, Message, SetStore, Spread, Status, Stripe,
    MAX_WANT,
};

use crate::legacy::{self, summary_bits, summary_messages, Reconciler, SummaryReader};

/// A node, by index.
pub type PeerId = usize;
/// A stream, unique across the whole run.
pub type StreamId = u64;

/// How sets are reconciled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// Range-based drill-down, as on any link on main.
    Drill,
    /// A summary, the answer's objects, then the drill-down as backstop,
    /// as on long links on main.
    Summary,
    /// RIBLT, with lists where they are cheaper; nothing pushed, wants.
    Riblt,
    /// RIBLT with push (D113): stripes, `push me`, and the rest by want.
    RibltPush,
}

impl Method {
    /// Short name.
    pub fn name(self) -> &'static str {
        match self {
            Method::Drill => "drill",
            Method::Summary => "summary",
            Method::Riblt => "riblt",
            Method::RibltPush => "riblt+push",
        }
    }

    /// From its short name.
    pub fn parse(s: &str) -> Option<Method> {
        [
            Method::Drill,
            Method::Summary,
            Method::Riblt,
            Method::RibltPush,
        ]
        .into_iter()
        .find(|m| m.name() == s)
    }
}

/// Settings of a run.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The method the initiator uses.
    pub method: Method,
    /// `want` batches in flight per peer: 8 in the daemon now, 1 before.
    pub want_window: usize,
    /// Symbols in a first RIBLT batch.
    pub first_symbols: usize,
    /// What a round trip is worth, in bytes, where a link sets none of its
    /// own ([`Node::link`]): the link's rate times its round trip, but no
    /// more than 256 KiB.
    pub rtt_bytes: f64,
    /// Whether RIBLT symbols are kept between reconciliations.
    pub kept: bool,
    /// The most a peer's fetcher has come or expected, in bytes, as the
    /// daemon's `FETCH_BUDGET` (0: no limit but the window).
    pub fetch_budget: usize,
    /// Whether a stripe is capped at about a round trip of its link where
    /// there are several peers (D113, "Also decided"); else the whole
    /// stripe is pushed.
    pub capped: bool,
    /// Whether devices pass news on to their other peers.
    pub notices: bool,
    /// Whether a batch to ask for leaves out what is held by then.
    pub skip_held: bool,
    /// Whether each device asks for what it lacks in an order of its own,
    /// not ascending.
    pub own_order: bool,
    /// Whether a peer is asked small batches, one at a time, until its
    /// answers show it is fast: batches double (16 to 256 ids) and the
    /// window grows by one while each answer comes within
    /// [`QUICK`] plus two round trips, and fall back when one does not.
    pub adaptive: bool,
}

/// An answer to a want that takes no longer than this, beyond two round
/// trips, shows the peer can be asked for more.
pub const QUICK: f64 = 0.25;

/// The smallest batch an adaptive fetcher asks for.
pub const SMALL_BATCH: usize = 8;

impl Config {
    /// The settings as the daemon has them, for `method`.
    pub fn daemon(method: Method, rtt_bytes: f64, first_symbols: usize) -> Config {
        Config {
            method,
            want_window: 8,
            first_symbols,
            rtt_bytes,
            kept: false,
            fetch_budget: 32 << 20,
            capped: true,
            notices: false,
            skip_held: false,
            own_order: false,
            adaptive: false,
        }
    }
}

/// What the daemon guesses an object's size to be before it has seen one.
const FIRST_GUESS: usize = 4096;

/// The most this side takes unasked from a peer, as the push of a whole
/// stripe: the daemon's, from its own devices.
const PUSH_MOST: u64 = 4 << 30;

/// What travels on a stream.
#[derive(Clone, Debug)]
pub enum Payload {
    /// An encoded message.
    Raw(Vec<u8>),
    /// An `objects` message, kept as its ids (the content is made from
    /// them, see [`object_bytes`]); its encoded length is exact.
    Objects(Vec<Id>),
    /// The end of the stream from this side.
    Fin,
}

/// One message (or end of stream) to send.
#[derive(Clone, Debug)]
pub struct Out {
    /// To whom.
    pub to: PeerId,
    /// On which stream.
    pub stream: StreamId,
    /// What.
    pub payload: Payload,
    /// Bytes on the stream: the varint length and the encoded message.
    pub len: usize,
    /// Whether it is an `objects` message.
    pub objects: bool,
}

/// An object's content, made from its id: the id, then zeros up to its
/// size. Sizes come from the scenario.
pub fn object_bytes(id: &Id, size: usize) -> Vec<u8> {
    let mut v = vec![0u8; size.max(32)];
    v[..32].copy_from_slice(id);
    v
}

fn varint_len(n: usize) -> usize {
    cardinal_encoding::varint(n as u64).len()
}

#[allow(dead_code)] // who each is with, kept for reading traces
enum Conv {
    /// A drill-down (or a summary's backstop), and whether objects that
    /// answer this side's summary may still come first.
    Recon {
        peer: PeerId,
        rec: Box<Reconciler<MemSet>>,
        objects_first: bool,
    },
    /// Reading a summary, to answer it.
    SummaryIn { peer: PeerId, reader: SummaryReader },
    /// A `want` of ours, waiting for its objects and the end; `direct`
    /// where a notice asked it, outside the spread.
    WantOut {
        peer: PeerId,
        ids: Vec<Id>,
        guess: usize,
        direct: bool,
        at: f64,
    },
    /// An exchange this side opened.
    Open {
        peer: PeerId,
        opener: Box<Opener>,
        asked_of_me: bool,
    },
    /// An exchange the peer opened.
    Answer {
        peer: PeerId,
        responder: Box<Responder>,
        asked_of_me: bool,
    },
    /// Over: what still arrives on it is ignored.
    Done,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Objects new to this node.
    pub new_objects: u64,
    /// Objects that arrived and were held already.
    pub dup_objects: u64,
    /// Turns of drill-down this node sent.
    pub turns: u64,
    /// RIBLT turns this node opened or sent.
    pub batches: u64,
    /// Symbols this node sent.
    pub symbols: u64,
    /// `want` messages this node sent.
    pub wants: u64,
    /// Objects this node pushed unasked or on `push me`.
    pub pushed: u64,
}

/// One device.
pub struct Node {
    /// Its index.
    pub me: PeerId,
    label: Label,
    cfg: Config,
    /// What it holds.
    pub set: MemSet,
    size: fn(&Id) -> usize,
    spread: Spread<PeerId>,
    outstanding: HashMap<PeerId, usize>,
    convs: HashMap<StreamId, Conv>,
    next_stream: u64,
    peers: Vec<PeerId>,
    /// What a round trip of each peer's link is worth, in bytes.
    link: HashMap<PeerId, f64>,
    /// Whether it pushes at all: a device on a slow or costly link does not.
    pushes: bool,
    /// Peers whose push of a stripe to this node has not ended, and ids
    /// listed by a peer waiting for another's push to end.
    pushing: HashMap<PeerId, Stripe>,
    deferred: Vec<(PeerId, Id, PeerId)>,
    /// Kept RIBLT symbols.
    kept: Option<Kept>,
    /// Objects seen and their bytes, for the fetcher's estimate, and the
    /// bytes expected of each peer's batches in flight.
    seen: (usize, usize),
    expected: HashMap<PeerId, usize>,
    /// Per peer, for an adaptive fetcher: ids per batch, and batches in
    /// flight.
    flow: HashMap<PeerId, (usize, usize)>,
    /// Round trip of each peer's link, seconds.
    rtts: HashMap<PeerId, f64>,
    /// Bytes a second each peer's answers came at, lately.
    rates: HashMap<PeerId, f64>,
    /// The time now, seconds, set by whoever runs it.
    pub now: f64,
    /// Counters.
    pub c: Counters,
}

impl Node {
    /// A node holding `set`, whose objects are `size(id)` bytes.
    pub fn new(me: PeerId, label: Label, cfg: Config, set: MemSet, size: fn(&Id) -> usize) -> Node {
        let kept = cfg
            .kept
            .then(|| Kept::of_set(&label, &set, Kept::DEFAULT_LEN));
        Node {
            me,
            label,
            cfg,
            set,
            size,
            spread: Spread::new(),
            outstanding: HashMap::new(),
            convs: HashMap::new(),
            next_stream: 0,
            peers: Vec::new(),
            link: HashMap::new(),
            pushes: true,
            pushing: HashMap::new(),
            deferred: Vec::new(),
            kept,
            seen: (0, 0),
            expected: HashMap::new(),
            flow: HashMap::new(),
            rtts: HashMap::new(),
            rates: HashMap::new(),
            now: 0.0,
            c: Counters::default(),
        }
        .ordered()
    }

    fn ordered(mut self) -> Node {
        if self.cfg.own_order {
            let key = *blake3::hash(&(self.me as u64).to_le_bytes()).as_bytes();
            self.spread = Spread::new().in_own_order(key);
        }
        self
    }

    /// Its link to `peer` has a round trip of `rtt` seconds.
    pub fn link_rtt(&mut self, peer: PeerId, rtt: f64) {
        self.rtts.insert(peer, rtt);
    }

    fn flow_of(&self, peer: PeerId) -> (usize, usize) {
        if !self.cfg.adaptive {
            return (MAX_WANT, self.cfg.want_window);
        }
        self.flow.get(&peer).copied().unwrap_or((SMALL_BATCH, 1))
    }

    /// A device on a slow or costly link: it pushes nothing.
    pub fn slow(mut self) -> Node {
        self.pushes = false;
        self
    }

    /// Its link to `peer` is worth `rtt_bytes` a round trip.
    pub fn link(&mut self, peer: PeerId, rtt_bytes: f64) {
        self.link.insert(peer, rtt_bytes);
        if !self.peers.contains(&peer) {
            self.peers.push(peer);
            self.peers.sort_unstable();
        }
    }

    fn rtt_bytes(&self, peer: PeerId) -> f64 {
        self.link
            .get(&peer)
            .copied()
            .unwrap_or(self.cfg.rtt_bytes)
            .min(256.0 * 1024.0)
    }

    fn stream(&mut self) -> StreamId {
        self.next_stream += 1;
        ((self.me as u64) << 40) | self.next_stream
    }

    fn raw(&self, to: PeerId, stream: StreamId, body: Vec<u8>) -> Out {
        let len = varint_len(body.len()) + body.len();
        Out {
            to,
            stream,
            payload: Payload::Raw(body),
            len,
            objects: false,
        }
    }

    fn msgs(&self, to: PeerId, stream: StreamId, ms: &[Message]) -> Vec<Out> {
        ms.iter()
            .map(|m| self.raw(to, stream, m.encode()))
            .collect()
    }

    fn fin(to: PeerId, stream: StreamId) -> Out {
        Out {
            to,
            stream,
            payload: Payload::Fin,
            len: 0,
            objects: false,
        }
    }

    /// `objects` messages for `ids` this node holds, in batches of 256 as
    /// the daemon makes them, with their exact encoded lengths.
    fn objects_outs(&self, to: PeerId, stream: StreamId, ids: &[Id]) -> Vec<Out> {
        let mut out = Vec::new();
        for chunk in ids.chunks(MAX_WANT) {
            let held: Vec<Id> = chunk
                .iter()
                .filter(|i| self.set.contains(i))
                .copied()
                .collect();
            let bodies = held.iter().map(|i| object_bytes(i, (self.size)(i)));
            for m in objects_messages(self.label, bodies) {
                let Message::Objects { objects, .. } = &m else {
                    unreachable!()
                };
                let these: Vec<Id> = objects
                    .iter()
                    .map(|o| o[..32].try_into().unwrap())
                    .collect();
                let body_len = m.encode().len();
                out.push(Out {
                    to,
                    stream,
                    payload: Payload::Objects(these),
                    len: varint_len(body_len) + body_len,
                    objects: true,
                });
            }
        }
        out
    }

    /// Begins reconciling with `peers` (this node opens).
    pub fn start(&mut self, peers: &[PeerId]) -> Vec<Out> {
        for p in peers {
            if !self.peers.contains(p) {
                self.peers.push(*p);
            }
        }
        self.peers.sort_unstable();
        let mut out = Vec::new();
        for &p in peers {
            out.extend(self.open(p));
        }
        out
    }

    /// Whether an exchange or drill-down with `peer` that this node opened
    /// is under way.
    fn open_with(&self, peer: PeerId) -> bool {
        self.convs.values().any(|c| match c {
            Conv::Open { peer: p, .. } => *p == peer,
            Conv::Recon { peer: p, .. } => *p == peer,
            _ => false,
        })
    }

    /// Opens a reconciliation with `p`.
    fn open(&mut self, p: PeerId) -> Vec<Out> {
        let st = self.stream();
        let mut out = Vec::new();
        match self.cfg.method {
            Method::Drill => {
                let mut rec = Box::new(Reconciler::new(self.label, self.set.clone()));
                let m = rec.initiate();
                self.c.turns += 1;
                out.push(self.raw(p, st, m.encode()));
                self.convs.insert(
                    st,
                    Conv::Recon {
                        peer: p,
                        rec,
                        objects_first: false,
                    },
                );
            }
            Method::Summary => {
                let bits = summary_bits(self.set.len());
                let nonce = *blake3::hash(&st.to_le_bytes()).as_bytes();
                for m in summary_messages(self.label, &self.set, nonce, bits, legacy::MAX_MESSAGE) {
                    out.push(self.raw(p, st, m.encode()));
                }
                self.c.turns += 1;
                let rec = Box::new(Reconciler::new(self.label, self.set.clone()));
                self.convs.insert(
                    st,
                    Conv::Recon {
                        peer: p,
                        rec,
                        objects_first: true,
                    },
                );
            }
            Method::Riblt | Method::RibltPush => {
                let stripe = (self.cfg.method == Method::RibltPush).then(|| {
                    let k = self.peers.len().max(1);
                    let j = self.peers.iter().position(|q| *q == p).unwrap_or(0);
                    let cap = if k > 1 && self.cfg.capped {
                        Some((self.rtt_bytes(p) as u64).clamp(16 << 10, 8 << 20))
                    } else {
                        Some(PUSH_MOST)
                    };
                    Stripe {
                        index: (j % 256) as u32,
                        of: k.min(256) as u32,
                        at_most: cap,
                    }
                });
                let (opener, first) = Opener::new(
                    self.label,
                    self.set.clone(),
                    self.kept.as_ref(),
                    self.cfg.first_symbols,
                    stripe,
                );
                self.c.batches += 1;
                self.c.symbols += opener.symbols_sent();
                out.extend(self.msgs(p, st, &first));
                if let Some(s) = stripe {
                    self.pushing.insert(p, s);
                }
                self.convs.insert(
                    st,
                    Conv::Open {
                        peer: p,
                        opener: Box::new(opener),
                        asked_of_me: false,
                    },
                );
            }
        }
        out
    }

    /// `peer` holds `ids`, which this node may lack: fetch them, spread.
    fn learn(&mut self, peer: PeerId, ids: Vec<Id>) -> Vec<Out> {
        let ids: Vec<Id> = ids.into_iter().filter(|i| !self.set.contains(i)).collect();
        if ids.is_empty() {
            return Vec::new();
        }
        self.spread.learn(self.label, peer, ids);
        self.pump(peer)
    }

    /// Sends `want`s to `peer` while it has batches nobody is asked for
    /// and fewer than the window are in flight.
    fn pump(&mut self, peer: PeerId) -> Vec<Out> {
        let mut out = Vec::new();
        loop {
            let busy = self.outstanding.get(&peer).copied().unwrap_or(0);
            let (batch_ids, window) = self.flow_of(peer);
            if busy >= window {
                break;
            }
            let each = self.seen.1.checked_div(self.seen.0).unwrap_or(FIRST_GUESS);
            let expected = self.expected.get(&peer).copied().unwrap_or(0);
            if self.cfg.fetch_budget > 0
                && busy > 0
                && expected + each * MAX_WANT > self.cfg.fetch_budget
            {
                break;
            }
            let mut batch = self.spread.take(&self.label, peer, batch_ids);
            if batch.is_empty() {
                break;
            }
            if self.cfg.skip_held {
                let (held, lacked): (Vec<Id>, Vec<Id>) =
                    batch.into_iter().partition(|i| self.set.contains(i));
                let set = &self.set;
                self.spread
                    .settle(&self.label, peer, &held, |i| set.contains(i));
                batch = lacked;
                if batch.is_empty() {
                    continue;
                }
            }
            let guess = each * batch.len();
            *self.expected.entry(peer).or_default() += guess;
            let st = self.stream();
            for m in want_messages(self.label, &batch) {
                out.push(self.raw(peer, st, m.encode()));
                self.c.wants += 1;
            }
            out.push(Node::fin(peer, st));
            *self.outstanding.entry(peer).or_default() += 1;
            self.convs.insert(
                st,
                Conv::WantOut {
                    peer,
                    ids: batch,
                    guess,
                    direct: false,
                    at: self.now,
                },
            );
        }
        out
    }

    fn pump_all(&mut self) -> Vec<Out> {
        let mut out = Vec::new();
        let mut peers: Vec<PeerId> = self.outstanding.keys().copied().collect();
        peers.extend(self.peers.iter().copied());
        peers.sort_unstable();
        peers.dedup();
        for p in peers {
            out.extend(self.pump(p));
        }
        out
    }

    /// Objects arrived from `from`: keeps the new ones, and passes news on.
    fn take(&mut self, from: PeerId, ids: &[Id]) -> (Vec<Id>, Vec<Out>) {
        let mut new = Vec::new();
        for id in ids {
            self.seen.0 += 1;
            self.seen.1 += (self.size)(id);
            if self.set.insert(*id) {
                if let Some(k) = &mut self.kept {
                    k.insert(id);
                }
                self.c.new_objects += 1;
                new.push(*id);
            } else {
                self.c.dup_objects += 1;
            }
        }
        let mut out = Vec::new();
        if self.cfg.notices && !new.is_empty() {
            let head = *new.iter().max().unwrap();
            for q in self.peers.clone() {
                if q == from {
                    continue;
                }
                let st = self.stream();
                let m = Message::Heads {
                    label: self.label,
                    ids: vec![head],
                };
                out.push(self.raw(q, st, m.encode()));
                out.push(Node::fin(q, st));
            }
        }
        (new, out)
    }

    /// The peer ended `stream`.
    pub fn on_fin(&mut self, from: PeerId, stream: StreamId) -> Vec<Out> {
        match self.convs.remove(&stream) {
            Some(Conv::WantOut {
                peer,
                ids,
                guess,
                direct,
                at,
            }) => {
                if direct {
                    return Vec::new();
                }
                if self.cfg.adaptive {
                    let rtt = self.rtts.get(&peer).copied().unwrap_or(0.1);
                    let (b, w) = self.flow_of(peer);
                    let took = (self.now - at).max(1e-6);
                    let bytes: usize = ids.iter().map(|i| (self.size)(i)).sum();
                    let rate = bytes as f64 / took;
                    let r = self.rates.entry(peer).or_insert(rate);
                    *r = 0.5 * *r + 0.5 * rate;
                    let mine = *r;
                    let best = self.rates.values().copied().fold(0.0, f64::max);
                    let quick = took <= QUICK + 2.0 * rtt || mine >= best / 2.0;
                    let next = if quick {
                        if b < MAX_WANT {
                            ((b * 2).min(MAX_WANT), w)
                        } else {
                            (b, (w * 2).min(self.cfg.want_window))
                        }
                    } else {
                        ((b / 2).max(SMALL_BATCH), 1)
                    };
                    self.flow.insert(peer, next);
                }
                if let Some(e) = self.expected.get_mut(&peer) {
                    *e -= guess;
                }
                let set = &self.set;
                self.spread
                    .settle(&self.label, peer, &ids, |i| set.contains(i));
                if let Some(n) = self.outstanding.get_mut(&peer) {
                    *n -= 1;
                }
                self.pump_all()
            }
            Some(Conv::Open { opener, .. }) => {
                // The responder's half has ended: its push is over, and what
                // was asked of it and did not come goes by want.
                let mut out = self.push_over(from);
                out.extend(self.learn(from, opener.unanswered()));
                out
            }
            Some(Conv::Answer { responder, .. }) => self.learn(from, responder.unanswered()),
            Some(other) => {
                self.convs.insert(stream, other);
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    /// A message from `from` on `stream`.
    pub fn on_message(&mut self, from: PeerId, stream: StreamId, payload: &Payload) -> Vec<Out> {
        let body = match payload {
            Payload::Objects(ids) => return self.on_objects(from, stream, ids),
            Payload::Raw(b) => b,
            Payload::Fin => return self.on_fin(from, stream),
        };
        match legacy::Message::decode(body) {
            Ok(m) => self.on_legacy(from, stream, m),
            Err(cardinal_sync::SyncError::UnknownOp(6 | 7)) => {
                let m = Message::decode(body).expect("an exchange's message");
                self.on_exchange(from, stream, m)
            }
            Err(e) => panic!("bad message: {e}"),
        }
    }

    fn on_objects(&mut self, from: PeerId, stream: StreamId, ids: &[Id]) -> Vec<Out> {
        let sized: Vec<(Option<Id>, usize)> =
            ids.iter().map(|i| (Some(*i), (self.size)(i))).collect();
        match self.convs.get_mut(&stream) {
            Some(Conv::Open { opener, .. }) => opener.on_objects(&sized).expect("pushed objects"),
            Some(Conv::Answer { responder, .. }) => {
                responder.on_objects(&sized).expect("pushed objects")
            }
            _ => {}
        }
        let (new, out) = self.take(from, ids);
        if let Some(Conv::Recon {
            rec, objects_first, ..
        }) = self.convs.get_mut(&stream)
        {
            if *objects_first {
                for id in new {
                    rec.set_mut().insert(id);
                }
            }
        }
        out
    }

    fn on_legacy(&mut self, from: PeerId, st: StreamId, m: legacy::Message) -> Vec<Out> {
        let mut out = Vec::new();
        match m {
            legacy::Message::Reconcile { .. } => {
                let conv = self.convs.entry(st).or_insert_with(|| Conv::Recon {
                    peer: from,
                    rec: Box::new(Reconciler::new(self.label, self.set.clone())),
                    objects_first: false,
                });
                let Conv::Recon {
                    peer,
                    rec,
                    objects_first,
                } = conv
                else {
                    return out;
                };
                let peer = *peer;
                *objects_first = false;
                let turn = rec.handle(&m).expect("reconcile");
                let wanted = rec.take_wanted();
                let done = rec.is_done();
                if !turn.is_empty() {
                    self.c.turns += 1;
                }
                for t in turn {
                    out.push(self.raw(peer, st, t.encode()));
                }
                if done {
                    out.push(Node::fin(peer, st));
                    self.convs.insert(st, Conv::Done);
                }
                out.extend(self.learn(peer, wanted));
            }
            legacy::Message::Summary { .. } => {
                let conv = self.convs.entry(st).or_insert_with(|| Conv::SummaryIn {
                    peer: from,
                    reader: SummaryReader::new(self.label, 64 << 20),
                });
                let Conv::SummaryIn { reader, .. } = conv else {
                    return out;
                };
                let Some(summary) = reader.push(&m).expect("summary") else {
                    return out;
                };
                let ids = summary.to_send(&self.set);
                out.extend(self.objects_outs(from, st, &ids));
                let mut rec = Box::new(Reconciler::new(self.label, self.set.clone()));
                out.push(self.raw(from, st, rec.initiate().encode()));
                self.c.turns += 1;
                self.convs.insert(
                    st,
                    Conv::Recon {
                        peer: from,
                        rec,
                        objects_first: false,
                    },
                );
            }
            legacy::Message::Want { ids, .. } => {
                out.extend(self.objects_outs(from, st, &ids[..ids.len().min(MAX_WANT)]));
                out.push(Node::fin(from, st));
            }
            legacy::Message::Heads { ids, .. } => {
                // A notice: what it names and this node lacks comes from the
                // sender, and the parents by reconciling with it.
                let missing: Vec<Id> = ids.into_iter().filter(|i| !self.set.contains(i)).collect();
                if !missing.is_empty() {
                    let st2 = self.stream();
                    for m in want_messages(self.label, &missing) {
                        out.push(self.raw(from, st2, m.encode()));
                    }
                    out.push(Node::fin(from, st2));
                    self.convs.insert(
                        st2,
                        Conv::WantOut {
                            peer: from,
                            ids: missing,
                            guess: 0,
                            direct: true,
                            at: self.now,
                        },
                    );
                    if !self.open_with(from) {
                        out.extend(self.open(from));
                    }
                }
            }
            legacy::Message::Objects { .. } => unreachable!("objects travel as Payload::Objects"),
        }
        out
    }

    fn on_exchange(&mut self, from: PeerId, st: StreamId, m: Message) -> Vec<Out> {
        if matches!(m, Message::Symbols(_)) && !self.convs.contains_key(&st) {
            let mut r = Responder::new(
                self.label,
                self.set.clone(),
                Tuning {
                    rtt_bytes: self.rtt_bytes(from),
                },
            );
            if let Some(k) = &self.kept {
                r = r.with_kept(k.clone());
            }
            self.convs.insert(
                st,
                Conv::Answer {
                    peer: from,
                    responder: Box::new(r),
                    asked_of_me: false,
                },
            );
        }
        let push_method = self.cfg.method == Method::RibltPush;
        let single = self.peers.len() <= 1;
        let step = match self.convs.get_mut(&st) {
            Some(Conv::Open { opener, .. }) => opener.on_message(&m),
            Some(Conv::Answer { responder, .. }) => responder.on_message(&m),
            _ => return Vec::new(),
        }
        .expect("a well-formed exchange");
        let mut out = Vec::new();
        let opener_side = matches!(self.convs.get(&st), Some(Conv::Open { .. }));
        match step {
            Step::Nothing => {}
            Step::Send(ms) => {
                for m in &ms {
                    if let Message::Symbols(s) = m {
                        if let cardinal_sync::Body::Symbols { packed, .. } = &s.body {
                            self.c.symbols += cardinal_sync::symbols_of(packed).len() as u64;
                        }
                    }
                }
                self.c.batches += 1;
                out.extend(self.msgs(from, st, &ms));
            }
            Step::Difference {
                lack,
                they_lack,
                stripe,
            } => {
                let ask = if push_method && single {
                    lack.clone()
                } else {
                    Vec::new()
                };
                let asked: HashSet<Id> = ask.iter().copied().collect();
                let rest: Vec<Id> = lack.into_iter().filter(|i| !asked.contains(i)).collect();
                if opener_side {
                    let Some(Conv::Open { opener, .. }) = self.convs.get_mut(&st) else {
                        unreachable!()
                    };
                    let ms = opener.found(ask);
                    out.extend(self.msgs(from, st, &ms));
                    out.push(Node::fin(from, st));
                    out.extend(self.push_over(from));
                } else {
                    let pushed = match stripe {
                        Some(s) if push_method && self.pushes => {
                            let size = self.size;
                            choose_push(&they_lack, s, |i| Some(size(i)))
                        }
                        _ => Vec::new(),
                    };
                    self.c.pushed += pushed.len() as u64;
                    let Some(Conv::Answer { responder, .. }) = self.convs.get_mut(&st) else {
                        unreachable!()
                    };
                    let ms = responder.answer(ask, pushed.clone());
                    let (push_me, rest_ms): (Vec<Message>, Vec<Message>) =
                        ms.into_iter().partition(
                            |m| matches!(m, Message::Answer(a) if a.status == Status::PushMe),
                        );
                    out.extend(self.msgs(from, st, &push_me));
                    out.extend(self.objects_outs(from, st, &pushed));
                    out.extend(self.msgs(from, st, &rest_ms));
                    out.push(Node::fin(from, st));
                }
                out.extend(self.listed(from, rest));
            }
            Step::PushAsked(ids) => {
                if self.pushes {
                    self.c.pushed += ids.len() as u64;
                    out.extend(self.objects_outs(from, st, &ids));
                }
                out.push(Node::fin(from, st));
                if let Some(Conv::Open { asked_of_me, .. } | Conv::Answer { asked_of_me, .. }) =
                    self.convs.get_mut(&st)
                {
                    *asked_of_me = true;
                }
            }
            Step::Lacks(ids) => {
                let asked = match self.convs.get(&st) {
                    Some(Conv::Open { asked_of_me, .. } | Conv::Answer { asked_of_me, .. }) => {
                        *asked_of_me
                    }
                    _ => false,
                };
                if !asked {
                    out.push(Node::fin(from, st));
                }
                if opener_side {
                    out.extend(self.push_over(from));
                }
                out.extend(self.listed(from, ids));
            }
        }
        out
    }

    /// `peer`'s push to this node has ended: what waited on it is fetched,
    /// where still lacking.
    fn push_over(&mut self, peer: PeerId) -> Vec<Out> {
        if self.pushing.remove(&peer).is_none() {
            return Vec::new();
        }
        let (ready, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.deferred)
            .into_iter()
            .partition(|(_, _, pusher)| *pusher == peer || !self.pushing.contains_key(pusher));
        self.deferred = wait;
        let mut by: HashMap<PeerId, Vec<Id>> = HashMap::new();
        for (p, id, _) in ready {
            by.entry(p).or_default().push(id);
        }
        let mut out = Vec::new();
        for (p, ids) in by {
            out.extend(self.learn(p, ids));
        }
        out
    }

    /// A peer listed what this node lacks: what is in a stripe a peer is
    /// pushing (another, or this one on the exchange this node opened)
    /// waits for that push to end.
    fn listed(&mut self, from: PeerId, lack: Vec<Id>) -> Vec<Out> {
        let mut now = Vec::new();
        for id in lack {
            match self
                .pushing
                .iter()
                .find(|(_, s)| s.holds(&id))
                .map(|(p, _)| *p)
            {
                Some(pusher) => self.deferred.push((from, id, pusher)),
                None => now.push(id),
            }
        }
        self.learn(from, now)
    }

    /// Whether nothing is left in flight at this node.
    pub fn idle(&self) -> bool {
        self.outstanding.values().all(|n| *n == 0) && self.spread.len(&self.label) == 0
    }
}
