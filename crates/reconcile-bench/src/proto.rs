//! One device's side of reconciling one set with its peers, without I/O:
//! messages in, messages out. The drill-down, summary, want and objects
//! paths follow `crates/cardinald/src/net.rs` (`converse`,
//! `answer_summary`, `Fetcher`, `fetch_worker`, `fetch_raw`); the RIBLT
//! paths are this experiment's.

use std::collections::{HashMap, HashSet};

use cardinal_sync::riblt::{
    self, in_stripe, pack, unpack, Decoder, Encoder, Kept, RibltMessage, Status, IDS_PER_MESSAGE,
    SYMBOLS_PER_MESSAGE,
};
use cardinal_sync::{
    objects_messages, summary_bits, summary_messages, want_messages, Id, Label, MemSet, Message,
    Reconciler, SetStore, Spread, SummaryReader, MAX_MESSAGE, MAX_WANT,
};

/// A node, by index.
pub type PeerId = usize;
/// A stream, unique across the whole run.
pub type StreamId = u64;

/// How sets are reconciled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// Range-based drill-down, as on any link today.
    Drill,
    /// A summary, the answer's objects, then the drill-down as backstop,
    /// as on long links today.
    Summary,
    /// RIBLT, with plain id lists where they are cheaper; wants.
    Riblt,
    /// RIBLT, the responder pushing what the initiator lacks (its stripe of
    /// it, with several peers).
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
    /// `want` batches in flight per peer: 1 in the daemon today.
    pub want_window: usize,
    /// Symbols in a first RIBLT batch.
    pub first_symbols: usize,
    /// What a round trip is worth, in bytes: the link's rate times its
    /// round trip, but no more than 256 KiB, as a session's window early on
    /// carries little more. A RIBLT responder weighs a round trip against
    /// bytes.
    pub rtt_bytes: f64,
    /// Whether RIBLT symbols are kept between reconciliations
    /// ([`Kept`]), or coded from the set each time.
    pub kept: bool,
    /// The most a peer's fetcher has come or expected, in bytes, as the
    /// daemon's `FETCH_BUDGET` (0: no limit but the window).
    pub fetch_budget: usize,
}

/// What the daemon guesses an object's size to be before it has seen one.
const FIRST_GUESS: usize = 4096;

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
    /// A `want` of ours, waiting for its objects and the end.
    WantOut {
        peer: PeerId,
        ids: Vec<Id>,
        guess: usize,
    },
    /// A RIBLT this side opened.
    RibltInit {
        peer: PeerId,
        log_pos: usize,
        enc: Option<Box<Encoder>>,
        ids_in: Vec<Id>,
        lack_in: Vec<Id>,
        push_in: Vec<Id>,
    },
    /// A RIBLT the peer opened.
    RibltResp {
        peer: PeerId,
        log_pos: usize,
        remote_count: u64,
        dec: Option<Box<Decoder>>,
        stripe: Option<(u32, u32)>,
        ids_in: Vec<Id>,
        answered: bool,
        /// It asked for the initiator's ids, and takes no more symbols.
        asked_ids: bool,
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
    /// RIBLT batches of symbols (or lists) this node sent.
    pub batches: u64,
    /// Symbols this node sent.
    pub symbols: u64,
    /// `want` messages this node sent.
    pub wants: u64,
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
    /// Push mode: peers whose push has ended, and ids listed by a peer
    /// that another peer's push should bring.
    push_done: HashSet<PeerId>,
    deferred: Vec<(PeerId, Id)>,
    /// Kept RIBLT symbols, and every id added since the start, so that the
    /// set as it was when a reconciliation began can be had again.
    kept: Option<Kept>,
    added: Vec<Id>,
    /// Objects seen and their bytes, for the fetcher's estimate, and the
    /// bytes expected of each peer's batches in flight.
    seen: (usize, usize),
    expected: HashMap<PeerId, usize>,
    /// Counters.
    pub c: Counters,
}

impl Node {
    /// A node holding `set`, whose objects are `size(id)` bytes.
    pub fn new(me: PeerId, label: Label, cfg: Config, set: MemSet, size: fn(&Id) -> usize) -> Node {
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
            push_done: HashSet::new(),
            deferred: Vec::new(),
            kept: None,
            added: Vec::new(),
            seen: (0, 0),
            expected: HashMap::new(),
            c: Counters::default(),
        }
        .keeping()
    }

    /// With kept symbols, if the configuration says so: coded once here,
    /// as a device would have them from before.
    fn keeping(mut self) -> Node {
        if self.cfg.kept {
            self.kept = Some(Kept::of_set(&self.label, &self.set, Kept::DEFAULT_LEN));
        }
        self
    }

    /// The set as it was when `pos` ids had been added.
    fn set_at(&self, pos: usize) -> MemSet {
        let mut s = self.set.clone();
        for id in &self.added[pos..] {
            s.remove(id);
        }
        s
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
            let msgs = objects_messages(self.label, bodies);
            for m in msgs {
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

    /// Begins reconciling with `peers` (this node initiates).
    pub fn start(&mut self, peers: &[PeerId]) -> Vec<Out> {
        self.peers = peers.to_vec();
        let mut out = Vec::new();
        let k = peers.len() as u32;
        // One encoder and one first batch, the same for every peer (the
        // checks are keyed with the label): each peer then gets a copy, to
        // go on from as it asks for more.
        let mut shared: Option<(Encoder, Vec<u8>)> = None;
        for (j, &p) in peers.iter().enumerate() {
            let st = self.stream();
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
                    for m in summary_messages(self.label, &self.set, nonce, bits, MAX_MESSAGE) {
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
                    let stripe = (self.cfg.method == Method::RibltPush).then_some((j as u32, k));
                    let n = self.set.len();
                    let enc = if n * 34 <= self.cfg.first_symbols * 43 {
                        let ids: Vec<Id> = self.set.iter().copied().collect();
                        out.extend(self.id_list_outs(p, st, &ids, stripe));
                        None
                    } else {
                        if shared.is_none() {
                            let mut enc = match &self.kept {
                                Some(k) => Encoder::from_kept(k),
                                None => Encoder::new(&self.label, &self.set),
                            };
                            let n = self.cfg.first_symbols.max(1);
                            let syms = pack(&enc.produce_n_with(n, &self.set));
                            shared = Some((enc, syms));
                        }
                        let (enc, syms) = shared.as_ref().unwrap();
                        out.extend(self.packed_outs(p, st, syms, stripe));
                        Some(Box::new(enc.clone()))
                    };
                    self.c.batches += 1;
                    self.convs.insert(
                        st,
                        Conv::RibltInit {
                            peer: p,
                            log_pos: self.added.len(),
                            enc,
                            ids_in: Vec::new(),
                            lack_in: Vec::new(),
                            push_in: Vec::new(),
                        },
                    );
                }
            }
        }
        out
    }

    fn id_list_outs(
        &self,
        to: PeerId,
        st: StreamId,
        ids: &[Id],
        stripe: Option<(u32, u32)>,
    ) -> Vec<Out> {
        let n = ids.len() as u64;
        let mut chunks: Vec<&[Id]> = ids.chunks(IDS_PER_MESSAGE).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let m = RibltMessage::Symbols {
                    label: self.label,
                    count: n,
                    first: 0,
                    symbols: Vec::new(),
                    ids: Some(c.to_vec()),
                    end: i == last,
                    stripe,
                };
                self.raw(to, st, m.encode())
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn symbol_outs(
        &mut self,
        to: PeerId,
        st: StreamId,
        enc: &mut Encoder,
        n: usize,
        stripe: Option<(u32, u32)>,
        log_pos: usize,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        let mut left = n.max(1);
        self.c.symbols += left as u64;
        // Past the kept symbols, the set as it was when this began.
        let then = enc.needs_set_for(left).then(|| self.set_at(log_pos));
        while left > 0 {
            let take = left.min(SYMBOLS_PER_MESSAGE);
            let first = enc.next_index();
            let syms = match &then {
                Some(set) => enc.produce_n_with(take, set),
                None => enc.produce_n(take),
            };
            left -= take;
            let m = RibltMessage::Symbols {
                label: self.label,
                count: self.set.len() as u64,
                first,
                symbols: pack(&syms),
                ids: None,
                end: left == 0,
                stripe,
            };
            out.push(self.raw(to, st, m.encode()));
        }
        out
    }

    /// The first batch, already packed, as messages.
    fn packed_outs(
        &mut self,
        to: PeerId,
        st: StreamId,
        packed: &[u8],
        stripe: Option<(u32, u32)>,
    ) -> Vec<Out> {
        let per = SYMBOLS_PER_MESSAGE;
        let mut syms = unpack(packed).expect("own symbols");
        self.c.symbols += syms.len() as u64;
        let mut out = Vec::new();
        let mut first = 0u64;
        while !syms.is_empty() {
            let rest = syms.split_off(per.min(syms.len()));
            let n = syms.len() as u64;
            let m = RibltMessage::Symbols {
                label: self.label,
                count: self.set.len() as u64,
                first,
                symbols: pack(&syms),
                ids: None,
                end: rest.is_empty(),
                stripe,
            };
            first += n;
            out.push(self.raw(to, st, m.encode()));
            syms = rest;
        }
        out
    }

    fn answer_outs(&self, to: PeerId, st: StreamId, status: Status, ids: &[Id]) -> Vec<Out> {
        let mut chunks: Vec<&[Id]> = ids.chunks(IDS_PER_MESSAGE).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        chunks
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let m = RibltMessage::Answer {
                    label: self.label,
                    status,
                    ids: c.to_vec(),
                    end: i == last,
                };
                self.raw(to, st, m.encode())
            })
            .collect()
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
            if busy >= self.cfg.want_window {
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
            let batch = self.spread.take(&self.label, peer, MAX_WANT);
            if batch.is_empty() {
                break;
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

    /// Objects arrived: keeps the new ones. Returns how many were new.
    fn take(&mut self, ids: &[Id]) -> Vec<Id> {
        let mut new = Vec::new();
        for id in ids {
            self.seen.0 += 1;
            self.seen.1 += (self.size)(id);
            if self.set.insert(*id) {
                if let Some(k) = &mut self.kept {
                    k.insert(id);
                }
                self.added.push(*id);
                self.c.new_objects += 1;
                new.push(*id);
            } else {
                self.c.dup_objects += 1;
            }
        }
        new
    }

    /// The peer ended `stream`.
    pub fn on_fin(&mut self, _from: PeerId, stream: StreamId) -> Vec<Out> {
        match self.convs.remove(&stream) {
            Some(Conv::WantOut { peer, ids, guess }) => {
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
            Payload::Objects(ids) => {
                let new = self.take(ids);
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
                return Vec::new();
            }
            Payload::Raw(b) => b,
            Payload::Fin => return self.on_fin(from, stream),
        };
        match Message::decode(body) {
            Ok(m) => self.on_sync(from, stream, m),
            Err(cardinal_sync::SyncError::UnknownOp(6 | 7)) => {
                let m = RibltMessage::decode(body).expect("riblt message");
                self.on_riblt(from, stream, m)
            }
            Err(e) => panic!("bad message: {e}"),
        }
    }

    fn on_sync(&mut self, from: PeerId, st: StreamId, m: Message) -> Vec<Out> {
        let mut out = Vec::new();
        match m {
            Message::Reconcile { .. } => {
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
            Message::Summary { .. } => {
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
            Message::Want { ids, .. } => {
                out.extend(self.objects_outs(from, st, &ids[..ids.len().min(MAX_WANT)]));
                out.push(Node::fin(from, st));
            }
            Message::Objects { .. } | Message::Heads { .. } => {
                unreachable!("objects travel as Payload::Objects")
            }
        }
        out
    }

    fn on_riblt(&mut self, from: PeerId, st: StreamId, m: RibltMessage) -> Vec<Out> {
        match m {
            RibltMessage::Symbols {
                count,
                symbols,
                ids,
                end,
                stripe,
                ..
            } => self.on_symbols(from, st, count, symbols, ids, end, stripe),
            RibltMessage::Answer {
                status, ids, end, ..
            } => self.on_answer(from, st, status, ids, end),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_symbols(
        &mut self,
        from: PeerId,
        st: StreamId,
        count: u64,
        symbols: Vec<u8>,
        ids: Option<Vec<Id>>,
        end: bool,
        stripe: Option<(u32, u32)>,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        let conv = self.convs.entry(st).or_insert_with(|| Conv::RibltResp {
            peer: from,
            remote_count: count,
            dec: None,
            stripe,
            ids_in: Vec::new(),
            answered: false,
            asked_ids: false,
            log_pos: self.added.len(),
        });
        let Conv::RibltResp {
            dec,
            ids_in,
            answered,
            asked_ids,
            log_pos,
            ..
        } = conv
        else {
            return out;
        };
        let log_pos = *log_pos;
        if *answered || (*asked_ids && ids.is_none()) {
            return out;
        }
        if let Some(ids) = ids {
            ids_in.extend(ids);
            if !end {
                return out;
            }
            // The whole of their set: the difference exactly.
            let theirs = std::mem::take(ids_in);
            *answered = true;
            return self.exact(from, st, theirs);
        }
        let n_mine = self.set.len() as f64;
        if dec.is_none() {
            // Before decoding anything: the counts alone may show that a
            // plain list is cheaper than the symbols it would take.
            let lower = (count as f64 - n_mine).abs();
            let more = (1.45 * lower + 32.0 - self.cfg.first_symbols as f64).max(0.0);
            if more > 0.0 {
                let rtt = self.cfg.rtt_bytes;
                let (c_more, c_my, c_your) =
                    (more * 43.0 + rtt, n_mine * 34.0, count as f64 * 34.0 + rtt);
                if c_my <= c_more && c_my <= c_your {
                    *answered = true;
                    let mine: Vec<Id> = self.set.iter().copied().collect();
                    out.extend(self.answer_outs(from, st, Status::MyIds, &mine));
                    return out;
                }
                if c_your < c_more {
                    *asked_ids = true;
                    out.extend(self.answer_outs(from, st, Status::YourIds, &[]));
                    return out;
                }
            }
            *dec = Some(Box::new(match &self.kept {
                Some(k) => Decoder::with_kept(k),
                None => Decoder::new(&self.label, &self.set),
            }));
        }
        let syms = unpack(&symbols).expect("symbols");
        let then = dec
            .as_ref()
            .unwrap()
            .needs_set_for(syms.len())
            .then(|| self.set_at(log_pos));
        let Some(Conv::RibltResp {
            dec,
            answered,
            asked_ids,
            ..
        }) = self.convs.get_mut(&st)
        else {
            unreachable!()
        };
        let d = dec.as_mut().unwrap();
        match &then {
            Some(set) => d.add_batch_with(syms, set),
            None => d.add_batch(syms),
        }
        d.decode();
        if d.is_decoded() {
            *answered = true;
            let lack = d.remote().to_vec();
            let they_lack = d.local().to_vec();
            out.extend(self.decoded(from, st, they_lack, lack));
            return out;
        }
        if !end {
            return out;
        }
        let got = d.received() as f64;
        let est = d.estimate().max((count as f64 - n_mine).abs());
        let need = (1.45 * est + 32.0).ceil();
        let more = (need - got).max(got / 2.0).max(64.0);
        let rtt = self.cfg.rtt_bytes;
        let (c_more, c_my, c_your) = (more * 43.0 + rtt, n_mine * 34.0, count as f64 * 34.0 + rtt);
        if c_my <= c_more && c_my <= c_your {
            *answered = true;
            let mine: Vec<Id> = self.set.iter().copied().collect();
            out.extend(self.answer_outs(from, st, Status::MyIds, &mine));
        } else if c_your < c_more {
            *asked_ids = true;
            out.extend(self.answer_outs(from, st, Status::YourIds, &[]));
        } else {
            out.extend(self.answer_outs(from, st, Status::More(more as u64), &[]));
        }
        out
    }

    /// The responder knows the initiator's whole set.
    fn exact(&mut self, from: PeerId, st: StreamId, theirs: Vec<Id>) -> Vec<Out> {
        let theirs = MemSet::from_unsorted(theirs);
        let lack: Vec<Id> = theirs
            .iter()
            .filter(|i| !self.set.contains(i))
            .copied()
            .collect();
        let they_lack: Vec<Id> = self
            .set
            .iter()
            .filter(|i| !theirs.contains(i))
            .copied()
            .collect();
        self.decoded(from, st, they_lack, lack)
    }

    /// The difference is known: push the stripe of what the initiator
    /// lacks, if asked to, and list the rest; and fetch what this side
    /// lacks, or, pushing, ask the initiator to push it.
    fn decoded(&mut self, to: PeerId, st: StreamId, they_lack: Vec<Id>, lack: Vec<Id>) -> Vec<Out> {
        let stripe = match self.convs.get(&st) {
            Some(Conv::RibltResp { stripe, .. }) => *stripe,
            _ => None,
        };
        let mut out = Vec::new();
        if stripe.is_some() {
            if !lack.is_empty() {
                out.extend(self.answer_outs(to, st, Status::PushMe, &lack));
            }
        } else {
            out.extend(self.learn(to, lack));
        }
        let list = match stripe {
            Some(s) => {
                let (push, list): (Vec<Id>, Vec<Id>) =
                    they_lack.into_iter().partition(|i| in_stripe(i, s));
                out.extend(self.objects_outs(to, st, &push));
                list
            }
            None => they_lack,
        };
        out.extend(self.answer_outs(to, st, Status::Decoded, &list));
        out.push(Node::fin(to, st));
        out
    }

    fn on_answer(
        &mut self,
        from: PeerId,
        st: StreamId,
        status: Status,
        ids: Vec<Id>,
        end: bool,
    ) -> Vec<Out> {
        let mut out = Vec::new();
        if let Some(Conv::RibltResp { ids_in, .. }) = self.convs.get_mut(&st) {
            // The initiator worked the difference out from our ids: what
            // it lists, we lack.
            ids_in.extend(ids);
            if end {
                let ids = std::mem::take(ids_in);
                if status == Status::PushMe {
                    // It lacks these, which we hold: push them.
                    return self.objects_outs(from, st, &ids);
                }
                self.convs.insert(st, Conv::Done);
                return self.learn(from, ids);
            }
            return out;
        }
        let push = self.cfg.method == Method::RibltPush;
        let Some(Conv::RibltInit {
            enc,
            ids_in,
            lack_in,
            push_in,
            log_pos,
            ..
        }) = self.convs.get_mut(&st)
        else {
            return out;
        };
        let log_pos = *log_pos;
        match status {
            Status::PushMe => {
                push_in.extend(ids);
                if end {
                    let ids = std::mem::take(push_in);
                    out.extend(self.objects_outs(from, st, &ids));
                }
            }
            Status::Decoded => {
                lack_in.extend(ids);
                if !end {
                    return out;
                }
                let lack = std::mem::take(lack_in);
                self.convs.insert(st, Conv::Done);
                out.extend(self.listed(from, lack));
            }
            Status::More(n) => {
                let mut e = enc.take().expect("an encoder");
                let n = n as usize;
                self.c.batches += 1;
                out.extend(self.symbol_outs(from, st, &mut e, n, None, log_pos));
                if let Some(Conv::RibltInit { enc, .. }) = self.convs.get_mut(&st) {
                    *enc = Some(e);
                }
            }
            Status::MyIds => {
                ids_in.extend(ids);
                if !end {
                    return out;
                }
                let theirs = MemSet::from_unsorted(std::mem::take(ids_in));
                self.convs.insert(st, Conv::Done);
                let lack: Vec<Id> = theirs
                    .iter()
                    .filter(|i| !self.set.contains(i))
                    .copied()
                    .collect();
                let they_lack: Vec<Id> = self
                    .set
                    .iter()
                    .filter(|i| !theirs.contains(i))
                    .copied()
                    .collect();
                // With one peer, pushing goes both ways; with several, what
                // this side lacks is spread over them as wants.
                let ask_push = push && self.peers.len() == 1 && !lack.is_empty();
                if ask_push {
                    out.extend(self.answer_outs(from, st, Status::PushMe, &lack));
                }
                if push {
                    out.extend(self.objects_outs(from, st, &they_lack));
                    out.extend(self.answer_outs(from, st, Status::Decoded, &[]));
                } else {
                    out.extend(self.answer_outs(from, st, Status::Decoded, &they_lack));
                }
                out.push(Node::fin(from, st));
                // Push stripes are not used on this path: nothing to defer.
                self.push_done.insert(from);
                if !ask_push {
                    out.extend(self.learn(from, lack));
                }
                out.extend(self.flush_deferred());
            }
            Status::YourIds => {
                self.c.batches += 1;
                let ids: Vec<Id> = self.set.iter().copied().collect();
                out.extend(self.id_list_outs(from, st, &ids, None));
            }
        }
        out
    }

    /// A peer listed what this node lacks, after pushing its own stripe.
    fn listed(&mut self, from: PeerId, lack: Vec<Id>) -> Vec<Out> {
        if self.cfg.method != Method::RibltPush {
            return self.learn(from, lack);
        }
        self.push_done.insert(from);
        let k = self.peers.len() as u32;
        let mut now = Vec::new();
        for id in lack {
            let pusher = self.peers[(u32::from(id[0]) % k) as usize];
            if self.push_done.contains(&pusher) {
                now.push(id);
            } else {
                self.deferred.push((from, id));
            }
        }
        let mut out = self.learn(from, now);
        out.extend(self.flush_deferred());
        out
    }

    /// Ids whose pusher has finished, and still lacked: fetch them.
    fn flush_deferred(&mut self) -> Vec<Out> {
        let k = self.peers.len() as u32;
        if k == 0 {
            return Vec::new();
        }
        let peers = self.peers.clone();
        let done = self.push_done.clone();
        let (ready, wait): (Vec<(PeerId, Id)>, Vec<(PeerId, Id)>) =
            std::mem::take(&mut self.deferred)
                .into_iter()
                .partition(|(_, id)| done.contains(&peers[(u32::from(id[0]) % k) as usize]));
        self.deferred = wait;
        let mut by: HashMap<PeerId, Vec<Id>> = HashMap::new();
        for (p, id) in ready {
            by.entry(p).or_default().push(id);
        }
        let mut out = Vec::new();
        for (p, ids) in by {
            out.extend(self.learn(p, ids));
        }
        out
    }

    /// Whether nothing is left in flight at this node.
    pub fn idle(&self) -> bool {
        self.outstanding.values().all(|n| *n == 0) && self.spread.len(&self.label) == 0
    }
}

/// Re-exported for the bins.
pub use riblt::Symbol;
