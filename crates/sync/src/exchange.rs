//! One exchange of rateless reconciliation (`sync.md#an-exchange`), the
//! opener's side and the responder's, without I/O: messages in, what to do
//! out. Every rule of `sync.md#malformed-exchanges` that one side can see
//! is checked here; a broken one is [`SyncError::Malformed`], and the
//! caller resets the stream.
//!
//! What each side chooses is the caller's: which ids it asks the other to
//! push (`push me`), and which of a named stripe it pushes. A side that
//! found the difference gets a [`Step::Difference`] and answers with
//! [`Opener::found`] or [`Responder::answer`]. Objects that arrive on the
//! exchange's stream are told to [`Opener::on_objects`] or
//! [`Responder::on_objects`] by their ids before they are taken in.
//!
//! ```
//! use cardinal_sync::exchange::{Opener, Responder, Step, Tuning};
//! use cardinal_sync::{MemSet, Message, SetStore};
//!
//! let label = [1u8; 32];
//! let a: MemSet = (0u8..100).map(|i| [i; 32]).collect();
//! let b: MemSet = (50u8..150).map(|i| [i; 32]).collect();
//! let (mut opener, first) = Opener::new(label, a.clone(), None, 64, None);
//! let mut responder = Responder::new(label, b.clone(), Tuning::default());
//! let mut to_responder = first;
//! let (mut a_lacks, mut b_lacks) = (Vec::new(), Vec::new());
//! while !to_responder.is_empty() {
//!     let mut to_opener = Vec::new();
//!     for m in to_responder.drain(..) {
//!         match responder.on_message(&Message::decode(&m.encode()).unwrap()).unwrap() {
//!             Step::Send(ms) => to_opener.extend(ms),
//!             Step::Difference { lack, .. } => {
//!                 b_lacks = lack;
//!                 to_opener.extend(responder.answer(Vec::new(), Vec::new()));
//!             }
//!             Step::Lacks(ids) => b_lacks = ids,
//!             _ => {}
//!         }
//!     }
//!     for m in to_opener {
//!         match opener.on_message(&Message::decode(&m.encode()).unwrap()).unwrap() {
//!             Step::Send(ms) => to_responder.extend(ms),
//!             Step::Lacks(ids) => a_lacks = ids,
//!             // The responder listed its ids: the opener found it.
//!             Step::Difference { lack, .. } => {
//!                 a_lacks = lack;
//!                 to_responder.extend(opener.found(Vec::new()));
//!             }
//!             _ => {}
//!         }
//!     }
//! }
//! assert_eq!((a_lacks.len(), b_lacks.len()), (50, 50));
//! ```

use std::collections::BTreeSet;

use crate::message::{symbols_of, Answer, Body, Status, Stripe, Symbols};
use crate::riblt::{pack, Decoder, Encoder, Kept, Symbol, SYMBOL_MAX};
use crate::{Id, Label, MemSet, Message, SetStore, SyncError};

/// Ids in one message of a list, so that it stays under 64 KiB.
pub const IDS_PER_MESSAGE: usize = 1900;

/// Bytes of a message of op 6 besides its symbols, at most.
const SYMBOLS_OVERHEAD: usize = 128;

/// Bytes of one id in a list.
const ID_BYTES: f64 = 34.0;

/// Bytes of one symbol, about.
const SYMBOL_BYTES: f64 = 43.0;

/// What a responder weighs: how much a round trip costs, in bytes.
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    /// A round trip's worth of the link: its rate times its round trip,
    /// bounded. A responder asks for a list rather than more symbols when
    /// the list costs less than the symbols and the round trip they take.
    pub rtt_bytes: f64,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            rtt_bytes: 64.0 * 1024.0,
        }
    }
}

/// Symbols in an opener's first turn for a link where a round trip is worth
/// `rtt_bytes`: an eighth of it, 128 to 65,536.
pub fn first_symbols(rtt_bytes: f64) -> usize {
    (rtt_bytes / 8.0 / SYMBOL_BYTES).clamp(128.0, 65_536.0) as usize
}

/// What a side does after a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing yet.
    Nothing,
    /// Send these: more symbols, a list, or an answer.
    Send(Vec<Message>),
    /// This side found the difference: `lack` is what it lacks, `they_lack`
    /// what the other lacks, both ascending, and `stripe` the stripe the
    /// opener named, if this side is the responder. Answer with
    /// [`Responder::answer`] or [`Opener::found`].
    Difference {
        /// Ids the other holds and this side lacks.
        lack: Vec<Id>,
        /// Ids this side holds and the other lacks.
        they_lack: Vec<Id>,
        /// What the opener asked the responder to push.
        stripe: Option<Stripe>,
    },
    /// The other side's `push me` has ended: push what this side chooses of
    /// these, ascending, then end this side's half of the stream.
    PushAsked(Vec<Id>),
    /// The other side's `decoded` has ended: fetch these with `want`. A side
    /// that was asked nothing ends its half of the stream now.
    Lacks(Vec<Id>),
}

/// Messages listing `ids` as one turn of the opener (op 6).
fn id_turn(label: Label, count: u64, ids: &[Id], stripe: Option<Stripe>) -> Vec<Message> {
    let mut chunks: Vec<&[Id]> = ids.chunks(IDS_PER_MESSAGE).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            Message::Symbols(Symbols {
                label,
                count,
                body: Body::Ids(c.to_vec()),
                end: i == last,
                stripe: if i == 0 { stripe } else { None },
            })
        })
        .collect()
}

/// Messages carrying `syms`, from index `first`, as one turn.
fn symbol_turn(
    label: Label,
    count: u64,
    first: u64,
    syms: &[Symbol],
    stripe: Option<Stripe>,
) -> Vec<Message> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < syms.len() {
        let mut bytes = SYMBOLS_OVERHEAD;
        let mut end = at;
        while end < syms.len() && bytes + SYMBOL_MAX <= crate::MAX_MESSAGE {
            bytes += 41 + cardinal_encoding::varint(syms[end].count as u64).len();
            end += 1;
        }
        out.push(Message::Symbols(Symbols {
            label,
            count,
            body: Body::Symbols {
                first: first + at as u64,
                packed: pack(&syms[at..end]),
            },
            end: end == syms.len(),
            stripe: if at == 0 { stripe } else { None },
        }));
        at = end;
    }
    out
}

/// An answer of one status, in messages of at most [`IDS_PER_MESSAGE`]
/// ids, the last marked.
pub fn answer_messages(label: Label, status: Status, ids: &[Id]) -> Vec<Message> {
    let mut chunks: Vec<&[Id]> = ids.chunks(IDS_PER_MESSAGE).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            Message::Answer(Answer {
                label,
                status,
                ids: c.to_vec(),
                last: i == last,
            })
        })
        .collect()
}

fn bad<T>(why: &'static str) -> Result<T, SyncError> {
    Err(SyncError::Malformed(why))
}

/// Reading the difference the other side found: its `push me`, the objects
/// it pushes of the stripe, and its `decoded`, in that order.
struct Told {
    /// Whether objects may come unasked: this side is the opener and named
    /// a stripe, and the other is the responder.
    stripe: Option<Stripe>,
    push_me: Vec<Id>,
    push_me_done: bool,
    decoded: Vec<Id>,
    decoded_started: bool,
    over: bool,
    /// Pushed objects so far: the last id and the bytes.
    pushed: BTreeSet<Id>,
    last_pushed: Option<Id>,
    pushed_bytes: u64,
}

impl Told {
    fn new(stripe: Option<Stripe>) -> Told {
        Told {
            stripe,
            push_me: Vec::new(),
            push_me_done: false,
            decoded: Vec::new(),
            decoded_started: false,
            over: false,
            pushed: BTreeSet::new(),
            last_pushed: None,
            pushed_bytes: 0,
        }
    }

    fn on_answer(&mut self, a: &Answer, mine: &MemSet) -> Result<Step, SyncError> {
        if self.over {
            return bad("an answer after decoded");
        }
        match a.status {
            Status::PushMe => {
                if self.push_me_done || self.decoded_started || self.last_pushed.is_some() {
                    return bad("push me out of order");
                }
                if self.push_me.last().is_some_and(|l| a.ids[0] <= *l) {
                    return bad("ids that are not ascending");
                }
                if a.ids.iter().any(|id| !mine.contains(id)) {
                    return bad("push me names an id its receiver did not hold");
                }
                self.push_me.extend_from_slice(&a.ids);
                if a.last {
                    self.push_me_done = true;
                    return Ok(Step::PushAsked(self.push_me.clone()));
                }
                Ok(Step::Nothing)
            }
            Status::Decoded => {
                if !self.push_me.is_empty() && !self.push_me_done {
                    return bad("decoded within push me");
                }
                self.decoded_started = true;
                if let (Some(first), Some(l)) = (a.ids.first(), self.decoded.last()) {
                    if first <= l {
                        return bad("ids that are not ascending");
                    }
                }
                if a.ids
                    .iter()
                    .any(|id| mine.contains(id) || self.pushed.contains(id))
                {
                    return bad("decoded lists an id its receiver held, or one pushed");
                }
                self.decoded.extend_from_slice(&a.ids);
                if a.last {
                    self.over = true;
                    return Ok(Step::Lacks(std::mem::take(&mut self.decoded)));
                }
                Ok(Step::Nothing)
            }
            _ => bad("a status its sender may not send at that point"),
        }
    }

    fn on_objects(
        &mut self,
        objects: &[(Option<Id>, usize)],
        mine: &MemSet,
    ) -> Result<(), SyncError> {
        let Some(stripe) = self.stripe else {
            return bad("objects nothing asked for");
        };
        if self.over || self.decoded_started || (!self.push_me.is_empty() && !self.push_me_done) {
            return bad("objects out of order");
        }
        for (id, len) in objects {
            let Some(id) = id else {
                return bad("a pushed object that is not one");
            };
            if !stripe.holds(id) {
                return bad("a pushed object outside the stripe");
            }
            if mine.contains(id) {
                return bad("a pushed object its receiver held");
            }
            if self.last_pushed.is_some_and(|l| *id <= l) {
                return bad("pushed objects out of ascending order");
            }
            self.pushed_bytes += *len as u64;
            if stripe.at_most.is_some_and(|m| self.pushed_bytes > m) {
                return bad("pushed objects past push at most");
            }
            self.last_pushed = Some(*id);
            self.pushed.insert(*id);
        }
        Ok(())
    }
}

/// Waiting for what this side asked for with `push me`.
#[derive(Default)]
struct Asking {
    asked: BTreeSet<Id>,
    last: Option<Id>,
    came: BTreeSet<Id>,
}

impl Asking {
    fn on_objects(&mut self, objects: &[(Option<Id>, usize)]) -> Result<(), SyncError> {
        for (id, _) in objects {
            let Some(id) = id else {
                return bad("a pushed object that is not one");
            };
            if !self.asked.contains(id) {
                return bad("a pushed object push me did not name");
            }
            if self.last.is_some_and(|l| *id <= l) {
                return bad("pushed objects out of ascending order");
            }
            self.last = Some(*id);
            self.came.insert(*id);
        }
        Ok(())
    }

    fn unanswered(&self) -> Vec<Id> {
        self.asked.difference(&self.came).copied().collect()
    }
}

enum OPhase {
    /// Its last turn carried symbols (true) or ids: waiting for the answer.
    Waiting(bool),
    /// Reading the responder's ids.
    MyIds(Vec<Id>),
    /// It found the difference after `my ids`, and has not answered yet.
    Found(Vec<Id>),
    /// It answered; waiting for what it asked to be pushed.
    Asked(Asking),
    /// The responder found the difference: reading its answer.
    Told(Told),
}

/// The side that opens an exchange.
pub struct Opener {
    label: Label,
    set: MemSet,
    enc: Option<Encoder>,
    stripe: Option<Stripe>,
    phase: OPhase,
    /// Symbols sent, in all.
    sent: u64,
}

impl Opener {
    /// Opens an exchange of `set` (its contents now), with `first` symbols,
    /// or its ids where they cost less, from `kept` symbols where given.
    /// `stripe` asks the responder to push that part of what this side
    /// lacks. Returns the first turn.
    pub fn new(
        label: Label,
        set: MemSet,
        kept: Option<&Kept>,
        first: usize,
        stripe: Option<Stripe>,
    ) -> (Opener, Vec<Message>) {
        let first = first.max(1);
        if (set.len() as f64) * ID_BYTES <= first as f64 * SYMBOL_BYTES {
            let count = set.len() as u64;
            let ids: Vec<Id> = set.iter().copied().collect();
            let o = Opener {
                label,
                enc: None,
                stripe,
                phase: OPhase::Waiting(false),
                sent: 0,
                set,
            };
            return (o, id_turn(label, count, &ids, stripe));
        }
        Opener::symbols(label, set, kept, first, stripe)
    }

    /// [`Opener::new`], but symbols whatever they cost.
    pub fn symbols(
        label: Label,
        set: MemSet,
        kept: Option<&Kept>,
        first: usize,
        stripe: Option<Stripe>,
    ) -> (Opener, Vec<Message>) {
        let count = set.len() as u64;
        let mut enc = match kept {
            Some(k) => Encoder::from_kept(k),
            None => Encoder::new(&label, &set),
        };
        let syms = enc.produce_n_with(first.max(1), &set);
        let o = Opener {
            label,
            enc: Some(enc),
            stripe,
            phase: OPhase::Waiting(true),
            sent: syms.len() as u64,
            set,
        };
        (o, symbol_turn(label, count, 0, &syms, stripe))
    }

    /// The set.
    pub fn label(&self) -> &Label {
        &self.label
    }

    /// The stripe it named.
    pub fn stripe(&self) -> Option<Stripe> {
        self.stripe
    }

    /// Symbols sent so far.
    pub fn symbols_sent(&self) -> u64 {
        self.sent
    }

    fn count(&self) -> u64 {
        self.set.len() as u64
    }

    /// The most symbols it sends in all. A responder that weighs lists
    /// against symbols asks for this side's ids long before: they cost less
    /// than as many symbols. The bound follows the set, so that a few bytes
    /// asking for more do not make this side code and send megabytes about a
    /// small one.
    fn most_symbols(&self) -> u64 {
        4 * self.count() + 4096
    }

    /// A message from the responder on the exchange's stream, but objects,
    /// which go to [`on_objects`](Opener::on_objects).
    pub fn on_message(&mut self, m: &Message) -> Result<Step, SyncError> {
        let a = match m {
            Message::Answer(a) if a.label == self.label => a,
            Message::Answer(_) => return bad("an answer for another set"),
            _ => return bad("a message the responder does not send"),
        };
        let count = self.count();
        match &mut self.phase {
            OPhase::Waiting(symbols) => match a.status {
                Status::More(n) => {
                    if !*symbols {
                        return bad("more after a list");
                    }
                    if self.sent + n > self.most_symbols() {
                        return bad("more symbols than it sends");
                    }
                    let enc = self.enc.as_mut().expect("symbols were sent");
                    let first = enc.next_index();
                    let syms = enc.produce_n_with(n as usize, &self.set);
                    self.sent += n;
                    Ok(Step::Send(symbol_turn(
                        self.label, count, first, &syms, None,
                    )))
                }
                Status::YourIds => {
                    if !*symbols {
                        return bad("your ids after a list");
                    }
                    self.phase = OPhase::Waiting(false);
                    self.enc = None;
                    let ids: Vec<Id> = self.set.iter().copied().collect();
                    Ok(Step::Send(id_turn(self.label, count, &ids, None)))
                }
                Status::MyIds => {
                    if !*symbols {
                        return bad("my ids after a list");
                    }
                    self.enc = None;
                    self.phase = OPhase::MyIds(Vec::new());
                    self.on_message(m)
                }
                Status::PushMe | Status::Decoded => {
                    self.enc = None;
                    self.phase = OPhase::Told(Told::new(self.stripe));
                    self.on_message(m)
                }
            },
            OPhase::MyIds(theirs) => {
                if a.status != Status::MyIds {
                    return bad("an answer within my ids");
                }
                if let (Some(f), Some(l)) = (a.ids.first(), theirs.last()) {
                    if f <= l {
                        return bad("ids that are not ascending");
                    }
                }
                theirs.extend_from_slice(&a.ids);
                if !a.last {
                    return Ok(Step::Nothing);
                }
                let theirs = MemSet::from_sorted(std::mem::take(theirs));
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
                self.phase = OPhase::Found(they_lack.clone());
                Ok(Step::Difference {
                    lack,
                    they_lack,
                    stripe: None,
                })
            }
            OPhase::Found(_) | OPhase::Asked(_) => bad("an answer after my ids"),
            OPhase::Told(t) => t.on_answer(a, &self.set),
        }
    }

    /// This side found the difference after `my ids`: asks the responder to
    /// push `ask` (ids it lacks), and lists what the responder lacks.
    /// Returns the messages to send; then this side ends its half of the
    /// stream.
    pub fn found(&mut self, ask: Vec<Id>) -> Vec<Message> {
        let OPhase::Found(they_lack) = std::mem::replace(&mut self.phase, OPhase::Waiting(false))
        else {
            panic!("found() before the difference was found");
        };
        let mut out = Vec::new();
        if !ask.is_empty() {
            out.extend(answer_messages(self.label, Status::PushMe, &ask));
        }
        out.extend(answer_messages(self.label, Status::Decoded, &they_lack));
        self.phase = OPhase::Asked(Asking {
            asked: ask.into_iter().collect(),
            ..Asking::default()
        });
        out
    }

    /// Objects arrived on the exchange's stream, by their ids (`None` for
    /// one that is not even an object of the set) and sizes. Checks them
    /// before they are taken in.
    pub fn on_objects(&mut self, objects: &[(Option<Id>, usize)]) -> Result<(), SyncError> {
        match &mut self.phase {
            OPhase::Waiting(_) if self.stripe.is_some() => {
                self.enc = None;
                self.phase = OPhase::Told(Told::new(self.stripe));
                self.on_objects(objects)
            }
            OPhase::Told(t) => t.on_objects(objects, &self.set),
            OPhase::Asked(a) => a.on_objects(objects),
            _ => bad("objects nothing asked for"),
        }
    }

    /// Whether the responder's push has ended: its `decoded` came.
    pub fn push_over(&self) -> bool {
        match &self.phase {
            OPhase::Told(t) => t.over,
            OPhase::Found(_) | OPhase::Asked(_) => true,
            _ => false,
        }
    }

    /// What it asked the responder to push and did not get: fetched with
    /// `want` once the responder's half of the stream has ended.
    pub fn unanswered(&self) -> Vec<Id> {
        match &self.phase {
            OPhase::Asked(a) => a.unanswered(),
            _ => Vec::new(),
        }
    }
}

enum RPhase {
    /// Reading the opener's turns.
    Searching,
    /// It found the difference, and has not answered yet.
    Found(Vec<Id>),
    /// It answered; waiting for what it asked to be pushed.
    Asked(Asking),
    /// It sent `my ids`: reading the opener's answer.
    Told(Told),
}

/// The side that answers an exchange.
pub struct Responder {
    label: Label,
    set: MemSet,
    kept: Option<Kept>,
    tuning: Tuning,
    /// From the first message: the opener's count and stripe.
    count: Option<u64>,
    stripe: Option<Stripe>,
    dec: Option<Decoder>,
    /// The index of the next symbol.
    next: u64,
    /// Whether a turn is under way, what it carries (symbols: true), and
    /// how many symbols it may still carry, if it answers `more`.
    turn: Option<bool>,
    owed: Option<u64>,
    /// It answered during a turn of symbols: the rest of it is ignored.
    ignoring: bool,
    /// It asked for the opener's ids.
    asked_ids: bool,
    /// Ids of a turn of ids so far.
    ids: Vec<Id>,
    ids_messages: u64,
    phase: RPhase,
}

impl Responder {
    /// Answers an exchange of `label` against `set`, its contents when the
    /// first message arrived (empty where the opener may not reconcile it).
    pub fn new(label: Label, set: MemSet, tuning: Tuning) -> Responder {
        Responder {
            label,
            set,
            kept: None,
            tuning,
            count: None,
            stripe: None,
            dec: None,
            next: 0,
            turn: None,
            owed: None,
            ignoring: false,
            asked_ids: false,
            ids: Vec::new(),
            ids_messages: 0,
            phase: RPhase::Searching,
        }
    }

    /// Decodes against `kept` symbols of the set for the indices they cover.
    pub fn with_kept(mut self, kept: Kept) -> Responder {
        self.kept = Some(kept);
        self
    }

    /// The set.
    pub fn label(&self) -> &Label {
        &self.label
    }

    /// The stripe the opener named.
    pub fn stripe(&self) -> Option<Stripe> {
        self.stripe
    }

    fn n_mine(&self) -> f64 {
        self.set.len() as f64
    }

    /// A message from the opener on the exchange's stream, but objects,
    /// which go to [`on_objects`](Responder::on_objects).
    pub fn on_message(&mut self, m: &Message) -> Result<Step, SyncError> {
        match m {
            Message::Symbols(s) if s.label == self.label => self.on_symbols(s),
            Message::Answer(a) if a.label == self.label => match &mut self.phase {
                RPhase::Told(t) => t.on_answer(a, &self.set),
                _ => bad("an answer the opener may not send"),
            },
            Message::Symbols(_) | Message::Answer(_) => bad("a message for another set"),
            _ => bad("a message the opener does not send"),
        }
    }

    fn on_symbols(&mut self, s: &Symbols) -> Result<Step, SyncError> {
        let first_message = self.count.is_none();
        match self.count {
            None => {
                self.count = Some(s.count);
                self.stripe = s.stripe;
            }
            Some(c) if c != s.count => return bad("a count that changes"),
            Some(_) => {
                if s.stripe.is_some() {
                    return bad("a stripe named after the first message");
                }
            }
        }
        let is_symbols = matches!(s.body, Body::Symbols { .. });
        if self.ignoring {
            // The rest of a turn of symbols it answered during.
            if is_symbols {
                if s.end {
                    self.ignoring = false;
                    self.turn = None;
                }
                return Ok(Step::Nothing);
            }
            if !self.asked_ids {
                return bad("ids nothing asked for");
            }
            self.ignoring = false;
            self.turn = None;
        }
        if !matches!(self.phase, RPhase::Searching) {
            return bad("a turn after the exchange was answered");
        }
        match self.turn {
            Some(t) if t != is_symbols => return bad("a turn of both symbols and ids"),
            Some(_) => {}
            None => {
                // A turn begins: the first, or one asked for.
                let asked = first_message
                    || (is_symbols && self.owed.is_some())
                    || (!is_symbols && self.asked_ids);
                if !asked {
                    return bad("a turn nothing asked for");
                }
                self.turn = Some(is_symbols);
            }
        }
        if s.end {
            self.turn = None;
        }
        match &s.body {
            Body::Ids(ids) => self.on_ids(ids, s.end),
            Body::Symbols { first, packed } => {
                if self.asked_ids {
                    return bad("symbols after your ids");
                }
                self.on_symbol_message(*first, packed, s.end, first_message)
            }
        }
    }

    fn on_ids(&mut self, ids: &[Id], end: bool) -> Result<Step, SyncError> {
        let count = self.count.unwrap_or(0);
        self.ids_messages += 1;
        if ids.is_empty() && !(end && self.ids_messages == 1 && count == 0) {
            return bad("a message of a list with no ids");
        }
        if let (Some(f), Some(l)) = (ids.first(), self.ids.last()) {
            if f <= l {
                return bad("ids that are not ascending");
            }
        }
        self.ids.extend_from_slice(ids);
        if self.ids.len() as u64 > count {
            return bad("more ids than the count");
        }
        if !end {
            return Ok(Step::Nothing);
        }
        if self.ids.len() as u64 != count {
            return bad("fewer ids than the count");
        }
        let theirs = MemSet::from_sorted(std::mem::take(&mut self.ids));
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
        Ok(self.difference(lack, they_lack))
    }

    fn difference(&mut self, lack: Vec<Id>, they_lack: Vec<Id>) -> Step {
        self.dec = None;
        self.phase = RPhase::Found(they_lack.clone());
        Step::Difference {
            lack,
            they_lack,
            stripe: self.stripe,
        }
    }

    fn on_symbol_message(
        &mut self,
        first: u64,
        packed: &[u8],
        end: bool,
        first_message: bool,
    ) -> Result<Step, SyncError> {
        let count = self.count.unwrap_or(0);
        if first != self.next {
            return bad("a first index that does not go on from the symbols before");
        }
        let syms = symbols_of(packed);
        let n = syms.len() as u64;
        if let Some(owed) = self.owed {
            if n > owed {
                return bad("more symbols than were asked for");
            }
            if end && n != owed {
                return bad("fewer symbols than were asked for");
            }
            self.owed = if end { None } else { Some(owed - n) };
        }
        if first == 0 && syms[0].count as u64 != count {
            return bad("a count that differs from symbol 0's");
        }
        self.next += n;
        if self.dec.is_none() {
            if first_message {
                // Before decoding anything: the counts alone may show that a
                // list costs less than the symbols it would take.
                let lower = (count as f64 - self.n_mine()).abs();
                let more = 1.45 * lower + 32.0 - n as f64;
                if more > 0.0 {
                    if let Some(step) = self.list_if_cheaper(more, !end) {
                        return Ok(step);
                    }
                }
            }
            self.dec = Some(match &self.kept {
                Some(k) => Decoder::with_kept(k),
                None => Decoder::new(&self.label, &self.set),
            });
        }
        let n_mine = self.n_mine();
        let dec = self.dec.as_mut().expect("a decoder");
        if dec.needs_set_for(syms.len()) {
            dec.add_batch_with(syms, &self.set);
        } else {
            dec.add_batch(syms);
        }
        dec.decode(&self.set)?;
        if dec.is_decoded() {
            let mut lack = dec.remote().to_vec();
            let mut they_lack = dec.local().to_vec();
            lack.sort_unstable();
            they_lack.sort_unstable();
            if !end {
                self.ignoring = true;
            }
            return Ok(self.difference(lack, they_lack));
        }
        let got = dec.received() as f64;
        // Whether the turn has ended or not: a turn has no end its sender
        // must keep to.
        if got > 4.0 * (count as f64 + n_mine) + 1024.0 {
            return Ok(self.list(!end));
        }
        if !end {
            return Ok(Step::Nothing);
        }
        let estimate = dec.estimate();
        let lower = (count as f64 - n_mine).abs();
        let est = estimate.max(lower);
        let need = (1.45 * est + 32.0).ceil();
        let more = (need - got).max(got / 2.0).max(64.0);
        if let Some(step) = self.list_if_cheaper(more, false) {
            return Ok(step);
        }
        self.owed = Some(more as u64);
        Ok(Step::Send(answer_messages(
            self.label,
            Status::More(more as u64),
            &[],
        )))
    }

    /// `my ids` or `your ids`, whichever costs less, where either costs less
    /// than `more` symbols and the round trip they take. `mid_turn` where
    /// the turn has not ended.
    fn list_if_cheaper(&mut self, more: f64, mid_turn: bool) -> Option<Step> {
        let count = self.count.unwrap_or(0) as f64;
        let rtt = self.tuning.rtt_bytes;
        let c_more = more * SYMBOL_BYTES + rtt;
        let c_my = self.n_mine() * ID_BYTES;
        let c_your = count * ID_BYTES + rtt;
        if c_my <= c_more && c_my <= c_your {
            self.ignoring = mid_turn;
            return Some(self.my_ids());
        }
        if c_your < c_more {
            self.ignoring = mid_turn;
            return Some(self.your_ids());
        }
        None
    }

    /// The cheaper list, decoding having gone on too long.
    fn list(&mut self, mid_turn: bool) -> Step {
        self.ignoring = mid_turn;
        if self.n_mine() <= self.count.unwrap_or(0) as f64 {
            self.my_ids()
        } else {
            self.your_ids()
        }
    }

    fn my_ids(&mut self) -> Step {
        self.dec = None;
        self.owed = None;
        self.phase = RPhase::Told(Told::new(None));
        let mine: Vec<Id> = self.set.iter().copied().collect();
        Step::Send(answer_messages(self.label, Status::MyIds, &mine))
    }

    fn your_ids(&mut self) -> Step {
        self.dec = None;
        self.owed = None;
        self.asked_ids = true;
        Step::Send(answer_messages(self.label, Status::YourIds, &[]))
    }

    /// Answers the difference it found: asks the opener to push `ask` (ids
    /// it lacks), and lists what the opener lacks that `pushed` (ids of the
    /// stripe, ascending, which the caller pushes) does not hold. Returns
    /// the `push me` messages and the `decoded` ones: send the first, then
    /// the objects of `pushed`, then the second, and end this side's half.
    pub fn answer(&mut self, ask: Vec<Id>, pushed: Vec<Id>) -> Vec<Message> {
        let they_lack = match std::mem::replace(&mut self.phase, RPhase::Searching) {
            RPhase::Found(t) => t,
            _ => panic!("answer() before the difference was found"),
        };
        debug_assert!(pushed.windows(2).all(|w| w[0] < w[1]));
        debug_assert!(pushed
            .iter()
            .all(|id| self.stripe.is_some_and(|s| s.holds(id))));
        let pushed: BTreeSet<Id> = pushed.into_iter().collect();
        let rest: Vec<Id> = they_lack
            .into_iter()
            .filter(|id| !pushed.contains(id))
            .collect();
        let mut out = Vec::new();
        if !ask.is_empty() {
            out.extend(answer_messages(self.label, Status::PushMe, &ask));
        }
        out.extend(answer_messages(self.label, Status::Decoded, &rest));
        self.phase = RPhase::Asked(Asking {
            asked: ask.into_iter().collect(),
            ..Asking::default()
        });
        out
    }

    /// Objects arrived on the exchange's stream, by their ids and sizes:
    /// only what this side asked for with `push me`.
    pub fn on_objects(&mut self, objects: &[(Option<Id>, usize)]) -> Result<(), SyncError> {
        match &mut self.phase {
            RPhase::Asked(a) if !a.asked.is_empty() => a.on_objects(objects),
            _ => bad("objects nothing asked for"),
        }
    }

    /// What it asked the opener to push and did not get: fetched with
    /// `want` once the opener's half of the stream has ended.
    pub fn unanswered(&self) -> Vec<Id> {
        match &self.phase {
            RPhase::Asked(a) => a.unanswered(),
            _ => Vec::new(),
        }
    }

    /// Whether it has answered: found the difference, or listed its ids.
    pub fn answered(&self) -> bool {
        !matches!(self.phase, RPhase::Searching | RPhase::Found(_))
    }
}

/// The ids of `candidates` (ascending, in the stripe) to push, by ascending
/// id, stopping before the first that would take their sizes past
/// `stripe.at_most`, or at the first `size` says this side does not hold
/// in full (`None`), which it skips.
pub fn choose_push(
    candidates: &[Id],
    stripe: Stripe,
    mut size: impl FnMut(&Id) -> Option<usize>,
) -> Vec<Id> {
    let mut out = Vec::new();
    let mut bytes = 0u64;
    for id in candidates.iter().filter(|id| stripe.holds(id)) {
        let Some(n) = size(id) else { continue };
        if stripe.at_most.is_some_and(|m| bytes + n as u64 > m) {
            break;
        }
        bytes += n as u64;
        out.push(*id);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> Id {
        *blake3::hash(&n.to_le_bytes()).as_bytes()
    }

    fn rt(m: &Message) -> Message {
        Message::decode(&m.encode()).unwrap()
    }

    /// Runs an exchange between `a` (opener) and `b`, pushing what the
    /// stripe and `push me` allow. Returns what each learned it lacks by
    /// list, what each was pushed, and the messages each sent.
    struct Run {
        a_lacks: Vec<Id>,
        b_lacks: Vec<Id>,
        a_pushed: Vec<Id>,
        b_pushed: Vec<Id>,
        to_b: usize,
        to_a: usize,
    }

    fn run(a: &MemSet, b: &MemSet, first: usize, stripe: Option<Stripe>, ask: bool) -> Run {
        let label = [9u8; 32];
        let (mut o, first) = Opener::new(label, a.clone(), None, first, stripe);
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        let mut res = Run {
            a_lacks: vec![],
            b_lacks: vec![],
            a_pushed: vec![],
            b_pushed: vec![],
            to_b: 0,
            to_a: 0,
        };
        let mut to_b: Vec<Message> = first;
        let mut objects_to_a: Vec<Id> = Vec::new();
        let mut objects_to_b: Vec<Id> = Vec::new();
        for _ in 0..1000 {
            if to_b.is_empty() && objects_to_b.is_empty() {
                break;
            }
            let mut to_a = Vec::new();
            res.to_b += to_b.len();
            for m in to_b.drain(..) {
                match r.on_message(&rt(&m)).unwrap() {
                    Step::Send(ms) => to_a.extend(ms.into_iter().map(|m| (m, vec![]))),
                    Step::Difference {
                        lack,
                        they_lack,
                        stripe,
                    } => {
                        let asked = if ask { lack.clone() } else { vec![] };
                        if !ask {
                            res.b_lacks.extend(&lack);
                        }
                        let pushed = match stripe {
                            Some(s) => choose_push(&they_lack, s, |_| Some(100)),
                            None => vec![],
                        };
                        let msgs = r.answer(asked, pushed.clone());
                        // push me first, then objects, then decoded.
                        let (pm, dec): (Vec<_>, Vec<_>) = msgs.into_iter().partition(
                            |m| matches!(m, Message::Answer(a) if a.status == Status::PushMe),
                        );
                        to_a.extend(pm.into_iter().map(|m| (m, vec![])));
                        to_a.push((Message::Heads { label, ids: vec![] }, pushed));
                        to_a.extend(dec.into_iter().map(|m| (m, vec![])));
                    }
                    Step::PushAsked(ids) => objects_to_a.extend(ids),
                    Step::Lacks(ids) => res.b_lacks.extend(ids),
                    Step::Nothing => {}
                }
            }
            if !objects_to_b.is_empty() {
                let objs: Vec<(Option<Id>, usize)> =
                    objects_to_b.iter().map(|i| (Some(*i), 100)).collect();
                r.on_objects(&objs).unwrap();
                res.b_pushed.append(&mut objects_to_b);
            }
            if !objects_to_a.is_empty() {
                to_a.push((
                    Message::Heads { label, ids: vec![] },
                    std::mem::take(&mut objects_to_a),
                ));
            }
            res.to_a += to_a.len();
            for (m, pushed) in to_a {
                if let Message::Heads { .. } = m {
                    if !pushed.is_empty() {
                        let objs: Vec<(Option<Id>, usize)> =
                            pushed.iter().map(|i| (Some(*i), 100)).collect();
                        o.on_objects(&objs).unwrap();
                        res.a_pushed.extend(pushed);
                    }
                    continue;
                }
                match o.on_message(&rt(&m)).unwrap() {
                    Step::Send(ms) => to_b.extend(ms),
                    Step::Difference { lack, .. } => {
                        let asked = if ask { lack.clone() } else { vec![] };
                        if asked.is_empty() {
                            res.a_lacks.extend(&lack);
                        }
                        to_b.extend(o.found(asked));
                    }
                    Step::PushAsked(ids) => objects_to_b.extend(ids),
                    Step::Lacks(ids) => res.a_lacks.extend(ids),
                    Step::Nothing => {}
                }
            }
            if !objects_to_b.is_empty() && to_b.is_empty() {
                let objs: Vec<(Option<Id>, usize)> =
                    objects_to_b.iter().map(|i| (Some(*i), 100)).collect();
                r.on_objects(&objs).unwrap();
                res.b_pushed.append(&mut objects_to_b);
            }
        }
        res.a_lacks.sort();
        res.b_lacks.sort();
        res
    }

    fn diff(x: &MemSet, y: &MemSet) -> Vec<Id> {
        x.iter().filter(|i| !y.contains(i)).copied().collect()
    }

    fn sets(shared: u64, only_a: u64, only_b: u64) -> (MemSet, MemSet) {
        let a = (0..shared)
            .chain(100_000..100_000 + only_a)
            .map(id)
            .collect();
        let b = (0..shared)
            .chain(200_000..200_000 + only_b)
            .map(id)
            .collect();
        (a, b)
    }

    #[test]
    fn every_case_finds_the_difference() {
        for (shared, oa, ob) in [
            (0, 0, 0),
            (5000, 0, 0),
            (5000, 1, 0),
            (5000, 0, 1),
            (5000, 30, 20),
            (100, 0, 3000),
            (0, 3000, 0),
            (2000, 2000, 2000),
            (0, 0, 2000),
        ] {
            let (a, b) = sets(shared, oa, ob);
            for first in [1usize, 64, 4096] {
                let mut lacks = diff(&b, &a);
                let mut b_lacks = diff(&a, &b);
                lacks.sort();
                b_lacks.sort();
                let r = run(&a, &b, first, None, false);
                assert_eq!(r.a_lacks, lacks, "{shared} {oa} {ob} first {first}");
                assert_eq!(r.b_lacks, b_lacks, "{shared} {oa} {ob} first {first}");
            }
        }
    }

    #[test]
    fn a_stripe_is_pushed_and_the_rest_listed() {
        let (a, b) = sets(10_000, 0, 400);
        let s = Stripe {
            index: 1,
            of: 3,
            at_most: None,
        };
        let r = run(&a, &b, 1024, Some(s), false);
        let lacks = diff(&b, &a);
        assert!(r.a_pushed.iter().all(|i| s.holds(i)));
        assert_eq!(
            r.a_pushed.len(),
            lacks.iter().filter(|i| s.holds(i)).count()
        );
        let mut all: Vec<Id> = r.a_pushed.iter().chain(&r.a_lacks).copied().collect();
        all.sort();
        let mut want = lacks;
        want.sort();
        assert_eq!(all, want);
        // With a cap, a little is pushed and the rest listed.
        let capped = Stripe {
            at_most: Some(1000),
            ..s
        };
        let r = run(&a, &b, 1024, Some(capped), false);
        assert_eq!(r.a_pushed.len(), 10);
        assert_eq!(r.a_pushed.len() + r.a_lacks.len(), all.len());
    }

    #[test]
    fn push_me_goes_both_ways() {
        // The responder finds it: it asks the opener to push.
        let (a, b) = sets(3000, 7, 9);
        let r = run(&a, &b, 512, Some(Stripe::ALL), true);
        assert_eq!(r.b_pushed.len(), 7);
        assert_eq!(r.a_pushed.len(), 9);
        // The opener finds it, after my ids: it asks the responder, and
        // lists what the responder lacks.
        let (a, b) = sets(10, 3000, 4);
        let r = run(&a, &b, 64, Some(Stripe::ALL), true);
        assert_eq!(r.a_pushed.len(), 4, "asked of the responder");
        assert_eq!(r.b_lacks.len(), 3000, "listed, not pushed");
        assert!(r.b_pushed.is_empty());
    }

    #[test]
    fn a_device_that_holds_nothing() {
        let (a, b) = sets(0, 0, 500);
        let label = [9u8; 32];
        let (_, first) = Opener::new(label, a, None, 64, Some(Stripe::ALL));
        assert_eq!(first.len(), 1);
        assert_eq!(
            first[0],
            Message::Symbols(Symbols {
                label,
                count: 0,
                body: Body::Ids(vec![]),
                end: true,
                stripe: Some(Stripe::ALL),
            })
        );
        let r = run(&MemSet::new(), &b, 64, Some(Stripe::ALL), false);
        assert_eq!(r.a_pushed.len(), 500);
        assert!(r.a_lacks.is_empty());
    }

    fn responder_after(first: &[Message], b: &MemSet) -> Responder {
        let mut r = Responder::new([9; 32], b.clone(), Tuning::default());
        for m in first {
            r.on_message(m).unwrap();
        }
        r
    }

    #[test]
    fn malformed_turns() {
        let (a, b) = sets(3000, 400, 300);
        let label = [9u8; 32];
        let (_, first) = Opener::new(label, a.clone(), None, 64, None);
        let is_bad = |r: Result<Step, SyncError>| matches!(r, Err(SyncError::Malformed(_)));
        let sym = |m: &Message| match m {
            Message::Symbols(s) => s.clone(),
            _ => unreachable!(),
        };
        // A count that changes.
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        let mut s = sym(&first[0]);
        s.end = false;
        r.on_message(&Message::Symbols(s.clone())).unwrap();
        let mut s2 = s.clone();
        s2.count += 1;
        s2.stripe = None;
        assert!(is_bad(r.on_message(&Message::Symbols(s2))));
        // A first that does not go on.
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        r.on_message(&Message::Symbols(s.clone())).unwrap();
        assert!(is_bad(r.on_message(&Message::Symbols(s.clone()))));
        // Symbol 0's count not the count.
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        let mut s3 = sym(&first[0]);
        s3.count = 7;
        assert!(is_bad(r.on_message(&Message::Symbols(s3))));
        // A stripe after the first message.
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        r.on_message(&Message::Symbols(s.clone())).unwrap();
        let mut s4 = s.clone();
        if let Body::Symbols { first, packed } = &mut s4.body {
            *first = 64;
            *packed = pack(&Encoder::new(&label, &a).produce_n(70)[64..]);
        }
        s4.stripe = Some(Stripe::ALL);
        assert!(is_bad(r.on_message(&Message::Symbols(s4))));
        // A turn nothing asked for: 64 symbols do not decode 700, and the
        // responder asks for more; symbols beyond that, or a second turn.
        let mut r = responder_after(&first, &b);
        let mut s5 = sym(&first[0]);
        if let Body::Symbols { first, packed } = &mut s5.body {
            *first = 64;
            *packed = pack(&Encoder::new(&label, &a).produce_n(64 + 5000)[64..]);
        }
        let _ = &mut r;
        assert!(is_bad(
            r.on_message(&Message::Symbols(Symbols { stripe: None, ..s5 }))
        ));
        // Ids not ascending across messages.
        let ids: Vec<Id> = a.iter().copied().collect();
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        let m1 = Message::Symbols(Symbols {
            label,
            count: a.len() as u64,
            body: Body::Ids(ids[10..20].to_vec()),
            end: false,
            stripe: None,
        });
        r.on_message(&m1).unwrap();
        let m2 = Message::Symbols(Symbols {
            label,
            count: a.len() as u64,
            body: Body::Ids(ids[0..5].to_vec()),
            end: true,
            stripe: None,
        });
        assert!(is_bad(r.on_message(&m2)));
        // A list shorter than the count.
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        let m3 = Message::Symbols(Symbols {
            label,
            count: a.len() as u64,
            body: Body::Ids(ids[0..5].to_vec()),
            end: true,
            stripe: None,
        });
        assert!(is_bad(r.on_message(&m3)));
        // An answer the opener may not send.
        let mut r = responder_after(&first, &b);
        assert!(is_bad(r.on_message(&Message::Answer(Answer {
            label,
            status: Status::Decoded,
            ids: vec![],
            last: true,
        }))));
    }

    #[test]
    fn malformed_answers() {
        let (a, b) = sets(3000, 0, 50);
        let label = [9u8; 32];
        let ans = |status, ids: Vec<Id>, last| {
            Message::Answer(Answer {
                label,
                status,
                ids,
                last,
            })
        };
        let is_bad = |r: Result<Step, SyncError>| matches!(r, Err(SyncError::Malformed(_)));
        let mine: Vec<Id> = a.iter().copied().collect();
        let theirs = diff(&b, &a);
        // more after a list
        let (mut o, _) = Opener::new(label, MemSet::new(), None, 64, None);
        assert!(is_bad(o.on_message(&ans(Status::More(5), vec![], true))));
        // decoded naming an id the opener holds
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, None);
        assert!(is_bad(o.on_message(&ans(
            Status::Decoded,
            vec![mine[0]],
            true
        ))));
        // push me naming one it does not hold
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, None);
        assert!(is_bad(o.on_message(&ans(
            Status::PushMe,
            vec![theirs[0]],
            true
        ))));
        // push me after decoded began
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, None);
        o.on_message(&ans(Status::Decoded, vec![theirs[0]], false))
            .unwrap();
        assert!(is_bad(o.on_message(&ans(
            Status::PushMe,
            vec![mine[0]],
            true
        ))));
        // objects with no stripe, outside it, past the cap, out of order
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, None);
        assert!(o.on_objects(&[(Some(theirs[0]), 10)]).is_err());
        let s = Stripe {
            index: 0,
            of: 2,
            at_most: Some(150),
        };
        let even: Vec<Id> = theirs.iter().filter(|i| s.holds(i)).copied().collect();
        let odd: Vec<Id> = theirs.iter().filter(|i| !s.holds(i)).copied().collect();
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, Some(s));
        assert!(o.on_objects(&[(Some(odd[0]), 10)]).is_err());
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, Some(s));
        assert!(o
            .on_objects(&[(Some(even[0]), 100), (Some(even[1]), 100)])
            .is_err());
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, Some(s));
        assert!(o
            .on_objects(&[(Some(even[1]), 10), (Some(even[0]), 10)])
            .is_err());
        // a pushed id listed again in decoded
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, Some(s));
        o.on_objects(&[(Some(even[0]), 10)]).unwrap();
        assert!(is_bad(o.on_message(&ans(
            Status::Decoded,
            vec![even[0]],
            true
        ))));
        // objects after decoded
        let (mut o, _) = Opener::new(label, a.clone(), None, 64, Some(s));
        o.on_message(&ans(Status::Decoded, vec![], true)).unwrap();
        assert!(o.on_objects(&[(Some(even[0]), 10)]).is_err());
        // a responder's objects nothing asked for
        let mut r = Responder::new(label, b.clone(), Tuning::default());
        assert!(r.on_objects(&[(Some(mine[0]), 10)]).is_err());
    }

    #[test]
    fn kept_symbols_decode_the_same() {
        let (a, b) = sets(10_000, 40, 30);
        let label = [9u8; 32];
        let ka = Kept::of_set(&label, &a, 512);
        let kb = Kept::of_set(&label, &b, 512);
        let (mut o, first) = Opener::new(label, a.clone(), Some(&ka), 256, None);
        let mut r = Responder::new(label, b.clone(), Tuning::default()).with_kept(kb);
        let mut msgs = first;
        let mut found = None;
        for _ in 0..20 {
            let mut back = Vec::new();
            for m in msgs.drain(..) {
                match r.on_message(&m).unwrap() {
                    Step::Send(ms) => back.extend(ms),
                    Step::Difference {
                        lack, they_lack, ..
                    } => found = Some((lack, they_lack)),
                    _ => {}
                }
            }
            for m in back {
                if let Step::Send(ms) = o.on_message(&m).unwrap() {
                    msgs.extend(ms);
                }
            }
            if found.is_some() {
                break;
            }
        }
        let (lack, they_lack) = found.expect("decoded");
        assert_eq!(lack.len(), 40);
        assert_eq!(they_lack.len(), 30);
    }

    /// `sync.md#decoding`: an id peeled as the opener's that the responder
    /// holds, or as the responder's that it does not hold, shows the
    /// symbols false, and the exchange is malformed. Symbols that count a
    /// shared id twice, or take away an id nobody holds, are refused; the
    /// same symbols as they should be decode.
    #[test]
    fn an_id_peeled_on_the_wrong_side_is_malformed() {
        use crate::riblt::{check_of, indices};
        let label = [9u8; 32];
        let (a, b) = sets(20, 3, 3);
        let shared = id(0);
        let nobodys = id(300_000);
        assert!(a.contains(&shared) && b.contains(&shared));
        assert!(!a.contains(&nobodys) && !b.contains(&nobodys));
        let (_, first) = Opener::new(label, a.clone(), None, 64, None);
        let Message::Symbols(template) = &first[0] else {
            unreachable!()
        };
        const N: usize = 64;
        let honest = Encoder::new(&label, &a).produce_n(N);
        // the symbols with `x` put in once more (+1) or taken away (-1)
        let with = |x: &Id, dir: i64| -> Vec<Symbol> {
            let mut syms = honest.clone();
            let check = check_of(&label, x);
            for i in indices(check, N as u64) {
                let s = &mut syms[i as usize];
                for (a, b) in s.sum.iter_mut().zip(x) {
                    *a ^= b;
                }
                s.check ^= check;
                s.count += dir;
            }
            syms
        };
        let send = |syms: Vec<Symbol>| {
            let mut r = Responder::new(label, b.clone(), Tuning::default());
            r.on_message(&Message::Symbols(Symbols {
                count: syms[0].count as u64,
                body: Body::Symbols {
                    first: 0,
                    packed: pack(&syms),
                },
                end: true,
                ..template.clone()
            }))
        };
        assert!(send(honest.clone()).is_ok(), "as they should be");
        let is_bad = |r: Result<Step, SyncError>| matches!(r, Err(SyncError::Malformed(w)) if w.contains("wrong side"));
        assert!(
            is_bad(send(with(&shared, 1))),
            "a shared id peeled as the opener's"
        );
        assert!(
            is_bad(send(with(&nobodys, -1))),
            "an id nobody holds peeled as the responder's"
        );
    }

    /// A first turn of symbols that never ends: the responder asks for a
    /// list once it has taken more than any difference needs.
    #[test]
    fn a_turn_without_end_is_answered_with_a_list() {
        let label = [9u8; 32];
        let (a, b) = sets(400, 10, 10);
        let mut r = Responder::new(label, b, Tuning::default());
        let mut taken = 0;
        loop {
            let m = Message::Symbols(Symbols {
                label,
                count: a.len() as u64,
                body: Body::Symbols {
                    first: taken,
                    // symbol 0 as it should be, and noise after it
                    packed: pack(&[if taken == 0 {
                        Encoder::new(&label, &a).produce()
                    } else {
                        Symbol {
                            sum: id(taken),
                            check: taken,
                            count: 1,
                        }
                    }]),
                },
                end: false,
                stripe: None,
            });
            taken += 1;
            match r.on_message(&m).unwrap() {
                Step::Nothing => assert!(taken < 5000, "still taking symbols"),
                Step::Send(ms) => {
                    assert!(matches!(&ms[0], Message::Answer(a)
                        if matches!(a.status, Status::MyIds | Status::YourIds)));
                    break;
                }
                s => panic!("{s:?}"),
            }
        }
    }

    /// A few bytes asking for a million symbols of a small set are refused.
    #[test]
    fn more_symbols_than_the_set_is_worth_are_refused() {
        let label = [9u8; 32];
        let (a, _) = sets(200, 3, 3);
        let (mut o, _) = Opener::symbols(label, a, None, 16, None);
        let more = |n| {
            Message::Answer(Answer {
                label,
                status: Status::More(n),
                ids: vec![],
                last: true,
            })
        };
        assert!(matches!(o.on_message(&more(64)), Ok(Step::Send(_))));
        assert!(matches!(
            o.on_message(&more(1 << 20)),
            Err(SyncError::Malformed(_))
        ));
    }
}
