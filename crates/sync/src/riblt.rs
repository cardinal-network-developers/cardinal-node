//! Rateless invertible Bloom lookup tables, after Yang, Gilad and Alizadeh,
//! "Practical Rateless Set Reconciliation" (SIGCOMM 2024). **Experimental**,
//! behind the `riblt` feature, for the measurements in
//! `benchmarks/reconcile.md`: nothing in the specification or the daemon
//! uses it.
//!
//! One side encodes its set as a stream of coded symbols, as many as asked
//! for; the other subtracts its own symbols for the same indices and peels
//! the difference out of them. Every id goes into symbol 0 and into later
//! symbols ever more sparsely (index `i` with probability about
//! `1 / (1 + i/2)`), so a difference of `d` ids decodes from about
//! `1.35 d` symbols for large `d`, whatever the sizes of the sets.
//!
//! A coded symbol here is the XOR of its ids (32 bytes), the XOR of their
//! checks (8 bytes: the first eight of `BLAKE3.keyed_hash(key, id)`), and
//! a signed count. A difference symbol is *pure* when its count is ±1 and
//! its check is the check of its sum: it then holds exactly one id, on the
//! side its sign says.
//!
//! The index mapping is the reference implementation's
//! (github.com/yangl1996/riblt, `mapping.go`): seeded with an id's check,
//! a multiplicative PRNG, and a jump of
//! `ceil((last + 1.5) * (2^32 / sqrt(r + 1) - 1))`, which uses floating
//! point. A specification would want an integer form of it.

use cardinal_encoding::{read_varint, write_varint, Record, SchemaError, Value};

use crate::{Id, Label, SetStore, SyncError};

/// A coded symbol, or the difference of two.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Symbol {
    /// XOR of the ids.
    pub sum: Id,
    /// XOR of their checks.
    pub check: u64,
    /// How many ids (in a difference: the first side's less the second's).
    pub count: i64,
}

impl Symbol {
    #[inline]
    fn apply(&mut self, id: &Id, check: u64, dir: i64) {
        for (a, b) in self.sum.iter_mut().zip(id) {
            *a ^= b;
        }
        self.check ^= check;
        self.count += dir;
    }

    /// Whether it holds nothing.
    pub fn is_empty(&self) -> bool {
        self.count == 0 && self.check == 0 && self.sum == [0; 32]
    }
}

/// The check of an id: the first eight bytes of `BLAKE3.keyed_hash(key, id)`,
/// little-endian. Keyed with the set's label, so that a device could keep
/// its symbols from one reconciliation to the next.
pub fn check_of(key: &[u8; 32], id: &Id) -> u64 {
    let h = blake3::keyed_hash(key, id);
    u64::from_le_bytes(h.as_bytes()[..8].try_into().unwrap())
}

/// The indices an id is mapped to, ascending, starting at 0.
#[derive(Clone, Copy, Debug)]
struct Mapping {
    prng: u64,
    last: u64,
}

impl Mapping {
    fn new(seed: u64) -> Mapping {
        Mapping {
            prng: seed,
            last: 0,
        }
    }

    #[inline]
    fn next(&mut self) -> u64 {
        let r = self.prng.wrapping_mul(0xda94_2042_e4dd_58b5);
        self.prng = r;
        let jump = ((self.last as f64 + 1.5)
            * ((1u64 << 32) as f64 / ((r as f64) + 1.0).sqrt() - 1.0))
            .ceil();
        // `as` saturates; an index past 2^63 is never reached.
        self.last = self.last.saturating_add((jump as u64).max(1));
        self.last
    }
}

/// Ids being coded, each with its mapping at the next index it goes to.
#[derive(Clone, Default)]
struct Window {
    ids: Vec<(Id, u64)>,
    maps: Vec<Mapping>,
    /// The index of the next symbol this window is applied to.
    next: u64,
}

impl Window {
    /// Adds an id whose mapping is at its next index (at least `self.next`).
    fn add_at(&mut self, id: Id, check: u64, map: Mapping) {
        debug_assert!(map.last >= self.next);
        self.ids.push((id, check));
        self.maps.push(map);
    }

    /// Applies every id to the symbols `syms`, which are the next
    /// `syms.len()` indices, `dir` times. One pass over the ids, however
    /// many symbols: each id costs a step per index it goes to.
    fn apply(&mut self, syms: &mut [Symbol], dir: i64) {
        let start = self.next;
        let end = start + syms.len() as u64;
        for ((id, check), m) in self.ids.iter().zip(self.maps.iter_mut()) {
            while m.last < end {
                syms[(m.last - start) as usize].apply(id, *check, dir);
                m.next();
            }
        }
        self.next = end;
    }
}

impl Window {
    /// The ids of `set`, each mapping moved on to its first index at or
    /// past `at`: a window applied from symbol `at` on.
    fn of_set_from(key: &[u8; 32], set: &impl SetStore, at: u64) -> Window {
        let mut window = Window {
            next: at,
            ..Window::default()
        };
        let n = set.len();
        window.ids.reserve(n);
        window.maps.reserve(n);
        let mut pos = 0;
        while pos < n {
            let end = n.min(pos + 4096);
            for id in set.ids(pos, end) {
                let check = check_of(key, &id);
                let mut map = Mapping::new(check);
                while map.last < at {
                    map.next();
                }
                window.add_at(id, check, map);
            }
            pos = end;
        }
        window
    }
}

/// A set's first symbols, kept from one reconciliation to the next and
/// changed as the set changes: an id added or removed touches the symbols
/// it maps to among them, about `2 ln(len)`. Coding then costs nothing for
/// the indices kept, and a pass over the set only past them.
///
/// Memory is `len` × 48 bytes: the default 4,096 symbols are 192 KiB a
/// set, and decode a difference of up to about 2,800 ids.
#[derive(Clone)]
pub struct Kept {
    key: [u8; 32],
    syms: Vec<Symbol>,
}

impl Kept {
    /// Symbols kept for a set unless the device chooses otherwise.
    pub const DEFAULT_LEN: usize = 4096;

    /// No ids: `len` empty symbols.
    pub fn new(key: &[u8; 32], len: usize) -> Kept {
        Kept {
            key: *key,
            syms: vec![Symbol::default(); len],
        }
    }

    /// The first `len` symbols of `set`, coded once.
    pub fn of_set(key: &[u8; 32], set: &impl SetStore, len: usize) -> Kept {
        let mut syms = vec![Symbol::default(); len];
        Window::of_set_from(key, set, 0).apply(&mut syms, 1);
        Kept { key: *key, syms }
    }

    fn change(&mut self, id: &Id, dir: i64) {
        let check = check_of(&self.key, id);
        let mut map = Mapping::new(check);
        let n = self.syms.len() as u64;
        let mut at = 0u64;
        while at < n {
            self.syms[at as usize].apply(id, check, dir);
            at = map.next();
        }
    }

    /// The set gained `id`.
    pub fn insert(&mut self, id: &Id) {
        self.change(id, 1);
    }

    /// The set lost `id`.
    pub fn remove(&mut self, id: &Id) {
        self.change(id, -1);
    }

    /// How many symbols are kept.
    pub fn len(&self) -> usize {
        self.syms.len()
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.syms.is_empty()
    }

    /// The symbols.
    pub fn symbols(&self) -> &[Symbol] {
        &self.syms
    }
}

/// Codes a set into symbols, as many as asked for: from kept symbols while
/// they last, then from the set.
#[derive(Clone)]
pub struct Encoder {
    key: [u8; 32],
    prefix: Vec<Symbol>,
    window: Option<Window>,
    next: u64,
}

impl Encoder {
    /// An encoder of the ids `set` holds, checks keyed with `key`.
    pub fn new(key: &[u8; 32], set: &impl SetStore) -> Encoder {
        Encoder {
            key: *key,
            prefix: Vec::new(),
            window: Some(Window::of_set_from(key, set, 0)),
            next: 0,
        }
    }

    /// An encoder of the given ids.
    pub fn from_ids(key: &[u8; 32], ids: impl IntoIterator<Item = Id>) -> Encoder {
        let mut window = Window::default();
        for id in ids {
            let check = check_of(key, &id);
            window.add_at(id, check, Mapping::new(check));
        }
        Encoder {
            key: *key,
            prefix: Vec::new(),
            window: Some(window),
            next: 0,
        }
    }

    /// An encoder that gives `kept`'s symbols first, and codes the set
    /// only for symbols past them ([`produce_n_with`](Encoder::produce_n_with)).
    pub fn from_kept(kept: &Kept) -> Encoder {
        Encoder {
            key: kept.key,
            prefix: kept.syms.clone(),
            window: None,
            next: 0,
        }
    }

    /// The index of the next symbol.
    pub fn next_index(&self) -> u64 {
        self.next
    }

    /// Whether the next `n` symbols go past the kept ones, so that
    /// [`produce_n_with`](Encoder::produce_n_with) codes the set.
    pub fn needs_set_for(&self, n: usize) -> bool {
        self.window.is_none() && self.next as usize + n > self.prefix.len()
    }

    /// The next symbol.
    pub fn produce(&mut self) -> Symbol {
        self.produce_n(1)[0]
    }

    /// The next `n` symbols. An encoder made from kept symbols needs the set
    /// past them: see [`produce_n_with`](Encoder::produce_n_with).
    pub fn produce_n(&mut self, n: usize) -> Vec<Symbol> {
        self.produce_inner(n, None::<&crate::EmptySet>)
    }

    /// The next `n` symbols, coding `set` (the set the kept symbols are of)
    /// for any past the kept ones.
    pub fn produce_n_with(&mut self, n: usize, set: &impl SetStore) -> Vec<Symbol> {
        self.produce_inner(n, Some(set))
    }

    fn produce_inner<S: SetStore>(&mut self, n: usize, set: Option<&S>) -> Vec<Symbol> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n && (self.next as usize) < self.prefix.len() {
            out.push(self.prefix[self.next as usize]);
            self.next += 1;
        }
        let rest = n - out.len();
        if rest > 0 {
            if self.window.is_none() {
                let set = set.expect("the set, past the kept symbols");
                self.window = Some(Window::of_set_from(&self.key, set, self.next));
            }
            let w = self.window.as_mut().expect("a window");
            debug_assert_eq!(w.next, self.next);
            let mut more = vec![Symbol::default(); rest];
            w.apply(&mut more, 1);
            out.extend(more);
            self.next += rest as u64;
        }
        out
    }
}

/// Decodes the difference between the remote side's set, whose symbols
/// arrive in order, and this side's.
pub struct Decoder {
    key: [u8; 32],
    /// This side's kept symbols, subtracted from those that arrive while
    /// they last; past them, this side's ids, coded as needed.
    mine_kept: Vec<Symbol>,
    mine: Option<Window>,
    /// Ids found only remotely, subtracted from later symbols.
    found_remote: Window,
    /// Ids found only here, added back to later symbols.
    found_local: Window,
    /// Difference symbols so far, being peeled.
    cs: Vec<Symbol>,
    /// Whether each was non-empty before peeling, for the estimate.
    raw_nonempty: Vec<bool>,
    queue: Vec<usize>,
    remote: Vec<Id>,
    local: Vec<Id>,
}

impl Decoder {
    /// A decoder against this side's ids, `set`.
    pub fn new(key: &[u8; 32], set: &impl SetStore) -> Decoder {
        Decoder {
            key: *key,
            mine_kept: Vec::new(),
            mine: Some(Window::of_set_from(key, set, 0)),
            found_remote: Window::default(),
            found_local: Window::default(),
            cs: Vec::new(),
            raw_nonempty: Vec::new(),
            queue: Vec::new(),
            remote: Vec::new(),
            local: Vec::new(),
        }
    }

    /// A decoder against this side's kept symbols, which codes its set only
    /// for symbols past them ([`add_batch_with`](Decoder::add_batch_with)).
    pub fn with_kept(kept: &Kept) -> Decoder {
        Decoder {
            key: kept.key,
            mine_kept: kept.syms.clone(),
            mine: None,
            found_remote: Window::default(),
            found_local: Window::default(),
            cs: Vec::new(),
            raw_nonempty: Vec::new(),
            queue: Vec::new(),
            remote: Vec::new(),
            local: Vec::new(),
        }
    }

    /// Whether `n` more symbols go past the kept ones, so that
    /// [`add_batch_with`](Decoder::add_batch_with) codes the set.
    pub fn needs_set_for(&self, n: usize) -> bool {
        self.mine.is_none() && self.cs.len() + n > self.mine_kept.len()
    }

    /// How many symbols have arrived.
    pub fn received(&self) -> usize {
        self.cs.len()
    }

    fn pure(&self, s: &Symbol) -> bool {
        (s.count == 1 || s.count == -1) && check_of(&self.key, &s.sum) == s.check
    }

    /// Takes the remote side's next symbol.
    pub fn add(&mut self, s: Symbol) {
        self.add_batch(vec![s]);
    }

    /// Takes the remote side's next symbols, in order.
    pub fn add_batch(&mut self, syms: Vec<Symbol>) {
        self.add_inner(syms, None::<&crate::EmptySet>);
    }

    /// Takes the remote side's next symbols, coding `set` (this side's, the
    /// set its kept symbols are of) for any past the kept ones.
    pub fn add_batch_with(&mut self, syms: Vec<Symbol>, set: &impl SetStore) {
        self.add_inner(syms, Some(set));
    }

    fn add_inner<S: SetStore>(&mut self, mut syms: Vec<Symbol>, set: Option<&S>) {
        let first = self.cs.len();
        let kept = self.mine_kept.len().saturating_sub(first).min(syms.len());
        let rest = self.mine_kept.get(first..).unwrap_or(&[]);
        for (s, k) in syms[..kept].iter_mut().zip(rest) {
            for (a, b) in s.sum.iter_mut().zip(&k.sum) {
                *a ^= b;
            }
            s.check ^= k.check;
            s.count -= k.count;
        }
        if kept < syms.len() {
            if self.mine.is_none() {
                let set = set.expect("the set, past the kept symbols");
                self.mine = Some(Window::of_set_from(&self.key, set, (first + kept) as u64));
            }
            let w = self.mine.as_mut().expect("a window");
            if w.next < (first + kept) as u64 {
                // Symbols the kept ones covered: move the window past them.
                let mut skip = vec![Symbol::default(); first + kept - w.next as usize];
                w.apply(&mut skip, 0);
            }
            w.apply(&mut syms[kept..], -1);
        }
        self.raw_nonempty.extend(syms.iter().map(|s| !s.is_empty()));
        self.found_remote.apply(&mut syms, -1);
        self.found_local.apply(&mut syms, 1);
        for s in syms {
            let i = self.cs.len();
            self.cs.push(s);
            if self.pure(&s) {
                self.queue.push(i);
            }
        }
    }

    /// Peels what it can.
    pub fn decode(&mut self) {
        while let Some(i) = self.queue.pop() {
            let s = self.cs[i];
            if !self.pure(&s) {
                continue;
            }
            let dir = s.count;
            let (id, check) = (s.sum, s.check);
            // Take the id out of every symbol so far that holds it.
            let mut map = Mapping::new(check);
            let mut at = 0u64;
            let n = self.cs.len() as u64;
            while at < n {
                let c = &mut self.cs[at as usize];
                c.apply(&id, check, -dir);
                if self.pure(&self.cs[at as usize]) {
                    self.queue.push(at as usize);
                }
                at = map.next();
            }
            // And out of every symbol still to come.
            debug_assert_eq!(map.last, at);
            if dir == 1 {
                self.remote.push(id);
                self.found_remote.add_at(id, check, map);
            } else {
                self.local.push(id);
                self.found_local.add_at(id, check, map);
            }
        }
    }

    /// Whether the whole difference is known: symbol 0, which every id goes
    /// into, has been peeled empty.
    pub fn is_decoded(&self) -> bool {
        self.cs.first().is_some_and(Symbol::is_empty)
    }

    /// Ids the remote side holds and this side lacks.
    pub fn remote(&self) -> &[Id] {
        &self.remote
    }

    /// Ids this side holds and the remote side lacks.
    pub fn local(&self) -> &[Id] {
        &self.local
    }

    /// An estimate of the size of the difference, from how many of the
    /// symbols so far were non-empty before peeling: index `i` holds an id
    /// of the difference with probability about `1 / (1 + i/2)`. While
    /// nearly every symbol is non-empty this is only a lower bound.
    pub fn estimate(&self) -> f64 {
        let m = self.cs.len();
        if m == 0 {
            return 0.0;
        }
        let seen = self.raw_nonempty.iter().filter(|b| **b).count() as f64;
        let expect = |d: f64| -> f64 {
            (0..m)
                .map(|i| {
                    let p = 1.0 / (1.0 + i as f64 / 2.0);
                    1.0 - (1.0 - p.min(1.0)).powf(d)
                })
                .sum()
        };
        let target = seen.min(m as f64 - 0.5);
        let (mut lo, mut hi) = (0.0f64, 1e9f64);
        for _ in 0..100 {
            let mid = (lo + hi) / 2.0;
            if expect(mid) < target {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        hi
    }
}

/// Bytes of one symbol on the wire, at most: sum, check, and the count as
/// a zigzag varint.
pub const SYMBOL_MAX: usize = 32 + 8 + 10;

/// Symbols written one after another: sum, check (little-endian), count
/// (zigzag varint).
pub fn pack(symbols: &[Symbol]) -> Vec<u8> {
    let mut out = Vec::with_capacity(symbols.len() * 43);
    for s in symbols {
        out.extend_from_slice(&s.sum);
        out.extend_from_slice(&s.check.to_le_bytes());
        write_varint(((s.count << 1) ^ (s.count >> 63)) as u64, &mut out);
    }
    out
}

/// Reads packed symbols.
pub fn unpack(mut b: &[u8]) -> Result<Vec<Symbol>, SyncError> {
    let bad = || SyncError::Schema(SchemaError::Invalid("symbols are not whole"));
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 41 {
            return Err(bad());
        }
        let sum: Id = b[..32].try_into().unwrap();
        let check = u64::from_le_bytes(b[32..40].try_into().unwrap());
        let (z, used) = read_varint(&b[40..], 0).map_err(|_| bad())?;
        let count = ((z >> 1) as i64) ^ -((z & 1) as i64);
        out.push(Symbol { sum, check, count });
        b = &b[40 + used..];
    }
    Ok(out)
}

/// What an answer says (op 7, field 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// 0: the difference is known; `ids` are what the receiver lacks.
    Decoded,
    /// 1: send `more` symbols after those sent.
    More(u64),
    /// 2: `ids` are every id the sender holds.
    MyIds,
    /// 3: send every id you hold instead of symbols.
    YourIds,
    /// 4: `ids` are what the sender lacks and the receiver holds: push
    /// them.
    PushMe,
}

/// The experimental messages, ops 6 and 7 of the `sync` service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RibltMessage {
    /// 6: `{0: 6, 1: label, 2: count, 3: first index, 4: symbols, 5: ids,
    /// 6: end of turn, 7: stripe, 8: stripes}`. Symbols from `first`, or
    /// (field 5) every id the sender holds. `count` is how many ids the
    /// sender holds. Stripes, in the first message only, ask the receiver
    /// to push the objects of the ids `i` of `k` (by the first byte of the
    /// id modulo `k`) and to list the rest.
    Symbols {
        /// The set.
        label: Label,
        /// How many ids the sender holds.
        count: u64,
        /// The index of the first symbol.
        first: u64,
        /// Packed symbols.
        symbols: Vec<u8>,
        /// Or every id the sender holds, in pieces.
        ids: Option<Vec<Id>>,
        /// Whether this ends the turn.
        end: bool,
        /// Which ids to push, if any: (stripe, stripes).
        stripe: Option<(u32, u32)>,
    },
    /// 7: `{0: 7, 1: label, 2: status, 3: more, 4: ids, 5: end of turn}`.
    Answer {
        /// The set.
        label: Label,
        /// What it says.
        status: Status,
        /// Ids, by status.
        ids: Vec<Id>,
        /// Whether this ends the turn.
        end: bool,
    },
}

fn id_list(ids: &[Id]) -> Value {
    Value::List(ids.iter().map(|id| Value::from(*id)).collect())
}

fn read_ids(r: &Record, key: u64) -> Result<Vec<Id>, SyncError> {
    r.list(key)?
        .iter()
        .map(|v| {
            v.as_bytes()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or(SyncError::Schema(SchemaError::Invalid(
                    "ids must be 32 bytes",
                )))
        })
        .collect()
}

impl RibltMessage {
    /// The record form.
    pub fn to_record(&self) -> Record {
        match self {
            RibltMessage::Symbols {
                label,
                count,
                first,
                symbols,
                ids,
                end,
                stripe,
            } => Record::new()
                .with(0, 6u64)
                .with(1, *label)
                .with(2, *count)
                .with(3, *first)
                .with_opt(4, (ids.is_none()).then(|| symbols.clone()))
                .with_opt(5, ids.as_ref().map(|i| id_list(i)))
                .with_opt(6, end.then_some(1u64))
                .with_opt(7, stripe.map(|s| u64::from(s.0)))
                .with_opt(8, stripe.map(|s| u64::from(s.1))),
            RibltMessage::Answer {
                label,
                status,
                ids,
                end,
            } => {
                let (st, more) = match status {
                    Status::Decoded => (0u64, None),
                    Status::More(n) => (1, Some(*n)),
                    Status::MyIds => (2, None),
                    Status::YourIds => (3, None),
                    Status::PushMe => (4, None),
                };
                Record::new()
                    .with(0, 7u64)
                    .with(1, *label)
                    .with(2, st)
                    .with_opt(3, more)
                    .with_opt(4, (!ids.is_empty()).then(|| id_list(ids)))
                    .with_opt(5, end.then_some(1u64))
            }
        }
    }

    /// Reads the record form.
    pub fn from_record(r: &Record) -> Result<RibltMessage, SyncError> {
        let op = r.uint(0)?;
        let label = r.bytes_n::<32>(1)?;
        Ok(match op {
            6 => {
                let ids = match r.opt_list(5)? {
                    Some(_) => Some(read_ids(r, 5)?),
                    None => None,
                };
                let symbols = r.opt_bytes(4)?.map(<[u8]>::to_vec).unwrap_or_default();
                let stripe = match (r.opt_uint(7)?, r.opt_uint(8)?) {
                    (Some(i), Some(k)) if i < k && k > 0 && k <= 256 => Some((i as u32, k as u32)),
                    (None, None) => None,
                    _ => return Err(SchemaError::Invalid("bad stripe").into()),
                };
                RibltMessage::Symbols {
                    label,
                    count: r.uint(2)?,
                    first: r.uint(3)?,
                    symbols,
                    ids,
                    end: r.opt_bool(6)?.unwrap_or(false),
                    stripe,
                }
            }
            7 => {
                let status = match r.uint(2)? {
                    0 => Status::Decoded,
                    1 => Status::More(r.uint(3)?),
                    2 => Status::MyIds,
                    3 => Status::YourIds,
                    4 => Status::PushMe,
                    _ => return Err(SchemaError::Invalid("unknown status").into()),
                };
                let ids = match r.opt_list(4)? {
                    Some(_) => read_ids(r, 4)?,
                    None => Vec::new(),
                };
                RibltMessage::Answer {
                    label,
                    status,
                    ids,
                    end: r.opt_bool(5)?.unwrap_or(false),
                }
            }
            _ => return Err(SyncError::UnknownOp(op)),
        })
    }

    /// The canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        self.to_record().encode()
    }

    /// Decodes a message.
    pub fn decode(bytes: &[u8]) -> Result<RibltMessage, SyncError> {
        RibltMessage::from_record(&Record::decode(bytes)?)
    }
}

/// Whether `id` falls in stripe `i` of `k`.
pub fn in_stripe(id: &Id, stripe: (u32, u32)) -> bool {
    u32::from(id[0]) % stripe.1 == stripe.0
}

/// Ids per message when listing them, so a message stays under 64 KiB.
pub const IDS_PER_MESSAGE: usize = 1900;

/// Symbols per message, so a message stays under 64 KiB.
pub const SYMBOLS_PER_MESSAGE: usize = 1500;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemSet;

    fn id(n: u64) -> Id {
        *blake3::hash(&n.to_le_bytes()).as_bytes()
    }

    const KEY: [u8; 32] = [7; 32];

    /// Streams symbols of `a` into a decoder of `b` until decoded; returns
    /// how many it took.
    fn reconcile(a: &MemSet, b: &MemSet, batch: usize) -> (usize, Vec<Id>, Vec<Id>) {
        let mut enc = Encoder::new(&KEY, a);
        let mut dec = Decoder::new(&KEY, b);
        loop {
            for s in enc.produce_n(batch) {
                dec.add(s);
            }
            dec.decode();
            if dec.is_decoded() {
                let mut r = dec.remote().to_vec();
                let mut l = dec.local().to_vec();
                r.sort();
                l.sort();
                return (dec.received(), r, l);
            }
            assert!(dec.received() < 10 * (a.len() + b.len()) + 100, "no end");
        }
    }

    fn diff(x: &MemSet, y: &MemSet) -> Vec<Id> {
        x.iter().filter(|i| !y.contains(i)).copied().collect()
    }

    #[test]
    fn mapping_starts_dense_and_thins() {
        // Index i is hit with probability about 1/(1 + i/2).
        let mut hits = vec![0u32; 200];
        for n in 0..20_000u64 {
            let mut m = Mapping::new(check_of(&KEY, &id(n)));
            hits[0] += 1;
            loop {
                let i = m.next() as usize;
                if i >= hits.len() {
                    break;
                }
                hits[i] += 1;
            }
        }
        for i in [1usize, 10, 100, 199] {
            let p = f64::from(hits[i]) / 20_000.0;
            let want = 1.0 / (1.0 + i as f64 / 2.0);
            assert!(
                (p - want).abs() < 0.03 + want * 0.15,
                "index {i}: {p} vs {want}"
            );
        }
    }

    #[test]
    fn identical_sets_decode_from_one_symbol() {
        let a: MemSet = (0..5000).map(id).collect();
        let (n, r, l) = reconcile(&a, &a, 1);
        assert_eq!(n, 1);
        assert!(r.is_empty() && l.is_empty());
    }

    #[test]
    fn finds_both_sides_of_the_difference() {
        for (shared, only_a, only_b) in [
            (10_000u64, 1u64, 0u64),
            (10_000, 0, 1),
            (10_000, 5, 5),
            (5000, 300, 200),
            (0, 100, 0),
            (2000, 2000, 2000),
        ] {
            let a: MemSet = (0..shared)
                .chain(100_000..100_000 + only_a)
                .map(id)
                .collect();
            let b: MemSet = (0..shared)
                .chain(200_000..200_000 + only_b)
                .map(id)
                .collect();
            let (n, r, l) = reconcile(&a, &b, 1);
            assert_eq!(r, diff(&a, &b), "{shared} {only_a} {only_b}");
            assert_eq!(l, diff(&b, &a), "{shared} {only_a} {only_b}");
            let d = (only_a + only_b) as usize;
            assert!(n <= 3 * d + 10, "{n} symbols for a difference of {d}");
            if d >= 1000 {
                assert!(n as f64 <= 1.6 * d as f64, "{n} symbols for {d}");
            }
        }
    }

    #[test]
    fn too_few_symbols_fail_and_more_recover() {
        let a: MemSet = (0..20_000).map(id).collect();
        let b: MemSet = (500..20_500).map(id).collect();
        let mut enc = Encoder::new(&KEY, &a);
        let mut dec = Decoder::new(&KEY, &b);
        // A thousand ids differ: 200 symbols cannot hold them.
        for s in enc.produce_n(200) {
            dec.add(s);
        }
        dec.decode();
        assert!(!dec.is_decoded());
        let est = dec.estimate();
        assert!(est >= 200.0, "estimate {est}");
        // Stream more, in pieces, until it decodes.
        while !dec.is_decoded() {
            for s in enc.produce_n(100) {
                dec.add(s);
            }
            dec.decode();
            assert!(dec.received() < 5000);
        }
        let mut r = dec.remote().to_vec();
        r.sort();
        assert_eq!(r, diff(&a, &b));
        assert_eq!(dec.local().len(), 500);
    }

    #[test]
    fn estimate_tracks_the_difference() {
        for d in [10u64, 100, 1000] {
            let a: MemSet = (0..10_000).map(id).collect();
            let b: MemSet = (d..10_000).map(id).collect();
            let mut enc = Encoder::new(&KEY, &a);
            let mut dec = Decoder::new(&KEY, &b);
            for s in enc.produce_n(400) {
                dec.add(s);
            }
            let e = dec.estimate();
            assert!(
                e > d as f64 * 0.5 && e < d as f64 * 2.0,
                "d {d}: estimate {e}"
            );
        }
    }

    #[test]
    fn kept_symbols_follow_the_set() {
        let mut set: MemSet = (0..3000).map(id).collect();
        let mut kept = Kept::of_set(&KEY, &set, 512);
        assert_eq!(kept.symbols(), &Encoder::new(&KEY, &set).produce_n(512)[..]);
        // Changed one id at a time, they stay what coding the set gives.
        for n in 3000..3100 {
            set.insert(id(n));
            kept.insert(&id(n));
        }
        for n in 0..50 {
            set.remove(&id(n));
            kept.remove(&id(n));
        }
        assert_eq!(kept.symbols(), &Encoder::new(&KEY, &set).produce_n(512)[..]);
        // An encoder from them goes on past them from the set.
        let mut a = Encoder::from_kept(&kept);
        let mut b = Encoder::new(&KEY, &set);
        assert_eq!(a.produce_n_with(700, &set), b.produce_n(700));
        assert_eq!(a.produce_n_with(10, &set), b.produce_n(10));
    }

    #[test]
    fn a_decoder_with_kept_symbols_finds_the_same() {
        let a: MemSet = (0..10_000).map(id).collect();
        let b: MemSet = (300..10_200).map(id).collect();
        // 64 kept: most of what decoding takes lies past them.
        for len in [64usize, 4096] {
            let kept = Kept::of_set(&KEY, &b, len);
            let mut enc = Encoder::from_kept(&Kept::of_set(&KEY, &a, len));
            let mut dec = Decoder::with_kept(&kept);
            while !dec.is_decoded() {
                dec.add_batch_with(enc.produce_n_with(100, &a), &b);
                dec.decode();
                assert!(dec.received() < 5000);
            }
            let mut r = dec.remote().to_vec();
            r.sort();
            assert_eq!(r, diff(&a, &b), "kept {len}");
            assert_eq!(dec.local().len(), 200);
        }
    }

    #[test]
    fn symbols_and_messages_round_trip() {
        let a: MemSet = (0..1000).map(id).collect();
        let syms = Encoder::new(&KEY, &a).produce_n(300);
        assert_eq!(unpack(&pack(&syms)).unwrap(), syms);
        assert!(unpack(&pack(&syms)[..50]).is_err());
        let msgs = [
            RibltMessage::Symbols {
                label: [1; 32],
                count: 1000,
                first: 0,
                symbols: pack(&syms),
                ids: None,
                end: true,
                stripe: Some((1, 3)),
            },
            RibltMessage::Symbols {
                label: [1; 32],
                count: 2,
                first: 0,
                symbols: Vec::new(),
                ids: Some(vec![id(1), id(2)]),
                end: false,
                stripe: None,
            },
            RibltMessage::Answer {
                label: [1; 32],
                status: Status::More(400),
                ids: Vec::new(),
                end: true,
            },
            RibltMessage::Answer {
                label: [1; 32],
                status: Status::Decoded,
                ids: vec![id(3)],
                end: true,
            },
        ];
        for m in msgs {
            assert_eq!(RibltMessage::decode(&m.encode()).unwrap(), m);
        }
        // A full message of symbols stays under 64 KiB.
        let big = Encoder::new(&KEY, &a).produce_n(SYMBOLS_PER_MESSAGE);
        let m = RibltMessage::Symbols {
            label: [1; 32],
            count: 1000,
            first: 0,
            symbols: pack(&big),
            ids: None,
            end: true,
            stripe: None,
        };
        assert!(m.encode().len() <= 64 * 1024, "{}", m.encode().len());
        let ids: Vec<Id> = (0..IDS_PER_MESSAGE as u64).map(id).collect();
        let m = RibltMessage::Answer {
            label: [1; 32],
            status: Status::Decoded,
            ids,
            end: true,
        };
        assert!(m.encode().len() <= 64 * 1024);
    }
}
