//! Rateless set reconciliation's coded symbols (`sync.md#coded-symbols`,
//! `#decoding`), after Yang, Gilad and Alizadeh, "Practical Rateless Set
//! Reconciliation" (SIGCOMM 2024).
//!
//! One side codes its set into a stream of coded symbols, as many as asked
//! for; the other takes its own symbols for the same indices away from them
//! and peels the difference out. Every id goes into symbol 0 and into later
//! symbols ever more sparsely (index `i` with probability about
//! `1 / (1 + i/2)`), so a difference of `d` ids decodes from about
//! `1.35 d` symbols, whatever the sizes of the sets.
//!
//! A coded symbol is the XOR of its ids (32 bytes), the XOR of their checks
//! (8 bytes: the first eight of `BLAKE3.keyed_hash(label, id)`), and a
//! count. A difference symbol is *pure* when its count is ±1 and its check
//! is the check of its sum: it then holds exactly one id, on the side its
//! sign says.
//!
//! The index sequence is the paper's reference mapping, in binary64
//! arithmetic as `sync.md` spells it out, stopping below 2^60.

use std::collections::VecDeque;

use cardinal_encoding::{read_varint, write_varint};

use crate::{Id, SetStore, SyncError};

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

    /// Adds another symbol of the same index, or takes it away (`dir` −1).
    #[inline]
    fn add(&mut self, other: &Symbol, dir: i64) {
        self.apply(&other.sum, other.check, dir * other.count);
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
        if self.last >= INDEX_LIMIT {
            return self.last;
        }
        let r = self.prng.wrapping_mul(0xda94_2042_e4dd_58b5);
        self.prng = r;
        let a = self.last as f64 + 1.5;
        let d = (1u64 << 32) as f64 / ((r as f64) + 1.0).sqrt() - 1.0;
        // `as` saturates: a step past 2^64 is past the limit anyway.
        let j = ((a * d).ceil() as u64).max(1);
        let next = self.last.saturating_add(j);
        self.last = if next >= INDEX_LIMIT { u64::MAX } else { next };
        self.last
    }
}

/// No index reaches this: field 3 of a message could not carry it
/// (`sync.md#coded-symbols`). A mapping that reaches it has no more
/// indices, and stands at `u64::MAX`.
pub const INDEX_LIMIT: u64 = 1 << 60;

/// The indices an id with check `check` goes into, ascending, while below
/// `end`: 0 first.
pub fn indices(check: u64, end: u64) -> Vec<u64> {
    let mut m = Mapping::new(check);
    let mut out = Vec::new();
    let mut at = 0;
    while at < end {
        out.push(at);
        at = m.next();
    }
    out
}

/// Ids being coded into symbols, taken in order of index.
///
/// Coding steps through every id, however few symbols are wanted, so the
/// symbols are coded ahead: each time they run out, at least as many as
/// were taken before. Then `n` symbols take about `log2 n` passes over the
/// ids however they are asked for, and a peer that asks for them, or sends
/// its own, one at a time does not cost a pass each.
#[derive(Clone, Default)]
struct Window {
    ids: Vec<(Id, u64)>,
    /// Each id's mapping, at its first index not coded yet.
    maps: Vec<Mapping>,
    /// The index of the next symbol taken.
    next: u64,
    /// Symbols taken so far.
    taken: usize,
    /// The symbols from `next` on that are coded already.
    ahead: VecDeque<Symbol>,
}

impl Window {
    /// Adds an id whose mapping is at its next index (at least `self.next`),
    /// to the symbols coded ahead too.
    fn add_at(&mut self, id: Id, check: u64, mut map: Mapping) {
        debug_assert!(map.last >= self.next);
        let end = self.next + self.ahead.len() as u64;
        while map.last < end {
            self.ahead[(map.last - self.next) as usize].apply(&id, check, 1);
            map.next();
        }
        self.ids.push((id, check));
        self.maps.push(map);
    }

    /// The next `n` symbols.
    fn take(&mut self, n: usize) -> impl Iterator<Item = Symbol> + '_ {
        if self.ahead.len() < n {
            let more = (n - self.ahead.len()).max(self.taken);
            let start = self.next + self.ahead.len() as u64;
            let end = start + more as u64;
            let mut syms = vec![Symbol::default(); more];
            for ((id, check), m) in self.ids.iter().zip(self.maps.iter_mut()) {
                while m.last < end {
                    syms[(m.last - start) as usize].apply(id, *check, 1);
                    m.next();
                }
            }
            self.ahead.extend(syms);
        }
        self.next += n as u64;
        self.taken += n;
        self.ahead.drain(..n)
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
        let syms = Window::of_set_from(key, set, 0).take(len).collect();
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
            out.extend(w.take(rest));
            self.next += rest as u64;
        }
        out
    }
}

/// Decodes the difference between the remote side's set, whose symbols
/// arrive in order, and this side's.
///
/// The symbols are the other side's word, and need not code any set. Each
/// id is therefore checked where it is peeled, which also bounds the work:
/// see [`decode`](Decoder::decode).
pub struct Decoder {
    key: [u8; 32],
    /// This side's symbols, taken from those that arrive.
    mine: Encoder,
    /// Ids found only remotely, subtracted from later symbols.
    found_remote: Window,
    /// Ids found only here, added back to later symbols.
    found_local: Window,
    /// Difference symbols so far, being peeled.
    cs: Vec<Symbol>,
    /// Whether each was non-empty before peeling, for the estimate.
    raw_nonempty: Vec<bool>,
    /// How many of `cs` [`decode`](Decoder::decode) has looked at.
    looked_at: usize,
    remote: Vec<Id>,
    local: Vec<Id>,
}

impl Decoder {
    /// A decoder against this side's ids, `set`.
    pub fn new(key: &[u8; 32], set: &impl SetStore) -> Decoder {
        Decoder::against(Encoder::new(key, set))
    }

    /// A decoder against this side's kept symbols, which codes its set only
    /// for symbols past them ([`add_batch_with`](Decoder::add_batch_with)).
    pub fn with_kept(kept: &Kept) -> Decoder {
        Decoder::against(Encoder::from_kept(kept))
    }

    fn against(mine: Encoder) -> Decoder {
        Decoder {
            key: mine.key,
            mine,
            found_remote: Window::default(),
            found_local: Window::default(),
            cs: Vec::new(),
            raw_nonempty: Vec::new(),
            looked_at: 0,
            remote: Vec::new(),
            local: Vec::new(),
        }
    }

    /// Whether `n` more symbols go past the kept ones, so that
    /// [`add_batch_with`](Decoder::add_batch_with) codes the set.
    pub fn needs_set_for(&self, n: usize) -> bool {
        self.mine.needs_set_for(n)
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
        let n = syms.len();
        for (s, m) in syms.iter_mut().zip(self.mine.produce_inner(n, set)) {
            s.add(&m, -1);
        }
        self.raw_nonempty.extend(syms.iter().map(|s| !s.is_empty()));
        for (s, f) in syms.iter_mut().zip(self.found_remote.take(n)) {
            s.add(&f, -1);
        }
        for (s, f) in syms.iter_mut().zip(self.found_local.take(n)) {
            s.add(&f, 1);
        }
        self.cs.extend(syms);
    }

    /// Whether the symbol at `i` is pure. Where it is, the id it holds must
    /// be one that goes into symbol `i`, and be on the side its count says:
    /// held in `mine`, this side's set, if and only if that is −1. Otherwise
    /// the symbols are false.
    fn pure_at(&self, i: usize, mine: &impl SetStore) -> Result<bool, SyncError> {
        let s = &self.cs[i];
        if !self.pure(s) {
            return Ok(false);
        }
        let mut map = Mapping::new(s.check);
        while map.last < i as u64 {
            map.next();
        }
        if map.last != i as u64 {
            return Err(SyncError::Malformed(
                "an id peeled from a symbol it does not go into",
            ));
        }
        if mine.contains(&s.sum) != (s.count == -1) {
            return Err(SyncError::Malformed("an id peeled on the wrong side"));
        }
        Ok(true)
    }

    /// Peels what it can, against `mine`, this side's set. An error shows
    /// the symbols false, and the decoder is of no more use.
    ///
    /// **It ends, whatever the symbols.** Every difference symbol is checked
    /// ([`pure_at`](Decoder::pure_at)) when it arrives and each time an id
    /// is taken out of it, before anything else is peeled. Say X was peeled
    /// at symbol `i`. X goes into `i`, by the check, so peeling it left `i`
    /// empty: sum, check and count zero. The next id Y taken out of `i`, if
    /// there is one, leaves it holding Y alone, with the count the other
    /// way: a pure symbol, whose sign says the opposite of the side Y was
    /// just checked to be on. That is an error, and ends the peeling. So an
    /// id is never peeled at `i` again, and there are at most as many peels
    /// as symbols received. (True symbols never come to that: nothing is
    /// left in `i` to take out.) Checking only the symbol about to be peeled
    /// would not do: `i` could be touched twice in between, and look
    /// neither empty nor pure.
    ///
    /// Each peel costs a step for each index below the number received that
    /// its id goes into, about `2 ln n` of them.
    pub fn decode(&mut self, mine: &impl SetStore) -> Result<(), SyncError> {
        let mut queue = Vec::new();
        for i in self.looked_at..self.cs.len() {
            if self.pure_at(i, mine)? {
                queue.push(i);
            }
        }
        self.looked_at = self.cs.len();
        while let Some(i) = queue.pop() {
            let s = self.cs[i];
            // Checked when it was queued, and at each change since.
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
                self.cs[at as usize].apply(&id, check, -dir);
                if self.pure_at(at as usize, mine)? {
                    queue.push(at as usize);
                }
                at = map.next();
            }
            // And out of every symbol still to come.
            if dir == 1 {
                self.remote.push(id);
                self.found_remote.add_at(id, check, map);
            } else {
                self.local.push(id);
                self.found_local.add_at(id, check, map);
            }
            debug_assert!(self.remote.len() + self.local.len() <= self.cs.len());
        }
        Ok(())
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
/// a varint of at most 9 bytes.
pub const SYMBOL_MAX: usize = 32 + 8 + 9;

/// Symbols written one after another: sum, check (little-endian), count
/// (an unsigned varint). A symbol on the wire codes one set, so its count
/// is never negative.
pub fn pack(symbols: &[Symbol]) -> Vec<u8> {
    let mut out = Vec::with_capacity(symbols.len() * 42);
    for s in symbols {
        debug_assert!(s.count >= 0, "a set's symbol");
        out.extend_from_slice(&s.sum);
        out.extend_from_slice(&s.check.to_le_bytes());
        write_varint(s.count as u64, &mut out);
    }
    out
}

/// Reads packed symbols: whole ones, each count a varint
/// ([encoding.md](../../core/spec/encoding.md#varint): minimal, at most 9
/// bytes).
pub fn unpack(mut b: &[u8]) -> Result<Vec<Symbol>, SyncError> {
    let bad = |why| SyncError::Malformed(why);
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 41 {
            return Err(bad("symbols are not whole"));
        }
        let sum: Id = b[..32].try_into().unwrap();
        let check = u64::from_le_bytes(b[32..40].try_into().unwrap());
        let (count, used) =
            read_varint(&b[40..], 0).map_err(|_| bad("a symbol's count is not a varint"))?;
        out.push(Symbol {
            sum,
            check,
            count: count as i64,
        });
        b = &b[40 + used..];
    }
    Ok(out)
}

/// Whether `id` falls in stripe `index` of `of`: its first byte, modulo
/// `of`, is `index` (`sync.md#push`).
pub fn in_stripe(id: &Id, index: u32, of: u32) -> bool {
    u32::from(id[0]) % of == index
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemSet;
    use proptest::prelude::*;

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
            dec.decode(b).unwrap();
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
        dec.decode(&b).unwrap();
        assert!(!dec.is_decoded());
        let est = dec.estimate();
        assert!(est >= 200.0, "estimate {est}");
        // Stream more, in pieces, until it decodes.
        while !dec.is_decoded() {
            for s in enc.produce_n(100) {
                dec.add(s);
            }
            dec.decode(&b).unwrap();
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
                dec.decode(&b).unwrap();
                assert!(dec.received() < 5000);
            }
            let mut r = dec.remote().to_vec();
            r.sort();
            assert_eq!(r, diff(&a, &b), "kept {len}");
            assert_eq!(dec.local().len(), 200);
        }
    }

    #[test]
    fn symbols_round_trip() {
        let a: MemSet = (0..1000).map(id).collect();
        let syms = Encoder::new(&KEY, &a).produce_n(300);
        assert_eq!(unpack(&pack(&syms)).unwrap(), syms);
        assert!(unpack(&pack(&syms)[..50]).is_err());
        // A count that is not minimal is not a varint.
        let mut b = pack(&syms[..1]);
        b.pop();
        b.extend_from_slice(&[0x80 | (syms[0].count as u8), 0x00]);
        assert!(unpack(&b).is_err());
    }

    #[test]
    fn indices_stop_below_the_limit() {
        // The check whose first step makes p 2^64 - 1: a × d is 0, j is 1.
        assert_eq!(&indices(8393710235039378019, 4)[..2], &[0, 1]);
        assert_eq!(indices(0, u64::MAX), vec![0, 6442450943]);
    }

    /// Symbols asked for one at a time are what they are asked for all at
    /// once, with ids that join on the way in those after them, and cost few
    /// passes over the ids.
    #[test]
    fn symbols_one_at_a_time_cost_few_passes() {
        let set: MemSet = (0..500).map(id).collect();
        let all = Encoder::new(&KEY, &set).produce_n(4096);
        let mut w = Window::of_set_from(&KEY, &set, 0);
        let mut passes = 0;
        for s in &all {
            passes += usize::from(w.ahead.is_empty());
            assert_eq!(w.take(1).next().as_ref(), Some(s));
        }
        assert!(passes <= 13, "{passes} passes for 4096 symbols");

        let more: MemSet = (0..501).map(id).collect();
        let with = Encoder::new(&KEY, &more).produce_n(4096);
        let mut w = Window::of_set_from(&KEY, &set, 0);
        assert_eq!(w.take(700).collect::<Vec<_>>(), all[..700]);
        assert_eq!(w.take(1).collect::<Vec<_>>(), all[700..701]);
        let check = check_of(&KEY, &id(500));
        let mut map = Mapping::new(check);
        while map.last < 701 {
            map.next();
        }
        w.add_at(id(500), check, map);
        assert_eq!(w.take(3395).collect::<Vec<_>>(), with[701..]);
    }

    /// Two ids each put where only the other goes: peeling one would put
    /// the other back, for ever.
    #[test]
    fn symbols_that_put_each_other_back_are_malformed() {
        const N: u64 = 64;
        let mut tried = 0;
        for (x, y) in (0..40).flat_map(|x| (40..80).map(move |y| (id(x), id(y)))) {
            let one = |i: Id| Symbol {
                sum: i,
                check: check_of(&KEY, &i),
                count: 1,
            };
            let (x, y) = (one(x), one(y));
            let only = |p: &Symbol, q: &Symbol| {
                let not = indices(q.check, N);
                indices(p.check, N).into_iter().find(|i| !not.contains(i))
            };
            let (Some(a), Some(b)) = (only(&y, &x), only(&x, &y)) else {
                continue;
            };
            tried += 1;
            let mut syms = vec![Symbol::default(); N as usize];
            syms[a as usize] = x;
            syms[b as usize] = y;
            let mut dec = Decoder::new(&KEY, &MemSet::new());
            dec.add_batch(syms);
            let r = dec.decode(&MemSet::new());
            assert!(
                matches!(r, Err(SyncError::Malformed(w)) if w.contains("does not go into")),
                "{r:?}"
            );
        }
        assert!(tried > 1000, "only {tried} pairs");
    }

    /// Where a hostile sender puts an id or takes one away: a symbol's
    /// index, an id of a small pool, and how often it counts.
    fn hostile() -> impl Strategy<Value = Vec<(usize, u64, i64)>> {
        proptest::collection::vec((0usize..48, 0u64..10, -2i64..=2), 0..60)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4000))]

        /// Whatever the symbols, peeling ends, with no more ids than there
        /// are symbols; and where it finds no fault, every id it found is
        /// one, and on its side. Half the pool is held here. The symbols
        /// begin as those of a set that holds `theirs` of the pool, so that
        /// peeling gets some way, are changed by `lies`, and come in
        /// messages of `batch`.
        #[test]
        fn peeling_ends_for_any_symbols(
            theirs in 0u32..1024,
            lies in hostile(),
            batch in 1usize..49,
        ) {
            let mine: MemSet = (0..5).map(id).collect();
            let set: MemSet = (0..10).filter(|n| theirs >> n & 1 == 1).map(id).collect();
            let mut syms = Encoder::new(&KEY, &set).produce_n(48);
            for (at, n, times) in lies {
                let i = id(n);
                for _ in 0..times.abs() {
                    syms[at].apply(&i, check_of(&KEY, &i), times.signum());
                }
            }
            let mut dec = Decoder::new(&KEY, &mine);
            for some in syms.chunks(batch) {
                dec.add_batch(some.to_vec());
                let r = dec.decode(&mine);
                prop_assert!(dec.remote().len() + dec.local().len() <= dec.received());
                if r.is_err() {
                    return Ok(());
                }
                let mut found: Vec<Id> = [dec.remote(), dec.local()].concat();
                found.sort_unstable();
                let n = found.len();
                found.dedup();
                prop_assert_eq!(found.len(), n, "an id peeled twice");
                prop_assert!(dec.remote().iter().all(|i| !mine.contains(i)));
                prop_assert!(dec.local().iter().all(|i| mine.contains(i)));
            }
        }
    }
}
