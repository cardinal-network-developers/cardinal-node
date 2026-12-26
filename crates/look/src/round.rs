//! What is done, where things are done together or go round: what a window
//! shows of it, and what it writes for each tap.
//!
//! **Nothing here is written that can be worked out.** Two devices tick while
//! they cannot reach each other, and what they wrote is put together later, so
//! each tap writes only what was tapped. A row that goes round says how often
//! it was done, and not whether it is done now: which time round it is, and
//! that a round begins again, is worked out from all of them, alike on every
//! device. So the end of a round, tapped on two of them, is one end; and a
//! device that was behind adds nothing to one that is ahead.

use crate::{order, Document, Does, Field, Kind, Op, Thing, Type, Value};
use std::collections::HashMap;

/// So often a thing is done at most: a number somebody else wrote may be any.
const MOST: i64 = 1_000_000;

/// How deep things are looked for in each other.
const DEEP: usize = 16;

/// The field in which a thing says that what is in it is ticked whole: how a
/// person ticks, and no tick itself.
pub const WHOLE: &str = "whole";

/// The fields by which things go round, known by their names as `order` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round {
    /// `loop`: a number that all that go round together have in common.
    pub same: u64,
    /// `lap`: how often this one was done.
    pub lap: u64,
    /// `laps`: about how many times there will be.
    pub laps: u64,
    /// `over`: what was to be reached is, and it goes round no more.
    pub over: u64,
    /// `done`: that it is, this time round. It is worked out, and not written.
    pub done: u64,
}

fn plain(k: &Kind, name: &str, ty: Type) -> Option<u64> {
    let f = k.field(name).filter(|f| f.ty == ty && !f.list)?;
    Some(f.key)
}

impl Kind {
    /// Whether things of this kind can go round: be done over and over, from
    /// the first to the last and the first again, until something is reached.
    pub fn round(&self) -> Option<Round> {
        Some(Round {
            same: plain(self, "loop", Type::Integer)?,
            lap: plain(self, "lap", Type::Integer)?,
            laps: plain(self, "laps", Type::Integer)?,
            over: plain(self, "over", Type::Boolean)?,
            done: plain(self, "done", Type::Boolean)?,
        })
    }

    /// The fields that are ticks: its booleans, but for [`WHOLE`].
    pub(crate) fn ticks(&self) -> impl Iterator<Item = u64> + '_ {
        let of = |f: &&crate::Field| f.ty == Type::Boolean && !f.list && f.name != WHOLE;
        self.fields.iter().filter(of).map(|f| f.key)
    }

    /// Of those, the ones a look has for ticks, and what goes round: the rest
    /// are settings a person makes once.
    pub(crate) fn ticked_by<'a>(
        &'a self,
        is_tick: &'a dyn Fn(&str) -> bool,
    ) -> impl Iterator<Item = u64> + 'a {
        let round = self.round();
        self.ticks().filter(move |key| {
            let f = self.fields.iter().find(|f| f.key == *key);
            f.is_some_and(|f| is_tick(&f.name))
                || round.is_some_and(|r| [r.over, r.done].contains(key))
        })
    }

    /// How often one of them was done, where they are done as often as what
    /// they are in: `lap`, beside `done`.
    fn times(&self) -> Option<(u64, u64)> {
        Some((
            plain(self, "lap", Type::Integer)?,
            plain(self, "done", Type::Boolean)?,
        ))
    }
}

/// Things as they are written, found by what they are in.
pub(crate) struct Raw<'a> {
    doc: &'a Document,
    all: &'a [Thing],
    by: HashMap<&'a str, usize>,
    under: HashMap<&'a str, Vec<usize>>,
    pairs: Vec<Pair>,
}

/// A tick, and where the same one is in the things under it.
struct Pair {
    whole: (u64, u64),
    part: (u64, u64),
}

/// Where a tick is there in a thing and in what is in it, by one name.
fn pairs(doc: &Document) -> Vec<Pair> {
    let mut out = Vec::new();
    for part in &doc.kinds {
        for whole in part.within.iter().filter_map(|w| doc.kind(*w)) {
            for f in whole.ticks() {
                let name = whole.fields.iter().find(|x| x.key == f).map(|x| &x.name);
                let same = name.and_then(|n| plain(part, n, Type::Boolean));
                if let Some(same) = same.filter(|_| part.kind != whole.kind) {
                    out.push(Pair {
                        whole: (whole.kind, f),
                        part: (part.kind, same),
                    });
                }
            }
        }
    }
    out
}

/// How one round stands.
#[derive(Clone, Copy)]
struct Now {
    /// Which time round it is.
    lap: i64,
    /// Nothing was done yet this time round.
    begun: bool,
    over: bool,
}

fn set(t: &Thing, key: u64, value: Value) -> Op {
    Op::Set {
        thing: t.id.clone(),
        key,
        value: Some(value),
    }
}

fn number(t: &Thing, key: u64) -> i64 {
    t.number(key).unwrap_or(0).clamp(0, MOST)
}

impl<'a> Raw<'a> {
    pub fn new(doc: &'a Document, all: &'a [Thing]) -> Raw<'a> {
        let mut under: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, t) in all.iter().enumerate() {
            under.entry(&t.within).or_default().push(i);
        }
        let by = all.iter().enumerate().map(|(i, t)| (t.id.as_str(), i));
        Raw {
            doc,
            all,
            by: by.collect(),
            under,
            pairs: pairs(doc),
        }
    }

    pub fn thing(&self, id: &str) -> Option<&'a Thing> {
        self.by.get(id).map(|i| &self.all[*i])
    }

    /// Those of a kind in a thing, in order.
    fn those(&self, within: &str, kind: u64) -> Vec<&'a Thing> {
        let all = self.under.get(within).into_iter().flatten();
        let mut all: Vec<&Thing> = all
            .map(|i| &self.all[*i])
            .filter(|t| t.kind == kind)
            .collect();
        if let Some(k) = self.doc.kind(kind) {
            order::sort(k, &mut all);
        }
        all
    }

    fn pair_under(&self, kind: u64, field: u64) -> Option<(u64, u64)> {
        let p = self.pairs.iter().find(|p| p.whole == (kind, field))?;
        Some(p.part)
    }

    /// The things in one that are done with it, in order, and their field.
    fn parts(&self, t: &Thing, field: u64) -> (Vec<&'a Thing>, u64) {
        match self.pair_under(t.kind, field) {
            Some((kind, key)) => (self.those(&t.id, kind), key),
            None => (Vec::new(), 0),
        }
    }

    /// What a thing is a part of, and the field there.
    fn whole(&self, t: &Thing, field: u64) -> Option<(&'a Thing, u64)> {
        let up = self.thing(&t.within)?;
        let is = |p: &&Pair| p.part == (t.kind, field) && p.whole.0 == up.kind;
        self.pairs.iter().find(is).map(|p| (up, p.whole.1))
    }

    /// The round a thing goes, where it goes one.
    fn round(&self, t: &Thing) -> Option<(Round, i64)> {
        let r = self.doc.kind(t.kind)?.round()?;
        Some((r, t.number(r.same)?))
    }

    fn round_of(&self, t: &Thing) -> Vec<&'a Thing> {
        let Some((r, own)) = self.round(t) else {
            return Vec::new();
        };
        let mut all = self.those(&t.within, t.kind);
        all.retain(|x| x.number(r.same) == Some(own));
        all
    }

    /// How often a thing that goes round was done: as often as it says, or as
    /// each of its parts does.
    fn count(&self, t: &Thing, r: &Round) -> i64 {
        let own = number(t, r.lap);
        let (kind, _) = match self.pair_under(t.kind, r.done) {
            Some(p) => p,
            None => return own,
        };
        let Some((lap, _)) = self.doc.kind(kind).and_then(Kind::times) else {
            return own;
        };
        let under = self.under.get(t.id.as_str()).into_iter().flatten();
        let parts = under.map(|i| &self.all[*i]).filter(|p| p.kind == kind);
        own.max(parts.map(|p| number(p, lap)).min().unwrap_or(0))
    }

    /// How a round stands, from how often each in it was done. The one done
    /// most often says which time it is, until all were done as often.
    fn stands(&self, round: &[&Thing], r: &Round) -> Now {
        let all: Vec<i64> = round.iter().map(|t| self.count(t, r)).collect();
        let most = all.iter().copied().max().unwrap_or(0);
        let even = all.iter().all(|n| *n == most);
        let over = round.iter().any(|t| t.has(r.over));
        let lap = if over {
            most.max(1)
        } else {
            most + i64::from(even)
        };
        Now {
            lap,
            begun: even,
            over,
        }
    }

    // ---- What is shown ----

    /// The things as a look and a window have them: `done` says whether a
    /// thing is done now, and `lap` which time round it is.
    pub fn shown(&self) -> Vec<Thing> {
        let mut out = self.all.to_vec();
        let mut went = HashMap::new();
        for (i, t) in self.all.iter().enumerate() {
            let Some((r, own)) = self.round(t) else {
                continue;
            };
            let now = *went
                .entry((t.within.as_str(), t.kind, own))
                .or_insert_with(|| self.stands(&self.round_of(t), &r));
            let done = now.over || self.count(t, &r) >= now.lap;
            out[i].set(r.done, Some(Value::Yes(done)));
            out[i].set(r.lap, Some(Value::Number(now.lap)));
            if now.over {
                out[i].set(r.laps, Some(Value::Number(now.lap)));
            }
            let whole = now.over || number(t, r.lap) >= now.lap;
            let Some((kind, key)) = self.pair_under(t.kind, r.done) else {
                continue;
            };
            let times = self.doc.kind(kind).and_then(Kind::times);
            for p in self.under.get(t.id.as_str()).into_iter().flatten() {
                let part = &self.all[*p];
                if part.kind == kind {
                    let own = times.map(|(lap, _)| number(part, lap) >= now.lap);
                    let done = whole || own.unwrap_or(part.has(key));
                    out[*p].set(key, Some(Value::Yes(done)));
                }
            }
        }
        self.together(&mut out);
        out
    }

    /// A thing is done with the last of its parts, and they with it.
    fn together(&self, out: &mut [Thing]) {
        let pairs = &self.pairs;
        if pairs.is_empty() {
            return;
        }
        let mut deep: Vec<Vec<usize>> = vec![Vec::new()];
        deep[0].extend((0..self.all.len()).filter(|i| self.thing(&self.all[*i].within).is_none()));
        while deep.len() < DEEP {
            let last = deep.last().into_iter().flatten();
            let next = last.filter_map(|i| self.under.get(self.all[*i].id.as_str()));
            let next: Vec<usize> = next.flatten().copied().collect();
            if next.is_empty() {
                break;
            }
            deep.push(next);
        }
        let goes = |t: &Thing| self.round(t).is_some();
        let parts = |i: usize, p: &Pair| -> Vec<usize> {
            let t = &self.all[i];
            if t.kind != p.whole.0 || goes(t) {
                return Vec::new();
            }
            let all = self.under.get(t.id.as_str()).into_iter().flatten();
            all.copied()
                .filter(|x| self.all[*x].kind == p.part.0)
                .collect()
        };
        for i in deep.iter().rev().flatten() {
            for p in pairs {
                let all = parts(*i, p);
                if !all.is_empty() && all.iter().all(|x| out[*x].has(p.part.1)) {
                    out[*i].set(p.whole.1, Some(Value::Yes(true)));
                }
            }
        }
        for i in deep.iter().flatten() {
            for p in pairs {
                let done = out[*i].has(p.whole.1);
                for x in parts(*i, p).into_iter().filter(|_| done) {
                    out[x].set(p.part.1, Some(Value::Yes(true)));
                }
            }
        }
    }

    // ---- What is written ----

    /// How often what goes round is to have been done, and its parts no more
    /// often than that; or so often each.
    fn times(&self, t: &Thing, r: &Round, to: i64, out: &mut Vec<Op>) {
        if number(t, r.lap) != to && !(number(t, r.lap) < to && self.count(t, r) == to) {
            out.push(set(t, r.lap, Value::Number(to)));
        }
        let (parts, _) = self.parts(t, r.done);
        for p in parts {
            let lap = self.doc.kind(p.kind).and_then(Kind::times).map(|x| x.0);
            if let Some(lap) = lap.filter(|l| number(p, *l) > to) {
                out.push(set(p, lap, Value::Number(to)));
            }
        }
    }

    /// Ticks one thing, or takes its tick back.
    pub fn tick(&self, thing: &str, field: u64, on: bool) -> Vec<Op> {
        let mut out = Vec::new();
        let Some(t) = self.thing(thing) else {
            return out;
        };
        if let Some((r, _)) = self.round(t).filter(|(r, _)| r.done == field) {
            let round = self.round_of(t);
            let now = self.stands(&round, &r);
            match on {
                true if self.count(t, &r) < now.lap => {
                    out.push(set(t, r.lap, Value::Number(now.lap)))
                }
                true => {}
                false => {
                    self.goes_on(&round, &r, &mut out);
                    if number(t, r.lap) >= now.lap {
                        out.push(set(t, r.lap, Value::Number(now.lap - 1)));
                    }
                    // done with its last part, it is not without that
                    let (parts, _) = self.parts(t, r.done);
                    let lap = |p: &Thing| self.doc.kind(p.kind).and_then(Kind::times);
                    let last = parts.last().and_then(|p| Some((*p, lap(p)?.0)));
                    if let Some((p, lap)) =
                        last.filter(|(_, l)| parts.iter().all(|p| number(p, *l) >= now.lap))
                    {
                        out.push(set(p, lap, Value::Number(now.lap - 1)));
                    }
                }
            }
            return out;
        }
        let up = self.whole(t, field);
        let round = up.and_then(|(p, _)| Some((p, self.round(p)?.0)));
        let times = self.doc.kind(t.kind).and_then(Kind::times);
        let times = times.filter(|x| x.1 == field);
        // a part of what goes round is done as often as that is
        if let Some(((p, r), (lap, _))) = round.zip(times) {
            let n = self.stands(&self.round_of(p), &r).lap;
            let whole = number(p, r.lap) >= n;
            match on {
                true if !whole && number(t, lap) < n => out.push(set(t, lap, Value::Number(n))),
                true => {}
                false => {
                    if whole {
                        out.push(set(p, r.lap, Value::Number(n - 1)));
                        let rest = self.those(&p.id, t.kind);
                        let rest = rest.iter().filter(|x| x.id != t.id && number(x, lap) < n);
                        out.extend(rest.map(|x| set(x, lap, Value::Number(n))));
                    }
                    if number(t, lap) >= n {
                        out.push(set(t, lap, Value::Number(n - 1)));
                    }
                }
            }
            return out;
        }
        if on {
            if !t.has(field) {
                out.push(set(t, field, Value::Yes(true)));
            }
            return out;
        }
        if let Some((p, key)) = up.filter(|(p, key)| p.has(*key)) {
            out.push(set(p, key, Value::Yes(false)));
            let rest = self.those(&p.id, t.kind);
            let rest = rest.iter().filter(|x| x.id != t.id && !x.has(field));
            out.extend(rest.map(|x| set(x, field, Value::Yes(true))));
        }
        if t.has(field) {
            out.push(set(t, field, Value::Yes(false)));
        }
        let (parts, key) = self.parts(t, field);
        if let Some(last) = parts
            .last()
            .filter(|_| parts.iter().all(|x| self.is_done(x, key)))
        {
            out.extend(self.tick(&last.id, key, false));
        }
        out
    }

    /// Whether a thing is done, by itself or with all in it.
    fn is_done(&self, t: &Thing, field: u64) -> bool {
        if t.has(field) {
            return true;
        }
        let (parts, key) = self.parts(t, field);
        !parts.is_empty() && parts.iter().all(|p| p.has(key))
    }

    /// What was said to be reached is not.
    fn goes_on(&self, round: &[&Thing], r: &Round, out: &mut Vec<Op>) {
        let over = round.iter().filter(|x| x.has(r.over));
        out.extend(over.map(|x| set(x, r.over, Value::Yes(false))));
    }

    /// What a tap does that goes on from the thing it is on. `lap`, which time
    /// round the person says it is.
    pub fn does(&self, thing: &str, field: u64, does: Does, lap: Option<i64>) -> Vec<Op> {
        let Some(t) = self.thing(thing) else {
            return Vec::new();
        };
        match does {
            Does::Past => self.past(t),
            Does::Back => self.back(t, field),
            Does::Here => self.here(t, field, lap),
        }
    }

    fn past(&self, t: &Thing) -> Vec<Op> {
        let round = self.round_of(t);
        let first = round.first().zip(self.round(t));
        let (Some((x, (r, _))), false) = (
            first,
            self.round(t)
                .is_some_and(|(r, _)| round.iter().any(|x| x.has(r.over))),
        ) else {
            return Vec::new();
        };
        vec![set(x, r.over, Value::Yes(true))]
    }

    /// Not done after all: the nearest before this that is.
    fn back(&self, t: &Thing, field: u64) -> Vec<Op> {
        let all = self.those(&t.within, t.kind);
        let at = all.iter().position(|x| x.id == t.id).unwrap_or(0);
        let own = self.round(t).filter(|(r, _)| r.done == field);
        if let Some((r, _)) = own {
            let round = self.round_of(t);
            let now = self.stands(&round, &r);
            let first = round.first().is_some_and(|x| x.id == t.id);
            // back over where the round began
            if let Some(last) = round.last().filter(|_| first && !now.over && now.lap > 1) {
                return match now.begun {
                    true => self.undone(last, &r, now.lap - 1),
                    false => self.here(last, field, Some(now.lap - 1)),
                };
            }
        }
        for x in all[..at].iter().rev() {
            let done = match self.round(x).filter(|(r, _)| r.done == field) {
                Some((r, own)) => {
                    let round = self.round_of(x);
                    let now = self.stands(&round, &r);
                    if now.over && self.round(t).map(|y| y.1) != Some(own) {
                        let mut out = Vec::new();
                        self.goes_on(&round, &r, &mut out);
                        return out;
                    }
                    self.count(x, &r) >= now.lap
                }
                None => {
                    let shown = self.whole(x, field).and_then(|(p, _)| {
                        let (r, _) = self.round(p)?;
                        let (lap, _) = self.doc.kind(x.kind)?.times()?;
                        Some(number(x, lap) >= self.stands(&self.round_of(p), &r).lap)
                    });
                    shown.unwrap_or_else(|| self.is_done(x, field))
                }
            };
            if done {
                return self.tick(&x.id, field, false);
            }
        }
        // the first part of a thing: back to the thing before
        match self.whole(t, field) {
            Some((p, key)) => self.back(p, key),
            None => Vec::new(),
        }
    }

    /// Takes back the last tick of one that was done for the `n`th time.
    fn undone(&self, t: &Thing, r: &Round, n: i64) -> Vec<Op> {
        let mut out = Vec::new();
        if number(t, r.lap) >= n {
            out.push(set(t, r.lap, Value::Number(n - 1)));
        }
        let (parts, _) = self.parts(t, r.done);
        let lap = |p: &&Thing| Some(self.doc.kind(p.kind)?.times()?.0);
        if let Some((p, lap)) = parts.last().and_then(|p| Some((p, lap(p)?))) {
            if parts.iter().all(|p| number(p, lap) >= n) {
                out.push(set(p, lap, Value::Number(n - 1)));
            }
        }
        out
    }

    fn here(&self, t: &Thing, field: u64, lap: Option<i64>) -> Vec<Op> {
        let mut out = Vec::new();
        // at a part of something: at that first, and at the part there
        if let Some((p, key)) = self.whole(t, field) {
            out = self.here(p, key, lap);
            let goes = self
                .round(p)
                .zip(self.doc.kind(t.kind).and_then(Kind::times));
            let n = goes.map(|((r, _), _)| self.asked(p, &r, lap));
            let before = self.those(&p.id, t.kind);
            for x in before.iter().take_while(|x| x.id != t.id) {
                out.push(match (goes, n) {
                    (Some((_, (key, _))), Some(n)) => set(x, key, Value::Number(n)),
                    _ => set(x, field, Value::Yes(true)),
                });
            }
            return out;
        }
        let all = self.those(&t.within, t.kind);
        let own = self.round(t).filter(|(r, _)| r.done == field);
        let n = own.map_or(1, |(r, _)| self.asked(t, &r, lap));
        let mut left = Vec::new();
        let mut before = true;
        for x in &all {
            before &= x.id != t.id;
            let Some((r, same)) = self.round(x).filter(|(r, _)| r.done == field) else {
                if !before {
                    self.not_done(x, field, &mut out);
                } else if !self.is_done(x, field) {
                    out.push(set(x, field, Value::Yes(true)));
                }
                continue;
            };
            if own.is_some_and(|(_, own)| own == same) {
                if x.has(r.over) {
                    out.push(set(x, r.over, Value::Yes(false)));
                }
                self.times(x, &r, n - i64::from(!before), &mut out);
            } else if before {
                if !left.contains(&same) {
                    left.push(same);
                    out.extend(self.past(x));
                }
            } else {
                self.not_done(x, field, &mut out);
            }
        }
        out
    }

    /// Which time round the person says it is, or it is now.
    fn asked(&self, t: &Thing, r: &Round, lap: Option<i64>) -> i64 {
        let now = || self.stands(&self.round_of(t), r).lap;
        lap.filter(|n| *n > 0).map_or_else(now, |n| n.min(MOST))
    }

    fn not_done(&self, t: &Thing, field: u64, out: &mut Vec<Op>) {
        let (parts, key) = self.parts(t, field);
        if let Some((r, _)) = self.round(t).filter(|(r, _)| r.done == field) {
            if t.has(r.over) {
                out.push(set(t, r.over, Value::Yes(false)));
            }
            self.times(t, &r, 0, out);
            return;
        }
        if t.has(field) {
            out.push(set(t, field, Value::Yes(false)));
        }
        let parts = parts.into_iter().filter(|p| p.has(key));
        out.extend(parts.map(|p| set(p, key, Value::Yes(false))));
    }
}

/// What unticks each of these, to begin again from the beginning.
/// What is no tick by `is_tick`, by its name, is a setting, and stays.
pub(crate) fn afresh(doc: &Document, all: &[Thing], is_tick: &dyn Fn(&str) -> bool) -> Vec<Op> {
    let mut out = Vec::new();
    for t in all {
        let Some(k) = doc.kind(t.kind) else { continue };
        let ticked = k.ticked_by(is_tick).filter(|f| t.has(*f));
        out.extend(ticked.map(|f| set(t, f, Value::Yes(false))));
        if let Some((lap, _)) = k.times().filter(|(lap, _)| number(t, *lap) > 0) {
            out.push(set(t, lap, Value::Number(0)));
        }
    }
    out
}

/// One value for a field that was set to several by devices that did not know of
/// each other: words are shown both, and the next change makes them one; a tick
/// is set if any set it; of how often something was done, the most counts; of
/// anything else, the last.
pub fn apart(k: &Kind, f: &Field, all: &[Value]) -> Option<Value> {
    let last = all.last()?;
    Some(match f.ty {
        Type::Text if f.name != order::FIELD && k.name != "look" && f.choices.is_empty() => {
            let mut words: Vec<&str> = Vec::new();
            for v in all {
                match v {
                    Value::Text(t) if words.last() != Some(&t.as_str()) => words.push(t),
                    _ => {}
                }
            }
            Value::Text(words.join(" / "))
        }
        Type::Boolean => Value::Yes(all.contains(&Value::Yes(true))),
        Type::Integer if k.times().is_some_and(|(lap, _)| lap == f.key) => {
            let most = all.iter().filter_map(|v| match v {
                Value::Number(n) => Some(*n),
                _ => None,
            });
            Value::Number(most.max()?)
        }
        _ => last.clone(),
    })
}

/// The things as a look and a window have them, from what is written.
pub fn shown(doc: &Document, all: &[Thing]) -> Vec<Thing> {
    Raw::new(doc, all).shown()
}

/// Which time round a thing is on, and about how many there will be, from
/// what is [`shown`]; none where it goes round with nothing.
pub(crate) fn laps(doc: &Document, t: &Thing) -> Option<(i64, Option<i64>)> {
    let r = doc.kind(t.kind)?.round()?;
    t.number(r.same)?;
    Some((t.number(r.lap)?, t.number(r.laps)))
}
