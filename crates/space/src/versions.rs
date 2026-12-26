//! Which versions a file has, told from its history
//! (`profiles.md#mapping-to-a-disk-guidance`, D383).
//!
//! A save of one version of a file in conflict writes the others again
//! beside it, since a plain `set` replaces every value there is
//! (`state.md#fields-are-multi-value-registers`). So the values a field has
//! say too little: two of them may be one version, carried on by two
//! devices, and one may be a version that somebody else deleted meanwhile.
//! Gone through in log order, the history says which is which, and which of
//! them is a copy.
//!
//! What comes of it turns on the entries that set the field and on nothing
//! else, so every device that holds them says the same.

use std::collections::{HashMap, HashSet};

use cardinal_encoding::Value;
use cardinal_identity::dag::Dag;
use cardinal_identity::EntryId;

use crate::entry::{derived_id, NodeId, SpaceEntry, SpaceOpBody};
use crate::files::VersionId;
use crate::state::State;

/// Where something was written, in log order: what the space started with
/// first.
type At = (usize, u32);

/// One version.
#[derive(Clone, Debug)]
pub(crate) struct One {
    /// The op that first wrote it.
    pub id: VersionId,
    /// Its value.
    pub value: Option<Value>,
    /// The version its name is of, if it is a copy: itself, or the copy it
    /// was saved over.
    pub copy: Option<VersionId>,
    /// Where it was last written.
    at: At,
}

/// What the history of one field says.
#[derive(Debug, Default)]
pub(crate) struct Told {
    /// The versions there are now, the main one last and the copies before
    /// it in log order of what they are named for.
    pub now: Vec<One>,
    /// Every version there ever was, in log order.
    pub ever: Vec<(VersionId, Option<Value>)>,
    /// For each entry that set the field, the version each op of it wrote.
    wrote: HashMap<EntryId, Vec<(u32, VersionId)>>,
}

impl Told {
    /// The version that an op wrote, whether it was the first to.
    pub fn version_of(&self, op: &VersionId) -> Option<VersionId> {
        let of = self.wrote.get(&op.entry)?;
        of.iter().find(|(i, _)| *i == op.op).map(|(_, id)| *id)
    }

    /// Whether any of these entries wrote the version.
    pub fn written_by(&self, id: &VersionId, entries: &[EntryId]) -> bool {
        let wrote = |e: &EntryId| {
            let ops = self.wrote.get(e);
            ops.is_some_and(|ops| ops.iter().any(|(_, v)| v == id))
        };
        entries.iter().any(wrote)
    }
}

/// An entry that set the field.
struct Step {
    entry: EntryId,
    /// The versions there are in the state of its causal past and itself.
    after: Vec<One>,
    /// Whether every entry before it that set the field is in its past.
    whole: bool,
}

/// What an entry does to the field: what stands of what it wrote, and
/// whether it replaced what was there.
struct Write {
    values: Vec<(u32, Option<Value>)>,
    plain: bool,
}

fn write_of(id: &EntryId, e: &SpaceEntry, node: &NodeId, key: u64) -> Option<Write> {
    let mut w = Write {
        values: Vec::new(),
        plain: false,
    };
    for (op, i) in e.ops().iter().zip(0u32..) {
        match op.body() {
            SpaceOpBody::Create { fields, .. } if derived_id(id, i as usize) == *node => {
                w.plain = true;
                w.values
                    .extend(fields.get(key).map(|v| (i, Some(v.clone()))));
            }
            SpaceOpBody::Set {
                node: n,
                key: k,
                value,
                beside,
            } if n == node && *k == key => {
                if !*beside {
                    w.plain = true;
                    w.values.clear();
                }
                // (one value written twice is one version)
                w.values.retain(|(_, v)| v != value);
                w.values.push((i, value.clone()));
            }
            _ => {}
        }
    }
    (w.plain || !w.values.is_empty()).then_some(w)
}

struct Telling<'a> {
    dag: &'a Dag<SpaceEntry>,
    steps: Vec<Step>,
    /// What a version was saved over.
    over: HashMap<VersionId, Vec<VersionId>>,
    /// The steps that replaced or deleted a version, and its name's
    /// version there, if it was a copy.
    ended: HashMap<VersionId, Vec<(usize, Option<VersionId>)>>,
    /// The versions the space started with.
    first: HashSet<VersionId>,
    told: Told,
}

/// Goes through what set the field `key` of `node`. `start` is the state
/// the space started from, if it has one.
pub(crate) fn tell(
    dag: &Dag<SpaceEntry>,
    state: &State,
    start: Option<&State>,
    node: &NodeId,
    key: u64,
) -> Told {
    let mut t = Telling {
        dag,
        steps: Vec::new(),
        over: HashMap::new(),
        ended: HashMap::new(),
        first: HashSet::new(),
        told: Told::default(),
    };
    let started = start.and_then(|s| s.node(node));
    let mut start: Vec<One> = Vec::new();
    for (v, i) in started.iter().flat_map(|n| n.values(key)).zip(0u32..) {
        let id = VersionId {
            entry: v.entry,
            op: v.op,
        };
        t.first.insert(id);
        t.wrote(id, id);
        t.told.ever.push((id, v.value.clone()));
        start.push(One {
            id,
            value: v.value.clone(),
            copy: None,
            at: (0, i),
        });
    }
    t.settle(&mut start);
    // The steps so far that no other so far descends from.
    let mut heads: Vec<usize> = Vec::new();
    for id in state.applied() {
        let Some(e) = dag.get(id) else { continue };
        let Some(w) = write_of(id, e, node, key) else {
            continue;
        };
        let past = dag.past(dag.parents(id));
        let known = |k: usize| past.contains(&t.steps[k].entry);
        let from: Vec<usize> = if heads.iter().all(|h| known(*h)) {
            heads.clone()
        } else {
            let mut from: Vec<usize> = Vec::new();
            for k in (0..t.steps.len()).rev() {
                let step = &t.steps[k];
                let behind = |h: &usize| dag.is_ancestor(&step.entry, &t.steps[*h].entry);
                if known(k) && !from.iter().any(behind) {
                    from.push(k);
                    if step.whole {
                        break;
                    }
                }
            }
            from
        };
        heads.retain(|h| !from.contains(h) && !past.contains(&t.steps[*h].entry));
        let before = match from.is_empty() {
            true => start.clone(),
            false => t.merged(&from),
        };
        t.step(*id, w, before);
        heads.push(t.steps.len() - 1);
        t.steps.last_mut().expect("a step").whole = heads.len() == 1;
    }
    t.told.now = match heads.is_empty() {
        true => start,
        false => t.merged(&heads),
    };
    // the main one last (the order is kept between those with no place)
    let mut now = std::mem::take(&mut t.told.now);
    now.sort_by_key(|o| (o.copy.is_none(), o.copy.map(|v| t.place(&v))));
    t.told.now = now;
    t.told
}

impl Telling<'_> {
    fn wrote(&mut self, op: VersionId, version: VersionId) {
        let of = self.told.wrote.entry(op.entry).or_default();
        of.push((op.op, version));
    }

    /// Where a version was first written.
    fn place(&self, v: &VersionId) -> At {
        match self.first.contains(v) {
            true => (0, 0),
            false => {
                let at = self.dag.position(&v.entry);
                (1 + at.unwrap_or(usize::MAX - 1), v.op)
            }
        }
    }

    /// Whether the entry of a step had heard of a version.
    fn knew(&self, step: usize, v: &VersionId) -> bool {
        let entry = &self.steps[step].entry;
        self.first.contains(v) || self.dag.is_ancestor_or_self(&v.entry, entry)
    }

    /// Of versions that are there together, says which is the main one, and
    /// leaves one of those with the same value. Where two were saved over
    /// one copy, the one written first has its name.
    fn settle(&self, all: &mut Vec<One>) {
        let last = |all: &[One], any: bool| {
            let these = all.iter().filter(|o| any || o.copy.is_none());
            these.max_by_key(|o| o.at).map(|o| o.id)
        };
        let main = last(all, false).or_else(|| last(all, true));
        for o in all.iter_mut() {
            o.copy = match Some(o.id) == main {
                true => None,
                false => Some(o.copy.unwrap_or(o.id)),
            };
        }
        all.sort_by_key(|o| (o.copy.is_some(), o.at));
        let mut kept: Vec<One> = Vec::new();
        for o in all.drain(..) {
            if !kept.iter().any(|k| k.value == o.value) {
                kept.push(o);
            }
        }
        kept.sort_by_key(|o| self.place(&o.id));
        let mut names: HashSet<VersionId> = HashSet::new();
        for o in &mut kept {
            if o.copy.is_some_and(|name| !names.insert(name)) {
                o.copy = Some(o.id);
            }
        }
        *all = kept;
    }

    /// The versions there are once these steps are known, none of which
    /// descends from another: what one had heard of and has not kept is
    /// gone, whichever other has it, unless nothing would be left.
    fn merged(&self, steps: &[usize]) -> Vec<One> {
        if let [one] = steps {
            let mut all = self.steps[*one].after.clone();
            self.settle(&mut all);
            return all;
        }
        let mut out: Vec<One> = Vec::new();
        for s in steps {
            for o in &self.steps[*s].after {
                if let Some(there) = out.iter_mut().find(|x| x.id == o.id) {
                    there.at = there.at.max(o.at);
                    let later = |v: &VersionId| self.place(v);
                    let names = [there.copy, o.copy].into_iter().flatten();
                    there.copy = names.max_by_key(later);
                    continue;
                }
                let kept = |x: &usize| self.steps[*x].after.iter().any(|y| y.id == o.id);
                if steps.iter().all(|x| kept(x) || !self.knew(*x, &o.id)) {
                    out.push(o.clone());
                }
            }
        }
        // each of two versions deleted by somebody who meant to keep the
        // other: nobody meant to delete the file
        if out.is_empty() {
            for o in steps.iter().flat_map(|s| &self.steps[*s].after) {
                if !out.iter().any(|x| x.id == o.id) {
                    out.push(o.clone());
                }
            }
        }
        // what was saved over a version that is a copy to somebody else
        // is that copy
        for o in out.iter_mut().filter(|o| o.copy.is_none()) {
            let unaware = steps.iter().filter(|s| !self.knew(**s, &o.id));
            o.copy = unaware.filter_map(|s| self.copy_to(*s, &o.id)).next();
        }
        self.settle(&mut out);
        out
    }

    /// The name, to a step that has not heard of a version, of what that
    /// version was saved over, if all of that was a copy there.
    fn copy_to(&self, step: usize, v: &VersionId) -> Option<VersionId> {
        let mut todo = vec![*v];
        let mut met: HashSet<VersionId> = HashSet::new();
        let mut name = None;
        while let Some(x) = todo.pop() {
            for over in self.over.get(&x).into_iter().flatten() {
                if !met.insert(*over) {
                    continue;
                }
                if self.knew(step, over) {
                    name = Some(self.copy_at(step, over)?).or(name);
                } else {
                    todo.push(*over);
                }
            }
        }
        name
    }

    /// The name of a version that a step had heard of, if it was a copy
    /// there or where it ended before.
    fn copy_at(&self, step: usize, v: &VersionId) -> Option<VersionId> {
        let at = &self.steps[step];
        if let Some(o) = at.after.iter().find(|o| o.id == *v) {
            return o.copy;
        }
        let before = |k: usize| {
            let entry = &self.steps[k].entry;
            self.dag.is_ancestor_or_self(entry, &at.entry)
        };
        let ended = self.ended.get(v).into_iter().flatten();
        ended.filter(|(k, _)| before(*k)).find_map(|(_, c)| *c)
    }

    /// Takes in what an entry wrote over the versions there were before it.
    fn step(&mut self, id: EntryId, w: Write, before: Vec<One>) {
        let place = 1 + self.dag.position(&id).unwrap_or(usize::MAX - 1);
        let is = |v: &Option<Value>| before.iter().find(|o| o.value == *v);
        let (mut gone, mut after): (Vec<One>, Vec<One>) = match w.plain {
            true => {
                let stays = |o: &&One| w.values.iter().any(|(_, v)| *v == o.value);
                let (_, gone): (Vec<&One>, Vec<&One>) = before.iter().partition(stays);
                (gone.into_iter().cloned().collect(), Vec::new())
            }
            false => (Vec::new(), before.clone()),
        };
        let last = w.values.len().saturating_sub(1);
        for (k, (op, value)) in w.values.iter().enumerate() {
            let op = VersionId { entry: id, op: *op };
            let was = is(value).cloned();
            let new = was.is_none();
            let mut o = was.unwrap_or(One {
                id: op,
                value: value.clone(),
                copy: None,
                at: (place, op.op),
            });
            o.at = (place, op.op);
            self.wrote(op, o.id);
            // of one entry's values the last is the main one; what was
            // only written beside is not said to be either
            let main = k == last || !w.plain;
            if new {
                self.told.ever.push((op, value.clone()));
                let mut over: Vec<&One> =
                    gone.iter().filter(|g| g.copy.is_none() == main).collect();
                if over.is_empty() && main {
                    over = gone.iter().collect();
                }
                o.copy = (!main).then(|| over.iter().find_map(|g| g.copy).unwrap_or(op));
                self.over.insert(op, over.iter().map(|g| g.id).collect());
            } else if w.plain {
                o.copy = (!main).then(|| o.copy.unwrap_or(o.id));
            }
            after.retain(|x| x.id != o.id);
            after.push(o);
        }
        let step = self.steps.len();
        for g in gone.drain(..) {
            self.ended.entry(g.id).or_default().push((step, g.copy));
        }
        self.steps.push(Step {
            entry: id,
            after,
            whole: false,
        });
    }
}
