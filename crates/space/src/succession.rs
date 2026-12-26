//! Succession across two spaces (`spaces.md#succession`): the identity
//! logs a cut is judged with, whether a device follows a successor, and
//! how work the successor did not carry is sent again there, when its
//! author says so (D106).
//!
//! What one space's validity needs of a succession (a `succeed` closes what
//! descends from it, one successor stands) is in [`crate::validity`]; the
//! state at a cut and a successor's initial state are in [`Space`]. This
//! module is what lies between two spaces, and holds nothing of its own:
//! a device keeps what it needs to remember beside the spaces.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use cardinal_encoding::{Record, Value};
use cardinal_identity::{EntryId, IdentityLog, IdentityState};

use crate::entry::{derived_id, IdentityId, NodeId, SpaceId, SpaceOpBody, OWNER};
use crate::space::Space;
use crate::state::{node_field, reach_node_id, FieldValue, State, ROOT};
use crate::SpaceOp;

/// `log` as it was at `heads`: its genesis and every entry of its own that
/// is one of them or in their causal past, and of each other identity's
/// log held under its label (a guardian's entries), the entries that are
/// one of its heads among `heads` or in their causal past. Heads it does
/// not hold are passed over.
pub fn pinned_log(log: &IdentityLog, heads: &[EntryId]) -> IdentityLog {
    let dag = log.dag();
    let own: Vec<EntryId> = heads.iter().filter(|h| dag.contains(h)).copied().collect();
    let mut past = dag.ancestors_of(&own);
    past.extend(own.iter().copied());
    let genesis = log.get(&log.id()).expect("a log holds its genesis").clone();
    let mut pinned = IdentityLog::from_genesis(genesis).expect("a held genesis is checked");
    for x in dag.log_order() {
        if *x != log.id() && past.contains(x) {
            let _ = pinned.insert(dag.get(x).expect("held").clone());
        }
    }
    for other in log.attached() {
        let odag = other.dag();
        let theirs: Vec<EntryId> = heads.iter().filter(|h| odag.contains(h)).copied().collect();
        let mut past = odag.ancestors_of(&theirs);
        past.extend(theirs.iter().copied());
        for x in odag.log_order() {
            if past.contains(x) {
                let _ = pinned.attach(odag.get(x).expect("held").clone());
            }
        }
    }
    pinned
}

/// The identities that wrote an entry of `cut` or of its causal past, in
/// `space`, sorted.
pub fn authors_at(space: &Space, cut: &[EntryId]) -> Vec<IdentityId> {
    let dag = space.dag();
    let mut past = dag.ancestors_of(cut);
    past.extend(cut.iter().copied());
    let mut who: Vec<IdentityId> = past
        .iter()
        .filter_map(|x| dag.get(x).map(|e| e.author()))
        .collect();
    who.sort();
    who.dedup();
    who
}

/// What a successor's genesis pins (`start` field 8): for each author of
/// an entry of the cut or its causal past whose log `log_of` gives, the
/// heads of everything held under that identity's label.
pub fn judged_with<'a>(
    space: &Space,
    cut: &[EntryId],
    log_of: impl Fn(&IdentityId) -> Option<&'a IdentityLog>,
) -> Vec<(IdentityId, Vec<EntryId>)> {
    let mut out = Vec::new();
    for who in authors_at(space, cut) {
        if let Some(log) = log_of(&who) {
            let mut heads = log.all_heads();
            heads.sort();
            out.push((who, heads));
        }
    }
    out
}

/// The identity logs a cut is judged with, evaluated together, as
/// `judged_with` pins them. `None` while a pinned log is not held here, or
/// is held without a head it pins: the state at the cut cannot be worked
/// out yet.
pub fn pinned_states<'a>(
    judged_with: &[(IdentityId, Vec<EntryId>)],
    log_of: impl Fn(&IdentityId) -> Option<&'a IdentityLog>,
) -> Option<Vec<Arc<IdentityState>>> {
    let mut logs = Vec::new();
    for (who, heads) in judged_with {
        let log = log_of(who)?;
        let held = |h: &EntryId| log.dag().contains(h) || log.has_attached(h);
        if !heads.iter().all(held) {
            return None;
        }
        logs.push(pinned_log(log, heads));
    }
    let refs: Vec<&IdentityLog> = logs.iter().collect();
    let states = cardinal_identity::log::evaluate_together(&refs);
    Some(states.into_iter().map(Arc::new).collect())
}

/// The members a space's genesis names, each with the highest role it
/// gives them, sorted: whom a successor names (`spaces.md#following`,
/// condition 4), read from the genesis alone.
pub fn genesis_members(space: &Space) -> Vec<(IdentityId, u64)> {
    let Some(g) = space.entry(&space.id()) else {
        return Vec::new();
    };
    let mut out: HashMap<IdentityId, u64> = HashMap::new();
    for op in g.ops() {
        if let SpaceOpBody::AddMember { identity, role, .. } = op.body() {
            let r = out.entry(*identity).or_insert(*role);
            *r = (*r).max(*role);
        }
    }
    let mut v: Vec<(IdentityId, u64)> = out.into_iter().collect();
    v.sort();
    v
}

/// What a member's device makes of a successor that stands
/// (`spaces.md#following`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Conditions 1, 2 and 4 hold. It follows once its initial state is
    /// the state at the cut, as the device works it out (condition 3).
    Follow,
    /// The genesis does not name this member: it has been removed.
    LeftOut,
    /// Another owner, or none: the owner handing the space on, shown as an
    /// offer and not followed.
    HandedOn,
    /// Written by an owner this device knows to be frozen: shown as a
    /// space handed on.
    FrozenOwner,
    /// It does not name the old space, its cut is not behind any `succeed`
    /// that names it, or it has another owner than its `succeed` says: the
    /// device tells its person, and neither follows nor offers it.
    NotWhatItSays(&'static str),
    /// The old space has no owner: it never ends (D106), so no successor
    /// of it stands, and nothing is followed.
    NoOwner,
}

/// Judges `new`, the successor that stands, against `old`, the space it
/// succeeds, for the member `me`: every condition of following but the
/// third, which needs the initial state worked out and compared
/// (`spaces.md#following`). `frozen` says whether this device knows the
/// old owner to be frozen.
pub fn verdict(old: &Space, new: &Space, me: &IdentityId, frozen: bool) -> Verdict {
    verdict_as(old, new, me, frozen, is_move(old, new))
}

/// Whether `new` is a suite move of `old` (D190,
/// `spaces.md#moving-to-a-stronger-suite`): its genesis was written by
/// `old`'s owner and names a suite this software has whose document lists
/// `old`'s suite as replaced. Never, while this software has suite 1 alone.
pub fn is_move(old: &Space, new: &Space) -> bool {
    let (Some(owner), Some(q1), Some(q2)) = (old.owner(), old.suite(), new.suite()) else {
        return false;
    };
    new.creator() == owner
        && cardinal_identity::suites::reads_space_suite(&q2)
        && cardinal_identity::suites::space_suite_replaces(&q2, &q1)
}

/// [`verdict`], told whether `new` is a suite move: a move needs no
/// `succeed`, and condition 2 does not apply to it (M1).
pub fn verdict_as(
    old: &Space,
    new: &Space,
    me: &IdentityId,
    frozen: bool,
    is_move: bool,
) -> Verdict {
    let Some(owner) = old.owner() else {
        return Verdict::NoOwner;
    };
    let Some(from) = new.succession() else {
        return Verdict::NotWhatItSays("it does not say it succeeds the space");
    };
    if from.succeeds != Some(old.id()) {
        return Verdict::NotWhatItSays("it succeeds another space");
    }
    // Condition 2: the cut is in the causal past of *some* valid `succeed`
    // that names it (D190: "each" let one more `succeed` with old parents
    // veto a succession); a suite move needs none.
    let dag = old.dag();
    let naming = old.succeeds_naming(&new.id());
    if !is_move {
        if naming.is_empty() {
            return Verdict::NotWhatItSays("nothing valid names it");
        }
        let behind = |s: &EntryId| from.cut.iter().all(|c| dag.is_ancestor(c, s));
        if !naming.iter().any(behind) {
            return Verdict::NotWhatItSays("its cut is not behind the end of the space");
        }
    }
    let members = genesis_members(new);
    let new_owner = members.iter().find(|(_, r)| *r == OWNER).map(|(w, _)| *w);
    // Its owner is the one some valid `succeed` that names it says: the new
    // owner of field 5, or the old owner where there is no field 5 (D334).
    // A move needs no `succeed`, and has none to match.
    let says = |s: &EntryId| says_owner(old, s, &new.id(), new_owner);
    if new_owner.is_some_and(|o| o != new.creator()) {
        return Verdict::NotWhatItSays("it names an owner who did not write it");
    }
    if !is_move && !naming.iter().any(says) {
        return Verdict::NotWhatItSays("its owner is not who the end of the space says");
    }
    let names_owner = new_owner == Some(owner);
    if new.creator() != owner || !names_owner {
        return Verdict::HandedOn;
    }
    if frozen {
        return Verdict::FrozenOwner;
    }
    if !members.iter().any(|(w, _)| w == me) {
        return Verdict::LeftOut;
    }
    Verdict::Follow
}

/// Whether the `succeed` `s` of `old` says that the successor `new`, which
/// it names, has the owner `owner`: the new owner of field 5, none where it
/// is empty, or `old`'s own where the space is not handed on (D334).
fn says_owner(old: &Space, s: &EntryId, new: &SpaceId, owner: Option<IdentityId>) -> bool {
    let Some(e) = old.entry(s) else { return false };
    e.ops().iter().any(|o| match o.body() {
        SpaceOpBody::Succeed {
            successor,
            new_owner,
            ..
        } => successor == new && new_owner.unwrap_or(old.owner()) == owner,
        _ => false,
    })
}

/// The entries whose values or positions a state carried from an earlier
/// space: what everything in a space with that initial state descends
/// from.
pub fn carried_entries(state: &State) -> HashSet<EntryId> {
    let mut out = HashSet::new();
    for n in state.nodes() {
        if !state.is_carried(&n.id) {
            continue;
        }
        out.insert(n.position_writer);
        for vs in n.fields.values() {
            out.extend(vs.iter().map(|v| v.entry));
        }
    }
    for (_, fields) in state.reach_nodes() {
        for vs in fields.values() {
            out.extend(vs.iter().map(|v| v.entry));
        }
    }
    out
}

/// The ops that send again, into `into`, the work of `entry`, written in
/// `from`, which `into` did not carry
/// (`spaces.md#what-the-successor-does-not-carry`, D106): a new entry
/// written now, like any other its author writes there. `None` where
/// nothing of it can be taken there.
///
/// - Control ops, a `set` of the author's own reach node and a
///   `checkpoint` are left out.
/// - A `delete` or `restore` of somebody else's author-owned node, by which
///   an owner took it down or put it back, only where its author owns
///   `into` too (D335).
/// - A node `into` has is named as it is; one made earlier in the same
///   entry by its index in the new entry. A `create` whose parent `into`
///   does not have goes under the nearest node above it that `into` has,
///   or the root; a field naming a node `into` does not have is left out;
///   and an op on such a node is left out.
/// - What was deleted in `from` since is not brought back, and a field the
///   author set again since goes as they last set it: the entry that did
///   either has nothing of its own to send.
pub fn send_again(from: &Space, entry: &EntryId, into: &Space) -> Option<Vec<SpaceOp>> {
    match again(from, from.state(), entry, into) {
        Again::Ops(ops) => Some(ops),
        Again::Nothing | Again::Cannot => None,
    }
}

/// What can be sent again of an entry ([`again`]).
#[derive(Clone, Debug, PartialEq)]
pub enum Again {
    /// These ops, in a new entry.
    Ops(Vec<SpaceOp>),
    /// Nothing, and nothing is missing: what it did was undone since, or
    /// goes with the entry that made what it changed.
    Nothing,
    /// Nothing, though something is missing: it changed what the other
    /// space does not have, and which is not its author's to make there.
    Cannot,
}

/// [`send_again`], by `source`, the state of `from` to go by: its own, or,
/// for a successor whose genesis does not count, the state as it stood.
pub fn again(from: &Space, source: &State, entry: &EntryId, into: &Space) -> Again {
    let Some(e) = from.entry(entry) else {
        return Again::Nothing;
    };
    let target = into.state();
    let mut cannot = false;
    let profile = into.profile();
    // places of creates of this entry that are kept, by their old place
    let mut made_here: HashMap<NodeId, u32> = HashMap::new();
    let mut ops: Vec<SpaceOp> = Vec::new();
    let name = |n: &NodeId, made_here: &HashMap<NodeId, u32>| -> Option<Value> {
        if *n == ROOT {
            return Some(Value::from(ROOT));
        }
        if let Some(i) = made_here.get(n) {
            return Some(Value::from(*i as u64));
        }
        target.node(n).map(|_| Value::from(*n))
    };
    // the nearest node above `n` in `from` that `into` has, or the root
    let nearest = |n: &NodeId, made_here: &HashMap<NodeId, u32>| -> Value {
        let mut cur = *n;
        for _ in 0..=source.len() {
            if let Some(v) = name(&cur, made_here) {
                return v;
            }
            match source.node(&cur) {
                Some(x) if x.parent != ROOT => cur = x.parent,
                _ => break,
            }
        }
        Value::from(ROOT)
    };
    let own_reach = reach_node_id(&e.author());
    // what an owner took down in `from`, who does not own `into`: with an op
    // on it the entry would not be accepted there
    let not_theirs = |n: &NodeId| {
        let owned = target.owner_of(n).is_some_and(|who| who != e.author());
        owned && into.owner() != Some(e.author())
    };
    // what the author made in `from` goes as it is now, by the entry that
    // made it; and nothing is to be done to what is gone there by now
    let theirs = |n: &NodeId| {
        source.node(n).is_some_and(|x| x.creator == e.author()) || !source.is_visible(n)
    };
    for (i, op) in e.ops().iter().enumerate() {
        let record = op.record().clone();
        let number = record.get(0).and_then(|v| v.as_uint()).unwrap_or(0);
        if number < 32 || number == 37 {
            continue;
        }
        let at = ops.len() as u32;
        match op.body() {
            SpaceOpBody::Create {
                kind,
                parent,
                fields,
                ..
            } => {
                let was = source.node(&derived_id(entry, i));
                if was.is_some_and(|n| !source.is_visible(&n.id)) {
                    continue;
                }
                let parent =
                    name(parent, &made_here).unwrap_or_else(|| nearest(parent, &made_here));
                let mut fields = fields.clone();
                for (k, all) in was.iter().flat_map(|n| &n.fields) {
                    // (a file in conflict keeps its other versions, D383: the
                    // last this author wrote is what they saved)
                    let by = |v: &&FieldValue| from.entry(&v.entry).map(|x| x.author());
                    let theirs = all.iter().filter(|v| by(v) == Some(e.author()));
                    let last = theirs.max_by_key(|v| (from.dag().position(&v.entry), v.op));
                    if let Some(v) = last.filter(|v| v.entry != *entry) {
                        fields = match &v.value {
                            Some(v) => fields.with(*k, v.clone()),
                            None => without(fields, *k),
                        };
                    }
                }
                if let Some(f) = node_field(profile, *kind) {
                    if let Some(id) = fields.get(f).and_then(node_of) {
                        match name(&id, &made_here) {
                            Some(v) if v.as_bytes().is_some() => fields = fields.with(f, v),
                            _ => fields = without(fields, f),
                        }
                    }
                }
                made_here.insert(derived_id(entry, i), at);
                // field 5, the ids a node had, is retired: never written
                ops.push(SpaceOp::from_record(without(
                    record.with(2, parent).with(4, fields),
                    5,
                )));
            }
            SpaceOpBody::Set {
                node, key, value, ..
            } => {
                // a reach node: each member sets its own
                if *node == own_reach {
                    continue;
                }
                let Some(now) = name(node, &made_here) else {
                    cannot |= !theirs(node);
                    continue;
                };
                let mut value = value.clone();
                let kind = node_of(&now)
                    .and_then(|n| target.node(&n))
                    .or_else(|| source.node(node))
                    .map(|n| n.kind);
                if kind.and_then(|k| node_field(profile, k)) == Some(*key) {
                    if let Some(id) = value.as_ref().and_then(node_of) {
                        value = name(&id, &made_here).filter(|v| v.as_bytes().is_some());
                    }
                }
                // Written now: plain, and beside only what this entry set
                // itself, as a save sets the versions that stay before the
                // new one (D383).
                let of = |op: &SpaceOp| {
                    let r = op.record();
                    (r.get(1).cloned(), r.get(2).cloned())
                };
                let same = |op: &SpaceOp| {
                    matches!(op.body(), SpaceOpBody::Set { .. })
                        && of(op) == (Some(now.clone()), record.get(2).cloned())
                };
                let beside_its_own = ops.iter().any(same);
                let mut r = record.with(1, now);
                if !beside_its_own {
                    r = without(r, 4);
                }
                r = match value {
                    Some(v) => r.with(3, v),
                    None => without(r, 3),
                };
                ops.push(SpaceOp::from_record(r));
            }
            SpaceOpBody::Delete { node, .. } => {
                cannot |= name(node, &made_here).is_none() && !theirs(node);
                let Some(now) = name(node, &made_here).filter(|_| !not_theirs(node)) else {
                    continue;
                };
                ops.push(SpaceOp::from_record(without(record.with(1, now), 2)));
            }
            SpaceOpBody::Move { node, parent, .. } => {
                let Some(now) = name(node, &made_here) else {
                    cannot |= source.is_visible(node);
                    continue;
                };
                let parent =
                    name(parent, &made_here).unwrap_or_else(|| nearest(parent, &made_here));
                ops.push(SpaceOp::from_record(record.with(1, now).with(2, parent)));
            }
            SpaceOpBody::Restore { node } => {
                let Some(now) = name(node, &made_here).filter(|_| !not_theirs(node)) else {
                    continue;
                };
                ops.push(SpaceOp::from_record(record.with(1, now)));
            }
            // an application op nothing here reads: as it was
            _ => ops.push(SpaceOp::from_record(record)),
        }
    }
    match (ops.is_empty(), cannot) {
        (false, _) => Again::Ops(ops),
        (true, true) => Again::Cannot,
        (true, false) => Again::Nothing,
    }
}

/// The node a value names, if it is a node id.
fn node_of(v: &Value) -> Option<NodeId> {
    v.as_bytes().and_then(|b| NodeId::try_from(b).ok())
}

/// `r` without the field `key`.
fn without(r: Record, key: u64) -> Record {
    let mut out = Record::new();
    for (k, v) in r.iter() {
        if *k != key {
            out = out.with(*k, v.clone());
        }
    }
    out
}

/// Whether an entry holds any work to send again: an application op that
/// is not a `checkpoint` nor a `set` of its author's own reach node. An
/// entry of control ops alone, such as a `succeed`, holds none.
pub fn has_work(e: &crate::entry::SpaceEntry) -> bool {
    let own_reach = reach_node_id(&e.author());
    e.ops().iter().any(|op| {
        let n = op.record().get(0).and_then(|v| v.as_uint()).unwrap_or(0);
        let reach = matches!(op.body(), SpaceOpBody::Set { node, .. } if *node == own_reach);
        n >= 32 && n != 37 && !reach
    })
}

/// Who a successor leaves out, and whose role it changes, from what to
/// what.
pub type Changes = (Vec<IdentityId>, Vec<(IdentityId, u64, u64)>);

/// What a successor changed of who is in the space it succeeds: who it
/// leaves out, of those who had not left, and whose role it gives as
/// another, with the role before and after, each sorted.
pub fn changes(old: &Space, new: &Space) -> Changes {
    let named = genesis_members(new);
    let mut out = Vec::new();
    let mut roles = Vec::new();
    for who in old.present() {
        let before = old.role_of(&who).unwrap_or(0);
        match named.iter().find(|(w, _)| *w == who) {
            None => out.push(who),
            Some((_, after)) if *after != before => roles.push((who, before, *after)),
            Some(_) => {}
        }
    }
    (out, roles)
}
