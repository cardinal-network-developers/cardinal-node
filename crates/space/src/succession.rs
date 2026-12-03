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

use crate::entry::{derived_id, IdentityId, NodeId, SpaceOpBody, OWNER};
use crate::space::Space;
use crate::state::{node_field, reach_node_id, State, ROOT};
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
    /// It does not name the old space, or its cut is not behind every
    /// `succeed` that names it: the device tells its person, and follows
    /// nothing.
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
    let Some(owner) = old.owner() else {
        return Verdict::NoOwner;
    };
    let Some(from) = new.succession() else {
        return Verdict::NotWhatItSays("it does not say it succeeds the space");
    };
    if from.succeeds != Some(old.id()) {
        return Verdict::NotWhatItSays("it succeeds another space");
    }
    let dag = old.dag();
    let naming = old.succeeds_naming(&new.id());
    if naming.is_empty() {
        return Verdict::NotWhatItSays("nothing valid names it");
    }
    for s in &naming {
        if from.cut.iter().any(|c| !dag.is_ancestor(c, s)) {
            return Verdict::NotWhatItSays("its cut is not behind the end of the space");
        }
    }
    let members = genesis_members(new);
    let names_owner = members.iter().any(|(w, r)| *w == owner && *r == OWNER);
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
/// - A node `into` has is named as it is; one made earlier in the same
///   entry by its index in the new entry. A `create` whose parent `into`
///   does not have goes under the nearest node above it that `into` has,
///   or the root; a field naming a node `into` does not have is left out;
///   and an op on such a node is left out.
pub fn send_again(from: &Space, entry: &EntryId, into: &Space) -> Option<Vec<SpaceOp>> {
    let e = from.entry(entry)?;
    let target = into.state();
    let source = from.state();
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
                let parent =
                    name(parent, &made_here).unwrap_or_else(|| nearest(parent, &made_here));
                let mut fields = fields.clone();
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
                // written now: plain, never beside
                let mut r = without(record.with(1, now), 4);
                r = match value {
                    Some(v) => r.with(3, v),
                    None => without(r, 3),
                };
                ops.push(SpaceOp::from_record(r));
            }
            SpaceOpBody::Delete { node, .. } => {
                let Some(now) = name(node, &made_here) else {
                    continue;
                };
                ops.push(SpaceOp::from_record(without(record.with(1, now), 2)));
            }
            SpaceOpBody::Move { node, parent, .. } => {
                let Some(now) = name(node, &made_here) else {
                    continue;
                };
                let parent =
                    name(parent, &made_here).unwrap_or_else(|| nearest(parent, &made_here));
                ops.push(SpaceOp::from_record(record.with(1, now).with(2, parent)));
            }
            SpaceOpBody::Restore { node } => {
                let Some(now) = name(node, &made_here) else {
                    continue;
                };
                ops.push(SpaceOp::from_record(record.with(1, now)));
            }
            // an application op nothing here reads: as it was
            _ => ops.push(SpaceOp::from_record(record)),
        }
    }
    (!ops.is_empty()).then_some(ops)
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
