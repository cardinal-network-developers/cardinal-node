//! How the person has the lists of an application's space stand for
//! themselves (D385, `basics/looks.md`, "Sorted for oneself"): two settings of
//! their journal for each space, which none but their own window hears of.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};

use cardinal_encoding::Value;
use cardinal_space::journal::{
    create_setting, settings_latest, settings_starting, Written, OWN_ORDER, SORT,
};
use cardinal_space::{NodeId, SpaceId, SpaceOp, State};
use look::Own;

use crate::core::Core;

/// What the journal has for one space, each `None` where it is not written.
#[derive(Default)]
pub struct Stand {
    pub sort: Option<u64>,
    pub order: Option<Own>,
}

fn name(what: &str, space: &SpaceId) -> String {
    format!("{what}{}", hex::encode(space))
}

/// The settings whose name starts with `prefix`, each with the value written
/// last, of every journal read.
fn latest(core: &Core, prefix: &str) -> BTreeMap<String, (Written, Value)> {
    let mut out: BTreeMap<String, (Written, Value)> = BTreeMap::new();
    let journals = core.journal_holders().into_iter();
    for sp in journals.filter_map(|h| h.space.as_ref()) {
        for (name, new) in settings_latest(sp, prefix) {
            if out.get(&name).is_none_or(|was| was.0 < new.0) {
                out.insert(name, new);
            }
        }
    }
    out
}

/// How the lists of `space` stand; one that has neither setting has those of
/// the nearest it came in place of.
pub fn read(core: &Core, space: &SpaceId, before: &[SpaceId]) -> Stand {
    let last = |name: String| latest(core, &name).remove(&name);
    let all = [space].into_iter().chain(before);
    let mut all = all.map(|s| (last(name(SORT, s)), last(name(OWN_ORDER, s))));
    let (sort, order) = all
        .find(|(sort, order)| sort.is_some() || order.is_some())
        .unwrap_or_default();
    Stand {
        sort: sort.and_then(|(_, v)| v.as_uint()),
        order: order.and_then(|(_, v)| Own::read(v.as_record()?)),
    }
}

/// The ops that have them stand as `new` says, and as before where it says
/// nothing: written on the nodes that are read, those of a space before it
/// becoming this one's.
pub fn ops(st: &State, space: &SpaceId, before: &[SpaceId], new: Stand) -> Vec<SpaceOp> {
    let held = |what: &str, s: &SpaceId| -> Vec<NodeId> {
        let all = settings_starting(st, &name(what, s)).into_iter();
        all.map(|(id, ..)| id).collect()
    };
    let both = |s: &SpaceId| [SORT, OWN_ORDER].map(|what| held(what, s));
    let is = |both: &[Vec<NodeId>; 2]| both.iter().any(|n| !n.is_empty());
    let mut now = both(space);
    let mut out = Vec::new();
    if !is(&now) {
        now = before.iter().map(both).find(is).unwrap_or_default();
        for (what, nodes) in [SORT, OWN_ORDER].iter().zip(&now) {
            let named = nodes.iter();
            out.extend(named.map(|n| SpaceOp::set(*n, 1, Some(name(what, space).into()))));
        }
    }
    let [sort, order] = now;
    let mut put = |what, nodes: Vec<NodeId>, v: Value| {
        match nodes.split_last() {
            // of two made apart, one stays
            Some((n, more)) => {
                out.push(SpaceOp::set(*n, 2, Some(v)));
                out.extend(more.iter().copied().map(SpaceOp::delete));
            }
            None => out.push(create_setting(&name(what, space), v)),
        }
    };
    if let Some(n) = new.sort.filter(|n| *n > 0 || !sort.is_empty()) {
        put(SORT, sort, n.into());
    }
    match new.order {
        Some(o) if o.is_empty() => out.extend(order.into_iter().map(SpaceOp::delete)),
        Some(o) => put(OWN_ORDER, order, Value::Record(o.write())),
        None => {}
    }
    out
}

/// For each space with such a setting, a number that is another when one of
/// them is.
pub fn marks(core: &Core) -> HashMap<SpaceId, u64> {
    let mut out: HashMap<SpaceId, DefaultHasher> = HashMap::new();
    for what in [SORT, OWN_ORDER] {
        for (name, (_, value)) in latest(core, what) {
            let id = hex::decode(&name[what.len()..]).ok();
            if let Some(space) = id.and_then(|b| SpaceId::try_from(b).ok()) {
                (what, value.encode()).hash(out.entry(space).or_default());
            }
        }
    }
    out.into_iter().map(|(s, h)| (s, h.finish())).collect()
}
