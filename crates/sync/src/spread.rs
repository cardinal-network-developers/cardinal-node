//! Spreading `want`s across peers (`sync.md#fetching-objects`).
//!
//! A device reconciling one set with several peers asks each for part of
//! what it lacks. Each reconciliation tells the [`Spread`] which of the
//! ids it learned the peer holds; each peer's fetcher takes a batch no
//! other peer is being asked for, and settles it when the answer comes.
//! What one peer did not give goes back for another holder to take.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;

use crate::{Id, Label};

struct Wanted<P> {
    /// Peers known to hold the id.
    holders: HashSet<P>,
    /// The peer being asked for it, if any.
    asked: Option<P>,
}

/// One set's wanted ids.
struct Set<P> {
    ids: HashMap<Id, Wanted<P>>,
    /// For each peer, the ids it holds that nobody is being asked for, so
    /// that taking a batch does not look through every id: in the order
    /// they are taken, by rank.
    free: HashMap<P, BTreeSet<(u64, Id)>>,
    /// The order ids are taken in: see [`Spread::in_own_order`].
    order: Option<[u8; 32]>,
}

/// Where `id` comes in the order: ascending, or by a hash keyed with the
/// device's own key.
fn rank(order: &Option<[u8; 32]>, id: &Id) -> u64 {
    match order {
        None => u64::from_be_bytes(id[..8].try_into().unwrap()),
        Some(k) => u64::from_le_bytes(
            blake3::keyed_hash(k, id).as_bytes()[..8]
                .try_into()
                .unwrap(),
        ),
    }
}

impl<P: Copy + Eq + Hash> Set<P> {
    /// `id`, no longer asked of anyone, goes back to each holder.
    fn release(&mut self, id: &Id) {
        if let Some(w) = self.ids.get(id) {
            let r = rank(&self.order, id);
            for h in &w.holders {
                self.free.entry(*h).or_default().insert((r, *id));
            }
        }
    }
}

/// Ids this device lacks, by set: who holds each and who is being asked.
pub struct Spread<P> {
    sets: HashMap<Label, Set<P>>,
    /// Reconciliations under way, by set and peer: two with one peer at
    /// once (each side opened one) share what they learn.
    active: HashMap<(Label, P), usize>,
    order: Option<[u8; 32]>,
}

impl<P> Default for Spread<P> {
    fn default() -> Self {
        Spread {
            sets: HashMap::new(),
            active: HashMap::new(),
            order: None,
        }
    }
}

impl<P: Copy + Eq + Hash> Spread<P> {
    /// Nothing wanted.
    pub fn new() -> Spread<P> {
        Spread::default()
    }

    /// Ids taken in an order of this device's own, keyed with `key`, not
    /// ascending: devices that lack the same ids, and fetch them from the
    /// same holder, ask it for different ones first, and can pass them on
    /// to each other.
    pub fn in_own_order(mut self, key: [u8; 32]) -> Spread<P> {
        self.order = Some(key);
        self
    }

    /// A reconciliation of `label` with `peer` begins; it ends with
    /// [`leave`](Spread::leave).
    pub fn join(&mut self, label: Label, peer: P) {
        *self.active.entry((label, peer)).or_default() += 1;
    }

    /// `peer` holds `ids` of `label`, which this device lacks.
    pub fn learn(&mut self, label: Label, peer: P, ids: impl IntoIterator<Item = Id>) {
        let order = self.order;
        let set = self.sets.entry(label).or_insert_with(|| Set {
            ids: HashMap::new(),
            free: HashMap::new(),
            order,
        });
        for id in ids {
            let w = set.ids.entry(id).or_insert_with(|| Wanted {
                holders: HashSet::new(),
                asked: None,
            });
            w.holders.insert(peer);
            if w.asked.is_none() {
                set.free
                    .entry(peer)
                    .or_default()
                    .insert((rank(&order, &id), id));
            }
        }
    }

    /// Up to `max` ids of `label` that `peer` holds and nobody is being
    /// asked for, now asked of `peer`: ascending, or in this device's own
    /// order. The batch itself is ascending.
    pub fn take(&mut self, label: &Label, peer: P, max: usize) -> Vec<Id> {
        let Some(set) = self.sets.get_mut(label) else {
            return Vec::new();
        };
        let Some(free) = set.free.get_mut(&peer) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while out.len() < max {
            let Some((_, id)) = free.pop_first() else {
                break;
            };
            out.push(id);
        }
        out.sort_unstable();
        for id in &out {
            if let Some(w) = set.ids.get_mut(id) {
                w.asked = Some(peer);
                let r = rank(&set.order, id);
                for h in &w.holders {
                    if let Some(f) = set.free.get_mut(h) {
                        f.remove(&(r, *id));
                    }
                }
            }
        }
        out
    }

    /// The answer to `peer` for `ids` has come: those `held` now are done
    /// with; the rest `peer` turned out not to give, and go back for
    /// another holder.
    pub fn settle(&mut self, label: &Label, peer: P, ids: &[Id], held: impl Fn(&Id) -> bool) {
        let Some(set) = self.sets.get_mut(label) else {
            return;
        };
        for id in ids {
            if held(id) {
                if let Some(w) = set.ids.remove(id) {
                    let r = rank(&set.order, id);
                    for h in &w.holders {
                        if let Some(f) = set.free.get_mut(h) {
                            f.remove(&(r, *id));
                        }
                    }
                }
            } else if let Some(w) = set.ids.get_mut(id) {
                if w.asked != Some(peer) {
                    continue;
                }
                w.asked = None;
                w.holders.remove(&peer);
                if w.holders.is_empty() {
                    set.ids.remove(id);
                } else {
                    set.release(id);
                }
            }
        }
        if set.ids.is_empty() {
            self.sets.remove(label);
        }
    }

    /// A reconciliation of `label` with `peer` is over. Once none is left
    /// with that peer, what it was asked for goes back to other holders,
    /// and what nobody else holds is forgotten, for the next reconciliation
    /// to find.
    pub fn leave(&mut self, label: &Label, peer: P) {
        if let Some(n) = self.active.get_mut(&(*label, peer)) {
            *n -= 1;
            if *n > 0 {
                return;
            }
            self.active.remove(&(*label, peer));
        }
        let Some(set) = self.sets.get_mut(label) else {
            return;
        };
        set.free.remove(&peer);
        let mut freed = Vec::new();
        set.ids.retain(|id, w| {
            w.holders.remove(&peer);
            if w.asked == Some(peer) {
                w.asked = None;
                freed.push(*id);
            }
            !w.holders.is_empty()
        });
        for id in freed {
            set.release(&id);
        }
        if set.ids.is_empty() {
            self.sets.remove(label);
        }
    }

    /// How many ids of `label` are wanted.
    pub fn len(&self, label: &Label) -> usize {
        self.sets.get(label).map_or(0, |s| s.ids.len())
    }

    /// A reconciliation with `peer` stops before the answers for `ids` came:
    /// they are asked of nobody now, and any holder may be asked, `peer` too,
    /// by another reconciliation with it.
    pub fn give_back(&mut self, label: &Label, peer: P, ids: &[Id]) {
        let Some(set) = self.sets.get_mut(label) else {
            return;
        };
        for id in ids {
            if let Some(w) = set.ids.get_mut(id).filter(|w| w.asked == Some(peer)) {
                w.asked = None;
                set.release(id);
            }
        }
    }

    /// Whether an id of `label` that `peer` holds is still being fetched,
    /// from another peer, or from `peer` by another reconciliation with it.
    /// One that has nothing of its own under way has not finished until this
    /// is false: what it learned is not here yet, and may be its to ask for.
    pub fn being_fetched(&self, label: &Label, peer: P) -> bool {
        self.sets.get(label).is_some_and(|set| {
            set.ids
                .values()
                .any(|w| w.asked.is_some() && w.holders.contains(&peer))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> Id {
        [n; 32]
    }

    #[test]
    fn two_peers_share_the_work() {
        let mut s = Spread::new();
        let l = [0; 32];
        s.learn(l, 'a', (0..10).map(id));
        s.learn(l, 'b', (0..10).map(id));
        let a = s.take(&l, 'a', 4);
        let b = s.take(&l, 'b', 4);
        assert_eq!(a.len(), 4);
        assert_eq!(b.len(), 4);
        assert!(a.iter().all(|i| !b.contains(i)));
        assert!(s.being_fetched(&l, 'a'));
        // Alpha gives all but one; that one goes to beta.
        let missing = a[0];
        s.settle(&l, 'a', &a, |i| *i != missing);
        let a2 = s.take(&l, 'a', 10);
        assert!(!a2.contains(&missing));
        let b2 = s.take(&l, 'b', 10);
        assert!(b2.contains(&missing));
        assert_eq!(a2.len() + b2.len() + b.len(), 10 - 3);
    }

    #[test]
    fn leaving_frees_what_was_asked() {
        let mut s = Spread::new();
        let l = [0; 32];
        s.learn(l, 'a', (0..4).map(id));
        s.learn(l, 'b', (2..6).map(id));
        let a = s.take(&l, 'a', 10);
        assert_eq!(a, (0..4).map(id).collect::<Vec<_>>());
        assert!(s.take(&l, 'b', 10).len() == 2);
        s.leave(&l, 'a');
        // 0 and 1 only alpha held: forgotten. 2 and 3 go to beta.
        assert_eq!(s.take(&l, 'b', 10), vec![id(2), id(3)]);
        s.leave(&l, 'b');
        assert_eq!(s.len(&l), 0);
    }

    #[test]
    fn each_device_in_its_own_order() {
        let l = [0; 32];
        let ids: Vec<Id> = (0..200u8).map(id).collect();
        let first = |key: Option<[u8; 32]>| {
            let mut s = match key {
                Some(k) => Spread::new().in_own_order(k),
                None => Spread::new(),
            };
            s.learn(l, 'a', ids.iter().copied());
            let b = s.take(&l, 'a', 20);
            assert!(b.windows(2).all(|w| w[0] < w[1]), "a batch ascends");
            b
        };
        assert_eq!(first(None), ids[..20].to_vec());
        let (x, y) = (first(Some([1; 32])), first(Some([2; 32])));
        assert_ne!(x, y);
        assert_ne!(x, ids[..20].to_vec());
        assert_eq!(x, first(Some([1; 32])), "the same key, the same order");
    }

    #[test]
    fn two_reconciliations_with_one_peer() {
        let mut s = Spread::new();
        let l = [0; 32];
        s.join(l, 'a');
        s.join(l, 'a');
        s.learn(l, 'a', (0..4).map(id));
        let first = s.take(&l, 'a', 2);
        // One of the two ends; what the other may yet fetch stays.
        s.leave(&l, 'a');
        assert_eq!(s.take(&l, 'a', 10), vec![id(2), id(3)]);
        s.settle(&l, 'a', &first, |_| true);
        s.leave(&l, 'a');
        assert_eq!(s.len(&l), 0);
    }

    /// Two reconciliations with one peer learned the same: the one that asks
    /// for nothing has not finished until what the other asked for is here.
    #[test]
    fn what_one_reconciliation_asked_for_the_other_waits_for() {
        let mut s = Spread::new();
        let l = [0; 32];
        s.join(l, 'a');
        s.join(l, 'a');
        s.learn(l, 'a', [id(1), id(2)]);
        let first = s.take(&l, 'a', 10);
        s.learn(l, 'a', [id(1), id(2)]);
        assert!(s.take(&l, 'a', 10).is_empty());
        assert!(s.being_fetched(&l, 'a'));
        s.settle(&l, 'a', &first[..1], |_| true);
        assert!(s.being_fetched(&l, 'a'), "one is still on its way");
        s.settle(&l, 'a', &first[1..], |_| true);
        assert!(!s.being_fetched(&l, 'a'));
    }

    /// One that fails gives back what it asked for: the other takes it, and
    /// waits for nobody.
    #[test]
    fn what_a_failed_reconciliation_asked_for_the_other_takes() {
        let mut s = Spread::new();
        let l = [0; 32];
        s.join(l, 'a');
        s.join(l, 'a');
        s.learn(l, 'a', [id(1), id(2)]);
        let first = s.take(&l, 'a', 10);
        s.settle(&l, 'a', &first[..1], |_| true);
        s.give_back(&l, 'a', &first);
        s.leave(&l, 'a');
        assert!(!s.being_fetched(&l, 'a'));
        assert_eq!(s.take(&l, 'a', 10), vec![id(2)]);
        // what the other asks for now is not this one's to give back
        s.give_back(&l, 'b', &[id(2)]);
        assert!(s.being_fetched(&l, 'a'));
    }
}
