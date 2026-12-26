//! What others rest on, kept at once after a loss
//! (`spaces.md#after-a-loss-the-person-reviews-each-space`, "The genesis
//! and the members first", D338).
//!
//! When a device of the person's is removed as lost, or a recovery removes
//! them all, nothing they wrote counts until something vouches for it. What
//! the person said waits for their review. What others rest on does not: the
//! genesis of each space they started, and each entry that adds a member and
//! says nothing else, are kept unasked, in a `keep` of those entries alone,
//! so that a group goes on for everyone in it.
//!
//! **Once.** Additions are kept once for a removed key in a space, of what
//! this device holds then: whoever has the lost device can still write
//! entries that look old. Which keys were gone through in which spaces is a
//! local file (`Paths::kept_for_others`, [`Gone`]). A space first held after
//! the removal comes in many pieces, so the once lasts, there, until nothing
//! new has come in it for [`arriving_for`], and a restart ends it. Only a
//! space the account lists is gone through so.

use super::*;
use cardinal_encoding::Value;
use cardinal_space::{NodeId, SpaceEntry};
use std::collections::HashSet;
use std::time::Instant;

/// The removed keys this device has gone through, each with the spaces done
/// for it: nothing more of that key's is kept unasked in those.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Gone(pub BTreeMap<KeyId, BTreeSet<SpaceId>>);

/// A member a lost device added whom this person's `keep` of it alone
/// (D338) lets stay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeptMember {
    /// The space the lost device added them to.
    pub from: SpaceId,
    /// The one it has become since: the same, if it has not moved on.
    pub space: SpaceId,
    pub who: [u8; 32],
    /// What they may do there now.
    pub role: u64,
    /// The device that added them.
    pub device: KeyId,
}

impl Core {
    /// `listed`, and each space held here that one of them came after, by a
    /// `succeed` of this person's: the account names the successor alone.
    pub(super) fn with_those_before(&self, listed: &[SpaceId]) -> BTreeSet<SpaceId> {
        let mut listed: BTreeSet<SpaceId> = listed.iter().copied().collect();
        loop {
            let before = self.spaces.keys().filter(|id| {
                let mut ends = self.own_ends(id).into_iter();
                !listed.contains(*id) && ends.any(|e| listed.contains(&e.to))
            });
            let before: Vec<SpaceId> = before.copied().collect();
            if before.is_empty() {
                return listed;
            }
            listed.extend(before);
        }
    }

    /// Keeps what others rest on of what this person's removed keys wrote,
    /// in the spaces held here, `gone` saying what was gone through before,
    /// and brings `gone` up to date. Returns the entries written.
    pub fn keep_for_others(&mut self, gone: &mut Gone) -> Written {
        let Some(ident) = self.identity.as_ref() else {
            return Vec::new();
        };
        let (me, st) = (ident.id(), ident.state());
        if st.power(&self.keys.key()).is_none() {
            return Vec::new(); // it writes nothing that counts
        }
        let removed: BTreeSet<KeyId> = st.removed().copied().collect();
        if removed.is_empty() {
            return Vec::new();
        }
        let listed = self.with_those_before(&self.listed_in_account());
        let mut written = Vec::new();
        let mut failed: BTreeSet<SpaceId> = BTreeSet::new();
        let held: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for id in &held {
            let is_listed = listed.contains(id);
            // a key learned of just now is gone through in every space held;
            // one known before, in a space held since, where it is listed
            let scope = |k: &KeyId| is_listed || !gone.0.contains_key(k);
            let done = |k: &KeyId| gone.0.get(k).is_some_and(|s| s.contains(id));
            let additions = !matches!(self.spaces[id].coming(), Coming::Over);
            let done = |k: &KeyId| !additions || done(k);
            let ops = self.for_others_in(id, &me, &removed, &scope, &done);
            if ops.is_empty() {
                continue;
            }
            let Some(ident) = self.identity.as_ref() else {
                break;
            };
            let h = self.spaces.get_mut(id).expect("held");
            match h.write_keeps(ident, &self.keys, ops) {
                Ok(bytes) => written.push((*id, bytes)),
                Err(e) => {
                    failed.insert(*id);
                    tracing::debug!("keeping what others rest on in {}: {e:#}", short(id));
                }
            }
            self.settle(id);
        }
        for k in &removed {
            let new = !gone.0.contains_key(k);
            let spaces = gone.0.entry(*k).or_default();
            for (id, h) in &self.spaces {
                // tried again when something arrives, where it failed
                let over = !matches!(h.coming(), Coming::Still) && !failed.contains(id);
                if h.space.is_some() && over && (new || !spaces.contains(id)) {
                    spaces.insert(*id);
                }
            }
        }
        written
    }

    /// The person said yes to a space they started with a device since lost,
    /// offered them again by a contact ([`Core::own_offered_back`], D341):
    /// what others rest on there, of what is held now, is kept, however long
    /// ago it arrived, since saying yes is what brings it back.
    pub fn take_up_own(&mut self, id: &SpaceId) -> anyhow::Result<Option<Vec<u8>>> {
        let Some(ident) = self.identity.as_ref() else {
            return Ok(None);
        };
        let me = ident.id();
        let removed: BTreeSet<KeyId> = ident.state().removed().copied().collect();
        let ops = self.for_others_in(id, &me, &removed, &|_| true, &|_| false);
        if ops.is_empty() {
            return Ok(None);
        }
        let ident = self.identity.as_ref().expect("seen above");
        let h = self.spaces.get_mut(id).expect("held, or nothing is due");
        let bytes = h.write_keeps(ident, &self.keys, ops);
        self.settle(id);
        bytes.map(Some)
    }

    /// The `keep` ops due in one space.
    fn for_others_in(
        &self,
        id: &SpaceId,
        me: &[u8; 32],
        removed: &BTreeSet<KeyId>,
        scope: &dyn Fn(&KeyId) -> bool,
        done: &dyn Fn(&KeyId) -> bool,
    ) -> Vec<SpaceOp> {
        let Some(h) = self.spaces.get(id) else {
            return Vec::new();
        };
        let Some(sp) = h.space.as_ref() else {
            return Vec::new();
        };
        let waits = &sp.validity().unwitnessed;
        // a successor whose genesis waits is kept with its `succeed`, in the
        // person's review, or not at all (D227, D334)
        if waits.is_empty() || (sp.succeeds().is_some() && waits.contains(id)) {
            return Vec::new();
        }
        let mut skip: Option<HashSet<KeyId>> = None;
        let mut by_key: BTreeMap<KeyId, Vec<EntryId>> = BTreeMap::new();
        for x in sp.dag().log_order() {
            if !waits.contains(x) {
                continue;
            }
            let Some(e) = sp.dag().get(x).filter(|e| e.author() == *me) else {
                continue;
            };
            let (device, key) = (sp.device_of(e), e.signer());
            if !removed.contains(&device) || !scope(&device) {
                continue;
            }
            let due = match x == id {
                true => !self.kept_by_me(id, &key, x),
                false => {
                    !done(&device)
                        && adds_only(sp, e)
                        && !skip
                            .get_or_insert_with(|| self.answered_for(sp, me))
                            .contains(&key)
                }
            };
            if due {
                by_key.entry(key).or_default().push(*x);
            }
        }
        by_key
            .iter()
            .map(|(key, xs)| SpaceOp::keep_alone(*key, xs))
            .collect()
    }

    /// The space keys whose additions in `sp` are not to be kept unasked
    /// any more: those the person has reviewed there, and those another of
    /// their devices kept what others rest on of, where that `keep` counts.
    fn answered_for(&self, sp: &Space, me: &[u8; 32]) -> HashSet<KeyId> {
        let mut out = sp.reviewed_keys(me);
        let mine = self.my_signer_in(&sp.id());
        for x in sp.dag().log_order() {
            let Some(e) = sp.dag().get(x).filter(|e| e.author() == *me) else {
                continue;
            };
            if Some(e.signer()) == mine || !sp.validity().valid.contains(x) {
                continue;
            }
            for o in e.ops() {
                if let SpaceOpBody::Keep {
                    key, alone: true, ..
                } = o.body()
                {
                    out.insert(*key);
                }
            }
        }
        out
    }

    /// The members the lost devices `keys` added whom a `keep` of that
    /// addition alone lets stay (D338), in the groups and other shared
    /// spaces held here: for the person to look at, whoever had the device
    /// could have added them. A space that moved on is followed, and one
    /// who was taken out, or left, is not among them.
    pub fn kept_members(&self, keys: &[KeyId]) -> Vec<KeptMember> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            // who a relationship is with is not something a device adds
            if [Profile::RELATIONSHIP, Profile::ACCOUNT].contains(&sp.profile()) {
                continue;
            }
            let mut kept: HashSet<EntryId> = HashSet::new();
            for x in sp.dag().log_order() {
                let mine = sp.dag().get(x).filter(|e| e.author() == me);
                let Some(e) = mine.filter(|_| sp.validity().valid.contains(x)) else {
                    continue;
                };
                for o in e.ops() {
                    if let SpaceOpBody::Keep {
                        entries,
                        alone: true,
                        ..
                    } = o.body()
                    {
                        kept.extend(entries.iter().copied());
                    }
                }
            }
            if kept.is_empty() {
                continue;
            }
            let now = self.became(id);
            let Some(there) = self.spaces.get(&now).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            // whom it named as it started the space, and whom it added since
            let first = sp
                .dag()
                .get(id)
                .filter(|_| sp.validity().valid.contains(id));
            let ops = first.map_or(&[][..], |g| g.ops()).iter();
            let named = ops.filter_map(|o| match o.body() {
                SpaceOpBody::AddMember { identity, .. } => Some((*identity, *id)),
                _ => None,
            });
            for (who, add) in named.chain(sp.judge().valid_adds()) {
                let device = sp.device_of_id(&add);
                let Some(device) = device.filter(|k| kept.contains(&add) && keys.contains(k))
                else {
                    continue;
                };
                let Some(role) = there.role_of(&who).filter(|_| !there.has_left(&who)) else {
                    continue;
                };
                let known = |m: &KeptMember| m.from == *id && m.who == who;
                if who != me && !out.iter().any(known) {
                    out.push(KeptMember {
                        from: *id,
                        space: now,
                        who,
                        role,
                        device,
                    });
                }
            }
        }
        out
    }

    /// The space `id` has become: the last of those that came after it, one
    /// after another, that is held here.
    fn became(&self, id: &SpaceId) -> SpaceId {
        let mut seen = BTreeSet::from([*id]);
        let mut now = *id;
        while let Some(next) = self
            .spaces
            .get(&now)
            .and_then(|h| h.space.as_ref()?.successor())
            .filter(|n| self.spaces.get(n).is_some_and(|h| h.space.is_some()))
        {
            if !seen.insert(next) {
                break;
            }
            now = next;
        }
        now
    }
}

/// Whether a space first held in this run is still arriving.
pub(super) enum Coming {
    /// It was held before this run, or before the loss: what is here is what
    /// there is to go through.
    Held,
    /// It is, so what comes next is gone through too.
    Still,
    /// It has arrived: what comes now waits for the review.
    Over,
}

impl Holder {
    pub(super) fn coming(&self) -> Coming {
        match self.first_came {
            None => Coming::Held,
            Some(last) if last.elapsed() < arriving_for() => Coming::Still,
            Some(_) => Coming::Over,
        }
    }

    /// Something came in it (`any`, if it was new), it being held for the
    /// first time just now or not.
    pub(super) fn came(&mut self, first: bool, any: bool) {
        match self.first_came {
            None if first => self.first_came = Some(Instant::now()),
            Some(last) if any && last.elapsed() < arriving_for() => {
                self.first_came = Some(Instant::now())
            }
            _ => {}
        }
    }
}

/// Whether `e` adds a member and says nothing else for the person: its other
/// ops, if any, are a `rotate`, a `leave`, more `add_member`, or ones that
/// make or set the member nodes or reach nodes that go with these.
fn adds_only(sp: &Space, e: &SpaceEntry) -> bool {
    let mut added: Vec<[u8; 32]> = Vec::new();
    for o in e.ops() {
        if let SpaceOpBody::AddMember { identity, .. } = o.body() {
            added.push(*identity);
        }
    }
    if added.is_empty() {
        return false;
    }
    let member = NodeKind::Uint(cardinal_space::group::MEMBER);
    let of_added = |v: Option<&Value>| {
        let who = v.and_then(|v| v.as_bytes());
        who.is_some_and(|w| added.iter().any(|a| a[..] == *w))
    };
    let author = e.author();
    let reach = |n: &NodeId| {
        let mut whose = added.iter().chain(std::iter::once(&author));
        whose.any(|w| *n == cardinal_space::state::reach_node_id(w))
    };
    let goes_with = |n: &NodeId| {
        let made = sp.state().node(n);
        reach(n) || made.is_some_and(|m| m.kind == member && of_added(m.field(1)))
    };
    e.ops().iter().all(|o| match o.body() {
        SpaceOpBody::AddMember { .. } | SpaceOpBody::Rotate { .. } | SpaceOpBody::Leave => true,
        SpaceOpBody::Create { kind, fields, .. } => *kind == member && of_added(fields.get(1)),
        SpaceOpBody::Set { node, .. } => goes_with(node),
        _ => false,
    })
}
