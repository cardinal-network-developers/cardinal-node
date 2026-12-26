//! Deleted spaces, as the account says them (`spaces.md#deleting-a-space`,
//! D369): which deletions stand, for which spaces, and what this device
//! does with a space while one does. When it is erased, and how, is
//! [`crate::deleted`]'s.

use std::sync::Arc;

use super::*;
use cardinal_space::account::DeletionRecord;
use cardinal_space::NodeId;

/// The account's deletions, read once for each state of it: `is_joined`
/// asks of every space, all the time.
#[derive(Default)]
pub(super) struct Cache(std::sync::Mutex<Option<CachedDeletions>>);

/// Of which account, at which version, and what it says.
type CachedDeletions = ((SpaceId, u64), Arc<Vec<DeletionRecord>>);

/// What bringing a deleted space back does (`spaces.md#deleting-a-space`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Back {
    /// It is as it was: only the person was in it.
    Whole,
    /// They add themselves again: they left it, and are its owner or an
    /// admin.
    Rejoin,
    /// They can read what they had: it ended.
    Read,
    /// Nothing: one of the others has to add them.
    Ask,
}

impl Core {
    /// The deletions the account holds, standing or not.
    pub fn deletions(&self) -> Arc<Vec<DeletionRecord>> {
        let Some((h, sp)) = self
            .account()
            .and_then(|h| h.space.as_ref().map(|sp| (h, sp)))
        else {
            return Arc::default();
        };
        let at = (h.id, h.version);
        let mut kept = self.deletions.0.lock().unwrap_or_else(|e| e.into_inner());
        match &*kept {
            Some((when, all)) if *when == at => all.clone(),
            _ => {
                let all = Arc::new(account::deletions(sp.state()));
                *kept = Some((at, all.clone()));
                all
            }
        }
    }

    /// `space`, and each it succeeds as far as those are held here.
    fn succeeded_by(&self, space: &SpaceId) -> Vec<SpaceId> {
        let mut out = vec![*space];
        while out.len() < 64 {
            let at = self.spaces.get(out.last().expect("one"));
            match at.and_then(|h| h.space.as_ref()?.succeeds()) {
                Some(n) if !out.contains(&n) => out.push(n),
                _ => break,
            }
        }
        out
    }

    /// The deletions that name `space` or one it succeeds, standing or not.
    pub fn deletions_of(&self, space: &SpaceId) -> Vec<DeletionRecord> {
        let all = self.deletions();
        if all.is_empty() {
            return Vec::new();
        }
        let chain = self.succeeded_by(space);
        let named = |r: &&DeletionRecord| r.spaces.iter().any(|s| chain.contains(s));
        all.iter().filter(named).cloned().collect()
    }

    /// The deletions that stand for `space`.
    pub fn standing_deletions(&self, space: &SpaceId) -> Vec<DeletionRecord> {
        let mut out = self.deletions_of(space);
        if !out.is_empty() && !self.may_be_deleted(space) {
            return Vec::new();
        }
        if !out.is_empty() {
            let offers = self.offers_waiting(space);
            out.retain(|r| offers.iter().all(|o| r.offers.contains(o)));
        }
        out
    }

    /// Whether the person deleted `space`, and that stands: no window or
    /// program shows it.
    pub fn is_deleted(&self, space: &SpaceId) -> bool {
        !self.standing_deletions(space).is_empty()
    }

    /// Whether this device takes nothing of `label` from anyone, and gives
    /// nothing: a deleted space it does not hold, which would otherwise
    /// come back from a device, a host or a contact that has it still.
    pub fn refuses(&self, label: &SpaceId) -> bool {
        !self.spaces.contains_key(label) && self.is_deleted(label)
    }

    /// Whether a deletion can stand for `space` whatever it says: it is an
    /// application's, and the person is not in it with anyone else. Of one
    /// not held here, what is known to be something else is not.
    fn may_be_deleted(&self, space: &SpaceId) -> bool {
        let Some(h) = self.spaces.get(space) else {
            let own = [self.account_id(), self.files_id(), self.journal_id()];
            return !own.contains(&Some(*space))
                && !self.contacts().iter().any(|c| c.space == *space);
        };
        let Some(sp) = h.space.as_ref() else {
            return true;
        };
        matches!(sp.profile(), cardinal_space::Profile::Named(_)) && !self.in_with_others(space)
    }

    /// Whether the person is in `space`, or in what stands in its place,
    /// with someone else, offered or joined: not where they left it, or it
    /// ended with nothing in its place here.
    pub fn in_with_others(&self, space: &SpaceId) -> bool {
        let now = self.current(space);
        let sp = self.spaces.get(&now).and_then(|h| h.space.as_ref());
        let Some((sp, me)) = sp.zip(self.me()) else {
            return false;
        };
        self.accepted(&now) && !sp.ended() && sp.present().iter().any(|m| *m != me)
    }

    /// [`Core::is_joined`], but for a deletion.
    pub(super) fn accepted(&self, space: &SpaceId) -> bool {
        let Some(me) = self.me() else { return false };
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let acc = self.account().and_then(|a| a.space.as_ref());
        sp.is_some_and(|sp| joined_in(acc, sp, space, &me))
    }

    /// The contacts' offers of `space`, or of one it succeeds, that the
    /// person has not answered.
    fn offers_waiting(&self, space: &SpaceId) -> Vec<NodeId> {
        if self.accepted(space) {
            return Vec::new();
        }
        let chain = self.succeeded_by(space);
        let no = self.declined_by_hand();
        if chain.iter().any(|s| no.contains(s)) {
            return Vec::new();
        }
        self.offers_ever(&chain)
    }

    /// Every offer there is of any of `spaces`, by the contact who made it:
    /// what a deletion written now lists.
    pub fn offers_ever(&self, spaces: &[SpaceId]) -> Vec<NodeId> {
        let mut out = Vec::new();
        for c in self.contacts().iter().filter(|c| !c.refused) {
            let Some(sp) = self.spaces.get(&c.space).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            let offers = cardinal_space::group::offers(sp.state()).into_iter();
            let theirs = offers.filter(|o| o.from == c.identity && spaces.contains(&o.space));
            out.extend(theirs.map(|o| o.node));
        }
        out
    }

    /// Whether `r` carries "erase now": a signature over it by a root key in
    /// effect, in a log nobody contests.
    pub fn erase_now(&self, r: &DeletionRecord) -> bool {
        let Some(ident) = self.identity.as_ref() else {
            return false;
        };
        // contested or frozen: someone else may have the words
        if self.untrusted(&ident.id()).is_some() {
            return false;
        }
        let msg = account::erase_now_message(&ident.id(), &r.node);
        r.now.iter().any(|(key, signature)| {
            crate::recovery::why_not_root(&ident.log, key).is_none()
                && ident.log.whole_key(key).is_some_and(|(alg, public)| {
                    let ctx = account::ERASE_CONTEXT;
                    alg.verify(&public, ctx, &msg, signature).is_ok()
                })
        })
    }

    /// Whether the days a deletion has stood count for nothing now: the
    /// person has yet to look at what a lost device did in their account,
    /// or their identity is contested or frozen.
    pub fn deletions_wait(&self) -> bool {
        let reviewed = |a: SpaceId| self.awaiting_review(&a).is_empty();
        let sure = self.me().is_none_or(|me| self.untrusted(&me).is_none());
        !sure || !self.account_id().is_none_or(reviewed)
    }

    /// What bringing the deleted `space`, held here, back would do.
    pub fn back_from_deletion(&self, space: &SpaceId) -> Back {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let Some((sp, me)) = sp.zip(self.me()) else {
            return Back::Whole;
        };
        let role = sp.role_of(&me);
        if sp.has_left(&me) {
            let may = role.is_some_and(|r| r >= cardinal_space::group::ADMIN);
            return if may && !sp.ended() {
                Back::Rejoin
            } else {
                Back::Ask
            };
        }
        if sp.ended() || role.is_none() {
            return Back::Read;
        }
        Back::Whole
    }

    /// Takes `space` out of what this device holds, and its folder to `to`,
    /// from where it is deleted: nothing opens it again.
    pub fn take_out(&mut self, space: &SpaceId, to: &std::path::Path) -> std::io::Result<()> {
        // the file it appends to is closed first
        if self.spaces.remove(space).is_none() {
            return Ok(());
        }
        self.synced.remove(space);
        self.seen_checked.remove(space);
        self.entries_seen.remove(space);
        self.late.retain(|s| s != space);
        let of = hex::encode(space);
        let mut noted = false;
        for held in self.freezes.values_mut() {
            noted |= held.remove(&of).is_some();
        }
        if noted {
            self.save_freezes();
        }
        let from = Holder::dir(&self.paths, space);
        std::fs::rename(&from, to)?;
        crate::paths::flush_dir(&self.paths.spaces())?;
        to.parent().map_or(Ok(()), crate::paths::flush_dir)
    }

    /// The ops that take from the account what names `space`: its space
    /// nodes, and the approvals of it alone.
    pub fn account_ops_erasing(&self, space: &SpaceId) -> Vec<SpaceOp> {
        let Some(acc) = self.account().and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let spaces = account::spaces(acc.state()).into_iter();
        let mut nodes: Vec<NodeId> = spaces
            // a no is kept: it says that the person wants no offer of it
            .filter(|r| r.space == *space && !r.declined)
            .map(|r| r.node)
            .collect();
        let approved = crate::approvals::approvals(self).into_iter();
        let alone = approved
            .filter(|a| matches!(&a.covers, crate::approvals::Covers::Space(s) if s == space));
        nodes.extend(alone.map(|a| a.node));
        nodes.into_iter().map(SpaceOp::delete).collect()
    }
}

impl Core {
    /// Every blob reference `space` holds, in any entry and in what it
    /// started from.
    pub fn blobs_of(&self, space: &SpaceId) -> Vec<cardinal_blob::BlobRef> {
        let mut refs = std::collections::HashSet::new();
        if let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) {
            Self::refs_held(sp, &mut refs);
        }
        refs.into_iter().collect()
    }

    fn refs_held(sp: &Space, refs: &mut std::collections::HashSet<cardinal_blob::BlobRef>) {
        use crate::cleanup::{history_blobs, refs_in};
        let here = sp.dag().iter().map(|(_, e)| e);
        for e in here.chain(sp.dag().held_values()) {
            for op in e.ops() {
                op.record().iter().for_each(|(_, x)| refs_in(x, refs));
            }
        }
        // a successor's initial state, and a light holder's, are in no entry
        refs.extend(crate::fetch::current_refs(sp));
        refs.extend(history_blobs(sp).into_values());
    }

    /// Every blob reference any space held here has; `None` while that
    /// cannot be told, since one of them, or an entry, does not open here.
    /// What this device holds sealed for someone else names nothing of its
    /// person's.
    pub fn blobs_named_anywhere(&self) -> Option<Vec<cardinal_blob::BlobRef>> {
        let mut refs = std::collections::HashSet::new();
        let mut for_others: Option<Vec<SpaceId>> = None;
        for (id, h) in &self.spaces {
            match h.space.as_ref() {
                Some(_) if !h.pending.is_empty() => return None,
                Some(sp) => Self::refs_held(sp, &mut refs),
                None if h.set.len() == 0 => {}
                None => {
                    let theirs = for_others.get_or_insert_with(|| {
                        let all = self.contacts().into_iter();
                        all.flat_map(|c| self.held_named_by(&c.identity)).collect()
                    });
                    if !theirs.contains(id) {
                        return None;
                    }
                }
            }
        }
        Some(refs.into_iter().collect())
    }
}
