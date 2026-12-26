//! What waits counts as live (`blobs.md#retention`, D340).
//!
//! Current state refers to nothing in an entry that is set aside: its author
//! lost the device that wrote it and has not reviewed it, or is contested.
//! Yet a review or a recovery may bring it back, and what it names, a photo
//! say, would be gone by then if every device had dropped it as nobody's.
//! So this device treats what such entries name as it does what is current:
//! it keeps it, goes by the same rules to drop it, and does not have a host
//! let go of it. Others are asked to do the same. Nobody can be made to.
//!
//! So is what this person wrote in a successor that does not count, on the
//! device that wrote it, for as long as it is shown as not carried: they may
//! send it again (`spaces.md#what-the-successor-does-not-carry`), a photo
//! with it, and nobody else may hold that photo.

use super::*;
use crate::fetch::Whose;
use cardinal_blob::BlobRef;
use std::collections::HashSet;

impl Core {
    /// The entries of `space` that do not count now and may yet: those of
    /// anyone here that await their author's review
    /// ([`Core::awaiting_review`]), those past the cut of an author who is
    /// contested, and whatever built on one of them and is not applied, such
    /// as a file someone put in a folder that waits. In log order.
    fn waiting(&self, space: &SpaceId) -> Vec<EntryId> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let v = sp.validity();
        if v.unwitnessed.is_empty() && v.held.is_empty() {
            return Vec::new();
        }
        let dag = sp.dag();
        let author = |x: &EntryId| dag.get(x).map(|e| e.author());
        let authors: BTreeSet<[u8; 32]> = v.unwitnessed.iter().filter_map(author).collect();
        let mut waits: HashSet<EntryId> = HashSet::new();
        for who in authors {
            let theirs = self.awaiting_review_of(space, &who);
            waits.extend(theirs.into_values().flatten());
        }
        // nothing brings back what a frozen identity wrote past its cut
        let held = v.held.iter().filter(|x| {
            let of = author(x).and_then(|who| self.log_of(&who));
            of.is_some_and(|log| !log.state().frozen)
        });
        waits.extend(held);
        if waits.is_empty() {
            return Vec::new();
        }
        let st = sp.state();
        let applied: HashSet<&EntryId> = st.applied().iter().collect();
        let mut out = Vec::new();
        for x in dag.log_order() {
            if !waits.contains(x) && !dag.parents(x).iter().any(|p| waits.contains(p)) {
                continue;
            }
            waits.insert(*x);
            if !applied.contains(x) {
                out.push(*x);
            }
        }
        out
    }

    /// Every blob reference in what waits in `space`, wherever it is in an
    /// entry, each with who wrote it: too many rather than too few.
    pub fn waiting_blobs(&self, space: &SpaceId) -> Vec<Whose> {
        let mut waits = self.waiting(space);
        let Some(h) = self.spaces.get(space) else {
            return Vec::new();
        };
        let Some(sp) = h.space.as_ref() else {
            return Vec::new();
        };
        waits.extend(&h.fallen_work);
        let mut out = Vec::new();
        for e in waits.iter().filter_map(|x| sp.entry(x)) {
            let mut refs: HashSet<BlobRef> = HashSet::new();
            for op in e.ops() {
                let fields = op.record().iter();
                fields.for_each(|(_, x)| crate::cleanup::refs_in(x, &mut refs));
            }
            out.extend(refs.into_iter().map(|blob| Whose {
                blob,
                author: e.author(),
                signer: Some(e.signer()),
            }));
        }
        out
    }

    /// Everything that is live in `space`: what its current state refers to,
    /// and what waits.
    pub fn live_blobs(&self, space: &SpaceId) -> Vec<Whose> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let mut out = crate::fetch::state_blobs_whose(sp);
        out.extend(self.waiting_blobs(space));
        out
    }
}
