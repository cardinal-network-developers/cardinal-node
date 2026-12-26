//! Succession on this device (`spaces.md#succession`): the owner writing
//! one, a member's device following one, and what it posts again.
//!
//! - **Writing.** The owner succeeds a space with a genesis that names who
//!   stays and with what role ([`Core::succeed`]). The cut is the heads of
//!   everything valid held here; the identity logs it is judged with are
//!   pinned as this device holds them; the state at the cut goes in a blob
//!   encrypted under the successor's first epoch, whose reference is the
//!   initial state. The `succeed` goes in the old space with the
//!   successor's sealed genesis beside it, in the old space's set, which
//!   is the trail every member walks.
//! - **Following.** A member's device that learns of a successor that
//!   stands checks it as `spaces.md#following` says and, where it holds,
//!   holds the successor from then on, with a space node for it in the
//!   account whose field 4 names the old space ([`Core::follow`]). Its own
//!   check of the initial state is the blob it makes of the state at the
//!   cut as it works it out: the same reference, or not what it says.
//! - **Vouching** (D334). A device that follows a succession another of
//!   its person's devices made, or first holds both spaces of one, writes
//!   an empty entry on the `succeed` and one in the successor, unasked and
//!   once, so that the change stands whatever becomes of the device that
//!   made it. A hand-on is never vouched for: the person confirms it.
//! - **What was not carried** (D106). Nothing is posted again on its own:
//!   the work this device wrote that the space that stands did not carry
//!   stays valid where it was written, and is counted for its person, who
//!   may send it again as new entries written now ([`Core::send_again`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cardinal_blob::{ConvergenceSecret, ObjectStore};
use cardinal_space::entry::{Succession, OWNER};
use cardinal_space::relationship::{self, Reach};
use cardinal_space::succession::{self as plan, Verdict};
use cardinal_space::{EpochKey, SpaceOpBody, State, Successor};

use super::*;

/// What a device noted of succession in one space.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Notes {
    /// Entries here that send work again, in hex, each with the entry it
    /// stands for in the space that work was first written in: written by
    /// [`Core::send_again`], or by a version before D106 posting it again
    /// on its own. What they stand for is not counted again.
    #[serde(default)]
    pub posted: BTreeMap<String, String>,
    /// What this device made of the successor that stands, where it does
    /// not follow it: shown to the person.
    #[serde(default)]
    pub verdict: Option<String>,
    /// Successors this person's devices made of this space that did not
    /// stand, in hex: shown to them, who do again what each was for. One
    /// that stands later, once kept, leaves the list.
    #[serde(default)]
    pub did_not_stand: BTreeSet<String>,
    /// Work being sent again here, by the entry it stands for (hex), with
    /// the hash of the ops written for it: noted before the entry is
    /// written, so that one written just before a crash is found and not
    /// sent twice.
    #[serde(default)]
    pub pending: BTreeMap<String, String>,
    /// A successor opened on an initial state fetched from someone, which
    /// this device had nothing to check against: checked as soon as the
    /// space it succeeds is held here.
    #[serde(default)]
    pub unchecked: bool,
    /// Entries here that are nobody's work to send again: the owner's
    /// first entry in a successor, which sets again what the old space
    /// resolved, and concerned the succession alone.
    #[serde(default)]
    pub not_work: BTreeSet<String>,
    /// The person was shown how the group moved to this successor, and
    /// cleared the note.
    #[serde(default)]
    pub moved_seen: bool,
    /// The members present here when this device last looked, in hex:
    /// one who was not, whom this person refuses, was added since (D179).
    /// None until it first looked.
    #[serde(default)]
    pub members_known: Option<BTreeSet<String>>,
    /// A relationship moved from here (`contact.md#moving-a-relationship`):
    /// the space it moved to, in hex, and how many entries had become valid
    /// here when this device took the move. What came after is not shown.
    #[serde(default)]
    pub moved_to: Option<String>,
    #[serde(default)]
    pub held_at_move: Option<u64>,
    /// When this device took the move, or first saw it, by its clock
    /// (ms): the part's `cut` (D225).
    #[serde(default)]
    pub moved_at: Option<u64>,
    /// When someone this person refuses was last added here, by this
    /// device's clock (ms), until the person has seen the warning
    /// (`contact.md`, "Refuse"; D179).
    #[serde(default)]
    pub refused_added: Option<u64>,
    /// Whom the note of who the move here left out named when the person
    /// put it aside (`group-not-added-seen`, D305), in hex: kept here
    /// alone, and given in `not_added` no longer.
    #[serde(default)]
    pub not_added_seen: BTreeSet<String>,
    /// When this device first held this successor, by its own clock: what
    /// the note of how the group moved is aged from.
    #[serde(default)]
    pub first_seen_ms: Option<u64>,
    /// Pairs of other members this device passed a group's messages
    /// between, as "<identity> <identity>" in hex, the smaller first, with
    /// when it last did, by its own clock (D89). Kept here alone, for
    /// [`super::RELAYED_FOR_MS`], and never sent anywhere.
    #[serde(default)]
    pub relayed: BTreeMap<String, u64>,
    /// The last call in this group that ended on this device, as `call`
    /// gives `ended`, with when (D92): kept here alone, across restarts,
    /// and never sent anywhere. Nothing in a space records a call.
    #[serde(default)]
    pub last_call: Option<LastCall>,
    /// When this person joined the group this successor stands in the
    /// place of, as [`Core::group_since`] told it when this device first
    /// held both: kept here, so that it outlasts the old group.
    #[serde(default)]
    pub since_ms: Option<u64>,
    /// Why this device holds this successor without having followed it on
    /// its own: the owner handed the space on, or an owner known here to
    /// be frozen moved it (`spaces.md#following`). It is offered to the
    /// person, who joins or declines it like any offer of a space.
    #[serde(default)]
    pub offered: Option<Offered>,
}

/// Why a successor is offered to the person and not followed
/// (`spaces.md#following`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Offered {
    /// A successor with another owner, or none: the owner handing the
    /// space on.
    HandedOn,
    /// A succession written by an owner this device knows to be frozen:
    /// shown as a space handed on.
    FrozenOwner,
    /// A successor that left the person out, and to which someone added
    /// them since: an offer like any other.
    AddedAgain,
}

/// A successor offered to the person in place of a space they hold
/// ([`Core::offered_successor`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferedSuccessor {
    /// The space it succeeds.
    pub old: SpaceId,
    /// Why it is offered.
    pub why: Offered,
    /// The old space's owner, who wrote the `succeed`.
    pub from: Option<[u8; 32]>,
    /// The successor's owner, where it names one.
    pub to: Option<[u8; 32]>,
}

/// A call that ended on this device, for a group's `last_call`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LastCall {
    pub id: String,
    pub who: String,
    pub name: String,
    pub how: String,
    /// When it ended here, in milliseconds since 1970, by this device's
    /// clock.
    pub at: u64,
}

/// What a successor shows as carried over ([`Core::carried_unchecked`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarriedOver {
    /// Who wrote the successor, and so put there what it carried.
    pub by: [u8; 32],
    /// Each node its initial state carried, with the identity that state
    /// names as the node's creator.
    pub nodes: BTreeMap<cardinal_space::NodeId, [u8; 32]>,
}

/// What [`Core::succeed`] wrote, to send.
#[derive(Debug)]
pub struct Succeeded {
    /// The successor.
    pub new: SpaceId,
    /// The `succeed` and the successor's genesis, for the old space's set.
    pub old_entries: Vec<Vec<u8>>,
    /// The successor's genesis.
    pub new_entries: Vec<Vec<u8>>,
    /// What was written in the account, and its id.
    pub account: Option<(SpaceId, Vec<Vec<u8>>)>,
    /// The members the successor does not name.
    pub left_out: Vec<[u8; 32]>,
}

/// Entries written in one space, to send.
type Written = (SpaceId, Vec<Vec<u8>>);

/// What identifies the ops of work sent again: the hash of their records.
pub(crate) fn ops_hash(ops: &[SpaceOp]) -> String {
    let mut h = blake3::Hasher::new();
    for op in ops {
        h.update(&op.record().encode());
    }
    hex::encode(h.finalize().as_bytes())
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

/// The reference of a blob of `state`'s canonical form, encrypted under
/// `epoch`: what a successor's genesis names as its initial state. Its
/// chunks are kept in `store`.
fn initial_ref<S: ObjectStore>(
    store: &S,
    epoch: &EpochKey,
    state: &State,
) -> anyhow::Result<(Record, Vec<u8>)> {
    let bytes = state.canonical().encode();
    Ok((state_blob(store, epoch, &bytes)?, bytes))
}

/// The reference of one blob of `canonical`, a canonical state's
/// encoding, sealed with the convergence secret of `epoch`: a successor's
/// initial state under its first epoch (`spaces.md#the-successor`), a
/// checkpoint's state blob under the checkpoint entry's own
/// (`state.md#checkpoints`). Its chunks are kept in `store`.
pub(crate) fn state_blob<S: ObjectStore>(
    store: &S,
    epoch: &EpochKey,
    canonical: &[u8],
) -> anyhow::Result<Record> {
    let secret = ConvergenceSecret::from_epoch_key(epoch.bytes());
    let blob = cardinal_blob::encode_bytes(canonical, &secret, store)?;
    Ok(blob.to_record())
}

/// [`initial_ref`], for tests that write a successor of their own.
#[cfg(test)]
pub(crate) fn initial_ref_for_test<S: ObjectStore>(
    store: &S,
    epoch: &EpochKey,
    state: &State,
) -> (Record, Vec<u8>) {
    initial_ref(store, epoch, state).expect("encoded")
}

impl Holder {
    /// Writes one entry with `ops` and no new epoch: for the `succeed`,
    /// which ends the space. Returns the entry and its sealed bytes.
    fn write_plain(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<(EntryId, Vec<u8>)> {
        if identity.state().power(&keys.key()).is_none() {
            anyhow::bail!("this device was removed");
        }
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let (id, sealed) =
            space.write_entry(&identity.log, &keys.device.space, ops, Some(now_ms()))?;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok((id, bytes))
    }

    /// Keeps a successor's sealed genesis in this space's set, as the
    /// trail does.
    fn keep_in_trail(&mut self, sealed: &SealedEntry) -> anyhow::Result<()> {
        let bytes = sealed.encode();
        let sid = sealed.sealed_id();
        if !self.set.contains_id(&sid) {
            self.persist(&[(sid, bytes)])?;
        }
        self.keep_foreign(sealed.clone());
        Ok(())
    }
}

/// About what the genesis of a successor of `sp` takes, naming everyone who
/// has not left it and `added`, who are added with `ops`
/// ([`Core::leaves_room_to_remove`]): the wraps, the `add_member`s, what the
/// owner sets again, and the logs it is judged with, where everyone named is
/// taken to have written in it, as they soon will have. The names of
/// whoever it is no longer among them count where the space holds them.
pub(super) fn successor_size<'a>(
    sp: &Space,
    added: &[[u8; 32]],
    ops: &[SpaceOp],
    log_of: impl Fn(&[u8; 32]) -> Option<&'a IdentityLog>,
) -> usize {
    let mut named = sp.present();
    named.extend(added.iter().filter(|w| !sp.present().contains(w)));
    let cut = sp.heads();
    let mut judged = plan::judged_with(sp, &cut, log_of);
    for who in &named {
        if !judged.iter().any(|(w, _)| w == who) {
            judged.push((*who, vec![[0; 32]]));
        }
    }
    let start = SpaceOp::start_with(
        sp.profile(),
        cardinal_space::entry::draft_protocol_in(&sp.space_suite()),
        &Succession {
            succeeds: Some(sp.id()),
            initial_state: Some(Record::new()),
            cut,
            judged_with: judged,
            fresh_start: true,
        },
    );
    let size = |op: &SpaceOp| op.record().encode().len() + 4;
    let again: usize = match sp.profile() == cardinal_space::group::GROUP {
        true => cardinal_space::group::reassert_ops(sp, sp.state())
            .iter()
            .map(size)
            .sum(),
        false => 0,
    };
    // a member node being made: each of its three fields is set by its id
    let new: usize = ops.iter().map(|o| size(o) + 3 * 48).sum();
    let adds: usize = named
        .iter()
        .map(|w| size(&SpaceOp::add_member(*w, OWNER)))
        .sum();
    super::wraps_size(named.len()) + size(&start) + again + new + adds
}

impl Core {
    /// The identity log of `who` held here: this person's own, or another's.
    pub(super) fn log_of(&self, who: &[u8; 32]) -> Option<&IdentityLog> {
        let own = self.identity.as_ref().filter(|i| i.id() == *who);
        own.map(|i| &i.log)
            .or_else(|| self.others.get(who).map(|o| &o.log))
    }

    /// The space that stands in the place of `space` here: itself, or the
    /// successor this device followed from it, and so on; and for a
    /// successor that no longer stands, the one that does, or the old
    /// space it came from if none does.
    pub fn current(&self, space: &SpaceId) -> SpaceId {
        let mut id = *space;
        for _ in 0..64 {
            let Some(sp) = self.spaces.get(&id).and_then(|h| h.space.as_ref()) else {
                break;
            };
            // a successor this device followed that no longer stands
            if let Some(o) = sp.succeeds() {
                let old = self.spaces.get(&o).and_then(|h| h.space.as_ref());
                if old.is_some_and(|old| old.successor() != Some(id)) {
                    id = o;
                    continue;
                }
            }
            match sp.successor() {
                Some(s) if self.spaces.get(&s).is_some_and(|h| h.space.is_some()) => id = s,
                _ => break,
            }
        }
        id
    }

    /// `space`, then the space it succeeds, and so on, the nearest first:
    /// by what each says it succeeds, where it is open here, and else by
    /// field 4 of the account's node for it.
    pub fn chain(&self, space: &SpaceId) -> Vec<SpaceId> {
        let acc = self.account().and_then(|a| a.space.as_ref());
        let recorded = acc.map(|a| account::spaces(a.state())).unwrap_or_default();
        let mut out = vec![*space];
        while out.len() < 64 {
            let at = *out.last().expect("one");
            let held = self.spaces.get(&at).and_then(|h| h.space.as_ref());
            let next = held.and_then(|s| s.succeeds()).or_else(|| {
                recorded
                    .iter()
                    .filter(|r| r.space == at)
                    .find_map(|r| r.succeeded)
            });
            match next {
                Some(n) if !out.contains(&n) => out.push(n),
                _ => break,
            }
        }
        out
    }

    /// Whether another space stands in the place of `space` here: it was
    /// succeeded and this device followed, or it is a successor that no
    /// longer stands.
    pub fn is_superseded(&self, space: &SpaceId) -> bool {
        self.current(space) != *space
    }

    /// What the person is to be told of how `space` ended, where nothing
    /// here stands in its place: left out of what did, or what was put in
    /// its place and not followed, and why. Also each succession of theirs
    /// that did not stand.
    pub fn succession_news(&self, space: &SpaceId) -> (Option<String>, Vec<SpaceId>) {
        let Some(h) = self.spaces.get(space) else {
            return (None, Vec::new());
        };
        let lost = h.notes.did_not_stand.iter().filter_map(|s| hex32(s));
        let lost: Vec<SpaceId> = lost.collect();
        let ended = h.space.as_ref().is_some_and(|s| s.ended()) && !self.is_superseded(space);
        let verdict = h.notes.verdict.clone().filter(|_| ended);
        let verdict = verdict.or_else(|| {
            ended.then(|| "it has ended; what is in its place has not come here yet".to_owned())
        });
        (verdict, lost)
    }

    /// The spaces whose successor stands and whose genesis this device has
    /// not got: a notice brings the `succeed` and not the genesis, which is
    /// too long for one, and the trail gives it with the old space's set.
    pub fn trail_wanted(&self) -> Vec<SpaceId> {
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(s) = h.space.as_ref().and_then(|sp| sp.successor()) else {
                continue;
            };
            let followed = self.spaces.get(&s).is_some_and(|x| x.space.is_some());
            // a verdict is what this device made of a genesis it has, or
            // one it could not open
            if !followed && h.notes.verdict.is_none() {
                out.push(*id);
            }
        }
        out
    }

    /// The successors held here that wait for their initial state, with
    /// its blob reference, where the space each succeeds is not held: a
    /// member added to a successor, or a device of theirs, starts from
    /// what its creator put there (`spaces.md#what-comes-across`).
    pub fn initial_wanted(&self) -> Vec<(SpaceId, Record)> {
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some((_, old, r)) = h.wants_initial.as_ref().filter(|_| h.space.is_none()) else {
                continue;
            };
            let held = old
                .and_then(|o| self.spaces.get(&o))
                .is_some_and(|o| o.space.is_some());
            if !held {
                out.push((*id, r.clone()));
            }
        }
        out
    }

    /// Takes the initial state of a successor held here, fetched as the
    /// blob its genesis names: it must read as a canonical state, and the
    /// successor opens on it.
    pub fn take_initial(&mut self, space: &SpaceId, canonical: &[u8]) -> anyhow::Result<()> {
        let logs = self.logs.clone();
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let keys = ident.key_refs();
        let h = self
            .spaces
            .get(space)
            .ok_or_else(|| anyhow::anyhow!("not held"))?;
        let r = Record::decode(canonical)?;
        let Some((profile, old, _)) = h.wants_initial.clone() else {
            anyhow::bail!("it waits for no initial state");
        };
        // The space it succeeds came here meanwhile: it is checked against
        // that, by following, and not taken on anyone's word.
        let old_held = old
            .and_then(|o| self.spaces.get(&o))
            .is_some_and(|o| o.space.is_some());
        anyhow::ensure!(!old_held, "the space it succeeds is held here now");
        let h = self.spaces.get_mut(space).expect("held");
        State::from_canonical(profile, &r)?;
        std::fs::create_dir_all(Holder::dir(&self.paths, space))?;
        h.secrets.write(&h.initial_at, canonical)?;
        h.notes.unchecked = true;
        h.save_notes();
        h.rebuild(Vec::new(), &keys, &logs);
        self.settle(space);
        Ok(())
    }

    /// The successors that stand here and have not been reconciled with a
    /// peer since this device started, or followed them: nothing is posted
    /// again into them until they are.
    pub fn unsynced_successors(&self) -> Vec<SpaceId> {
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            if sp.succeeds().is_some() && !self.synced.contains(id) && !self.is_superseded(id) {
                out.push(*id);
            }
        }
        out
    }

    /// `space` was reconciled with a peer that holds it.
    pub fn mark_synced(&mut self, space: &SpaceId) {
        self.synced.insert(*space);
    }

    /// What the successor `new` changed of who is in the space it
    /// succeeds, where that space is held here.
    pub fn changes_of(&self, new: &SpaceId) -> Option<plan::Changes> {
        let sp = self.spaces.get(new)?.space.as_ref()?;
        let old = self.spaces.get(&sp.succeeds()?)?.space.as_ref()?;
        Some(plan::changes(old, sp))
    }

    /// This device passed news of a group, or of an application's space, from `a`'s devices to `b`'s,
    /// both members of it and neither this person (D89). Noted at most once
    /// an hour for a pair, so that a busy group does not write the notes
    /// with every message; what is older than [`RELAYED_FOR_MS`] goes.
    pub fn note_relayed(&mut self, space: &SpaceId, a: &[u8; 32], b: &[u8; 32]) {
        let me = self.me();
        let Some(h) = self.spaces.get_mut(space) else {
            return;
        };
        let Some(sp) = h.space.as_ref() else {
            return;
        };
        let member = |w: &[u8; 32]| sp.role_of(w).is_some() && !sp.has_left(w);
        // an application's space too, which is left as a group is (D321)
        let shared = match sp.profile() {
            cardinal_space::Profile::Named(_) => true,
            p => p == cardinal_space::group::GROUP,
        };
        if !shared || a == b || me == Some(*a) || me == Some(*b) || !member(a) || !member(b) {
            return;
        }
        let (x, y) = if a < b { (a, b) } else { (b, a) };
        let key = format!("{} {}", hex::encode(x), hex::encode(y));
        let now = now_ms();
        if h.notes
            .relayed
            .get(&key)
            .is_some_and(|t| now.saturating_sub(*t) < RELAY_NOTED_EVERY_MS)
        {
            return;
        }
        h.notes.relayed.insert(key, now);
        h.notes
            .relayed
            .retain(|_, t| now.saturating_sub(*t) < RELAYED_FOR_MS);
        h.save_notes();
    }

    /// The pairs of members this device passed a group's messages between
    /// within [`RELAYED_FOR_MS`] (D89).
    pub fn relayed_for(&self, space: &SpaceId) -> Vec<([u8; 32], [u8; 32])> {
        let Some(h) = self.spaces.get(space) else {
            return Vec::new();
        };
        let now = now_ms();
        let id = |s: &str| -> Option<[u8; 32]> { hex::decode(s).ok()?.try_into().ok() };
        h.notes
            .relayed
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) < RELAYED_FOR_MS)
            .filter_map(|(k, _)| {
                let (a, b) = k.split_once(' ')?;
                Some((id(a)?, id(b)?))
            })
            .collect()
    }

    /// Notes the last call in group `space` that ended on this device, for
    /// the group that stands in its place here where it was succeeded
    /// meanwhile (D92): the note follows the group. What is noted is
    /// given back to be written, which the caller does outside the lock.
    #[must_use]
    pub fn note_last_call(&mut self, space: &SpaceId, call: LastCall) -> Option<super::NotesSave> {
        let now = self.current(space);
        let h = self.spaces.get_mut(&now)?;
        h.notes.last_call = Some(call);
        Some(h.notes_to_save())
    }

    /// When group `space` came to be here for this person: when they
    /// joined it, or the first of the groups it succeeds one after another
    /// that they were in all along, by the clock of the device they joined
    /// it on. The same on each device of theirs, and after a restart, an
    /// update or a recovery, since it is read from what they wrote. Where
    /// they have written nothing, when they were added; never now for want
    /// of better. Never later than now, by this device's clock.
    pub fn group_since(&self, space: &SpaceId) -> Option<u64> {
        let me = self.me()?;
        let added = || {
            let sp = self.spaces.get(space)?.space.as_ref()?;
            let mine = cardinal_space::group::members(sp);
            let node = mine.iter().find(|m| m.identity == me)?.node?;
            sp.state().node(&node)?.created
        };
        let at = self.joined_since(space, &me).or_else(added)?;
        Some(at.min(now_ms()))
    }

    /// [`Core::group_since`], from what this person wrote and what this
    /// device noted: the earliest of them, back through the groups they
    /// were in all along.
    fn joined_since(&self, space: &SpaceId, me: &[u8; 32]) -> Option<u64> {
        let mut at: Option<u64> = None;
        for s in self.chain(space) {
            let Some(h) = self.spaces.get(&s) else { break };
            let Some(sp) = h.space.as_ref() else { break };
            if sp.role_of(me).is_none() || sp.has_left(me) {
                break;
            }
            let here = sp.joined_at(me);
            // taken back in after they left: it came to be here again then
            if sp.ever_left(me) {
                return here.or(at);
            }
            at = [at, here, h.notes.since_ms].into_iter().flatten().min();
            // added to it later: they were not in what it succeeds, or were
            // taken out of it between
            if !cardinal_space::succession::genesis_members(sp)
                .iter()
                .any(|(who, _)| who == me)
            {
                break;
            }
        }
        at
    }

    /// Notes for each group that succeeds another when this person joined
    /// the first of them, as far back as is known here by now.
    fn note_since(&mut self) {
        let Some(me) = self.me() else { return };
        let succeeds = |sp: &cardinal_space::Space| {
            sp.profile() == cardinal_space::group::GROUP && sp.succeeds().is_some()
        };
        let to_note: Vec<(SpaceId, u64)> = self
            .spaces
            .iter()
            .filter(|(_, h)| h.space.as_ref().is_some_and(succeeds))
            .filter_map(|(id, h)| {
                let at = self.joined_since(id, &me)?;
                (h.notes.since_ms != Some(at)).then_some((*id, at))
            })
            .collect();
        for (id, at) in to_note {
            if let Some(h) = self.spaces.get_mut(&id) {
                h.notes.since_ms = Some(at);
                h.save_notes();
            }
        }
    }

    /// The last call in group `space` that ended on this device, as `call`
    /// gives `ended`, with `at`: the newest noted for it or for any group
    /// it succeeds, since the note follows a group to its successor. Its
    /// `group` is `space`, whichever it was noted for.
    #[cfg(any(test, debug_assertions, feature = "by-name"))]
    pub fn last_call(&self, space: &SpaceId) -> Option<serde_json::Value> {
        let noted = self.chain(space).into_iter();
        let noted = noted.filter_map(|s| self.spaces.get(&s)?.notes.last_call.as_ref());
        let c = noted.max_by_key(|c| c.at)?;
        Some(serde_json::json!({
            "id": c.id,
            "who": c.who,
            "name": c.name,
            "group": hex::encode(space),
            "how": c.how,
            "at": c.at,
        }))
    }

    /// [`Core::last_call`], typed. Its ids were written here in hex, from
    /// bytes; one that is not is left out, and logged.
    pub fn last_call_typed(&self, space: &SpaceId) -> Option<crate::api::CallEnded> {
        let noted = self.chain(space).into_iter();
        let noted = noted.filter_map(|s| self.spaces.get(&s)?.notes.last_call.as_ref());
        let c = noted.max_by_key(|c| c.at)?;
        let id = hex::decode(&c.id).ok().and_then(|b| b.try_into().ok());
        let who = hex::decode(&c.who).ok().and_then(|b| b.try_into().ok());
        let (Some(id), Some(who)) = (id, who) else {
            tracing::error!(
                "the last call noted for {} has an id not in hex",
                hex::encode(space)
            );
            return None;
        };
        Some(crate::api::CallEnded {
            group: Some(*space),
            how: c.how.clone().into(),
            id,
            name: c.name.clone(),
            who,
            at: Some(c.at),
        })
    }

    /// The person cleared the note of how the group moved to `space`.
    /// Notes when someone this person refuses was added to `space` since
    /// this device last looked (D179): a member present now who was not,
    /// and whom they refuse. What it sees the first time is what was
    /// there. Says whether it noted one.
    pub fn note_refused_added(&mut self, space: &SpaceId) -> bool {
        let refused = self.refused_in(space);
        let Some(h) = self.spaces.get_mut(space) else {
            return false;
        };
        let Some(sp) = h.space.as_ref() else {
            return false;
        };
        let now: BTreeSet<String> = sp.present().iter().map(hex::encode).collect();
        let added = match &h.notes.members_known {
            Some(was) => refused.iter().any(|r| !was.contains(&hex::encode(r))),
            None => false,
        };
        if h.notes.members_known.as_ref() == Some(&now) && !added {
            return false;
        }
        h.notes.members_known = Some(now);
        if added {
            h.notes.refused_added = Some(now_ms());
        }
        h.save_notes();
        added
    }

    /// The person has seen that someone they refuse was added to `space`
    /// (`group-refused-seen`, D179).
    pub fn refused_seen(&mut self, space: &SpaceId) {
        if let Some(h) = self.spaces.get_mut(space) {
            if h.notes.refused_added.take().is_some() {
                h.save_notes();
            }
        }
    }

    /// The person put aside the note of whom the move to `space` left
    /// out (`group-not-added-seen`, D305).
    pub fn not_added_seen(&mut self, space: &SpaceId) {
        let shown = self.not_added(space);
        if let Some(h) = self.spaces.get_mut(space) {
            let before = h.notes.not_added_seen.len();
            h.notes.not_added_seen.extend(shown.iter().map(hex::encode));
            if h.notes.not_added_seen.len() != before {
                h.save_notes();
            }
        }
    }

    pub fn moved_seen(&mut self, space: &SpaceId) {
        if let Some(h) = self.spaces.get_mut(space) {
            if !h.notes.moved_seen {
                h.notes.moved_seen = true;
                h.save_notes();
            }
        }
    }

    /// What `space`, a successor, shows as carried over
    /// (`spaces.md#what-comes-across`, "State"): where this device opened it
    /// on an initial state it was given, and holds nothing to check that
    /// against, as a member added to it later does, what it sees there was
    /// put there by the successor's writer. Each node the initial state
    /// carried, with the creator the state names. `None` where it was
    /// checked against the space it succeeds, or is no successor.
    pub fn carried_unchecked(&self, space: &SpaceId) -> Option<CarriedOver> {
        let h = self.spaces.get(space)?;
        if !h.notes.unchecked {
            return None;
        }
        let sp = h.space.as_ref()?;
        sp.succeeds()?;
        let st = sp.state();
        let nodes = st
            .nodes()
            .filter(|n| st.is_carried(&n.id))
            .map(|n| (n.id, n.creator))
            .collect();
        Some(CarriedOver {
            by: sp.creator(),
            nodes,
        })
    }

    /// The successor `space`, where this device holds it as an offer and
    /// the person has neither joined nor declined it: the owner handed the
    /// space it succeeds on, or an owner known here to be frozen moved it
    /// (`spaces.md#following`). Whoever wrote the end, and whom it was
    /// handed to.
    pub fn offered_successor(&self, space: &SpaceId) -> Option<OfferedSuccessor> {
        let h = self.spaces.get(space)?;
        let why = h.notes.offered?;
        let sp = h.space.as_ref()?;
        let old = sp.succeeds()?;
        if self.is_joined(space) || self.is_declined(space) {
            return None;
        }
        let from = self
            .spaces
            .get(&old)
            .and_then(|o| o.space.as_ref())
            .and_then(|o| o.owner());
        Some(OfferedSuccessor {
            old,
            why,
            from,
            to: sp.owner(),
        })
    }

    /// What the account is written with when the person joins `space`,
    /// called `name`: a successor offered in place of a space they had
    /// joined takes its place, as one followed does, with field 4 naming
    /// it and what the person arranged for it
    /// (`profiles.md#account`, "A successor takes its place"); anything
    /// else is a node for the space.
    pub fn joining_ops(&self, space: &SpaceId, name: &str) -> Vec<SpaceOp> {
        let acc = self.account().and_then(|a| a.space.as_ref());
        let taking_place = self
            .offered_successor(space)
            .filter(|o| self.is_joined(&o.old))
            .zip(acc);
        match taking_place {
            Some((o, acc)) => {
                let old = self.spaces.get(&o.old).and_then(|h| h.space.as_ref());
                let local = old.map(cardinal_space::group::name).unwrap_or_default();
                account::successor_ops(acc.state(), &o.old, space, &local)
            }
            None => vec![account::create_space(space, name)],
        }
    }

    /// Whether `space` is a successor this device followed, or the person
    /// joined, that an owner now known here to be frozen wrote: a device
    /// that had already followed stays where it is, and tells its person
    /// (`spaces.md#following`, "A frozen owner").
    pub fn moved_by_frozen(&self, space: &SpaceId) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let by = sp.creator();
        let frozen = self.logs.iter().any(|st| st.identity == by && st.frozen);
        sp.succeeds().is_some() && frozen && !self.is_superseded(space)
    }

    /// How many entries of this device's work `space` did not carry, which
    /// its person may send again there (D106), as last counted.
    pub fn held_back(&self, space: &SpaceId) -> usize {
        self.spaces.get(space).map_or(0, |h| h.uncarried.0)
    }

    /// Whom this person added in the space `space` succeeds after the cut,
    /// whom `space` does not hold, as last counted
    /// (`spaces.md#what-the-successor-does-not-carry`, D295): theirs to add
    /// again or not; but those the person put aside on this device
    /// (`group-not-added-seen`, D305).
    pub fn not_added(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        self.spaces.get(space).map_or_else(Vec::new, |h| {
            let seen = &h.notes.not_added_seen;
            h.not_added
                .iter()
                .filter(|w| !seen.contains(&hex::encode(w)))
                .copied()
                .collect()
        })
    }

    /// Counts [`Core::not_added`] for `into`: in the space it succeeds,
    /// held here, each `add_member` in a valid entry by this person that
    /// the cut did not carry, of someone `into` does not name.
    fn count_not_added(&mut self, into: &SpaceId) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let Some(me) = self.me() else { return out };
        let Some(old) = self
            .spaces
            .get(into)
            .and_then(|h| h.space.as_ref())
            .and_then(|s| s.succeeds())
        else {
            return out;
        };
        let Some(carried) = self.carried_into(into) else {
            return out;
        };
        let (Some(is), Some(os)) = (
            self.spaces.get(into).and_then(|h| h.space.as_ref()),
            self.spaces.get(&old).and_then(|h| h.space.as_ref()),
        ) else {
            return out;
        };
        let valid = &os.validity().valid;
        for x in os.dag().log_order() {
            if carried.contains(x) || !valid.contains(x) {
                continue;
            }
            let Some(e) = os.entry(x).filter(|e| e.author() == me) else {
                continue;
            };
            for op in e.ops() {
                if let SpaceOpBody::AddMember { identity, .. } = op.body() {
                    if *identity != me && is.role_of(identity).is_none() && !out.contains(identity)
                    {
                        out.push(*identity);
                    }
                }
            }
        }
        out
    }

    /// The owner's ask to take `space` on, where it is to this person and
    /// they have not answered it (D293): the entry that asks.
    pub fn take_on_asked(&self, space: &SpaceId) -> Option<EntryId> {
        let me = self.me()?;
        let h = self.spaces.get(space)?;
        let sp = h.space.as_ref()?;
        if sp.ended() || sp.owner() == Some(me) || sp.profile() != cardinal_space::group::GROUP {
            return None;
        }
        let asked = cardinal_space::group::members(sp)
            .into_iter()
            .find(|m| m.identity == me && !m.left)?
            .asked_to_take_on?;
        // a no said on any of the person's devices (D311)
        use cardinal_space::journal::{flagged, TAKE_ON_DECLINED};
        if flagged::<32>(self.journal_settings(TAKE_ON_DECLINED), TAKE_ON_DECLINED).contains(&asked)
        {
            return None;
        }
        // a yes made a group from it already
        let made = self.handed_made_by_me(space);
        made.is_empty().then_some(asked)
    }

    /// The owner's ask to take an application's space on, where it is to
    /// this person and they have not answered it: the take-on ask its owner
    /// wrote there ([`cardinal_space::shared::TAKE_ON`], round 1220c), a
    /// space with no member nodes having no field 4 to ask by. A no said
    /// on any of the person's devices counts, as a group's does (D311),
    /// and so does a yes that made a space from it already.
    pub fn app_take_on_asked(&self, space: &SpaceId) -> Option<cardinal_space::shared::TakeOn> {
        let me = self.me()?;
        let sp = self.spaces.get(space)?.space.as_ref()?;
        if sp.ended()
            || sp.owner() == Some(me)
            || !matches!(sp.profile(), Profile::Named(_))
            || !sp.present().contains(&me)
            || sp.has_left(&me)
            || self.is_superseded(space)
        {
            return None;
        }
        let ask = cardinal_space::shared::take_on_asks(sp)
            .into_iter()
            .find(|a| a.member == me)?;
        use cardinal_space::journal::{flagged, TAKE_ON_DECLINED};
        let declined = flagged::<32>(self.journal_settings(TAKE_ON_DECLINED), TAKE_ON_DECLINED);
        if declined.contains(&ask.asked_in) {
            return None;
        }
        self.handed_made_by_me(space).is_empty().then_some(ask)
    }

    /// The groups this person made from `space` to take it on, found in
    /// its set.
    fn handed_made_by_me(&self, space: &SpaceId) -> Vec<SpaceId> {
        let (Some(me), Some(ident)) = (self.me(), self.identity.as_ref()) else {
            return Vec::new();
        };
        let Some(h) = self.spaces.get(space) else {
            return Vec::new();
        };
        let keys = ident.key_refs();
        h.foreign
            .iter()
            .filter_map(|f| Space::open_genesis(f, &keys, None).ok())
            .filter(|n| n.succeeds() == Some(*space) && n.creator() == me)
            .map(|n| n.id())
            .collect()
    }

    /// This person says no to the owner's ask to take `space` on: the
    /// journal setting `take on: declined <id>` = true, `<id>` the entry
    /// that asked, which every device of the person's reads, so that none
    /// asks again until the owner asks anew; the owner is not told (D293,
    /// D311). What was written, to push.
    pub fn decline_take_on(&mut self, space: &SpaceId) -> anyhow::Result<Vec<(SpaceId, Vec<u8>)>> {
        let asked = self
            .take_on_asked(space)
            .or_else(|| self.app_take_on_asked(space).map(|a| a.asked_in))
            .ok_or_else(|| anyhow::anyhow!("nobody asked you to take it on"))?;
        use cardinal_space::journal::{create_setting, TAKE_ON_DECLINED};
        let name = format!("{TAKE_ON_DECLINED}{}", hex::encode(asked));
        self.write_journal(|_| vec![create_setting(&name, true)])
    }

    /// To the owner of `space`, the members asked to take it on who have
    /// not yet (D293).
    pub fn asked_take_on(&self, space: &SpaceId) -> Vec<[u8; 32]> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        if sp.owner() != Some(me) || sp.ended() {
            return Vec::new();
        }
        // an application's space asks by a take-on ask (round 1220c)
        if matches!(sp.profile(), Profile::Named(_)) {
            return cardinal_space::shared::take_on_asks(sp)
                .into_iter()
                .filter(|a| a.member != me && sp.present().contains(&a.member))
                .filter(|a| !sp.has_left(&a.member))
                .map(|a| a.member)
                .collect();
        }
        cardinal_space::group::members(sp)
            .into_iter()
            .filter(|m| m.asked_to_take_on.is_some() && m.identity != me && !m.left)
            .map(|m| m.identity)
            .collect()
    }

    /// The owner's own ask, in `space`, that `member` take it on, where one
    /// stands: what says whether the owner steps out as it is handed on.
    pub fn take_on_ask_to(
        &self,
        space: &SpaceId,
        member: &[u8; 32],
    ) -> Option<cardinal_space::shared::TakeOn> {
        let sp = self.spaces.get(space)?.space.as_ref()?;
        cardinal_space::shared::take_on_asks(sp)
            .into_iter()
            .find(|a| a.member == *member)
    }

    /// Whether this device, and no other of its person's, wrote their ask
    /// that `member` take `space` on.
    fn asked_from_here(&self, space: &SpaceId, member: &[u8; 32]) -> bool {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return false;
        };
        let asked = match sp.profile() {
            Profile::Named(_) => self.take_on_ask_to(space, member).map(|a| a.asked_in),
            _ => cardinal_space::group::members(sp)
                .into_iter()
                .find(|m| m.identity == *member)
                .and_then(|m| m.asked_to_take_on),
        };
        asked
            .and_then(|x| sp.entry(&x))
            .is_some_and(|e| sp.device_of(e) == self.keys.key())
    }

    /// The owner's device hands each group on that a member it asked made
    /// from it, on its own (D293): the first such group found, checked as
    /// [`Core::hand_on`] checks it. Only the device the person asked from:
    /// a hand-on another of their devices makes on the word of one that is
    /// lost would stand with nobody having confirmed it (D334). Returns
    /// what was written, by space.
    fn hand_on_asked<S: ObjectStore>(&mut self, store: &S) -> Vec<Written> {
        let mut out = Vec::new();
        let held: Vec<SpaceId> = self.spaces.keys().copied().collect();
        for space in held {
            let mut asked = self.asked_take_on(&space);
            asked.retain(|m| self.asked_from_here(&space, m));
            if asked.is_empty() {
                continue;
            }
            // an owner stepping out, answered (round 1220c)
            let answered = self
                .spaces
                .get(&space)
                .and_then(|h| h.space.as_ref())
                .and_then(|sp| {
                    cardinal_space::shared::took_on(sp)
                        .into_iter()
                        .find(|t| t.ask.leaving && asked.contains(&t.ask.member))
                });
            if let Some(answer) = answered {
                match self.step_out(&space, &answer) {
                    Ok(done) => {
                        tracing::info!("handed {} on and stepped out, as asked", short(&space));
                        out.push((space, done.old_entries));
                    }
                    Err(e) => tracing::warn!("handing {} on: {e:#}", short(&space)),
                }
                continue;
            }
            let Some((to, _)) = self
                .hand_on_offers(&space)
                .into_iter()
                .find(|(_, by)| asked.contains(by))
            else {
                continue;
            };
            match self.hand_on(store, &space, &to) {
                Ok(done) => {
                    tracing::info!("handed {} on, as asked", short(&space));
                    out.push((space, done.old_entries));
                    out.push((done.new, done.new_entries));
                    out.extend(done.account);
                }
                Err(e) => tracing::warn!("handing {} on: {e:#}", short(&space)),
            }
        }
        out
    }

    /// What the removed device `key` wrote that a successor carried, in
    /// each group held here (D295): by group, its messages carried there,
    /// not deleted, by node id, and how many other nodes; to offer for
    /// deletion (`spaces.md#what-the-successor-does-not-carry`).
    pub fn carried_from(&self, key: &KeyId) -> Vec<(SpaceId, Vec<cardinal_space::NodeId>, u64)> {
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            if sp.profile() != cardinal_space::group::GROUP {
                continue;
            }
            let Some(old) = sp
                .succeeds()
                .and_then(|o| self.spaces.get(&o))
                .and_then(|h| h.space.as_ref())
            else {
                continue;
            };
            let st = sp.state();
            let mut messages = Vec::new();
            let mut other = 0u64;
            for n in st.nodes() {
                if n.gone() || !st.is_carried(&n.id) {
                    continue;
                }
                if old.device_of_id(&n.created_in) != Some(*key) {
                    continue;
                }
                if n.kind == NodeKind::Uint(relationship::MESSAGE) {
                    messages.push(n.id);
                } else {
                    other += 1;
                }
            }
            if !messages.is_empty() || other > 0 {
                messages.sort();
                out.push((*id, messages, other));
            }
        }
        out.sort_by_key(|(id, _, _)| *id);
        out
    }

    /// How many entries of this device's work `space` did not carry that
    /// cannot be sent again there, as last counted: its person's role there
    /// no longer lets them, or they changed what `space` does not have and
    /// is not this person's to make there.
    pub fn not_sendable(&self, space: &SpaceId) -> usize {
        self.spaces.get(space).map_or(0, |h| h.uncarried.1)
    }

    /// The owner succeeds `space` with a successor naming `named`, each
    /// with a role, this person as owner among them
    /// (`spaces.md#succession`). The cut is the valid heads held here. The
    /// chunks of the initial state go in `store`. Refused where the space
    /// has ended, where this person is not its owner, and where an
    /// identity log the cut needs, or a member's encryption key, is not
    /// here.
    pub fn succeed<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        named: &[([u8; 32], u64)],
    ) -> anyhow::Result<Succeeded> {
        self.succeed_saying(store, space, named, true, None)
    }

    /// The owner starts `space` fresh (`spaces.md#the-successor`, D294): a
    /// successor marked a fresh start (`start` field 9), with every member
    /// and role as they are, whose initial state is the state at the cut
    /// without the nodes deleted there. Nothing deleted comes along or can
    /// be restored there, and whoever is added afterwards sees only what
    /// was current. Refused as [`succeed`](Self::succeed) is.
    pub fn start_fresh<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
    ) -> anyhow::Result<Succeeded> {
        let me = self
            .me()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let named: Vec<([u8; 32], u64)> = sp
            .present()
            .into_iter()
            .filter(|w| *w != me)
            .filter_map(|w| sp.role_of(&w).map(|r| (w, r)))
            .collect();
        self.succeed_saying(store, space, &named, true, Some(true))
    }

    /// A fresh start that carries what was deleted all the same, as no
    /// software of this node writes it: for tests of the followers' check.
    #[cfg(test)]
    pub(crate) fn start_fresh_keeping_deleted<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        named: &[([u8; 32], u64)],
    ) -> anyhow::Result<Succeeded> {
        self.succeed_saying(store, space, named, true, Some(false))
    }

    /// [`succeed`](Self::succeed), as an owner who leaves field 2, which is
    /// display only, empty (D174): for tests.
    #[cfg(test)]
    pub(crate) fn succeed_saying_nobody<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        named: &[([u8; 32], u64)],
    ) -> anyhow::Result<Succeeded> {
        self.succeed_saying(store, space, named, false, None)
    }

    fn succeed_saying<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        named: &[([u8; 32], u64)],
        say_left_out: bool,
        fresh: Option<bool>,
    ) -> anyhow::Result<Succeeded> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(sp.owner() == Some(me), "only its owner can do that");
        anyhow::ensure!(!sp.ended(), "it has ended already");
        let (new, genesis, canonical) = self.make_successor(store, sp, named, None, fresh)?;
        let ids: Vec<[u8; 32]> = plan::genesis_members(&new)
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        let new_id = new.id();
        let left_out: Vec<[u8; 32]> = sp
            .validity()
            .identities()
            .into_iter()
            .filter(|w| !ids.contains(w))
            .collect();
        let local_name = cardinal_space::group::name(sp);
        // The successor first, so that nothing names what is not here.
        let dir = Holder::dir(&self.paths, &new_id);
        std::fs::create_dir_all(&dir)?;
        self.paths
            .write_secret(&dir.join("initial-state.bin"), &canonical)?;
        let genesis_bytes = genesis.encode();
        self.ingest_space(new_id, std::slice::from_ref(&genesis_bytes))?;
        let new_entries = vec![genesis_bytes.clone()];
        let ident = self.identity.as_ref().expect("checked above");
        let h = self.spaces.get_mut(space).expect("held");
        let said: &[[u8; 32]] = if say_left_out { &left_out } else { &[] };
        let succeed = SpaceOp::succeed_naming(new_id, said, genesis.sealed_id());
        let (_, written) = h.write_plain(ident, &self.keys, vec![succeed])?;
        h.keep_in_trail(&genesis)?;
        self.settle(space);
        let account = self.follow_in_account(space, &new_id, &local_name)?;
        Ok(Succeeded {
            new: new_id,
            old_entries: vec![written, genesis_bytes],
            new_entries,
            account,
            left_out,
        })
    }

    /// Refuses to add anyone to `space` with whom a successor naming
    /// everyone would no longer fit in one entry (`spaces.md#distribution`,
    /// D345): nobody could be taken out, no role lowered and the space not
    /// handed on. `ops` are those written with the addition. A writer's
    /// rule, not validity.
    pub(super) fn leaves_room_to_remove(
        &self,
        space: &SpaceId,
        added: &[([u8; 32], HybridPublicKey)],
        ops: &[SpaceOp],
    ) -> anyhow::Result<()> {
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return Ok(());
        };
        let ids: Vec<[u8; 32]> = added.iter().map(|(w, _)| *w).collect();
        self.room_to_remove(sp, &ids, ops)
    }

    /// [`Core::leaves_room_to_remove`], of a space that need not be held yet.
    pub(super) fn room_to_remove(
        &self,
        sp: &Space,
        ids: &[[u8; 32]],
        ops: &[SpaceOp],
    ) -> anyhow::Result<()> {
        let size = successor_size(sp, ids, ops, |w| self.log_of(w));
        anyhow::ensure!(
            size + super::SPARE <= cardinal_space::entry::MAX_SEALED_SIZE,
            "{} is full: with {}, nobody could be taken out of it any more",
            cardinal_space::group::name(sp),
            match ids.len() {
                0 => "this many members",
                1 => "another member",
                _ => "that many more members",
            }
        );
        Ok(())
    }

    /// A successor of `sp`, written by this person as its owner, naming
    /// `named`, each with a role, and this person as owner first
    /// (`spaces.md#the-successor`): the cut is the valid heads held here,
    /// the identity logs it is judged with are pinned as this device holds
    /// them, and the state at the cut goes in a blob, kept in `store`,
    /// encrypted under the successor's first epoch. Gives the successor,
    /// its sealed genesis, and the canonical state it starts from. Nothing
    /// is written or kept here. Refused where an identity log the cut
    /// needs, or a member's encryption key, is not here. Anyone named whom
    /// this device knows to be frozen is not carried (D154).
    ///
    /// The successor is of `sp`'s own suite, or of `suite` where one is
    /// given: a suite move ([`Core::move_to_suite`]). Its cut is then the
    /// valid heads less any `succeed`, so that a move goes ahead from the
    /// space as the device holds it, whatever has ended it meanwhile (D190).
    ///
    /// A `fresh` one is marked a fresh start, and where `fresh` says so,
    /// as it always does but in tests, its initial state is the state at
    /// the cut without the nodes deleted there (D294).
    fn make_successor<S: ObjectStore>(
        &self,
        store: &S,
        sp: &Space,
        named: &[([u8; 32], u64)],
        suite: Option<[u8; 32]>,
        fresh: Option<bool>,
    ) -> anyhow::Result<(Space, SealedEntry, Vec<u8>)> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        // A successor is a new space, which no device of a frozen person
        // makes (D154 amended).
        self.no_new_space_while_frozen()?;
        // Nothing is sealed to a frozen identity (D154), so a successor
        // carries none: the owner succeeds without it
        // (`spaces.md#a-member-who-can-no-longer-be-trusted`), and it is
        // among those left out.
        let mut named: Vec<([u8; 32], u64)> = named
            .iter()
            .filter(|(w, _)| *w != me && self.untrusted(w) != Some(Untrusted::Frozen))
            .copied()
            .collect();
        named.insert(0, (me, OWNER));
        let ids: Vec<[u8; 32]> = named.iter().map(|(w, _)| *w).collect();
        let cut = match suite {
            None => sp.heads(),
            Some(_) => {
                let ends: Vec<EntryId> = sp
                    .validity()
                    .valid
                    .iter()
                    .filter(|x| {
                        sp.entry(x).is_some_and(|e| {
                            e.ops()
                                .iter()
                                .any(|o| matches!(o.body(), SpaceOpBody::Succeed { .. }))
                        })
                    })
                    .copied()
                    .collect();
                sp.latest_excluding(&ends)
            }
        };
        anyhow::ensure!(!cut.is_empty(), "nothing valid here to succeed");
        // Every author's log, or the state at the cut would leave out what
        // they wrote.
        let missing = plan::authors_at(sp, &cut)
            .into_iter()
            .find(|w| self.log_of(w).is_none());
        anyhow::ensure!(
            missing.is_none(),
            "the identity log of someone who wrote in it is not here"
        );
        let judged = plan::judged_with(sp, &cut, |w| self.log_of(w));
        let states = plan::pinned_states(&judged, |w| self.log_of(w))
            .ok_or_else(|| anyhow::anyhow!("an identity log it needs is not here"))?;
        let mut at_cut = sp.state_at(&cut, states, &ids)?;
        if fresh == Some(true) {
            at_cut = at_cut.without_deleted()?;
        }
        let epoch = EpochKey::generate();
        let (initial, canonical) = initial_ref(store, &epoch, &at_cut)?;
        // `start` field 7, the old space's keys, is retired (D106): members
        // added to the successor read only the successor
        let from = Succession {
            succeeds: Some(sp.id()),
            initial_state: Some(initial),
            cut,
            judged_with: judged,
            fresh_start: fresh.is_some(),
        };
        let mut keys: Vec<HybridPublicKey> = Vec::new();
        for who in &ids {
            if *who == me {
                let mine = ident.enc.first();
                let mine = mine.ok_or_else(|| anyhow::anyhow!("no encryption key"))?;
                keys.push(mine.public_key().clone());
            } else {
                keys.push(self.encryption_key_of(who)?);
            }
        }
        let refs: Vec<&HybridPublicKey> = keys.iter().collect();
        let mut ops: Vec<SpaceOp> = named
            .iter()
            .map(|(w, r)| SpaceOp::add_member(*w, *r))
            .collect();
        let profile = sp.profile();
        let initial = State::from_canonical(profile, &Record::decode(&canonical)?)?;
        // What only an admin's say sets counts for nothing as carried: the
        // owner sets it again in the genesis itself, so there is no gap
        // (`profiles.md#group`, "These values do not carry").
        if profile == cardinal_space::group::GROUP {
            ops.extend(cardinal_space::group::reassert_ops(sp, &initial));
        }
        ops.extend(cardinal_space::looks::again(sp, &me));
        // A successor keeps its space's suite, unless it is a move: nothing
        // moves a space back to a suite its own replaces
        // (`suites/space-2.md#what-it-replaces`).
        let suite = suite.unwrap_or_else(|| sp.space_suite());
        let made = Space::create_successor_in(
            &suite,
            (profile, &from, epoch, initial),
            &ident.log,
            &self.keys.device.space,
            &refs,
            ops,
            Some(now_ms()),
        );
        // one grown past the size before D345, or by two additions at once
        let (new, genesis) = made.map_err(|e| match e {
            cardinal_space::Error::TooLarge => anyhow::anyhow!(
                "{} has too many people for this: what says who stays does not fit in one \
                 entry. It fits with more people taken out at once",
                cardinal_space::group::name(sp)
            ),
            e => e.into(),
        })?;
        Ok((new, genesis, canonical))
    }

    /// Moves `space`, which this person owns, to the stronger space suite
    /// `suite` (`spaces.md#moving-to-a-stronger-suite`, D190): a successor
    /// in `suite` naming every member as they are, and nothing else
    /// changed. Its genesis decides the move (M1). The `succeed` that leads
    /// the trail there is written in the old space where it is still open;
    /// where it has ended meanwhile, the move goes ahead from the space as
    /// this device holds it, and its genesis goes in the old space's trail
    /// alone. Refused where this software does not have `suite`, or
    /// `suite` does not replace the space's own.
    pub fn move_to_suite<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        suite: &[u8; 32],
    ) -> anyhow::Result<Succeeded> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(sp.owner() == Some(me), "only its owner can do that");
        anyhow::ensure!(
            cardinal_identity::suites::reads_space_suite(suite)
                && cardinal_identity::suites::space_suite_replaces(suite, &sp.space_suite()),
            "that format does not replace the one it uses"
        );
        let named: Vec<([u8; 32], u64)> = sp
            .present()
            .into_iter()
            .filter(|w| *w != me)
            .filter_map(|w| sp.role_of(&w).map(|r| (w, r)))
            .collect();
        let ended = sp.ended();
        let (new, genesis, canonical) =
            self.make_successor(store, sp, &named, Some(*suite), None)?;
        let new_id = new.id();
        let local_name = cardinal_space::group::name(sp);
        let dir = Holder::dir(&self.paths, &new_id);
        std::fs::create_dir_all(&dir)?;
        self.paths
            .write_secret(&dir.join("initial-state.bin"), &canonical)?;
        let genesis_bytes = genesis.encode();
        self.ingest_space(new_id, std::slice::from_ref(&genesis_bytes))?;
        let ident = self.identity.as_ref().expect("checked above");
        let h = self.spaces.get_mut(space).expect("held");
        let mut old_entries = Vec::new();
        if !ended {
            let succeed = SpaceOp::succeed_naming(new_id, &[], genesis.sealed_id());
            let (_, written) = h.write_plain(ident, &self.keys, vec![succeed])?;
            old_entries.push(written);
        }
        h.keep_in_trail(&genesis)?;
        old_entries.push(genesis_bytes.clone());
        self.refresh_successors();
        self.settle(space);
        let account = self.follow_in_account(space, &new_id, &local_name)?;
        Ok(Succeeded {
            new: new_id,
            old_entries,
            new_entries: vec![genesis_bytes],
            account,
            left_out: Vec::new(),
        })
    }

    /// Tells each space held what the spaces that succeed it say of
    /// themselves (D190, `succ_genesis`, `succ_owner`, `s_leads`): every
    /// successor held open here, and every successor genesis in its trail,
    /// opened and judged with the logs held. Later spaces first, so that a
    /// move several successions on is known all the way back.
    pub fn refresh_successors(&mut self) {
        let Some(ident) = self.identity.as_ref() else {
            return;
        };
        let keys = ident.key_refs();
        let logs = self.logs.clone();
        // from the trails: genesis of a successor, by the space it succeeds
        let mut from_trail: HashMap<SpaceId, Vec<Successor>> = HashMap::new();
        for (old, h) in &self.spaces {
            if h.space.is_none() {
                continue;
            }
            for f in h.foreign.iter().chain(h.pending()) {
                let Ok(mut t) = Space::open_genesis(f, &keys, None) else {
                    continue;
                };
                if t.succeeds() != Some(*old)
                    || self.spaces.get(&t.id()).is_some_and(|x| x.space.is_some())
                {
                    continue;
                }
                t.set_identities(logs.iter().cloned());
                if let Some(s) = Successor::of(&t) {
                    let v = from_trail.entry(*old).or_default();
                    if !v.iter().any(|x| x.id == s.id) {
                        v.push(s);
                    }
                }
            }
        }
        // held open: depth by how far each is from a space with none after
        // it, done a few times over so that `leads` reaches back
        let held: Vec<SpaceId> = self
            .spaces
            .iter()
            .filter(|(_, h)| h.space.is_some())
            .map(|(id, _)| *id)
            .collect();
        for _ in 0..8 {
            let mut changed = false;
            let mut facts: HashMap<SpaceId, Vec<Successor>> = from_trail.clone();
            for t in &held {
                let sp = self.spaces[t].space.as_ref().expect("open");
                let (Some(old), Some(f)) = (sp.succeeds(), Successor::of(sp)) else {
                    continue;
                };
                let v = facts.entry(old).or_default();
                v.retain(|x| x.id != f.id);
                v.push(f);
            }
            for old in &held {
                let mut f = facts.remove(old).unwrap_or_default();
                f.sort_by_key(|x| x.id);
                let h = self.spaces.get_mut(old).expect("held");
                let sp = h.space.as_mut().expect("open");
                if sp.successor_facts() != f.as_slice() {
                    sp.set_successors(f);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// A group this person makes from `space`, which someone else owns,
    /// for its owner to hand it on to them (`profiles.md#group`, "Handing
    /// a group on"): a successor whose genesis this person writes, as its
    /// owner, naming `named`, each with a role. It names the old owner
    /// too, below owner, so that they can open it and check it before
    /// they hand anything on. Nothing ends: its sealed genesis is kept in
    /// the old space's set, where the owner's devices find it, and
    /// [`Core::hand_on`] is the owner's step. Gives the successor's id and
    /// the genesis, to send in the old space.
    pub fn make_handed<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        named: &[([u8; 32], u64)],
    ) -> anyhow::Result<(SpaceId, Vec<u8>)> {
        let me = self
            .me()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let app = matches!(sp.profile(), Profile::Named(_));
        anyhow::ensure!(
            sp.profile() == cardinal_space::group::GROUP || app,
            "only a group or an application's space is handed on"
        );
        anyhow::ensure!(!sp.ended(), "it has ended already");
        let owner = sp
            .owner()
            .ok_or_else(|| anyhow::anyhow!("it has no owner to hand it on"))?;
        anyhow::ensure!(owner != me, "you own it: succeed it instead");
        anyhow::ensure!(
            sp.role_of(&me).is_some() && !sp.has_left(&me),
            "you are not in it"
        );
        // An owner who steps out as they hand it on is in it at no role, so
        // that they hold no key of it (round 1220c); any other is named
        // below owner, and checks it before handing it on (D311).
        let leaving = app && self.take_on_ask_to(space, &me).is_some_and(|a| a.leaving);
        match leaving {
            true => anyhow::ensure!(
                !named.iter().any(|(w, _)| *w == owner),
                "its owner steps out of it: name them nowhere in it"
            ),
            false => anyhow::ensure!(
                named.iter().any(|(w, r)| *w == owner && *r < OWNER),
                "name its owner in it, below owner: they check it before they hand it on"
            ),
        }
        let (new, genesis, _) = self.make_successor(store, sp, named, None, None)?;
        let bytes = genesis.encode();
        let h = self.spaces.get_mut(space).expect("held");
        h.keep_in_trail(&genesis)?;
        Ok((new.id(), bytes))
    }

    /// The groups members made from `space`, this person's, for them to
    /// hand it on to (`profiles.md#group`, "Handing a group on"), found in
    /// its set: each successor's id and who made it, by the successor's
    /// id. Empty where this person does not own it or it has ended.
    pub fn hand_on_offers(&self, space: &SpaceId) -> Vec<(SpaceId, [u8; 32])> {
        let (Some(me), Some(ident)) = (self.me(), self.identity.as_ref()) else {
            return Vec::new();
        };
        let Some(h) = self.spaces.get(space) else {
            return Vec::new();
        };
        let Some(sp) = h.space.as_ref() else {
            return Vec::new();
        };
        if sp.owner() != Some(me) || sp.ended() {
            return Vec::new();
        }
        let keys = ident.key_refs();
        let mut out: Vec<(SpaceId, [u8; 32])> = h
            .foreign
            .iter()
            .filter_map(|f| Space::open_genesis(f, &keys, None).ok())
            .filter(|n| n.succeeds() == Some(*space) && n.creator() != me)
            .map(|n| (n.id(), n.creator()))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The owner hands `space` on to `to`, a group a member made from it
    /// ([`Core::make_handed`]): checked as a member checks a successor,
    /// against the space as this device holds it (`spaces.md#following`,
    /// 2 and 3), then ended with a `succeed` naming it, which says who it
    /// leaves out. This device then holds it offered, as every member's
    /// does (D311): the old owner joins it, as an admin, or declines it,
    /// as any space handed on. Refused
    /// where this person does not own it, it has ended, no such group is
    /// held in its set, or it does not match.
    pub fn hand_on<S: ObjectStore>(
        &mut self,
        store: &S,
        space: &SpaceId,
        to: &SpaceId,
    ) -> anyhow::Result<Succeeded> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let keys = ident.key_refs();
        let h = self.spaces.get(space);
        let sp = h.and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(sp.owner() == Some(me), "only its owner can do that");
        anyhow::ensure!(!sp.ended(), "it has ended already");
        let found = h.expect("held").foreign.iter().find_map(|f| {
            let n = Space::open_genesis(f, &keys, None).ok()?;
            (n.id() == *to).then(|| (f.clone(), n))
        });
        let (genesis, mut new) = found
            .ok_or_else(|| anyhow::anyhow!("no group made from it to hand it on to is here"))?;
        anyhow::ensure!(
            new.succeeds() == Some(*space) && new.creator() != me,
            "that is not a group someone else made from it"
        );
        new.set_identities(self.logs.iter().cloned());
        self.check_cut(store, sp, &new)
            .map_err(|why| anyhow::anyhow!("what was made from it does not match it: {why}"))?;
        let named: Vec<[u8; 32]> = plan::genesis_members(&new)
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        let owners = plan::genesis_members(&new).into_iter();
        let new_owner = owners.filter(|(_, r)| *r == OWNER).map(|(w, _)| w).next();
        anyhow::ensure!(
            new_owner.is_none_or(|o| o == new.creator()),
            "what was made from it names an owner who did not make it"
        );
        // Stepping out as it is handed on (round 1220c): what took its
        // place is the asked member's, made by them, and names this person
        // nowhere, so no key of it is ever wrapped for them. Handed on and
        // staying, they are named in it, below owner (D311).
        let asked = self.take_on_ask_to(space, &new.creator());
        if asked.as_ref().is_some_and(|a| a.leaving) {
            anyhow::ensure!(
                new.owner() == Some(new.creator()),
                "what was made from it is not owned by whoever made it"
            );
            anyhow::ensure!(
                !named.contains(&me),
                "what was made from it names you, and you step out of it"
            );
        } else {
            anyhow::ensure!(
                named.contains(&me),
                "what was made from it leaves you out, and you did not ask to step out"
            );
        }
        let left_out: Vec<[u8; 32]> = sp
            .validity()
            .identities()
            .into_iter()
            .filter(|w| !named.contains(w))
            .collect();
        let genesis_bytes = genesis.encode();
        let ident = self.identity.as_ref().expect("checked above");
        let h = self.spaces.get_mut(space).expect("held");
        // it says who the new owner is (field 5, D334)
        let sealed = genesis.sealed_id();
        let succeed = SpaceOp::hand_on_naming(*to, &left_out, sealed, new_owner);
        let (_, written) = h.write_plain(ident, &self.keys, vec![succeed])?;
        h.keep_in_trail(&genesis)?;
        self.settle(space);
        // held, and offered to its person as to everyone (D311)
        let account = self
            .try_follow(store, space)?
            .and_then(|w| w.into_iter().next());
        Ok(Succeeded {
            new: *to,
            old_entries: vec![written, genesis_bytes.clone()],
            new_entries: vec![genesis_bytes],
            account,
            left_out,
        })
    }

    /// The owner steps out as they hand `space` on (round 1220c): the
    /// member they asked to take it on, stepping out, answered with the
    /// space they made and its genesis's sealed id; the owner's device ends
    /// this one with a `succeed` naming it, which says that the owner is
    /// left out, and keeps the trail. It cannot open that genesis, which
    /// names it nowhere, so it does not check it: those who follow do. It
    /// takes the answer's word, signed by the member it asked as every
    /// entry here is, for which space it is. Refused where this person
    /// does not own it, it has ended, or the genesis is not in its set.
    pub fn step_out(
        &mut self,
        space: &SpaceId,
        answer: &cardinal_space::shared::TookOn,
    ) -> anyhow::Result<Succeeded> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let me = ident.id();
        let h = self.spaces.get(space);
        let sp = h.and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(sp.owner() == Some(me), "only its owner can do that");
        anyhow::ensure!(!sp.ended(), "it has ended already");
        anyhow::ensure!(answer.ask.leaving, "you did not ask to step out of it");
        // held as another space's, or, since no key here opens it, among
        // the entries waiting for a key
        let h = h.expect("held");
        let genesis = h
            .foreign
            .iter()
            .chain(h.pending())
            .find(|f| f.sealed_id() == answer.sealed)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("the space made to take it on is not here yet"))?;
        let genesis_bytes = genesis.encode();
        let succeed = SpaceOp::hand_on_naming(
            answer.successor,
            &[me],
            answer.sealed,
            Some(answer.ask.member),
        );
        let ident = self.identity.as_ref().expect("checked above");
        let h = self.spaces.get_mut(space).expect("held");
        let (_, written) = h.write_plain(ident, &self.keys, vec![succeed])?;
        h.keep_in_trail(&genesis)?;
        // the trail's now, and no entry of this space waiting for a key
        h.pending.retain(|p| p.sealed_id() != answer.sealed);
        self.settle(space);
        Ok(Succeeded {
            new: answer.successor,
            old_entries: vec![written, genesis_bytes.clone()],
            new_entries: vec![genesis_bytes],
            account: None,
            left_out: vec![me],
        })
    }

    /// Whether the person ever left `space` and has not accepted it since:
    /// they are in it again only once they say so.
    pub(crate) fn asks_anew(&self, space: &SpaceId) -> bool {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let here = sp.zip(self.me());
        here.is_some_and(|(sp, me)| sp.ever_left(&me) && !sp.accepted_by(&me))
    }

    /// The space node for a successor this person holds now, in the
    /// account, where they had joined the space it succeeds: nothing is
    /// joined by following that was not joined before, nor one they left
    /// and were added to again: what they said to the old one was never
    /// said to that (`spaces.md#holding-a-space`). Their read position
    /// in the old one is the new one's, in the journal, where it holds none.
    fn follow_in_account(
        &mut self,
        old: &SpaceId,
        new: &SpaceId,
        local_name: &str,
    ) -> anyhow::Result<Option<(SpaceId, Vec<Vec<u8>>)>> {
        let Some(acc) = self.account_id() else {
            return Ok(None);
        };
        if acc == *old || !self.is_joined(old) || self.asks_anew(new) {
            return Ok(None);
        }
        let ops = {
            let st = self.account().and_then(|a| a.space.as_ref());
            let st = st.ok_or_else(|| anyhow::anyhow!("the account space is not open"))?;
            account::successor_ops(st.state(), old, new, local_name)
        };
        // where the person had read, in the journal (D237): written on its
        // own, sent as the journal is reconciled
        if self.journal_id().is_some() {
            let positions = |st: &cardinal_space::State| {
                cardinal_space::journal::successor_position_ops(st, old, new)
            };
            if let Err(e) = self.write_journal(positions) {
                tracing::info!("the read position not carried to the successor: {e:#}");
            }
        }
        if ops.is_empty() {
            return Ok(None);
        }
        let written = self.write(&acc, ops)?;
        Ok(Some((acc, written.into_iter().map(|(_, b)| b).collect())))
    }

    /// Follows every successor that stands, as far as this device can
    /// check each, and counts the work each did not carry. Returns what
    /// was written, by space, to send.
    pub fn follow<S: ObjectStore>(&mut self, store: &S) -> Vec<(SpaceId, Vec<Vec<u8>>)> {
        let mut out = Vec::new();
        if self.identity.is_none() {
            return out;
        }
        out.extend(self.hand_on_asked(store));
        for _ in 0..16 {
            self.refresh_successors();
            // what the person's review said of one half of a succession,
            // said of the other where that came later
            let halves = self.keep_other_halves();
            let mut moved = !halves.is_empty();
            out.extend(halves.into_iter().map(|(id, b)| (id, vec![b])));
            let held: Vec<SpaceId> = self.spaces.keys().copied().collect();
            for o in held {
                match self.try_follow(store, &o) {
                    Ok(Some(written)) => {
                        moved = true;
                        out.extend(written);
                    }
                    Ok(None) => {}
                    Err(e) => tracing::debug!("space {}: following: {e:#}", short(&o)),
                }
            }
            if !moved {
                break;
            }
        }
        self.check_unchecked(store);
        self.note_first_seen();
        self.note_since();
        out.extend(self.vouch_for_own());
        out.extend(self.account_for_followed());
        out.extend(self.say_no_again());
        out.extend(self.say_leave_again());
        self.note_did_not_stand();
        self.count_uncarried();
        out
    }

    /// Vouches for each succession another of this person's devices made
    /// that this device follows and holds both spaces of
    /// (`spaces.md#a-succession-by-a-device-that-is-later-removed`, D334):
    /// where its genesis or its `succeed` is not yet witnessed, an empty
    /// entry in the successor, on the valid heads, and one on the `succeed`
    /// in the old space. It asks nobody, and writes each once. The genesis alone where this person is the new owner and
    /// another device of theirs made what they took on: the `succeed` is
    /// the old owner's. Nothing for a hand-on, a successor this device does
    /// not follow, or one not checked yet; nor while the person's identity
    /// is contested, whose entries say nothing certain.
    fn vouch_for_own(&mut self) -> Vec<Written> {
        let Some(ident) = self.identity.as_ref() else {
            return Vec::new();
        };
        let (me, st) = (ident.id(), ident.state());
        let device = self.keys.key();
        if st.is_ambiguous() || st.power(&device).is_none() {
            return Vec::new();
        }
        let mut on: Vec<(SpaceId, Option<EntryId>)> = Vec::new();
        for (old, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let Some(to) = sp.successor() else { continue };
            let Some(n) = self.spaces.get(&to) else {
                continue;
            };
            let Some(new) = n.space.as_ref().filter(|n| n.creator() == me) else {
                continue;
            };
            if Some(*old) == self.account_id()
                || Some(*old) == self.files_id()
                || n.notes.unchecked
                || new.has_left(&me)
                || self.is_declined(old)
                || self.is_declined(&to)
            {
                continue;
            }
            match plan::verdict(sp, new, &me, false) {
                // made by this person as the new owner, or their own
                Verdict::Follow | Verdict::HandedOn => {}
                _ => continue,
            }
            let ends = self.own_ends(old);
            let ends = ends
                .iter()
                .filter(|e| e.to == to && e.new_owner.is_none())
                .map(|e| e.entry);
            let ends: Vec<EntryId> = ends.collect();
            // one half not witnessed is reason enough to vouch for both
            if !new.not_yet_witnessed(&to) && !ends.iter().any(|x| sp.not_yet_witnessed(x)) {
                continue;
            }
            // another device's, and not written on already by this one,
            // whose own entry may not count yet
            let open = |s: &Space, x: &EntryId| {
                let dag = s.dag();
                let theirs = dag.get(x).is_some_and(|e| s.device_of(e) != device);
                theirs
                    && !dag.iter().any(|(y, e)| {
                        e.author() == me && s.device_of(e) == device && dag.is_ancestor(x, y)
                    })
            };
            if open(new, &to) {
                on.push((to, None));
            }
            for x in ends {
                if open(sp, &x) {
                    on.push((*old, Some(x)));
                }
            }
        }
        let mut out = Vec::new();
        for (space, end) in on {
            let ident = self.identity.as_ref().expect("checked above");
            let h = self.spaces.get_mut(&space).expect("held");
            let written = match &end {
                Some(x) => h.write_vouching(ident, &self.keys, x),
                None => h.write_one(ident, &self.keys, Vec::new()).map(|w| w.1),
            };
            match written {
                Ok(bytes) => out.push((space, vec![bytes])),
                Err(e) => tracing::debug!("space {}: vouching for its move: {e:#}", short(&space)),
            }
            self.settle(&space);
        }
        out
    }

    /// The space node of every successor that stands here in place of a
    /// space this person had joined, written again where it is missing:
    /// a device that stopped between following and writing it would
    /// otherwise not show the group.
    fn account_for_followed(&mut self) -> Vec<Written> {
        let mut pairs: Vec<(SpaceId, SpaceId, String)> = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let Some(o) = sp.succeeds() else { continue };
            // an offer is joined by the person, not by following
            if self.current(&o) != *id || self.is_joined(id) || h.notes.offered.is_some() {
                continue;
            }
            let old = self.spaces.get(&o).and_then(|h| h.space.as_ref());
            if let Some(old) = old {
                pairs.push((o, *id, cardinal_space::group::name(old)));
            }
        }
        let mut out = Vec::new();
        for (o, s, name) in pairs {
            match self.follow_in_account(&o, &s, &name) {
                Ok(Some(w)) => out.push(w),
                Ok(None) => {}
                Err(e) => tracing::debug!("space {}: the account: {e:#}", short(&s)),
            }
        }
        out
    }

    /// The person's no to naming their hosts, said in a space after its
    /// cut, said again in the successor that stands in its place: a `set`
    /// of a reach node is not posted again
    /// (`spaces.md#what-the-successor-does-not-carry`), so a device that
    /// said no where it had not yet followed would leave the successor
    /// naming what the person took out (D75). Where this person's list in
    /// the old space was set after the cut, and the account still records
    /// the no, for the successor or a space it succeeds: an emptied list,
    /// with "no hosts here", empties the successor's; a host taken out,
    /// with "not this host here", is taken out of it. Nothing is written
    /// where the successor's list says so already, and a yes clears the
    /// record, so nothing is said again over it.
    fn say_no_again(&mut self) -> Vec<Written> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let mut pairs: Vec<(SpaceId, SpaceId)> = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let Some(o) = sp.succeeds() else { continue };
            let old = self.spaces.get(&o).and_then(|h| h.space.as_ref());
            if old.is_some() && self.current(&o) == *id && self.is_joined(id) {
                pairs.push((o, *id));
            }
        }
        let mut out = Vec::new();
        for (o, s) in pairs {
            let Some(carried) = self.carried_into(&s) else {
                continue;
            };
            let old = self.spaces[&o].space.as_ref().expect("open");
            let after = |key: u64| {
                let values = old.state().reach_values(&me, key).iter();
                values
                    .filter(|v| !carried.contains(&v.entry))
                    .collect::<Vec<_>>()
            };
            if after(1).is_empty() {
                continue;
            }
            let was = relationship::reach_of(old, &me);
            // under the name this implementation wrote before, or the
            // spec's, which is written now and so comes last
            let rests: Option<EntryId> = after(relationship::old_no_record_key())
                .into_iter()
                .chain(after(relationship::no_record_key()))
                .filter_map(|v| {
                    v.value
                        .as_ref()?
                        .as_record()?
                        .get(1)?
                        .as_bytes()?
                        .try_into()
                        .ok()
                })
                .next_back();
            let no = self.hosts_no(&s);
            let now = self.reach_of(&s, &me);
            let kept: Vec<Reach> = match no.no_hosts && was.is_empty() {
                true => Vec::new(),
                false => {
                    let out =
                        |r: &&Reach| no.not_this(&r.host) && !was.iter().any(|w| w.host == r.host);
                    now.iter().filter(|r| !out(r)).cloned().collect()
                }
            };
            if kept.len() == now.len() {
                continue;
            }
            let mut ops = vec![relationship::set_reach(&me, &kept)];
            ops.extend(rests.map(|e| relationship::set_rests_on(&me, &e)));
            match self.write(&s, ops) {
                Ok(w) => out.push((s, w.into_iter().map(|(_, b)| b).collect())),
                Err(e) => tracing::debug!("space {}: the no again: {e:#}", short(&s)),
            }
        }
        out
    }

    /// The person's `leave`, said again in the successor that stands in
    /// place of a space they had left (`spaces.md#what-the-successor-does-not-carry`,
    /// "What a device says again"): a member who had left, and whose
    /// device still holds the space, says so again with a new `leave`,
    /// and with it the emptied list of where to reach them that leaving
    /// writes. Only where the successor names them and they have not left
    /// it already.
    fn say_leave_again(&mut self) -> Vec<Written> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let mut todo: Vec<SpaceId> = Vec::new();
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let Some(o) = sp.succeeds() else { continue };
            let old = self.spaces.get(&o).and_then(|h| h.space.as_ref());
            let left = old.is_some_and(|old| old.has_left(&me));
            let named = sp.role_of(&me).is_some() && !sp.has_left(&me);
            if left && named && self.current(&o) == *id {
                todo.push(*id);
            }
        }
        let mut out = Vec::new();
        for s in todo {
            match self.write(&s, relationship::leave_ops(&me)) {
                Ok(w) => out.push((s, w.into_iter().map(|(_, b)| b).collect())),
                Err(e) => tracing::debug!("space {}: the leave again: {e:#}", short(&s)),
            }
        }
        out
    }

    /// Checks each successor opened unchecked, on an initial state fetched
    /// from someone, once the space it succeeds is held here: one that
    /// fails is left, and the person told, as for one that fails when it
    /// is followed.
    fn check_unchecked<S: ObjectStore>(&mut self, store: &S) {
        let todo: Vec<(SpaceId, SpaceId)> = self
            .spaces
            .iter()
            .filter(|(_, h)| h.notes.unchecked)
            .filter_map(|(id, h)| Some((*id, h.space.as_ref()?.succeeds()?)))
            .filter(|(_, o)| self.spaces.get(o).is_some_and(|h| h.space.is_some()))
            .collect();
        for (s, o) in todo {
            let me = self.me().expect("an identity");
            let old = self.spaces[&o].space.as_ref().expect("open");
            let new = self.spaces[&s].space.as_ref().expect("open");
            let ok = match plan::verdict(old, new, &me, false) {
                // one this member is not named in is not theirs to check;
                // one handed on is checked as any successor is
                Verdict::Follow | Verdict::LeftOut | Verdict::HandedOn => {
                    self.check_cut(store, old, new)
                }
                _ => Err("it does not succeed the space it names".to_owned()),
            };
            match ok {
                Ok(_) => {
                    let h = self.spaces.get_mut(&s).expect("held");
                    h.notes.unchecked = false;
                    h.save_notes();
                }
                Err(why) => {
                    tracing::warn!("space {}: left: {why}", short(&s));
                    let h = self.spaces.get_mut(&s).expect("held");
                    let _ = std::fs::remove_file(&h.initial_at);
                    h.space = None;
                    h.notes.unchecked = false;
                    h.save_notes();
                    let v = format!(
                        "it has ended, and what was put in its place does not match it: {why}"
                    );
                    self.note_verdict(&o, Some(v));
                }
            }
        }
    }

    /// The third condition of following (`spaces.md#following`): the
    /// initial state of `new` is the state of `old` at its cut, as this
    /// device works it out with the logs it pins. Gives the canonical state
    /// and the entries it carried, or why not.
    fn check_cut<S: ObjectStore>(
        &self,
        store: &S,
        old: &Space,
        new: &Space,
    ) -> Result<(Vec<u8>, HashSet<EntryId>), String> {
        let from = new.succession().ok_or("it succeeds nothing")?;
        let states = plan::pinned_states(&from.judged_with, |w| self.log_of(w))
            .ok_or("it cannot be checked yet: an identity log it was judged with is not here")?;
        let named: Vec<[u8; 32]> = plan::genesis_members(new)
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        let at_cut = old
            .state_at(&from.cut, states, &named)
            .map_err(|_| "it cannot be checked yet: the entries it was cut at are not all here")?;
        let carried: HashSet<EntryId> = at_cut.accepted().copied().collect();
        // a fresh start's, less the nodes deleted at the cut (D294)
        let at_cut = match from.fresh_start {
            true => at_cut
                .without_deleted()
                .map_err(|e| format!("its state at the cut: {e}"))?,
            false => at_cut,
        };
        let Some(claimed) = from.initial_state.as_ref() else {
            // no initial state is an empty one
            let empty = at_cut.is_empty() && at_cut.reach_nodes().next().is_none();
            return match empty {
                true => Ok((at_cut.canonical().encode(), carried)),
                false => Err("its initial state is not the state at its cut".to_owned()),
            };
        };
        // sealed with the convergence secret of the successor's first
        // epoch, the one its genesis starts (`spaces.md#the-successor`),
        // whatever epochs have started there since
        let first = new.dag().get(&new.id()).map(|g| g.epoch());
        let epoch = first
            .and_then(|e| new.keyring().get(&e).cloned())
            .ok_or("no key for its first epoch")?;
        let (reference, canonical) =
            initial_ref(store, &epoch, &at_cut).map_err(|e| format!("{e:#}"))?;
        if claimed.encode() != reference.encode() {
            return Err("its initial state is not the state at its cut".to_owned());
        }
        Ok((canonical, carried))
    }

    /// Notes when this device first held each successor it holds.
    fn note_first_seen(&mut self) {
        let now = now_ms();
        for h in self.spaces.values_mut() {
            let succ = h.space.as_ref().is_some_and(|s| s.succeeds().is_some());
            if succ && h.notes.first_seen_ms.is_none() {
                h.notes.first_seen_ms = Some(now);
                h.save_notes();
            }
        }
    }

    /// Each succession of `space` this person wrote that does not stand,
    /// read from the old space alone, the successor held here or not: a
    /// lost device's that waits for the person's review or that it left
    /// out, or a hand-on nobody confirmed (D334). Each successor once.
    pub fn fallen_successions(&self, space: &SpaceId) -> Vec<OwnEnd> {
        let mut out: Vec<OwnEnd> = Vec::new();
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return out;
        };
        let stands = sp.successor();
        for e in self.own_ends(space) {
            if Some(e.to) != stands && !out.iter().any(|o| o.to == e.to) {
                out.push(e);
            }
        }
        out
    }

    /// Notes, in the old space, each succession this person made of it
    /// that does not stand: one whose successor is held here, and one the
    /// old space alone shows ([`Core::fallen_successions`]). One noted that
    /// stands now, kept by the review or confirmed after the loss, is noted
    /// no more.
    fn note_did_not_stand(&mut self) {
        let Some(me) = self.me() else { return };
        let mut lost: BTreeMap<SpaceId, BTreeSet<String>> = BTreeMap::new();
        let groups = self.spaces.iter().filter(|(_, h)| {
            h.space
                .as_ref()
                .is_some_and(|s| s.profile() == cardinal_space::group::GROUP)
        });
        for (id, _) in groups {
            for e in self.fallen_successions(id) {
                lost.entry(*id).or_default().insert(hex::encode(e.to));
            }
        }
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            let Some(o) = sp.succeeds() else { continue };
            let old = self.spaces.get(&o).and_then(|h| h.space.as_ref());
            if sp.creator() == me && old.is_some_and(|old| old.successor() != Some(*id)) {
                lost.entry(o).or_default().insert(hex::encode(id));
            }
        }
        for (id, h) in self.spaces.iter_mut() {
            let stands = h.space.as_ref().and_then(|s| s.successor());
            let mut now = h.notes.did_not_stand.clone();
            now.extend(lost.remove(id).unwrap_or_default());
            if let Some(s) = stands {
                now.remove(&hex::encode(s));
            }
            if now != h.notes.did_not_stand {
                h.notes.did_not_stand = now;
                h.save_notes();
            }
        }
    }

    fn note_verdict(&mut self, space: &SpaceId, verdict: Option<String>) {
        let Some(h) = self.spaces.get_mut(space) else {
            return;
        };
        if h.notes.verdict != verdict {
            h.notes.verdict = verdict;
            h.save_notes();
        }
    }

    /// Follows the successor that stands of `old`, if this device does not
    /// hold it yet and it can be checked. Returns what was written.
    fn try_follow<S: ObjectStore>(
        &mut self,
        store: &S,
        old: &SpaceId,
    ) -> anyhow::Result<Option<Vec<Written>>> {
        let ident = self.identity.as_ref().expect("an identity");
        let me = ident.id();
        let keys = ident.key_refs();
        let Some(h) = self.spaces.get(old) else {
            return Ok(None);
        };
        let Some(sp) = h.space.as_ref() else {
            return Ok(None);
        };
        let Some(s) = sp.successor() else {
            return Ok(None);
        };
        // The person's own account and files are not followed: nothing
        // here succeeds them, and a device keeps which space is its
        // account (D67), and the copies it holds for others beside it.
        if Some(*old) == self.account_id() || Some(*old) == self.files_id() {
            return Ok(None);
        }
        // Nor is an offer the person said no to: following it would offer
        // it again.
        if self.is_declined(old) {
            return Ok(None);
        }
        if self.spaces.get(&s).is_some_and(|x| x.space.is_some()) {
            return Ok(None);
        }
        // Judged already, on just what is here now: the verdict noted
        // stands.
        let key = self.follow_key(old, &s);
        if h.follow_checked == Some(key) {
            return Ok(None);
        }
        // Its genesis: in the trail, or held for itself already. Each is
        // opened once, and only the successor that stands is looked for.
        let held = self.spaces.get(&s).map(|x| x.pending()).unwrap_or(&[]);
        // A person it left out may have been added to it since. The entry
        // that did so is held for it, with a key that leads back to the
        // genesis's, as anyone gets it who is added.
        let ring = Space::keys_in(held, &keys);
        let brings_me = |e: &SealedEntry| {
            let e = ring.get(&e.epoch()).and_then(|k| e.open_with(k).ok());
            e.is_some_and(|e| {
                e.ops().iter().any(
                    |o| matches!(o.body(), SpaceOpBody::AddMember { identity, .. } if *identity == me),
                )
            })
        };
        let added = held.iter().any(brings_me);
        let mut opened: Vec<([u8; 32], Option<SpaceId>)> = Vec::new();
        let mut found = None;
        let mut unknown_base = false;
        for f in h.foreign.iter().chain(held) {
            let sid = f.sealed_id();
            let id = match h.foreign_opened.get(&sid) {
                // one no key opened may open with one that came since
                Some(id) if id.is_some() || ring.get(&f.epoch()).is_none() => *id,
                _ => {
                    // its id, read without accepting it; one of a base
                    // this software does not know, held unjudged (D118)
                    let id = f
                        .open(&ring, &keys)
                        .ok()
                        .map(|(g, _)| g.id())
                        .or_else(|| f.held_genesis(&ring, &keys).map(|(id, _)| id));
                    opened.push((sid, id));
                    id
                }
            };
            if id == Some(s) {
                let o = match Space::open_genesis(f, &keys, None) {
                    Err(cardinal_space::Error::NoEpochKey) => {
                        Space::open_genesis_with(f, ring.clone(), None)
                    }
                    o => o,
                };
                match o {
                    Ok(o) => found = Some((f.clone(), o)),
                    // A base this software does not know: not followed
                    // (`spaces.md#following`, D112).
                    Err(
                        cardinal_space::Error::UnknownBase(_)
                        | cardinal_space::Error::UnknownSuite(_),
                    ) => unknown_base = true,
                    Err(_) => {}
                }
                break;
            }
        }
        let h = self.spaces.get_mut(old).expect("held");
        h.foreign_opened.extend(opened);
        let h = self.spaces.get(old).expect("held");
        let sp = h.space.as_ref().expect("open");
        if unknown_base {
            let name = cardinal_space::group::name(sp);
            let v = format!("This app can't follow {name}: it uses a format this app doesn't read");
            self.note_verdict(old, Some(v));
            self.spaces.get_mut(old).expect("held").follow_checked = Some(key);
            return Ok(None);
        }
        let Some((sealed, mut new)) = found else {
            // A member who can open no wrap of it has been left out,
            // whatever the `succeed` says: the sealed genesis it names
            // (field 4, D174) is here and opens to nothing of this
            // device's. One it names as left out is too.
            let naming = sp.succeeds_naming(&s);
            let h = self.spaces.get(old).expect("held");
            let held = self.spaces.get(&s).map(|x| x.pending()).unwrap_or(&[]);
            // here, among those no key of this device opened yet too
            let unopened = |g: &[u8; 32]| {
                let ring = cardinal_space::Keyring::new();
                let mut all = h.foreign.iter().chain(h.pending()).chain(held);
                all.find(|f| f.sealed_id() == *g).is_some_and(|f| {
                    f.open(&ring, &keys).is_err() && f.held_genesis(&ring, &keys).is_none()
                })
            };
            let out = naming.iter().any(|e| {
                sp.entry(e).is_some_and(|e| {
                    e.ops().iter().any(|o| match o.body() {
                        SpaceOpBody::Succeed {
                            left_out, genesis, ..
                        } => left_out.contains(&me) || unopened(genesis),
                        _ => false,
                    })
                })
            });
            let v = out.then(|| left_out_words(sp, &me));
            self.note_verdict(old, v);
            self.spaces.get_mut(old).expect("held").follow_checked = Some(key);
            return Ok(None);
        };
        new.set_identities(self.logs.iter().cloned());
        let owner = sp.owner();
        let frozen =
            owner.is_some_and(|o| self.logs.iter().any(|st| st.identity == o && st.frozen));
        let named_me = plan::genesis_members(&new).iter().any(|(w, _)| *w == me);
        // In it now, by its genesis or added since.
        let in_it = named_me || added;
        // A hand-off that is this person's own doing as its new owner: they
        // made what it was handed to, and nobody asks them again. The old
        // owner, who wrote its end, is offered it as everyone else is
        // (D311).
        let own = new.creator() == me;
        let mut offered = None;
        let why = match plan::verdict(sp, &new, &me, frozen) {
            Verdict::Follow => None,
            Verdict::HandedOn if named_me && own => None,
            // An owner who stepped out as they handed it on (round 1220c):
            // offered only where they asked the one who made it to take it
            // on and step out, that one owns it, and it names the old owner
            // nowhere, so that the first key of it was never theirs.
            Verdict::HandedOn if in_it && !stepped_out_as_asked(sp, &new) => Some(
                "it has ended, and what was put in its place leaves its owner out in a way \
                 they did not ask for"
                    .to_owned(),
            ),
            // Not followed on its own: offered, and the person accepts or
            // declines it like any offer of a space. It is checked first
            // as a successor is, against the space it ends.
            Verdict::HandedOn if in_it => {
                offered = Some(Offered::HandedOn);
                None
            }
            Verdict::FrozenOwner if in_it => {
                offered = Some(Offered::FrozenOwner);
                None
            }
            // Left out, and added again: asked, as anyone added is. What
            // they accepted is the space as its owner made it, and not
            // being added to it later (`spaces.md#holding-a-space`).
            Verdict::LeftOut if added => {
                offered = Some(Offered::AddedAgain);
                None
            }
            Verdict::LeftOut => Some(left_out_words(sp, &me)),
            Verdict::HandedOn => {
                Some("its owner handed it on to someone else, and you are not in it".to_owned())
            }
            Verdict::FrozenOwner => Some(
                "it was moved by an owner who can no longer be trusted, and is not followed"
                    .to_owned(),
            ),
            Verdict::NotWhatItSays(w) => Some(format!(
                "it has ended, and what was put in its place does not match it: {w}"
            )),
            Verdict::NoOwner => Some("its members proposed to start it afresh".to_owned()),
        };
        if why.is_some() {
            self.note_verdict(old, why);
            self.spaces.get_mut(old).expect("held").follow_checked = Some(key);
            return Ok(None);
        }
        // The third condition: its initial state is the state at the cut,
        // as this device works it out.
        let (canonical, carried) = match self.check_cut(store, sp, &new) {
            Ok(done) => done,
            Err(why) => {
                let v = match why.starts_with("it cannot be checked yet") {
                    true => why,
                    false => format!(
                        "it has ended, and what was put in its place does not match it: {why}"
                    ),
                };
                self.note_verdict(old, Some(v));
                self.spaces.get_mut(old).expect("held").follow_checked = Some(key);
                return Ok(None);
            }
        };
        let local_name = cardinal_space::group::name(sp);
        self.note_verdict(old, None);
        // Hold it, from its initial state.
        let dir = Holder::dir(&self.paths, &s);
        std::fs::create_dir_all(&dir)?;
        if new.succession().is_some_and(|f| f.initial_state.is_some()) {
            self.paths
                .write_secret(&dir.join("initial-state.bin"), &canonical)?;
        }
        let bytes = sealed.encode();
        let had = self.spaces.contains_key(&s);
        self.open_space(s)?;
        let logs = self.logs.clone();
        let ident = self.identity.as_ref().expect("an identity");
        let keys = ident.key_refs();
        let h = self.spaces.get_mut(&s).expect("opened");
        if had && h.set.contains_id(&sealed.sealed_id()) {
            h.rebuild(Vec::new(), &keys, &logs);
        } else {
            h.ingest(std::slice::from_ref(&bytes), &keys, &logs)?;
        }
        h.carried = Some(carried);
        if h.notes.offered != offered {
            h.notes.offered = offered;
            h.save_notes();
        }
        self.settle(&s);
        let mut out = Vec::new();
        if offered.is_some() {
            // held, and offered: nothing is written until the person says
            tracing::info!("space {}: offered its successor {}", short(old), short(&s));
            return Ok(Some(out));
        }
        tracing::info!("space {}: followed its successor {}", short(old), short(&s));
        if let Some(written) = self.follow_in_account(old, &s, &local_name)? {
            out.push(written);
        }
        Ok(Some(out))
    }

    /// What a verdict on following `s` from `old` rests on: what `old`
    /// holds, the geneses here, and every identity log held.
    fn follow_key(&self, old: &SpaceId, s: &SpaceId) -> [u8; 32] {
        let mut k = blake3::Hasher::new();
        k.update(s);
        if let Some(h) = self.spaces.get(old) {
            k.update(&(h.set_len() as u64).to_le_bytes());
        }
        if let Some(h) = self.spaces.get(s) {
            k.update(&(h.set_len() as u64).to_le_bytes());
        }
        if let Some(i) = self.identity.as_ref() {
            k.update(&(i.log.len() as u64).to_le_bytes());
        }
        for (who, o) in &self.others {
            k.update(who);
            k.update(&(o.log.len() as u64).to_le_bytes());
            k.update(&(o.log.all_heads().len() as u64).to_le_bytes());
        }
        *k.finalize().as_bytes()
    }

    /// The entries of `old` that the initial state of `new` carried.
    fn carried_into(&mut self, new: &SpaceId) -> Option<HashSet<EntryId>> {
        let h = self.spaces.get(new)?;
        if let Some(c) = &h.carried {
            return Some(c.clone());
        }
        let sp = h.space.as_ref()?;
        let from = sp.succession()?.clone();
        let old = self.spaces.get(&from.succeeds?)?.space.as_ref()?;
        let states = plan::pinned_states(&from.judged_with, |w| self.log_of(w))?;
        let named: Vec<[u8; 32]> = plan::genesis_members(sp)
            .into_iter()
            .map(|(w, _)| w)
            .collect();
        let at_cut = old.state_at(&from.cut, states, &named).ok()?;
        let carried: HashSet<EntryId> = at_cut.accepted().copied().collect();
        self.spaces.get_mut(new)?.carried = Some(carried.clone());
        Some(carried)
    }

    /// Counts, for every space that stands here, this device's work that it
    /// did not carry ([`Self::uncarried`]), and how much of it cannot be
    /// sent again there ([`Self::not_sendable`]). What is in a successor
    /// that does not count is noted there, so that what it names is kept.
    fn count_uncarried(&mut self) {
        let held: Vec<SpaceId> = self.spaces.keys().copied().collect();
        let me = self.me();
        let mut fallen: HashMap<SpaceId, Vec<EntryId>> = HashMap::new();
        for into in held {
            let ended = self.spaces[&into].space.as_ref().is_none_or(|s| s.ended());
            let all = if ended || self.is_superseded(&into) {
                Vec::new()
            } else {
                self.uncarried(&into)
            };
            let sendable = all.iter().filter(|w| w.sendable).count();
            let cannot = all.len() - sendable;
            for w in all.into_iter().filter(|w| self.does_not_count(&w.from)) {
                fallen.entry(w.from).or_default().push(w.entry);
            }
            let may = self.spaces[&into]
                .space
                .as_ref()
                .zip(me)
                .is_some_and(|(sp, me)| {
                    sp.role_of(&me)
                        .is_some_and(|r| r >= cardinal_space::group::WRITER)
                });
            let counted = match may {
                true => (sendable, cannot),
                false => (0, sendable + cannot),
            };
            if self.spaces[&into].uncarried != counted {
                self.spaces.get_mut(&into).expect("held").uncarried = counted;
            }
            let not_added = if ended || self.is_superseded(&into) {
                Vec::new()
            } else {
                self.count_not_added(&into)
            };
            self.spaces.get_mut(&into).expect("held").not_added = not_added;
        }
        for (id, h) in self.spaces.iter_mut() {
            h.fallen_work = fallen.remove(id).unwrap_or_default();
        }
    }

    /// Whether `space` is a successor whose genesis does not count, or not
    /// yet: a device since lost made it and nobody of its person's kept
    /// that (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
    /// Nothing in it is valid then, and its state is empty.
    fn does_not_count(&self, space: &SpaceId) -> bool {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| sp.succeeds().is_some() && !sp.validity().valid.contains(&sp.id()))
    }

    /// The state of `space`, a successor that does not count
    /// ([`Self::does_not_count`]), as it stood: by the log of whoever made
    /// it as its genesis pins that, and everyone else's as it is. `None`
    /// where it cannot be worked out here. Kept until more arrives.
    fn as_it_stood(&mut self, space: &SpaceId) -> Option<Arc<State>> {
        let h = self.spaces.get(space)?;
        let sp = h.space.as_ref()?;
        let held = sp.dag().len();
        if let Some((_, st)) = h.stood.as_ref().filter(|(n, _)| *n == held) {
            return Some(st.clone());
        }
        let maker = sp.creator();
        let mut pinned = sp.succession()?.judged_with.clone();
        pinned.retain(|(who, _)| *who == maker);
        let mut logs = plan::pinned_states(&pinned, |w| self.log_of(w))?;
        let others = self.logs.iter().filter(|l| l.identity != maker);
        logs.extend(others.cloned());
        let st = sp.state_at(&sp.dag().heads(), logs, &[]).ok()?;
        let st = Arc::new(st);
        self.spaces.get_mut(space)?.stood = Some((held, st.clone()));
        Some(st)
    }

    /// The spaces whose work `into` stands in place of: the space it
    /// succeeds, unless it is a fresh start, and every successor of that
    /// space, or of `into` itself, that no longer stands.
    fn sources_of(&self, into: &SpaceId) -> Vec<SpaceId> {
        let Some(sp) = self.spaces.get(into).and_then(|h| h.space.as_ref()) else {
            return Vec::new();
        };
        let fresh = sp.succession().is_some_and(|s| s.fresh_start);
        let old = sp.succeeds();
        let mut out = Vec::new();
        if let Some(o) = old.filter(|_| !fresh) {
            if self.spaces.get(&o).is_some_and(|h| h.space.is_some()) {
                out.push(o);
            }
        }
        for (id, h) in &self.spaces {
            let Some(x) = h.space.as_ref() else { continue };
            let sibling = old.is_some() && x.succeeds() == old;
            let returned = x.succeeds() == Some(*into);
            if *id != *into && (sibling || returned) && self.current(id) == *into {
                out.push(*id);
            }
        }
        out
    }

    /// The work this device wrote that `into`, the space that stands, did
    /// not carry (`spaces.md#what-the-successor-does-not-carry`, D106): in
    /// each space it stands in place of, this device's own valid entries
    /// that hold work, in log order, that `into` neither holds nor carried,
    /// and that were not sent again already, but those of which nothing is
    /// left ([`plan::Again::Nothing`]). In a successor that does not count,
    /// those that did as it stood. Empty where `into` is a fresh start, or a
    /// successor whose cut cannot be worked out here.
    pub fn uncarried(&mut self, into: &SpaceId) -> Vec<Uncarried> {
        let mut out = Vec::new();
        let sources = self.sources_of(into);
        let mut stood: HashMap<SpaceId, Arc<State>> = HashMap::new();
        for from in &sources {
            if self.does_not_count(from) {
                stood.extend(self.as_it_stood(from).map(|st| (*from, st)));
            }
        }
        let Some(me) = self.me() else {
            return out;
        };
        if sources.is_empty() {
            return out;
        }
        let is_successor = self.spaces[into]
            .space
            .as_ref()
            .is_some_and(|s| s.succeeds().is_some());
        let carried = match self.carried_into(into) {
            Some(c) => c,
            None if is_successor => return out,
            None => HashSet::new(),
        };
        let here = self.keys.key();
        let ih = &self.spaces[into];
        let Some(is) = ih.space.as_ref() else {
            return out;
        };
        let done: HashSet<String> = ih.notes.posted.values().cloned().collect();
        for from in sources {
            let fh = &self.spaces[&from];
            let Some(fs) = fh.space.as_ref() else {
                continue;
            };
            let origin = |x: &EntryId| -> EntryId {
                fh.notes
                    .posted
                    .get(&hex::encode(x))
                    .and_then(|o| hex32(o))
                    .unwrap_or(*x)
            };
            let valid = &fs.validity().valid;
            let as_stood = stood.get(&from);
            let st: &State = as_stood.map_or(fs.state(), |st| st);
            for x in fs.dag().log_order() {
                let ok = *x != fs.id()
                    && (as_stood.is_some() || valid.contains(x))
                    && fs
                        .entry(x)
                        .is_some_and(|e| {
                            e.author() == me && fs.device_of(e) == here && !e.is_genesis()
                        })
                    && st.is_accepted(x)
                    && !fh.notes.not_work.contains(&hex::encode(x))
                    // control ops alone, a `succeed` among them, are
                    // nobody's work
                    && fs.entry(x).is_some_and(plan::has_work);
                if !ok {
                    continue;
                }
                let o = origin(x);
                if !is.dag().contains(&o)
                    && !carried.contains(&o)
                    && !done.contains(&hex::encode(o))
                {
                    let again = plan::again(fs, st, x, is);
                    if again != plan::Again::Nothing {
                        out.push(Uncarried {
                            from,
                            entry: *x,
                            sendable: again != plan::Again::Cannot,
                        });
                    }
                }
            }
        }
        out
    }

    /// Sends again into `into` the work of this device's that it did not
    /// carry, its person having said so (D106): each entry as one new entry
    /// written now, its application ops as `into` can take them
    /// ([`plan::send_again`]). Returns what was written, to send.
    pub fn send_again(&mut self, into: &SpaceId) -> anyhow::Result<Vec<Vec<u8>>> {
        let me = self.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let here = self.keys.key();
        let mut out = Vec::new();
        {
            let is = self.spaces.get(into).and_then(|h| h.space.as_ref());
            let is = is.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
            anyhow::ensure!(
                is.role_of(&me)
                    .is_some_and(|r| r >= cardinal_space::group::WRITER),
                "your role there no longer lets you write"
            );
        }
        for w in self.uncarried(into) {
            let (from, x) = (w.from, w.entry);
            let stood = match self.does_not_count(&from) {
                true => self.as_it_stood(&from),
                false => None,
            };
            let (fh, ih) = (&self.spaces[&from], &self.spaces[into]);
            let (Some(fs), Some(is)) = (fh.space.as_ref(), ih.space.as_ref()) else {
                continue;
            };
            let origin = fh
                .notes
                .posted
                .get(&hex::encode(x))
                .and_then(|o| hex32(o))
                .unwrap_or(x);
            let origin_hex = hex::encode(origin);
            // one written just before this device stopped, and not noted
            if let Some(hash) = ih.notes.pending.get(&origin_hex) {
                let mine = is.dag().iter().find(|(_, e)| {
                    let ops = e.ops();
                    e.author() == me
                        && is.device_of(e) == here
                        && (0..=ops.len()).any(|n| ops_hash(&ops[..n]) == *hash)
                });
                if let Some((id, _)) = mine {
                    let id = *id;
                    let h = self.spaces.get_mut(into).expect("held");
                    h.notes.posted.insert(hex::encode(id), origin_hex.clone());
                    h.notes.pending.remove(&origin_hex);
                    h.save_notes();
                    continue;
                }
            }
            let st: &State = stood.as_deref().unwrap_or(fs.state());
            // what cannot be taken there stays counted, and is said so
            let plan::Again::Ops(ops) = plan::again(fs, st, &x, is) else {
                continue;
            };
            let ident = self.identity.as_ref().expect("an identity");
            let h = self.spaces.get_mut(into).expect("held");
            h.notes.pending.insert(origin_hex.clone(), ops_hash(&ops));
            h.save_notes();
            let (id, bytes) = h.write_one(ident, &self.keys, ops)?;
            h.notes.posted.insert(hex::encode(id), origin_hex.clone());
            h.notes.pending.remove(&origin_hex);
            h.save_notes();
            self.settle(into);
            out.push(bytes);
        }
        self.count_uncarried();
        Ok(out)
    }
}

/// An entry of this device's work that the space that stands did not carry
/// ([`Core::uncarried`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uncarried {
    /// The space it was written in.
    pub from: SpaceId,
    /// The entry.
    pub entry: EntryId,
    /// Something of it can be sent again there.
    pub sendable: bool,
}

/// What undoing a group change kept after a recovery puts right (D84):
/// whoever it left out, each with the role they had before it, and each
/// role it changed, as `(who, before, after)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Undo {
    /// Whoever the change left out, with the role they had.
    pub out: Vec<([u8; 32], u64)>,
    /// Each role it changed: who, the role before, the role after.
    pub roles: Vec<([u8; 32], u64, u64)>,
}

/// The members a successor of `sp`, the group as it stands now, names to
/// undo `undo`: everyone in it who has not left, with their role, and
/// back whoever the change left out who is not in it again, with the role
/// they had, and back the role before for whoever still has the one the
/// change gave. Refused where nothing is left to undo.
/// What a member left out of a successor is told: an owner left out
/// stepped out of it as they handed it on, as nobody else can leave them
/// out (round 1220c).
fn left_out_words(old: &Space, me: &[u8; 32]) -> String {
    match old.owner() == Some(*me) {
        true => "you handed it on and stepped out of it".to_owned(),
        false => "you were left out of what took its place".to_owned(),
    }
}

/// Whether `new`, handed on from `old`, either names `old`'s owner, as a
/// space handed on does (D311), or leaves them out as they asked: they
/// wrote, in `old`, an ask that its maker take it on, stepping out; its
/// maker owns it; and it names them at no role (round 1220c).
fn stepped_out_as_asked(old: &Space, new: &Space) -> bool {
    let Some(owner) = old.owner() else {
        return true;
    };
    let named = plan::genesis_members(new);
    if named.iter().any(|(w, _)| *w == owner) {
        return true;
    }
    let asked = cardinal_space::shared::take_on_asks(old)
        .into_iter()
        .any(|a| a.member == new.creator() && a.leaving);
    asked && new.owner() == Some(new.creator())
}

pub fn undo_named(sp: &Space, undo: &Undo) -> anyhow::Result<Vec<([u8; 32], u64)>> {
    let mut named: Vec<([u8; 32], u64)> = cardinal_space::group::members(sp)
        .into_iter()
        .filter(|m| !m.left)
        .map(|m| (m.identity, m.role))
        .collect();
    let mut changed = false;
    for (who, role) in &undo.out {
        if !named.iter().any(|(w, _)| w == who) {
            named.push((*who, *role));
            changed = true;
        }
    }
    for (who, before, after) in &undo.roles {
        if let Some(m) = named.iter_mut().find(|(w, r)| w == who && r == after) {
            m.1 = *before;
            changed = true;
        }
    }
    anyhow::ensure!(
        changed,
        "nothing of that change is left to undo: it is as it was"
    );
    Ok(named)
}

impl Core {
    /// The group changes one of `keys` made, keys of this person's removed
    /// as lost or by a recovery, that stand: another device vouched for
    /// them, or the person's `keep` does, their review's among it (D84,
    /// D334). Each as `(old, new)`, the group it left and the one it moved
    /// to, latest first by when this device first held the new one. Whoever
    /// had the device could have made one, so the person is shown each, to
    /// undo.
    pub fn standing_changes_of(&self, keys: &[KeyId]) -> Vec<(SpaceId, SpaceId)> {
        let mut out: Vec<(Option<u64>, SpaceId, SpaceId)> = Vec::new();
        for (id, h) in &self.spaces {
            let group = |s: &&Space| s.profile() == cardinal_space::group::GROUP;
            let Some(to) = h.space.as_ref().filter(group).and_then(|sp| sp.successor()) else {
                continue;
            };
            let ends = self.own_ends(id);
            if ends.iter().any(|e| e.to == to && keys.contains(&e.device)) {
                let seen = self.spaces.get(&to).and_then(|h| h.notes.first_seen_ms);
                out.push((seen, *id, to));
            }
        }
        out.sort_by_key(|(seen, old, _)| (std::cmp::Reverse(*seen), *old));
        out.into_iter().map(|(_, old, to)| (old, to)).collect()
    }

    /// What undoing the change that moved a group to `new` puts right
    /// ([`Undo`]). Refused where it is not held here, or where it handed
    /// the group on: the new owner holds it, and only they can hand it
    /// back.
    pub fn undo_of(&self, new: &SpaceId) -> anyhow::Result<Undo> {
        let me = self
            .me()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let sp = self.spaces.get(new).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that group is not held here"))?;
        let old = sp
            .succeeds()
            .and_then(|o| self.spaces.get(&o)?.space.as_ref());
        let old = old.ok_or_else(|| anyhow::anyhow!("the group it moved from is not held here"))?;
        anyhow::ensure!(
            sp.owner() == Some(me),
            "that group was handed on: its new owner holds it now, and only they can hand it \
             back. Undo cannot take it back"
        );
        let (left_out, roles) = plan::changes(old, sp);
        let out = left_out
            .into_iter()
            .map(|w| (w, old.role_of(&w).unwrap_or(cardinal_space::group::WRITER)))
            .collect();
        Ok(Undo { out, roles })
    }
}
