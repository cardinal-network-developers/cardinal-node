//! A space as one device holds it: sealed and opened entries, epoch keys,
//! validity, and state, kept up to date as entries arrive.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use cardinal_crypto::{HybridKeyPair, HybridPublicKey, SigningKey};
use cardinal_identity::dag::{Dag, Inserted};
use cardinal_identity::{EntryId, IdentityLog, IdentityState, KeyId};

use crate::entry::{
    IdentityId, Profile, SealedEntry, SpaceEntry, SpaceEntryBuilder, SpaceId, SpaceOp, SpaceOpBody,
    Succession, OWNER,
};
use crate::epoch::{EpochId, EpochKey, Keyring};
use crate::state::State;
use crate::validity::{Judge, Member, Validity};
use crate::Error;

/// Counters of how the state was kept up to date.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateStats {
    /// Entries applied incrementally.
    pub appended: u64,
    /// Full recomputations of the state.
    pub recomputed: u64,
}

/// A space held by a device of a member.
pub struct Space {
    id: SpaceId,
    profile: Profile,
    creator: IdentityId,
    dag: Dag<SpaceEntry>,
    sealed: HashMap<EntryId, SealedEntry>,
    /// Other sealed forms of entries held. Only an entry's author can sign
    /// it again, and each signing gives the one entry another sealed form.
    /// Each is kept, as a host that cannot open them keeps them, so that
    /// sets reconcile; the entry is judged and applied once.
    resigned: Vec<(EntryId, SealedEntry)>,
    /// The sealed ids of those forms, to tell a new one by looking it up.
    resigned_ids: HashSet<[u8; 32]>,
    keyring: Keyring,
    judge: Judge,
    state: State,
    /// Each valid entry that no other valid entry descends from: the
    /// parents of the next entry written here.
    valid_heads: BTreeSet<EntryId>,
    current_epoch: Option<(EntryId, EpochId)>,
    stats: UpdateStats,
    /// Every reach list each member ever wrote in their reach node, valid
    /// or not, as entries arrive: what [`crate::relationship::reach_ever`]
    /// gives, without going through the whole history each time a host
    /// asks which tokens it gave here.
    reach_written: HashMap<IdentityId, Vec<crate::relationship::Reach>>,
    /// What the genesis says of the space this one succeeds, if it
    /// succeeds one (`spaces.md#the-successor`).
    succession: Option<Succession>,
    /// The state a successor starts from: the old space's state at the
    /// cut, which its genesis names (`start` field 4). The state of this
    /// space is computed on it. For a light holder, the state at its
    /// checkpoint.
    initial: Option<Arc<State>>,
    /// Where this device starts as a light holder, if it is one
    /// (`state.md#light-holders`).
    light: Option<Light>,
}

/// Where a light holder starts, and what it keeps of what came before
/// (`state.md#light-holders`).
#[derive(Clone, Debug)]
struct Light {
    /// The checkpoint's frontier, sorted.
    frontier: Vec<EntryId>,
    /// The checkpoint entry that names it, if one was written.
    checkpoint: Option<EntryId>,
    /// The state root there.
    root: [u8; 32],
    /// The frontier and its causal past: what the state at the checkpoint
    /// stands for, none of it applied here.
    before: HashSet<EntryId>,
    /// Sealed ids of what is held only by id.
    by_id: HashSet<[u8; 32]>,
    /// Entries that are not before the frontier, and do not descend from
    /// the whole of it, or descend from such an entry. They are not
    /// applied, and are never a parent of what this device writes, as if
    /// they had not arrived.
    tainted: HashSet<EntryId>,
    /// Why the state here may no longer be the state, if it may not.
    stale: Option<Stale>,
    /// A successor's initial state, which the space goes back to when it
    /// is held whole again.
    carried: Option<Arc<State>>,
    /// The hash of the valid entries before the frontier as they were
    /// when this device went light, to check once identity logs are
    /// given again after a restart.
    valid_before: [u8; 32],
    /// Read back after a restart and not yet checked against the identity
    /// logs ([`Space::check_light`]): until then validity changes as the
    /// logs are given, and means nothing yet.
    unchecked: bool,
}

/// Why a light holder's state may no longer be the space's state: what it
/// fetches the whole history for (`state.md#light-holders`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stale {
    /// A valid entry that does not descend from the whole frontier.
    NotAfter(EntryId),
    /// An entry before the frontier started or stopped being valid: a
    /// `keep`, a witness that cites an old head, or a change in an
    /// identity log.
    Validity(EntryId),
    /// The space was succeeded: following it needs the state at the cut.
    Succeeded,
}

/// What a light holder says of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightStatus {
    /// The checkpoint's frontier.
    pub frontier: Vec<EntryId>,
    /// The checkpoint entry, if one was written.
    pub checkpoint: Option<EntryId>,
    /// The state root at the frontier.
    pub root: [u8; 32],
    /// Entries before the frontier, the frontier included.
    pub before: usize,
    /// Of those, how many are held as skeletons.
    pub skeletons: usize,
    /// Sealed forms held by id only.
    pub by_id: usize,
    /// Entries held and not applied (they do not descend from the whole
    /// frontier).
    pub tainted: usize,
    /// Why the state may no longer be the space's, if it may not.
    pub stale: Option<Stale>,
}

/// What a light holder keeps of the history before its checkpoint, to be
/// stored and read back: [`Space::light_parts`], [`Space::restore_light`].
#[derive(Clone, Debug, PartialEq)]
pub struct LightParts {
    /// The checkpoint's frontier.
    pub frontier: Vec<EntryId>,
    /// The checkpoint entry, if one was written.
    pub checkpoint: Option<EntryId>,
    /// The canonical state at the frontier.
    pub state: cardinal_encoding::Record,
    /// The skeletons of the entries before it that are not held whole, in
    /// log order.
    pub skeletons: Vec<SpaceEntry>,
    /// Sealed ids held by id only, sorted.
    pub by_id: Vec<[u8; 32]>,
    /// The hash of the valid entries before the frontier.
    pub valid_before: [u8; 32],
}

/// How a checkpoint compares with what a device holds now
/// (`state.md#checkpoints`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checked {
    /// Its state root is the root of the state at its frontier.
    Holds,
    /// It is not.
    Differs,
    /// It gives no root, or its frontier is not all here, or not all of
    /// what came before is held whole.
    CannotCheck,
    /// The entry is not here, or holds no checkpoint.
    NotACheckpoint,
}

/// The cited head for a new entry by `device`: the last entry in log order
/// at which the key is in effect.
pub fn author_head(log: &IdentityLog, device: &cardinal_identity::KeyId) -> EntryId {
    let st = log.state();
    log.dag()
        .log_order()
        .iter()
        .rev()
        .find(|h| st.is_effective_at(device, h))
        .copied()
        .unwrap_or_else(|| log.id())
}

impl Space {
    /// Creates a space its author owns alone: a genesis entry that names
    /// the author as owner and starts epoch 0, wrapped to each identity
    /// encryption key in `recipients` (for a personal space, the author's
    /// own). Returns the space and the sealed genesis.
    pub fn create(
        profile: Profile,
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        time: Option<u64>,
    ) -> Result<(Space, SealedEntry), Error> {
        let ops = vec![SpaceOp::add_member(author.id(), OWNER)];
        Space::create_with(profile, author, device, recipients, ops, time)
    }

    /// Creates a successor of a space (`spaces.md#the-successor`): a
    /// genesis whose `start` says where it comes from (`from`), starting
    /// the epoch `epoch`, wrapped to each of `recipients`, with `ops` (the
    /// `add_member` ops that name its members). Its state starts from
    /// `initial`, the state at the cut, which `from` names by its blob
    /// reference: the caller encodes it under `epoch`, so that the key
    /// must be chosen first.
    #[allow(clippy::too_many_arguments)]
    pub fn create_successor(
        profile: Profile,
        from: &Succession,
        epoch: EpochKey,
        initial: State,
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(Space, SealedEntry), Error> {
        let start = SpaceOp::start_with(profile, None, from);
        let initial = Some(Arc::new(initial));
        let made = (start, epoch, initial);
        Space::create_full(made, author, device, recipients, ops, time)
    }

    /// Creates a space whose genesis entry holds `start` and then `ops`:
    /// the `add_member` ops that name its first members, its author among
    /// them (`spaces.md#members-and-roles`), and what it starts out with.
    /// A genesis that does not name its own author starts nothing.
    pub fn create_with(
        profile: Profile,
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(Space, SealedEntry), Error> {
        let made = (SpaceOp::start(profile), EpochKey::generate(), None);
        Space::create_full(made, author, device, recipients, ops, time)
    }

    fn create_full(
        (start, epoch, initial): (SpaceOp, EpochKey, Option<Arc<State>>),
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(Space, SealedEntry), Error> {
        let wraps: Vec<_> = recipients.iter().map(|r| epoch.wrap(r)).collect();
        let mut b = SpaceEntryBuilder::genesis(
            author.id(),
            author_head(author, &device.public_key()),
            epoch.id(),
        )
        .op(start)
        .ops(ops)
        .wraps(&wraps);
        if let Some(t) = time {
            b = b.time(t);
        }
        let g = b.sign(device)?;
        let sealed = SealedEntry::seal(&g, &epoch, Some(wraps))?;
        let mut keyring = Keyring::new();
        keyring.add(epoch);
        let mut space = Space::from_genesis(g, keyring, Some(author.state()), initial)?;
        space.sealed.insert(space.id, sealed.clone());
        Ok((space, sealed))
    }

    fn from_genesis(
        g: SpaceEntry,
        keyring: Keyring,
        author: Option<Arc<IdentityState>>,
        initial: Option<Arc<State>>,
    ) -> Result<Space, Error> {
        if !g.is_genesis() {
            return Err(Error::Malformed("not a genesis entry"));
        }
        let (profile, protocol, succession) = g
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                SpaceOpBody::Start {
                    profile,
                    protocol,
                    succession,
                } => Some((*profile, protocol, succession)),
                _ => None,
            })
            .ok_or(Error::Malformed("genesis without start"))?;
        // A space speaks the base its genesis names, or this
        // specification's where it names none, for as long as it lasts
        // (D112). One this software does not know is not accepted, nor read
        // in part (`evolution.md#a-base-a-device-does-not-know`).
        if let Some(base) = protocol.as_ref().and_then(|p| p.bytes_n::<32>(1).ok()) {
            if !cardinal_identity::known_base(&base) {
                return Err(Error::UnknownBase(base));
            }
        }
        let succession = succession
            .succeeds
            .is_some()
            .then(|| (**succession).clone());
        let state = match &initial {
            Some(i) => {
                State::compute_from(profile, Some(i), &Dag::new(), &HashSet::new(), &|_| false)
            }
            None => State::new(profile),
        };
        let mut space = Space {
            id: g.id(),
            profile,
            creator: g.author(),
            dag: Dag::new(),
            sealed: HashMap::new(),
            resigned: Vec::new(),
            resigned_ids: HashSet::new(),
            keyring,
            judge: Judge::new(),
            state,
            valid_heads: BTreeSet::new(),
            current_epoch: None,
            stats: UpdateStats::default(),
            reach_written: HashMap::new(),
            succession,
            initial,
            light: None,
        };
        if let Some(a) = author {
            space.judge.set_state(&space.dag, a);
        }
        space.insert_entry(g);
        Ok(space)
    }

    /// Opens a space from its sealed genesis entry, with this identity's
    /// encryption keys (to open the epoch wrap) and, if it is held, the
    /// evaluated identity log of whoever wrote the genesis. Other authors'
    /// logs are given with [`set_identity`](Self::set_identity).
    pub fn open_genesis(
        sealed: &SealedEntry,
        identity_keys: &[&HybridKeyPair],
        author: Option<Arc<IdentityState>>,
    ) -> Result<Space, Error> {
        let (g, key) = sealed.open(&Keyring::new(), identity_keys)?;
        let mut keyring = Keyring::new();
        keyring.add(key);
        let mut space = Space::from_genesis(g, keyring, author, None)?;
        space.sealed.insert(space.id, sealed.clone());
        Ok(space)
    }

    /// Opens a space from its sealed genesis entry with keys learned
    /// elsewhere: a member added after it was made gets the current key in
    /// the entry that added them, and the earlier ones from rotations.
    pub fn open_genesis_with(
        sealed: &SealedEntry,
        keyring: Keyring,
        author: Option<Arc<IdentityState>>,
    ) -> Result<Space, Error> {
        let key = keyring
            .get(&sealed.epoch())
            .cloned()
            .ok_or(Error::NoEpochKey)?;
        let g = sealed.open_with(&key)?;
        let mut space = Space::from_genesis(g, keyring, author, None)?;
        space.sealed.insert(space.id, sealed.clone());
        Ok(space)
    }

    /// The epoch keys sealed entries give these identity keys: the wraps
    /// for them, and the keys rotations carry, as far back as they go.
    pub fn keys_in(sealed: &[SealedEntry], identity_keys: &[&HybridKeyPair]) -> Keyring {
        let mut ring = Keyring::new();
        for s in sealed {
            let found = s
                .wraps()
                .and_then(|w| EpochKey::open_wraps(w, &s.epoch(), identity_keys));
            if let Some(k) = found {
                ring.add(k);
            }
        }
        loop {
            let before = ring.len();
            for s in sealed {
                let Some(k) = ring.get(&s.epoch()).cloned() else {
                    continue;
                };
                let Ok(e) = s.open_with(&k) else {
                    continue;
                };
                for op in e.ops() {
                    if let SpaceOpBody::Rotate { previous } = op.body() {
                        for (id, b) in previous {
                            let key = EpochKey::from_bytes(*b);
                            if &key.id() == id {
                                ring.add(key);
                            }
                        }
                    }
                }
            }
            if ring.len() == before {
                break;
            }
        }
        ring
    }

    /// The space id.
    pub fn id(&self) -> SpaceId {
        self.id
    }

    /// The profile.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// The identity that wrote the genesis. It owns the space only if the
    /// genesis says so ([`owner`](Self::owner)).
    pub fn creator(&self) -> IdentityId {
        self.creator
    }

    /// The space's one owner: the author of its genesis, if the genesis
    /// names it as owner. A space with no owner, such as a relationship,
    /// has the members its genesis names for good, and they decide together
    /// what an owner would decide alone.
    pub fn owner(&self) -> Option<IdentityId> {
        self.judge.owner()
    }

    /// The opened entries.
    /// Every reach list `who` ever wrote here, as [`crate::relationship::reach_ever`].
    pub fn reach_written_by(&self, who: &IdentityId) -> &[crate::relationship::Reach] {
        self.reach_written
            .get(who)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn dag(&self) -> &Dag<SpaceEntry> {
        &self.dag
    }

    /// An opened entry held whole: not one a light holder keeps only a
    /// [skeleton](SpaceEntry::skeleton) of, which [`dag`](Self::dag) gives.
    pub fn entry(&self, id: &EntryId) -> Option<&SpaceEntry> {
        self.dag.get(id).filter(|e| !e.is_skeleton())
    }

    /// The sealed form of an entry.
    pub fn sealed(&self, id: &EntryId) -> Option<&SealedEntry> {
        self.sealed.get(id)
    }

    /// Every sealed entry held. An entry its author signed again is here
    /// once for each signature.
    pub fn sealed_entries(&self) -> impl Iterator<Item = (&EntryId, &SealedEntry)> {
        let resigned = self.resigned.iter().map(|(id, s)| (id, s));
        self.sealed.iter().chain(resigned)
    }

    /// The heads of what is held to be valid: each valid entry that no
    /// other valid entry descends from, sorted. These are the parents of a
    /// new entry; an entry held to be invalid is never one
    /// (`spaces.md#entries-and-sealed-entries`). The heads of everything
    /// held, valid or not, are [`dag`](Self::dag)`().heads()`.
    pub fn heads(&self) -> Vec<EntryId> {
        self.valid_heads.iter().copied().collect()
    }

    /// The epoch keys held.
    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    /// The current epoch: started by the valid epoch-starting entry last in
    /// log order among those with no epoch-starting descendants.
    pub fn current_epoch(&self) -> Option<EpochId> {
        self.current_epoch.map(|(_, e)| e)
    }

    /// Validity of the entries, and the members.
    pub fn validity(&self) -> &Validity {
        self.judge.validity()
    }

    /// The members: each identity with each role a valid entry gave it.
    pub fn members(&self) -> &[Member] {
        &self.judge.validity().members
    }

    /// The highest role `who` holds, if they are a member.
    pub fn role_of(&self, who: &IdentityId) -> Option<u64> {
        self.judge.validity().role_of(who)
    }

    /// Whether `who` has left: they wrote a valid `leave` that no valid
    /// `add_member` of them descends from. Leaving changes nothing about
    /// what is valid; the others stop sending to someone who left, and
    /// leave them out when the space's keys next change.
    pub fn has_left(&self, who: &IdentityId) -> bool {
        self.judge.has_left(&self.dag, who)
    }

    /// The members who have not left, each once, sorted: whom this space is
    /// still shared with.
    pub fn present(&self) -> Vec<IdentityId> {
        let gone: Vec<IdentityId> = self.left().into_iter().map(|(who, _)| who).collect();
        let mut all = self.validity().identities();
        all.retain(|who| !gone.contains(who));
        all
    }

    /// Every `leave` `who` wrote here, whether it counts or not: one
    /// signed by a key their log has since removed waits for a `keep`.
    pub fn leaves_of(&self, who: &IdentityId) -> &[EntryId] {
        self.judge.leaves_of(who)
    }

    /// Who has left, and the `leave` of theirs that stands.
    pub fn left(&self) -> Vec<(IdentityId, EntryId)> {
        self.judge.standing_leaves(&self.dag)
    }

    /// Whether `who` has accepted the space and not left it since: they
    /// wrote something valid in it, its genesis or anything after. One who
    /// left has taken that back: added again, they accept by an entry that
    /// descends from that addition (`spaces.md#holding-a-space`).
    pub fn accepted_by(&self, who: &IdentityId) -> bool {
        !self.has_left(who) && self.judge.accepted(&self.dag, who)
    }

    /// Whether a member has left since the current epoch began, or began it
    /// and then left: whoever writes next starts a new one, wrapped for
    /// those who stay (`spaces.md#when-to-rotate`).
    pub fn left_since_epoch(&self) -> bool {
        let Some((start, _)) = self.current_epoch else {
            return false;
        };
        let left = self.left();
        left.iter()
            .any(|(_, leave)| !self.dag.is_ancestor(leave, &start))
    }

    /// Whether a member who has not left was added by an entry written
    /// under another epoch than the current one, which the entry that
    /// started the current epoch does not descend from: someone added at
    /// the same time as a rotation, who was never given the key. Whoever
    /// writes next starts a new epoch (`spaces.md#when-to-rotate`). Like
    /// [`left_since_epoch`](Self::left_since_epoch) it is read from the
    /// entries, and is the same on every device that holds the same ones.
    pub fn added_beside_epoch(&self) -> bool {
        let Some((start, epoch)) = self.current_epoch else {
            return false;
        };
        let adds = self.judge.valid_adds();
        adds.iter().any(|(who, add)| {
            let other = self.dag.get(add).is_some_and(|e| e.epoch() != epoch);
            other && !self.dag.is_ancestor_or_self(add, &start) && !self.has_left(who)
        })
    }

    /// Who added `who`: the author of the valid `add_member` of theirs that
    /// comes last in the log, or of the genesis if that is what names
    /// them. An offer of the space comes from this identity, not from
    /// whoever made the space (`spaces.md#holding-a-space`).
    pub fn added_by(&self, who: &IdentityId) -> Option<IdentityId> {
        let adds = self.judge.valid_adds().into_iter();
        let mine = adds.filter(|(added, _)| added == who).map(|(_, add)| add);
        let last = mine.max_by_key(|add| self.dag.position(add));
        match last.and_then(|add| self.dag.get(&add)) {
            Some(entry) => Some(entry.author()),
            None => self.role_of(who).map(|_| self.creator),
        }
    }

    /// Everyone the entries held here name, judged or not: their authors,
    /// whom an `add_member` adds, and whom a successor's genesis says it was
    /// judged with. Someone only offered the space needs their logs to
    /// judge it (`spaces.md#holding-a-space`). Sorted.
    pub fn named_identities(&self) -> Vec<IdentityId> {
        let mut out = Vec::new();
        for id in self.dag.log_order() {
            let Some(e) = self.dag.get(id) else {
                continue;
            };
            out.push(e.author());
            for op in e.ops() {
                match op.body() {
                    SpaceOpBody::AddMember { identity, .. } => out.push(*identity),
                    SpaceOpBody::Start { succession, .. } => {
                        out.extend(succession.judged_with.iter().map(|(w, _)| *w));
                    }
                    _ => {}
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Whether a valid entry of `by`'s added `who` here, with no valid
    /// `leave` of `who`'s descending from it: an `add_member` of theirs, or
    /// the genesis, where `by` wrote it and it names `who`
    /// (`profiles.md#calls-guidance`, "Someone only offered the group").
    /// Any valid leave counts, one that a later addition took back
    /// included: that addition is then the one to look at.
    pub fn added_by_and_not_left(&self, who: &IdentityId, by: &IdentityId) -> bool {
        let validity = self.validity();
        let leaves: Vec<EntryId> = self
            .judge
            .leaves_of(who)
            .iter()
            .filter(|l| validity.is_valid(l))
            .copied()
            .collect();
        let free = |add: &EntryId| !leaves.iter().any(|l| self.dag.is_ancestor_or_self(add, l));
        let by_add = self.judge.valid_adds().into_iter().any(|(added, add)| {
            added == *who && self.dag.get(&add).is_some_and(|e| e.author() == *by) && free(&add)
        });
        // every leave descends from the genesis
        let by_genesis = self.creator == *by
            && validity.is_valid(&self.id)
            && self.judge.genesis_names(who)
            && leaves.is_empty();
        by_add || by_genesis
    }

    /// The members a valid entry added that started the current epoch or
    /// descends from the entry that did: their `add_member` gave them its
    /// key (`spaces.md#when-to-rotate`). Anyone else in the space was a
    /// member when the epoch started, and whether it was wrapped for them
    /// is something only the device that started it knows.
    pub fn added_since_epoch(&self) -> Vec<IdentityId> {
        let Some((start, _)) = self.current_epoch else {
            return Vec::new();
        };
        let adds = self.judge.valid_adds().into_iter();
        let since = adds.filter(|(_, add)| self.dag.is_ancestor_or_self(&start, add));
        let mut who: Vec<IdentityId> = since.map(|(who, _)| who).collect();
        // the genesis starts the first epoch, and names its members itself
        if start == self.id {
            who.extend(self.validity().identities());
        }
        who.sort();
        who.dedup();
        who
    }

    /// The members who were added only after every one of the entries
    /// `since`, and have not left: whoever came to the space after
    /// something was written in it, and reads it all the same.
    pub fn added_after(&self, since: &[EntryId]) -> Vec<IdentityId> {
        let mut late = self.judge.added_after(&self.dag, since);
        late.retain(|who| !self.has_left(who));
        late
    }

    /// The successor that stands, if the space has been succeeded
    /// (`spaces.md#ending-a-space`).
    pub fn successor(&self) -> Option<SpaceId> {
        self.judge.successor(&self.dag)
    }

    /// Whether the space has ended as far as this device has seen: an entry
    /// written now, on everything valid, would descend from the end.
    pub fn ended(&self) -> bool {
        self.judge.closes(&self.dag, &self.heads())
    }

    /// What the genesis says of the space this one succeeds, if it
    /// succeeds one: fields 3, 4 and 6 to 9 of its `start`.
    pub fn succession(&self) -> Option<&Succession> {
        self.succession.as_ref()
    }

    /// The space this one succeeds, if any.
    pub fn succeeds(&self) -> Option<SpaceId> {
        self.succession.as_ref().and_then(|s| s.succeeds)
    }

    /// The state this space started from, if it is a successor.
    pub fn initial_state(&self) -> Option<&State> {
        match &self.light {
            Some(l) => l.carried.as_deref(),
            None => self.initial.as_deref(),
        }
    }

    /// Starts the state from a successor's initial state, the old space's
    /// state at the cut: everything held is applied on it again.
    pub fn set_initial_state(&mut self, initial: State) {
        self.initial = Some(Arc::new(initial));
        self.start_over();
    }

    /// The valid entries that name `successor` in a `succeed`.
    pub fn succeeds_naming(&self, successor: &SpaceId) -> Vec<EntryId> {
        let names = |e: &SpaceEntry| {
            e.ops().iter().any(
                |o| matches!(o.body(), SpaceOpBody::Succeed { successor: s, .. } if s == successor),
            )
        };
        let valid = &self.validity().valid;
        let mut out: Vec<EntryId> = self
            .dag
            .iter()
            .filter(|(id, e)| valid.contains(*id) && names(e))
            .map(|(id, _)| *id)
            .collect();
        out.sort();
        out
    }

    /// Every successor named in a valid `succeed`, whether it stands or
    /// not, sorted.
    pub fn successors_named(&self) -> Vec<SpaceId> {
        let valid = &self.validity().valid;
        let mut out: Vec<SpaceId> = Vec::new();
        for (id, e) in self.dag.iter() {
            if !valid.contains(id) {
                continue;
            }
            for o in e.ops() {
                if let SpaceOpBody::Succeed { successor, .. } = o.body() {
                    out.push(*successor);
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The state at a cut (`spaces.md#the-successor`): the state of the
    /// entries of `cut` and their causal past, and of nothing else here,
    /// judged with `judged_with`, each identity's log as the successor's
    /// genesis pins it. An author with no log among them is judged with
    /// none, and none of its entries count. The reach node of every
    /// identity but `named`, those the successor's genesis names, is left
    /// out. It is the same on every device that holds the cut, whenever
    /// it is worked out. Refused if an entry of the cut is not here.
    pub fn state_at(
        &self,
        cut: &[EntryId],
        judged_with: Vec<Arc<IdentityState>>,
        named: &[IdentityId],
    ) -> Result<State, Error> {
        if cut.iter().any(|x| !self.dag.contains(x)) {
            return Err(Error::NotAllowed("the cut is not all here"));
        }
        if self.light.is_some() {
            return Err(Error::NotAllowed(
                "a light holder holds the history before its checkpoint by id",
            ));
        }
        let mut past = self.dag.ancestors_of(cut);
        past.extend(cut.iter().copied());
        let g = self
            .dag
            .get(&self.id)
            .ok_or(Error::NotAllowed("no genesis"))?;
        let mut sub = Space::from_genesis(g.clone(), Keyring::new(), None, self.initial.clone())?;
        for x in self.dag.log_order() {
            if *x != self.id && past.contains(x) {
                let e = self.dag.get(x).expect("held");
                sub.insert_entry(e.clone());
            }
        }
        sub.set_identities(judged_with);
        let mut st = sub.state;
        st.keep_reach_of(named);
        Ok(st)
    }

    // ------------------------------------------------- checkpoints

    /// The state at `frontier` (`state.md#checkpoints`): the state of the
    /// valid entries that are the frontier or in its causal past, as this
    /// device judges them now. A light holder can tell it only for a
    /// frontier whose past takes in everything before its own checkpoint,
    /// and none of what it holds back, while its checkpoint still holds.
    pub fn state_before(&self, frontier: &[EntryId]) -> Result<State, Error> {
        if frontier.is_empty() || frontier.iter().any(|x| !self.dag.contains(x)) {
            return Err(Error::NotAllowed("the frontier is not all here"));
        }
        let past = self.dag.ancestors_of(frontier);
        let valid = &self.validity().valid;
        let mut set: HashSet<EntryId> = past
            .iter()
            .filter(|x| valid.contains(*x))
            .copied()
            .collect();
        if let Some(l) = &self.light {
            if l.stale.is_some() {
                return Err(Error::NotAllowed(
                    "this device's checkpoint may no longer hold",
                ));
            }
            if !l.before.iter().all(|x| past.contains(x)) {
                return Err(Error::NotAllowed(
                    "the frontier is before this device's checkpoint",
                ));
            }
            if past.iter().any(|x| l.tainted.contains(x)) {
                return Err(Error::NotAllowed(
                    "an entry in its past is not applied here",
                ));
            }
            set.retain(|x| !l.before.contains(x));
        }
        let counts = |x: &EntryId| self.judge.admin_at(&self.dag, x);
        let initial = self.initial.as_deref();
        Ok(State::compute_from(
            self.profile,
            initial,
            &self.dag,
            &set,
            &counts,
        ))
    }

    /// Writes a `checkpoint` (`state.md#checkpoints`) of the state at the
    /// valid heads, on them: its frontier is the entry's own parents.
    /// Returns the new entry's id, its sealed form, and the state it names.
    pub fn write_checkpoint(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        time: Option<u64>,
    ) -> Result<(EntryId, SealedEntry, State), Error> {
        let heads = self.heads();
        let st = self.state_before(&heads)?;
        let op = SpaceOp::checkpoint(&heads, st.root_hash());
        let (id, sealed) = self.write_on(author, device, &heads, vec![op], time)?;
        Ok((id, sealed, st))
    }

    /// The frontier and root of the checkpoint in `entry`, if it holds one.
    pub fn checkpoint_in(&self, entry: &EntryId) -> Option<(Vec<EntryId>, Option<[u8; 32]>)> {
        self.dag
            .get(entry)?
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                SpaceOpBody::Checkpoint { frontier, root, .. } => {
                    let mut f = frontier.clone();
                    f.sort();
                    Some((f, *root))
                }
                _ => None,
            })
    }

    /// Checks the checkpoint in `entry` against what this device holds now
    /// (`state.md#checkpoints`). Validity can change after a checkpoint is
    /// written, so one that held can stop holding.
    pub fn check_checkpoint(&self, entry: &EntryId) -> Checked {
        let Some((frontier, root)) = self.checkpoint_in(entry) else {
            return Checked::NotACheckpoint;
        };
        let Some(root) = root else {
            return Checked::CannotCheck;
        };
        match self.state_before(&frontier) {
            Ok(st) if st.root_hash() == root => Checked::Holds,
            Ok(_) => Checked::Differs,
            Err(_) => Checked::CannotCheck,
        }
    }

    /// The valid entries by `who` that hold a checkpoint, in log order.
    pub fn checkpoints_by(&self, who: &IdentityId) -> Vec<EntryId> {
        let valid = &self.validity().valid;
        self.dag
            .iter()
            .filter(|(id, e)| {
                valid.contains(*id)
                    && e.author() == *who
                    && e.ops()
                        .iter()
                        .any(|o| matches!(o.body(), SpaceOpBody::Checkpoint { .. }))
            })
            .map(|(id, _)| *id)
            .collect()
    }

    // ------------------------------------------------- light holders

    /// What this device is as a light holder, if it is one.
    pub fn light(&self) -> Option<LightStatus> {
        let l = self.light.as_ref()?;
        let skeletons = l
            .before
            .iter()
            .filter(|x| self.dag.get(x).is_some_and(|e| e.is_skeleton()))
            .count();
        Some(LightStatus {
            frontier: l.frontier.clone(),
            checkpoint: l.checkpoint,
            root: l.root,
            before: l.before.len(),
            skeletons,
            by_id: l.by_id.len(),
            tainted: l.tainted.len(),
            stale: l.stale,
        })
    }

    /// Whether a light holder holds a sealed form by id only.
    pub fn holds_by_id(&self, sealed_id: &[u8; 32]) -> bool {
        self.light
            .as_ref()
            .is_some_and(|l| l.by_id.contains(sealed_id))
    }

    /// The sealed ids a light holder holds by id only.
    pub fn held_by_id(&self) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = self
            .light
            .as_ref()
            .map(|l| l.by_id.iter().copied().collect())
            .unwrap_or_default();
        out.sort();
        out
    }

    /// Starts again as a light holder (`state.md#light-holders`) from the
    /// state at `frontier`, which this device works out from what it
    /// holds: the whole history, or the state at its last checkpoint and
    /// everything since. `checkpoint`, if given, is an entry of this
    /// person's whose checkpoint names that frontier and state root, and
    /// is refused otherwise. Of the entries before the frontier it keeps
    /// whole the genesis, the frontier itself, every one that carries
    /// wraps or starts an epoch, every `succeed` and `keep` (the trail),
    /// and every one no entry signed by another key descends from; of the
    /// rest a
    /// [skeleton](SpaceEntry::skeleton) and their sealed ids. Returns the
    /// state root.
    pub fn go_light(
        &mut self,
        frontier: &[EntryId],
        checkpoint: Option<EntryId>,
    ) -> Result<[u8; 32], Error> {
        if self.judge.successor(&self.dag).is_some() {
            return Err(Error::NotAllowed("the space has been succeeded"));
        }
        let st = self.state_before(frontier)?;
        let root = st.root_hash();
        // The state there as a device starting from it reads it: every
        // node carried, as from a successor's initial state.
        let st = State::from_canonical(self.profile, &st.canonical())?;
        let mut frontier = frontier.to_vec();
        frontier.sort();
        frontier.dedup();
        if let Some(c) = checkpoint {
            match self.checkpoint_in(&c) {
                Some((f, Some(r))) if f == frontier && r == root => {}
                _ => return Err(Error::Mismatch("checkpoint")),
            }
        }
        let before = self.dag.ancestors_of(&frontier);
        let (carried, mut by_id) = match self.light.take() {
            Some(l) => (l.carried, l.by_id),
            None => (self.initial.clone(), HashSet::new()),
        };
        // and the trail (`spaces.md#following`): a `succeed`, and a `keep`
        // that may list one, are given whole to whoever holds either space
        let trail = |e: &SpaceEntry| {
            e.ops().iter().any(|o| {
                matches!(
                    o.body(),
                    SpaceOpBody::Succeed { .. } | SpaceOpBody::Keep { .. }
                )
            })
        };
        let whole = |id: &EntryId, e: &SpaceEntry, frontier: &[EntryId]| {
            e.is_genesis()
                || e.wraps_hash().is_some()
                || e.starts_epoch()
                || frontier.contains(id)
                || trail(e)
        };
        let held_elsewhere = self.built_on_by_another_key();
        for x in &before {
            let e = self.dag.get(x).expect("before is here");
            if e.is_skeleton() || whole(x, e, &frontier) || !held_elsewhere.contains(x) {
                continue;
            }
            let skeleton = e.skeleton();
            *self.dag.get_mut(x).expect("here") = skeleton;
            if let Some(s) = self.sealed.remove(x) {
                by_id.insert(s.sealed_id());
            }
        }
        let mut resigned = Vec::new();
        for (id, s) in std::mem::take(&mut self.resigned) {
            if self.dag.get(&id).is_some_and(|e| e.is_skeleton()) {
                let sid = s.sealed_id();
                self.resigned_ids.remove(&sid);
                by_id.insert(sid);
            } else {
                resigned.push((id, s));
            }
        }
        self.resigned = resigned;
        let valid_before = self.hash_valid_before(&before);
        self.light = Some(Light {
            frontier,
            checkpoint,
            root,
            before,
            by_id,
            tainted: HashSet::new(),
            stale: None,
            carried,
            valid_before,
            unchecked: false,
        });
        self.initial = Some(Arc::new(st));
        self.taint_all();
        self.start_over();
        Ok(root)
    }

    /// What a light holder keeps of the history before its checkpoint, to
    /// be stored: [`restore_light`](Self::restore_light) reads it back.
    pub fn light_parts(&self) -> Option<LightParts> {
        let l = self.light.as_ref()?;
        let skeletons = self
            .dag
            .log_order()
            .iter()
            .filter_map(|x| self.dag.get(x).filter(|e| e.is_skeleton()).cloned())
            .collect();
        let state = self
            .initial
            .as_deref()
            .expect("a light holder starts somewhere");
        Some(LightParts {
            frontier: l.frontier.clone(),
            checkpoint: l.checkpoint,
            state: state.canonical(),
            skeletons,
            by_id: self.held_by_id(),
            valid_before: l.valid_before,
        })
    }

    /// Takes up again what [`light_parts`](Self::light_parts) kept, after
    /// the sealed entries held whole have been received, and before the
    /// identity logs are given: the skeletons go in, and the state starts
    /// from the checkpoint. Once the logs are given,
    /// [`check_light`](Self::check_light) finds whether what came before
    /// is still valid as it was.
    pub fn restore_light(&mut self, parts: LightParts) -> Result<(), Error> {
        // Everything is checked before anything changes: refused, the
        // space is as it was.
        let st = State::from_canonical(self.profile, &parts.state)?;
        if parts.skeletons.iter().any(|e| e.space() != self.id) {
            return Err(Error::WrongSpace);
        }
        let mut frontier = parts.frontier;
        frontier.sort();
        frontier.dedup();
        // here, or waiting here for what came before it, or a skeleton
        let named = |x: &EntryId| {
            self.dag.contains(x)
                || self.dag.is_held(x)
                || parts.skeletons.iter().any(|e| e.id() == *x)
        };
        if frontier.is_empty() || !frontier.iter().all(named) {
            return Err(Error::NotAllowed("the frontier is not all here"));
        }
        for e in parts.skeletons {
            self.insert_entry(e);
        }
        if frontier.iter().any(|x| !self.dag.contains(x)) {
            // a skeleton waits for a parent nothing here holds
            return Err(Error::NotAllowed(
                "the history before the frontier is not all here",
            ));
        }
        let before = self.dag.ancestors_of(&frontier);
        self.light = Some(Light {
            frontier,
            checkpoint: parts.checkpoint,
            root: st.root_hash(),
            before,
            by_id: parts.by_id.into_iter().collect(),
            tainted: HashSet::new(),
            stale: None,
            carried: self.initial.take(),
            valid_before: parts.valid_before,
            unchecked: true,
        });
        self.initial = Some(Arc::new(st));
        self.taint_all();
        self.start_over();
        Ok(())
    }

    /// Checks, once the identity logs are given, that the entries before a
    /// light holder's checkpoint are valid as they were when it went
    /// light, and marks its state stale if they are not; and that no entry
    /// it holds back is valid, and that the space has not been succeeded.
    pub fn check_light(&mut self) {
        let Some(l) = self.light.as_ref() else {
            return;
        };
        let now = self.hash_valid_before(&l.before);
        let stale = if now != l.valid_before {
            let any = l.frontier[0];
            Some(Stale::Validity(any))
        } else {
            let valid = &self.validity().valid;
            l.tainted
                .iter()
                .find(|x| valid.contains(*x))
                .map(|x| Stale::NotAfter(*x))
        };
        let succeeded = self.judge.successor(&self.dag).is_some();
        let l = self.light.as_mut().expect("light");
        l.unchecked = false;
        if l.stale.is_none() {
            l.stale = stale.or(succeeded.then_some(Stale::Succeeded));
        }
    }

    /// Whether every entry before a light holder's checkpoint is held whole
    /// again, so that it can go back to being a full holder.
    pub fn whole_again(&self) -> bool {
        self.light.as_ref().is_some_and(|l| {
            l.before
                .iter()
                .all(|x| self.dag.get(x).is_some_and(|e| !e.is_skeleton()))
        })
    }

    /// Goes back to being a full holder, once [`whole_again`](Self::whole_again):
    /// the state is worked out from the whole history again.
    pub fn go_full(&mut self) -> Result<(), Error> {
        if self.light.is_none() {
            return Ok(());
        }
        if !self.whole_again() {
            return Err(Error::NotAllowed("not all of the history is here"));
        }
        let l = self.light.take().expect("light");
        self.initial = l.carried;
        self.start_over();
        Ok(())
    }

    /// The entries that an entry signed by another key descends from:
    /// whoever wrote that one held them whole. A light holder keeps whole
    /// what nobody else is known to hold, such as what it wrote itself and
    /// has not yet seen built on.
    fn built_on_by_another_key(&self) -> HashSet<EntryId> {
        // the signers of each entry's descendants: none, one, or many
        #[derive(Clone, Copy, PartialEq)]
        enum Below {
            None,
            One(cardinal_identity::KeyId),
            Many,
        }
        let join = |a: Below, b: Below| match (a, b) {
            (Below::None, x) | (x, Below::None) => x,
            (Below::One(k), Below::One(j)) if k == j => Below::One(k),
            _ => Below::Many,
        };
        let mut below: HashMap<EntryId, Below> = HashMap::new();
        let mut out = HashSet::new();
        for x in self.dag.log_order().iter().rev() {
            let mut b = Below::None;
            for c in self.dag.children(x) {
                let signer = self.dag.get(c).expect("here").signer();
                b = join(b, join(Below::One(signer), below[c]));
            }
            let mine = self.dag.get(x).expect("here").signer();
            let covered = match b {
                Below::None => false,
                Below::One(k) => k != mine,
                Below::Many => true,
            };
            if covered {
                out.insert(*x);
            }
            below.insert(*x, b);
        }
        out
    }

    /// The hash of which of `before` are valid now.
    fn hash_valid_before(&self, before: &HashSet<EntryId>) -> [u8; 32] {
        let valid = &self.validity().valid;
        let mut ids: Vec<&EntryId> = before.iter().filter(|x| valid.contains(*x)).collect();
        ids.sort();
        let mut h = blake3::Hasher::new();
        for x in ids {
            h.update(x);
        }
        *h.finalize().as_bytes()
    }

    /// Notes, for a light holder, whether an entry that has just arrived is
    /// held back: one that is not before its checkpoint, and that does not
    /// descend from the whole frontier or descends from one held back.
    fn taint(&mut self, x: &EntryId) {
        let Some(l) = self.light.as_ref() else {
            return;
        };
        if l.before.contains(x) {
            return;
        }
        let parents = self.dag.parents(x);
        let from_held_back = parents.iter().any(|p| l.tainted.contains(p));
        let after = l.frontier.iter().all(|f| self.dag.is_ancestor(f, x));
        if from_held_back || !after {
            self.light.as_mut().expect("light").tainted.insert(*x);
        }
    }

    /// [`taint`](Self::taint), for every entry held.
    fn taint_all(&mut self) {
        let order: Vec<EntryId> = self.dag.log_order().to_vec();
        if let Some(l) = self.light.as_mut() {
            l.tainted.clear();
        }
        for x in &order {
            self.taint(x);
        }
    }

    /// Notes, for a light holder, what a change of validity means for it:
    /// an entry before its checkpoint that started or stopped being valid,
    /// a valid entry it holds back, or a succession.
    fn light_saw(&mut self, changed: &[EntryId]) {
        let Some(l) = self.light.as_ref() else {
            return;
        };
        if l.stale.is_some() || l.unchecked || changed.is_empty() {
            return;
        }
        let valid = &self.validity().valid;
        let stale = changed.iter().find_map(|x| {
            if l.before.contains(x) {
                Some(Stale::Validity(*x))
            } else if l.tainted.contains(x) && valid.contains(x) {
                Some(Stale::NotAfter(*x))
            } else {
                None
            }
        });
        let stale = stale.or_else(|| {
            let names = |x: &EntryId| {
                self.dag.get(x).is_some_and(|e| {
                    e.ops()
                        .iter()
                        .any(|o| matches!(o.body(), SpaceOpBody::Succeed { .. }))
                })
            };
            changed
                .iter()
                .any(names)
                .then_some(Stale::Succeeded)
                .filter(|_| self.judge.successor(&self.dag).is_some())
        });
        if let Some(why) = stale {
            self.light.as_mut().expect("light").stale = Some(why);
        }
    }

    /// The judge, for what it found beyond [`validity`](Self::validity).
    pub fn judge(&self) -> &Judge {
        &self.judge
    }

    /// The state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// How updates were made.
    pub fn stats(&self) -> UpdateStats {
        self.stats
    }

    /// Takes the evaluated identity log of an author, as this device holds
    /// it now. The signatures of that author's entries are judged again,
    /// and with them whatever rested on them.
    pub fn set_identity(&mut self, state: Arc<IdentityState>) {
        let changed = self.judge.set_state(&self.dag, state);
        self.light_saw(&changed);
        self.took(None, changed);
    }

    /// [`set_identity`](Self::set_identity) for several authors at once,
    /// bringing the state up to date once at the end.
    pub fn set_identities(&mut self, states: impl IntoIterator<Item = Arc<IdentityState>>) {
        let mut changed = false;
        for state in states {
            let moved = self.judge.set_state(&self.dag, state);
            self.light_saw(&moved);
            changed |= !moved.is_empty();
        }
        if changed {
            self.start_over();
        }
    }

    /// Opens and adds a sealed entry. Returns what the graph did with it.
    pub fn receive(
        &mut self,
        sealed: SealedEntry,
        identity_keys: &[&HybridKeyPair],
    ) -> Result<Inserted, Error> {
        let (e, key) = sealed.open(&self.keyring, identity_keys)?;
        if e.space() != self.id {
            return Err(Error::WrongSpace);
        }
        self.keyring.add(key);
        self.learn_keys(&e);
        let id = e.id();
        if let Some(held) = self.sealed.get(&id) {
            // The entry is here already, under the same key: its id says
            // who signed it. This is its author's signature made again,
            // which means the same. The sealed form is kept, and nothing
            // is judged again.
            let sid = sealed.sealed_id();
            // Looked up, not compared with each form kept: that hashed
            // every one of them again for every one that came.
            if held.sealed_id() != sid && self.resigned_ids.insert(sid) {
                self.resigned.push((id, sealed));
            }
            return Ok(Inserted::Duplicate);
        }
        // A light holder fetching back what it held by id: the whole entry
        // takes its skeleton's place. Nothing is judged or applied again.
        if let Some(held) = self.dag.get_mut(&id).filter(|h| h.is_skeleton()) {
            *held = e;
            if let Some(l) = self.light.as_mut() {
                l.by_id.remove(&sealed.sealed_id());
            }
            self.sealed.insert(id, sealed);
            return Ok(Inserted::Duplicate);
        }
        self.sealed.insert(id, sealed);
        Ok(self.insert_entry(e))
    }

    fn learn_keys(&mut self, e: &SpaceEntry) {
        for op in e.ops() {
            if let SpaceOpBody::Rotate { previous } = op.body() {
                for (id, k) in previous {
                    let key = EpochKey::from_bytes(*k);
                    if &key.id() == id {
                        self.keyring.add(key);
                    }
                }
            }
        }
    }

    /// Adds an opened entry (already checked against its sealed form). It is
    /// judged once it and its ancestors are all here.
    pub fn insert_entry(&mut self, e: SpaceEntry) -> Inserted {
        let id = e.id();
        let r = self.dag.insert(id, e.parents().to_vec(), e);
        if let Inserted::Added(added) = &r {
            for x in added {
                let e = self.dag.get(x).expect("added");
                let given = crate::relationship::reach_written(e);
                if !given.is_empty() {
                    self.reach_written
                        .entry(e.author())
                        .or_default()
                        .extend(given);
                }
            }
            for x in added {
                self.taint(x);
                let changed = self.judge.arrive(&self.dag, x);
                self.light_saw(&changed);
                self.took(Some(x), changed);
            }
        }
        r
    }

    /// Brings the state up to date after validity changed for `changed`,
    /// on the arrival of `new` or, without one, a change of signatures.
    fn took(&mut self, new: Option<&EntryId>, changed: Vec<EntryId>) {
        match (new, changed.as_slice()) {
            // Nothing valid changed: an entry that does not count, or an
            // identity log that grew without changing which keys do.
            (_, []) => {}
            // Valid, and not applied here: as if it had not arrived.
            (Some(id), [only]) if only == id && !self.applies(id) => {}
            // The new entry is valid and nothing else moved.
            (Some(id), [only]) if only == id => {
                let e = self.dag.get(id).expect("entry");
                let behind = |h: &EntryId| e.parents().contains(h) || self.dag.is_ancestor(h, id);
                let after_all = self.valid_heads.iter().all(behind);
                let left: BTreeSet<EntryId> = self
                    .valid_heads
                    .iter()
                    .filter(|h| !behind(h))
                    .copied()
                    .collect();
                self.valid_heads = left;
                self.valid_heads.insert(*id);
                if after_all {
                    // It descends from everything applied, so it comes last
                    // in log order among what is valid.
                    let counts = |x: &EntryId| self.judge.admin_at(&self.dag, x);
                    self.state.append(&self.dag, e, &counts);
                    if e.starts_epoch() {
                        self.current_epoch = Some((*id, e.epoch()));
                    }
                    self.stats.appended += 1;
                } else {
                    self.recompute_state();
                }
            }
            // Entries that were here started or stopped being valid.
            _ => self.start_over(),
        }
    }

    fn start_over(&mut self) {
        self.valid_heads = self.compute_valid_heads();
        self.recompute_state();
    }

    fn recompute_state(&mut self) {
        self.stats.recomputed += 1;
        let initial = self.initial.as_deref();
        let counts = |x: &EntryId| self.judge.admin_at(&self.dag, x);
        let valid = &self.validity().valid;
        self.state = match &self.light {
            None => State::compute_from(self.profile, initial, &self.dag, valid, &counts),
            Some(_) => {
                let applied: HashSet<EntryId> =
                    valid.iter().filter(|x| self.applies(x)).copied().collect();
                State::compute_from(self.profile, initial, &self.dag, &applied, &counts)
            }
        };
        self.current_epoch = self.compute_epoch();
    }

    /// Whether an entry's ops are applied to the state here: all of them,
    /// but for a light holder, those before its checkpoint, which the
    /// state there stands for, and those it holds back.
    fn applies(&self, x: &EntryId) -> bool {
        self.light
            .as_ref()
            .is_none_or(|l| !l.before.contains(x) && !l.tainted.contains(x))
    }

    /// Each valid entry that no other valid entry descends from.
    fn compute_valid_heads(&self) -> BTreeSet<EntryId> {
        let valid = &self.validity().valid;
        let held_back = |x: &EntryId| self.light.as_ref().is_some_and(|l| l.tainted.contains(x));
        let mut heads = BTreeSet::new();
        // entries that a valid entry descends from
        let mut behind: HashSet<EntryId> = HashSet::new();
        for x in self.dag.log_order().iter().rev() {
            let is_valid = valid.contains(x) && !held_back(x);
            let covered = behind.contains(x);
            if is_valid && !covered {
                heads.insert(*x);
            }
            if is_valid || covered {
                behind.extend(self.dag.parents(x).iter().copied());
            }
        }
        heads
    }

    fn compute_epoch(&self) -> Option<(EntryId, EpochId)> {
        let starters: Vec<EntryId> = self
            .dag
            .log_order()
            .iter()
            .filter(|x| {
                self.validity().is_valid(x) && self.dag.get(x).is_some_and(|e| e.starts_epoch())
            })
            .copied()
            .collect();
        starters
            .iter()
            .rfind(|s| !starters.iter().any(|t| self.dag.is_ancestor(s, t)))
            .map(|s| (*s, self.dag.get(s).expect("entry").epoch()))
    }

    /// Whether the current epoch was wrapped for the identity encryption
    /// key `key`. If it was not, the epoch began before the identity moved
    /// to `key`, so a device removed since can still read it, and the next
    /// write must start a new one (`spaces.md#when-to-rotate`).
    pub fn epoch_wrapped_for(&self, key: &HybridKeyPair) -> bool {
        let Some((entry, epoch)) = self.current_epoch else {
            return true;
        };
        match self.sealed.get(&entry).and_then(SealedEntry::wraps) {
            Some(wraps) => EpochKey::open_wraps(wraps, &epoch, &[key]).is_some(),
            None => true,
        }
    }

    /// The entry that started the current epoch, and who wrote it.
    pub fn epoch_started_by(&self) -> Option<(EntryId, IdentityId)> {
        let (entry, _) = self.current_epoch?;
        Some((entry, self.dag.get(&entry)?.author()))
    }

    /// Whether `key` wrote something that no other key of its identity
    /// built on. Once the key is removed such an entry counts only if
    /// witnessed (`spaces.md#authors`), and a write by another of the
    /// identity's keys on the valid heads does that. Other members building
    /// on an entry does not save it.
    pub fn has_unwitnessed(&self, key: &KeyId) -> bool {
        self.judge.unwitnessed_work(&self.dag, key)
    }

    /// How many entries by the removed `key` do not count, for want of a
    /// witness.
    pub fn unwitnessed_by(&self, key: &KeyId) -> usize {
        let by_key = |x: &&EntryId| self.dag.get(x).is_some_and(|e| e.signer() == *key);
        self.validity().unwitnessed.iter().filter(by_key).count()
    }

    /// Writes an entry with `ops` under the current epoch, with the valid
    /// heads as parents. Returns the sealed entry to store and sync.
    pub fn write(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<SealedEntry, Error> {
        Ok(self.write_entry(author, device, ops, time)?.1)
    }

    /// [`write`](Self::write), returning the new entry's id as well.
    pub fn write_entry(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(EntryId, SealedEntry), Error> {
        let heads = self.heads();
        self.write_on(author, device, &heads, ops, time)
    }

    /// Writes `keep` ops (`spaces.md#authors`) on every head of the graph,
    /// valid or set aside: what a person keeps of a removed device's work
    /// may be all there is, the genesis included, as after a recovery that
    /// kept none of their keys. It is sealed under the epoch of a head
    /// whose key is held, the current one if there is one.
    pub fn write_keeps(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        ops: Vec<SpaceOp>,
    ) -> Result<(EntryId, SealedEntry), Error> {
        if !ops
            .iter()
            .all(|o| matches!(o.body(), SpaceOpBody::Keep { .. }))
        {
            return Err(Error::NotAllowed("only keeps"));
        }
        let parents = self.dag.heads();
        if parents.is_empty() {
            return Err(Error::NotAllowed("nothing here to build on"));
        }
        let epoch = self
            .current_epoch()
            .filter(|e| self.keyring.get(e).is_some())
            .or_else(|| {
                parents
                    .iter()
                    .filter_map(|p| self.dag.get(p).map(|e| e.epoch()))
                    .find(|e| self.keyring.get(e).is_some())
            })
            .ok_or(Error::NoEpochKey)?;
        let key = self.keyring.get(&epoch).cloned().ok_or(Error::NoEpochKey)?;
        let e = SpaceEntryBuilder::new(
            self.id,
            &parents,
            author.id(),
            author_head(author, &device.public_key()),
            epoch,
        )
        .ops(ops)
        .sign(device)?;
        let id = e.id();
        let sealed = SealedEntry::seal(&e, &key, None)?;
        self.sealed.insert(id, sealed.clone());
        self.insert_entry(e);
        Ok((id, sealed))
    }

    /// Writes an entry with `ops` that does not descend from any of
    /// `exclude`: its parents are the latest valid entries that are not
    /// descendants of them (or them). The entry is concurrent with each
    /// of `exclude`, so its `set`s do not supersede theirs and its deletes
    /// yield to them: for a change made without having seen theirs.
    ///
    /// Refused (`NotAllowed`) when no such parents exist, or when the
    /// current epoch started in an entry the new one would not descend
    /// from (it must be encrypted under the epoch current in its past).
    pub fn write_concurrent(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        exclude: &[EntryId],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(EntryId, SealedEntry), Error> {
        let parents = self.latest_excluding(exclude);
        if parents.is_empty() {
            return Err(Error::NotAllowed("no parents outside the excluded entries"));
        }
        let (starter, _) = self.current_epoch.ok_or(Error::NoEpochKey)?;
        if !parents
            .iter()
            .any(|p| self.dag.is_ancestor_or_self(&starter, p))
        {
            return Err(Error::NotAllowed(
                "the current epoch starts after the excluded entries",
            ));
        }
        self.write_on(author, device, &parents, ops, time)
    }

    /// The latest valid entries that are neither one of `exclude` nor
    /// descend from one: the valid heads of the graph with `exclude` and
    /// everything after them removed.
    pub fn latest_excluding(&self, exclude: &[EntryId]) -> Vec<EntryId> {
        let mut gone: HashSet<EntryId> = HashSet::new();
        for x in exclude.iter().filter(|x| self.dag.contains(x)) {
            gone.insert(*x);
            gone.extend(self.dag.descendants(x));
        }
        // Step back from the valid heads, past what is excluded and what is
        // not valid, to the first valid entries behind them.
        let valid = &self.validity().valid;
        let mut kept: Vec<EntryId> = Vec::new();
        let mut seen: HashSet<EntryId> = HashSet::new();
        let mut todo: Vec<EntryId> = self.heads();
        while let Some(x) = todo.pop() {
            if !seen.insert(x) {
                continue;
            }
            if gone.contains(&x) || !valid.contains(&x) {
                todo.extend_from_slice(self.dag.parents(&x));
            } else {
                kept.push(x);
            }
        }
        let mut out: Vec<EntryId> = kept
            .iter()
            .filter(|c| !kept.iter().any(|k| self.dag.is_ancestor(c, k)))
            .copied()
            .collect();
        out.sort();
        out
    }

    /// Whether a new entry on `parents` may be written: there is something
    /// valid to build on, and the space has not ended there. Into a space
    /// that has ended software writes only what witnesses or keeps its own
    /// person's work, an empty entry or a `keep`: those count by their
    /// signature alone, without being valid there
    /// (`spaces.md#ending-a-space`).
    fn may_write(&self, parents: &[EntryId], only_keeps: bool) -> Result<(), Error> {
        if parents.is_empty() {
            return Err(Error::NotAllowed("nothing valid here to build on"));
        }
        if !only_keeps && self.judge.closes(&self.dag, parents) {
            return Err(Error::NotAllowed("the space has ended"));
        }
        Ok(())
    }

    fn write_on(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        parents: &[EntryId],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(EntryId, SealedEntry), Error> {
        let keeps = |o: &SpaceOp| matches!(o.body(), SpaceOpBody::Keep { .. });
        self.may_write(parents, ops.iter().all(keeps))?;
        let epoch = self.current_epoch().ok_or(Error::NoEpochKey)?;
        let key = self.keyring.get(&epoch).cloned().ok_or(Error::NoEpochKey)?;
        let mut b = SpaceEntryBuilder::new(
            self.id,
            parents,
            author.id(),
            author_head(author, &device.public_key()),
            epoch,
        )
        .ops(ops);
        if let Some(t) = time {
            b = b.time(t);
        }
        let e = b.sign(device)?;
        let id = e.id();
        let sealed = SealedEntry::seal(&e, &key, None)?;
        self.sealed.insert(id, sealed.clone());
        self.insert_entry(e);
        Ok((id, sealed))
    }

    /// Adds members in one entry, with the current epoch key wrapped for each
    /// one added (`spaces.md#distribution`), together with `ops`. Every
    /// member reads a space's whole history (D111), so an addition starts
    /// no epoch: the one added walks back from the current key through the
    /// keys each `rotate` carries.
    pub fn add_members(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        added: &[(IdentityId, u64, &HybridPublicKey)],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<SealedEntry, Error> {
        let mut all: Vec<SpaceOp> = added
            .iter()
            .map(|(id, role, _)| SpaceOp::add_member(*id, *role))
            .collect();
        all.extend(ops);
        let heads = self.heads();
        self.may_write(&heads, false)?;
        let epoch = self.current_epoch().ok_or(Error::NoEpochKey)?;
        let key = self.keyring.get(&epoch).cloned().ok_or(Error::NoEpochKey)?;
        let wraps: Vec<_> = added.iter().map(|(_, _, k)| key.wrap(k)).collect();
        let mut b = SpaceEntryBuilder::new(
            self.id,
            &heads,
            author.id(),
            author_head(author, &device.public_key()),
            epoch,
        )
        .ops(all)
        .wraps(&wraps);
        if let Some(t) = time {
            b = b.time(t);
        }
        let e = b.sign(device)?;
        let sealed = SealedEntry::seal(&e, &key, Some(wraps))?;
        self.sealed.insert(e.id(), sealed.clone());
        self.insert_entry(e);
        Ok(sealed)
    }

    /// Starts a new epoch wrapped to each member identity's encryption key
    /// in `recipients`, carrying the keys of the epochs it supersedes,
    /// always (D111), together with `ops`.
    pub fn rotate(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(SealedEntry, EpochKey), Error> {
        let (_, sealed, key) = self.rotate_entry(author, device, recipients, ops, time)?;
        Ok((sealed, key))
    }

    /// [`rotate`](Self::rotate), returning the new entry's id as well.
    pub fn rotate_entry(
        &mut self,
        author: &IdentityLog,
        device: &SigningKey,
        recipients: &[&HybridPublicKey],
        ops: Vec<SpaceOp>,
        time: Option<u64>,
    ) -> Result<(EntryId, SealedEntry, EpochKey), Error> {
        let new = EpochKey::generate();
        let heads = self.heads();
        self.may_write(&heads, false)?;
        // epochs current in the causal past: starters with no starter
        // descendant among the new entry's ancestors
        let past: HashSet<EntryId> = self.dag.ancestors_of(&heads);
        let starters: Vec<EntryId> = past
            .iter()
            .filter(|x| {
                self.validity().is_valid(x) && self.dag.get(x).is_some_and(|e| e.starts_epoch())
            })
            .copied()
            .collect();
        let mut previous = Vec::new();
        for s in &starters {
            if starters.iter().any(|t| self.dag.is_ancestor(s, t)) {
                continue;
            }
            let ep = self.dag.get(s).expect("entry").epoch();
            if let Some(k) = self.keyring.get(&ep) {
                previous.push(k.clone());
            }
        }
        let refs: Vec<&EpochKey> = previous.iter().collect();
        let wraps: Vec<_> = recipients.iter().map(|r| new.wrap(r)).collect();
        let mut b = SpaceEntryBuilder::new(
            self.id,
            &heads,
            author.id(),
            author_head(author, &device.public_key()),
            new.id(),
        )
        // The `rotate` goes after the ops it was asked to carry: their
        // writer numbered them, and worked out the ids of the nodes they
        // make, from the first of them. An op put in front would move
        // every index and every node id by one.
        .ops(ops)
        .op(SpaceOp::rotate(&refs))
        .wraps(&wraps);
        if let Some(t) = time {
            b = b.time(t);
        }
        let e = b.sign(device)?;
        let id = e.id();
        let sealed = SealedEntry::seal(&e, &new, Some(wraps))?;
        self.keyring.add(new.clone());
        self.sealed.insert(id, sealed.clone());
        self.insert_entry(e);
        Ok((id, sealed, new))
    }
}
