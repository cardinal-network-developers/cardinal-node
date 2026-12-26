//! A member who cannot open an epoch
//! (`spaces.md#a-member-who-cannot-open-an-epoch`, D144).
//!
//! Wraps name no one, so only the member left out of an epoch can tell that
//! they were. A device is **locked out** of an epoch when it holds the
//! sealed entry that starts it, none of whose wraps gives a key with the
//! epoch's id, and it holds no key of an epoch that supersedes it. From
//! outside, a sealed entry that starts an epoch and one that adds a member
//! under it look alike: both carry wraps under an epoch this device has no
//! key for. Either says the same, that this device holds an epoch it cannot
//! open. A superseding key it held would carry this one's, so with
//! everything held there is nothing more to check.
//!
//! **Judged once synced.** A device in the middle of a sync can hold a
//! member's addition under a new epoch before the entry that started it,
//! which may well be wrapped for it. So a device takes itself to be locked
//! out only once a reconciliation of the space with a peer has ended and
//! the entries it learned of are here ([`Core::judge_locked_out`] with
//! `settled`), and its person's own log, which gives the keys epochs are
//! wrapped for, has been brought up to date after that (`locked_out.rs` of
//! the service). Anything else that arrives may only end it: a key never
//! comes by mistake.
//!
//! **What it does.** It tells its person, in `status`, which space and
//! since when, kept on disk (`locked-out.json` beside the space, a local
//! file: `{"epoch": hex, "since": ms}`). It sets field 3 of its person's
//! reach node to the newest such epoch, in an entry written under the
//! newest epoch it holds, on the heads it can open, and starting no epoch
//! itself; and clears it, in an ordinary write, once it holds the key of
//! every epoch the field names.
//!
//! **Answered by a person.** Other devices list each member's notice
//! ([`Core::locked_out_notices`]), with who started the epoch it names and
//! when, and whether their person may answer it here. Nothing rotates for
//! a notice by itself: [`Core::refresh`] is the person's yes, an ordinary
//! `rotate`. A writer may ask for one at any other time too, notice or not
//! (`spaces.md`, "A writer MAY also rotate at any other time"); it is
//! refused only to a reader. A notice of a member this device knows to be
//! frozen or contested, or whom a frozen member added after it learned of
//! the freeze ([`Core::withheld`]), offers none, since a new epoch would
//! leave them out as well.

use std::collections::HashSet;

use cardinal_space::entry::WRITER;
use cardinal_space::{EpochId, SpaceEntry};
use serde::{Deserialize, Serialize};

use super::*;

/// That this device is locked out of an epoch of a space, and since when,
/// as it keeps it on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedOut {
    /// The epoch's id, in hex: the newest it holds and cannot open.
    pub epoch: String,
    /// When this device found it was locked out, in ms since 1970: of the
    /// first epoch, where a newer one followed.
    pub since: u64,
}

impl LockedOut {
    /// The epoch's id.
    pub fn epoch_id(&self) -> Option<EpochId> {
        hex::decode(&self.epoch).ok()?.try_into().ok()
    }
}

/// What judging a space did ([`Core::judge_locked_out`]).
#[derive(Debug, Default)]
pub struct Judged {
    /// The entry written, setting or clearing field 3, to push.
    pub wrote: Option<Vec<u8>>,
    /// This device has just found itself locked out.
    pub newly: Option<LockedOut>,
    /// It no longer is.
    pub ended: bool,
}

/// One member's notice that they are locked out, as this device reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// The space.
    pub space: SpaceId,
    /// Who says it.
    pub who: [u8; 32],
    /// The epoch they name.
    pub epoch: EpochId,
    /// When they said it, as the entry that said it gives it.
    pub said_at: Option<u64>,
    /// Who started the epoch, and when, where this device holds the entry
    /// that did.
    pub started_by: Option<([u8; 32], Option<u64>)>,
    /// The epoch is still the current one here.
    pub current: bool,
    /// What this device knows of them.
    pub untrusted: Option<Untrusted>,
    /// This person is the space's owner.
    pub owner: bool,
    /// This person may answer it here with a new epoch.
    pub may_rotate: bool,
    /// Why they may not, where they may not.
    pub why_not: Option<String>,
}

impl Holder {
    /// The file this device keeps its own lock-out in.
    pub(crate) fn locked_out_path(&self) -> PathBuf {
        Self::dir_of(&self.light_at).join("locked-out.json")
    }

    /// That this device is locked out here, as kept.
    pub fn locked_out(&self) -> Option<&LockedOut> {
        self.locked.as_ref()
    }

    /// Opens what was waiting for a key until nothing more opens.
    fn open_all_pending(&mut self, keys: &[&HybridKeyPair]) -> bool {
        let mut opened = false;
        loop {
            let before = self.pending.len();
            self.open_pending(keys);
            if self.pending.len() == before {
                return opened;
            }
            opened = true;
            self.version += 1;
        }
    }

    /// The first entries of other spaces that this one's set keeps for
    /// whoever follows (`spaces.md#following`, "The trail"), by their
    /// sealed ids: those a `succeed` of the owner's names, whether it
    /// counts or not. Whoever such a space leaves out can open no wrap of
    /// it, and it says nothing of the keys of this one. One that waits for a
    /// review, or that the person said was not them, is still no epoch of
    /// this space. Only the owner's word is taken, so that no other writer
    /// hides an epoch it left someone out of by naming it so.
    ///
    /// For the devices of `me`, where they own the space and have asked a
    /// member to take it on, stepping out, the one that member's answer
    /// names too: it names the owner nowhere, and no `succeed` names it
    /// until the device they asked from is on.
    fn firsts_of_others(&self, me: Option<&[u8; 32]>) -> HashSet<[u8; 32]> {
        let Some(sp) = self.space.as_ref() else {
            return HashSet::new();
        };
        let owner = sp.owner();
        let mut out: HashSet<[u8; 32]> = sp
            .dag()
            .iter()
            .filter(|(_, e)| Some(e.author()) == owner)
            .flat_map(|(_, e)| e.ops())
            .filter_map(|o| match o.body() {
                SpaceOpBody::Succeed { genesis, .. } => Some(*genesis),
                _ => None,
            })
            .collect();
        if me.is_some_and(|me| owner == Some(*me)) {
            let answers = cardinal_space::shared::took_on(sp).into_iter();
            out.extend(answers.filter(|t| t.ask.leaving).map(|t| t.sealed));
        }
        out
    }

    /// The epochs other spaces start with, of which this one's set keeps
    /// the first entry ([`firsts_of_others`](Self::firsts_of_others)).
    fn epochs_of_others(&self, me: Option<&[u8; 32]>) -> HashSet<EpochId> {
        let firsts = self.firsts_of_others(me);
        let kept = self.foreign.iter().chain(&self.pending);
        kept.filter(|s| firsts.contains(&s.sealed_id()))
            .map(|s| s.epoch())
            .collect()
    }

    /// The epochs of this space this device holds entries with wraps under,
    /// and no key for: in the order it took them in, the newest last.
    /// `me` is the person whose device it is.
    fn unopenable_epochs(&self, me: &[u8; 32]) -> Vec<EpochId> {
        let Some(sp) = self.space.as_ref() else {
            return Vec::new();
        };
        let mut out: Vec<EpochId> = Vec::new();
        if !self.pending.iter().any(|s| s.wraps().is_some()) {
            return out;
        }
        let others = self.firsts_of_others(Some(me));
        let waits = self.pending.iter().filter(|s| s.wraps().is_some());
        for s in waits.filter(|s| !others.contains(&s.sealed_id())) {
            let e = s.epoch();
            if sp.keyring().get(&e).is_none() {
                out.retain(|x| *x != e);
                out.push(e);
            }
        }
        out
    }

    /// Those of [`unopenable_epochs`](Self::unopenable_epochs) that the
    /// person `me` would be locked out of. Someone who is no member, or who
    /// left, is given no epoch; and a space that names a successor may hold
    /// its genesis, which leaves out whom the successor does not name: the
    /// successor says so (`following`).
    fn locked_epochs(&self, me: &[u8; 32]) -> Vec<EpochId> {
        let Some(sp) = self.space.as_ref() else {
            return Vec::new();
        };
        let member = sp.role_of(me).is_some() && !sp.has_left(me);
        if !member || !sp.successors_named().is_empty() {
            return Vec::new();
        }
        self.unopenable_epochs(me)
    }

    fn keep_locked_out(&self) {
        let path = self.locked_out_path();
        let kept = match &self.locked {
            Some(l) => serde_json::to_vec(l)
                .map_err(std::io::Error::other)
                .and_then(|bytes| crate::paths::write_private(&path, &bytes, 0o600)),
            None => match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
        };
        if let Err(e) = kept {
            tracing::warn!(
                "space {}: keeping that it is locked out: {e}",
                short(&self.id)
            );
        }
    }

    /// Writes `ops` under the newest epoch held, on the valid heads this
    /// device can open, starting no epoch whatever is due: what a device
    /// locked out says of itself is written under what it holds.
    fn write_unrotated(
        &mut self,
        identity: &Identity,
        keys: &Keys,
        ops: Vec<SpaceOp>,
    ) -> anyhow::Result<Vec<u8>> {
        may_sign(identity, keys)?;
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let (_, sealed) =
            space.write_entry(&identity.log, &keys.device.space, ops, Some(now_ms()))?;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }

    /// Starts a new epoch at once, in an entry of its own, wrapped for this
    /// person and every member a new epoch is given to
    /// ([`Core::settle`]'s `member_keys`): an ordinary `rotate`.
    fn rotate_now(&mut self, identity: &Identity, keys: &Keys) -> anyhow::Result<Vec<u8>> {
        may_sign(identity, keys)?;
        // no new epoch while this person's identity is frozen (D154 amended)
        anyhow::ensure!(
            !identity.log.state().frozen,
            "Two people replaced your recovery words and nobody can decide which is you: \
             your devices start no new key for a space"
        );
        self.may_start_an_epoch()?;
        let pk = identity
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("no encryption key"))?
            .public_key()
            .clone();
        let mut recipients = vec![&pk];
        recipients.extend(self.member_keys.iter());
        let space = self
            .space
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("space not open yet"))?;
        let signing = &keys.device.space;
        let (_, sealed, _) = space.rotate_knowing(
            &identity.log,
            signing,
            &recipients,
            &self.left_out_keys,
            Vec::new(),
            Some(now_ms()),
        )?;
        self.leave_out = false;
        let bytes = sealed.encode();
        self.persist(&[(sealed.sealed_id(), bytes.clone())])?;
        self.version += 1;
        Ok(bytes)
    }
}

/// The valid entry of `sp` that started `epoch`, if this device holds it.
/// What this device writes in field 3 of its person's reach node, if
/// anything: `Some(Some(e))` to say it is locked out of `e`, `Some(None)` to
/// clear it. `named` is what the field holds now, a value of each device
/// that set it at once, each a notice of its own (D175): a device says its
/// epoch where it is not among them, and does not write over another's.
/// The field clears once no epoch it names is still unopened.
fn reach_says(
    want: Option<EpochId>,
    named: &[EpochId],
    says: bool,
    holds: impl Fn(&EpochId) -> bool,
) -> Option<Option<EpochId>> {
    match want {
        Some(e) if !named.contains(&e) => Some(Some(e)),
        Some(_) => None,
        None if says && named.iter().all(holds) => Some(None),
        None => None,
    }
}

fn starter<'a>(sp: &'a Space, epoch: &EpochId) -> Option<&'a SpaceEntry> {
    let valid = &sp.validity().valid;
    sp.dag()
        .iter()
        .filter(|(id, _)| valid.contains(*id))
        .map(|(_, e)| e)
        .find(|e| e.starts_epoch() && e.epoch() == *epoch)
}

impl Core {
    /// Opens what waits for a key in `space` with every encryption key of
    /// the person's, until nothing more opens.
    fn open_all_of(&mut self, space: &SpaceId) {
        let Some(ident) = self.identity.as_ref() else {
            return;
        };
        let keys: Vec<HybridKeyPair> = ident
            .enc
            .iter()
            .map(|k| HybridKeyPair::from_secret_bytes(&k.secret_bytes()))
            .collect();
        let refs: Vec<&HybridKeyPair> = keys.iter().collect();
        let Some(h) = self.spaces.get_mut(space) else {
            return;
        };
        if h.space.is_some() && h.open_all_pending(&refs) {
            self.settle(space);
        }
    }

    /// Whether [`judge_locked_out`](Self::judge_locked_out), `settled`,
    /// would find this device locked out of an epoch of `space` that it
    /// does not say so of yet.
    pub fn finds_itself_locked_out(&mut self, space: &SpaceId) -> bool {
        let Some(me) = self.identity.as_ref().map(|i| i.id()) else {
            return false;
        };
        self.open_all_of(space);
        let Some(h) = self.spaces.get(space) else {
            return false;
        };
        let newest = h.locked_epochs(&me).last().map(hex::encode);
        newest.is_some_and(|e| h.locked.as_ref().map(|l| &l.epoch) != Some(&e))
    }

    /// Whether this device is locked out of an epoch of `space`, and what
    /// it says of it there (`spaces.md#a-member-who-cannot-open-an-epoch`).
    /// With `settled`, a reconciliation has just ended and the device
    /// holds what a peer holds: it may find itself locked out, or locked
    /// out of a newer epoch. Without, only what ends it counts.
    pub fn judge_locked_out(&mut self, space: &SpaceId, settled: bool) -> anyhow::Result<Judged> {
        let mut out = Judged::default();
        let Some(ident) = self.identity.as_ref() else {
            return Ok(out);
        };
        let me = ident.id();
        let Some(h) = self.spaces.get_mut(space) else {
            return Ok(out);
        };
        let Some(sp) = h.space.as_ref() else {
            return Ok(out);
        };
        // Between reconciliations only an end is looked for: with nothing
        // kept and nothing said, there is none.
        if !settled && h.locked.is_none() && !relationship::says_locked_out(sp.state(), &me) {
            return Ok(out);
        }
        // Entries that arrived were tried already; a reconciliation's end
        // tries again until nothing more opens.
        if settled {
            self.open_all_of(space);
        }
        let h = self.spaces.get_mut(space).expect("held");
        let sp = h.space.as_ref().expect("open");
        let member = sp.role_of(&me).is_some() && !sp.has_left(&me);
        let epochs = h.locked_epochs(&me);
        let was = h.locked.clone();
        let newest = epochs.last().map(hex::encode);
        h.locked = match (newest, &was) {
            (None, _) => None,
            (Some(e), None) if settled => Some(LockedOut {
                epoch: e,
                since: now_ms(),
            }),
            (Some(_), None) => None,
            (Some(e), Some(w)) if settled => Some(LockedOut {
                epoch: e,
                since: w.since,
            }),
            // the epoch named can be opened now, and another still cannot
            (Some(e), Some(w)) if !epochs.iter().any(|x| hex::encode(x) == w.epoch) => {
                Some(LockedOut {
                    epoch: e,
                    since: w.since,
                })
            }
            (Some(_), Some(w)) => Some(w.clone()),
        };
        if h.locked != was {
            h.keep_locked_out();
            h.version += 1;
            if was.is_none() {
                out.newly = h.locked.clone();
            }
            out.ended = h.locked.is_none();
        }
        // What its person's reach node says here, and what it should.
        let sp = h.space.as_ref().expect("open");
        let st = sp.state();
        let named = relationship::locked_out_of(st, &me);
        let says = relationship::says_locked_out(st, &me);
        // One another space starts with, which this device named before it
        // knew whose it was, is none it lacks here.
        let others = h.epochs_of_others(Some(&me));
        let holds = |e: &EpochId| sp.keyring().get(e).is_some() || others.contains(e);
        let want = h.locked.as_ref().and_then(LockedOut::epoch_id);
        let named: Vec<EpochId> = named.into_iter().map(|(e, _)| e).collect();
        let op = reach_says(want, &named, says, holds)
            .map(|set| (relationship::set_locked_out(&me, set), set.is_some()));
        // Nothing is written where it would be the person's acceptance, nor
        // where the space has ended.
        let writes = member && sp.accepted_by(&me) && !sp.ended();
        let Some((op, locked)) = op.filter(|_| writes) else {
            return Ok(out);
        };
        let ident = self.identity.as_ref().expect("identity");
        let h = self.spaces.get_mut(space).expect("held");
        let wrote = if locked {
            h.write_unrotated(ident, &self.keys, vec![op])
        } else {
            h.write_one(ident, &self.keys, vec![op]).map(|(_, b)| b)
        };
        self.settle(space);
        out.wrote = Some(wrote?);
        Ok(out)
    }

    /// The spaces this device is locked out of, each with what it keeps of
    /// it: what its person is told.
    pub fn locked_out_here(&self) -> Vec<(SpaceId, LockedOut)> {
        let held = self.spaces.iter();
        held.filter_map(|(id, h)| Some((*id, h.locked.clone()?)))
            .collect()
    }

    /// What this person calls `space`: a group's name, the contact a
    /// relationship is with, the name they gave it, the application it is
    /// of, or the start of its id.
    pub fn space_called(&self, space: &SpaceId) -> String {
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        match sp {
            Some(sp) if sp.profile() == cardinal_space::group::GROUP => {
                cardinal_space::group::name(sp)
            }
            Some(sp) if sp.profile() == Profile::RELATIONSHIP => {
                let contacts = self.contacts();
                match contacts.iter().find(|c| c.space == *space) {
                    Some(c) => format!("your conversation with {}", c.petname),
                    None => format!("the conversation {}", short(space)),
                }
            }
            Some(sp) if sp.profile() == Profile::FILES => "your files".to_owned(),
            Some(sp) if sp.profile() == Profile::ACCOUNT => "your account".to_owned(),
            Some(sp) if sp.profile() == Profile::JOURNAL => "your journal".to_owned(),
            _ => {
                let named = crate::apps::local_name(self, space);
                let title = sp.and_then(cardinal_space::application::title_at_start);
                match (named.is_empty(), title) {
                    (false, _) => named,
                    (true, Some(title)) => {
                        format!("one of your {}", crate::apps::plain_name(&title))
                    }
                    (true, None) => format!("the space {}", hex::encode(&space[..8])),
                }
            }
        }
    }

    /// What this person calls `who`, a member of `space`.
    pub fn member_called(&self, space: &SpaceId, who: &[u8; 32]) -> String {
        let Some(me) = self.me() else {
            return "Someone".to_owned();
        };
        let sp = self.spaces.get(space).and_then(|h| h.space.as_ref());
        let members = match sp {
            Some(sp) if sp.profile() == cardinal_space::group::GROUP => {
                cardinal_space::group::members(sp)
            }
            _ => Vec::new(),
        };
        crate::groups::name_of(&me, &self.contacts(), &members, who)
    }

    /// Every member's notice that they are locked out, in `only` or in
    /// every space held: those of spaces this person owns first. This
    /// person's own are not among them: [`Core::locked_out_here`] says
    /// those. Nor is one in a space that has ended, where nothing new is
    /// written, and nothing can clear or answer it; nor one that names the
    /// epoch another space starts with, which this space keeps the first
    /// entry of: a device that says so has taken it for one of this space's.
    pub fn locked_out_notices(&self, only: Option<&SpaceId>) -> Vec<Notice> {
        let Some(me) = self.me() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (id, h) in &self.spaces {
            if only.is_some_and(|o| o != id) {
                continue;
            }
            let Some(sp) = h.space.as_ref().filter(|sp| !sp.ended()) else {
                continue;
            };
            let owner = sp.owner() == Some(me);
            for who in sp.present() {
                if who == me {
                    continue;
                }
                let said = relationship::locked_out_of(sp.state(), &who);
                if said.is_empty() {
                    continue;
                }
                let others = h.epochs_of_others(None);
                for (epoch, said) in said.into_iter().filter(|(e, _)| !others.contains(e)) {
                    let untrusted = self.untrusted(&who);
                    let why_not = self.why_no_rotation(id, sp, &me, &who, untrusted);
                    out.push(Notice {
                        space: *id,
                        who,
                        epoch,
                        said_at: sp.entry(&said).and_then(|e| e.time()),
                        started_by: starter(sp, &epoch).map(|e| (e.author(), e.time())),
                        current: sp.current_epoch() == Some(epoch),
                        untrusted,
                        owner,
                        may_rotate: why_not.is_none(),
                        why_not,
                    });
                }
            }
        }
        out.sort_by_key(|n| (!n.owner, n.space, n.said_at, n.who));
        out
    }

    /// Why this person may not answer `who`'s notice in `sp` with a new
    /// epoch, where they may not.
    fn why_no_rotation(
        &self,
        id: &SpaceId,
        sp: &Space,
        me: &[u8; 32],
        who: &[u8; 32],
        untrusted: Option<Untrusted>,
    ) -> Option<String> {
        if sp.role_of(me).is_none_or(|r| r < WRITER) || sp.has_left(me) {
            return Some(
                "Only a writer here can start a new key: tell its owner or a writer".to_owned(),
            );
        }
        if sp.ended() {
            return Some("It has ended: nothing new is written in it".to_owned());
        }
        if !self.is_joined(id) {
            return Some("You have not joined it".to_owned());
        }
        if let Some(u) = untrusted {
            let name = self.member_called(id, who);
            return Some(format!(
                "{}. A new key would leave them out as well, so none is offered",
                u.said_of(&name)
            ));
        }
        self.withheld(id).contains(who).then(|| {
            let name = self.member_called(id, who);
            format!(
                "{name} was added by someone who can no longer be trusted, after this \
                 device learned of it. A new key would leave them out as well, so none is \
                 offered"
            )
        })
    }

    /// The person's yes to the notices of `space`, or a new epoch for a
    /// reason of their own at any other time (`spaces.md`, "A writer MAY
    /// also rotate at any other time"): an ordinary `rotate`, wrapped for
    /// every member who has not left and whom this device does not know to
    /// be frozen or contested, nor added by a frozen member after it
    /// learned of the freeze ([`Core::withheld`], D146 amended). Refused
    /// only where this person may not write one. Returns the new epoch's
    /// id, the entry to push, and the members it leaves out, who are
    /// frozen, contested, or added so.
    ///
    /// Where this device is locked out of the space itself, it is the
    /// person's choice to start an epoch on the entries it can open, itself
    /// included (D145): two concurrent epochs, and the next entry that
    /// descends from both is under the later in log order.
    pub fn refresh(
        &mut self,
        space: &SpaceId,
    ) -> anyhow::Result<(EpochId, Vec<u8>, Vec<[u8; 32]>)> {
        let me = self
            .me()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let notices = self.locked_out_notices(Some(space));
        let mine = self.locked_out_here().iter().any(|(id, _)| id == space);
        let sp = self
            .spaces
            .get(space)
            .and_then(|h| h.space.as_ref())
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        if let Some(why) = self.why_no_rotation(space, sp, &me, &me, None) {
            anyhow::bail!("{why}");
        }
        if mine {
            tracing::info!(
                "space {}: a new epoch, as this device cannot open the newest",
                short(space)
            );
        } else if let Some(n) = notices.iter().find(|n| n.may_rotate) {
            tracing::info!(
                "space {}: a new epoch, answering {}",
                short(space),
                short(&n.who)
            );
        } else {
            tracing::info!(
                "space {}: a new epoch, by its person's choice",
                short(space)
            );
        }
        self.settle(space);
        #[cfg(debug_assertions)]
        self.test_leave_out(space);
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let h = self
            .spaces
            .get_mut(space)
            .ok_or_else(|| anyhow::anyhow!("space not held"))?;
        let bytes = h.rotate_now(ident, &self.keys)?;
        self.settle(space);
        let sp = self.spaces[space].space.as_ref().expect("open");
        let epoch = sp
            .current_epoch()
            .ok_or_else(|| anyhow::anyhow!("no epoch"))?;
        let withheld = self.withheld(space);
        let left_out = sp
            .present()
            .into_iter()
            .filter(|w| *w != me && (self.untrusted(w).is_some() || withheld.contains(w)))
            .collect();
        Ok((epoch, bytes, left_out))
    }

    /// A test switch, in debug builds only (DEVIATIONS.md): with
    /// `CARDINAL2_TEST_LEAVE_OUT` set to the start of a member's identity
    /// in hex, this device's `refresh` leaves that member's wrap out of the
    /// epoch it starts, as a writer's mistake would, so that a test drives
    /// a real service to a member locked out of an epoch (D144): their
    /// device finds itself so and says it, and the others list the notice.
    #[cfg(debug_assertions)]
    fn test_leave_out(&mut self, space: &SpaceId) {
        let Ok(start) = std::env::var("CARDINAL2_TEST_LEAVE_OUT") else {
            return;
        };
        let start = start.trim().to_ascii_lowercase();
        if start.is_empty() {
            return;
        }
        let theirs: Vec<HybridPublicKey> = self
            .logs
            .iter()
            .filter(|st| hex::encode(st.identity).starts_with(&start))
            .filter_map(|st| Some(st.encryption_key.as_ref()?.public.clone()))
            .collect();
        if let Some(h) = self.spaces.get_mut(space) {
            h.member_keys.retain(|k| !theirs.contains(k));
            // a mistake that its entry does not show
            h.left_out_keys.extend(theirs.iter().map(key_mark));
            tracing::warn!("CARDINAL2_TEST_LEAVE_OUT: the new epoch leaves {start} out");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D175 #1: two devices of one person locked out of two epochs each say
    /// their own, and neither writes over the other's; the field clears
    /// only once no epoch it names is unopened.
    #[test]
    fn two_devices_values_are_two_notices() {
        let (e1, e2): (EpochId, EpochId) = ([1; 16], [2; 16]);
        let none = |_: &EpochId| false;
        assert_eq!(reach_says(Some(e1), &[], false, none), Some(Some(e1)));
        assert_eq!(reach_says(Some(e1), &[e2], true, none), Some(Some(e1)));
        // both said at once: each sees its own, and writes nothing
        assert_eq!(reach_says(Some(e1), &[e1, e2], true, none), None);
        assert_eq!(reach_says(Some(e2), &[e1, e2], true, none), None);
        // this one can read again; the other's epoch is still unopened
        assert_eq!(reach_says(None, &[e1, e2], true, |e| *e == e1), None);
        assert_eq!(reach_says(None, &[e1, e2], true, |_| true), Some(None));
        assert_eq!(reach_says(None, &[], false, none), None);
    }
}
