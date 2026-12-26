//! The person's journal (`profiles.md#journal`, D235–D238): the space
//! where their own devices keep what they notice, people seen and read
//! positions, and settings (D301), named in the account by a journal
//! node.
//!
//! **Which space it is.** Only a space a journal node of the account names,
//! held here and open, whose genesis has the journal profile, was written
//! by the identity, and names it as owner and nobody else
//! ([`Core::own_alone`]). Two named at once are both read
//! ([`Core::journal_states`]); the next device to write copies into the one
//! named by the lowest node what it lacks of the other, and drops the other
//! ([`Core::merge_journals`]).
//!
//! **Starting it again.** [`Core::replace_journal`] makes a new journal
//! holding only the current state, lists it with a space node, names it in
//! the journal node in place of the old, deletes the old one's space node,
//! and drops it. `journal-replace` (229 †) does, and the service on its
//! own when its log has grown well past its state
//! (`crate::journal::tend`). After a recovery by guardians a new one is
//! started at once, and the old one taken in if a host gives it back
//! (D246, [`Core::journal_after_recovery`], [`Core::absorb_old_journal`]).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use cardinal_space::journal;
use cardinal_space::{account, Profile, Space, SpaceId, SpaceOp, State};

use super::{now_ms, Core, Holder, Written, MAX_ENTRY_OPS_BYTES};

/// What the old journals, come back after a recovery by guardians and not
/// reviewed yet, hold of people seen (D258, `profiles.md#journal`): their
/// people seen, seen as and seen in, every entry of the person's counted,
/// used at once and shown marked as noted by the person's old devices.
#[derive(Debug, Default)]
pub struct OldSeen {
    /// Everyone they hold, as [`journal::people_seen`] reads them.
    pub seen: BTreeMap<[u8; 32], journal::PersonSeen>,
    /// Those of them the journals read hold nothing of: marked whole.
    pub people: BTreeSet<[u8; 32]>,
    /// The names they gave themselves that only the old journals hold,
    /// each with whose: marked.
    pub names: BTreeSet<([u8; 32], String)>,
}

/// [`OldSeen`] as last worked out, with what the journals held then: each
/// by its id, how many entries it held, and how many of them were set
/// aside.
pub type OldSeenCache = (Vec<(SpaceId, usize, usize)>, Arc<OldSeen>);

impl OldSeen {
    /// Whether `who` is known only from the old journals.
    pub fn person(&self, who: &[u8; 32]) -> bool {
        self.people.contains(who)
    }

    /// Whether `who`'s name `name` is known only from the old journals.
    pub fn name(&self, who: &[u8; 32], name: &str) -> bool {
        self.names.contains(&(*who, name.to_owned()))
    }
}

impl Core {
    /// The spaces the account's journal nodes name, held or not, the one
    /// named by the lowest node first.
    pub fn journals_named(&self) -> Vec<SpaceId> {
        let Some(acc) = self.account().and_then(|a| a.space.as_ref()) else {
            return Vec::new();
        };
        let mut out: Vec<SpaceId> = Vec::new();
        for (_, named) in account::journals(acc.state()) {
            for s in named {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        out
    }

    /// Whether `h` is a journal of this person's: journal profile, theirs
    /// alone.
    fn is_journal(&self, h: &Holder) -> bool {
        h.profile() == Some(Profile::JOURNAL) && self.own_alone(h)
    }

    /// The journals held here and open that the account names, the one
    /// kept first (`profiles.md#journal`, "Which space it is").
    pub fn journal_holders(&self) -> Vec<&Holder> {
        self.journals_named()
            .iter()
            .filter_map(|s| self.spaces.get(s))
            .filter(|h| self.is_journal(h))
            .collect()
    }

    /// The person's journal: the one the lowest journal node names, of
    /// those held and open here. `None` where none is.
    pub fn journal_id(&self) -> Option<SpaceId> {
        self.journal_holders().first().map(|h| h.id)
    }

    /// Whether `space` is one of the person's journals, named or once
    /// named: one the account names, or one of theirs of the journal
    /// profile held here.
    pub fn is_journal_space(&self, space: &SpaceId) -> bool {
        self.journals_named().contains(space)
            || self.spaces.get(space).is_some_and(|h| self.is_journal(h))
    }

    /// The state of every journal read: two named at once both count.
    pub fn journal_states(&self) -> Vec<&State> {
        self.journal_holders()
            .into_iter()
            .filter_map(|h| h.space.as_ref())
            .map(Space::state)
            .collect()
    }

    /// The journal's settings whose name starts with `prefix`, of every
    /// journal read, each with its value (`profiles.md#journal-settings`,
    /// D301): two journals named at once both count.
    pub fn journal_settings(&self, prefix: &str) -> Vec<(String, cardinal_encoding::Value)> {
        self.journal_states()
            .into_iter()
            .flat_map(|st| journal::settings_starting(st, prefix))
            .map(|(_, name, value)| (name, value))
            .collect()
    }

    /// The person's read positions for `space`, of every journal read
    /// (`profiles.md#read-positions`): empty where none holds one.
    pub fn read_positions(&self, space: &SpaceId) -> Vec<journal::Position> {
        let mut out: Vec<journal::Position> = Vec::new();
        for st in self.journal_states() {
            for p in journal::read_positions(st, space) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        out
    }

    /// The old journals held here, come back after a recovery by guardians
    /// and not reviewed yet (D258): spaces of the journal profile this
    /// identity made, which the account lists with a space node and no
    /// journal node names, with work of the person's awaiting their review.
    pub fn old_journals_unreviewed(&self) -> Vec<SpaceId> {
        let (Some(me), Some(acc)) = (self.me(), self.account().and_then(|a| a.space.as_ref()))
        else {
            return Vec::new();
        };
        let named = self.journals_named();
        self.spaces
            .values()
            .filter(|h| h.profile() == Some(Profile::JOURNAL) && !named.contains(&h.id))
            .filter(|h| h.space.as_ref().is_some_and(|sp| sp.creator() == me))
            .filter(|h| !account::space_nodes(acc.state(), &h.id).is_empty())
            .map(|h| h.id)
            .filter(|id| !self.awaiting_review(id).is_empty())
            .collect()
    }

    /// What the old journals not reviewed yet hold of people seen, marked
    /// against the journals read (D258); `None` where there are none.
    /// Worked out once for what the journals hold, and again when that
    /// changes.
    pub fn old_seen(&self) -> Option<Arc<OldSeen>> {
        let old = self.old_journals_unreviewed();
        if old.is_empty() {
            return None;
        }
        let key: Vec<(SpaceId, usize, usize)> = old
            .iter()
            .chain(self.journal_holders().iter().map(|h| &h.id))
            .filter_map(|id| {
                let sp = self.spaces.get(id)?.space.as_ref()?;
                Some((*id, sp.dag().len(), sp.validity().unwitnessed.len()))
            })
            .collect();
        let mut cache = self.old_seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, v)) = cache.as_ref() {
            if *k == key {
                return Some(v.clone());
            }
        }
        let me = self.me()?;
        let states: Vec<State> = old
            .iter()
            .filter_map(|id| {
                let sp = self.spaces.get(id)?.space.as_ref()?;
                let dag = sp.dag();
                // every entry of the person's counts here, those set aside
                // after the loss among them
                let mut valid: HashSet<_> = sp.validity().valid.clone();
                valid.extend(
                    sp.validity()
                        .unwitnessed
                        .iter()
                        .filter(|x| dag.get(x).is_some_and(|e| e.author() == me)),
                );
                Some(State::compute(Profile::JOURNAL, dag, &valid))
            })
            .collect();
        let seen = journal::people_seen_in(&states.iter().collect::<Vec<_>>());
        let read = journal::people_seen_in(&self.journal_states());
        let mut out = OldSeen::default();
        for (who, p) in &seen {
            match read.get(who) {
                None => {
                    out.people.insert(*who);
                    for n in &p.names {
                        out.names.insert((*who, n.name.clone()));
                    }
                }
                Some(q) => {
                    for n in p
                        .names
                        .iter()
                        .filter(|n| !q.names.iter().any(|x| x.name == n.name))
                    {
                        out.names.insert((*who, n.name.clone()));
                    }
                }
            }
        }
        out.seen = seen;
        let out = Arc::new(out);
        *cache = Some((key, out.clone()));
        Some(out)
    }

    /// Makes a journal space, of this person's alone, and holds it. Not
    /// named in the account: the caller writes that.
    pub fn create_journal_space(&mut self) -> anyhow::Result<SpaceId> {
        let ident = self
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
        let pk = ident
            .enc
            .first()
            .ok_or_else(|| anyhow::anyhow!("could not open the identity's encryption key"))?
            .public_key()
            .clone();
        let (space, genesis) = Space::create(
            Profile::JOURNAL,
            &ident.log,
            &self.keys.device.space,
            &[&pk],
            Some(now_ms()),
        )?;
        let id = space.id();
        self.ingest_space(id, &[genesis.encode()])?;
        Ok(id)
    }

    /// Makes the person's journal with the account (`profiles.md#journal`):
    /// lists it with a space node, and names it with a journal node.
    pub fn create_journal(&mut self) -> anyhow::Result<(SpaceId, Written)> {
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let id = self.create_journal_space()?;
        let ops = vec![
            account::create_space(&id, "Journal"),
            account::create_journal(&id),
        ];
        let written = self.write(&acc, ops)?;
        Ok((id, written.into_iter().map(|(_, b)| (acc, b)).collect()))
    }

    /// With two journals named at once and held here: copies into the one
    /// kept what it lacks of the others, deletes their journal and space
    /// nodes in the account, and drops them (`profiles.md#journal`). What
    /// it wrote, to push; nothing where there is one.
    pub fn merge_journals(&mut self) -> anyhow::Result<Written> {
        let holders: Vec<SpaceId> = self.journal_holders().iter().map(|h| h.id).collect();
        let Some((kept, others)) = holders.split_first() else {
            return Ok(Vec::new());
        };
        if others.is_empty() {
            return Ok(Vec::new());
        }
        let (kept, others) = (*kept, others.to_vec());
        let entries = {
            let st = |s: &SpaceId| self.spaces.get(s)?.space.as_ref().map(Space::state);
            let from: Vec<&State> = others.iter().filter_map(st).collect();
            let into = st(&kept).expect("held");
            journal::copy_entries(&from, into, MAX_ENTRY_OPS_BYTES)
        };
        let mut written = Vec::new();
        for ops in entries {
            let (_, b) = self.write_entry(&kept, ops)?;
            written.push((kept, b));
        }
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let ops = {
            let st = self.spaces[&acc].space.as_ref().expect("open").state();
            account::journals_dropped_ops(st, &kept, &others)
        };
        if !ops.is_empty() {
            for (_, b) in self.write(&acc, ops)? {
                written.push((acc, b));
            }
        }
        for o in &others {
            tracing::info!(
                "two journals were named at once: {} kept, {} copied into it",
                super::short(&kept),
                super::short(o)
            );
            self.forget_space(o);
        }
        Ok(written)
    }

    /// Writes `ops`, made from the journal's state as it stands, to the
    /// person's journal, after [`merge_journals`](Self::merge_journals):
    /// what was written, to push. An error where there is no journal here.
    pub fn write_journal(
        &mut self,
        ops: impl FnOnce(&State) -> Vec<SpaceOp>,
    ) -> anyhow::Result<Written> {
        let mut written = self.merge_journals()?;
        let id = self
            .journal_id()
            .ok_or_else(|| anyhow::anyhow!("the journal is not here yet"))?;
        let ops = ops(self.spaces[&id].space.as_ref().expect("open").state());
        if ops.is_empty() {
            return Ok(written);
        }
        let (_, b) = self.write_entry(&id, ops)?;
        written.push((id, b));
        Ok(written)
    }

    /// Starts the journal again (`profiles.md#journal`, "Starting it
    /// again"): a new journal holding only the current state of every
    /// journal held here (none, where none is: an empty one), listed with a
    /// space node and named by the journal node in place of the old; the
    /// old one's space node deleted, and the old one dropped. The new
    /// journal, and what was written, to push.
    pub fn replace_journal(&mut self) -> anyhow::Result<(SpaceId, Written)> {
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let old = self.journals_named();
        let new = self.create_journal_space()?;
        let entries = {
            let from = self.journal_states();
            let into = self.spaces[&new].space.as_ref().expect("open").state();
            journal::copy_entries(&from, into, MAX_ENTRY_OPS_BYTES)
        };
        let mut written: Written = Vec::new();
        for ops in entries {
            let (_, b) = self.write_entry(&new, ops)?;
            written.push((new, b));
        }
        let ops = {
            let st = self.spaces[&acc].space.as_ref().expect("open").state();
            account::journal_replaced_ops(st, &new)
        };
        for (_, b) in self.write(&acc, ops)? {
            written.push((acc, b));
        }
        for o in old.iter().filter(|o| **o != new) {
            self.forget_space(o);
        }
        Ok((new, written))
    }

    /// How big the person's journal has grown (`profiles.md#journal`,
    /// "Starting it again"): the entries its log holds here, the entries a
    /// fresh copy of its state would write (its genesis among them), and
    /// when it was started, by the clock of the device that started it.
    /// `None` where there is no journal here.
    pub fn journal_size(&self) -> Option<(u64, u64, Option<u64>)> {
        let id = self.journal_id()?;
        let h = self.spaces.get(&id)?;
        let sp = h.space.as_ref()?;
        let fresh = State::new(Profile::JOURNAL);
        let copy = journal::copy_entries(&[sp.state()], &fresh, MAX_ENTRY_OPS_BYTES);
        let started = sp.dag().get(&id).and_then(|g| g.time());
        Some((h.set_len() as u64, copy.len() as u64 + 1, started))
    }

    /// After a recovery by guardians (`profiles.md#journal`, "Who holds
    /// it", D246): a new journal at once, host or no host, holding what any
    /// journal held here holds (none, as a rule: guardians never hold it),
    /// listed with a space node and named in the journal node in place of
    /// the old, whose space node stays so that it is still fetched. The old
    /// journals, which [`absorb_old_journal`](Self::absorb_old_journal)
    /// takes in if one comes back, and what was written, to push.
    pub fn journal_after_recovery(&mut self) -> anyhow::Result<(Vec<SpaceId>, Written)> {
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let new = self.create_journal_space()?;
        let old: Vec<SpaceId> = self
            .journals_named()
            .into_iter()
            .filter(|o| *o != new)
            .collect();
        let entries = {
            let from = self.journal_states();
            let into = self.spaces[&new].space.as_ref().expect("open").state();
            journal::copy_entries(&from, into, MAX_ENTRY_OPS_BYTES)
        };
        let mut written: Written = Vec::new();
        for ops in entries {
            let (_, b) = self.write_entry(&new, ops)?;
            written.push((new, b));
        }
        let ops = {
            let st = self.spaces[&acc].space.as_ref().expect("open").state();
            account::journal_restarted_ops(st, &new)
        };
        for (_, b) in self.write(&acc, ops)? {
            written.push((acc, b));
        }
        tracing::info!(
            "after the recovery, a new journal is started ({}); the old one is added if it comes",
            super::short(&new)
        );
        Ok((old, written))
    }

    /// An old journal, named no more since a recovery by guardians, come
    /// back from a host (D246): once it is held and open here, is the
    /// person's, and none of its work awaits their review
    /// (`spaces.md#after-a-loss-the-person-reviews-each-space`), what the
    /// journal named lacks of it is copied in, its space node is deleted in
    /// the account, and it is dropped here. What was written, to push; and
    /// `None` where it is not ready yet.
    pub fn absorb_old_journal(&mut self, old: &SpaceId) -> anyhow::Result<Option<Written>> {
        let ready = self
            .spaces
            .get(old)
            .is_some_and(|h| h.space.is_some() && self.is_journal(h))
            && !self.journals_named().contains(old)
            && self.awaiting_review(old).is_empty();
        let Some(kept) = self.journal_id().filter(|k| ready && k != old) else {
            return Ok(None);
        };
        let entries = {
            let st = |s: &SpaceId| self.spaces.get(s)?.space.as_ref().map(Space::state);
            let from = [st(old).expect("held")];
            journal::copy_entries(&from, st(&kept).expect("held"), MAX_ENTRY_OPS_BYTES)
        };
        let mut written: Written = Vec::new();
        for ops in entries {
            let (_, b) = self.write_entry(&kept, ops)?;
            written.push((kept, b));
        }
        let acc = self
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let ops = {
            let st = self.spaces[&acc].space.as_ref().expect("open").state();
            account::old_journal_dropped_ops(st, old)
        };
        if !ops.is_empty() {
            for (_, b) in self.write(&acc, ops)? {
                written.push((acc, b));
            }
        }
        tracing::info!(
            "the old journal {} came back: copied into {}, and dropped",
            super::short(old),
            super::short(&kept)
        );
        self.forget_space(old);
        Ok(Some(written))
    }

    /// Drops each journal of this person's held here whose every space
    /// node in the account is deleted and that no journal node names: one
    /// another device started again, or copied into the one kept. A
    /// journal no node lists yet, as one being made, is kept.
    pub(super) fn drop_journals_unlisted(&mut self) {
        let Some(acc) = self.account().and_then(|a| a.space.as_ref()) else {
            return;
        };
        let st = acc.state();
        let named = self.journals_named();
        let gone: Vec<SpaceId> = self
            .spaces
            .values()
            .filter(|h| self.is_journal(h) && !named.contains(&h.id))
            .map(|h| h.id)
            .filter(|id| {
                let nodes = st.children(&cardinal_space::ROOT).into_iter().filter(|n| {
                    n.kind == cardinal_space::NodeKind::Uint(account::SPACE)
                        && n.field(1).and_then(|v| v.as_bytes()) == Some(&id[..])
                });
                let (mut any, mut live) = (false, false);
                for n in nodes {
                    any = true;
                    live |= !n.deleted;
                }
                any && !live
            })
            .collect();
        for id in gone {
            tracing::info!(
                "the journal {} was started again elsewhere",
                super::short(&id)
            );
            self.forget_space(&id);
        }
    }
}
