//! Who a person knows, by name (`contact.md#who-a-person-knows`, D141).
//!
//! **Three sources, kept apart.** Who someone says they are (the name they
//! give themselves, heard in a hello or an invitation and kept in the
//! account as the contact's field 12, or passed on by an introducer in an
//! introduction's field 8), who others say they are (the name a group's
//! admins give them there, the name an introducer gives them in an
//! introduction's field 3, and the name someone asking for an introduction
//! to them gives them in the request's field 3), and what this person has
//! seen themselves (their
//! own petname, how they met, the groups they have been seen in). The name
//! this person gives them to others (the contact's field 14, D143) is kept
//! apart from the petname too. [`Core::names_of`] gives each apart,
//! and [`Core::name_matches`] says of each name it matches where it came
//! from. Nothing here makes one name of them.
//!
//! **Past names, and everyone seen.** Each identity the person's devices
//! have seen is kept in their journal (`profiles.md#people-seen`, D164,
//! D235): a
//! `person seen` node, with a `seen as` node for each name it gave itself
//! that was seen in a hello or an invitation, with when it was first seen
//! and how, and a `seen in` node for each group it was seen in. Last seen
//! moves when something they wrote or sent arrives: an entry of theirs in
//! a group the person is in, a hello, an invitation. Never sent; synced to
//! the person's other devices with the rest of the journal. What a device
//! kept before in its own file `names-seen`, `{1: list of {1: identity id,
//! 2: list of {1: name, 2: first seen (ms), 3: how (1 a hello, 2 an
//! invitation, 3 the account's contact record), 4: the space, if any}}}`,
//! is written there on its first start with an account, and the file
//! removed.
//!
//! **The match.** Two names match when they are equal once each is put in
//! Unicode Normalization Form C and then default case folded
//! (`unicode-normalization` and `caseless`, both unicode-rs). This service
//! also trims white space at either end first, which the specification
//! does not ask (a MAY: it warns of more, never less).

use std::collections::{BTreeMap, HashMap};

use cardinal_encoding::Record;
use cardinal_space::account::Met;
use cardinal_space::journal;
use unicode_normalization::UnicodeNormalization;

use super::*;

/// What two names are compared as: trimmed, in NFC, then default case
/// folded.
pub fn match_key(name: &str) -> String {
    let nfc: String = name.trim().nfc().collect();
    caseless::default_case_fold_str(&nfc)
}

/// How a name an identity gave itself reached this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// In the hello of an invitation's session.
    Hello = 1,
    /// In an invitation this person used.
    Invitation = 2,
    /// In the space the two share, on their card (`basics/card.md`, D371).
    Card = 3,
}

impl Heard {
    fn from_u64(n: u64) -> Option<Heard> {
        match n {
            1 => Some(Heard::Hello),
            2 => Some(Heard::Invitation),
            3 => Some(Heard::Card),
            _ => None,
        }
    }
}

/// A name an identity gave itself, as the person's devices first saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfName {
    /// The name, as given.
    pub name: String,
    /// When it was first seen, ms since the epoch, by the clock of the
    /// device that saw it.
    pub first_seen_ms: u64,
    /// How.
    pub heard: Heard,
    /// Noted only by the person's old devices, in a journal come back
    /// after a recovery by guardians and not reviewed yet (D258).
    pub old_devices: bool,
}

/// Where a name comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// This person's own petname for them.
    Petname,
    /// The name they give themselves, as last heard.
    SelfGiven,
    /// A name they gave themselves before.
    PastSelfGiven(SelfName),
    /// The name a group's admins give them there.
    Group(SpaceId),
    /// The name an introducer gave them: the introducer's own claim
    /// (an introduction's field 3, D143).
    Introducer([u8; 32]),
    /// The name they give themselves, as an introducer passed it on (an
    /// introduction's field 8, D143).
    PassedOn([u8; 32]),
    /// The name someone who asked for an introduction to them gave them:
    /// the asker's own claim, whom they think they mean (a request's field
    /// 3, `contact.md#introductions`).
    Asker([u8; 32]),
    /// The name this person gives them to others (the contact's field 14).
    PublicName,
}

/// A name that matches, whose it is, and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameMatch {
    /// The identity it names.
    pub identity: [u8; 32],
    /// The name, as given.
    pub name: String,
    /// Its source.
    pub source: Source,
}

/// Every name a device remembers, by what it is compared as
/// ([`Core::name_index`]).
#[derive(Clone, Debug, Default)]
pub struct NameIndex {
    me: Option<[u8; 32]>,
    by_key: HashMap<String, Vec<NameMatch>>,
}

impl NameIndex {
    /// Every name of another identity than `who` and this person that
    /// matches `name`: [`Core::name_matches`], from what is held here.
    pub fn matches(&self, who: &[u8; 32], name: &str) -> Vec<NameMatch> {
        let found = self.by_key.get(&match_key(name));
        let mut out: Vec<NameMatch> = found
            .into_iter()
            .flatten()
            .filter(|m| m.identity != *who && Some(m.identity) != self.me)
            .cloned()
            .collect();
        out.sort_by_key(|a| a.identity);
        out
    }
}

/// Everything this device knows of a person's names, each source apart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersonNames {
    /// This person's own petname for them: what marks them as a contact,
    /// and the one name that is this person's.
    pub petname: Option<String>,
    /// Whether they are this person's contact, to be marked as one
    /// wherever people are listed.
    pub contact: bool,
    /// The name they give themselves, as last heard.
    pub self_given: Option<String>,
    /// The names they gave themselves that this device has seen, oldest
    /// first.
    pub past_self_given: Vec<SelfName>,
    /// The groups held here they are a member of, each with the name its
    /// admins give them, if any.
    pub groups: Vec<(SpaceId, Option<String>)>,
    /// The names introducers gave them, each the introducer's own claim,
    /// with the introducer.
    pub introduced_as: Vec<([u8; 32], String)>,
    /// The names they give themselves, as introducers passed them on, each
    /// with the introducer.
    pub passed_on: Vec<([u8; 32], String)>,
    /// The names those who asked for an introduction to them gave them,
    /// each the asker's own claim, with the asker.
    pub asked_as: Vec<([u8; 32], String)>,
    /// The introductions of them held here, each by its introducer and
    /// the group it came through, if any: every one, with a claim or
    /// without, but not a request, which introduces no one (D148).
    pub introduced_by: Vec<([u8; 32], Option<SpaceId>)>,
    /// What this person calls them to others, where they saved a name for
    /// that (D143).
    pub public_name: Option<String>,
    /// How they met, where that was kept.
    pub met: Option<Met>,
    /// Everything the person's journals hold of them was noted only by
    /// the person's old devices, in a journal come back after a recovery
    /// by guardians and not reviewed yet (D258).
    pub old_devices: bool,
}

impl Core {
    /// Everyone this person has seen, as the journal keeps them
    /// (`profiles.md#people-seen`, D235): two journals named at once both
    /// read; empty without one. What an account holds of people seen from
    /// before the journal (its kinds 12, 19 and 20, retired) is not read.
    ///
    /// An old journal come back after a recovery by guardians and not
    /// reviewed yet counts too (D258): what it holds that the journals
    /// read lack is added, and [`Core::old_seen`] says which.
    pub fn seen(&self) -> BTreeMap<[u8; 32], journal::PersonSeen> {
        let mut seen = journal::people_seen_in(&self.journal_states());
        let Some(old) = self.old_seen() else {
            return seen;
        };
        for (who, p) in &old.seen {
            let Some(q) = seen.get_mut(who) else {
                seen.insert(*who, p.clone());
                continue;
            };
            q.first_seen = q.first_seen.min(p.first_seen);
            q.last_seen = q.last_seen.max(p.last_seen);
            for n in &p.names {
                if !q.names.iter().any(|x| x.name == n.name) {
                    q.names.push(n.clone());
                }
            }
            for g in &p.groups {
                if !q.groups.iter().any(|x| x.space == g.space) {
                    q.groups.push(g.clone());
                }
            }
            q.names
                .sort_by(|a, b| (a.first_seen, &a.name).cmp(&(b.first_seen, &b.name)));
            q.groups.sort_by_key(|g| (g.first_seen, g.space));
        }
        seen
    }

    /// The names `who` gave itself that the person's devices have seen,
    /// oldest first.
    pub fn past_names(&self, who: &[u8; 32]) -> Vec<SelfName> {
        past_names_in(&self.seen(), who)
    }

    /// Keeps in the journal that `who` gave itself `name`, heard as `heard`,
    /// seen now (`profiles.md#people-seen`): a person seen
    /// node where there is none, and a seen as node where the journal does
    /// not hold that name of theirs; last seen as that says. Never of this
    /// person.
    pub fn saw_self_name(&mut self, who: &[u8; 32], name: &str, heard: Heard) {
        if name.trim().is_empty() {
            return;
        }
        let now = now_ms();
        self.keep_seen(vec![journal::Sighting {
            identity: *who,
            first_seen: now,
            last_seen: now,
            seen_now: true,
            names: vec![journal::SeenName {
                name: name.to_owned(),
                first_seen: now,
                how: heard as u64,
            }],
            groups: Vec::new(),
        }]);
    }

    /// Writes what keeping `sightings` takes to the journal, as few
    /// entries as it fits in: nothing where it holds it all, nor of this
    /// person, nor without an account, nor while what the person writes
    /// waits (their identity contested or frozen: it would be held, and
    /// written again at every change). Says whether it is all kept.
    ///
    /// Never from within itself: writing settles the journal, which looks
    /// for people to keep again; that waits for the write in hand, and what
    /// it would have kept is found by the loop that called, or the next
    /// change.
    fn keep_seen(&mut self, mut sightings: Vec<journal::Sighting>) -> bool {
        if self.keeping_seen || self.writes_wait().is_some() {
            return false;
        }
        self.keeping_seen = true;
        let kept = self.keep_seen_now(&mut sightings);
        self.keeping_seen = false;
        kept
    }

    fn keep_seen_now(&mut self, sightings: &mut Vec<journal::Sighting>) -> bool {
        let me = self.me();
        sightings.retain(|s| Some(s.identity) != me);
        if self.journal_id().is_none() {
            return false;
        }
        if let Err(e) = self.merge_journals() {
            tracing::warn!("the journals not made one: {e:#}");
            return false;
        }
        let Some(j) = self.journal_id() else {
            return false;
        };
        let Some(state) = self.spaces[&j].space.as_ref().map(|s| s.state()) else {
            return false;
        };
        let entries = journal::seen_entries(state, sightings, now_ms(), MAX_ENTRY_OPS_BYTES);
        for ops in entries {
            if let Err(e) = self.write_entry(&j, ops) {
                tracing::warn!("the people seen not kept: {e:#}");
                return false;
            }
        }
        true
    }

    /// Keeps in the journal everyone a group or relationship held here
    /// shows this device: the members of a group this person is in (not
    /// one only offered to them, nor one they left), left or not, each with
    /// the group and who added them; and everyone an introduction names,
    /// introduced or asking (`profiles.md#people-seen`). Members of other
    /// kinds of spaces are not counted. Worked out again only when whom
    /// the space shows changed since this device last kept it, or, in a
    /// group, an entry arrived: its author is seen now, and their last seen
    /// moves (at most once in 24 hours). What a group held when this device
    /// first looked at it since it started is not new.
    pub(super) fn note_people_in(&mut self, space: &SpaceId) {
        // what arrived meanwhile is found when it can be kept
        if self.keeping_seen || self.writes_wait().is_some() {
            return;
        }
        let Some(sp) = self.spaces.get(space).and_then(|h| h.space.as_ref()) else {
            return;
        };
        let now = now_ms();
        let mut arrived: Vec<[u8; 32]> = Vec::new();
        let mut sightings: Vec<journal::Sighting> = Vec::new();
        let mut saw = |who: [u8; 32], group: Option<journal::SeenGroup>| {
            sightings.push(journal::Sighting {
                identity: who,
                first_seen: now,
                last_seen: now,
                seen_now: false,
                names: Vec::new(),
                groups: group.into_iter().collect(),
            })
        };
        if sp.profile() == cardinal_space::group::GROUP {
            // a group only offered, or one this person left, is not one
            // they hold: what it shows is kept once they join
            if !self.is_joined(space) {
                return;
            }
            let valid = &sp.validity().valid;
            if let Some(known) = self.entries_seen.get(space) {
                if known.len() != valid.len() {
                    let new = valid.iter().filter(|e| !known.contains(*e));
                    arrived.extend(new.filter_map(|e| Some(sp.entry(e)?.author())));
                }
            }
            if self.entries_seen.get(space).map(|k| k.len()) != Some(valid.len()) {
                self.entries_seen.insert(*space, valid.clone());
            }
            let adds = sp.judge().valid_adds();
            let mut whom: Vec<[u8; 32]> =
                sp.validity().members.iter().map(|m| m.identity).collect();
            whom.sort();
            whom.dedup();
            for who in whom {
                // the first that added them, by the order the log holds
                let added_by = adds
                    .iter()
                    .find(|(w, _)| *w == who)
                    .and_then(|(_, add)| sp.entry(add))
                    .map(|e| e.author());
                let group = journal::SeenGroup {
                    space: *space,
                    added_by,
                    first_seen: now,
                };
                saw(who, Some(group));
            }
        } else if sp.profile() == Profile::RELATIONSHIP {
            for x in relationship::introductions(sp) {
                saw(x.introduced, None);
                if x.creator != x.introducer {
                    saw(x.creator, None);
                }
            }
        } else {
            return;
        }
        for s in sightings.iter_mut() {
            s.seen_now = arrived.contains(&s.identity);
        }
        let mark = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for s in &sightings {
                s.identity.hash(&mut h);
                s.groups.iter().for_each(|g| g.added_by.hash(&mut h));
            }
            h.finish()
        };
        if arrived.is_empty() && self.seen_checked.get(space) == Some(&mark) {
            return;
        }
        if self.keep_seen(sightings) {
            self.seen_checked.insert(*space, mark);
        }
    }

    /// Keeps in the journal what the device's own file of names seen held,
    /// the first time there is an account to keep it in, and removes the
    /// file; then whom each group and relationship held here shows, where
    /// this device has not kept that since it started.
    pub(super) fn note_people_everywhere(&mut self) {
        if self.keeping_seen || self.journal_id().is_none() || self.identity.is_none() {
            return;
        }
        if let Some(kept) = self.legacy_seen.take() {
            if self.keep_seen(legacy_sightings(&kept)) {
                if let Err(e) = std::fs::remove_file(self.paths.names_seen()) {
                    if e.kind() != std::io::ErrorKind::NotFound {
                        tracing::warn!("names seen: the file kept: {e}");
                    }
                }
            } else {
                self.legacy_seen = Some(kept);
            }
        }
        let unchecked: Vec<SpaceId> = self
            .spaces
            .keys()
            .filter(|id| !self.seen_checked.contains_key(*id))
            .copied()
            .collect();
        for id in unchecked {
            if Some(id) != self.account_id() && !self.is_journal_space(&id) {
                self.note_people_in(&id);
            }
        }
    }

    /// Everything this device knows of `who`'s names, each source apart
    /// (`contact.md#who-a-person-knows`).
    pub fn names_of(&self, who: &[u8; 32]) -> PersonNames {
        self.names_of_in(who, &self.seen())
    }

    /// [`names_of`](Self::names_of), with everyone seen read once
    /// ([`seen`](Self::seen)) for a list of many.
    pub fn names_of_in(
        &self,
        who: &[u8; 32],
        seen: &BTreeMap<[u8; 32], journal::PersonSeen>,
    ) -> PersonNames {
        let mut out = PersonNames {
            past_self_given: past_names_in(seen, who),
            ..Default::default()
        };
        // what only an old journal not reviewed yet holds is marked (D258)
        if let Some(old) = self.old_seen() {
            out.old_devices = old.person(who);
            for s in &mut out.past_self_given {
                s.old_devices = old.name(who, &s.name);
            }
        }
        for c in self.contacts().into_iter().filter(|c| c.identity == *who) {
            if c.refused || c.recovery_of.is_some() {
                continue;
            }
            out.contact = true;
            if c.own && out.petname.is_none() {
                out.petname = Some(c.petname.clone());
            }
            if out.self_given.is_none() {
                out.self_given = c.suggested.clone();
            }
            if out.met.is_none() {
                out.met = c.met.clone();
            }
            if out.public_name.is_none() {
                out.public_name = c.public_name.clone();
            }
        }
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            if sp.profile() == cardinal_space::group::GROUP {
                let members = cardinal_space::group::members(sp);
                if let Some(m) = members.into_iter().find(|m| m.identity == *who) {
                    out.groups.push((*id, m.name));
                }
            } else if sp.profile() == Profile::RELATIONSHIP {
                for x in relationship::introductions(sp) {
                    if x.introduced != *who {
                        continue;
                    }
                    // a request's claim is its asker's, never the
                    // introducer's (`contact.md#introductions`)
                    let asked = x.creator != x.introducer;
                    if !asked {
                        out.introduced_by.push((x.introducer, x.group));
                    }
                    match x.claim {
                        Some(claim) if asked => out.asked_as.push((x.creator, claim)),
                        Some(claim) => out.introduced_as.push((x.introducer, claim)),
                        None => {}
                    }
                    if let Some(own) = x.self_given {
                        out.passed_on.push((x.creator, own));
                    }
                }
            }
        }
        out
    }

    /// Every name this device remembers of another identity than `who`
    /// and this person that matches `name` ([`match_key`]), each with its
    /// source: contacts by this person's petname, by the name they give
    /// themselves and by this person's public name for them, the names they
    /// gave themselves before, the names the groups held here give their
    /// members, and the names introductions carry, each introducer's own,
    /// each passed on and each an asker's. Software MUST warn when a name
    /// matches another identity it remembers
    /// (`contact.md#who-a-person-knows`). Sorted by identity.
    pub fn name_matches(&self, who: &[u8; 32], name: &str) -> Vec<NameMatch> {
        let key = match_key(name);
        if key.is_empty() {
            return Vec::new();
        }
        let me = self.me();
        let mut out: Vec<NameMatch> = Vec::new();
        self.each_name(|identity, name, source| {
            if identity != *who && Some(identity) != me && match_key(name) == key {
                out.push(NameMatch {
                    identity,
                    name: name.to_owned(),
                    source,
                });
            }
        });
        out.sort_by_key(|a| a.identity);
        out
    }

    /// Every name this device remembers, by what it is compared as: for a
    /// list that warns of each of its people's names, worked out once
    /// rather than once a row ([`NameIndex::matches`] is
    /// [`name_matches`](Self::name_matches)).
    pub fn name_index(&self) -> NameIndex {
        let mut by_key: HashMap<String, Vec<NameMatch>> = HashMap::new();
        self.each_name(|identity, name, source| {
            let key = match_key(name);
            if !key.is_empty() {
                by_key.entry(key).or_default().push(NameMatch {
                    identity,
                    name: name.to_owned(),
                    source,
                });
            }
        });
        NameIndex {
            me: self.me(),
            by_key,
        }
    }

    /// Calls `f` with every name this device remembers, whose it is and
    /// its source, in one order.
    fn each_name(&self, mut f: impl FnMut([u8; 32], &str, Source)) {
        for c in self.contacts() {
            if c.recovery_of.is_some() {
                continue;
            }
            if c.own {
                f(c.identity, &c.petname, Source::Petname);
            }
            if let Some(s) = &c.suggested {
                f(c.identity, s, Source::SelfGiven);
            }
            if let Some(p) = &c.public_name {
                f(c.identity, p, Source::PublicName);
            }
        }
        for (identity, p) in self.seen() {
            for s in past_names_of(&p) {
                f(identity, &s.name, Source::PastSelfGiven(s.clone()));
            }
        }
        for (id, h) in &self.spaces {
            let Some(sp) = h.space.as_ref() else { continue };
            if sp.profile() == cardinal_space::group::GROUP {
                for m in cardinal_space::group::members(sp) {
                    if let Some(n) = &m.name {
                        f(m.identity, n, Source::Group(*id));
                    }
                }
            } else if sp.profile() == Profile::RELATIONSHIP {
                for x in relationship::introductions(sp) {
                    // a request's claim is its asker's, never the
                    // introducer's (`contact.md#introductions`)
                    let claimed = match x.creator == x.introducer {
                        true => Source::Introducer(x.introducer),
                        false => Source::Asker(x.creator),
                    };
                    if let Some(claim) = &x.claim {
                        f(x.introduced, claim, claimed);
                    }
                    if let Some(own) = &x.self_given {
                        f(x.introduced, own, Source::PassedOn(x.creator));
                    }
                }
            }
        }
    }

    /// Everyone the person has seen who is not their contact (D148, D164,
    /// `profiles.md#people-seen`), as the journal keeps them: whoever gave
    /// themselves a name one of their devices saw, the members of the
    /// groups held, and everyone the introductions held name. Not this
    /// person, nor anyone a contact record names, refused or not: a contact
    /// is listed as one, and someone refused is hidden wherever people are
    /// listed. Sorted.
    pub fn people_seen(&self) -> Vec<[u8; 32]> {
        let me = self.me();
        let contacts = self.contacts();
        self.seen()
            .into_keys()
            .filter(|who| Some(*who) != me && !contacts.iter().any(|c| c.identity == *who))
            .collect()
    }

    /// The other identities this device remembers by a name that matches
    /// `name` ([`name_matches`](Self::name_matches)). Sorted.
    pub fn same_name(&self, who: &[u8; 32], name: &str) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = self
            .name_matches(who, name)
            .into_iter()
            .map(|m| m.identity)
            .collect();
        out.dedup();
        out
    }

    /// What the device's own file of names seen holds, from before they
    /// were kept in the account: `None` where there is none.
    pub(super) fn load_legacy_seen(paths: &Paths) -> Option<BTreeMap<[u8; 32], Vec<SelfName>>> {
        let bytes = std::fs::read(paths.names_seen()).ok()?;
        match decode_names_seen(&bytes) {
            Some(m) => Some(m),
            None => {
                tracing::warn!("names seen: the file is malformed, and is not read");
                Some(BTreeMap::new())
            }
        }
    }
}

/// The last name `who` gave itself that `seen` holds: what `names` gives
/// as `self_given` of someone only seen, and `group-members` as each
/// member's `suggested` (D148, D283).
pub fn last_self_given(
    seen: &BTreeMap<[u8; 32], journal::PersonSeen>,
    who: &[u8; 32],
) -> Option<String> {
    past_names_in(seen, who).pop().map(|s| s.name)
}

/// The names `who` gave itself that `seen` holds, oldest first.
fn past_names_in(seen: &BTreeMap<[u8; 32], journal::PersonSeen>, who: &[u8; 32]) -> Vec<SelfName> {
    seen.get(who).map(past_names_of).unwrap_or_default()
}

fn past_names_of(p: &journal::PersonSeen) -> Vec<SelfName> {
    p.names
        .iter()
        .filter_map(|n| {
            Some(SelfName {
                name: n.name.clone(),
                first_seen_ms: n.first_seen,
                heard: Heard::from_u64(n.how)?,
                old_devices: false,
            })
        })
        .collect()
}

/// What the device's own file held, as sightings to keep in the journal:
/// each person first and last seen when the earliest and the latest name
/// of theirs it held was first seen, and each name as it was kept, without
/// the space it came with, which a `seen as` does not hold. A name it took
/// from the account's contact record (how 3 there) is not one it saw, and
/// was left out when the file was read: the record holds it still.
fn legacy_sightings(kept: &BTreeMap<[u8; 32], Vec<SelfName>>) -> Vec<journal::Sighting> {
    let mut out = Vec::new();
    for (who, names) in kept {
        let names: Vec<journal::SeenName> = names
            .iter()
            .map(|s| journal::SeenName {
                name: s.name.clone(),
                first_seen: s.first_seen_ms,
                how: s.heard as u64,
            })
            .collect();
        let (Some(first), Some(last)) = (
            names.iter().map(|n| n.first_seen).min(),
            names.iter().map(|n| n.first_seen).max(),
        ) else {
            continue;
        };
        out.push(journal::Sighting {
            identity: *who,
            first_seen: first,
            last_seen: last,
            seen_now: false,
            names,
            groups: Vec::new(),
        });
    }
    out
}

fn decode_names_seen(bytes: &[u8]) -> Option<BTreeMap<[u8; 32], Vec<SelfName>>> {
    let rec = Record::decode(bytes).ok()?;
    let mut out = BTreeMap::new();
    for p in rec.list(1).ok()? {
        let p = p.as_record()?;
        let who = p.bytes_n::<32>(1).ok()?;
        let mut seen = Vec::new();
        for s in p.list(2).ok()? {
            let s = s.as_record()?;
            let name = s.text(1).ok()?.to_owned();
            let first_seen_ms = s.uint(2).ok()?;
            s.opt_bytes_n::<32>(4).ok()?;
            // 3, a name copied from the account's contact record, was
            // never one this device saw
            let heard = match s.uint(3).ok()? {
                3 => continue,
                n => Heard::from_u64(n)?,
            };
            seen.push(SelfName {
                name,
                first_seen_ms,
                heard,
                old_devices: false,
            });
        }
        out.insert(who, seen);
    }
    Some(out)
}
