//! The journal profile (`profiles.md#journal`, D235–D238): a space whose
//! only member is its owner, where the person's own devices keep what they
//! notice, as the account keeps what the person decides: who they have
//! seen ([`people_seen`]), how far they have read in each space
//! ([`read_positions`]), and the settings that only remember what the
//! devices did or the person put aside ([`settings_starting`], D301).
//! Nobody else ever holds it.

use std::collections::BTreeMap;

use cardinal_encoding::{Record, Value};

use crate::account::short_key;
use crate::entry::{IdentityId, NodeId, NodeKind, Profile, SpaceId, SpaceOp};
use crate::state::{State, ROOT};

/// The journal profile (`profiles.md#profiles`): one identity, its owner.
pub const JOURNAL: Profile = Profile::JOURNAL;

/// Person seen kind (`profiles.md#people-seen`, D164, D235): someone this
/// person has seen, contact or not.
pub const PERSON_SEEN: u64 = 1;
/// Seen as kind, under a person seen node: a name they gave themselves.
pub const SEEN_AS: u64 = 2;
/// Seen in kind, under a person seen node: a group they were seen in.
pub const SEEN_IN: u64 = 3;
/// Read position kind (`profiles.md#read-positions`, D237): `1: space id;
/// 2: id of the last message read there`, absent: everything of that space
/// shown is read.
pub const READ_POSITION: u64 = 4;

/// Setting kind (`profiles.md#journal-settings`, D301): `1: name (text);
/// 2: value`, read as the account's settings are, the latest write of a
/// name counting. What the devices did or the person put aside, which
/// recovery does not need: the names the specification gives
/// ([`DISMISSED`], [`TAKE_ON_DECLINED`], [`RECOVERY_STEPS`]), and any
/// other, a note of the writer's software that other software leaves
/// alone. A value not of its setting's shape is malformed, and the
/// setting counts as not written (D311): [`flagged`] reads the first two
/// so.
pub const SETTING: u64 = 5;

/// Taken for programs kind (`profiles.md#journal`, D320): `1: space id of
/// an application's space the person accepted; 2: the application, by its
/// document's hash; 3: revoked (bool)`. Every device of the person gives
/// that space to each program approved there for that application.
pub const TAKEN_FOR_PROGRAMS: u64 = 6;

/// `create` of a `taken for programs` node: the person took `space`, of the
/// application `application`, for their programs (D320).
pub fn create_taken(space: &SpaceId, application: &[u8; 32]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(TAKEN_FOR_PROGRAMS),
        ROOT,
        "",
        Record::new().with(1, *space).with(2, *application),
    )
}

/// The ops that take from the journal what names a deleted space: that it
/// was taken for programs, how far it was read, and how its lists stand
/// (`spaces.md#deleting-a-space`, D369, D385).
pub fn forget_space_ops(state: &State, space: &SpaceId) -> Vec<SpaceOp> {
    let id: String = space.iter().map(|b| format!("{b:02x}")).collect();
    let stand = [SORT, OWN_ORDER].map(|s| format!("{s}{id}"));
    let settings = stand.iter().flat_map(|s| settings_starting(state, s));
    let settings = settings.map(|(node, ..)| SpaceOp::delete(node));
    let nodes = state.children(&ROOT).into_iter();
    let of_it = nodes.filter(|n| {
        let taken = n.kind == NodeKind::Uint(TAKEN_FOR_PROGRAMS)
            && !n.deleted
            && n.field(1).and_then(id32).as_ref() == Some(space);
        taken || position_for(n, space)
    });
    let of_it = of_it.map(|n| SpaceOp::delete(n.id));
    of_it.chain(settings).collect()
}

/// The spaces taken for programs in `state` and not revoked, each with its
/// application (D320); a node whose fields 1 and 2 are not 32 bytes each
/// is none.
pub fn taken_in(state: &State) -> Vec<(SpaceId, [u8; 32])> {
    let mut out = Vec::new();
    for n in state.children(&ROOT) {
        if n.kind != NodeKind::Uint(TAKEN_FOR_PROGRAMS) || n.deleted {
            continue;
        }
        let b32 = |k| -> Option<[u8; 32]> {
            n.values(k)
                .iter()
                .rev()
                .find_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok())
        };
        let revoked = n
            .values(3)
            .iter()
            .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(true));
        if let (Some(space), Some(app), false) = (b32(1), b32(2), revoked) {
            out.push((space, app));
        }
    }
    out
}

/// Invited by kind (`profiles.md#journal`, D324, proposed by node round
/// 1220c): `1: the inviter's identity id; 2: when the person was first
/// told, milliseconds by the clock of the device that wrote it; 3: declined
/// (bool)`. The person is told of an inviter's invitation in a shared space
/// once, on whichever of their devices first finds one, and on none once a
/// node names that inviter.
pub const INVITED_BY: u64 = 7;

/// `create` of an `invited by` node: the person was told now of an
/// invitation from `inviter`, and declined it already where `declined`.
pub fn create_invited(inviter: &IdentityId, told: u64, declined: bool) -> SpaceOp {
    let fields = Record::new().with(1, *inviter).with(2, told);
    let fields = match declined {
        true => fields.with(3, true),
        false => fields,
    };
    SpaceOp::create(NodeKind::Uint(INVITED_BY), ROOT, "", fields)
}

/// The person said no to the invitation an `invited by` node is about.
pub fn set_declined(node: NodeId) -> SpaceOp {
    SpaceOp::set(node, 3, Some(Value::from(true)))
}

/// An `invited by` node, as a journal holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invited {
    pub node: NodeId,
    pub inviter: IdentityId,
    pub told: u64,
    pub declined: bool,
}

/// The `invited by` nodes of `state`, not deleted; one whose field 1 is
/// not 32 bytes is none. Two for one inviter, written at once on two
/// devices, both count: the inviter was told of, and declined where
/// either says so.
pub fn invited_in(state: &State) -> Vec<Invited> {
    let mut out = Vec::new();
    for n in state.children(&ROOT) {
        if n.kind != NodeKind::Uint(INVITED_BY) || n.deleted {
            continue;
        }
        let inviter = n
            .values(1)
            .iter()
            .find_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok());
        let Some(inviter) = inviter else { continue };
        let told = n
            .values(2)
            .iter()
            .find_map(|v| v.value.as_ref()?.as_uint())
            .unwrap_or(0);
        let declined = n
            .values(3)
            .iter()
            .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(true));
        out.push(Invited {
            node: n.id,
            inviter,
            told,
            declined,
        });
    }
    out
}

/// What a copy into a journal carries of the inviters told of (D324):
/// each in `from` that `into` has no node for, declined where any node
/// says so.
fn invited_copy(from: &[&State], into: &State) -> Vec<SpaceOp> {
    let have = invited_in(into);
    let mut out: Vec<Invited> = Vec::new();
    for st in from {
        for i in invited_in(st) {
            if have.iter().any(|h| h.inviter == i.inviter) {
                continue;
            }
            match out.iter_mut().find(|o| o.inviter == i.inviter) {
                Some(o) => o.declined |= i.declined,
                None => out.push(i),
            }
        }
    }
    out.iter()
        .map(|i| create_invited(&i.inviter, i.told, i.declined))
        .collect()
}

/// What a copy into a journal carries of the spaces taken for programs
/// (D320): each taken and not revoked in `from` that `into` does not hold
/// so. One revoked gives nothing, and is not carried.
fn taken_copy(from: &[&State], into: &State) -> Vec<SpaceOp> {
    let have = taken_in(into);
    let mut out: Vec<(SpaceId, [u8; 32])> = Vec::new();
    for st in from {
        for t in taken_in(st) {
            if !have.contains(&t) && !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out.iter().map(|(s, a)| create_taken(s, a)).collect()
}

/// `introductions: dismissed <id>` = true, `<id>` an introduction
/// request's node in lower-case hex: the person said no thanks to a
/// request whose introduction the one it names refused (D286); none of
/// their devices lists it again.
pub const DISMISSED: &str = "introductions: dismissed ";

/// `take on: declined <id>` = true, `<id>` in lower-case hex the entry that
/// set the ask to take a group on (field 4 of the person's member node):
/// the person said no to taking the group on; none of their devices asks
/// again until the owner asks anew, and the owner is not told (D311).
pub const TAKE_ON_DECLINED: &str = "take on: declined ";

/// `sort: <id>` = a uint, and `own order: <id>` = a record, `<id>` an
/// application's space in lower-case hex: how the person has its lists stand
/// for themselves (`basics/looks.md`, "Sorted for oneself", D385).
pub const SORT: &str = "sort: ";
pub const OWN_ORDER: &str = "own order: ";

/// The ids a flag setting holds, of settings `(name, value)` as the
/// journals give them: each name `prefix` followed by the `N` bytes of an
/// id in lower-case hex, its value true ([`DISMISSED`], node ids of 16
/// bytes; [`TAKE_ON_DECLINED`], entry ids of 32). A setting not of that
/// shape, such as an id in upper case or of another length, or a value
/// that is not true, is malformed, and counts as not written (D311).
pub fn flagged<const N: usize>(
    settings: impl IntoIterator<Item = (String, Value)>,
    prefix: &str,
) -> std::collections::BTreeSet<[u8; N]> {
    settings
        .into_iter()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .filter_map(|(name, _)| hex_id::<N>(name.strip_prefix(prefix)?))
        .collect()
}

/// `N` bytes written as `2 * N` lower-case hex digits, and nothing else.
fn hex_id<const N: usize>(digits: &str) -> Option<[u8; N]> {
    let value = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let digits = digits.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(digits.chunks(2)) {
        *o = value(pair[0])? << 4 | value(pair[1])?;
    }
    Some(out)
}

/// `recovery steps` = `{1: begun (ms, the writer's clock); 2: by the
/// sheet; 3: the device that came back; 4: steps of 5 to 7 set aside;
/// 5: devices no longer had; 6: devices still had}`: where the person's
/// last recovery has got to. Where there are more, the latest `begun`
/// counts.
pub const RECOVERY_STEPS: &str = "recovery steps";

/// `create` of a setting node.
pub fn create_setting(name: &str, value: impl Into<Value>) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(SETTING),
        ROOT,
        "",
        Record::new().with(1, name).with(2, value.into()),
    )
}

/// The setting nodes not deleted whose name starts with `prefix`, each
/// with its node, name and value, as the account's are read
/// ([`account::settings_starting`](crate::account::settings_starting)).
pub fn settings_starting(state: &State, prefix: &str) -> Vec<(NodeId, String, Value)> {
    crate::account::settings_of_kind(state, SETTING, prefix)
}

/// When something was written: by the time its entry gives, then in log order.
pub type Written = (Option<u64>, Option<usize>);

/// The settings of a journal whose name starts with `prefix`, each with the
/// value written last and when that was: also where two devices wrote it while
/// apart, each on a node of its own or on the same one.
pub fn settings_latest(sp: &crate::Space, prefix: &str) -> BTreeMap<String, (Written, Value)> {
    let mut out: BTreeMap<String, (Written, Value)> = BTreeMap::new();
    for (id, name, _) in settings_starting(sp.state(), prefix) {
        let Some(n) = sp.state().node(&id) else {
            continue;
        };
        for v in n.values(2) {
            let Some(value) = &v.value else { continue };
            let time = sp.dag().get(&v.entry).and_then(|e| e.time());
            let when = (time, sp.dag().position(&v.entry));
            if out.get(&name).is_none_or(|(w, _)| *w < when) {
                out.insert(name.clone(), (when, value.clone()));
            }
        }
    }
    out
}

/// `begun` of a [`RECOVERY_STEPS`] value, 0 where it has none.
pub fn steps_begun(v: &Value) -> u64 {
    v.as_record()
        .and_then(|r| r.get(1))
        .and_then(Value::as_uint)
        .unwrap_or(0)
}

/// What a journal `into` lacks of the settings of `from`: for each name
/// `into` has no setting of, one node with the value read in `from`
/// (the latest written; for [`RECOVERY_STEPS`], the latest begun); and
/// [`RECOVERY_STEPS`] where `from`'s was begun after every one `into`
/// holds. A name `into` has already keeps its value there.
fn settings_copy(from: &[&State], into: &State) -> Vec<SpaceOp> {
    let have = settings_starting(into, "");
    let mut chosen: BTreeMap<String, Value> = BTreeMap::new();
    for st in from {
        for (_, name, value) in settings_starting(st, "") {
            match chosen.get(&name) {
                Some(v) if name == RECOVERY_STEPS && steps_begun(v) >= steps_begun(&value) => {}
                _ => {
                    chosen.insert(name, value);
                }
            }
        }
    }
    chosen
        .into_iter()
        .filter(|(name, value)| {
            let held: Vec<&Value> = have
                .iter()
                .filter(|(_, n, _)| n == name)
                .map(|(_, _, v)| v)
                .collect();
            if name == RECOVERY_STEPS {
                held.iter().all(|v| steps_begun(v) < steps_begun(value))
            } else {
                held.is_empty()
            }
        })
        .map(|(name, value)| create_setting(&name, value))
        .collect()
}

/// How a name someone gave themselves came (`profiles.md#journal`, kind 2,
/// field 3): the hello of a session.
pub const SEEN_HELLO: u64 = 1;
/// An invitation.
pub const SEEN_INVITATION: u64 = 2;
/// What they wrote in the space the two share (D371).
pub const SEEN_RELATIONSHIP: u64 = 3;

/// Last seen is written at most this often for one identity, from the
/// latest the journal holds (`profiles.md#people-seen`): 24 hours, in ms.
pub const LAST_SEEN_EVERY_MS: u64 = 24 * 60 * 60 * 1000;

/// A name someone gave themselves, as the person's devices saw it: a
/// `seen as` node (`profiles.md#people-seen`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenName {
    /// The name, as given.
    pub name: String,
    /// When it was first seen, ms by the clock of the device that wrote it.
    pub first_seen: u64,
    /// How it came: [`SEEN_HELLO`], [`SEEN_INVITATION`] or [`SEEN_RELATIONSHIP`].
    pub how: u64,
}

/// A group someone was seen in: a `seen in` node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenGroup {
    /// The group.
    pub space: SpaceId,
    /// The author of the `add_member` that added them there, where one did.
    pub added_by: Option<IdentityId>,
    /// When it was first seen.
    pub first_seen: u64,
}

/// Someone the person has seen, as every `person seen` node of theirs
/// reads together (`profiles.md#people-seen`): two made at once both
/// count, with the earliest first seen, the latest last seen, and the
/// nodes under both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonSeen {
    /// Their identity.
    pub identity: IdentityId,
    /// Their person seen nodes, lowest first.
    pub nodes: Vec<NodeId>,
    /// The earliest first seen of any value of any of them.
    pub first_seen: u64,
    /// The latest last seen of any value of any of them.
    pub last_seen: u64,
    /// Each name they gave themselves that was seen, once each, with the
    /// earliest it was first seen: oldest first.
    pub names: Vec<SeenName>,
    /// Each group they were seen in, once each, earliest first.
    pub groups: Vec<SeenGroup>,
}

/// Every uint value of a field, concurrent ones included; `None` where the
/// field has none, or a value that is not a uint: written so, the node is
/// malformed.
fn uints(n: &crate::state::Node, key: u64) -> Option<Vec<u64>> {
    let vs: Vec<u64> = n
        .values(key)
        .iter()
        .filter_map(|v| v.value.as_ref())
        .map(Value::as_uint)
        .collect::<Option<_>>()?;
    (!vs.is_empty()).then_some(vs)
}

fn id32(v: &Value) -> Option<[u8; 32]> {
    v.as_bytes()?.try_into().ok()
}

/// A `seen as` node, where it is written as its table says.
fn seen_name(n: &crate::state::Node) -> Option<SeenName> {
    let name = n.field(1)?.as_text()?;
    if name.trim().is_empty() {
        return None;
    }
    let how = n.field(3)?.as_uint()?;
    if !(SEEN_HELLO..=SEEN_RELATIONSHIP).contains(&how) {
        return None;
    }
    Some(SeenName {
        name: name.to_owned(),
        first_seen: uints(n, 2)?.into_iter().min()?,
        how,
    })
}

/// A `seen in` node, where it is written as its table says.
fn seen_group(n: &crate::state::Node) -> Option<SeenGroup> {
    let added_by = match n.field(2) {
        None => None,
        Some(v) => Some(id32(v)?),
    };
    Some(SeenGroup {
        space: id32(n.field(1)?)?,
        added_by,
        first_seen: uints(n, 3)?.into_iter().min()?,
    })
}

/// Everyone the person has seen, by identity (`profiles.md#people-seen`):
/// the person seen nodes that are not deleted and are written as their
/// table says, those of one identity read together. A node under one that
/// is not so written is no record of anything.
pub fn people_seen(state: &State) -> std::collections::BTreeMap<IdentityId, PersonSeen> {
    let mut out: std::collections::BTreeMap<IdentityId, PersonSeen> = Default::default();
    for n in state.children(&ROOT) {
        if n.kind != NodeKind::Uint(PERSON_SEEN) || n.deleted {
            continue;
        }
        let Some(who) = n.field(1).and_then(id32) else {
            continue;
        };
        let (Some(first), Some(last)) = (uints(n, 2), uints(n, 3)) else {
            continue;
        };
        let p = out.entry(who).or_insert_with(|| PersonSeen {
            identity: who,
            nodes: Vec::new(),
            first_seen: u64::MAX,
            last_seen: 0,
            names: Vec::new(),
            groups: Vec::new(),
        });
        p.nodes.push(n.id);
        p.first_seen = p
            .first_seen
            .min(first.into_iter().min().unwrap_or(u64::MAX));
        p.last_seen = p.last_seen.max(last.into_iter().max().unwrap_or(0));
        for c in state.children(&n.id) {
            if c.deleted {
                continue;
            }
            if c.kind == NodeKind::Uint(SEEN_AS) {
                let Some(s) = seen_name(c) else { continue };
                match p.names.iter_mut().find(|x| x.name == s.name) {
                    Some(x) if s.first_seen < x.first_seen => *x = s,
                    Some(_) => {}
                    None => p.names.push(s),
                }
            } else if c.kind == NodeKind::Uint(SEEN_IN) {
                let Some(g) = seen_group(c) else { continue };
                match p.groups.iter_mut().find(|x| x.space == g.space) {
                    Some(x) if g.first_seen < x.first_seen => *x = g,
                    Some(_) => {}
                    None => p.groups.push(g),
                }
            }
        }
    }
    for p in out.values_mut() {
        p.nodes.sort();
        p.names
            .sort_by(|a, b| (a.first_seen, &a.name).cmp(&(b.first_seen, &b.name)));
        p.groups.sort_by_key(|g| (g.first_seen, g.space));
    }
    out
}

/// What a device saw of one identity, to be kept in the journal
/// ([`Sighting::plan`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    /// Whom.
    pub identity: IdentityId,
    /// First and last seen for a person seen node made for them: now, or
    /// what a device kept before there were these nodes.
    pub first_seen: u64,
    /// See `first_seen`.
    pub last_seen: u64,
    /// Whether last seen is written, where 24 hours have gone by since the
    /// latest the journal holds: they were seen now.
    pub seen_now: bool,
    /// The names they gave themselves that were seen.
    pub names: Vec<SeenName>,
    /// The groups they were seen in.
    pub groups: Vec<SeenGroup>,
}

/// What a [`Sighting`] writes, made into ops by [`SeenPlan::ops`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenPlan {
    /// The person seen node the rest goes under, or `None` for one made by
    /// these ops, with `identity`, `first_seen` and `last_seen`.
    under: Option<NodeId>,
    identity: IdentityId,
    first_seen: u64,
    last_seen: u64,
    /// Last seen, set on `under`.
    last: Option<u64>,
    /// First seen, set on `under`: only in a copy, where another journal
    /// saw them earlier.
    first: Option<u64>,
    names: Vec<SeenName>,
    groups: Vec<SeenGroup>,
}

impl Sighting {
    /// What keeping this writes, given what the journal holds of them
    /// (`known`, from [`people_seen`]), `now` by this device's clock:
    /// nothing at all where it holds all of it already. A person seen node
    /// where there is none; last seen where they were seen now and the
    /// latest the journal holds is 24 hours old; a node under the lowest
    /// of theirs for each name and group it does not hold. First seen is
    /// never written again.
    pub fn plan(&self, known: Option<&PersonSeen>, now: u64) -> Option<SeenPlan> {
        let mut names: Vec<SeenName> = Vec::new();
        for s in &self.names {
            let held = known.is_some_and(|k| k.names.iter().any(|x| x.name == s.name));
            if !held && !s.name.trim().is_empty() && !names.iter().any(|x| x.name == s.name) {
                names.push(s.clone());
            }
        }
        let mut groups: Vec<SeenGroup> = Vec::new();
        for g in &self.groups {
            let held = known.is_some_and(|k| k.groups.iter().any(|x| x.space == g.space));
            if !held && !groups.iter().any(|x| x.space == g.space) {
                groups.push(g.clone());
            }
        }
        let under = known.and_then(|k| k.nodes.first().copied());
        let last = match known {
            Some(k) if self.seen_now && now >= k.last_seen.saturating_add(LAST_SEEN_EVERY_MS) => {
                Some(now)
            }
            _ => None,
        };
        if under.is_some() && last.is_none() && names.is_empty() && groups.is_empty() {
            return None;
        }
        Some(SeenPlan {
            under,
            identity: self.identity,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            last,
            first: None,
            names,
            groups,
        })
    }
}

impl SeenPlan {
    /// How many ops [`ops`](Self::ops) gives.
    pub fn len(&self) -> usize {
        usize::from(self.under.is_none() || self.last.is_some())
            + usize::from(self.under.is_some() && self.first.is_some())
            + self.names.len()
            + self.groups.len()
    }

    /// Whether it gives none (it never does).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The ops, to stand at `at` in their entry's op list: a node made by
    /// one of them is named by its place there.
    pub fn ops(&self, at: u32) -> Vec<SpaceOp> {
        let mut ops = Vec::new();
        let child = |kind: u64, fields: Record| match self.under {
            Some(node) => SpaceOp::create(NodeKind::Uint(kind), node, "", fields),
            None => SpaceOp::create_under(NodeKind::Uint(kind), at, "", fields),
        };
        match self.under {
            None => ops.push(SpaceOp::create(
                NodeKind::Uint(PERSON_SEEN),
                ROOT,
                &short_key(&self.identity),
                Record::new()
                    .with(1, self.identity)
                    .with(2, self.first_seen)
                    .with(3, self.last_seen),
            )),
            Some(node) => {
                if let Some(t) = self.first {
                    ops.push(SpaceOp::set(node, 2, Some(Value::from(t))));
                }
                if let Some(t) = self.last {
                    ops.push(SpaceOp::set(node, 3, Some(Value::from(t))));
                }
            }
        }
        for s in &self.names {
            ops.push(child(
                SEEN_AS,
                Record::new()
                    .with(1, s.name.as_str())
                    .with(2, s.first_seen)
                    .with(3, s.how),
            ));
        }
        for g in &self.groups {
            ops.push(child(
                SEEN_IN,
                Record::new()
                    .with(1, g.space)
                    .with_opt(2, g.added_by)
                    .with(3, g.first_seen),
            ));
        }
        ops
    }
}

/// The entries keeping `sightings` writes, each a list of ops, given what
/// the journal holds (`state`) and `now`: the plans packed in order, none
/// cut across two entries, each entry's ops at most `max_bytes` encoded
/// unless one plan alone is more. Empty where the journal holds it all.
pub fn seen_entries(
    state: &State,
    sightings: &[Sighting],
    now: u64,
    max_bytes: usize,
) -> Vec<Vec<SpaceOp>> {
    let known = people_seen(state);
    // two sightings of one identity at once go in one plan, so as to make
    // one node for them
    let mut merged: Vec<Sighting> = Vec::new();
    for s in sightings {
        match merged.iter_mut().find(|m| m.identity == s.identity) {
            Some(m) => {
                m.first_seen = m.first_seen.min(s.first_seen);
                m.last_seen = m.last_seen.max(s.last_seen);
                m.seen_now |= s.seen_now;
                m.names.extend(s.names.iter().cloned());
                m.groups.extend(s.groups.iter().cloned());
            }
            None => merged.push(s.clone()),
        }
    }
    let plans: Vec<SeenPlan> = merged
        .iter()
        .filter_map(|s| s.plan(known.get(&s.identity), now))
        .collect();
    pack(&plans, max_bytes)
}

/// The plans' ops packed in order, none cut across two entries, each
/// entry's ops at most `max_bytes` encoded unless one plan alone is more.
fn pack(plans: &[SeenPlan], max_bytes: usize) -> Vec<Vec<SpaceOp>> {
    let mut out: Vec<Vec<SpaceOp>> = Vec::new();
    let mut cur: Vec<SpaceOp> = Vec::new();
    let mut size = 0;
    for plan in plans {
        let mut ops = plan.ops(cur.len() as u32);
        let n: usize = ops.iter().map(|o| o.record().encode().len() + 8).sum();
        if !cur.is_empty() && size + n > max_bytes {
            out.push(std::mem::take(&mut cur));
            size = 0;
            ops = plan.ops(0);
        }
        size += n;
        cur.extend(ops);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// A read position: the last message read in a space, or `None`, field 2
/// absent, for everything of that space shown (`profiles.md#read-positions`).
pub type Position = Option<NodeId>;

/// Whether `n` is a read position node for `space`, not deleted.
fn position_for(n: &crate::state::Node, space: &SpaceId) -> bool {
    n.kind == NodeKind::Uint(READ_POSITION)
        && !n.deleted
        && n.field(1).and_then(id32).as_ref() == Some(space)
}

/// The positions one read position node holds: every value of field 2,
/// concurrent ones included, each a message, or `None` where the field is
/// absent or cleared. A value that is not a node id is no position; a node
/// whose every value is so stands for none.
fn positions_of(n: &crate::state::Node) -> Vec<Position> {
    let vs = n.values(2);
    if vs.is_empty() {
        return vec![None];
    }
    vs.iter()
        .filter_map(|v| match &v.value {
            None => Some(None),
            Some(v) => Some(Some(NodeId::try_from(v.as_bytes()?).ok()?)),
        })
        .collect()
}

/// The person's read positions for `space` (`profiles.md#read-positions`):
/// every value of every node for it. Two nodes for one space, made at once
/// by two devices, both count: a message is read if either comes after it.
/// Empty where the journal holds none.
pub fn read_positions(state: &State, space: &SpaceId) -> Vec<Position> {
    let nodes = state.children(&ROOT).into_iter();
    let mut out: Vec<Position> = nodes
        .filter(|n| position_for(n, space))
        .flat_map(positions_of)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Every read position the journal holds, by space.
pub fn all_positions(state: &State) -> BTreeMap<SpaceId, Vec<Position>> {
    let mut out: BTreeMap<SpaceId, Vec<Position>> = BTreeMap::new();
    for n in state.children(&ROOT) {
        if n.kind != NodeKind::Uint(READ_POSITION) || n.deleted {
            continue;
        }
        let Some(space) = n.field(1).and_then(id32) else {
            continue;
        };
        let at = out.entry(space).or_default();
        for p in positions_of(n) {
            if !at.contains(&p) {
                at.push(p);
            }
        }
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

/// What keeps `position` as the person's read position in `space`: a
/// `set` of field 2 on each node the journal has for it (a `None` clears
/// it: everything shown is read), or a new node.
pub fn position_ops(state: &State, space: &SpaceId, position: Position) -> Vec<SpaceOp> {
    let nodes: Vec<NodeId> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| position_for(n, space))
        .map(|n| n.id)
        .collect();
    if nodes.is_empty() {
        return vec![create_position(space, position)];
    }
    nodes
        .into_iter()
        .map(|n| SpaceOp::set(n, 2, position.map(Value::from)))
        .collect()
}

/// What the journal writes to make `positions`, messages of `space`, the
/// person's read positions there: a message is read if any of them comes
/// after it (`profiles.md#read-positions`). Where one message does not come
/// after every other read, as two members' messages said at once, each is
/// a position of its own, on a node of its own. The nodes held already
/// take them in turn, any left over the first, and the rest are created.
/// Empty `positions` writes nothing.
pub fn positions_ops(state: &State, space: &SpaceId, positions: &[NodeId]) -> Vec<SpaceOp> {
    let Some(first) = positions.first() else {
        return Vec::new();
    };
    let nodes: Vec<NodeId> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| position_for(n, space))
        .map(|n| n.id)
        .collect();
    let mut ops: Vec<SpaceOp> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| SpaceOp::set(*n, 2, Some(Value::from(*positions.get(i).unwrap_or(first)))))
        .collect();
    for p in positions.iter().skip(nodes.len()) {
        ops.push(create_position(space, Some(*p)));
    }
    ops
}

/// `create` of a read position node.
pub fn create_position(space: &SpaceId, position: Position) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(READ_POSITION),
        ROOT,
        "read",
        Record::new().with(1, *space).with_opt(2, position),
    )
}

/// What the journal writes when the person's device follows `old` to its
/// successor `new` (`profiles.md#account`, "A successor takes its place"):
/// where it holds no position for `new`, each of `old`'s, for `new`.
pub fn successor_position_ops(state: &State, old: &SpaceId, new: &SpaceId) -> Vec<SpaceOp> {
    if !read_positions(state, new).is_empty() {
        return Vec::new();
    }
    read_positions(state, old)
        .into_iter()
        .map(|p| create_position(new, p))
        .collect()
}

/// Everyone seen in any of `states`, two journals named at once, read
/// together as two nodes of one journal are ([`people_seen`]): the
/// earliest first seen, the latest last seen, every name and group. The
/// nodes are those of the first state that has them, then the others'.
pub fn people_seen_in(states: &[&State]) -> BTreeMap<IdentityId, PersonSeen> {
    let mut all: BTreeMap<IdentityId, PersonSeen> = BTreeMap::new();
    for st in states {
        for (who, p) in people_seen(st) {
            match all.get_mut(&who) {
                None => {
                    all.insert(who, p);
                }
                Some(a) => {
                    a.first_seen = a.first_seen.min(p.first_seen);
                    a.last_seen = a.last_seen.max(p.last_seen);
                    a.nodes.extend(p.nodes);
                    for n in p.names {
                        match a.names.iter_mut().find(|x| x.name == n.name) {
                            Some(x) if n.first_seen < x.first_seen => *x = n,
                            Some(_) => {}
                            None => a.names.push(n),
                        }
                    }
                    for g in p.groups {
                        match a.groups.iter_mut().find(|x| x.space == g.space) {
                            Some(x) if g.first_seen < x.first_seen => *x = g,
                            Some(_) => {}
                            None => a.groups.push(g),
                        }
                    }
                    a.names
                        .sort_by(|x, y| (x.first_seen, &x.name).cmp(&(y.first_seen, &y.name)));
                    a.groups.sort_by_key(|g| (g.first_seen, g.space));
                }
            }
        }
    }
    all
}

/// What a journal `into` lacks of the others, `from`, as entries of ops,
/// each at most `max_bytes` encoded unless one person alone is more
/// (`profiles.md#journal`): with two journals named at once, what the
/// next writer copies into the one named by the lowest node; and, into a
/// new journal, the whole current state. For each person seen: a node
/// where `into` has none, else the earlier first seen and the later last
/// seen set on its lowest node; under it each name and group it lacks.
/// For each read position `into` lacks, a node of its own: two for one
/// space both count. Each setting it lacks ([`settings_copy`]), and each
/// space taken for programs ([`taken_copy`]). Empty where it lacks
/// nothing.
pub fn copy_entries(from: &[&State], into: &State, max_bytes: usize) -> Vec<Vec<SpaceOp>> {
    let known = people_seen(into);
    let all = people_seen_in(from);
    let mut plans: Vec<SeenPlan> = Vec::new();
    for (who, p) in all {
        let k = known.get(&who);
        let names: Vec<SeenName> = p
            .names
            .into_iter()
            .filter(|n| !k.is_some_and(|k| k.names.iter().any(|x| x.name == n.name)))
            .collect();
        let groups: Vec<SeenGroup> = p
            .groups
            .into_iter()
            .filter(|g| !k.is_some_and(|k| k.groups.iter().any(|x| x.space == g.space)))
            .collect();
        let under = k.and_then(|k| k.nodes.first().copied());
        let last = k.and_then(|k| (p.last_seen > k.last_seen).then_some(p.last_seen));
        let first = k.and_then(|k| (p.first_seen < k.first_seen).then_some(p.first_seen));
        if under.is_some()
            && last.is_none()
            && first.is_none()
            && names.is_empty()
            && groups.is_empty()
        {
            continue;
        }
        plans.push(SeenPlan {
            under,
            identity: who,
            first_seen: p.first_seen,
            last_seen: p.last_seen,
            last,
            first,
            names,
            groups,
        });
    }
    let have = all_positions(into);
    let mut positions: Vec<SpaceOp> = Vec::new();
    let mut taken: BTreeMap<SpaceId, Vec<Position>> = BTreeMap::new();
    for st in from {
        for (space, ps) in all_positions(st) {
            for p in ps {
                let held = have.get(&space).is_some_and(|h| h.contains(&p));
                let done = taken.entry(space).or_default();
                if !held && !done.contains(&p) {
                    done.push(p);
                    positions.push(create_position(&space, p));
                }
            }
        }
    }
    positions.extend(settings_copy(from, into));
    positions.extend(taken_copy(from, into));
    positions.extend(invited_copy(from, into));
    let mut out = pack(&plans, max_bytes);
    let mut cur: Vec<SpaceOp> = Vec::new();
    let mut size = 0;
    for op in positions {
        let n = op.record().encode().len() + 8;
        if !cur.is_empty() && size + n > max_bytes {
            out.push(std::mem::take(&mut cur));
            size = 0;
        }
        size += n;
        cur.push(op);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D311 (`profiles.md#journal-settings`): a flag setting counts only
    /// where its name is the prefix and the id's bytes in lower-case hex,
    /// and its value true; anything else is malformed, and not written.
    #[test]
    fn a_flag_setting_not_of_its_shape_counts_as_not_written() {
        let id = [0xab; 32];
        let good = format!("{TAKE_ON_DECLINED}{}", hex::encode(id));
        let set = |name: &str, v: Value| (name.to_owned(), v);
        let read = |s: Vec<(String, Value)>| flagged::<32>(s, TAKE_ON_DECLINED);
        assert_eq!(read(vec![set(&good, true.into())]), [id].into());
        for bad in [
            set(
                &good
                    .to_uppercase()
                    .replace("TAKE ON: DECLINED", "take on: declined"),
                true.into(),
            ),
            set(&good[..good.len() - 2], true.into()),
            set(&format!("{good}00"), true.into()),
            set(
                &format!("{TAKE_ON_DECLINED}{}", hex::encode([0xab; 16])),
                true.into(),
            ),
            set(
                &format!("{TAKE_ON_DECLINED} {}", hex::encode(id)),
                true.into(),
            ),
            set(&good, false.into()),
            set(&good, 2u64.into()),
            set(&good, "true".into()),
        ] {
            assert!(read(vec![bad.clone()]).is_empty(), "{bad:?}");
        }
        // a node id is 16 bytes: an introduction request's
        let node = [3u8; 16];
        let dismissed = format!("{DISMISSED}{}", hex::encode(node));
        let s = vec![set(&dismissed, true.into())];
        assert_eq!(flagged::<16>(s.clone(), DISMISSED), [node].into());
        assert!(flagged::<32>(s, DISMISSED).is_empty());
    }
}
