//! The account profile (`profiles.md#account`): the parts the first
//! milestone needs — device nodes, and space nodes with their placements.

use std::collections::BTreeMap;

use cardinal_encoding::{Record, Value};
use cardinal_identity::{EntryId, KeyId};

use crate::entry::{IdentityId, NodeId, NodeKind, SpaceId, SpaceOp};
use crate::state::{State, ROOT};

/// Contact kind.
pub const CONTACT: u64 = 1;
/// Space kind.
pub const SPACE: u64 = 2;
/// Host kind.
pub const HOST: u64 = 3;
/// Device kind.
pub const DEVICE: u64 = 4;
/// Secret kind.
pub const SECRET: u64 = 5;
/// Setting kind.
pub const SETTING: u64 = 6;
/// Placement kind (under a space node).
pub const PLACEMENT: u64 = 7;
/// Invitation kind.
pub const INVITATION: u64 = 10;
/// Invitation use kind (under an invitation node).
pub const INVITATION_USE: u64 = 11;
/// Self kind: the name this person suggests for themselves.
pub const SELF: u64 = 13;
/// "Not this host here" kind, under a space node (D75).
pub const NOT_THIS_HOST: u64 = 14;
/// Network kind (D76).
pub const NETWORK: u64 = 15;
/// Persona kind (`profiles.md#account`, D78).
pub const PERSONA: u64 = 16;
/// Node kind: whom a policy's commitments name (`profiles.md#account`).
pub const GUARDIANS: u64 = 17;
// Kinds 8, `storage label`, and 9, `token`, are not in base 1
// (`profiles.md#not-in-base-1`, D121). Nothing here writes them, and a node
// of one is read as a node of a kind this software does not know: kept in
// the state, and read as nothing.
// Kinds 12, `person seen`, 19, `seen as`, and 20, `seen in`, are retired:
// people seen are in the journal (D235, [`crate::journal`]). Nothing here
// writes them again, and a node of one an account holds from before is
// read as nothing.
/// Journal kind (`profiles.md#account`, D235): `1: space id` of the
/// person's journal.
pub const JOURNAL: u64 = 21;

/// Deletion kind (`profiles.md#account`, D369): a space the person deleted.
pub const DELETION: u64 = 23;

/// A space node's field: this person said no to naming their hosts in
/// it, "no hosts here" (D75, `hosts.md#telling-others-where-to-reach-you`).
pub const NO_HOSTS: u64 = 5;

/// A space node's field: the space this one succeeded, written by the
/// device that followed it (`profiles.md#account`).
pub const SUCCEEDED: u64 = 4;

/// Field of a space node: the person's name for it (D370).
pub const SPACE_NAME: u64 = 2;

// A space node's field 6, "read up to", is retired: the person's read
// position is in the journal (D237, [`crate::journal::read_positions`]).
// Nothing here writes it again, and a value an account holds from before
// is read as nothing.

/// A space node's field: whether this person's software, as an admin or
/// owner of this group, makes the introductions members ask for there
/// without asking them; true if absent (`profiles.md#group`, D167). Theirs
/// alone, and never seen by the group.
pub const INTRODUCE_UNASKED: u64 = 7;

/// Whether this person's software introduces unasked in the group whose
/// succession chain is `chain` (the group first): true unless a node the
/// account has for one of them says false, in any of its values, as a no
/// to naming hosts is read.
pub fn introduces_unasked_in(state: &State, chain: &[SpaceId]) -> bool {
    let says_no = |n: &crate::state::Node| {
        let values = n.values(INTRODUCE_UNASKED).iter();
        values
            .filter_map(|v| v.value.as_ref()?.as_bool())
            .any(|b| !b)
    };
    !chain.iter().any(|space| {
        state.children(&ROOT).into_iter().any(|n| {
            n.kind == NodeKind::Uint(SPACE)
                && !n.deleted
                && last(n, 1).and_then(Value::as_bytes) == Some(&space[..])
                && says_no(n)
        })
    })
}

/// Whether this person had said no to introducing unasked in `group`
/// when they last left it: the account node for it that a leave deleted,
/// the latest made of them, says no as [`introduces_unasked_in`] reads one
/// (a leave takes the node, D75; the answer stands as a yes to sharing
/// does after a rejoin, D280). `position` orders nodes by the entry that
/// made them, as the account's log has them.
pub fn left_saying_no_unasked(
    state: &State,
    group: &SpaceId,
    position: impl Fn(&EntryId) -> Option<usize>,
) -> bool {
    let left = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| {
            n.kind == NodeKind::Uint(SPACE)
                && n.deleted
                && last(n, 1).and_then(Value::as_bytes) == Some(&group[..])
        })
        .max_by_key(|n| position(&n.created_in));
    left.is_some_and(|n| {
        n.values(INTRODUCE_UNASKED)
            .iter()
            .filter_map(|v| v.value.as_ref()?.as_bool())
            .any(|b| !b)
    })
}

/// What sets whether this person's software introduces unasked in
/// `space`: a `set` on each node the account has for it, or a new node.
pub fn introduce_unasked_ops(
    state: &State,
    space: &SpaceId,
    local_name: &str,
    unasked: bool,
) -> Vec<SpaceOp> {
    let was = hosts_no(state, space);
    if was.nodes.is_empty() {
        return vec![SpaceOp::create(
            NodeKind::Uint(SPACE),
            ROOT,
            local_name,
            Record::new()
                .with(1, *space)
                .with(2, local_name)
                .with(INTRODUCE_UNASKED, unasked),
        )];
    }
    was.nodes
        .iter()
        .map(|n| set_field(*n, INTRODUCE_UNASKED, unasked))
        .collect()
}

/// An invitation's field: the inviter cancelled it.
pub const CANCELLED: u64 = 2;
/// Invitation field: the petname this person gave whoever they meant it
/// for, never sent (D110).
pub const MEANT_FOR: u64 = 3;
/// Invitation field: the relationship it moves, `{1: the contact's
/// identity id, 2: the new relationship space's id}` (`profiles.md#account`,
/// `contact.md#moving-a-relationship`, D208).
pub const MOVES: u64 = 11;
/// Invitation field: the space suite, by the hash of its document as a
/// genesis names it, of the relationship space a session that uses it
/// makes; absent, the answering software chooses (`profiles.md#account`,
/// D217).
pub const INVITATION_SUITE: u64 = 12;
/// Invitation field: `{1: the space's id, 2: the invitation node's id
/// there}`, for one written in a space the person shares with whoever it
/// is for (D324, proposed by node round 1220c): what lets every device of
/// the person list it, and withdraw it there too, since the node there is
/// sealed to the invitee.
pub const IN_SPACE: u64 = 13;

/// `set` of an invitation node's field 13: it was written in `space`, as
/// the invitation node `node` there (D324).
pub fn set_in_space(invitation: NodeId, space: &SpaceId, node: &NodeId) -> SpaceOp {
    let v = Record::new().with(1, *space).with(2, *node);
    SpaceOp::set(invitation, IN_SPACE, Some(Value::Record(v)))
}

/// A contact's field: what this person calls them.
pub const PETNAME: u64 = 2;
/// Contact node field: the relationship space the two share.
pub const CONTACT_SPACE: u64 = 3;
/// A contact's field: accept introductions from them.
pub const INTRODUCTIONS: u64 = 6;
/// Contact field: this person named them a guardian (`identity.md#hidden-guardians`).
pub const GUARDIAN: u64 = 5;
/// A contact's field: they are trusted.
pub const TRUSTED: u64 = 7;
/// A contact's field: they are refused.
pub const REFUSED: u64 = 8;
/// A contact's field: where the relationship is listed.
pub const CATEGORY: u64 = 9;
/// Contact field: how the two met.
pub const MET: u64 = 10;
/// Contact field: this person's own picture for them (a blob reference).
pub const PICTURE: u64 = 11;
/// Contact field: the name they suggest for themselves, as last heard.
pub const SUGGESTED: u64 = 12;
/// Contact field: the identity this relationship is a recovery of. Not in
/// the specification, which says only that guardian software shows such a
/// relationship as "recovery for" the person, never as a contact
/// (`identity.md#how-guardians-act`; DEVIATIONS.md, Guardians).
pub const RECOVERY_OF: u64 = 13;
/// Contact field: the public name, what this person calls them to others,
/// saved by the person: the name their introductions give, and the one
/// offered when adding them to a group (D143). Never the petname, which is
/// a claim a person makes to themselves.
pub const PUBLIC_NAME: u64 = 14;
/// Where a relationship is listed when nothing else is said.
pub const PEOPLE: &str = "People";

/// How a person starts out regarding someone
/// (`contact.md#who-a-person-knows`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Regard {
    /// They are trusted, which a direct session needs from both sides.
    pub trusted: bool,
    /// Things may reach this person through them.
    pub introductions: bool,
}

impl Default for Regard {
    /// What an invitation makes of someone.
    fn default() -> Regard {
        Regard {
            trusted: true,
            introductions: true,
        }
    }
}

/// Where a device keeps a space's content (`blobs.md#retention`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// Keep every chunk referenced by current state.
    Full = 0,
    /// Keep what was opened recently.
    OnDemand = 1,
    /// Also keep chunks referenced only by older versions.
    History = 2,
    /// Also keep chunks referenced only by older versions and deleted
    /// nodes, for the number of days field 5 of the placement gives
    /// ([`PLACEMENT_DAYS`]), from when this device first saw each stop
    /// being current.
    HistoryFor = 3,
}

/// A placement's field: under retention 3, how many days history is kept.
pub const PLACEMENT_DAYS: u64 = 5;

impl Retention {
    fn from_u64(v: u64) -> Option<Retention> {
        Some(match v {
            0 => Retention::Full,
            1 => Retention::OnDemand,
            2 => Retention::History,
            3 => Retention::HistoryFor,
            _ => return None,
        })
    }

    /// Whether a device with this retention keeps every chunk current
    /// state references: a full holder (`blobs.md#retention`).
    pub fn keeps_all_current(self) -> bool {
        !matches!(self, Retention::OnDemand)
    }
}

/// The first bytes of a key in hex, as a fallback device name.
pub fn short_key(k: &KeyId) -> String {
    k[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// A device node's name (field 2).
pub const DEVICE_NAME: u64 = 2;
/// A device node's field 4: it is a host for this identity.
pub const DEVICE_IS_HOST: u64 = 4;
/// Field 5: it keeps a mailbox for this identity (D107).
pub const DEVICE_MAILBOX: u64 = 5;
/// Field 6: its endpoints, where it can be reached as a host (D107).
pub const DEVICE_ENDPOINTS: u64 = 6;

/// The name of the setting that says a device of the person's is a host by
/// their act, a restore point on the recovery sheet, and not one that only
/// named itself (D72): `restore point <device key in hex>`, true. The
/// device node says only that it is a host (D107); this says which kind.
pub fn restore_point_setting(key: &KeyId) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    format!("restore point {hex}")
}

/// Whether the account says `key`'s device is a restore point
/// ([`restore_point_setting`]).
pub fn is_restore_point(state: &State, key: &KeyId) -> bool {
    let name = restore_point_setting(key);
    settings(state)
        .iter()
        .any(|(n, v)| *n == name && v.as_bool() == Some(true))
}

/// What says, in the account, that this device is its person's own host
/// (`hosts.md#a-persons-own-host`, D107): its device node's fields 4, 5
/// and 6, set to `host`, `mailbox` and `endpoints` (cleared where empty),
/// and, for a host by the person's act, the restore point setting, which
/// is deleted otherwise. Only what differs is written.
pub fn own_host_ops(
    state: &State,
    key: &KeyId,
    host: bool,
    mailbox: bool,
    endpoints: &[crate::grant::Endpoint],
    restore_point: bool,
) -> Vec<SpaceOp> {
    let mut ops = Vec::new();
    if let Some(d) = devices(state).into_iter().find(|d| d.key == *key) {
        if d.is_host != host {
            ops.push(set_field(d.node, DEVICE_IS_HOST, host));
        }
        if d.mailbox != mailbox {
            ops.push(set_field(d.node, DEVICE_MAILBOX, mailbox));
        }
        if d.endpoints != endpoints {
            ops.push(match endpoints.is_empty() {
                true => SpaceOp::set(d.node, DEVICE_ENDPOINTS, None),
                false => SpaceOp::set(
                    d.node,
                    DEVICE_ENDPOINTS,
                    Some(Value::list(
                        endpoints.iter().map(crate::grant::Endpoint::to_record),
                    )),
                ),
            });
        }
    }
    let name = restore_point_setting(key);
    let marks: Vec<NodeId> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(SETTING) && !n.deleted)
        .filter(|n| last(n, 1).and_then(Value::as_text) == Some(name.as_str()))
        .map(|n| n.id)
        .collect();
    match (restore_point, marks.is_empty()) {
        (true, true) => ops.push(create_setting(&name, true)),
        (false, false) => ops.extend(marks.into_iter().map(SpaceOp::delete)),
        _ => {}
    }
    ops
}

/// `create` of a device node.
pub fn create_device(key: &KeyId, name: &str, always_on: bool, is_host: bool) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(DEVICE),
        ROOT,
        &short_key(key),
        Record::new()
            .with(1, *key)
            .with(2, name)
            .with(3, always_on)
            .with(4, is_host),
    )
}

/// `create` of a contact node.
pub fn create_contact(
    identity: &IdentityId,
    petname: &str,
    space: &SpaceId,
    regard: Regard,
) -> SpaceOp {
    create_contact_met(identity, petname, space, regard, None)
}

/// `create` of a contact node, with how the two met.
pub fn create_contact_met(
    identity: &IdentityId,
    petname: &str,
    space: &SpaceId,
    regard: Regard,
    met: Option<&Met>,
) -> SpaceOp {
    create_contact_suggesting(identity, petname, None, space, regard, met)
}

/// `create` of a contact node, with how the two met and the name they
/// suggested for themselves (field 12).
pub fn create_contact_suggesting(
    identity: &IdentityId,
    petname: &str,
    suggested: Option<&str>,
    space: &SpaceId,
    regard: Regard,
    met: Option<&Met>,
) -> SpaceOp {
    create_contact_for(identity, petname, suggested, space, regard, met, None)
}

/// [`create_contact_suggesting`], for a relationship that is a recovery of
/// `recovery_of` if given.
pub fn create_contact_for(
    identity: &IdentityId,
    petname: &str,
    suggested: Option<&str>,
    space: &SpaceId,
    regard: Regard,
    met: Option<&Met>,
    recovery_of: Option<&IdentityId>,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(CONTACT),
        ROOT,
        &short_key(identity),
        Record::new()
            .with(1, *identity)
            .with(2, petname)
            .with(3, *space)
            .with(INTRODUCTIONS, regard.introductions)
            .with(TRUSTED, regard.trusted)
            .with_opt(MET, met.map(|m| Value::Record(m.to_record())))
            .with_opt(SUGGESTED, suggested.filter(|s| !s.trim().is_empty()))
            .with_opt(RECOVERY_OF, recovery_of.copied()),
    )
}

/// The setting that says how many keepers a person's own pieces should
/// have, N (`blobs.md#how-many-copies`): a uint of at least 1.
pub const COPIES: &str = "copies";
/// The setting that says how many of those should be other people's
/// devices, M: a uint.
pub const COPIES_AWAY: &str = "copies away";
/// A space node's field: keep every live piece of the space, whoever wrote
/// it, with this many keepers. A uint of at least 1.
pub const SPACE_COPIES: u64 = 8;

/// How many copies the person asked for, where the account says
/// (`blobs.md#how-many-copies`, D329). A malformed value counts as not
/// written, and of values in conflict the largest counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CopiesAsked {
    /// N, `copies`.
    pub copies: Option<u64>,
    /// M, `copies away`.
    pub away: Option<u64>,
}

/// [`CopiesAsked`] of an account.
pub fn copies_asked(state: &State) -> CopiesAsked {
    let largest = |name: &str, least: u64| {
        let nodes = state.children(&ROOT).into_iter();
        nodes
            .filter(|n| n.kind == NodeKind::Uint(SETTING) && !n.deleted)
            .filter(|n| last(n, 1).and_then(Value::as_text) == Some(name))
            .filter_map(|n| largest_uint(n, 2, least))
            .max()
    };
    CopiesAsked {
        copies: largest(COPIES, 1),
        away: largest(COPIES_AWAY, 0),
    }
}

/// How many keepers every live piece of `space` should have, whoever wrote
/// it, where the person chose to keep everything in it.
pub fn space_copies(state: &State, space: &SpaceId) -> Option<u64> {
    let nodes = space_nodes(state, space);
    let nodes = nodes.iter().filter_map(|id| state.node(id));
    nodes.filter_map(|n| largest_uint(n, SPACE_COPIES, 1)).max()
}

/// The ops that make `space`'s nodes say `value` of [`SPACE_COPIES`], or
/// with `None` say nothing. None at all where the account does not list the
/// space.
pub fn set_space_copies_ops(state: &State, space: &SpaceId, value: Option<u64>) -> Vec<SpaceOp> {
    let nodes = space_nodes(state, space).into_iter();
    let set = |n| SpaceOp::set(n, SPACE_COPIES, value.map(Value::from));
    nodes.map(set).collect()
}

/// The largest value of a field that is a uint of at least `least`.
fn largest_uint(n: &crate::state::Node, key: u64, least: u64) -> Option<u64> {
    let values = n.values(key).iter();
    let uints = values.filter_map(|v| v.value.as_ref()?.as_uint());
    uints.filter(|v| *v >= least).max()
}

/// The ops that make the setting `name` one of the two above say `value`,
/// or with `None` say nothing: the first node is set and the rest deleted.
pub fn set_copies_ops(state: &State, name: &str, value: Option<u64>) -> Vec<SpaceOp> {
    let nodes = settings_starting(state, name);
    let mut nodes: Vec<NodeId> = nodes
        .into_iter()
        .filter(|(_, n, _)| n == name)
        .map(|(id, _, _)| id)
        .collect();
    nodes.sort();
    let Some(value) = value else {
        return nodes.into_iter().map(SpaceOp::delete).collect();
    };
    if nodes.is_empty() {
        return vec![create_setting(name, value)];
    }
    let mut ops = vec![set_field(nodes[0], 2, value)];
    ops.extend(nodes[1..].iter().map(|n| SpaceOp::delete(*n)));
    ops
}

/// `create` of a setting node (`profiles.md#account`, kind 6).
pub fn create_setting(name: &str, value: impl Into<Value>) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(SETTING),
        ROOT,
        "setting",
        Record::new().with(1, name).with(2, value.into()),
    )
}

/// The settings that are not deleted, by name, each with its value.
pub fn settings(state: &State) -> Vec<(String, Value)> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(SETTING) && !n.deleted)
        .filter_map(|n| {
            let name = last(n, 1)?.as_text()?.to_owned();
            Some((name, last(n, 2)?.clone()))
        })
        .collect()
}

/// The setting nodes that are not deleted and whose name starts with
/// `prefix`, each with its node, name and value: for settings a device
/// writes again in place of its own, deleting the node it replaces.
pub fn settings_starting(state: &State, prefix: &str) -> Vec<(NodeId, String, Value)> {
    settings_of_kind(state, SETTING, prefix)
}

/// [`settings_starting`] for setting nodes of `kind`, as the journal's
/// (kind 5, `profiles.md#journal-settings`) are read too.
pub(crate) fn settings_of_kind(
    state: &State,
    kind: u64,
    prefix: &str,
) -> Vec<(NodeId, String, Value)> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(kind) && !n.deleted)
        .filter_map(|n| {
            let name = last(n, 1)?.as_text()?;
            name.starts_with(prefix)
                .then(|| Some((n.id, name.to_owned(), last(n, 2)?.clone())))?
        })
        .collect()
}

/// [`settings`], each with when the node was made, by its writer's clock.
pub fn settings_made(state: &State) -> Vec<(String, Value, Option<u64>)> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(SETTING) && !n.deleted)
        .filter_map(|n| {
            let name = last(n, 1)?.as_text()?.to_owned();
            Some((name, last(n, 2)?.clone(), n.created))
        })
        .collect()
}

/// `create` of the self node (`profiles.md#account`): the name this
/// person suggests for themselves.
pub fn create_self(name: &str) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(SELF),
        ROOT,
        "self",
        Record::new().with(1, name),
    )
}

/// The self node, and the name it holds: where there are two, made at
/// once, the one with the lowest node id.
pub fn self_node(state: &State) -> Option<(NodeId, String)> {
    let mut all: Vec<_> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(SELF) && !n.deleted)
        .collect();
    all.sort_by_key(|n| n.id);
    let n = all.first()?;
    // a name of more than 256 bytes is malformed, read as none (D181)
    let name = last(n, 1)
        .and_then(Value::as_text)
        .filter(|t| cardinal_encoding::name_fits(t));
    Some((n.id, name.unwrap_or("").trim().to_owned()))
}

/// How two people met (`profiles.md#account`): kept so that if an
/// introducer or a channel proves unreliable, everyone who came through it
/// can be found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Met {
    /// 1 their invitation, 2 this person's, 3 an introduction (4, their
    /// front door, is retired: D103).
    pub how: u64,
    /// Who introduced them.
    pub introducer: Option<IdentityId>,
    /// The group an introduction came through.
    pub group: Option<SpaceId>,
    /// How an invitation travelled, as software says: a QR code, pasted.
    pub via: Option<String>,
}

/// They gave this person an invitation, which this person used.
pub const MET_THEIR_INVITATION: u64 = 1;
/// This person gave them an invitation.
pub const MET_MY_INVITATION: u64 = 2;
/// Someone introduced them.
pub const MET_INTRODUCED: u64 = 3;

impl Met {
    fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.how)
            .with_opt(2, self.introducer)
            .with_opt(3, self.group)
            .with_opt(4, self.via.as_deref())
    }

    fn from_record(r: &Record) -> Option<Met> {
        Some(Met {
            how: r.get(1)?.as_uint()?,
            introducer: r
                .get(2)
                .and_then(Value::as_bytes)
                .and_then(|b| b.try_into().ok()),
            group: r
                .get(3)
                .and_then(Value::as_bytes)
                .and_then(|b| b.try_into().ok()),
            via: r.get(4).and_then(Value::as_text).map(str::to_owned),
        })
    }
}

/// `create` of a host node: one that keeps `grant` (`hosts.md#grants`).
pub fn create_host(grant: &[u8]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HOST),
        ROOT,
        "host",
        Record::new().with(1, grant.to_vec()),
    )
}

/// `create` of a space node.
pub fn create_space(space: &SpaceId, local_name: &str) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(SPACE),
        ROOT,
        local_name,
        Record::new().with(1, *space).with(2, local_name),
    )
}

/// `create` of a journal node (kind 21) naming `space` as the person's
/// journal (`profiles.md#journal`).
pub fn create_journal(space: &SpaceId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(JOURNAL),
        ROOT,
        "journal",
        Record::new().with(1, *space),
    )
}

/// The journal nodes that are not deleted, each with the spaces it names
/// (every value of field 1 that is a space id, concurrent ones included),
/// lowest node first (`profiles.md#journal`). A node naming none is no
/// record of anything.
pub fn journals(state: &State) -> Vec<(NodeId, Vec<SpaceId>)> {
    let mut out: Vec<(NodeId, Vec<SpaceId>)> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(JOURNAL) && !n.deleted)
        .filter_map(|n| {
            let mut named: Vec<SpaceId> = n
                .values(1)
                .iter()
                .filter_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok())
                .collect();
            named.sort();
            named.dedup();
            (!named.is_empty()).then_some((n.id, named))
        })
        .collect();
    out.sort_by_key(|(n, _)| *n);
    out
}

/// The space nodes the account has for `space`, not deleted.
pub fn space_nodes(state: &State, space: &SpaceId) -> Vec<NodeId> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| {
            n.kind == NodeKind::Uint(SPACE)
                && !n.deleted
                && last(n, 1).and_then(Value::as_bytes) == Some(&space[..])
        })
        .map(|n| n.id)
        .collect()
}

/// What starting the journal again writes in the account
/// (`profiles.md#journal`, "Starting it again"): a space node listing
/// `new`, each journal node set to name it in place of the old, a journal
/// node where there is none, and each space node of every journal it named
/// before deleted.
pub fn journal_replaced_ops(state: &State, new: &SpaceId) -> Vec<SpaceOp> {
    let mut ops = journal_restarted_ops(state, new);
    for o in journals_named(state).iter().filter(|o| *o != new) {
        ops.extend(space_nodes(state, o).into_iter().map(SpaceOp::delete));
    }
    ops
}

/// What starting a new journal after a recovery by guardians writes in the
/// account (`profiles.md#journal`, "Who holds it", D246): a space node
/// listing `new`, and each journal node set to name it in place of the old
/// (a journal node where there is none). The old one's space node stays, so
/// that it is still fetched.
pub fn journal_restarted_ops(state: &State, new: &SpaceId) -> Vec<SpaceOp> {
    let mut ops = vec![create_space(new, "Journal")];
    let named = journals(state);
    if named.is_empty() {
        ops.push(create_journal(new));
    }
    for (node, _) in &named {
        ops.push(set_field(*node, 1, *new));
    }
    ops
}

/// Every space the journal nodes name, each once, sorted.
fn journals_named(state: &State) -> Vec<SpaceId> {
    let mut old: Vec<SpaceId> = journals(state).into_iter().flat_map(|(_, s)| s).collect();
    old.sort();
    old.dedup();
    old
}

/// What dropping an old journal writes in the account once what it held is
/// copied into the one named (D246): each of its space nodes deleted.
pub fn old_journal_dropped_ops(state: &State, old: &SpaceId) -> Vec<SpaceOp> {
    space_nodes(state, old)
        .into_iter()
        .map(SpaceOp::delete)
        .collect()
}

/// The space nodes the account has or had for `space`, each with whether it
/// is deleted.
pub fn space_nodes_ever(state: &State, space: &SpaceId) -> Vec<(NodeId, bool)> {
    let nodes = state.children(&ROOT).into_iter();
    nodes
        .filter(|n| n.kind == NodeKind::Uint(SPACE))
        .filter(|n| last(n, 1).and_then(Value::as_bytes) == Some(&space[..]))
        .map(|n| (n.id, n.deleted))
        .collect()
}

/// A space the person deleted (`spaces.md#deleting-a-space`, D369), as the
/// account's node says: read only where it is neither deleted nor kept by a
/// delete conflict, either of which brings the space back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletionRecord {
    /// Its node.
    pub node: NodeId,
    /// The space deleted, and each it succeeded.
    pub spaces: Vec<SpaceId>,
    /// The offers of it there were: an offer that is none of these is new.
    pub offers: Vec<NodeId>,
    /// "Erase now": each value the node has for it, a root's fingerprint and
    /// its signature, not checked here ([`erase_now_message`]).
    pub now: Vec<([u8; 32], Vec<u8>)>,
}

/// The context a root key signs "erase now" under (`crypto.md#context-strings`).
pub const ERASE_CONTEXT: &[u8] = b"cardinal 2 erase";
/// A deletion's field: "erase now".
const ERASE_NOW: u64 = 3;

/// What a root key signs to have the deletion at `node` erased without
/// waiting.
pub fn erase_now_message(identity: &IdentityId, node: &NodeId) -> [u8; 48] {
    let mut m = [0; 48];
    m[..32].copy_from_slice(identity);
    m[32..].copy_from_slice(node);
    m
}

/// The person deletes `spaces`, a space and each it succeeded, knowing of
/// `offers` of them.
pub fn create_deletion(spaces: &[SpaceId], offers: &[NodeId]) -> SpaceOp {
    let spaces = Value::list(spaces.iter().map(|s| Value::from(*s)));
    let offers = Value::list(offers.iter().map(|o| Value::from(*o)));
    let fields = Record::new().with(1, spaces).with(2, offers);
    SpaceOp::create(NodeKind::Uint(DELETION), ROOT, "", fields)
}

/// Asks for the deletion at `node` to be erased without waiting: the root
/// `key` signed [`erase_now_message`].
pub fn set_erase_now(node: NodeId, key: [u8; 32], signature: Vec<u8>) -> SpaceOp {
    let r = Record::new().with(1, key).with(2, signature);
    set_field(node, ERASE_NOW, r)
}

/// The deletions the account holds, a malformed one left out.
pub fn deletions(state: &State) -> Vec<DeletionRecord> {
    fn ids<const N: usize>(v: &Value) -> Option<Vec<[u8; N]>> {
        let ids = v.as_list()?.iter();
        ids.map(|i| i.as_bytes()?.try_into().ok()).collect()
    }
    let nodes = state.children(&ROOT).into_iter();
    nodes
        .filter(|n| n.kind == NodeKind::Uint(DELETION) && !n.deleted && !n.delete_conflict)
        .filter_map(|n| {
            let now = n.values(ERASE_NOW).iter().filter_map(|v| {
                let r = v.value.as_ref()?.as_record()?;
                Some((r.bytes_n(1).ok()?, r.bytes(2).ok()?.to_vec()))
            });
            Some(DeletionRecord {
                node: n.id,
                spaces: ids(last(n, 1)?).filter(|s| !s.is_empty())?,
                offers: match last(n, 2) {
                    Some(v) => ids(v)?,
                    None => Vec::new(),
                },
                now: now.collect(),
            })
        })
        .collect()
}

/// The kinds of node an old account's copy leaves out
/// ([`copy_lacking`]): what belongs to its devices and programs, its
/// secrets, the journal's node, the self node, and invitations, whose
/// secrets whoever has the lost device may hold. 18 and 22 are a program's
/// approval on one device, and the key its handles are made by.
const NOT_COPIED: [u64; 9] = [
    DEVICE,
    SECRET,
    SELF,
    JOURNAL,
    INVITATION,
    INVITATION_USE,
    PLACEMENT,
    18,
    22,
];

/// What the account `into` lacks of an old one of the same person's, `from`,
/// as ops (`profiles.md#an-account-that-turns-up-later`, D341): each node of
/// `from` that is not deleted and whose like `into` never had, with what is
/// under it, but not [`NOT_COPIED`] nor a removed device's restore point.
/// Two are alike where they are of one kind and name the same person, space,
/// grant, setting and so on, which is field 1 of each kind but a persona's,
/// field 3. One `into` had and deleted is not brought back. Then the name
/// the person gives themselves, where the new account has none. A node and
/// what is under it are in one group, so that they go in one entry.
pub fn copy_lacking(from: &State, into: &State) -> Vec<Vec<CopiedNode>> {
    let key = |n: &crate::state::Node| {
        let field = match n.kind {
            NodeKind::Uint(PERSONA) => 3,
            _ => 1,
        };
        last(n, field).cloned()
    };
    let have: Vec<(NodeKind, Value)> = into
        .children(&ROOT)
        .into_iter()
        .filter_map(|n| Some((n.kind, key(n)?)))
        .collect();
    let left_out = |n: &crate::state::Node| match n.kind {
        NodeKind::Uint(k) => NOT_COPIED.contains(&k),
        _ => false,
    };
    let point = |n: &crate::state::Node| {
        n.kind == NodeKind::Uint(SETTING)
            && last(n, 1)
                .and_then(Value::as_text)
                .is_some_and(|t| t.starts_with("restore point "))
    };
    let mut done: Vec<(NodeKind, Value)> = Vec::new();
    let mut out = Vec::new();
    for n in from.children(&ROOT) {
        let Some(k) = key(n).filter(|_| !n.deleted && !left_out(n) && !point(n)) else {
            continue;
        };
        let k = (n.kind, k);
        if have.contains(&k) || done.contains(&k) {
            continue;
        }
        done.push(k);
        let mut group = vec![CopiedNode::of(n, None)];
        let mut at = 0;
        let mut ids = vec![n.id];
        while at < ids.len() {
            for c in from.children(&ids[at]) {
                if !c.deleted && !left_out(c) {
                    group.push(CopiedNode::of(c, Some(at)));
                    ids.push(c.id);
                }
            }
            at += 1;
        }
        out.push(group);
    }
    out
}

/// A node to make again in another account ([`copy_lacking`]).
#[derive(Clone, Debug, PartialEq)]
pub struct CopiedNode {
    /// The node it goes under: one before it in its group, or the root.
    pub under: Option<usize>,
    kind: NodeKind,
    name: String,
    fields: Record,
}

impl CopiedNode {
    fn of(n: &crate::state::Node, under: Option<usize>) -> CopiedNode {
        let values = n
            .fields
            .keys()
            // signed for the node it was on
            .filter(|k| n.kind != NodeKind::Uint(DELETION) || **k != ERASE_NOW)
            .filter_map(|k| Some((*k, last(n, *k)?.clone())));
        CopiedNode {
            under,
            kind: n.kind,
            name: n.name.clone(),
            fields: values.fold(Record::new(), |r, (k, v)| r.with(k, v)),
        }
    }

    /// The `create` of it under `parent`.
    pub fn create(&self, parent: NodeId) -> SpaceOp {
        SpaceOp::create(self.kind, parent, &self.name, self.fields.clone())
    }
}

/// What dropping the journals `others` writes in the account, once what
/// they held is copied into the one kept (`profiles.md#journal`, two
/// named at once): each journal node that names only them deleted, one
/// that names `kept` as well set to name it alone, and each space node of
/// theirs.
pub fn journals_dropped_ops(state: &State, kept: &SpaceId, others: &[SpaceId]) -> Vec<SpaceOp> {
    let mut ops = Vec::new();
    for (node, named) in journals(state) {
        if named.iter().all(|s| others.contains(s)) {
            ops.push(SpaceOp::delete(node));
        } else if named.iter().any(|s| others.contains(s)) {
            ops.push(set_field(node, 1, *kept));
        }
    }
    for o in others {
        ops.extend(space_nodes(state, o).into_iter().map(SpaceOp::delete));
    }
    ops
}

/// What a device writes in the account when it follows a successor
/// (`profiles.md#account`, "A successor takes its place"): a space node
/// for it, whose field 4 names the space it succeeded, with what was
/// recorded for that space: its local name, "no hosts here", each
/// placement and each "not this host here". Where the person had read up
/// to is the journal's ([`crate::journal::successor_position_ops`]).
///
/// Where a node for the successor is there already, written by another
/// device of the person's that followed first, what it lacks of the
/// person's no is set on it: field 4, "no hosts here", and each "not this
/// host here" (D75). A no said in the old space after that device
/// followed is not lost.
pub fn successor_ops(
    state: &State,
    old: &SpaceId,
    new: &SpaceId,
    local_name: &str,
) -> Vec<SpaceOp> {
    let named = |n: &crate::state::Node, s: &SpaceId| {
        n.kind == NodeKind::Uint(SPACE)
            && !n.deleted
            && last(n, 1).and_then(Value::as_bytes) == Some(&s[..])
    };
    let roots = state.children(&ROOT);
    let there: Vec<&crate::state::Node> = roots.iter().copied().filter(|n| named(n, new)).collect();
    if !there.is_empty() {
        return successor_missing(state, &there, old);
    }
    let was: Vec<&crate::state::Node> = roots.into_iter().filter(|n| named(n, old)).collect();
    let name = was
        .iter()
        .find_map(|n| last(n, 2).and_then(Value::as_text))
        .unwrap_or(local_name);
    let mut fields = Record::new()
        .with(1, *new)
        .with(2, name)
        .with(SUCCEEDED, *old);
    let no = was.iter().flat_map(|n| n.values(NO_HOSTS).iter());
    if no.filter_map(|v| v.value.as_ref()?.as_bool()).any(|b| b) {
        fields = fields.with(NO_HOSTS, true);
    }
    // how many copies of everything in it the person keeps goes on (D329)
    fields = fields.with_opt(SPACE_COPIES, space_copies(state, old));
    let mut ops = vec![SpaceOp::create(NodeKind::Uint(SPACE), ROOT, name, fields)];
    for n in &was {
        for c in state.children(&n.id) {
            let kept =
                c.kind == NodeKind::Uint(PLACEMENT) || c.kind == NodeKind::Uint(NOT_THIS_HOST);
            if !kept || c.deleted {
                continue;
            }
            let mut f = Record::new();
            for (k, vs) in &c.fields {
                if let Some(v) = vs.iter().rev().find_map(|v| v.value.as_ref()) {
                    f = f.with(*k, v.clone());
                }
            }
            ops.push(SpaceOp::create(c.kind, ROOT, &c.name, f).with_parent(0u32));
        }
    }
    ops
}

/// What the successor's nodes `there` lack of what the account records
/// for `old`: field 4 on each node without it, "no hosts here" on each
/// where none of them says it and `old` does, and under the first, each
/// "not this host here" of `old`'s that none of them has.
fn successor_missing(state: &State, there: &[&crate::state::Node], old: &SpaceId) -> Vec<SpaceOp> {
    let mut ops = Vec::new();
    for n in there {
        if n.values(SUCCEEDED).is_empty() {
            ops.push(set_field(n.id, SUCCEEDED, *old));
        }
    }
    if let Some(copies) = space_copies(state, old) {
        let silent = there.iter().filter(|n| n.values(SPACE_COPIES).is_empty());
        ops.extend(silent.map(|n| set_field(n.id, SPACE_COPIES, copies)));
    }
    let said = |nodes: &[NodeId]| {
        nodes.iter().filter_map(|n| state.node(n)).any(|n| {
            let no = n.values(NO_HOSTS).iter();
            no.filter_map(|v| v.value.as_ref()?.as_bool()).any(|b| b)
        })
    };
    let ids: Vec<NodeId> = there.iter().map(|n| n.id).collect();
    let was = hosts_no(state, old);
    if was.no_hosts && !said(&ids) {
        ops.extend(ids.iter().map(|n| set_field(*n, NO_HOSTS, true)));
    }
    let mut has: Vec<[u8; 32]> = Vec::new();
    for n in &ids {
        has.extend(not_these_under(state, n).into_iter().map(|(_, h)| h));
    }
    let first = ids.iter().min().expect("a node");
    for (_, host) in was.not_these {
        if !has.contains(&host) {
            has.push(host);
            let fields = Record::new().with(1, host);
            let name = hex_of(&host[..4]);
            ops.push(SpaceOp::create(
                NodeKind::Uint(NOT_THIS_HOST),
                *first,
                &name,
                fields,
            ));
        }
    }
    ops
}

/// The "not this host here" nodes under one space node, with their hosts.
fn not_these_under(state: &State, node: &NodeId) -> Vec<(NodeId, [u8; 32])> {
    let mut out = Vec::new();
    for c in state.children(node) {
        if c.kind != NodeKind::Uint(NOT_THIS_HOST) || c.deleted {
            continue;
        }
        if let Some(host) = last(c, 1).and_then(Value::as_bytes) {
            if let Ok(host) = host.try_into() {
                out.push((c.id, host));
            }
        }
    }
    out
}

/// The person's name for each space the account lists and they did not say
/// no to (`profiles.md#account`, "What the person calls a space", D370). A
/// name set since a node was made counts before one a node was made with,
/// whether set on the space's own node or on one of a space it succeeded,
/// as by a device that had not followed yet; of several, the one written
/// last, by the times their entries give, then in log order. Else the name
/// the space's own node was made with, or the nearest it succeeded's.
pub fn space_names(sp: &crate::Space) -> BTreeMap<SpaceId, String> {
    names_of(sp, false)
}

/// The person's name for `space`, or the last they had for one they left
/// or erased, whose nodes are deleted (D369): by the same rule, but that a
/// name set before the last of its nodes was made counts no more, since
/// that one was made with the name it had then, or was offered by anew.
pub fn name_ever(sp: &crate::Space, space: &SpaceId) -> Option<String> {
    let named = |all: &mut BTreeMap<SpaceId, String>| all.remove(space).filter(|n| !n.is_empty());
    named(&mut names_of(sp, false)).or_else(|| named(&mut names_of(sp, true)))
}

/// [`space_names`], and where `ever` by deleted nodes too.
fn names_of(sp: &crate::Space, ever: bool) -> BTreeMap<SpaceId, String> {
    let roots = sp.state().children(&ROOT).into_iter();
    let mut nodes: Vec<(SpaceId, &crate::state::Node)> = roots
        .filter(|n| n.kind == NodeKind::Uint(SPACE) && (ever || !n.deleted))
        .filter(|n| last(n, 3).and_then(Value::as_bool) != Some(true))
        .filter_map(|n| Some((last(n, 1)?.as_bytes()?.try_into().ok()?, n)))
        .collect();
    nodes.sort_by_key(|(_, n)| n.id);
    let of = |id: SpaceId| nodes.iter().filter(move |(s, _)| *s == id).map(|(_, n)| *n);
    let when = |v: &crate::state::FieldValue| {
        let time = sp.dag().get(&v.entry).and_then(|e| e.time());
        (time, sp.dag().position(&v.entry))
    };
    let name_in = |v: &crate::state::FieldValue| {
        let name = v.value.as_ref()?.as_text()?;
        (!name.is_empty()).then(|| name.to_owned())
    };
    let mut out = BTreeMap::new();
    for (id, _) in &nodes {
        if out.contains_key(id) {
            continue;
        }
        let mut chain = vec![*id];
        while chain.len() < 64 {
            let mut before = of(*chain.last().expect("one"))
                .filter_map(|n| last(n, SUCCEEDED)?.as_bytes()?.try_into().ok());
            match before.next() {
                Some(b) if !chain.contains(&b) => chain.push(b),
                _ => break,
            }
        }
        let mut set = Vec::new();
        let mut made = None;
        // of nodes that are deleted, those of an earlier time the person was
        // in it are among them
        let last_made = of(*id)
            .map(|n| n.created_in)
            .max_by_key(|e| sp.dag().position(e))
            .filter(|_| ever);
        for n in chain.iter().flat_map(|s| of(*s)) {
            for v in n.values(SPACE_NAME) {
                let Some(name) = name_in(v) else { continue };
                if crate::entry::derived_id(&v.entry, v.op as usize) == n.id {
                    if made.is_none() || last_made == Some(n.created_in) {
                        made = Some(name);
                    }
                } else if last_made.is_none_or(|e| !sp.dag().is_ancestor(&v.entry, &e)) {
                    set.push((when(v), name));
                }
            }
        }
        let last_set = set.into_iter().max().map(|(_, name)| name);
        out.insert(*id, last_set.or(made).unwrap_or_default());
    }
    out
}

/// What renames `space` for the person (D370): field 2 set on every node
/// the account has for it and for the spaces it succeeded, so that no
/// earlier rename outlasts this one, whatever its device's clock said. A
/// node made for it where there is none; nothing where it is called that.
pub fn rename_space_ops(sp: &crate::Space, space: &SpaceId, name: &str) -> Vec<SpaceOp> {
    if space_names(sp).get(space).is_some_and(|n| n == name) {
        return Vec::new();
    }
    let state = sp.state();
    let chain = succeeded_chain(state, space);
    let nodes = chain.iter().flat_map(|s| {
        let all = spaces(state).into_iter();
        all.filter(|r| r.space == *s && !r.declined).map(|r| r.node)
    });
    let ops: Vec<SpaceOp> = nodes.map(|n| set_field(n, SPACE_NAME, name)).collect();
    match ops.is_empty() {
        true => vec![create_space(space, name)],
        false => ops,
    }
}

/// `space`, then the space it succeeded, and so on, as the account
/// records it: field 4 of a space node for each (`profiles.md#account`).
pub fn succeeded_chain(state: &State, space: &SpaceId) -> Vec<SpaceId> {
    let all = spaces(state);
    let mut out = vec![*space];
    while out.len() < 64 {
        let at = out.last().expect("one");
        let next = all
            .iter()
            .filter(|r| r.space == *at)
            .find_map(|r| r.succeeded);
        match next {
            Some(n) if !out.contains(&n) => out.push(n),
            _ => break,
        }
    }
    out
}

/// The successor this person's devices followed from `space`, by the
/// account: a space node whose field 4 names it.
pub fn followed_from(state: &State, space: &SpaceId) -> Vec<SpaceId> {
    let mut out: Vec<SpaceId> = spaces(state)
        .into_iter()
        .filter(|r| r.succeeded == Some(*space))
        .map(|r| r.space)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `create` of a space node for an offer this person said no to.
pub fn create_declined(space: &SpaceId, local_name: &str) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(SPACE),
        ROOT,
        local_name,
        Record::new()
            .with(1, *space)
            .with(2, local_name)
            .with(3, true),
    )
}

/// `create` of a placement under a space node.
pub fn create_placement(
    space_node: NodeId,
    device: &KeyId,
    retention: Retention,
    path: Option<&str>,
    light: bool,
) -> SpaceOp {
    create_placement_keeping(space_node, device, retention, None, path, light)
}

/// [`create_placement`], with the days history is kept under
/// [`Retention::HistoryFor`] (field 5).
pub fn create_placement_keeping(
    space_node: NodeId,
    device: &KeyId,
    retention: Retention,
    days: Option<u64>,
    path: Option<&str>,
    light: bool,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(PLACEMENT),
        space_node,
        &short_key(device),
        Record::new()
            .with(1, *device)
            .with(2, retention as u32)
            .with_opt(3, path)
            .with(4, light)
            .with_opt(PLACEMENT_DAYS, days),
    )
}

/// [`create_placement_keeping`] under a space node made earlier in the
/// same entry, at `index` in its op list
/// (`state.md#a-node-made-in-the-same-entry`).
pub fn create_placement_under(
    index: u32,
    device: &KeyId,
    retention: Retention,
    days: Option<u64>,
    light: bool,
) -> SpaceOp {
    create_placement_keeping(ROOT, device, retention, days, None, light).with_parent(index)
}

/// `set` of a field of an account node.
pub fn set_field(node: NodeId, key: u64, value: impl Into<Value>) -> SpaceOp {
    SpaceOp::set(node, key, Some(value.into()))
}

/// What this person's account records of their no to naming their hosts
/// in one space (D75): seen only by their own devices, which it stops
/// from naming themselves there. What was recorded for a space it
/// succeeded holds for it too (`profiles.md#account`, "A successor takes
/// its place").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostsNo {
    /// The space nodes the account has for the space.
    pub nodes: Vec<NodeId>,
    /// The space nodes the account has for the spaces it succeeds.
    pub before: Vec<NodeId>,
    /// "No hosts here": any of them says so, in any of its values. A no
    /// is never overridden, so where two devices set it at once, one yes
    /// and one no, it is a no.
    pub no_hosts: bool,
    /// "Not this host here", by the host's static X25519 key, with the
    /// node that records it.
    pub not_these: Vec<(NodeId, [u8; 32])>,
}

impl HostsNo {
    /// Whether the person took this host out of the space by hand.
    pub fn not_this(&self, host: &[u8; 32]) -> bool {
        self.not_these.iter().any(|(_, h)| h == host)
    }
}

/// What the account records of a no to naming hosts in `space`, and in
/// the spaces it succeeds as the account records them.
pub fn hosts_no(state: &State, space: &SpaceId) -> HostsNo {
    hosts_no_in(state, &succeeded_chain(state, space))
}

/// What the account records of a no to naming hosts in `chain[0]`, and in
/// the rest of `chain`: the spaces it succeeds, the nearest first.
pub fn hosts_no_in(state: &State, chain: &[SpaceId]) -> HostsNo {
    let mut out = HostsNo::default();
    for (i, space) in chain.iter().enumerate() {
        let nodes = state.children(&ROOT).into_iter().filter(|n| {
            n.kind == NodeKind::Uint(SPACE)
                && !n.deleted
                && last(n, 1).and_then(Value::as_bytes) == Some(&space[..])
        });
        for n in nodes {
            match i {
                0 => out.nodes.push(n.id),
                _ => out.before.push(n.id),
            }
            let no = n.values(NO_HOSTS).iter();
            out.no_hosts |= no.filter_map(|v| v.value.as_ref()?.as_bool()).any(|b| b);
            out.not_these.extend(not_these_under(state, &n.id));
        }
    }
    out.nodes.sort();
    out.before.sort();
    out
}

/// What records the person's no to naming any host of theirs in `space`
/// ("no hosts here"): a `set` on each node the account has for it, or a
/// new node if it has none.
pub fn say_no_ops(state: &State, space: &SpaceId, local_name: &str) -> Vec<SpaceOp> {
    let was = hosts_no(state, space);
    if was.nodes.is_empty() {
        return vec![SpaceOp::create(
            NodeKind::Uint(SPACE),
            ROOT,
            local_name,
            Record::new()
                .with(1, *space)
                .with(2, local_name)
                .with(NO_HOSTS, true),
        )];
    }
    was.nodes
        .iter()
        .map(|n| set_field(*n, NO_HOSTS, true))
        .collect()
}

/// What records that the person took `host` out of `chain[0]` by hand
/// ("not this host here"), under the space's node, made if there is none.
/// Nothing where it is recorded already, for it or for a space it
/// succeeds (the rest of `chain`).
pub fn not_this_host_ops(
    state: &State,
    chain: &[SpaceId],
    local_name: &str,
    host: &[u8; 32],
) -> Vec<SpaceOp> {
    let was = hosts_no_in(state, chain);
    if was.not_this(host) {
        return Vec::new();
    }
    let fields = Record::new().with(1, *host);
    let name = hex_of(&host[..4]);
    match was.nodes.first() {
        Some(node) => vec![SpaceOp::create(
            NodeKind::Uint(NOT_THIS_HOST),
            *node,
            &name,
            fields,
        )],
        None => vec![
            SpaceOp::create(
                NodeKind::Uint(SPACE),
                ROOT,
                local_name,
                Record::new().with(1, chain[0]).with(2, local_name),
            ),
            SpaceOp::create(NodeKind::Uint(NOT_THIS_HOST), ROOT, &name, fields).with_parent(0u32),
        ],
    }
}

/// What a yes by hand takes out of the record (D75): "no hosts here" on
/// every node the account has for `chain[0]` and for the spaces it
/// succeeds (the rest of `chain`), and "not this host here" for each of
/// `hosts`, wherever in the chain it is: what is recorded for a space it
/// succeeds holds for it, and would hold the no up otherwise.
pub fn yes_ops(state: &State, chain: &[SpaceId], hosts: &[[u8; 32]]) -> Vec<SpaceOp> {
    let was = hosts_no_in(state, chain);
    let mut ops = Vec::new();
    for n in was.nodes.iter().chain(&was.before) {
        let has = state
            .node(n)
            .is_some_and(|n| !n.values(NO_HOSTS).is_empty());
        if has {
            ops.push(SpaceOp::set(*n, NO_HOSTS, None));
        }
    }
    for (node, host) in &was.not_these {
        if hosts.contains(host) {
            ops.push(SpaceOp::delete(*node));
        }
    }
    ops
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A device node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// The node.
    pub node: NodeId,
    /// The device key.
    pub key: KeyId,
    /// Its name (the value last in log order if in conflict).
    pub name: String,
    /// Whether it is always on.
    pub always_on: bool,
    /// Whether it is a host for this identity.
    pub is_host: bool,
    /// Whether it keeps a mailbox for this identity (field 5, D107).
    pub mailbox: bool,
    /// Where it can be reached as a host (field 6, D107).
    pub endpoints: Vec<crate::grant::Endpoint>,
}

/// A host node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRecord {
    /// The node.
    pub node: NodeId,
    /// The signed grant.
    pub grant: Vec<u8>,
}

/// A placement: where one device keeps one space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementRecord {
    /// The node.
    pub node: NodeId,
    /// The device.
    pub device: KeyId,
    /// Retention.
    pub retention: Retention,
    /// Under [`Retention::HistoryFor`], the days history is kept; `None`
    /// under any other.
    pub days: Option<u64>,
    /// Where the device shows the space.
    pub path: Option<String>,
    /// Whether the device is a light holder.
    pub light: bool,
}

/// A space node with its placements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceRecord {
    /// The node.
    pub node: NodeId,
    /// The space.
    pub space: SpaceId,
    /// Its local name.
    pub name: String,
    /// Placements.
    pub placements: Vec<PlacementRecord>,
    /// An offer of it that this person said no to (`profiles.md#group`).
    pub declined: bool,
    /// The space it succeeded, if it is a successor this person's device
    /// followed (field 4).
    pub succeeded: Option<SpaceId>,
}

/// Whether every value of a flag is true, `absent` where it has none (or
/// a value is cleared).
fn every(n: &crate::state::Node, key: u64, absent: bool) -> bool {
    let vs = n.values(key);
    let one = |v: &crate::state::FieldValue| v.value.as_ref().map_or(Some(absent), Value::as_bool);
    match vs.is_empty() {
        true => absent,
        false => vs.iter().all(|v| one(v) == Some(true)),
    }
}

/// Whether any value of a flag is true.
fn some(n: &crate::state::Node, key: u64) -> bool {
    n.values(key)
        .iter()
        .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(true))
}

fn last(n: &crate::state::Node, key: u64) -> Option<&Value> {
    // the value with the greatest entry id, for display when in conflict
    n.values(key).iter().rev().find_map(|v| v.value.as_ref())
}

/// `create` of an invitation node: the invitation record, and how its person
/// will regard whoever uses it, in the fields a contact keeps that in.
pub fn create_invitation(invitation: Record, regard: Regard) -> SpaceOp {
    create_invitation_met(invitation, regard, None, None, None)
}

/// `create` of an invitation node that says how whoever uses it will have
/// met this person: through an introduction, for one made for that; and
/// whom this person meant it for, by the petname they gave them (field 3,
/// kept here and never sent); and, where it is asked for, the space suite
/// of the relationship a session that uses it makes (field 12, D217).
pub fn create_invitation_met(
    invitation: Record,
    regard: Regard,
    met: Option<&Met>,
    meant_for: Option<&str>,
    suite: Option<&[u8; 32]>,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(INVITATION),
        ROOT,
        "invitation",
        Record::new()
            .with(1, Value::Record(invitation))
            .with_opt(MEANT_FOR, meant_for.filter(|m| !m.trim().is_empty()))
            .with(INTRODUCTIONS, regard.introductions)
            .with(TRUSTED, regard.trusted)
            .with_opt(MET, met.map(|m| Value::Record(m.to_record())))
            .with_opt(INVITATION_SUITE, suite.map(|q| Value::from(&q[..]))),
    )
}

/// Cancels an invitation, on every device.
pub fn cancel_invitation(invitation: NodeId) -> SpaceOp {
    set_field(invitation, CANCELLED, true)
}

/// `create` of a use of an invitation, by `who`.
pub fn create_invitation_use(invitation: NodeId, who: &IdentityId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(INVITATION_USE),
        invitation,
        &short_key(who),
        Record::new().with(1, *who),
    )
}

/// `create` of an invitation node for one that moves the relationship
/// with `who` to the relationship space `space` (field 11, D208): whichever
/// of the person's devices answers it sends that space's genesis.
pub fn create_invitation_moving(
    invitation: Record,
    regard: Regard,
    who: &IdentityId,
    space: &SpaceId,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(INVITATION),
        ROOT,
        "invitation",
        Record::new()
            .with(1, Value::Record(invitation))
            .with(INTRODUCTIONS, regard.introductions)
            .with(TRUSTED, regard.trusted)
            .with(
                MOVES,
                Value::Record(Record::new().with(1, *who).with(2, *space)),
            ),
    )
}

/// An invitation this person made.
#[derive(Clone, Debug)]
pub struct InvitationRecord {
    /// How whoever uses it will have met this person, if not by invitation.
    pub met: Option<Met>,
    /// The invitation node.
    pub node: NodeId,
    /// The entry that made it.
    pub entry: EntryId,
    /// The invitation itself (`contact.md#invitations`).
    pub invitation: Record,
    /// How whoever uses it will be regarded.
    pub regard: Regard,
    /// The inviter cancelled it.
    pub cancelled: bool,
    /// How many times it has been used, on any device.
    pub used: usize,
    /// The petname this person gave whoever they meant it for (field 3).
    pub meant_for: Option<String>,
    /// The relationship it moves (field 11, D208): the contact's identity,
    /// and the new relationship space.
    pub moves: Option<(IdentityId, SpaceId)>,
    /// The space suite of the relationship a session that uses it makes
    /// (field 12, D217), where it names one.
    pub suite: Option<[u8; 32]>,
    /// The space it was written in, and its node there (field 13, D324).
    pub in_space: Option<(SpaceId, NodeId)>,
}

/// Invitation nodes that are not deleted.
pub fn invitations(state: &State) -> Vec<InvitationRecord> {
    let nodes = state.children(&ROOT).into_iter();
    let made = nodes.filter(|n| n.kind == NodeKind::Uint(INVITATION) && !n.deleted);
    made.filter_map(|n| {
        let flag = |key| last(n, key).and_then(Value::as_bool);
        let uses = state.children(&n.id).into_iter();
        let used = uses
            .filter(|u| u.kind == NodeKind::Uint(INVITATION_USE) && !u.deleted)
            .count();
        // a suite that is not a document's hash is no invitation this
        // software answers: it cannot tell what was promised
        let suite = match last(n, INVITATION_SUITE) {
            None => None,
            Some(v) => Some(<[u8; 32]>::try_from(v.as_bytes()?).ok()?),
        };
        Some(InvitationRecord {
            suite,
            node: n.id,
            entry: n.created_in,
            invitation: last(n, 1)?.as_record()?.clone(),
            regard: Regard {
                trusted: flag(TRUSTED).unwrap_or(true),
                introductions: flag(INTRODUCTIONS).unwrap_or(true),
            },
            cancelled: flag(CANCELLED).unwrap_or(false),
            used,
            met: last(n, MET)
                .and_then(Value::as_record)
                .and_then(Met::from_record),
            meant_for: last(n, MEANT_FOR)
                .and_then(Value::as_text)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned),
            moves: last(n, MOVES)
                .and_then(Value::as_record)
                .and_then(|r| Some((r.bytes_n::<32>(1).ok()?, r.bytes_n::<32>(2).ok()?))),
            in_space: last(n, IN_SPACE)
                .and_then(Value::as_record)
                .and_then(|r| Some((r.bytes_n::<32>(1).ok()?, r.bytes_n::<16>(2).ok()?))),
        })
    })
    .collect()
}

/// A person this identity has a relationship with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRecord {
    /// The contact node.
    pub node: NodeId,
    /// Their identity.
    pub identity: IdentityId,
    /// What this person sees them as: their petname, or where they have
    /// none the name they suggest, or else the start of their id.
    pub petname: String,
    /// Whether `petname` is this person's own (field 2), and not the name
    /// they suggest for themselves.
    pub own: bool,
    /// The name they suggest for themselves, as last heard (field 12).
    pub suggested: Option<String>,
    /// What this person calls them to others, where they saved a name for
    /// that (field 14, D143).
    pub public_name: Option<String>,
    /// This person's own picture for them (field 11): a blob reference.
    pub picture: Option<Record>,
    /// The relationship space.
    pub space: SpaceId,
    /// How this person regards them.
    pub regard: Regard,
    /// This person wants nothing to do with them.
    pub refused: bool,
    /// Where the relationship is listed, such as `People`.
    pub category: String,
    /// How the two met, if that was kept.
    pub met: Option<Met>,
    /// This person named them a guardian (field 5).
    pub guardian: bool,
    /// The relationship is between a recovery helper and a guardian of
    /// this identity, and is no contact (field [`RECOVERY_OF`]).
    pub recovery_of: Option<IdentityId>,
}

impl ContactRecord {
    /// Whether a device may open a session with theirs. Whether one opens
    /// is up to them as well.
    pub fn connects(&self) -> bool {
        self.regard.trusted && !self.refused
    }
}

/// The contact nodes this person has for `who`. Two devices that made one
/// at the same moment made two: they are one contact.
pub fn nodes_of<'a>(contacts: &'a [ContactRecord], who: &IdentityId) -> Vec<&'a ContactRecord> {
    contacts.iter().filter(|c| c.identity == *who).collect()
}

/// Whether a device may open a session with `who`'s, judged by every
/// node this person has for them: each says they are trusted, and none
/// refuses them. With none, they are no contact.
pub fn connects(contacts: &[ContactRecord], who: &IdentityId) -> bool {
    let nodes = nodes_of(contacts, who);
    !nodes.is_empty() && nodes.iter().all(|c| c.connects())
}

/// Whether any node this person has for `who` refuses them.
pub fn refused(contacts: &[ContactRecord], who: &IdentityId) -> bool {
    nodes_of(contacts, who).iter().any(|c| c.refused)
}

/// Contact nodes that are not deleted.
pub fn contacts(state: &State) -> Vec<ContactRecord> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(CONTACT) && !n.deleted)
        .filter_map(|n| {
            let (all, any) = (|key, absent| every(n, key, absent), |key| some(n, key));
            let text = |key| {
                last(n, key)
                    .and_then(Value::as_text)
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_owned)
            };
            let identity: IdentityId = last(n, 1)?.as_bytes()?.try_into().ok()?;
            let own = text(PETNAME);
            // the name they suggest, as last heard, travels: one of more
            // than 256 bytes is malformed, read as none (D181)
            let suggested = text(SUGGESTED).filter(|t| cardinal_encoding::name_fits(t));
            Some(ContactRecord {
                node: n.id,
                identity,
                own: own.is_some(),
                petname: own
                    .or_else(|| suggested.clone())
                    .unwrap_or_else(|| short_key(&identity)),
                suggested,
                public_name: text(PUBLIC_NAME).filter(|t| cardinal_encoding::name_fits(t)),
                picture: last(n, PICTURE).and_then(Value::as_record).cloned(),
                space: last(n, CONTACT_SPACE)?.as_bytes()?.try_into().ok()?,
                // a field in conflict is read as two records are: the
                // cautious answer
                regard: Regard {
                    trusted: all(TRUSTED, false),
                    introductions: all(INTRODUCTIONS, true),
                },
                refused: any(REFUSED),
                category: last(n, CATEGORY)
                    .and_then(Value::as_text)
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                    .unwrap_or(PEOPLE)
                    .to_owned(),
                met: last(n, MET)
                    .and_then(Value::as_record)
                    .and_then(Met::from_record),
                guardian: all(GUARDIAN, false),
                recovery_of: last(n, RECOVERY_OF)
                    .and_then(Value::as_bytes)
                    .and_then(|b| b.try_into().ok()),
            })
        })
        .collect()
}

/// The name the account gives the device whose key is `key`, from a device
/// node not deleted if there is one, else from one deleted, as after the
/// device's removal: what the person called a device they lost.
pub fn device_name_ever(state: &State, key: &KeyId) -> Option<String> {
    let mut named: Vec<(bool, String)> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(DEVICE))
        .filter(|n| last(n, 1).and_then(Value::as_bytes) == Some(&key[..]))
        .filter_map(|n| {
            let name = last(n, 2)?.as_text()?;
            (cardinal_encoding::name_fits(name) && !name.is_empty())
                .then(|| (n.deleted, name.to_owned()))
        })
        .collect();
    // a device node not deleted first
    named.sort();
    named.into_iter().next().map(|(_, n)| n)
}

/// The device nodes that are not deleted.
pub fn devices(state: &State) -> Vec<DeviceRecord> {
    let mut v: Vec<DeviceRecord> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(DEVICE) && !n.deleted)
        .filter_map(|n| {
            Some(DeviceRecord {
                node: n.id,
                key: last(n, 1)?.as_bytes()?.try_into().ok()?,
                // a name of more than 256 bytes is malformed, read as none
                // (D181)
                name: last(n, 2)
                    .and_then(|v| v.as_text())
                    .filter(|t| cardinal_encoding::name_fits(t))
                    .unwrap_or("")
                    .to_owned(),
                always_on: last(n, 3).and_then(|v| v.as_bool()).unwrap_or(false),
                is_host: last(n, 4).and_then(|v| v.as_bool()).unwrap_or(false),
                mailbox: last(n, DEVICE_MAILBOX)
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                endpoints: last(n, DEVICE_ENDPOINTS)
                    .and_then(|v| v.as_list())
                    .map(|l| {
                        l.iter()
                            .filter_map(|e| {
                                Some(crate::grant::Endpoint::from_record(e.as_record()?))
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
        .collect();
    v.sort_by_key(|a| a.key);
    v
}

/// Every host node.
pub fn hosts(state: &State) -> Vec<HostRecord> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HOST) && !n.deleted)
        .filter_map(|n| {
            Some(HostRecord {
                node: n.id,
                grant: last(n, 1)?.as_bytes()?.to_vec(),
            })
        })
        .collect()
}

/// The name of a device, if the account space has one.
pub fn device_name(state: &State, key: &KeyId) -> Option<String> {
    devices(state)
        .into_iter()
        .find(|d| &d.key == key)
        .map(|d| d.name)
}

/// Space nodes that are not deleted, with their placements.
pub fn spaces(state: &State) -> Vec<SpaceRecord> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(SPACE) && !n.deleted)
        .filter_map(|n| {
            let placements = state
                .children(&n.id)
                .into_iter()
                .filter(|p| p.kind == NodeKind::Uint(PLACEMENT) && !p.deleted)
                .filter_map(|p| {
                    let retention = Retention::from_u64(last(p, 2)?.as_uint()?)?;
                    // history for a number of days says how many, or is
                    // malformed, and no placement
                    let days = match retention {
                        Retention::HistoryFor => Some(last(p, PLACEMENT_DAYS)?.as_uint()?),
                        _ => None,
                    };
                    Some(PlacementRecord {
                        node: p.id,
                        device: last(p, 1)?.as_bytes()?.try_into().ok()?,
                        retention,
                        days,
                        path: last(p, 3).and_then(|v| v.as_text()).map(str::to_owned),
                        light: last(p, 4).and_then(|v| v.as_bool()).unwrap_or(false),
                    })
                })
                .collect();
            Some(SpaceRecord {
                node: n.id,
                space: last(n, 1)?.as_bytes()?.try_into().ok()?,
                name: last(n, 2)
                    .and_then(|v| v.as_text())
                    .unwrap_or("")
                    .to_owned(),
                placements,
                declined: last(n, 3).and_then(|v| v.as_bool()).unwrap_or(false),
                succeeded: last(n, SUCCEEDED)
                    .and_then(Value::as_bytes)
                    .and_then(|b| b.try_into().ok()),
            })
        })
        .collect()
}

/// A persona this person holds (`identity.md#personas`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonaRecord {
    /// The persona node.
    pub node: NodeId,
    /// Its purpose: `guardian`, `agent`, or another.
    pub purpose: String,
    /// The entropy its root is made from.
    pub entropy: [u8; 32],
    /// Its identity id.
    pub identity: IdentityId,
    /// The identity it serves, such as the person it guards.
    pub for_identity: Option<IdentityId>,
    /// It was burned: its purpose is over.
    pub burned: bool,
}

/// The persona purpose of guarding one person.
pub const GUARDIAN_PURPOSE: &str = "guardian";
/// Persona field 5: burned.
pub const BURNED: u64 = 5;

/// `create` of a persona node.
pub fn create_persona(
    purpose: &str,
    entropy: &[u8; 32],
    identity: &IdentityId,
    for_identity: Option<&IdentityId>,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(PERSONA),
        ROOT,
        &short_key(identity),
        Record::new()
            .with(1, purpose)
            .with(2, entropy.to_vec())
            .with(3, *identity)
            .with_opt(4, for_identity.copied()),
    )
}

/// The persona nodes that are not deleted.
pub fn personas(state: &State) -> Vec<PersonaRecord> {
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(PERSONA) && !n.deleted)
        .filter_map(|n| {
            Some(PersonaRecord {
                node: n.id,
                purpose: last(n, 1)?.as_text()?.to_owned(),
                entropy: last(n, 2)?.as_bytes()?.try_into().ok()?,
                identity: last(n, 3)?.as_bytes()?.try_into().ok()?,
                for_identity: last(n, 4)
                    .and_then(Value::as_bytes)
                    .and_then(|b| b.try_into().ok()),
                burned: last(n, BURNED).and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect()
}

/// The ops of a change to `who`'s contact: `changes`, a value (or `None`,
/// to clear) for each field, set on every record of theirs but a
/// recovery's. Where two or more records name the same relationship space
/// as the one with the lowest node id, they are merged into it first, in
/// the same ops (`profiles.md#account`, "Two records of one contact"): it is
/// set to the cautious value of fields 6 to 8 (trusted and taking
/// introductions only if every record is, refused if any is) and to the
/// petname written last, by the times its entries give; it keeps its other
/// fields, filling any it lacks from the others, newest first; and the
/// others are deleted. A record that names another relationship is left as
/// it is, and set like the rest: deleting it would take that relationship
/// out of the person's contacts. Nothing where they have no record.
pub fn contact_change(
    sp: &crate::Space,
    who: &IdentityId,
    changes: &[(u64, Option<Value>)],
) -> Vec<SpaceOp> {
    let state = sp.state();
    let mut records: Vec<&crate::state::Node> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(CONTACT) && !n.deleted)
        .filter(|n| last(n, 1).and_then(Value::as_bytes) == Some(&who[..]))
        .filter(|n| n.values(RECOVERY_OF).iter().all(|v| v.value.is_none()))
        .collect();
    records.sort_by_key(|n| n.id);
    let Some(target) = records.first().copied() else {
        return Vec::new();
    };
    let space_of = |n: &crate::state::Node| last(n, 3).cloned();
    let (merged, apart): (Vec<&crate::state::Node>, Vec<&crate::state::Node>) = records
        .iter()
        .copied()
        .partition(|n| space_of(n) == space_of(target));
    let changed = |key: u64| changes.iter().any(|(k, _)| *k == key);
    let mut ops = Vec::new();
    if merged.len() > 1 {
        // when each value was written: the time its entry gives, then log order
        let when = |v: &crate::state::FieldValue| {
            let time = sp.dag().get(&v.entry).and_then(|e| e.time());
            (time, sp.dag().position(&v.entry))
        };
        let flags = [
            (TRUSTED, merged.iter().all(|n| every(n, TRUSTED, false))),
            (
                INTRODUCTIONS,
                merged.iter().all(|n| every(n, INTRODUCTIONS, true)),
            ),
            (REFUSED, merged.iter().any(|n| some(n, REFUSED))),
        ];
        for (key, want) in flags {
            let has = match key {
                REFUSED => some(target, key),
                INTRODUCTIONS => every(target, key, true),
                _ => every(target, key, false),
            };
            if !changed(key) && (has != want || target.in_conflict(key)) {
                ops.push(set_field(target.id, key, want));
            }
        }
        // the petname written last
        let newest = |key: u64| {
            merged
                .iter()
                .flat_map(|n| n.values(key).iter())
                .max_by_key(|v| when(v))
                .cloned()
        };
        if let Some(name) = newest(PETNAME) {
            let same = target.values(PETNAME).len() == 1 && target.values(PETNAME)[0] == name;
            if !changed(PETNAME) && !same {
                ops.push(SpaceOp::set(target.id, PETNAME, name.value));
            }
        }
        // what the target lacks, from the others
        let keys: std::collections::BTreeSet<u64> = merged[1..]
            .iter()
            .flat_map(|n| n.fields.keys().copied())
            .collect();
        for key in keys {
            let ours = [1, 3, PETNAME, INTRODUCTIONS, TRUSTED, REFUSED, RECOVERY_OF];
            if ours.contains(&key) || changed(key) || !target.values(key).is_empty() {
                continue;
            }
            if let Some(v) = newest(key).and_then(|v| v.value) {
                ops.push(SpaceOp::set(target.id, key, Some(v)));
            }
        }
        ops.extend(merged[1..].iter().map(|n| SpaceOp::delete(n.id)));
    }
    for n in std::iter::once(target).chain(apart) {
        for (key, value) in changes {
            ops.push(SpaceOp::set(n.id, *key, value.clone()));
        }
    }
    ops
}

/// Whom one recovery policy of this person's names: a guardians node
/// (`profiles.md#account`, kind 17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardiansRecord {
    /// The node.
    pub node: NodeId,
    /// The `set_recovery` entry of this identity.
    pub policy: EntryId,
    /// For each commitment of that policy, in its order: the guardian's
    /// identity, as their contact names it, and the persona they guard this
    /// person through.
    pub named: Vec<(IdentityId, IdentityId)>,
    /// When the entry that made it says it was made.
    pub made: Option<u64>,
}

/// `create` of a guardians node: `named`, for each commitment of `policy`
/// in its order, the guardian and their persona.
pub fn create_guardians(policy: &EntryId, named: &[(IdentityId, IdentityId)]) -> SpaceOp {
    let item =
        |(g, p): &(IdentityId, IdentityId)| Value::Record(Record::new().with(1, *g).with(2, *p));
    SpaceOp::create(
        NodeKind::Uint(GUARDIANS),
        ROOT,
        "",
        Record::new()
            .with(1, *policy)
            .with(2, Value::List(named.iter().map(item).collect())),
    )
}

/// The guardians nodes that are not deleted and are written as their
/// table says; one that is not is no record of anything.
pub fn guardians_named(state: &State) -> Vec<GuardiansRecord> {
    let id32 = |v: &Value| -> Option<[u8; 32]> { v.as_bytes()?.try_into().ok() };
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(GUARDIANS) && !n.deleted)
        .filter_map(|n| {
            let policy = n.field(1).and_then(id32)?;
            let named = n
                .field(2)?
                .as_list()?
                .iter()
                .map(|v| {
                    let r = v.as_record()?;
                    Some((r.get(1).and_then(id32)?, r.get(2).and_then(id32)?))
                })
                .collect::<Option<Vec<_>>>()?;
            Some(GuardiansRecord {
                node: n.id,
                policy,
                named,
                made: n.created,
            })
        })
        .collect()
}
