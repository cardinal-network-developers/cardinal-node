//! The group profile (`profiles.md#group`): one owner, whoever made it, and
//! any number of members with the other roles; the relationship kinds, and
//! a member node for each with the name the others see. The offer of a group
//! goes in a relationship space.

use cardinal_encoding::{Record, Value};

use crate::entry::{IdentityId, NodeId, NodeKind, Profile, SpaceId, SpaceOp, SpaceOpBody};
use crate::relationship::{the_conversation as conversation, CONVERSATION};
use crate::space::Space;
use crate::state::{Node, State, ROOT};
use cardinal_identity::EntryId;

/// The group profile.
pub const GROUP: Profile = Profile::Core(4);
/// Offer kind, in a relationship space.
pub const OFFER: u64 = 10;
/// Member kind.
pub const MEMBER: u64 = 11;
/// Field 4 of a member node: the owner asks them to take the group on
/// (bool), as the round of 2026-12-17 reads D293 (proposed).
pub const TAKE_ON: u64 = 4;
pub use crate::entry::{ADMIN, OWNER, READER, WRITER};

/// What a group's genesis holds besides `start`: whoever makes it as its
/// owner, the conversation, named for the group, and then the members it
/// starts with.
pub fn genesis_ops(owner: IdentityId, name: &str) -> Vec<SpaceOp> {
    genesis_ops_for(owner, name, false)
}

/// [`genesis_ops`], and with `for_call` a group [made for a
/// call](`profiles.md#a-group-made-for-a-call`): the conversation node is
/// created with field 3 true.
pub fn genesis_ops_for(owner: IdentityId, name: &str, for_call: bool) -> Vec<SpaceOp> {
    let fields = Record::new().with(1, name);
    let fields = if for_call {
        fields.with(FOR_CALL, true)
    } else {
        fields
    };
    vec![
        SpaceOp::add_member(owner, OWNER),
        SpaceOp::create(NodeKind::Uint(CONVERSATION), ROOT, "conversation", fields),
    ]
}

/// The conversation node's field that says a group was made for a call.
pub const FOR_CALL: u64 = 3;

/// Whether a group was [made for a call](`profiles.md#a-group-made-for-a-call`):
/// field 3 of its conversation node holds exactly one value, the group's
/// own genesis (the entry whose id is the space's) wrote it, and it is the
/// bool true. Any other write there, by anyone and of any value, a clearing
/// `set` among them, makes it an ordinary group; and a value a successor
/// carried was written in another space, so counts for nothing here.
pub fn for_call(space: &Space) -> bool {
    let Some(c) = conversation(space) else {
        return false;
    };
    let state = space.state();
    let Some(n) = state.node(&c) else {
        return false;
    };
    match n.values(FOR_CALL) {
        [only] => only.entry == space.id() && only.value == Some(Value::from(true)),
        _ => false,
    }
}

/// "Keep this group": field 3 of the conversation node set to false, which
/// nothing in the group undoes.
pub fn keep_group(conversation: NodeId) -> SpaceOp {
    SpaceOp::set(conversation, FOR_CALL, Some(Value::from(false)))
}

/// `create` of a member node: the name the others see, and whether they are
/// to be introduced through the group.
pub fn create_member(who: &IdentityId, name: &str, introduce: bool) -> SpaceOp {
    let fields = Record::new().with(1, *who).with(2, name);
    let fields = if introduce {
        fields
    } else {
        fields.with(3, false)
    };
    SpaceOp::create(NodeKind::Uint(MEMBER), ROOT, "member", fields)
}

/// The owner asks a member to take the group on (D293): field 4 of their
/// member node set, or with `on` false, cleared: the ask withdrawn.
pub fn set_take_on(member: NodeId, on: bool) -> SpaceOp {
    SpaceOp::set(member, TAKE_ON, on.then(|| Value::from(true)))
}

/// `create` of a member node that asks them to take the group on, where
/// they have none yet: the name the others see, and field 4.
pub fn create_member_asked(who: &IdentityId, name: &str) -> SpaceOp {
    let fields = Record::new()
        .with(1, *who)
        .with(2, name)
        .with(TAKE_ON, true);
    SpaceOp::create(NodeKind::Uint(MEMBER), ROOT, "member", fields)
}

/// Changes the name the others see for a member.
pub fn set_member_name(member: NodeId, name: &str) -> SpaceOp {
    SpaceOp::set(member, 2, Some(Value::from(name)))
}

/// Says whether a member is introduced through the group.
pub fn set_member_introduce(member: NodeId, introduce: bool) -> SpaceOp {
    SpaceOp::set(member, 3, Some(Value::from(introduce)))
}

/// Renames the group.
pub fn rename(conversation: NodeId, name: &str) -> SpaceOp {
    SpaceOp::set(conversation, 1, Some(Value::from(name)))
}

/// Says whether members are introduced through the group.
pub fn set_introductions(conversation: NodeId, on: bool) -> SpaceOp {
    SpaceOp::set(conversation, 2, Some(Value::from(on)))
}

/// `create` of an offer of a space, in a relationship space.
pub fn create_offer(space: &SpaceId, name: &str, profile: u64) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(OFFER),
        ROOT,
        "offer",
        Record::new().with(1, *space).with(2, name).with(3, profile),
    )
}

/// `create` of an offer of a space of any profile, in a relationship
/// space: field 3 a core profile's number or an application's name.
pub fn create_offer_of(space: &SpaceId, name: &str, profile: Profile) -> SpaceOp {
    let profile = match profile {
        Profile::Core(n) => Value::from(n),
        Profile::Named(h) => Value::from(h),
    };
    SpaceOp::create(
        NodeKind::Uint(OFFER),
        ROOT,
        "offer",
        Record::new().with(1, *space).with(2, name).with(3, profile),
    )
}

/// An offer of a space, as a relationship space holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Its node.
    pub node: NodeId,
    /// The space offered.
    pub space: SpaceId,
    /// Its name, as whoever made the offer gives it.
    pub name: String,
    /// Who made it.
    pub from: IdentityId,
    /// When, by the clock of the device it was made on.
    pub made: Option<u64>,
}

/// The offers in a relationship space.
pub fn offers(state: &State) -> Vec<Offer> {
    let nodes = state.children(&ROOT).into_iter();
    nodes
        .filter(|n| n.kind == NodeKind::Uint(OFFER) && !n.gone())
        .filter_map(|n| {
            let space: SpaceId = last(n, 1)?.as_bytes()?.try_into().ok()?;
            let name = last(n, 2).and_then(Value::as_text).unwrap_or("").to_owned();
            Some(Offer {
                node: n.id,
                space,
                name,
                from: n.creator,
                made: n.created,
            })
        })
        .collect()
}

/// A field's current value, the last by entry when in conflict.
fn last(n: &Node, key: u64) -> Option<&Value> {
    n.values(key).iter().rev().find_map(|v| v.value.as_ref())
}

/// The role of `who` in a space: the highest a valid entry gave them.
pub fn role_of(space: &Space, who: &IdentityId) -> Option<u64> {
    space.role_of(who)
}

/// A field's value on a member node or the group's settings: the last by
/// entry when in conflict. The state holds only what admins and the owner
/// set there (`profiles.md#group`).
///
/// A value a successor carried counts for nothing: the owner sets these
/// fields again, as the old space resolved them, in the successor's genesis
/// ([`reassert_ops`]).
fn admins_value<'a>(space: &'a Space, n: &'a Node, key: u64) -> Option<&'a Value> {
    let mut here = n.values(key).iter().rev();
    here.find_map(|v| {
        let written_here = space.dag().contains(&v.entry);
        written_here.then_some(v.value.as_ref()).flatten()
    })
}

/// A group's member nodes that are not deleted, wherever they are, by id:
/// of two for one person, the first is the one read, and no `move` changes
/// which that is.
fn member_nodes(state: &State) -> Vec<&Node> {
    let all = state.of_kind(&NodeKind::Uint(MEMBER));
    let mut out: Vec<&Node> = all.filter(|n| !n.gone()).collect();
    out.sort_by_key(|n| n.id);
    out
}

/// What the owner writes in the genesis of a successor of the group `old`, whose
/// initial state is `carried`: each field on which only an admin's say
/// counts (the group's name and introductions, and each member node's
/// identity, name and introduction), set to what `old` resolves it to, or
/// cleared where nothing an admin said stands. A value the successor
/// carried counts for nothing by itself, since who wrote it cannot be told
/// there; without this, what a writer set on those fields would count
/// after any succession.
pub fn reassert_ops(old: &Space, carried: &State) -> Vec<SpaceOp> {
    let state = old.state();
    let mut fields: Vec<(&Node, &[u64])> = Vec::new();
    if let Some(c) = conversation(old).and_then(|c| state.node(&c)) {
        fields.push((c, &[1, 2]));
    }
    // every one it carries: one deleted can be restored there
    for n in state.of_kind(&NodeKind::Uint(MEMBER)) {
        fields.push((n, &[1, 2, 3]));
    }
    let mut ops = Vec::new();
    // Made for a call at the cut, the successor is one too, by its own
    // genesis: what it carried there counts for nothing.
    if for_call(old) {
        if let Some(c) = conversation(old).filter(|c| carried.node(c).is_some()) {
            ops.push(SpaceOp::set(c, FOR_CALL, Some(Value::from(true))));
        }
    }
    for (n, keys) in fields {
        let Some(there) = carried.node(&n.id) else {
            continue;
        };
        for key in keys {
            if there.values(*key).is_empty() {
                continue;
            }
            ops.push(SpaceOp::set(
                n.id,
                *key,
                admins_value(old, n, *key).cloned(),
            ));
        }
    }
    ops
}

/// A member of a group, as the others see them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// Their identity.
    pub identity: IdentityId,
    /// Their role: the highest they were given.
    pub role: u64,
    /// They said they have left, and nobody has added them since.
    pub left: bool,
    /// The name an admin gave them, if one did.
    pub name: Option<String>,
    /// Whether they are introduced through the group.
    pub introduce: bool,
    /// Their member node, to change.
    pub node: Option<NodeId>,
    /// The owner asks them to take the group on (D293): the entry that
    /// set field 4 of their member node, by the owner, where that stands.
    pub asked_to_take_on: Option<EntryId>,
}

/// The members of a group, with the names and settings admins gave them.
pub fn members(space: &Space) -> Vec<Member> {
    let state = space.state();
    let nodes = member_nodes(state);
    let mut out: Vec<Member> = Vec::new();
    for m in &space.validity().members {
        if let Some(seen) = out.iter_mut().find(|x| x.identity == m.identity) {
            seen.role = seen.role.max(m.role);
            continue;
        }
        let node = nodes.iter().find(|n| {
            admins_value(space, n, 1)
                .and_then(Value::as_bytes)
                .is_some_and(|b| b == m.identity.as_slice())
        });
        // a name an admin gives travels: more than 256 bytes is malformed,
        // read as none (D181)
        let name = node
            .and_then(|n| admins_value(space, n, 2))
            .and_then(Value::as_text)
            .filter(|t| cardinal_encoding::name_fits(t))
            .map(str::to_owned);
        let introduce = node
            .and_then(|n| admins_value(space, n, 3))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        // the owner's word alone: only the owner hands a group on
        let asked_to_take_on = node.and_then(|n| {
            let v = n
                .values(TAKE_ON)
                .iter()
                .rev()
                .find(|v| space.dag().contains(&v.entry))?;
            let by_owner = space.entry(&v.entry).map(|e| e.author()) == space.owner();
            (by_owner && v.value.as_ref().and_then(Value::as_bool) == Some(true)).then_some(v.entry)
        });
        out.push(Member {
            identity: m.identity,
            role: m.role,
            left: space.has_left(&m.identity),
            name,
            introduce,
            node: node.map(|n| n.id),
            asked_to_take_on,
        });
    }
    out
}

/// Those a group has a member node for who are not its members: people
/// taken out of it when it was succeeded, whose node the successor carried
/// (`spaces.md#what-comes-across`). Display only: the name the others saw,
/// so that what they wrote before still shows who wrote it. Their role is
/// none here, and is given as a reader's; they have not left, they were
/// taken out.
pub fn taken_out(space: &Space) -> Vec<Member> {
    let state = space.state();
    let mut out: Vec<Member> = Vec::new();
    for n in member_nodes(state) {
        let who = admins_value(space, n, 1).and_then(Value::as_bytes);
        let Some(who) = who.and_then(|b| IdentityId::try_from(b).ok()) else {
            continue;
        };
        if space.role_of(&who).is_some() || out.iter().any(|m| m.identity == who) {
            continue;
        }
        out.push(Member {
            identity: who,
            role: READER,
            left: false,
            name: admins_value(space, n, 2)
                .and_then(Value::as_text)
                .map(str::to_owned),
            introduce: false,
            node: Some(n.id),
            asked_to_take_on: None,
        });
    }
    out
}

/// A group's name.
pub fn name(space: &Space) -> String {
    let Some(c) = conversation(space) else {
        return String::new();
    };
    let state = space.state();
    let Some(n) = state.node(&c) else {
        return String::new();
    };
    admins_value(space, n, 1)
        .and_then(Value::as_text)
        .unwrap_or("")
        .to_owned()
}

/// The name a group's genesis gave it, whether or not that entry counts:
/// what to call one whose founder lost the device that made it, until they
/// keep it (`contact.md#reaching-a-contact-again`, D341). Empty if none.
pub fn founding_name(space: &Space) -> String {
    let made = space.entry(&space.id()).into_iter().flat_map(|g| g.ops());
    let kind = NodeKind::Uint(CONVERSATION);
    named_in_op(made, |k, _| *k == kind, 1)
}

/// The name the space `of` was offered by in the relationship `space`, by
/// an entry that counts there or one that does not (yet). Empty if none.
pub fn name_once_offered(space: &Space, of: &SpaceId) -> String {
    let dag = space.dag();
    let entries = dag.log_order().iter().filter_map(|x| dag.get(x));
    let is = |k: &NodeKind, f: &Record| {
        *k == NodeKind::Uint(OFFER) && f.get(1).and_then(Value::as_bytes) == Some(&of[..])
    };
    named_in_op(entries.flat_map(|e| e.ops()), is, 2)
}

/// Field `key` of the first node among `ops` that `is` picks, as a name.
fn named_in_op<'a>(
    ops: impl Iterator<Item = &'a SpaceOp>,
    is: impl Fn(&NodeKind, &Record) -> bool,
    key: u64,
) -> String {
    let mut names = ops.filter_map(|o| match o.body() {
        SpaceOpBody::Create { kind, fields, .. } if is(kind, fields) => {
            fields.get(key).and_then(Value::as_text)
        }
        _ => None,
    });
    names.next().unwrap_or("").to_owned()
}

/// Whether members are introduced through the group.
pub fn introductions(space: &Space) -> bool {
    let Some(c) = conversation(space) else {
        return true;
    };
    let state = space.state();
    let n = state.node(&c);
    n.and_then(|n| admins_value(space, n, 2))
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// Whether `who` is in a group by their own doing: they wrote something
/// valid in it, which is joining it (`spaces.md#holding-a-space`), and have
/// not left it since. Someone who left and was added again has been offered
/// it again, and has not joined until they write in it again.
pub fn joined(space: &Space, who: &IdentityId) -> bool {
    space.accepted_by(who)
}
