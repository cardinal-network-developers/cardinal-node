//! The relationship profile (`profiles.md#relationship`): two identities,
//! both writers and neither an owner, and a conversation between them.

use std::collections::{HashMap, HashSet};

use cardinal_encoding::{Record, Value};
use cardinal_identity::EntryId;

use crate::entry::{IdentityId, NodeId, NodeKind, SpaceOp, SpaceOpBody, WRITER};
use crate::grant::Endpoint;
use crate::space::Space;
use crate::state::{reach_node_id, Node, State, AUTHOR_OWNED_FIELD, ROOT};

/// Conversation kind.
pub const CONVERSATION: u64 = 1;
/// Message kind.
pub const MESSAGE: u64 = 2;
/// Read marker kind.
pub const READ_MARKER: u64 = 4;
/// Reaction kind, under a message.
pub const REACTION: u64 = 3;
/// Introduction kind (`contact.md#introductions`).
pub const INTRODUCTION: u64 = 8;

/// `create` of an introduction: `introducer` would like the other member of
/// this space to meet `introduced`. Made by the introducer; or, with
/// `introducer` another, a request that they make one, by someone who would
/// like to meet `introduced` (`profiles.md#group`).
///
/// Each name says who claims it (D143): `claim` is the introducer's own name
/// for them (field 3), `self_given` the name they give themselves, as the
/// introducer last heard it (field 8). Either is left out where there is
/// none, or it is empty. A petname is never one of them: it is a claim its
/// person makes to themselves.
pub fn create_introduction(
    introducer: &IdentityId,
    introduced: &IdentityId,
    claim: Option<&str>,
    self_given: Option<&str>,
    note: Option<&str>,
    group: Option<&crate::entry::SpaceId>,
    invitation: Option<Record>,
) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(INTRODUCTION),
        ROOT,
        "introduction",
        Record::new()
            .with(1, *introducer)
            .with(2, *introduced)
            .with_opt(3, given(claim))
            .with_opt(4, note)
            .with_opt(5, invitation.map(Value::Record))
            .with_opt(6, group.copied())
            .with_opt(8, given(self_given)),
    )
}

/// An introduction, as a relationship space holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introduction {
    /// Its node.
    pub node: NodeId,
    /// Who made the node.
    pub creator: IdentityId,
    /// Who introduces.
    pub introducer: IdentityId,
    /// Who is introduced.
    pub introduced: IdentityId,
    /// The name the introducer gives them, the introducer's own claim
    /// (field 3). An introduction written before D143 whose field 3 meant
    /// the introduced person's own name is read the same way.
    pub claim: Option<String>,
    /// The name they give themselves, as the introducer last heard it
    /// (field 8).
    pub self_given: Option<String>,
    /// What the introducer says.
    pub note: Option<String>,
    /// The invitation, once the other side said yes.
    pub invitation: Option<Record>,
    /// The group it comes through.
    pub group: Option<crate::entry::SpaceId>,
    /// The member it was for said no.
    pub declined: bool,
}

/// A name as an introduction carries it: trimmed, and none where empty.
fn given(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|n| !n.is_empty())
}

/// The introductions in a relationship space. What one says, who
/// introduces whom and how, counts only as its maker wrote it; saying no
/// counts only from the other member. The invitation is whoever's: what it
/// is good for is for the one who uses it to check (`contact.md#introductions`).
pub fn introductions(space: &Space) -> Vec<Introduction> {
    let state = space.state();
    let dag = space.dag();
    let nodes = state.children(&ROOT).into_iter();
    nodes
        .filter(|n| n.kind == NodeKind::Uint(INTRODUCTION) && !n.gone())
        .filter_map(|n| {
            let by = |k: u64, maker: bool| {
                n.values(k).iter().rev().find_map(|v| {
                    let author = dag.get(&v.entry)?.author();
                    ((author == n.creator) == maker)
                        .then_some(v.value.as_ref())
                        .flatten()
                })
            };
            let field = |k| by(k, true);
            let id = |k| -> Option<IdentityId> { field(k)?.as_bytes()?.try_into().ok() };
            // the names an introduction carries travel: one of more than
            // 256 bytes is malformed, read as none (D181)
            let text = |k| {
                let t = field(k).and_then(Value::as_text).map(str::trim);
                t.filter(|t| !t.is_empty() && cardinal_encoding::name_fits(t))
                    .map(str::to_owned)
            };
            let invitation = n.values(5).iter().rev().find_map(|v| v.value.as_ref());
            Some(Introduction {
                node: n.id,
                creator: n.creator,
                introducer: id(1)?,
                introduced: id(2)?,
                claim: text(3),
                self_given: text(8),
                note: field(4).and_then(Value::as_text).map(str::to_owned),
                invitation: invitation.and_then(Value::as_record).cloned(),
                group: field(6)
                    .and_then(Value::as_bytes)
                    .and_then(|b| b.try_into().ok()),
                declined: by(7, false).and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect()
}

/// Puts the invitation in an introduction, with the name to suggest.
pub fn answer_introduction(node: NodeId, invitation: Record, name: Option<&str>) -> Vec<SpaceOp> {
    let mut ops = vec![SpaceOp::set(node, 5, Some(Value::Record(invitation)))];
    if let Some(n) = name {
        ops.push(SpaceOp::set(node, 3, Some(Value::from(n))));
    }
    ops
}

/// Says no to an introduction.
pub fn decline_introduction(node: NodeId) -> SpaceOp {
    SpaceOp::set(node, 7, Some(Value::from(true)))
}

/// One of a member's hosts, and how anyone else uses it
/// (`profiles.md#reach`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    /// Where the host listens.
    pub endpoints: Vec<Endpoint>,
    /// The host's X25519 static key.
    pub host: [u8; 32],
    /// A delivery token for this space.
    pub token: [u8; 16],
    /// The host entry's other fields, which this version does not know:
    /// kept as they came and written again with the entry
    /// (`profiles.md#reach`, `encoding.md#unknown-fields`).
    pub extra: Record,
}

fn reach_list(reach: &[Reach]) -> Value {
    Value::list(reach.iter().map(|r| {
        let endpoints = r.endpoints.iter().map(|e| Value::Record(e.to_record()));
        let mut entry = r.extra.without(&[1, 2, 3]);
        entry.insert(1, Value::list(endpoints));
        entry.insert(2, r.host);
        entry.insert(3, r.token);
        Value::Record(entry)
    }))
}

fn read_reach(r: &Record) -> Option<Reach> {
    let endpoints = r.record_list(1).ok()?;
    Some(Reach {
        // each as it came: one this version cannot use is skipped by
        // whoever looks for an address, and written again as it is
        endpoints: endpoints.into_iter().map(Endpoint::from_record).collect(),
        host: r.get(2)?.as_bytes()?.try_into().ok()?,
        token: r.get(3)?.as_bytes()?.try_into().ok()?,
        extra: r.without(&[1, 2, 3]),
    })
}

/// Sets where `author` is reached about this space: field 1 of their reach
/// node, which is theirs from the start and is never created
/// (`state.md#nodes`). An empty list says there is nowhere, or that the
/// others are not to have it.
pub fn set_reach(author: &IdentityId, reach: &[Reach]) -> SpaceOp {
    SpaceOp::set(reach_node_id(author), 1, Some(reach_list(reach)))
}

/// The reach node's field for the presence secret (`profiles.md#reach`,
/// `hosts.md#local-discovery`, D74): set only in a relationship, and only
/// where the other is a trusted contact.
pub const PRESENCE: u64 = 2;

/// Sets, or with `None` clears, the presence secret `author` gives the
/// other in a relationship: field 2 of their reach node. Field 1, and any
/// other field, stays as it is.
pub fn set_presence(author: &IdentityId, secret: Option<[u8; 32]>) -> SpaceOp {
    SpaceOp::set(reach_node_id(author), PRESENCE, secret.map(Value::from))
}

/// Every presence secret `who` gives in their reach node here: each value
/// field 2 holds now, where two of their devices set it at the same
/// moment more than one. A value that is not 32 bytes is no secret.
pub fn presence_of(state: &State, who: &IdentityId) -> Vec<[u8; 32]> {
    let values = state.reach_values(who, PRESENCE).iter();
    let secrets = values.filter_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok());
    let mut all: Vec<[u8; 32]> = secrets.collect();
    all.sort();
    all.dedup();
    all
}

/// The reach node's field `locked out` (`profiles.md#reach`,
/// `spaces.md#a-member-who-cannot-open-an-epoch`, D144): the id of the
/// newest epoch of this space whose entries the member holds and cannot
/// open. Every role may write it, as any field of their own reach node.
pub const LOCKED_OUT: u64 = 3;

/// Sets, or with `None` clears, the epoch `author` says they are locked
/// out of: field 3 of their reach node. The other fields stay as they are.
pub fn set_locked_out(author: &IdentityId, epoch: Option<crate::EpochId>) -> SpaceOp {
    SpaceOp::set(reach_node_id(author), LOCKED_OUT, epoch.map(Value::from))
}

/// Every epoch `who` says in their reach node here that they are locked
/// out of, each with the entry that said it: more than one where two of
/// their devices set it at the same moment. A value that is not 16 bytes
/// names no epoch, and is passed over.
pub fn locked_out_of(state: &State, who: &IdentityId) -> Vec<(crate::EpochId, EntryId)> {
    let values = state.reach_values(who, LOCKED_OUT).iter();
    let named =
        values.filter_map(|v| Some((v.value.as_ref()?.as_bytes()?.try_into().ok()?, v.entry)));
    let mut all: Vec<(crate::EpochId, EntryId)> = named.collect();
    all.sort();
    all.dedup();
    all
}

/// Whether `who`'s reach node here holds anything in field 3, an epoch or
/// a value that names none: what a device of theirs clears once it can
/// read again.
pub fn says_locked_out(state: &State, who: &IdentityId) -> bool {
    let values = state.reach_values(who, LOCKED_OUT).iter();
    values.into_iter().any(|v| v.value.is_some())
}

/// The first 7 bytes of `name`, read as an unsigned big-endian integer:
/// how the key of `no record` was made when it was an extension's field.
fn seven_bytes(name: &str) -> u64 {
    let mut b = [0u8; 8];
    for (i, c) in name.as_bytes().iter().take(7).enumerate() {
        b[i + 1] = *c;
    }
    u64::from_be_bytes(b)
}

/// The reach node's field `no record` (`profiles.md#reach`,
/// `hosts.md#telling-others-where-to-reach-you`, D75): `{1: account entry
/// id}`, the entry of the person's account that records the no the list
/// written beside it rests on ("no hosts here", or "not this host here").
/// Only the person's own devices make anything of it: a host names itself
/// to that list only once its account holds that entry, whatever order the
/// two spaces arrive in. A field of the base since D104, under the key it
/// had as an extension's: the bytes of `no reco`.
pub const NO_RECORD: u64 = 31_084_432_587_055_983;

/// [`NO_RECORD`].
pub fn no_record_key() -> u64 {
    NO_RECORD
}

/// The key this implementation wrote the same field under before 0.1.18,
/// from the name `no-record`: still read, never written.
pub fn old_no_record_key() -> u64 {
    seven_bytes("no-record")
}

#[cfg(test)]
#[test]
fn no_record_keeps_its_key() {
    assert_eq!(seven_bytes("no record"), NO_RECORD);
}

/// `set` of the `no record` field: the list beside it rests on `entry`
/// of the person's account.
pub fn set_rests_on(author: &IdentityId, entry: &EntryId) -> SpaceOp {
    let v = Value::Record(Record::new().with(1, *entry));
    SpaceOp::set(reach_node_id(author), no_record_key(), Some(v))
}

/// The account entries `who`'s lists here rest on, by every value of the
/// `no record` field, under either name.
pub fn rests_on(state: &State, who: &IdentityId) -> Vec<EntryId> {
    let values = [old_no_record_key(), no_record_key()]
        .into_iter()
        .flat_map(|k| state.reach_values(who, k).iter());
    let ids = values.filter_map(|v| v.value.as_ref()?.as_record()?.get(1)?.as_bytes());
    ids.filter_map(|b| b.try_into().ok()).collect()
}

/// What the entry holds by which `who` leaves a space: `leave`, and a
/// `set` of their reach node to an empty list, so that the space stops
/// naming their hosts to whoever is in it or comes to it later
/// (`spaces.md#members-and-roles`). A reader may write both.
pub fn leave_ops(who: &IdentityId) -> Vec<SpaceOp> {
    vec![SpaceOp::leave(), set_reach(who, &[])]
}

/// Whether `who` has said where they are reached, if only that it is
/// nowhere.
pub fn reach_is_set(state: &State, who: &IdentityId) -> bool {
    !state.reach_values(who, 1).is_empty()
}

/// The hosts `who` gives in their reach node, those their person prefers
/// first (`profiles.md#reach`). Where two of their devices set it at the
/// same moment it holds both lists:
///
/// - if either is empty, cleared or not a list, it is empty. An empty
///   list is how a person says no, and a no stands against whatever was
///   set beside it (`hosts.md#telling-others-where-to-reach-you`);
/// - otherwise both count, the one set later in log order first. A host
///   named in both, with one token or two, is one host: it is given once,
///   where it first stands, with the token it has there. Every token it
///   was given for the space serves until revoked ([`reach_ever`]), so
///   whichever is read is good.
///
/// Nobody writes only to make two lists one. This is the one reading of a
/// reach node: whoever looks up a host of someone's goes through it, as
/// does whatever shows the list, and a device that writes its own entry
/// writes the others as this gives them.
pub fn reach_of(space: &crate::Space, who: &IdentityId) -> Vec<Reach> {
    let dag = space.dag();
    let mut lists: Vec<_> = Vec::new();
    for v in space.state().reach_values(who, 1) {
        let list = v
            .value
            .as_ref()
            .and_then(Value::as_list)
            .unwrap_or_default();
        if list.is_empty() {
            return Vec::new();
        }
        lists.push((dag.position(&v.entry), v.op, list));
    }
    lists.sort_by_key(|(at, op, _)| std::cmp::Reverse((*at, *op)));
    let mut all: Vec<Reach> = Vec::new();
    // Told from those taken already by looking it up: comparing with each
    // of them is the square of a list its member, a reader as well, may
    // make as long as an entry holds.
    let mut seen: std::collections::HashSet<[u8; 32]> = Default::default();
    for (_, _, list) in lists {
        for r in list.iter().filter_map(|v| read_reach(v.as_record()?)) {
            if seen.insert(r.host) {
                all.push(r);
            }
        }
    }
    all
}

/// The entries with which `who` began naming hosts in a space, as their
/// list stands: each `set` of a list that names a host where the list
/// before it was empty or had never been set, and from which what the
/// list holds now descends through lists that all named one. None if the
/// list names no host now.
///
/// Setting the list again to keep it current, as for an address that
/// changed, begins nothing: whoever came to the space while its hosts
/// were named is whoever no such entry has in its past, however often the
/// list was set since (`hosts.md#telling-others-where-to-reach-you`).
pub fn naming_began(space: &crate::Space, who: &IdentityId) -> Vec<EntryId> {
    if reach_of(space, who).is_empty() {
        return Vec::new();
    }
    let (dag, state) = (space.dag(), space.state());
    let node = reach_node_id(who);
    // every list they set that counts, latest in log order first, and
    // whether it was empty
    let mut sets: Vec<(usize, EntryId, bool)> = Vec::new();
    for (id, e) in dag.iter().filter(|(_, e)| e.author() == *who) {
        let mut lists = e.ops().iter().filter_map(|op| match op.body() {
            crate::SpaceOpBody::Set {
                node: n,
                key: 1,
                value,
                ..
            } if *n == node => Some(value.as_ref().and_then(Value::as_list).unwrap_or_default()),
            _ => None,
        });
        let Some(list) = lists.next_back() else {
            continue;
        };
        if let Some(at) = dag.position(id).filter(|_| state.is_accepted(id)) {
            sets.push((at, *id, list.is_empty()));
        }
    }
    sets.sort_by_key(|(at, ..)| std::cmp::Reverse(*at));
    let mut began = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut todo: Vec<EntryId> = state.reach_values(who, 1).iter().map(|v| v.entry).collect();
    while let Some(e) = todo.pop() {
        if !seen.insert(e) {
            continue;
        }
        // the lists this one replaced: those before it that no other
        // before it came after
        let mut before: Vec<&(usize, EntryId, bool)> = Vec::new();
        for s in sets.iter().filter(|(_, p, _)| dag.is_ancestor(p, &e)) {
            if !before.iter().any(|(_, q, _)| dag.is_ancestor(&s.1, q)) {
                before.push(s);
            }
        }
        if before.is_empty() || before.iter().any(|(_, _, empty)| *empty) {
            began.push(e);
        } else {
            todo.extend(before.iter().map(|(_, p, _)| *p));
        }
    }
    began
}

/// Every host and token `who` ever gave in their reach node in a space:
/// from each value they wrote there, whatever the node says now. A token
/// serves until it is revoked, named in the current list or not
/// (`profiles.md#reach`): this is where a host finds the space of a token
/// something was left under, and the tokens to end when the list is
/// emptied or a contact refused.
pub fn reach_ever(space: &crate::Space, who: &IdentityId) -> Vec<Reach> {
    space.reach_written_by(who).to_vec()
}

/// The reach lists one entry writes in its author's reach node: what the
/// space keeps for [`reach_ever`] as entries arrive.
pub fn reach_written(e: &crate::SpaceEntry) -> Vec<Reach> {
    let node = reach_node_id(&e.author());
    let mut all: Vec<Reach> = Vec::new();
    for op in e.ops() {
        let crate::SpaceOpBody::Set {
            node: n,
            key: 1,
            value: Some(v),
            ..
        } = op.body()
        else {
            continue;
        };
        if *n != node {
            continue;
        }
        let list = v.as_list().unwrap_or_default();
        all.extend(list.iter().filter_map(|v| read_reach(v.as_record()?)));
    }
    all
}

/// What a relationship's genesis entry holds besides `start`: both
/// identities as writers, and the one conversation. It names no owner, so
/// neither can add anyone and neither can end it alone
/// (`spaces.md#members-and-roles`).
pub fn genesis_ops(author: IdentityId, other: IdentityId) -> Vec<SpaceOp> {
    vec![
        SpaceOp::add_member(author, WRITER),
        SpaceOp::add_member(other, WRITER),
        SpaceOp::create(
            NodeKind::Uint(CONVERSATION),
            ROOT,
            "conversation",
            Record::new(),
        ),
    ]
}

/// `create` of a message.
pub fn create_message(conversation: NodeId, text: &str) -> SpaceOp {
    create_reply(conversation, text, None)
}

/// `create` of a message in reply to another. A message is its author's
/// alone: nobody else can change or delete it.
pub fn create_reply(conversation: NodeId, text: &str, to: Option<NodeId>) -> SpaceOp {
    create_with(conversation, text, to, &[])
}

/// `create` of a message with files attached, in reply to another if given.
pub fn create_with(
    conversation: NodeId,
    text: &str,
    to: Option<NodeId>,
    attachments: &[Attachment],
) -> SpaceOp {
    let attached = (!attachments.is_empty()).then(|| {
        Value::list(attachments.iter().map(|a| {
            Value::Record(
                Record::new()
                    .with(1, a.name.as_str())
                    .with(2, Value::Record(a.blob.clone()))
                    .with(3, a.media_type.as_str()),
            )
        }))
    });
    SpaceOp::create(
        NodeKind::Uint(MESSAGE),
        conversation,
        "message",
        Record::new()
            .with(1, text)
            .with_opt(2, attached)
            .with_opt(3, to)
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// Message field: an invitation record, as a move sends it
/// (`profiles.md#relationship`, D218).
pub const MESSAGE_INVITATION: u64 = 4;

/// `create` of a message that carries an invitation in its `invitation`
/// field, never as text: how a move sends one
/// (`contact.md#moving-a-relationship`, D218).
pub fn create_invitation_message(conversation: NodeId, invitation: Record) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(MESSAGE),
        conversation,
        "message",
        Record::new()
            .with(MESSAGE_INVITATION, Value::Record(invitation))
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// The invitations messages of the conversation carry in their
/// `invitation` field, each with the message's author, in the order the
/// messages are kept (`profiles.md#relationship`, D218).
pub fn invitations_sent(space: &Space) -> Vec<(IdentityId, Record)> {
    let Some(conversation) = conversation(space) else {
        return Vec::new();
    };
    let state = space.state();
    state
        .children(&conversation)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(MESSAGE) && !n.gone())
        .filter_map(|n| {
            let v = n.values(MESSAGE_INVITATION).iter().rev();
            let r = v.into_iter().find_map(|v| v.value.as_ref())?.as_record()?;
            Some((n.creator, r.clone()))
        })
        .collect()
}

/// The files a message carries, put in the shared folder as well
/// (`profiles.md#shared-folder`): one `create` each, under the root, for the
/// same entry as the message.
pub fn shared_files(attachments: &[Attachment], mtime_ms: Option<u64>) -> Vec<SpaceOp> {
    attachments
        .iter()
        .filter_map(|a| {
            let blob = crate::files::BlobRef::from_record(&a.blob)?;
            Some(crate::files::Kinds::SHARED.create_file(
                ROOT,
                &a.name,
                &crate::files::Content::Blob(blob),
                0o644,
                mtime_ms,
            ))
        })
        .collect()
}

/// A file attached to a message.
#[derive(Clone, Debug, PartialEq)]
pub struct Attachment {
    /// What the sender called it.
    pub name: String,
    /// Its blob reference (`blobs.md#references`).
    pub blob: Record,
    /// What kind of file it is, such as `image/jpeg`.
    pub media_type: String,
}

fn read_attachments(v: Option<&Value>) -> Vec<Attachment> {
    let list = v.and_then(Value::as_list).unwrap_or_default();
    list.iter()
        .filter_map(|a| {
            let r = a.as_record()?;
            Some(Attachment {
                name: r.get(1)?.as_text()?.to_owned(),
                blob: r.get(2)?.as_record()?.clone(),
                media_type: r.get(3).and_then(Value::as_text).unwrap_or("").to_owned(),
            })
        })
        .collect()
}

/// The copies in the space's folder of the files that the message `message`
/// carries, which its writer's software made with it ([`shared_files`]):
/// the files made in the same entry whose content is one of its
/// attachments; where a successor carried them, and the entry is not here,
/// those the same person made at the same moment. They are nodes of the
/// space like any file, nobody's own, so whoever takes the message down
/// deletes them beside it.
pub fn folder_copies<'a>(space: &'a Space, message: &NodeId) -> Vec<&'a Node> {
    let state = space.state();
    let Some(m) = state.node(message) else {
        return Vec::new();
    };
    let carried = read_attachments(m.values(2).iter().rev().find_map(|v| v.value.as_ref()));
    let blob = |r: &Record| crate::files::BlobRef::from_record(r).map(|b| b.id);
    let carried: Vec<[u8; 32]> = carried.iter().filter_map(|a| blob(&a.blob)).collect();
    if carried.is_empty() {
        return Vec::new();
    }
    let with_it = |n: &Node| match state.is_carried(&m.id) {
        false => n.created_in == m.created_in,
        true => {
            let moment = n.created.is_some() && n.created == m.created;
            moment && n.creator == m.creator && state.is_carried(&n.id)
        }
    };
    let kinds = crate::files::Kinds::SHARED;
    let mut found: Vec<&Node> = state
        .nodes()
        .filter(|n| kinds.file_kind(n.kind) == crate::files::FileKind::File && with_it(n))
        .filter(|n| !n.author_owned())
        .filter(
            |n| match n.field(1).and_then(crate::files::Content::from_value) {
                Some(crate::files::Content::Blob(b)) => carried.contains(&b.id),
                _ => false,
            },
        )
        .collect();
    found.sort_by_key(|n| n.id);
    found
}

/// Changes what a message says. Its history keeps what it said before.
pub fn edit_message(message: NodeId, text: &str) -> SpaceOp {
    SpaceOp::set(message, 1, Some(Value::from(text)))
}

/// `create` of a reaction, such as an emoji, to a message.
pub fn create_reaction(message: NodeId, text: &str) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(REACTION),
        message,
        "reaction",
        Record::new().with(1, text).with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// Changes a reaction.
pub fn set_reaction(reaction: NodeId, text: &str) -> SpaceOp {
    SpaceOp::set(reaction, 1, Some(Value::from(text)))
}

/// `create` of a member's read marker, at the message `last`.
pub fn create_read_marker(conversation: NodeId, last: NodeId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(READ_MARKER),
        conversation,
        "read",
        Record::new().with(1, last).with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// `create` of a member's read marker naming no message: in a
/// relationship that moved, before the new space holds any, it says that
/// all of the old space shown is read (`profiles.md#relationship`, D224).
pub fn create_read_marker_none(conversation: NodeId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(READ_MARKER),
        conversation,
        "read",
        Record::new().with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// Whether `who` has a read marker in the space's conversation, naming a
/// message or none: in a relationship that moved, one in a later space
/// covers every message shown of the earlier ones (D224).
pub fn has_read_marker(space: &Space, who: &IdentityId) -> bool {
    read_marker(space, who).is_some()
}

/// Moves a read marker to the message `last`.
pub fn set_read_marker(marker: NodeId, last: NodeId) -> SpaceOp {
    SpaceOp::set(marker, 1, Some(last.into()))
}

fn is_marker_of<'a>(who: &'a IdentityId) -> impl Fn(&&Node) -> bool + 'a {
    move |n| n.kind == NodeKind::Uint(READ_MARKER) && !n.gone() && n.creator == *who
}

/// A read marker of `who`'s, to move rather than make another. Their devices
/// may each have made one while apart.
pub fn read_marker(space: &Space, who: &IdentityId) -> Option<NodeId> {
    let conversation = conversation(space)?;
    let state = space.state();
    let markers = state.children(&conversation).into_iter();
    let mut found: Vec<NodeId> = markers.filter(is_marker_of(who)).map(|n| n.id).collect();
    found.sort();
    found.first().copied()
}

/// Which of `messages` `who` has read. A marker says it had read all that the
/// entry writing it had seen, so what arrives beside it, or is deleted after it,
/// changes nothing, and two devices moving one marker apart add up.
pub fn read_by(space: &Space, who: &IdentityId, messages: &[Message]) -> Vec<bool> {
    let dag = space.dag();
    let state = space.state();
    let mut seen: HashSet<EntryId> = HashSet::new();
    // A marker a successor carried, set where its past is not here: it
    // read every carried message up to the one it stands at, in the order
    // the initial state ranks them.
    let mut carried_upto: Option<u64> = None;
    if let Some(conversation) = conversation(space) {
        let markers = state.children(&conversation).into_iter();
        for marker in markers.filter(is_marker_of(who)) {
            let mut going: Vec<EntryId> = Vec::new();
            for v in marker.values(1) {
                if dag.contains(&v.entry) {
                    going.push(v.entry);
                    continue;
                }
                let at = v.value.as_ref().and_then(Value::as_bytes);
                let at = at.and_then(|b| NodeId::try_from(b).ok());
                if let Some(rank) = at.and_then(|n| state.carried_rank(&n)) {
                    carried_upto = carried_upto.max(Some(rank));
                }
            }
            while let Some(entry) = going.pop() {
                if seen.insert(entry) {
                    going.extend_from_slice(dag.parents(&entry));
                }
            }
        }
    }
    // Everything here descends from the genesis, which carried them all.
    let genesis_seen = seen.contains(&space.id());
    messages
        .iter()
        .map(|m| match state.carried_rank(&m.id) {
            Some(rank) => genesis_seen || carried_upto.is_some_and(|r| rank <= r),
            None => seen.contains(&m.entry),
        })
        .collect()
}

/// A message.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    /// Its node.
    pub id: NodeId,
    /// The entry that wrote it.
    pub entry: EntryId,
    /// Who wrote it.
    pub author: IdentityId,
    /// Its text.
    pub text: String,
    /// The author's clock, for display only.
    pub time: Option<u64>,
    /// The message it answers.
    pub reply_to: Option<NodeId>,
    /// It was changed after it was written.
    pub edited: bool,
    /// What each member reacted with.
    pub reactions: Vec<Reaction>,
    /// Files that came with it.
    pub attachments: Vec<Attachment>,
    /// The space's owner has taken it down
    /// (`state.md#what-the-owner-takes-down`, D335): shown as that, where
    /// it stood, with nothing of what it held.
    pub taken_down: bool,
}

impl Message {
    /// The same message with nothing of its content, as one taken down is
    /// given.
    fn emptied(self) -> Message {
        Message {
            text: String::new(),
            reply_to: None,
            edited: false,
            reactions: Vec::new(),
            attachments: Vec::new(),
            taken_down: true,
            ..self
        }
    }
}

/// A member's reaction to a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reaction {
    /// Its node.
    pub id: NodeId,
    /// Who reacted.
    pub author: IdentityId,
    /// With what.
    pub text: String,
}

/// The current text of a node's field 1, the last by entry when in conflict.
fn text_of(n: &Node) -> Option<String> {
    let text = n.values(1).iter().rev().find_map(|v| v.value.as_ref())?;
    Some(text.as_text()?.to_owned())
}

/// The conversation of a relationship space, where it is not deleted:
/// what messages are written under and read from.
pub fn conversation(space: &Space) -> Option<NodeId> {
    let c = the_conversation(space)?;
    let n = space.state().node(&c)?;
    (!n.deleted).then_some(c)
}

/// The conversation node, deleted or not (`profiles.md#relationship`,
/// "Which node is the conversation"): the one the genesis created, of the
/// nodes of kind 1 the one created first, the lowest in rank, wherever it
/// has been moved. A successor carries it with its rank, so there it is
/// the lowest-ranked of kind 1, and carried; one made in the successor is
/// never it. Another a writer made is not it, and nothing is read from it.
pub fn the_conversation(space: &Space) -> Option<NodeId> {
    let state = space.state();
    let n = state.of_kind(&NodeKind::Uint(CONVERSATION)).next()?;
    let it = match space.succeeds() {
        None => n.created_in == space.id(),
        Some(_) => state.is_carried(&n.id),
    };
    it.then_some(n.id)
}

/// The messages of a relationship space, in the order they became valid on
/// this device, and what became valid together in log order
/// (`profiles.md#relationship`, D53). Two devices may give messages
/// written at the same moment in different orders. One the space's owner
/// has taken down is among them, emptied, whether or not its writer has
/// deleted it too: everyone is shown where it stood that it was.
pub fn messages(space: &Space) -> Vec<Message> {
    let Some(conversation) = conversation(space) else {
        return Vec::new();
    };
    let state = space.state();
    let mut found: Vec<(Place, Message)> = state
        .children(&conversation)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(MESSAGE) && (!n.deleted || n.taken_down))
        .filter_map(|n| {
            let at = place_of(space, n)?;
            let reply_to = n.values(3).iter().rev().find_map(|v| v.value.as_ref());
            let reply_to = reply_to.and_then(Value::as_bytes);
            let reactions = state.children(&n.id).into_iter();
            let reactions = reactions
                .filter(|r| r.kind == NodeKind::Uint(REACTION) && !r.gone())
                .filter_map(|r| {
                    Some(Reaction {
                        id: r.id,
                        author: r.creator,
                        text: text_of(r)?,
                    })
                })
                .collect();
            let message = Message {
                id: n.id,
                entry: n.created_in,
                author: n.creator,
                text: match text_of(n) {
                    None if n.taken_down => String::new(),
                    text => text?,
                },
                time: n.created,
                reply_to: reply_to.and_then(|b| NodeId::try_from(b).ok()),
                edited: n.values(1).iter().any(|v| v.entry != n.created_in),
                reactions,
                attachments: read_attachments(
                    n.values(2).iter().rev().find_map(|v| v.value.as_ref()),
                ),
                taken_down: false,
            };
            let message = match n.taken_down {
                true => message.emptied(),
                false => message,
            };
            Some((at, message))
        })
        .collect();
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    found.into_iter().map(|(_, m)| m).collect()
}

/// The messages that entries set aside wrote (`spaces.md#authors`): entries
/// by a key since removed that no witness or `keep` vouches for, so not
/// applied. Software shows them marked, never hidden
/// ([D212](spaces.md#after-a-loss-the-person-reviews-each-space)). In log
/// order, each as it was written: no edit or reaction of a set-aside
/// message counts either. One the owner took down before it was set aside
/// stays emptied: whoever wrote it does not bring it back by removing the
/// device they wrote it on.
pub fn set_aside_messages(space: &Space) -> Vec<Message> {
    let Some(conversation) = conversation(space) else {
        return Vec::new();
    };
    let aside = &space.validity().unwitnessed;
    if aside.is_empty() {
        return Vec::new();
    }
    let dag = space.dag();
    // the owner's last word on each node, as state would have it
    let owner = space.owner();
    let mut downs: HashMap<NodeId, bool> = HashMap::new();
    for x in dag.log_order() {
        let e = dag.get(x).filter(|_| space.validity().is_valid(x));
        for op in e
            .filter(|e| Some(e.author()) == owner)
            .iter()
            .flat_map(|e| e.ops())
        {
            match op.body() {
                SpaceOpBody::Delete {
                    node,
                    beside: false,
                } => downs.insert(*node, true),
                SpaceOpBody::Restore { node } => downs.insert(*node, false),
                _ => None,
            };
        }
    }
    let mut out = Vec::new();
    for x in dag.log_order() {
        if !aside.contains(x) {
            continue;
        }
        let Some(e) = dag.get(x) else { continue };
        for (i, o) in e.ops().iter().enumerate() {
            let crate::entry::SpaceOpBody::Create {
                kind,
                parent,
                fields,
                ..
            } = o.body()
            else {
                continue;
            };
            if *kind != NodeKind::Uint(MESSAGE) || *parent != conversation {
                continue;
            }
            let Some(text) = fields.get(1).and_then(Value::as_text) else {
                continue;
            };
            let reply_to = fields.get(3).and_then(Value::as_bytes);
            let id = crate::entry::derived_id(x, i);
            let message = Message {
                id,
                entry: *x,
                author: e.author(),
                text: text.to_owned(),
                time: e.time(),
                reply_to: reply_to.and_then(|b| NodeId::try_from(b).ok()),
                edited: false,
                reactions: Vec::new(),
                attachments: read_attachments(fields.get(2)),
                taken_down: false,
            };
            let down = Some(e.author()) != owner && downs.get(&id) == Some(&true);
            out.push(match down {
                true => message.emptied(),
                false => message,
            });
        }
    }
    out
}

/// Where a message comes in the order [`messages`] gives them, for a page
/// of them that ends before one: a message taken back since still has its
/// place.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place((u8, usize), String, NodeId);

fn place_of(space: &Space, n: &Node) -> Option<Place> {
    // A message a successor carried comes first, where the initial state
    // ranks it, with the time it was written (`state.md#canonical-state`).
    // Within an entry, as the tree sorts children.
    // Then in the order they became valid on this device (D53); a
    // message with no place there, as in a space with no conversation of
    // its own, last in log order.
    let at = match space.state().carried_rank(&n.id) {
        Some(rank) => (0, rank as usize),
        None => match space.shown_at(&n.created_in) {
            Some(at) => (1, at as usize),
            None => (2, space.dag().position(&n.created_in)?),
        },
    };
    Some(Place(at, n.name.clone(), n.id))
}

/// The place of the message `id`, or of the one posted again that had
/// that id, whether or not it has been taken back since.
pub fn message_place(space: &Space, id: &NodeId) -> Option<Place> {
    let state = space.state();
    let n = state.node(&state.now_called(id)?)?;
    place_of(space, n)
}

/// How many of `messages`, as [`messages`] gave them, come before `place`.
pub fn before_place(space: &Space, messages: &[Message], place: &Place) -> usize {
    messages.partition_point(|m| message_place(space, &m.id).is_some_and(|p| p < *place))
}

// ---- Recovery (`identity.md#how-guardians-act`) ---------------------------
//
// A relationship between a recovery helper and a guardian carries the
// recovery: what the guardian's device proposes, and identity entries each
// side carries to the other
// (`profiles.md#guardians-and-recovery-normative`). The kinds are the
// specification's, 12 to 17 (D119).

/// Recovery proposal kind (16): what a guardian's persona proposes for a
/// `recover` (`profiles.md#guardians-and-recovery-normative`).
pub const RECOVERY_PROPOSAL: u64 = 16;
/// Carried entry kind (17): one identity entry, carried for a recovery.
pub const CARRIED: u64 = 17;
/// Held copy kind (14): a set its author gives the other member to hold
/// for them, sealed, as a person gives their guardians a copy of their
/// account and a guardian's persona gives a recovery helper what it holds.
pub const HELD_COPY: u64 = 14;
/// Guardian persona kind (12, `profiles.md#relationship`, D79): the
/// persona its author guards the other member through, and that persona's
/// log.
pub const GUARDIAN_PERSONA: u64 = 12;

/// A guardian's proposal, as a relationship space holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Its node.
    pub node: NodeId,
    /// Who wrote it.
    pub author: IdentityId,
    /// The identity being recovered.
    pub identity: IdentityId,
    /// The parents of the `recover`.
    pub parents: Vec<EntryId>,
    /// The policy it acts under.
    pub policy: EntryId,
}

/// `create` of a recovery proposal, its author's alone. A `recover` keeps
/// no old key, so it proposes no hosts.
pub fn create_proposal(identity: &IdentityId, parents: &[EntryId], policy: &EntryId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(RECOVERY_PROPOSAL),
        ROOT,
        "recovery",
        Record::new()
            .with(1, *identity)
            .with(2, Value::list(parents.iter().map(|p| Value::from(*p))))
            .with(3, *policy)
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// A field of a node as its creator wrote it when creating it.
fn as_created(n: &Node, key: u64) -> Option<&Value> {
    n.values(key)
        .iter()
        .find(|v| v.entry == n.created_in)
        .and_then(|v| v.value.as_ref())
}

/// The recovery proposals in a relationship space, as their authors wrote
/// them, in the order they were made.
pub fn proposals(space: &Space) -> Vec<Proposal> {
    let dag = space.dag();
    let mut found: Vec<(Option<usize>, Proposal)> = space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(RECOVERY_PROPOSAL) && !n.deleted)
        .filter_map(|n| {
            let id = |k| -> Option<[u8; 32]> { as_created(n, k)?.as_bytes()?.try_into().ok() };
            let list = |k| {
                as_created(n, k)
                    .and_then(Value::as_list)
                    .unwrap_or_default()
            };
            let p = Proposal {
                node: n.id,
                author: n.creator,
                identity: id(1)?,
                parents: list(2)
                    .iter()
                    .filter_map(|v| v.as_bytes()?.try_into().ok())
                    .collect(),
                policy: id(3)?,
            };
            Some((dag.position(&n.created_in), p))
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, p)| p).collect()
}

/// `create` of a carried identity entry, its author's alone.
pub fn create_carried(identity: &IdentityId, entry: &[u8]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(CARRIED),
        ROOT,
        "carried",
        Record::new()
            .with(1, *identity)
            .with(2, entry.to_vec())
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// An identity entry carried for a recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carried {
    /// Who carried it.
    pub author: IdentityId,
    /// The identity recovered.
    pub identity: IdentityId,
    /// The entry, encoded.
    pub entry: Vec<u8>,
}

/// The identity entries carried in a relationship space, in the order
/// they were carried.
pub fn carried(space: &Space) -> Vec<Carried> {
    let dag = space.dag();
    let mut found: Vec<(Option<usize>, Carried)> = space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(CARRIED) && !n.deleted)
        .filter_map(|n| {
            let c = Carried {
                author: n.creator,
                identity: as_created(n, 1)?.as_bytes()?.try_into().ok()?,
                entry: as_created(n, 2)?.as_bytes()?.to_vec(),
            };
            Some((dag.position(&n.created_in), c))
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, c)| c).collect()
}

/// `create` of a guardian persona node, its author's alone: the persona
/// they guard the other member through, and its log from genesis.
pub fn create_guardian_persona(persona: &IdentityId, log: &[Vec<u8>]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(GUARDIAN_PERSONA),
        ROOT,
        "guardian persona",
        Record::new()
            .with(1, *persona)
            .with(2, Value::list(log.iter().map(|b| Value::from(b.clone()))))
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// A guardian persona node, as its author wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardianPersona {
    /// Who wrote it: the guardian.
    pub author: IdentityId,
    /// The persona.
    pub persona: IdentityId,
    /// Its log, from genesis, as of writing.
    pub log: Vec<Vec<u8>>,
}

/// The guardian persona nodes in a relationship space, the latest first.
pub fn guardian_personas(space: &Space) -> Vec<GuardianPersona> {
    let dag = space.dag();
    let mut found: Vec<(Option<usize>, GuardianPersona)> = space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(GUARDIAN_PERSONA) && !n.deleted)
        .filter_map(|n| {
            let p = GuardianPersona {
                author: n.creator,
                persona: as_created(n, 1)?.as_bytes()?.try_into().ok()?,
                log: as_created(n, 2)?
                    .as_list()?
                    .iter()
                    .filter_map(|v| v.as_bytes().map(<[u8]>::to_vec))
                    .collect(),
            };
            Some((dag.position(&n.created_in), p))
        })
        .collect();
    found.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    found.into_iter().map(|(_, p)| p).collect()
}

/// `create` of a held copy node: its author gives the other member the set
/// `label` to hold for them.
pub fn create_held(label: &[u8; 32]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HELD_COPY),
        ROOT,
        "held copy",
        Record::new().with(1, *label).with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// Who gives which set to hold.
pub type Held = (IdentityId, [u8; 32]);

/// The held copy nodes in a relationship space: who gives which set, in
/// the order they were made.
pub fn held(space: &Space) -> Vec<Held> {
    let dag = space.dag();
    let mut found: Vec<(Option<usize>, Held)> = space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HELD_COPY) && !n.deleted)
        .filter_map(|n| {
            let l: [u8; 32] = as_created(n, 1)?.as_bytes()?.try_into().ok()?;
            Some((dag.position(&n.created_in), (n.creator, l)))
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, h)| h).collect()
}

/// The node by which `author` gives the set `label` to hold, if any.
pub fn held_node(space: &Space, author: &IdentityId, label: &[u8; 32]) -> Option<NodeId> {
    space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HELD_COPY) && !n.deleted && n.creator == *author)
        .find(|n| as_created(n, 1).and_then(Value::as_bytes) == Some(label.as_slice()))
        .map(|n| n.id)
}

/// Guardian request kind (13): "would you guard me?".
pub const GUARDIAN_REQUEST: u64 = 13;

/// `create` of a guardian request: its author asks the other member to
/// guard them.
pub fn create_guardian_request() -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(GUARDIAN_REQUEST),
        ROOT,
        "guardian request",
        Record::new().with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// The guardian requests in a relationship space, by author, with the
/// position of the entry that made each, the latest last.
pub fn guardian_requests(space: &Space) -> Vec<(IdentityId, Option<usize>)> {
    let dag = space.dag();
    let mut found: Vec<(IdentityId, Option<usize>)> = space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(GUARDIAN_REQUEST) && !n.deleted)
        .map(|n| (n.creator, dag.position(&n.created_in)))
        .collect();
    found.sort_by_key(|(_, at)| *at);
    found
}

/// The position of the entry that made the latest guardian persona node
/// `author` wrote, if any.
pub fn guardian_persona_at(space: &Space, author: &IdentityId) -> Option<usize> {
    let dag = space.dag();
    space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| {
            n.kind == NodeKind::Uint(GUARDIAN_PERSONA) && !n.deleted && n.creator == *author
        })
        .filter_map(|n| dag.position(&n.created_in))
        .max()
}

/// `create` of a held copy node naming the set as the account of whom a
/// recovery is of (field 2): the one a new device must have back (D80).
pub fn create_held_account(label: &[u8; 32]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HELD_COPY),
        ROOT,
        "held copy",
        Record::new()
            .with(1, *label)
            .with(2, true)
            .with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// The set `author` names as the account, in held copy nodes.
pub fn held_account(space: &Space, author: &IdentityId) -> Option<[u8; 32]> {
    space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HELD_COPY) && !n.deleted && n.creator == *author)
        .find(|n| as_created(n, 2).and_then(Value::as_bool) == Some(true))
        .and_then(|n| as_created(n, 1)?.as_bytes()?.try_into().ok())
}

/// Held copy full kind (15): the author holds the set `1` for the other
/// member, and it reached their cap: it no longer updates.
pub const HELD_FULL: u64 = 15;

/// `create` of a held copy full node.
pub fn create_held_full(label: &[u8; 32]) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HELD_FULL),
        ROOT,
        "held copy full",
        Record::new().with(1, *label).with(AUTHOR_OWNED_FIELD, 1u64),
    )
}

/// Who says, in a relationship space, that a copy they hold is full.
pub fn held_full(space: &Space) -> Vec<(IdentityId, [u8; 32])> {
    space
        .state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HELD_FULL) && !n.deleted)
        .filter_map(|n| Some((n.creator, as_created(n, 1)?.as_bytes()?.try_into().ok()?)))
        .collect()
}

/// Host offer kind (`profiles.md#relationship`, D87): its author offers to
/// host the other member. Author-owned; the devices that serve are the
/// host serving nodes under it.
pub const HOST_OFFER: u64 = 18;
/// Host accepted kind: under an offer, by the member offered it.
pub const HOST_ACCEPT: u64 = 19;
/// Host ended kind: under an offer, by either member. Nothing undoes it.
pub const HOST_END: u64 = 20;
/// Host serving kind: under an offer, by its author, one for each device
/// that serves, with its grant in field 1.
pub const HOST_SERVING: u64 = 21;

/// A host offer's field: what it is for. Left out, reach.
pub const OFFER_FOR: u64 = 1;
/// [`OFFER_FOR`]: storage. Any other value is malformed.
pub const FOR_STORAGE: u64 = 1;

fn author_owned() -> Record {
    Record::new().with(AUTHOR_OWNED_FIELD, 1u64)
}

/// The ops of an offer to host the other member, served by the devices
/// whose signed grants are `grants`.
pub fn create_host_offer(grants: &[Vec<u8>]) -> Vec<SpaceOp> {
    offer_ops(author_owned(), grants)
}

/// The ops of an offer to store for the other member, an offer of its own
/// (`hosts.md#storing-for-a-contact`, D331): a yes to being hosted is not
/// a yes to this, nor the other way round.
pub fn create_storage_offer(grants: &[Vec<u8>]) -> Vec<SpaceOp> {
    offer_ops(author_owned().with(OFFER_FOR, FOR_STORAGE), grants)
}

fn offer_ops(fields: Record, grants: &[Vec<u8>]) -> Vec<SpaceOp> {
    let mut ops = vec![SpaceOp::create(
        NodeKind::Uint(HOST_OFFER),
        ROOT,
        "host offer",
        fields,
    )];
    for g in grants {
        let fields = author_owned().with(1, g.clone());
        ops.push(SpaceOp::create_under(
            NodeKind::Uint(HOST_SERVING),
            0,
            "host serving",
            fields,
        ));
    }
    ops
}

/// `create` of one more serving device under an offer.
pub fn create_host_serving(offer: NodeId, grant: &[u8]) -> SpaceOp {
    let fields = author_owned().with(1, grant.to_vec());
    SpaceOp::create(NodeKind::Uint(HOST_SERVING), offer, "host serving", fields)
}

/// `set` of a serving device's grant: new endpoints, or a new quota.
pub fn set_host_serving(node: NodeId, grant: &[u8]) -> SpaceOp {
    SpaceOp::set(node, 1, Some(Value::from(grant.to_vec())))
}

/// `create` of the yes to an offer.
pub fn create_host_accept(offer: NodeId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HOST_ACCEPT),
        offer,
        "host accepted",
        author_owned(),
    )
}

/// `create` of the end of an offer, or of a hosting.
pub fn create_host_end(offer: NodeId) -> SpaceOp {
    SpaceOp::create(
        NodeKind::Uint(HOST_END),
        offer,
        "host ended",
        author_owned(),
    )
}

/// An offer to host, as a relationship space holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hosting {
    /// The offer node.
    pub offer: NodeId,
    /// Who offers: the host.
    pub host: IdentityId,
    /// The devices that serve: each node, and the grant it holds now.
    pub serving: Vec<(NodeId, Vec<u8>)>,
    /// The other member said yes.
    pub accepted: bool,
    /// Either ended it.
    pub ended: bool,
    /// The offer's time, its author's clock, as a message's.
    pub offered_at: Option<u64>,
    /// Where the offer comes among the conversation's messages, in the
    /// order [`messages`] gives them.
    pub place: Option<Place>,
    /// The time of the yes that counts, the first in log order.
    pub accepted_at: Option<u64>,
    /// The time of the end, the first in log order.
    pub ended_at: Option<u64>,
    /// Who ended it, by that first end.
    pub ended_by: Option<IdentityId>,
}

/// The offers to host for reach in a relationship space, in the order they
/// were made. Only the offer's author's serving nodes count, and only the other
/// member's yes; an end counts from either.
pub fn hostings(space: &Space) -> Vec<Hosting> {
    offers_for(space, None)
}

/// The offers to store for the other member, read as [`hostings`] are
/// (`hosts.md#storing-for-a-contact`). An offer for anything else is
/// malformed, and neither gives it.
pub fn storings(space: &Space) -> Vec<Hosting> {
    offers_for(space, Some(FOR_STORAGE))
}

fn offers_for(space: &Space, what: Option<u64>) -> Vec<Hosting> {
    // every value it holds has to say so: a conflict is not a yes to either
    let is_for = |n: &Node| match n.values(OFFER_FOR) {
        [] => what.is_none(),
        vs => {
            let said = |v: &crate::state::FieldValue| v.value.as_ref().and_then(Value::as_uint);
            what.is_some() && vs.iter().all(|v| said(v) == what)
        }
    };
    let state = space.state();
    let dag = space.dag();
    let members = space.validity().identities();
    let mut found: Vec<(Option<usize>, Hosting)> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HOST_OFFER) && !n.deleted)
        .filter(|n| is_for(n))
        .map(|o| {
            let under = state.children(&o.id);
            let of = |k: u64| under.iter().filter(move |c| c.kind == NodeKind::Uint(k));
            let serving = of(HOST_SERVING)
                .filter(|c| !c.deleted && c.creator == o.creator)
                .filter_map(|c| {
                    let v = c.values(1).iter().rev().find_map(|v| v.value.as_ref())?;
                    Some((c.id, v.as_bytes()?.to_vec()))
                })
                .collect();
            // the first by log order, which every device computes the same way
            let first = |k: u64, yes: &dyn Fn(&Node) -> bool| {
                of(k)
                    .filter(|c| yes(c))
                    .min_by_key(|c| (dag.position(&c.created_in), c.id))
                    .copied()
            };
            let yes = first(HOST_ACCEPT, &|c: &Node| {
                c.creator != o.creator && members.contains(&c.creator)
            });
            let end = first(HOST_END, &|_: &Node| true);
            let hosting = Hosting {
                offer: o.id,
                host: o.creator,
                serving,
                accepted: yes.is_some(),
                ended: end.is_some(),
                offered_at: o.created,
                place: place_of(space, o),
                accepted_at: yes.and_then(|c| c.created),
                ended_at: end.and_then(|c| c.created),
                ended_by: end.map(|c| c.creator),
            };
            (dag.position(&o.created_in), hosting)
        })
        .collect();
    found.sort_by_key(|(at, _)| *at);
    found.into_iter().map(|(_, h)| h).collect()
}

/// The guardian and recovery kinds are the specification's, 12 to 17
/// (`profiles.md#guardians-and-recovery-normative`, D119), and each is
/// written with the fields its table gives, 15 among them.
#[cfg(test)]
#[test]
fn guardian_kinds_are_the_specifications() {
    let kind_and_fields = |op: SpaceOp| {
        let r = op.record();
        let kind = r.get(1).and_then(Value::as_uint).expect("a kind");
        let fields: Vec<u64> = r.record(4).expect("fields").keys().collect();
        (kind, fields)
    };
    let id = [1u8; 32];
    let written = [
        kind_and_fields(create_guardian_persona(&id, &[])),
        kind_and_fields(create_guardian_request()),
        kind_and_fields(create_held(&id)),
        kind_and_fields(create_held_full(&id)),
        kind_and_fields(create_proposal(&id, &[id], &id)),
        kind_and_fields(create_carried(&id, b"entry")),
    ];
    assert_eq!(
        written,
        [
            (12, vec![1, 2, 15]),
            (13, vec![15]),
            (14, vec![1, 15]),
            (15, vec![1, 15]),
            (16, vec![1, 2, 3, 15]),
            (17, vec![1, 2, 15]),
        ]
    );
    assert_eq!(
        kind_and_fields(create_held_account(&id)),
        (14, vec![1, 2, 15])
    );
}
