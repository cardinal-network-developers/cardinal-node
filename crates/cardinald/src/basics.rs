//! A Basic's nodes in a conversation (D297, `interface.md`): the person's
//! own windows, never a program (`apps.md#the-limit`), read and write nodes
//! of a kind named by hash in a relationship or a group. Author-owned
//! (field 15 = 1), and checked as any node of such a kind in that space
//! (`profiles.md#applications-normative`). The service understands none of
//! what they say: values come and go as their encodings.

use std::sync::Arc;

use cardinal_encoding::{Record, Value};
use cardinal_space::entry::{NodeKind, Profile, SpaceOp};
use cardinal_space::state::{AUTHOR_OWNED_FIELD, MAX_FIELD_KEY, ROOT};
use cardinal_space::{relationship, NodeId, SpaceId};

use crate::api::{self, Ref};
use crate::daemon::Daemon;

/// The space `space` names: a group by its name, a contact by what this
/// person calls them (their relationship), or a space held by its id or
/// the start of it. Only a relationship or a group, which this person may
/// write in unless `reading`.
pub(crate) fn space_of(d: &Daemon, space: Ref<'_>, reading: bool) -> anyhow::Result<SpaceId> {
    let id = crate::groups::joined_id(d, space)
        .or_else(|_| crate::contacts::find_ref(d, space).map(|c| c.space))
        .or_else(|_| crate::control::space_held_ref(d, space))
        .map_err(|_| anyhow::anyhow!("no conversation or group here is called that"))?;
    let core = d.core();
    let me = core
        .me()
        .ok_or_else(|| anyhow::anyhow!("this device does not belong to anyone yet"))?;
    let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
    let profile = sp.profile();
    anyhow::ensure!(
        profile == Profile::RELATIONSHIP || profile == cardinal_space::group::GROUP,
        "only a conversation or a group holds a Basic's nodes"
    );
    let role = sp.role_of(&me);
    anyhow::ensure!(role.is_some(), "you are not in it");
    if !reading {
        anyhow::ensure!(
            role.is_some_and(|r| r >= cardinal_space::entry::WRITER) && !sp.has_left(&me),
            "you may only read there"
        );
    }
    Ok(id)
}

/// A kind named by hash: 32 bytes. Anything else is a kind the base
/// defines, which is no Basic's.
fn named_kind(kind: &[u8]) -> anyhow::Result<NodeKind> {
    let h: [u8; 32] = kind
        .try_into()
        .map_err(|_| anyhow::anyhow!("that is a kind the base defines, not a Basic's"))?;
    Ok(NodeKind::Named(h))
}

/// `basic-nodes`: the nodes of the kind named by hash `kind` in `space`,
/// not deleted, in the order they were made, which is log order (so that
/// the first of a letter's headings is the first given, `basics/mail.md`),
/// each with its parent, who wrote it
/// and its fields, each value as its encoding: every value of a field in
/// conflict, each a *basic field* of its own with the same key, in the
/// order the state holds them (D311). Field 15 is the shared rules', and
/// not given. The page `after` and `limit` ask for is cut from it as
/// `contacts`' is (`api::by_name::page`).
pub fn nodes(d: &Daemon, space: Ref<'_>, kind: &[u8]) -> anyhow::Result<api::BasicNodesReply> {
    let kind = named_kind(kind)?;
    let id = space_of(d, space, true)?;
    let core = d.core();
    let me = core.me();
    let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
    let st = sp.state();
    let dag = sp.dag();
    let mut found: Vec<&cardinal_space::Node> = st
        .nodes()
        .filter(|n| n.kind == kind && !n.deleted && !st.is_taken_down(&n.id))
        .collect();
    // in the order they were made: those the space's initial state carried
    // first, as it ranked them, then by log order, and within an entry by
    // the order of its ops (`state.md#canonical-state`, field 10)
    found.sort_by_key(|n| match st.carried_rank(&n.id) {
        Some(r) => (0, r as usize, 0, n.id),
        None => (
            1,
            dag.position(&n.created_in).unwrap_or(usize::MAX),
            n.created_op(),
            n.id,
        ),
    });
    let nodes: Vec<api::BasicNode> = found
        .into_iter()
        .map(|n| api::BasicNode {
            id: n.id,
            parent: n.parent,
            author: api::short_id(&n.creator),
            mine: Some(n.creator) == me,
            fields: n
                .fields
                .iter()
                .filter(|(k, _)| **k != AUTHOR_OWNED_FIELD)
                .flat_map(|(k, vs)| {
                    vs.iter().filter_map(move |v| {
                        Some(api::BasicField {
                            key: *k,
                            value: v.value.as_ref()?.encode().into(),
                        })
                    })
                })
                .collect(),
        })
        .collect();
    Ok(api::BasicNodesReply {
        nodes,
        // the page says
        more: false,
        next: None,
    })
}

/// A message `basic-set` writes with a new node, the node under it, in the
/// same entry (D298): its text, and the message it replies to.
#[derive(Clone, Copy, Debug)]
pub struct WithMessage<'a> {
    pub text: &'a str,
    pub reply_to: Option<NodeId>,
}

/// `basic-set`: sets `fields` on a node of the kind named by hash `kind`
/// in `space`: one this person made, or, where `node` is left out, a new
/// one, author-owned, under `parent` where given, else at the root; or,
/// with `message`, under a message this person writes now, in the same
/// entry (D298). Answers the node, and the message written.
pub fn set(
    d: &Arc<Daemon>,
    space: Ref<'_>,
    kind: &[u8],
    node: Option<NodeId>,
    parent: Option<NodeId>,
    fields: &[api::BasicField],
    message: Option<WithMessage<'_>>,
) -> anyhow::Result<api::BasicSetReply> {
    let kind = named_kind(kind)?;
    let id = space_of(d, space, false)?;
    if message.is_some() {
        anyhow::ensure!(
            node.is_none(),
            "a message is written with a new node: leave out node"
        );
        anyhow::ensure!(
            parent.is_none(),
            "the node goes under the message written with it: leave out parent"
        );
    }
    anyhow::ensure!(
        message.is_some_and(|m| !m.text.is_empty()) || message.is_none(),
        "say something in the message"
    );
    let mut values: Vec<(u64, Value)> = Vec::new();
    for f in fields {
        anyhow::ensure!(
            f.key >= 1 && f.key <= MAX_FIELD_KEY && f.key != AUTHOR_OWNED_FIELD,
            "field {} is not one a Basic may set",
            f.key
        );
        let v = cardinal_encoding::decode(&f.value)
            .map_err(|e| anyhow::anyhow!("the value of field {} is not an encoding: {e}", f.key))?;
        values.push((f.key, v));
    }
    let (ops, made) = {
        let core = d.core();
        let me = core.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
        let st = sp.state();
        match node {
            Some(n) => {
                let x = st
                    .node(&n)
                    .filter(|x| !x.deleted && !st.is_taken_down(&x.id))
                    .ok_or_else(|| anyhow::anyhow!("no such node is there"))?;
                anyhow::ensure!(x.kind == kind, "that node is of another kind");
                anyhow::ensure!(x.creator == me, "that node is not yours");
                anyhow::ensure!(
                    parent.is_none(),
                    "a node set is not moved: leave out parent"
                );
                let ops: Vec<SpaceOp> = values
                    .into_iter()
                    .map(|(k, v)| SpaceOp::set(n, k, Some(v)))
                    .collect();
                (ops, None)
            }
            None => {
                let mut r = Record::new().with(AUTHOR_OWNED_FIELD, 1u32);
                for (k, v) in values {
                    r = r.with(k, v);
                }
                match message {
                    // the message first, at index 0, and the node under it
                    Some(m) => {
                        let conversation = relationship::conversation(sp)
                            .ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
                        let to = match m.reply_to {
                            Some(to) => {
                                // a message posted again has a new id, and
                                // the old one names it
                                let now = st.now_called(&to).unwrap_or(to);
                                anyhow::ensure!(
                                    relationship::messages(sp)
                                        .iter()
                                        .any(|x| x.id == now && !x.taken_down),
                                    "there is no such message"
                                );
                                Some(now)
                            }
                            None => None,
                        };
                        let ops = vec![
                            relationship::create_with(conversation, m.text, to, &[]),
                            SpaceOp::create_under(kind, 0, "", r),
                        ];
                        (ops, Some(()))
                    }
                    None => {
                        let under = parent.unwrap_or(ROOT);
                        if under != ROOT {
                            anyhow::ensure!(
                                st.node(&under).is_some_and(|x| !x.deleted)
                                    && !st.is_taken_down(&under),
                                "no such node to put it under"
                            );
                        }
                        (vec![SpaceOp::create(kind, under, "", r)], Some(()))
                    }
                }
            }
        }
    };
    if ops.is_empty() {
        return Ok(api::BasicSetReply {
            node: node.unwrap_or_default(),
            message: None,
        });
    }
    let one = ops.len();
    let written = d
        .write_and_push_if(&id, ops, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("nothing was written"))?;
    // the message and its node in one entry, or nothing stands as asked
    anyhow::ensure!(
        message.is_none() || (written.len() == 1 && one == 2),
        "the message and the node did not fit one entry"
    );
    let entry = written[0];
    let (node, message) = match (node, made, message) {
        (Some(n), _, _) => (n, None),
        (None, _, Some(_)) => (
            cardinal_space::entry::derived_id(&entry, 1),
            Some(cardinal_space::entry::derived_id(&entry, 0)),
        ),
        _ => (cardinal_space::entry::derived_id(&entry, 0), None),
    };
    d.bump();
    Ok(api::BasicSetReply { node, message })
}

/// `basic-delete`: deletes a node of a kind named by hash that this person
/// made.
pub fn delete(d: &Arc<Daemon>, space: Ref<'_>, node: NodeId) -> anyhow::Result<api::Done> {
    let id = space_of(d, space, false)?;
    {
        let core = d.core();
        let me = core.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here yet"))?;
        let x = sp
            .state()
            .node(&node)
            .filter(|x| !x.deleted)
            .ok_or_else(|| anyhow::anyhow!("no such node is there"))?;
        anyhow::ensure!(
            matches!(x.kind, NodeKind::Named(_)),
            "that is a node the base defines, not a Basic's"
        );
        anyhow::ensure!(x.creator == me, "that node is not yours");
    }
    d.write_and_push(&id, vec![SpaceOp::delete(node)])?;
    d.bump();
    Ok(api::Done {})
}
