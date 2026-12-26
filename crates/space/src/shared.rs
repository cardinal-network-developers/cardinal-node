//! The kinds every space allows, whatever its profile, as every space has a
//! reach node for each identity (`profiles.md#shared-rules-normative`):
//! numbered, as the reach node's `no record` field is, by the bytes of a
//! short text read as an unsigned big-endian integer, so that no profile's
//! or application's own small numbers meet them. Proposed by node round
//! 1220c, for D324 and the handing on of an application's space.
//!
//! - **Invitation node** ([`INVITATION`], D324): an invitation for one other
//!   member, sealed to that member's identity's encryption key, so that only
//!   they can read or use it. Author-owned: only the inviter deletes it,
//!   which withdraws it.
//! - **Take-on ask** ([`TAKE_ON`]): the owner asks one member to take the
//!   space on, and says whether the owner steps out as it is handed on.
//!   Author-owned: only the owner withdraws it. A group asks by its member
//!   node's field 4 (D293), which a space with no member nodes lacks.
//!   Under it, the member's **answer**, a node of the same kind: the space
//!   they made to take it on, and its genesis's sealed id. An owner who
//!   steps out is named nowhere in that space, so cannot open its genesis
//!   to find it, as an owner who stays does; the answer, signed as any
//!   entry of the space is, tells them which it is.

use cardinal_encoding::{Record, Value};

use crate::entry::{IdentityId, NodeId, NodeKind, SpaceId, SpaceOp};
use crate::space::Space;
use crate::state::{Node, ROOT};

/// The bytes of the first seven letters of `name` as an unsigned
/// big-endian integer.
const fn seven(name: &[u8]) -> u64 {
    let mut n = 0u64;
    let mut i = 0;
    while i < 7 && i < name.len() {
        n = (n << 8) | name[i] as u64;
        i += 1;
    }
    n
}

/// The invitation node's kind: the bytes of `invitat`.
pub const INVITATION: u64 = seven(b"invitation");
/// The take-on ask's kind: the bytes of `take on`.
pub const TAKE_ON: u64 = seven(b"take on");

/// Whether `kind` is one every space allows ([`INVITATION`], [`TAKE_ON`]).
pub fn is_shared_kind(kind: &NodeKind) -> bool {
    matches!(kind, NodeKind::Uint(k) if *k == INVITATION || *k == TAKE_ON)
}

/// The context an invitation node's record is sealed under: the base's
/// prefix, its name, and the space's id, so that one copied into another
/// space opens to nothing.
pub fn invitation_context(space: &SpaceId) -> Vec<u8> {
    let mut c = b"cardinal 2 space invitation".to_vec();
    c.extend_from_slice(space);
    c
}

/// `create` of an invitation node: field 1, the sealed invitation record
/// (`crypto.md#sealing`, its record form), and field 15 = 1, author-owned.
/// Nothing else of it shows, not even whom it is for.
pub fn create_invitation(sealed: Record) -> SpaceOp {
    let fields = Record::new().with(1, sealed).with(15, 1u64);
    SpaceOp::create(NodeKind::Uint(INVITATION), ROOT, "", fields)
}

/// An invitation node, as the space holds it.
#[derive(Clone, Debug)]
pub struct InvitationNode {
    pub node: NodeId,
    /// Whoever wrote it: the inviter, as far as the space says.
    pub creator: IdentityId,
    /// The sealed record, field 1.
    pub sealed: Record,
    /// When the entry that wrote it says it was written.
    pub created: Option<u64>,
    /// Where it comes in log order, with the place of its `create`: the
    /// later of two from one inviter is the newer.
    pub order: (usize, u32),
}

/// Where an entry comes in the space's log order.
fn place(sp: &Space, e: &cardinal_identity::EntryId) -> usize {
    sp.dag().position(e).unwrap_or(usize::MAX)
}

/// The invitation nodes of a space that stand: under the root, not
/// deleted, author-owned, with a sealed record in field 1. One moved
/// elsewhere is none.
pub fn invitations(sp: &Space) -> Vec<InvitationNode> {
    let state = sp.state();
    state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(INVITATION))
        .filter(|n| !n.gone() && n.author_owned())
        .filter_map(|n: &Node| {
            let sealed = n.field(1)?.as_record()?.clone();
            Some(InvitationNode {
                node: n.id,
                creator: n.creator,
                sealed,
                created: n.created,
                order: (place(sp, &n.created_in), n.created_op()),
            })
        })
        .collect()
}

/// `create` of a take-on ask: field 1 the member asked, field 2 whether
/// the owner steps out as it is handed on (absent: no), field 15 = 1.
pub fn create_take_on(member: &IdentityId, leaving: bool) -> SpaceOp {
    let fields = Record::new().with(1, *member);
    let fields = match leaving {
        true => fields.with(2, true),
        false => fields,
    };
    SpaceOp::create(NodeKind::Uint(TAKE_ON), ROOT, "", fields.with(15, 1u64))
}

/// A take-on ask, as the space holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakeOn {
    pub node: NodeId,
    /// The member asked.
    pub member: IdentityId,
    /// The owner steps out as it is handed on.
    pub leaving: bool,
    /// The entry that asked: what a no names (D311).
    pub asked_in: cardinal_identity::EntryId,
}

/// The take-on asks of a space that stand, written by its owner: not
/// deleted, author-owned, naming a member in field 1. Of several for one
/// member, the one written last in log order.
pub fn take_on_asks(sp: &Space) -> Vec<TakeOn> {
    let Some(owner) = sp.owner() else {
        return Vec::new();
    };
    let state = sp.state();
    let mut asks: Vec<(usize, u32, TakeOn)> = state
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(TAKE_ON))
        .filter(|n| !n.gone() && n.author_owned() && n.creator == owner)
        .filter_map(|n| {
            let member: IdentityId = n.field(1)?.as_bytes()?.try_into().ok()?;
            let leaving = n.field(2).is_some_and(|v| v == &Value::from(true));
            Some((
                place(sp, &n.created_in),
                n.created_op(),
                TakeOn {
                    node: n.id,
                    member,
                    leaving,
                    asked_in: n.created_in,
                },
            ))
        })
        .collect();
    asks.sort_by_key(|(at, op, _)| (*at, *op));
    let mut out: Vec<TakeOn> = Vec::new();
    for (_, _, a) in asks.into_iter().rev() {
        if !out.iter().any(|o| o.member == a.member) {
            out.push(a);
        }
    }
    out
}

/// `create` of the answer to a take-on ask, under it: field 3 the space
/// made to take it on, field 4 its genesis's sealed id, field 15 = 1.
pub fn create_took_on(ask: NodeId, successor: &SpaceId, sealed: &[u8; 32]) -> SpaceOp {
    let fields = Record::new()
        .with(3, *successor)
        .with(4, *sealed)
        .with(15, 1u64);
    SpaceOp::create(NodeKind::Uint(TAKE_ON), ask, "", fields)
}

/// A member's answer to a take-on ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TookOn {
    /// The ask it answers.
    pub ask: TakeOn,
    /// The space they made to take it on.
    pub successor: SpaceId,
    /// Its genesis's sealed id.
    pub sealed: [u8; 32],
}

/// The answers that stand to the take-on asks that stand
/// ([`take_on_asks`]): under an ask, author-owned, written by the member
/// it asks, with a space's id in field 3 and a sealed id in field 4.
pub fn took_on(sp: &Space) -> Vec<TookOn> {
    let asks = take_on_asks(sp);
    let state = sp.state();
    let mut out = Vec::new();
    for ask in asks {
        for n in state.children(&ask.node) {
            if n.kind != NodeKind::Uint(TAKE_ON) || n.gone() || !n.author_owned() {
                continue;
            }
            if n.creator != ask.member {
                continue;
            }
            let b32 = |k| -> Option<[u8; 32]> { n.field(k)?.as_bytes()?.try_into().ok() };
            if let (Some(successor), Some(sealed)) = (b32(3), b32(4)) {
                out.push(TookOn {
                    ask: ask.clone(),
                    successor,
                    sealed,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kinds_are_the_bytes_of_their_names() {
        assert_eq!(INVITATION, u64::from_be_bytes(*b"\0invitat"));
        assert_eq!(TAKE_ON, u64::from_be_bytes(*b"\0take on"));
        assert_eq!(INVITATION, 29_676_327_409_049_972);
        assert_eq!(TAKE_ON, 32_758_211_184_455_534);
        // below 2^60, as every integer of a record is
        const { assert!(INVITATION < 1 << 60 && TAKE_ON < 1 << 60) };
    }
}
