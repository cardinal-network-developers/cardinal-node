//! The look an application's space has for everyone (`basics/looks.md`,
//! D372): the owner's, by whom everybody who reads the space goes. What a
//! look says is `crates/look`'s to know; here it is bytes, or words.

use crate::application::{Document, Type};
use crate::entry::IdentityId;
use crate::state::{Node, State, AUTHOR_OWNED_FIELD, ROOT};
use crate::{NodeKind, Profile, Space, SpaceOp};
use cardinal_encoding::{Record, Value};

/// The kind of a look's node, until the document that defines it is
/// published.
pub fn kind() -> [u8; 32] {
    *blake3::hash(b"cardinal basics looks, draft 1").as_bytes()
}

/// The largest a look may be, in bytes.
pub const MOST: usize = 32 * 1024;

/// A look, as the space holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look<'a> {
    /// In its encoding, in a node of its own kind.
    Encoded(&'a [u8]),
    /// As it is written, in a thing of the kind the application's document
    /// has for it: the applications from before D372.
    Written(&'a str),
}

/// Where the looks of an application's spaces are: the kind of their nodes
/// and the field with the look, and whether the document itself says so.
fn place(doc: &Document) -> (NodeKind, u64, bool) {
    let own = doc.kinds.iter().filter(|k| k.name == "look");
    let mut own = own.filter_map(|k| {
        let is =
            |f: &&crate::application::FieldDef| f.name == "look" && f.ty == Type::Text && !f.list;
        Some((doc.node_kind(k.kind), k.fields.iter().find(is)?.key, true))
    });
    own.next().unwrap_or((NodeKind::Named(kind()), 1, false))
}

/// Whether an application's own document says where its looks are, which are
/// [`Look::Written`] there.
pub fn in_document(doc: &Document) -> bool {
    place(doc).2
}

/// Whose look counts: the owner's, or, where the space names none, that of
/// whoever started it.
pub fn whose(sp: &Space) -> IdentityId {
    sp.owner().unwrap_or(sp.creator())
}

fn nodes<'a>(st: &'a State, kind: &NodeKind) -> Vec<&'a Node> {
    let all = st.children(&ROOT).into_iter();
    let there = |n: &&Node| n.kind == *kind && st.is_visible(&n.id) && !st.is_taken_down(&n.id);
    let mut all: Vec<_> = all.filter(there).collect();
    all.sort_by_key(|n| (n.created, n.id));
    all
}

/// Whether what a node of `who`'s holds in `key` is their word. Nobody else
/// may set a field of an author-owned one. Of another, this space's own
/// entries say who set it; what a succession carried, its owner did.
fn theirs(sp: &Space, n: &Node, key: u64, who: &IdentityId) -> bool {
    n.creator == *who
        && (n.author_owned()
            || n.values(key).iter().all(|v| {
                v.entry == n.created_in || sp.entry(&v.entry).is_none_or(|e| e.author() == *who)
            }))
}

/// The node with the look that counts, and the field it is in.
fn node<'a>(sp: &'a Space, doc: &Document) -> Option<(&'a Node, u64, bool)> {
    let (kind, key, in_document) = place(doc);
    let who = whose(sp);
    let mut all = nodes(sp.state(), &kind).into_iter().rev();
    let counts = |n: &&Node| {
        (in_document || n.author_owned()) && n.field(key).is_some() && theirs(sp, n, key, &who)
    };
    Some((all.find(counts)?, key, in_document))
}

/// The look a space has for everyone, which may be no look at all.
pub fn look<'a>(sp: &'a Space, doc: &Document) -> Option<Look<'a>> {
    let (n, key, in_document) = node(sp, doc)?;
    let v = n.field(key);
    Some(match in_document {
        true => Look::Written(v.and_then(Value::as_text).unwrap_or("")),
        false => Look::Encoded(v.and_then(Value::as_bytes).unwrap_or(&[])),
    })
}

/// Whether a node is a look that is not the one that counts, which a copy
/// of the space leaves out.
pub(crate) fn passed_over(sp: &Space, doc: &Document, n: &Node) -> bool {
    let (kind, _, in_document) = place(doc);
    in_document && n.kind == kind && node(sp, doc).is_none_or(|(c, _, _)| c.id != n.id)
}

/// `create` of a look's node.
pub fn create(doc: &Document, look: Look<'_>) -> SpaceOp {
    let (kind, key, in_document) = place(doc);
    let v = match look {
        Look::Encoded(b) => Value::from(b),
        Look::Written(t) => Value::from(t),
    };
    let own = (!in_document).then_some(1u64);
    let fields = Record::new().with(key, v).with_opt(AUTHOR_OWNED_FIELD, own);
    SpaceOp::create(kind, ROOT, "", fields)
}

/// What `me`, whose look counts there, writes to give the space a look for
/// everyone. The newest node is theirs then, for programs that look no
/// further than that.
pub fn set(sp: &Space, doc: &Document, me: &IdentityId, look: Look<'_>) -> SpaceOp {
    let (kind, key, _) = place(doc);
    let make = create(doc, look);
    match nodes(sp.state(), &kind).pop() {
        Some(n) if theirs(sp, n, key, me) => {
            let fields = make.record().get(4).and_then(Value::as_record);
            SpaceOp::set(n.id, key, fields.and_then(|f| f.get(key)).cloned())
        }
        _ => make,
    }
}

/// What the genesis of a successor `me` makes of `old` says of its look. One
/// handed on goes on with the look it had, now its new owner's, until they
/// give it another. And what somebody else wrote over the owner's own is not
/// carried as the owner's word.
pub fn again(old: &Space, me: &IdentityId) -> Vec<SpaceOp> {
    let Profile::Named(root) = old.profile() else {
        return Vec::new();
    };
    let mut docs = crate::application::documents_in(old.state()).into_iter();
    let Some(doc) = docs.find(|d| d.name == root) else {
        return Vec::new();
    };
    let (kind, key, in_document) = place(&doc);
    let mut ops: Vec<SpaceOp> = nodes(old.state(), &kind)
        .into_iter()
        .filter(|n| in_document && n.creator == *me && !theirs(old, n, key, me))
        .map(|n| SpaceOp::set(n.id, key, None))
        .collect();
    if whose(old) != *me {
        ops.extend(look(old, &doc).map(|l| create(&doc, l)));
    }
    ops
}
