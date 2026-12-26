//! The state tree (`state.md`): nodes, multi-value register fields, moves
//! in log order (Kleppmann et al.), deletes that yield to concurrent work,
//! what a space's owner takes down of somebody else's, and the canonical
//! state (kind 13).
//!
//! # Computation and cost
//!
//! [`State::compute`] processes the valid entries in log order in three
//! passes:
//!
//! 1. **Acceptance.** Whether an entry is accepted for state depends only
//!    on which nodes exist in its causal past, their kinds and creators, so
//!    it is decided in one pass with a registry of created nodes. O(ops),
//!    plus an ancestor check per named node. Which of a group's ops count
//!    ([`Counts`]) is settled with the entry too, and asked as they come.
//! 2. **Deletes.** Each `delete` is decided against the positions in its
//!    own causal past and the ops of concurrent accepted entries
//!    (`delete_effect` is the definition). Deletes in one entry share that
//!    work, and the log up to where an entry's past stops being unbroken
//!    is replayed once for all: O(ops), plus the entries around each entry
//!    with deletes that may be concurrent with it. What was deleted already
//!    is told from the state of its past, which is the state so far unless
//!    something is concurrent with it; where that may matter ([`Merge`]),
//!    the state of that past is worked out too, from that of the entry
//!    before where one descends from the other, and else in O(ops).
//! 3. **Application.** Creates, sets, moves, deletes, and restores are
//!    applied in log order. A set drops the values whose entries are its
//!    ancestors; a move that would make a node its own ancestor is skipped.
//!
//! [`State::append`] applies an entry that descends from every entry
//! already applied, which therefore comes last in log order, without
//! recomputing: its deletes have no concurrent work, and the state so far
//! is the state of its causal past. [`State::insert`] takes in one that
//! does not, touching only the nodes it touches (`state.md#cost`): its
//! moves and those after it in log order are taken back and made again,
//! its deletes are decided against the tree at its place, and a delete
//! concurrent with it is left as it was unless it names what that delete
//! took. Where that cannot be told from what is kept (its doc says when),
//! the state is recomputed from scratch, which is O(n log n + ops), plus
//! that concurrent work. Each `move` applied is kept with what it
//! replaced, for this.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use cardinal_encoding::kind::CANONICAL_STATE;
use cardinal_encoding::{Record, Value};
use cardinal_identity::dag::Dag;
use cardinal_identity::EntryId;

use crate::entry::{
    derived_id, IdentityId, NodeId, NodeKind, Profile, SpaceEntry, SpaceOp, SpaceOpBody, ADMIN,
    OWNER,
};
use crate::group::{FOR_CALL, GROUP, MEMBER};
use crate::relationship::CONVERSATION;

/// The root node's id: sixteen zero bytes.
pub const ROOT: NodeId = [0; 16];

/// The id of an identity's reach node, in every space: the first 16 bytes
/// of `derive("reach node", identity id)` (`state.md#nodes`). Like the root
/// it always exists and is never created; it has no kind and no position,
/// and only that identity writes to it, and only with `set`.
pub fn reach_node_id(identity: &IdentityId) -> NodeId {
    let d = cardinal_crypto::derive(cardinal_crypto::Purpose::ReachNode, identity);
    d[..16].try_into().expect("16 bytes")
}

/// The field that marks a node author-owned (`profiles.md#shared-rules-normative`).
pub const AUTHOR_OWNED_FIELD: u64 = 15;

/// The largest key a field may have: the largest integer
/// (`encoding.md#values`).
pub const MAX_FIELD_KEY: u64 = (1 << 60) - 1;

/// One value of a multi-value register.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldValue {
    /// The entry that wrote it.
    pub entry: EntryId,
    /// The op's position in that entry.
    pub op: u32,
    /// The value, or `None` if the field was cleared.
    pub value: Option<Value>,
}

/// A node of the state tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Its id.
    pub id: NodeId,
    /// Its kind.
    pub kind: NodeKind,
    /// Its parent.
    pub parent: NodeId,
    /// Its name.
    pub name: String,
    /// Fields: each key's current values, sorted by entry id. More than one
    /// value is a conflict.
    pub fields: BTreeMap<u64, Vec<FieldValue>>,
    /// Whether it is deleted.
    pub deleted: bool,
    /// Whether a delete of it was touched by concurrent work.
    pub delete_conflict: bool,
    /// Whether the space's owner has taken it down
    /// (`state.md#what-the-owner-takes-down`): somebody else's author-owned
    /// node, out of the space with everything beneath it, whatever its
    /// deleted flag says.
    pub taken_down: bool,
    /// The entry whose `create` or `move` set the current position.
    pub position_writer: EntryId,
    /// The identity that created it.
    pub creator: IdentityId,
    /// The entry that created it.
    pub created_in: EntryId,
    /// The time of the entry that created it, if that entry gave one.
    pub created: Option<u64>,
    /// The position of its `create` in that entry.
    created_op: u32,
    /// When it arrived where it is (`state.md#canonical-state`, field 12):
    /// the `create` or `move` that set its position, or the `restore` of
    /// it that last brought it back from deleted, where that came later.
    arrived: Arrived,
    /// The deletes that took it and that nothing has undone, in log order:
    /// more than one only where they were written beside each other.
    took: Vec<Mark>,
    /// The deletes of it that flagged it a delete conflict, and that no
    /// restore of it has undone, in log order: those that yielded to
    /// concurrent work, which may have taken what was beneath it, and which
    /// a restore of it brings back; and those written beside.
    left: Vec<Mark>,
    /// The owner's op here that last took it down or put it back.
    down_by: Option<(EntryId, u32)>,
}

/// The delete that took a node (`state.md#deletion-yields-to-concurrent-work`):
/// the place of a `delete` op in this space, or, for a node a successor's
/// initial state carried deleted, the number that state gave the delete,
/// which every node that one delete took shares
/// (`state.md#canonical-state`, field 6).
/// When a node arrived where it is, for the order of nodes of one name in
/// one folder (`state.md#canonical-state`, field 12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Arrived {
    /// In the space's initial state, at this place in the order that state
    /// gave: before every arrival in the space's own entries.
    Carried(u64),
    /// By the op at this place in this entry of the space.
    At(EntryId, u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Took {
    Op(EntryId, u32),
    Carried(u64),
}

impl Took {
    /// Whether the op at place `i` of the entry `x` was written knowing of
    /// it: it is in that entry's causal past, or earlier in the entry.
    /// What an initial state carried is in the past of everything.
    fn is_before(&self, dag: &Dag<SpaceEntry>, x: &EntryId, i: u32) -> bool {
        match self {
            Took::Carried(_) => true,
            Took::Op(e, j) if e == x => *j < i,
            Took::Op(e, _) => dag.is_ancestor(e, x),
        }
    }
}

/// What a delete did to a node.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    by: Arc<Took>,
    /// The node that the delete names. An initial state gives a delete's
    /// number alone: it counts as one of the topmost nodes that have it
    /// (`state.md#deletion-yields-to-concurrent-work`).
    of: NodeId,
    /// Written beside: it flagged the node, and took nothing beneath it.
    beside: bool,
}

impl Node {
    /// Says again whether it is deleted and in a delete conflict, from what
    /// stands: a deleted node shows no conflict.
    fn flag(&mut self) {
        self.deleted = !self.took.is_empty();
        self.delete_conflict = !self.deleted && !self.left.is_empty();
    }

    /// In an initial state, the delete whose number it has, if any.
    fn numbered(&self) -> Option<&Arc<Took>> {
        let mut marks = self.took.iter().chain(&self.left);
        marks.find(|m| !m.beside).map(|m| &m.by)
    }

    /// The place of its `create` among the ops of the entry that created
    /// it: with that entry's place in log order, where it comes in the
    /// order the nodes were created.
    pub fn created_op(&self) -> u32 {
        self.created_op
    }

    /// The field's single value, if it is settled and set.
    pub fn field(&self, key: u64) -> Option<&Value> {
        match self.fields.get(&key).map(|v| v.as_slice()) {
            Some([one]) => one.value.as_ref(),
            _ => None,
        }
    }

    /// The entry whose `delete` took it, where it is deleted and that
    /// delete is in this space's log: on it, or on a node above it. `None`
    /// where it is not deleted, or where a successor's initial state
    /// carried it deleted.
    /// When it arrived where it is: what orders the nodes of one name in
    /// one folder, the one there longest first
    /// (`profiles.md#mapping-to-a-disk-guidance`).
    pub fn arrived(&self) -> Arrived {
        self.arrived
    }

    /// Whether it is out of the space by a word on itself: deleted, or
    /// taken down by the owner. One beneath such a node is gone too, which
    /// [`State::is_visible`] tells.
    pub fn gone(&self) -> bool {
        self.deleted || self.taken_down
    }

    /// Every value of the field.
    pub fn values(&self, key: u64) -> &[FieldValue] {
        self.fields.get(&key).map_or(&[], |v| v.as_slice())
    }

    /// Whether the field has more than one value.
    pub fn in_conflict(&self, key: u64) -> bool {
        self.values(key).len() > 1
    }

    /// Whether the node is author-owned.
    pub fn author_owned(&self) -> bool {
        self.values(AUTHOR_OWNED_FIELD)
            .iter()
            .any(|v| v.value.as_ref().and_then(|x| x.as_uint()) == Some(1))
    }
}

#[derive(Clone, Debug)]
struct Meta {
    kind: NodeKind,
    created_in: EntryId,
    creator: IdentityId,
    author_owned: bool,
}

/// The field of a node of `kind` that a profile declares to hold a node id,
/// which names that node as surely as an op does (`state.md#state-tree`): a
/// message's "in reply to", and the message a read marker stands at, in a
/// relationship and in a group alike (`profiles.md#shared-rules-normative`).
pub(crate) fn node_field(profile: Profile, kind: NodeKind) -> Option<u64> {
    if profile != Profile::RELATIONSHIP && profile != GROUP {
        return None;
    }
    match kind {
        NodeKind::Uint(2) => Some(3),
        NodeKind::Uint(4) => Some(1),
        _ => None,
    }
}

/// The fields of a node of `kind` that a profile declares to hold a name
/// that travels (`profiles.md#shared-rules-normative`, the whole list): a
/// self node's name, a device's, the names a contact and an introduction
/// carry, and the name an admin gives a member.
fn name_fields(profile: Profile, kind: NodeKind) -> &'static [u64] {
    use crate::account::{DEVICE, DEVICE_NAME, PUBLIC_NAME, SELF, SUGGESTED};
    use crate::relationship::INTRODUCTION;
    let NodeKind::Uint(k) = kind else {
        return &[];
    };
    match profile {
        Profile::ACCOUNT => match k {
            SELF => &[1],
            DEVICE => &[DEVICE_NAME],
            crate::account::CONTACT => &[SUGGESTED, PUBLIC_NAME],
            _ => &[],
        },
        Profile::RELATIONSHIP | GROUP if k == INTRODUCTION => &[3, 8],
        GROUP if k == MEMBER => &[2],
        _ => &[],
    }
}

/// Whether a node of `kind` has the empty name, and no other, in a space of
/// `profile` (`state.md#nodes`, D264): every kind the core profiles define
/// but a folder, a file and a link. A `create` or `move` that gives one
/// another name violates the profile. A kind the profile does not define
/// (a retired one, or relationship kind 9, "not used", among them) and
/// every kind of an application are not held to it: what a name means
/// there is the application's document's to say.
pub fn unnamed_kind(profile: Profile, kind: NodeKind) -> bool {
    // the kinds every space allows, an application's too (round 1220c)
    if crate::shared::is_shared_kind(&kind) {
        return true;
    }
    let NodeKind::Uint(k) = kind else {
        return false;
    };
    // a relationship's kinds, which a group has too, but its shared
    // folder's folder, file and link (5, 6, 7)
    let relationship = matches!(k, 1..=4 | 8 | 10 | 12..=21);
    match profile {
        // 12, 19 and 20 are retired
        Profile::ACCOUNT => matches!(k, 1..=11 | 13..=18 | 21),
        Profile::RELATIONSHIP => relationship,
        GROUP => relationship || k == MEMBER,
        Profile::JOURNAL => matches!(k, 1..=7),
        // an application space's document node (D267)
        Profile::Named(_) => k == crate::application::DOCUMENT_NODE,
        _ => false,
    }
}

/// `ops` as this implementation writes them in a space of `profile`: a
/// `create` or `move` of a node whose kind has no name
/// ([`unnamed_kind`]) with the empty name, whatever name it was given
/// (D264). This is the one place that decides it: the profiles' helpers may
/// pass a label, which never reaches an entry. `kind_of` gives the kind of
/// a node already in the space, for a `move`; one it does not know is
/// written as given.
pub fn as_written(
    profile: Profile,
    ops: Vec<SpaceOp>,
    kind_of: impl Fn(&NodeId) -> Option<NodeKind>,
) -> Vec<SpaceOp> {
    let unnamed = |r: &Record| -> bool {
        let kind = match r.get(0).and_then(Value::as_uint) {
            Some(32) => r.get(1).and_then(NodeKind::from_value),
            Some(34) => r
                .get(1)
                .and_then(Value::as_bytes)
                .and_then(|b| NodeId::try_from(b).ok())
                .and_then(|n| kind_of(&n)),
            _ => None,
        };
        let named = r
            .get(3)
            .and_then(Value::as_text)
            .is_some_and(|t| !t.is_empty());
        named && kind.is_some_and(|k| unnamed_kind(profile, k))
    };
    ops.into_iter()
        .map(|op| match unnamed(op.record()) {
            true => SpaceOp::from_record(op.record().clone().with(3, "")),
            false => op,
        })
        .collect()
}

/// Whether a value in a name field holds a name over 256 bytes: one that
/// violates the profile, so that its entry is not accepted for state, as
/// a whole (D198, D203 #1).
fn overlong_name(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_text)
        .is_some_and(|t| !cardinal_encoding::name_fits(t))
}

/// Whether a value in a field that holds a node id names a node that is
/// known. The root is not one to name here: it is only ever a parent
/// (`state.md#nodes`).
fn names_known(value: Option<&Value>, known: impl Fn(&NodeId) -> bool) -> bool {
    match value {
        None => true,
        Some(v) => v
            .as_bytes()
            .and_then(|b| NodeId::try_from(b).ok())
            .is_some_and(|n| n != ROOT && known(&n)),
    }
}

/// The nodes named by an op (`state.md#operations`): target, parent, and
/// new parent.
pub fn named_nodes(op: &SpaceOpBody) -> Vec<NodeId> {
    match op {
        SpaceOpBody::Create { parent, .. } => vec![*parent],
        SpaceOpBody::Set { node, .. }
        | SpaceOpBody::Delete { node, .. }
        | SpaceOpBody::Restore { node } => vec![*node],
        SpaceOpBody::Move { node, parent, .. } => vec![*node, *parent],
        _ => Vec::new(),
    }
}

/// Whether an entry's author was an admin or the owner in its causal past
/// ([`crate::Judge::admin_at`]): whether what it says of a group's settings
/// counts (`profiles.md#group`).
pub type Counts<'a> = &'a dyn Fn(&EntryId) -> bool;

/// Whether nodes of `kind` are placeless: beneath no other node, and always
/// under the root, wherever an op says to put them (`state.md#deletion-yields-to-concurrent-work`,
/// `profiles.md#shared-rules-normative`).
fn placeless_kind(profile: Profile, kind: NodeKind) -> bool {
    match profile {
        GROUP => kind == NodeKind::Uint(CONVERSATION) || kind == NodeKind::Uint(MEMBER),
        Profile::RELATIONSHIP => kind == NodeKind::Uint(CONVERSATION),
        _ => false,
    }
}

/// The placeless nodes of a space, with their kinds. In a group they are
/// also its settings, on which the word of an admin of the time counts.
type Placeless = HashMap<NodeId, NodeKind>;

/// Which node the op at place `i` of the entry `x` puts where: a `create`
/// its own, a `move` the one it names. A placeless node's parent is always
/// the root, so a `create` puts one there whatever parent it names, and a
/// `move` of one does nothing
/// (`state.md#deletion-yields-to-concurrent-work`).
fn puts(
    placeless: &Placeless,
    x: &EntryId,
    i: usize,
    op: &SpaceOpBody,
) -> Option<(NodeId, NodeId)> {
    match op {
        SpaceOpBody::Create { parent, .. } => {
            let n = derived_id(x, i);
            let at_root = placeless.contains_key(&n);
            Some((n, if at_root { ROOT } else { *parent }))
        }
        SpaceOpBody::Move { node, parent, .. } if !placeless.contains_key(node) => {
            Some((*node, *parent))
        }
        _ => None,
    }
}

/// Whether an op counts only if its entry's author was an admin or the
/// owner in its causal past (`profiles.md#group`): a `set`, a `delete` or a
/// `restore` of a group's member or conversation node, but for a `set` of
/// the field that says a group was made for a call, on which any counts.
/// (The fields of a `create` are under the same rule.)
fn admins_word(profile: Profile, placeless: &Placeless, op: &SpaceOpBody) -> bool {
    if profile != GROUP {
        return false;
    }
    match op {
        SpaceOpBody::Set { node, key, .. } => placeless
            .get(node)
            .is_some_and(|k| *k != NodeKind::Uint(CONVERSATION) || *key != FOR_CALL),
        SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node } => {
            placeless.contains_key(node)
        }
        _ => false,
    }
}

/// What decides which ops touch what, the same for every delete of one
/// computation: by the definition or not, only how it is used differs.
struct Rules<'a> {
    profile: Profile,
    placeless: Placeless,
    downs: HashSet<(EntryId, u32)>,
    counts: Counts<'a>,
}

impl Rules<'_> {
    fn placeless(&self, n: &NodeId) -> bool {
        self.placeless.contains_key(n)
    }

    /// The nodes the ops of an accepted entry touch by naming them. A
    /// `delete`, beside or not, touches nothing: it is no work that another
    /// delete would lose. One that does not count touches nothing, nor does
    /// what takes a node down or puts it back, and putting a placeless node somewhere touches
    /// neither it nor where it goes.
    fn touches(&self, x: &EntryId, e: &SpaceEntry) -> Vec<NodeId> {
        let mut counts = None;
        let mut out = Vec::new();
        for (i, op) in e.ops().iter().enumerate() {
            let op = op.body();
            if self.downs.contains(&(*x, i as u32)) || matches!(op, SpaceOpBody::Delete { .. }) {
                continue;
            }
            if !self.placeless.is_empty() {
                let nothing = match op {
                    SpaceOpBody::Create { .. } => self.placeless(&derived_id(x, i)),
                    SpaceOpBody::Move { node, .. } => self.placeless(node),
                    op => {
                        admins_word(self.profile, &self.placeless, op)
                            && !*counts.get_or_insert_with(|| (self.counts)(x))
                    }
                };
                if nothing {
                    continue;
                }
            }
            out.extend(named_nodes(op));
        }
        out
    }

    /// The nodes the restores of an accepted entry name, of those that
    /// touch anything: a concurrent delete of one, or of a node above it,
    /// leaves everything beneath it too, which the restore brings back.
    fn restores(&self, x: &EntryId, e: &SpaceEntry) -> Vec<NodeId> {
        let ops = e.ops().iter().zip(0u32..);
        let named = ops.filter_map(|(op, i)| match op.body() {
            SpaceOpBody::Restore { node } if !self.downs.contains(&(*x, i)) => {
                let word = admins_word(self.profile, &self.placeless, op.body());
                (!word || (self.counts)(x)).then_some(*node)
            }
            _ => None,
        });
        named.collect()
    }
}

/// The state tree of a space.
#[derive(Clone, Debug)]
pub struct State {
    profile: Profile,
    nodes: HashMap<NodeId, Node>,
    children: HashMap<NodeId, BTreeSet<NodeId>>,
    registry: HashMap<NodeId, Meta>,
    /// The fields of the reach nodes that have any, by node id. A reach
    /// node is no part of the tree.
    reach: BTreeMap<NodeId, BTreeMap<u64, Vec<FieldValue>>>,
    accepted: HashSet<EntryId>,
    rejected: HashSet<EntryId>,
    applied: Vec<EntryId>,
    /// The ops of accepted entries, by entry and place, that take a node
    /// down or put it back ([`State::takes_down`]): no deletes or restores
    /// in the sense of the rest.
    downs: HashSet<(EntryId, u32)>,
    /// The nodes a successor's initial state carried, with the rank each
    /// had there (`state.md#canonical-state`, field 10). They need no
    /// `create`, come first in the order nodes were made in, and the
    /// entries that wrote their values and positions are not in this
    /// space: the genesis counts as descending from each of them
    /// (`spaces.md#the-successor`).
    carried: HashMap<NodeId, u64>,
    /// The placeless nodes, and the same by kind, in the order they were
    /// created: what a group's member nodes, and the conversation, are
    /// found by, wherever they are.
    placeless: Placeless,
    by_kind: HashMap<NodeKind, Vec<NodeId>>,
    /// The applied entries with a `delete` that is not written beside: the
    /// ones whose effect an entry concurrent with them can change.
    deleting: HashSet<EntryId>,
    /// The applied entries with a `delete` of either kind or a `restore`:
    /// what flags a node, in an order that matters.
    flagging: HashSet<EntryId>,
    /// The applied entries with a `move`, and every node a `move` ever
    /// named: a node never moved is where its `create` put it in every
    /// causal past that holds it.
    moving: HashSet<EntryId>,
    moved: HashSet<NodeId>,
    /// Each `move` applied, in log order, with what it replaced: what an
    /// entry earlier in log order takes back and makes again.
    moves: Vec<MoveRec>,
    /// By node, the deletes of it that did something, in log order, undone
    /// or not, those an initial state gave the numbers of first: what a restore of it that finds its flag cleared already by
    /// one beside it goes by.
    deletes_of: HashMap<NodeId, Vec<Arc<Took>>>,
    /// The nodes that a delete left because of concurrent work, and those
    /// flagged when a restore above them came: where what stands on a node
    /// may not be what stood there for the writer of a later op.
    stirred: HashSet<NodeId>,
    /// Deletes that are one: of one node, written beside each other. Each
    /// leads to another that is the same, and in the end to one that leads
    /// nowhere ([`State::one`]).
    same: HashMap<Took, Took>,
}

/// A `move` as applied (`state.md#moves-form-a-tree`): what it replaced,
/// where it was not skipped.
#[derive(Clone, Debug)]
struct MoveRec {
    entry: EntryId,
    op: u32,
    node: NodeId,
    parent: NodeId,
    name: String,
    was: Option<Placed>,
}

/// Where a node was, under what name, by whose op, and since when.
type Placed = (NodeId, String, EntryId, Arrived);

/// The effect of one delete op, decided against the whole set.
#[derive(Clone, Debug, Default)]
struct DeleteEffect {
    /// What it takes.
    take: Vec<NodeId>,
    /// What it would take, but for concurrent work.
    left: Vec<NodeId>,
    conflict: bool,
    /// The deletes of the same node beside it, with which it is one.
    one_with: Vec<Took>,
}

/// What a delete op does, asked as the application comes to it, with the
/// state so far, the op's place in its entry, the node it names and whether
/// it is written beside: nothing, where the node was deleted already.
type Decide<'a> = &'a mut dyn FnMut(&State, u32, &NodeId, bool) -> Option<DeleteEffect>;

/// Where nodes are after some entries' creates and moves.
#[derive(Default)]
struct Positions {
    parent: HashMap<NodeId, NodeId>,
    children: HashMap<NodeId, HashSet<NodeId>>,
}

impl Positions {
    /// Replays an entry's creates and moves, noting in `undo` what they
    /// replaced.
    fn replay(
        &mut self,
        placeless: &Placeless,
        x: &EntryId,
        e: &SpaceEntry,
        undo: &mut Vec<(NodeId, Option<NodeId>)>,
    ) {
        self.replay_ops(placeless, x, e, 0..e.ops().len(), undo);
    }

    /// Replays the creates and moves among some of an entry's ops, by
    /// their places. Says whether anything was placed.
    fn replay_ops(
        &mut self,
        placeless: &Placeless,
        x: &EntryId,
        e: &SpaceEntry,
        places: std::ops::Range<usize>,
        undo: &mut Vec<(NodeId, Option<NodeId>)>,
    ) -> bool {
        let mut placed = false;
        for (i, op) in e
            .ops()
            .iter()
            .enumerate()
            .take(places.end)
            .skip(places.start)
        {
            let Some((n, p)) = puts(placeless, x, i, op.body()) else {
                continue;
            };
            let moves = matches!(op.body(), SpaceOpBody::Move { .. });
            if moves && would_cycle(&self.parent, &n, &p) {
                continue;
            }
            undo.push((n, self.parent.get(&n).copied()));
            self.place(n, p);
            placed = true;
        }
        placed
    }

    /// Takes back replays noted in `undo`, newest first.
    fn undo(&mut self, undo: &mut Vec<(NodeId, Option<NodeId>)>) {
        self.undo_to(undo, 0);
    }

    /// Takes back the replays noted in `undo` after its first `keep`.
    fn undo_to(&mut self, undo: &mut Vec<(NodeId, Option<NodeId>)>, keep: usize) {
        while undo.len() > keep {
            let Some((n, was)) = undo.pop() else { break };
            match was {
                Some(p) => self.place(n, p),
                None => {
                    if let Some(old) = self.parent.remove(&n) {
                        if let Some(cs) = self.children.get_mut(&old) {
                            cs.remove(&n);
                        }
                    }
                }
            }
        }
    }

    fn place(&mut self, n: NodeId, p: NodeId) {
        if let Some(old) = self.parent.insert(n, p) {
            if let Some(cs) = self.children.get_mut(&old) {
                cs.remove(&n);
            }
        }
        self.children.entry(p).or_default().insert(n);
    }

    /// `n` and the nodes beneath it, which a placeless node never is.
    /// (Accepted entries name only nodes from their past and moves that
    /// would cycle are skipped, so this is a tree; the bound is for safety
    /// against what others send.)
    /// Each with whether it is at or beneath a node in `restored`.
    fn subtree(
        &self,
        n: &NodeId,
        rules: &Rules,
        restored: &HashSet<NodeId>,
    ) -> Vec<(NodeId, bool)> {
        let mut out = vec![(*n, restored.contains(n))];
        let mut i = 0;
        while i < out.len() && i <= self.parent.len() {
            let (m, whole) = out[i];
            let here = self.children.get(&m).into_iter().flatten();
            let here = here.filter(|c| !rules.placeless(c));
            out.extend(here.map(|c| (*c, whole || restored.contains(c))));
            i += 1;
        }
        out
    }
}

/// The effect of every delete among the accepted entries, worked out one
/// op at a time as the application comes to it: what `State::delete_effect`
/// gives each, sharing the work. A delete takes everything beneath its
/// node, so what all of them take, held at once, is the number of deletes
/// times the size of what they delete, which two small entries can make
/// gigabytes. Here one is held at a time.
///
/// The log up to where an entry's past stops being unbroken
/// ([`Dag::prefix`]) is replayed as a prefix, which moves on, or back, to
/// where the next entry needs it; then only the entries around that one are
/// replayed, where others can be concurrent with it.
struct Deletes<'a> {
    dag: &'a Dag<SpaceEntry>,
    rules: &'a Rules<'a>,
    /// By log position: the accepted entries, and those of them among which
    /// others are looked for beside an entry.
    is_accepted: Vec<bool>,
    is_among: Vec<bool>,
    /// By log position: the least prefix from there on. Everything from
    /// the first position above `i` descends from the entry at `i`.
    least: Vec<usize>,
    /// `related[y] == mark`: y is in the past of the entry in hand, is
    /// that entry, or is after it.
    related: Vec<usize>,
    mark: usize,
    /// The log positions that are neither all in its past nor all after it.
    around: std::ops::Range<usize>,
    at: Positions,
    /// What the prefix replaced, and where each log position's part of it
    /// begins.
    prefix: Vec<(NodeId, Option<NodeId>)>,
    prefix_marks: Vec<usize>,
    /// What the entry in hand replayed beyond the prefix.
    undo: Vec<(NodeId, Option<NodeId>)>,
    /// Whether any entry is concurrent with the one in hand, and any that
    /// moves; the nodes they name, and those their restores name.
    concurrent: bool,
    moves: bool,
    named: HashSet<NodeId>,
    restored: HashSet<NodeId>,
    /// How many of its ops have been replayed, and what was touched as the
    /// positions stood then.
    done: usize,
    touched: Option<HashSet<NodeId>>,
}

impl<'a> Deletes<'a> {
    fn new(
        dag: &'a Dag<SpaceEntry>,
        accepted: &[EntryId],
        among: &[EntryId],
        base: &[(NodeId, NodeId)],
        rules: &'a Rules<'a>,
    ) -> Deletes<'a> {
        let order = dag.log_order();
        let places = |of: &[EntryId]| {
            let mut out = vec![false; order.len()];
            for x in of {
                out[dag.position(x).expect("entry")] = true;
            }
            out
        };
        let mut least = dag.prefix().to_vec();
        for j in (1..least.len()).rev() {
            least[j - 1] = least[j - 1].min(least[j]);
        }
        let mut at = Positions::default();
        for (n, p) in base {
            at.place(*n, *p);
        }
        Deletes {
            dag,
            rules,
            is_accepted: places(accepted),
            is_among: places(among),
            least,
            related: vec![usize::MAX; order.len()],
            mark: 0,
            around: 0..0,
            at,
            prefix: Vec::new(),
            prefix_marks: Vec::new(),
            undo: Vec::new(),
            named: HashSet::new(),
            restored: HashSet::new(),
            concurrent: false,
            moves: false,
            done: 0,
            touched: None,
        }
    }

    /// Takes up the accepted entry `x`: the positions become those of its
    /// causal past.
    fn begin(&mut self, x: &EntryId) {
        let dag = self.dag;
        let order = dag.log_order();
        let index = |x: &EntryId| dag.position(x).expect("entry");
        let i = index(x);
        let start = dag.prefix()[i].min(i);
        while self.prefix_marks.len() > start {
            let keep = self.prefix_marks.pop().expect("a mark");
            self.at.undo_to(&mut self.prefix, keep);
        }
        while self.prefix_marks.len() < start {
            let k = self.prefix_marks.len();
            self.prefix_marks.push(self.prefix.len());
            if self.is_accepted[k] {
                let e = dag.get(&order[k]).expect("entry");
                self.at
                    .replay(&self.rules.placeless, &order[k], e, &mut self.prefix);
            }
        }
        let mark = self.mark;
        self.mark += 1;
        let mut past = Vec::new();
        let mut walk: Vec<usize> = dag.parents(x).iter().map(index).collect();
        while let Some(y) = walk.pop() {
            if y >= start && self.related[y] != mark {
                self.related[y] = mark;
                past.push(y);
                walk.extend(dag.parents(&order[y]).iter().map(index));
            }
        }
        past.sort_unstable();
        for y in past.into_iter().filter(|y| self.is_accepted[*y]) {
            let e = dag.get(&order[y]).expect("entry");
            self.at
                .replay(&self.rules.placeless, &order[y], e, &mut self.undo);
        }
        self.related[i] = mark;
        let end = self.least.partition_point(|n| *n <= i);
        let mut walk: Vec<usize> = dag.children(x).iter().map(index).collect();
        while let Some(y) = walk.pop() {
            if y < end && self.related[y] != mark {
                self.related[y] = mark;
                walk.extend(dag.children(&order[y]).iter().map(index));
            }
        }
        // Ops of concurrent entries touch what they name and everything
        // above it, up to a deleted node.
        self.around = start..end;
        let concurrent = (start..end).filter(|y| self.related[*y] != mark && self.is_among[*y]);
        self.named.clear();
        self.restored.clear();
        self.concurrent = false;
        self.moves = false;
        for y in concurrent {
            let e = dag.get(&order[y]).expect("entry");
            self.concurrent = true;
            self.moves |= moves(e);
            self.named.extend(self.rules.touches(&order[y], e));
            self.restored.extend(self.rules.restores(&order[y], e));
        }
        self.done = 0;
        self.touched = None;
    }

    /// What concurrent entries touch, as the positions stand: every node
    /// they name and every node above one, up to a placeless node. A node
    /// of it that is beneath a deleted node, or is that node, is what the
    /// delete leaves, so one set answers for every delete of the entry; a
    /// chain kept for each deleted node on a path is the square of the
    /// path's length.
    fn touched_now(&self) -> HashSet<NodeId> {
        let at = &self.at;
        let mut touched: HashSet<NodeId> = HashSet::new();
        for z in &self.named {
            let mut cur = *z;
            // what is above a node already in is in: a path is walked once
            while touched.insert(cur) && !self.rules.placeless(&cur) {
                match at.parent.get(&cur) {
                    Some(p) => cur = *p,
                    None => break,
                }
            }
        }
        touched
    }

    /// What the delete of `n` at place `op` of the entry in hand, `x`,
    /// does, were nothing there deleted already. What is beneath a node is read from the delete's causal past
    /// and the ops before it in its own entry, so the positions move on as
    /// the deletes are gone through, and what is touched is worked out
    /// again only when they have moved.
    fn effect(&mut self, x: &EntryId, op: u32, n: &NodeId) -> DeleteEffect {
        let entry = self.dag.get(x).expect("entry");
        let places = self.done..op as usize;
        let placeless = &self.rules.placeless;
        let moved = self
            .at
            .replay_ops(placeless, x, entry, places, &mut self.undo);
        self.done = op as usize;
        if moved || self.touched.is_none() {
            self.touched = Some(self.touched_now());
        }
        let t = self.touched.as_ref().expect("worked out above");
        let beneath = self.at.subtree(n, self.rules, &self.restored);
        DeleteEffect::of(beneath, n, |m| t.contains(m))
    }

    /// Whether an entry is concurrent with the one in hand, and among those
    /// that are looked for.
    fn is_beside(&self, y: &EntryId) -> bool {
        let near = |p: &usize| self.around.contains(p) && self.is_among[*p];
        let p = self.dag.position(y).filter(near);
        p.is_some_and(|p| self.related[p] != self.mark - 1)
    }

    /// Lets go of the entry in hand.
    fn end(&mut self) {
        self.at.undo(&mut self.undo);
        self.touched = None;
    }
}

/// Whether an entry has a `move`.
fn moves(e: &SpaceEntry) -> bool {
    let moves = |op: &SpaceOp| matches!(op.body(), SpaceOpBody::Move { .. });
    e.ops().iter().any(moves)
}

impl DeleteEffect {
    /// Of what is at or beneath the node `n`, each with whether a concurrent restore has to do with it: what a delete of `n`
    /// takes and what it leaves.
    fn of(
        beneath: Vec<(NodeId, bool)>,
        n: &NodeId,
        touched: impl Fn(&NodeId) -> bool,
    ) -> DeleteEffect {
        let mut out = DeleteEffect {
            conflict: touched(n),
            ..DeleteEffect::default()
        };
        for (m, whole) in beneath {
            if whole || touched(&m) {
                out.left.push(m);
            } else {
                out.take.push(m);
            }
        }
        out
    }
}

/// What the deletes of one entry found when they were written.
#[derive(Default)]
struct Found {
    /// By node, whether it was deleted already: the place of the first
    /// delete that found it so, and of each that found it otherwise than
    /// the one before. A set for each delete would be, for a path deleted
    /// from its end up, the square of its length.
    was: HashMap<NodeId, Vec<(u32, bool)>>,
}

impl Found {
    fn note(&mut self, i: u32, m: NodeId, deleted: bool) {
        let last = |was: &Vec<(u32, bool)>| was.last().is_some_and(|(_, was)| *was);
        if self.was.get(&m).is_some_and(last) != deleted {
            self.was.entry(m).or_default().push((i, deleted));
        }
    }

    /// Whether the delete at place `i` found the node deleted.
    fn deleted(&self, i: u32, m: &NodeId) -> bool {
        let was = self.was.get(m).map_or(&[][..], |w| w);
        let upto = was.partition_point(|(j, _)| *j <= i);
        upto > 0 && was[upto - 1].1
    }
}

/// The application of accepted entries in log order.
///
/// Whether a node was deleted already when a delete was written is told from
/// the state of that delete's own past (`state.md`, D355), which is not what
/// the merge has come to: a delete there that took the node may yield here
/// to work its writer had not seen, and a restore beside it may have undone
/// it. Where neither can be, the merge says it. Where one can, the state of
/// that past is worked out, once for each entry that needs it.
struct Merge<'a> {
    dag: &'a Dag<SpaceEntry>,
    rules: &'a Rules<'a>,
    base: &'a [(NodeId, NodeId)],
    accepted: &'a [EntryId],
    /// The state with every entry judged and none applied.
    blank: &'a State,
    /// Works out every past, and each delete by itself.
    by_definition: bool,
    found: HashMap<EntryId, Rc<Found>>,
    /// The last entry whose past was worked out, and the state after it: a
    /// chain of entries beside one other has each past from the one before.
    past: Option<(EntryId, Sofar)>,
    /// By node, the deletes of it that do something and have others beside
    /// them, of all that have been come to.
    acting: HashMap<NodeId, Vec<(EntryId, u32)>>,
}

/// The state of some entries, all of the past of each among them.
struct Sofar {
    st: State,
    /// Whether any of them has a `restore`.
    restored: bool,
    /// Whether two deletes turned out to be one after a restore.
    late: bool,
}

impl Merge<'_> {
    fn blank(&self) -> Sofar {
        Sofar {
            st: self.blank.clone(),
            restored: false,
            late: false,
        }
    }

    /// The state of all of them.
    fn whole(&mut self) -> State {
        let accepted = self.accepted;
        let mut all = self.blank();
        self.apply(&mut all, accepted, true);
        if all.late {
            // Two deletes are one where a third is beside both. Here the
            // third came after a restore that went by one of them, so it is
            // done again, knowing them all.
            all = self.blank();
            self.apply(&mut all, accepted, true);
        }
        all.st
    }

    /// Which of some entries, in log order, have none of the others beside
    /// them, as far as that is told from their parents alone.
    fn alone(&self, among: &[EntryId]) -> Vec<bool> {
        let place = |x: &EntryId| self.dag.position(x).expect("entry");
        let here: HashSet<&EntryId> = among.iter().collect();
        let mut alone = Vec::new();
        let mut heads: HashSet<&EntryId> = HashSet::new();
        for x in among {
            for p in self.dag.parents(x) {
                heads.remove(p);
            }
            alone.push(heads.is_empty());
            heads.insert(x);
        }
        // what comes after one descends from it if all it is written on does
        let mut least = usize::MAX;
        for (x, alone) in among.iter().zip(&mut alone).rev() {
            *alone &= least >= place(x);
            for p in self.dag.parents(x) {
                least = least.min(if here.contains(p) { place(p) } else { 0 });
            }
        }
        alone
    }

    /// Goes on with some entries, in log order: beside each are none but
    /// others of them.
    fn apply(&mut self, to: &mut Sofar, among: &[EntryId], whole: bool) {
        let (dag, rules) = (self.dag, self.rules);
        let Sofar { st, restored, late } = to;
        let mut shared: Option<Deletes<'_>> = None;
        for (x, alone) in among.iter().zip(self.alone(among)) {
            let e = dag.get(x).expect("entry");
            let mut bodies = e.ops().iter().map(|op| op.body());
            *restored |= bodies.any(|b| matches!(b, SpaceOpBody::Restore { .. }));
            let deletes = |op: &SpaceOp| matches!(op.body(), SpaceOpBody::Delete { .. });
            if (alone && !self.by_definition) || !e.ops().iter().any(deletes) {
                // what has been applied is its past
                st.apply(dag, e, &mut State::alone, rules.counts);
                continue;
            }
            let shared = shared
                .get_or_insert_with(|| Deletes::new(dag, self.accepted, among, self.base, rules));
            shared.begin(x);
            if !shared.concurrent && !self.by_definition {
                shared.end();
                st.apply(dag, e, &mut State::alone, rules.counts);
                continue;
            }
            let mut decide = |st: &State, i: u32, n: &NodeId, beside: bool| {
                let mut eff = match (beside, self.by_definition) {
                    (true, _) => DeleteEffect {
                        take: vec![*n],
                        ..DeleteEffect::default()
                    },
                    (false, false) => shared.effect(x, i, n),
                    (false, true) => {
                        State::delete_effect(dag, among, self.base, rules, (x, i as usize), n)
                    }
                };
                let known = |m: &NodeId| {
                    let took = st.nodes.get(m).map_or(&[][..], |n| &n.took);
                    took.iter().any(|t| match *t.by {
                        // it has been applied, so it is not after this
                        Took::Op(y, _) if y != *x => !shared.is_beside(&y),
                        by => by.is_before(dag, x, i),
                    })
                };
                let all = || eff.take.iter().chain(&eff.left);
                let unsure = self.by_definition
                    || all().any(|m| st.stirred.contains(m))
                    || (*restored && shared.moves && all().any(known));
                if unsure {
                    let found = self.found(x);
                    if found.deleted(i, n) {
                        return None;
                    }
                    eff.take.retain(|m| !found.deleted(i, m));
                } else {
                    if known(n) {
                        return None;
                    }
                    eff.take.retain(|m| !known(m));
                }
                if beside {
                    return Some(DeleteEffect::default());
                }
                let acting = self.acting.entry(*n).or_default();
                let beside = acting.iter().filter(|(y, _)| shared.is_beside(y));
                eff.one_with = beside.map(|(y, j)| Took::Op(*y, *j)).collect();
                if whole && !acting.contains(&(*x, i)) {
                    acting.push((*x, i));
                    let classes = eff.one_with.iter().map(|o| st.one(*o));
                    *late |= *restored && classes.collect::<HashSet<_>>().len() > 1;
                }
                Some(eff)
            };
            st.apply(dag, e, &mut decide, rules.counts);
            shared.end();
        }
    }

    /// The accepted entries of the past of `x` that are neither `last` nor
    /// in its past, in log order, where all of them descend from `last`.
    fn since(&self, last: &EntryId, x: &EntryId) -> Option<Vec<EntryId>> {
        let mut out = Vec::new();
        let mut seen: HashSet<EntryId> = HashSet::new();
        let mut walk = self.dag.parents(x).to_vec();
        while let Some(y) = walk.pop() {
            if y == *last || !seen.insert(y) || self.dag.is_ancestor(&y, last) {
                continue;
            }
            if !self.dag.is_ancestor(last, &y) {
                return None;
            }
            walk.extend(self.dag.parents(&y));
            if self.blank.accepted.contains(&y) {
                out.push(y);
            }
        }
        out.sort_by_key(|y| self.dag.position(y));
        self.dag.is_ancestor(last, x).then_some(out)
    }

    /// What the deletes of the entry `x` found, from the state of its past.
    fn found(&mut self, x: &EntryId) -> Rc<Found> {
        if let Some(found) = self.found.get(x) {
            return found.clone();
        }
        let before = self.past.take().filter(|_| !self.by_definition);
        let since = before.and_then(|(last, st)| Some((st, self.since(&last, x)?)));
        let (mut past, rest) = since.unwrap_or_else(|| {
            let past = self.dag.ancestors(x);
            let past = self.accepted.iter().filter(|y| past.contains(*y));
            (self.blank(), past.copied().collect())
        });
        self.apply(&mut past, &rest, false);
        let mut found = Found::default();
        let mut decide = |st: &State, i: u32, n: &NodeId, beside: bool| {
            for m in st.subtree(n) {
                let deleted = st.nodes.get(&m).is_some_and(|n| n.deleted);
                found.note(i, m, deleted);
            }
            st.alone(i, n, beside)
        };
        let e = self.dag.get(x).expect("entry");
        let restores = |op: &SpaceOp| matches!(op.body(), SpaceOpBody::Restore { .. });
        past.restored |= e.ops().iter().any(restores);
        past.st.apply(self.dag, e, &mut decide, self.rules.counts);
        // kept only where something may go on from it
        self.past = (!self.dag.children(x).is_empty()).then_some((*x, past));
        let found = Rc::new(found);
        self.found.insert(*x, found.clone());
        found
    }
}

/// Whether an entry's author was an admin or the owner in its causal past,
/// from the valid entries alone: the genesis counts whole, and for another
/// a valid entry that it descends from gave them the role.
fn admin_by_definition(dag: &Dag<SpaceEntry>, valid: &HashSet<EntryId>, x: &EntryId) -> bool {
    let Some(e) = dag.get(x) else { return false };
    let gives = |y: &EntryId| {
        let ops = dag.get(y).into_iter().flat_map(|e| e.ops());
        ops.into_iter().any(|op| {
            matches!(op.body(), SpaceOpBody::AddMember { identity, role, .. }
                if *identity == e.author() && *role >= ADMIN)
        })
    };
    let past = dag.ancestors(x);
    e.is_genesis() || valid.iter().any(|y| past.contains(y) && gives(y))
}

/// The owner the space's own genesis names, which comes first in log order.
fn owner_in(dag: &Dag<SpaceEntry>) -> Option<IdentityId> {
    let genesis = dag.log_order().first().and_then(|x| dag.get(x))?;
    genesis.ops().iter().find_map(|op| match op.body() {
        SpaceOpBody::AddMember { identity, role, .. } if genesis.is_genesis() && *role == OWNER => {
            Some(*identity)
        }
        _ => None,
    })
}

/// The chain from `m` up to `n`, if `m` is `n` or beneath it: a placeless
/// node is beneath no other.
fn chain_to(
    parent: &HashMap<NodeId, NodeId>,
    rules: &Rules,
    m: &NodeId,
    n: &NodeId,
) -> Option<Vec<NodeId>> {
    let mut chain = vec![*m];
    let mut cur = *m;
    while cur != *n {
        if rules.placeless(&cur) {
            return None;
        }
        cur = *parent.get(&cur)?;
        chain.push(cur);
        if chain.len() > parent.len() + 2 {
            return None;
        }
    }
    Some(chain)
}

impl State {
    /// An empty state (only the root).
    pub fn new(profile: Profile) -> State {
        State {
            profile,
            nodes: HashMap::new(),
            children: HashMap::new(),
            registry: HashMap::new(),
            reach: BTreeMap::new(),
            accepted: HashSet::new(),
            rejected: HashSet::new(),
            applied: Vec::new(),
            downs: HashSet::new(),
            carried: HashMap::new(),
            placeless: HashMap::new(),
            by_kind: HashMap::new(),
            deleting: HashSet::new(),
            flagging: HashSet::new(),
            moving: HashSet::new(),
            moved: HashSet::new(),
            moves: Vec::new(),
            deletes_of: HashMap::new(),
            stirred: HashSet::new(),
            same: HashMap::new(),
        }
    }

    /// The state a successor starts from: a canonical state
    /// (`state.md#canonical-state`), read back. Every node it records is
    /// carried, under the id, creator, position, values and rank it had,
    /// and so is every reach node it records. A record that cannot be read
    /// fails the whole, and so does one that is not, byte for byte, the
    /// canonical state of the state it describes
    /// (`state.md#canonical-state`, "Exact or refused").
    pub fn from_canonical(profile: Profile, canonical: &Record) -> Result<State, crate::Error> {
        let bad = crate::Error::Malformed("canonical state");
        if canonical.opt_uint(0)? != Some(CANONICAL_STATE) {
            return Err(bad);
        }
        let mut st = State::new(profile);
        let id16 = |v: &Value| -> Option<NodeId> { v.as_bytes()?.try_into().ok() };
        let id32 = |v: &Value| -> Option<EntryId> { v.as_bytes()?.try_into().ok() };
        let fields_of = |r: &Record| -> Result<BTreeMap<u64, Vec<FieldValue>>, crate::Error> {
            let mut out = BTreeMap::new();
            for f in r.opt_list(5)?.unwrap_or(&[]) {
                let f = f.as_record().ok_or(bad.clone())?;
                let key = f.uint(1)?;
                let mut vals: Vec<FieldValue> = Vec::new();
                for v in f.list(2)? {
                    let v = v.as_record().ok_or(bad.clone())?;
                    let entry = v.get(1).and_then(id32).ok_or(bad.clone())?;
                    // The place of the op that wrote it is not recorded:
                    // values of one entry keep the order they are listed in.
                    let op = vals.iter().filter(|x| x.entry == entry).count() as u32;
                    vals.push(FieldValue {
                        entry,
                        op,
                        value: v.get(2).cloned(),
                    });
                }
                // as a state computed from entries holds them, so that a
                // list out of order is not written back the same
                vals.sort_by_key(|a| (a.entry, a.op));
                out.insert(key, vals);
            }
            Ok(out)
        };
        let mut seen: HashSet<NodeId> = HashSet::new();
        let mut numbers: Vec<u64> = Vec::new();
        for r in canonical.opt_list(1)?.unwrap_or(&[]) {
            let r = r.as_record().ok_or(bad.clone())?;
            let id = r.get(1).and_then(id16).ok_or(bad.clone())?;
            if id == ROOT || !seen.insert(id) {
                return Err(bad);
            }
            let fields = fields_of(r)?;
            let Some(kind) = r.get(2) else {
                // a reach node: fields 1 and 5 alone
                st.reach.insert(id, fields);
                continue;
            };
            let kind = NodeKind::from_value(kind).ok_or(bad.clone())?;
            let parent = r.get(3).and_then(id16).ok_or(bad.clone())?;
            let writer = r.get(7).and_then(id32).ok_or(bad.clone())?;
            let creator = r.get(9).and_then(id32).ok_or(bad.clone())?;
            let rank = r.uint(10)?;
            // where it arrived in the order of arrivals: left out where it
            // is its rank, and so never given equal to it
            let arrival = match r.opt_uint(12)? {
                Some(a) if a == rank => return Err(bad),
                Some(a) => a,
                None => rank,
            };
            // the delete that took it, if it is deleted; or, for a node a
            // delete conflict kept, the delete that yielded there, so that
            // a restore of it brings back what that delete took beneath it
            let number = Some(r.uint(6)?).filter(|t| *t != 0);
            if let Some(t) = number.filter(|t| !numbers.contains(t)) {
                numbers.push(t);
            }
            let delete_conflict = r.opt_bool(8)?.unwrap_or(false);
            // left out where it is not, as writing it again below tells
            let taken_down = r.opt_bool(13)?.unwrap_or(false);
            let took = number.filter(|_| !delete_conflict);
            let carried = |k: u64, beside: bool| Mark {
                by: Arc::new(Took::Carried(k)),
                // the topmost with its number, which are told below
                of: id,
                beside,
            };
            let author_owned = fields.get(&AUTHOR_OWNED_FIELD).is_some_and(|vs| {
                vs.iter()
                    .any(|v| v.value.as_ref().and_then(|x| x.as_uint()) == Some(1))
            });
            st.registry.insert(
                id,
                Meta {
                    kind,
                    created_in: writer,
                    creator,
                    author_owned,
                },
            );
            st.children.entry(parent).or_default().insert(id);
            st.nodes.insert(
                id,
                Node {
                    id,
                    kind,
                    parent,
                    name: r.opt_text(4)?.unwrap_or("").to_owned(),
                    fields,
                    deleted: took.is_some(),
                    delete_conflict,
                    taken_down,
                    position_writer: writer,
                    creator,
                    // Carried: the entry that made it is in an earlier
                    // space. Nothing here names it, and its rank says
                    // where it comes.
                    created_in: writer,
                    created: r.opt_uint(11)?,
                    created_op: 0,
                    arrived: Arrived::Carried(arrival),
                    took: took.map(|k| carried(k, false)).into_iter().collect(),
                    // a delete written beside has no number: it took nothing
                    left: match (delete_conflict, number) {
                        (false, _) => Vec::new(),
                        (true, None) => vec![carried(0, true)],
                        (true, Some(k)) => vec![carried(k, false)],
                    },
                    down_by: None,
                },
            );
            st.carried.insert(id, rank);
            st.index(id, kind);
        }
        // in the order they were created
        for of_kind in st.by_kind.values_mut() {
            of_kind.sort_by_key(|n| (st.carried[n], *n));
        }
        // The deletes are numbered from 1 in the order the records list the
        // first node each took: what a state computed from entries numbers.
        if numbers != (1..=numbers.len() as u64).collect::<Vec<_>>() {
            return Err(bad);
        }
        // Every parent is a node it records, or the root, and no node is
        // its own ancestor: what a tree computed from entries always is.
        // A placeless one is under the root. On the way up, the topmost node
        // with a node's delete number is the one that delete is of.
        let mut of: Vec<(NodeId, NodeId, Arc<Took>)> = Vec::new();
        for n in st.nodes.values() {
            if n.parent != ROOT && placeless_kind(profile, n.kind) {
                return Err(bad);
            }
            let by = n.numbered();
            let mut top = n.id;
            let mut cur = n.parent;
            let mut steps = 0;
            while cur != ROOT {
                let Some(p) = st.nodes.get(&cur) else {
                    return Err(bad);
                };
                steps += 1;
                if cur == n.id || steps > st.nodes.len() {
                    return Err(bad);
                }
                if by.is_some() && p.numbered() == by {
                    top = cur;
                }
                cur = p.parent;
            }
            of.extend(by.map(|by| (n.id, top, by.clone())));
        }
        for (n, top, by) in of {
            if n == top {
                st.deletes_of.insert(n, vec![by]);
            }
            let n = st.nodes.get_mut(&n).expect("a node");
            for m in n.took.iter_mut().chain(&mut n.left) {
                m.of = top;
            }
        }
        // Exact or refused (D155): what it describes, written again, is it
        // byte for byte. This refuses every record no device writes:
        // records or values out of order, two for one id, a field left
        // out that is always written or written where it is left out,
        // ranks, arrivals or delete numbers not counted as they are.
        if st.canonical().encode() != canonical.encode() {
            return Err(bad);
        }
        Ok(st)
    }

    /// The same state with no entry of this space applied yet: what a
    /// successor starts from, as [`State::from_canonical`] reads it.
    fn initial_copy(&self) -> State {
        State {
            profile: self.profile,
            nodes: self.nodes.clone(),
            children: self.children.clone(),
            registry: self.registry.clone(),
            reach: self.reach.clone(),
            accepted: HashSet::new(),
            rejected: HashSet::new(),
            applied: Vec::new(),
            downs: HashSet::new(),
            carried: self.carried.clone(),
            placeless: self.placeless.clone(),
            by_kind: self.by_kind.clone(),
            deleting: HashSet::new(),
            flagging: HashSet::new(),
            moving: HashSet::new(),
            moved: HashSet::new(),
            moves: Vec::new(),
            deletes_of: self.deletes_of.clone(),
            stirred: HashSet::new(),
            same: HashMap::new(),
        }
    }

    /// Leaves out the reach node of every identity but `named`: what the
    /// state at a cut does for those a successor's genesis does not name,
    /// since someone who is not there could never empty it
    /// (`spaces.md#the-successor`).
    pub fn keep_reach_of(&mut self, named: &[IdentityId]) {
        let keep: HashSet<NodeId> = named.iter().map(reach_node_id).collect();
        self.reach.retain(|id, _| keep.contains(id));
    }

    /// Whether a node came with the space's initial state.
    pub fn is_carried(&self, node: &NodeId) -> bool {
        self.carried.contains_key(node)
    }

    /// Where the initial state ranked a node it carried.
    pub fn carried_rank(&self, node: &NodeId) -> Option<u64> {
        self.carried.get(node).copied()
    }

    /// The node of the id `id`, if there is one. A node has one id: field
    /// 5 of a `create`, the ids a node posted again had had, is retired
    /// (D106), and names nothing.
    pub fn now_called(&self, id: &NodeId) -> Option<NodeId> {
        self.nodes.contains_key(id).then_some(*id)
    }

    /// The profile.
    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Computes the state of the `valid` entries of `dag`. In a group, who
    /// was an admin when is worked out from them by the definition: a
    /// space says so from how it judged them ([`State::compute_from`]).
    pub fn compute(profile: Profile, dag: &Dag<SpaceEntry>, valid: &HashSet<EntryId>) -> State {
        let counts = |x: &EntryId| admin_by_definition(dag, valid, x);
        State::compute_with(profile, None, dag, valid, &counts, false)
    }

    /// Computes the state of the `valid` entries of `dag`, starting from
    /// `initial`: a successor's initial state, whose nodes need no
    /// `create` and whose values every entry here descends from. `counts`
    /// says whether an entry's word on a group's settings counts.
    pub fn compute_from(
        profile: Profile,
        initial: Option<&State>,
        dag: &Dag<SpaceEntry>,
        valid: &HashSet<EntryId>,
        counts: Counts<'_>,
    ) -> State {
        State::compute_with(profile, initial, dag, valid, counts, false)
    }

    /// [`State::compute`], from `initial`, with each delete decided on its
    /// own by the definition, to test the faster way against.
    #[doc(hidden)]
    pub fn compute_by_definition(
        profile: Profile,
        initial: Option<&State>,
        dag: &Dag<SpaceEntry>,
        valid: &HashSet<EntryId>,
    ) -> State {
        let counts = |x: &EntryId| admin_by_definition(dag, valid, x);
        State::compute_with(profile, initial, dag, valid, &counts, true)
    }

    fn compute_with(
        profile: Profile,
        initial: Option<&State>,
        dag: &Dag<SpaceEntry>,
        valid: &HashSet<EntryId>,
        counts: Counts<'_>,
        by_definition: bool,
    ) -> State {
        let mut st = match initial {
            Some(i) => i.initial_copy(),
            None => State::new(profile),
        };
        // where the carried nodes are before anything here moves them
        let base: Vec<(NodeId, NodeId)> = st.nodes.values().map(|n| (n.id, n.parent)).collect();
        let order: Vec<EntryId> = dag
            .log_order()
            .iter()
            .filter(|x| valid.contains(*x))
            .copied()
            .collect();
        // pass 1: acceptance
        for x in &order {
            let e = dag.get(x).expect("entry");
            if st.accept(dag, e, counts) {
                st.accepted.insert(*x);
            } else {
                st.rejected.insert(*x);
            }
        }
        let accepted: Vec<EntryId> = order
            .iter()
            .filter(|x| st.accepted.contains(*x))
            .copied()
            .collect();
        let rules = Rules {
            profile,
            placeless: st.placeless.clone(),
            downs: st.downs.clone(),
            counts,
        };
        // pass 2: application, each delete decided as its turn comes, so
        // that what one takes is let go before the next is worked out
        let mut merge = Merge {
            dag,
            rules: &rules,
            base: &base,
            accepted: &accepted,
            blank: &st,
            by_definition,
            found: HashMap::new(),
            past: None,
            acting: HashMap::new(),
        };
        merge.whole()
    }

    fn index(&mut self, id: NodeId, kind: NodeKind) {
        if placeless_kind(self.profile, kind) {
            self.placeless.insert(id, kind);
            self.by_kind.entry(kind).or_default().push(id);
        }
    }

    /// The nodes of a [placeless kind](State::is_placeless), deleted or not
    /// and wherever they are, in the order they were created: by rank
    /// (`state.md#canonical-state`, field 10), the nodes an initial state
    /// carried first, then by log order, and within an entry by the order
    /// of its ops. Of any other kind, none.
    pub fn of_kind(&self, kind: &NodeKind) -> impl Iterator<Item = &Node> {
        let ids = self.by_kind.get(kind).into_iter().flatten();
        ids.filter_map(|n| self.nodes.get(n))
    }

    /// Whether a node is placeless: beneath no other node, wherever it was
    /// put.
    pub fn is_placeless(&self, node: &NodeId) -> bool {
        self.placeless.contains_key(node)
    }

    /// Applies an entry that descends from every entry already applied
    /// (and is valid); `counts` says whether its word on a group's settings
    /// counts. Returns whether it was accepted for state.
    pub fn append(&mut self, dag: &Dag<SpaceEntry>, e: &SpaceEntry, counts: Counts<'_>) -> bool {
        if !self.accept(dag, e, counts) {
            self.rejected.insert(e.id());
            return false;
        }
        self.accepted.insert(e.id());
        // Nothing is concurrent with it, and the state so far is the state
        // of its causal past: each of its deletes takes what is beneath
        // the node when its turn comes, the ops before it in the entry
        // applied.
        self.apply(dag, e, &mut State::alone, counts);
        true
    }

    /// Takes in a valid entry that does not descend from every entry
    /// applied, touching only the nodes it touches (`state.md#cost`),
    /// where that gives what computing the state again would. Returns
    /// whether it did; if not, the state is to be computed again.
    ///
    /// Nothing applied may descend from it. Then:
    ///
    /// - whether it is accepted turns on its causal past alone, and so does
    ///   whether each other entry is;
    /// - a `set` supersedes the values of its own past and is superseded by
    ///   what descends from it, which nothing here does, so a field's
    ///   values are its values less those its past wrote, and its own;
    /// - a node it creates is named by nothing else here;
    /// - a delete concurrent with it takes what it took, unless the entry
    ///   names what is beneath that delete's node in the delete's past:
    ///   then it is left to the whole computation;
    /// - its moves, and each move after it in log order, are taken back and
    ///   made again in log order (Kleppmann et al.), unless a `delete` or a
    ///   `restore` after it would have read the tree it changed;
    /// - its deletes are worked out against the tree as it stood at its
    ///   place, where no concurrent entry before it moves, and with no
    ///   delete or restore after it whose order against them would matter.
    pub fn insert(&mut self, dag: &Dag<SpaceEntry>, e: &SpaceEntry, counts: Counts<'_>) -> bool {
        let id = e.id();
        let Some(at) = dag.position(&id) else {
            return false;
        };
        let order = dag.log_order();
        // everything before the first entry outside its past is in it
        let past_ends = dag.prefix()[at].min(at);
        let past = dag.past(dag.parents(&id));
        let before: Vec<EntryId> = order[past_ends..at]
            .iter()
            .filter(|y| self.accepted.contains(*y) && !past.contains(y))
            .copied()
            .collect();
        let after: Vec<EntryId> = order[at + 1..]
            .iter()
            .filter(|y| self.accepted.contains(*y))
            .copied()
            .collect();
        // a new entry has nothing after it; one that became valid late may,
        // and what was refused for want of it would be taken now
        if !dag.children(&id).is_empty() {
            let judged = |y: &EntryId| self.accepted.contains(y) || self.rejected.contains(y);
            if dag.descendants(&id).iter().any(judged) {
                return false;
            }
        }
        // what takes a node down or puts it back is worked out by its place
        // alone, and touches nothing
        let has = |f: &dyn Fn(&SpaceOpBody) -> bool| {
            let mut ops = e.ops().iter().map(|op| op.body());
            ops.any(|b| f(b) && !self.takes_down(dag, &e.author(), b))
        };
        let moves = has(&|b| matches!(b, SpaceOpBody::Move { .. }));
        let restores = has(&|b| matches!(b, SpaceOpBody::Restore { .. }));
        let deletes = has(&|b| matches!(b, SpaceOpBody::Delete { beside: false, .. }));
        let flags = restores || has(&|b| matches!(b, SpaceOpBody::Delete { .. }));
        if (flags && after.iter().any(|y| self.flagging.contains(y)))
            || (deletes && before.iter().any(|y| self.moving.contains(y)))
            || (moves && after.iter().any(|y| self.flagging.contains(y)))
        {
            return false;
        }
        // a delete or a restore beside another that has to do with the same
        // nodes: which was there for which is told from all of them
        let targets = |e: &SpaceEntry| -> Vec<NodeId> {
            let named = e.ops().iter().filter_map(|op| match op.body() {
                SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node } => Some(*node),
                _ => None,
            });
            named.collect()
        };
        if flags {
            let own = targets(e);
            for y in before.iter().filter(|y| self.flagging.contains(*y)) {
                let theirs = targets(dag.get(y).expect("entry"));
                if !self.apart(&own, &theirs) {
                    return false;
                }
            }
        }
        if !self.accept(dag, e, counts) {
            self.rejected.insert(id);
            return true;
        }
        let concurrent = || before.iter().chain(&after);
        let deleting: Vec<&EntryId> = concurrent()
            .filter(|y| self.deleting.contains(*y))
            .collect();
        let rules = (deletes || !deleting.is_empty()).then(|| Rules {
            profile: self.profile,
            placeless: self.placeless.clone(),
            downs: self.downs.clone(),
            counts,
        });
        if let Some(rules) = &rules {
            let touches = rules.touches(&id, e);
            for d in deleting {
                // where its own moves put things is not read here
                if self.moving.contains(d) {
                    return false;
                }
                let ops = dag.get(d).expect("entry").ops().iter().zip(0u32..);
                let targets = ops.filter_map(|(op, i)| match op.body() {
                    SpaceOpBody::Delete {
                        node,
                        beside: false,
                    } if !self.downs.contains(&(*d, i)) => Some(*node),
                    _ => None,
                });
                for n in targets {
                    let meets = |z: &NodeId| self.beneath_in_past_of(dag, rules, z, d, &n);
                    if touches.iter().any(|z| meets(z) != Some(false)) {
                        return false;
                    }
                }
            }
        }
        self.accepted.insert(id);
        // the tree as it stood at its place: each move after it taken back
        let mut redo = Vec::new();
        if moves || restores || deletes {
            let first = self
                .moves
                .partition_point(|r| dag.position(&r.entry).is_some_and(|p| p < at));
            redo = self.moves.split_off(first);
            for r in redo.iter().rev() {
                self.unmove(r);
            }
        }
        let effects = match rules.as_ref().filter(|_| deletes) {
            Some(rules) => {
                let named: HashSet<NodeId> = concurrent()
                    .flat_map(|y| rules.touches(y, dag.get(y).expect("entry")))
                    .collect();
                self.effects_of(dag, rules, e, &named)
            }
            None => Vec::new(),
        };
        let mut sure = true;
        let mut decide = |st: &State, op: u32, n: &NodeId, _: bool| {
            let found = effects.iter().find(|(o, _)| *o == op);
            let eff = found.map(|(_, eff)| eff.clone()).unwrap_or_default();
            let mut all = eff.take.iter();
            let clear =
                |m: &NodeId| !st.stirred.contains(m) && st.nodes.get(m).is_none_or(|n| !n.deleted);
            sure &= clear(n) && all.all(clear) && eff.left.iter().all(clear);
            Some(eff)
        };
        self.apply(dag, e, &mut decide, counts);
        // whether anything was deleted already is told from its own past
        if !sure {
            return false;
        }
        // and made again after it, in log order
        for mut r in redo {
            r.was = self.move_node(r.entry, r.op, &r.node, &r.parent, &r.name);
            self.moves.push(r);
        }
        // `apply` put it last: it goes where log order has it
        let last = self.applied.pop().expect("just applied");
        let before = |x: &EntryId| dag.position(x).is_some_and(|p| p < at);
        let place = self.applied.partition_point(before);
        self.applied.insert(place, last);
        // the placeless nodes it made, in the order they were made
        let made = e.ops().iter().filter_map(|op| match op.body() {
            SpaceOpBody::Create { kind, .. } if placeless_kind(self.profile, *kind) => Some(*kind),
            _ => None,
        });
        let made: HashSet<NodeKind> = made.collect();
        for kind in made {
            let rank = |n: &NodeId| match (self.carried.get(n), self.nodes.get(n)) {
                (Some(r), _) => (0, *r as usize, 0),
                (None, Some(n)) => (
                    1,
                    dag.position(&n.created_in).unwrap_or(usize::MAX),
                    n.created_op,
                ),
                (None, None) => (2, 0, 0),
            };
            let mut of_kind = self.by_kind.remove(&kind).unwrap_or_default();
            of_kind.sort_by_key(|n| (rank(n), *n));
            self.by_kind.insert(kind, of_kind);
        }
        true
    }

    fn kind_of(&self, n: &NodeId, local: &HashMap<NodeId, Meta>) -> Option<NodeKind> {
        local
            .get(n)
            .or_else(|| self.registry.get(n))
            .map(|m| m.kind)
    }

    /// Whether an op of `author`'s takes a node down, or puts it back
    /// (`state.md#what-the-owner-takes-down`): the space's owner's `delete`
    /// or `restore` of an author-owned node that somebody else created.
    fn takes_down(&self, dag: &Dag<SpaceEntry>, author: &IdentityId, op: &SpaceOpBody) -> bool {
        let (SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node }) = op else {
            return false;
        };
        let made = self.registry.get(node);
        made.is_some_and(|m| m.author_owned && m.creator != *author)
            && owner_in(dag) == Some(*author)
    }

    /// Whether an entry is accepted for state; registers its nodes if so.
    ///
    /// A reach node is in no registry, so every op that names one is
    /// refused as naming a node that was never created, but one: its own
    /// identity's `set`.
    fn accept(&mut self, dag: &Dag<SpaceEntry>, e: &SpaceEntry, counts: Counts<'_>) -> bool {
        let id = e.id();
        let own_reach = reach_node_id(&e.author());
        let mut local: HashMap<NodeId, Meta> = HashMap::new();
        let known = |n: &NodeId, local: &HashMap<NodeId, Meta>, reg: &HashMap<NodeId, Meta>| {
            *n == ROOT
                || local.contains_key(n)
                || reg.get(n).is_some_and(|m| {
                    // a carried node's maker is in an earlier space, and
                    // everything here descends from it
                    !dag.contains(&m.created_in) || dag.is_ancestor_or_self(&m.created_in, &id)
                })
        };
        let owned_ok =
            |n: &NodeId, local: &HashMap<NodeId, Meta>, reg: &HashMap<NodeId, Meta>| match local
                .get(n)
                .or_else(|| reg.get(n))
            {
                Some(m) => !m.author_owned || m.creator == e.author(),
                None => false,
            };
        let mut downs: Vec<(EntryId, u32)> = Vec::new();
        for (i, op) in e.ops().iter().enumerate() {
            let down = self.takes_down(dag, &e.author(), op.body());
            let ok = match op.body() {
                SpaceOpBody::Create {
                    kind,
                    parent,
                    name,
                    fields,
                } => {
                    // A kind is not like an op: a `create` is accepted
                    // whatever its kind and wherever it puts the node
                    // (`state.md#operations`). What a kind means, and
                    // where, is for whoever shows the space to say.
                    let names = node_field(self.profile, *kind).map(|f| fields.get(f));
                    // A field key is an integer, below 2^60, though a
                    // record's own keys may be larger: a larger one
                    // violates the profile (`state.md#nodes`).
                    let keys = fields.iter().all(|(k, _)| *k <= MAX_FIELD_KEY);
                    let names_fit = name_fields(self.profile, *kind)
                        .iter()
                        .all(|f| !overlong_name(fields.get(*f)));
                    // only a folder, a file and a link have a name (D264)
                    let ok = keys
                        && names_fit
                        && (name.is_empty() || !unnamed_kind(self.profile, *kind))
                        && known(parent, &local, &self.registry)
                        && names
                            .is_none_or(|v| names_known(v, |n| known(n, &local, &self.registry)));
                    let owned = fields.get(AUTHOR_OWNED_FIELD).and_then(|v| v.as_uint()) == Some(1)
                        // where its fields do not count, it has none
                        && (!self.admins_fields(*kind) || counts(&id));
                    local.insert(
                        derived_id(&id, i),
                        Meta {
                            kind: *kind,
                            created_in: id,
                            creator: e.author(),
                            author_owned: owned,
                        },
                    );
                    ok
                }
                SpaceOpBody::Set { node, .. } if *node == own_reach => true,
                SpaceOpBody::Set {
                    node, key, value, ..
                } => {
                    let field = self
                        .kind_of(node, &local)
                        .and_then(|k| node_field(self.profile, k));
                    let kind = self.kind_of(node, &local);
                    let named = kind.is_some_and(|k| name_fields(self.profile, k).contains(key));
                    *node != ROOT
                        // whose a node is, its `create` settled
                        // (`profiles.md#shared-rules-normative`)
                        && *key != AUTHOR_OWNED_FIELD
                        && !(named && overlong_name(value.as_ref()))
                        && known(node, &local, &self.registry)
                        && owned_ok(node, &local, &self.registry)
                        && (field != Some(*key)
                            || names_known(value.as_ref(), |n| known(n, &local, &self.registry)))
                }
                // it yields to nothing, so one written beside means nothing
                SpaceOpBody::Delete { beside: true, .. } if down => false,
                SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node } => {
                    *node != ROOT
                        && known(node, &local, &self.registry)
                        && (down || owned_ok(node, &local, &self.registry))
                }
                SpaceOpBody::Move { node, parent, name } => {
                    let unnamed = self
                        .kind_of(node, &local)
                        .is_some_and(|k| unnamed_kind(self.profile, k));
                    *node != ROOT
                        && (name.is_empty() || !unnamed)
                        && known(node, &local, &self.registry)
                        && known(parent, &local, &self.registry)
                        && owned_ok(node, &local, &self.registry)
                }
                SpaceOpBody::Unknown { number } => number.is_none_or(|n| n < 32),
                _ => true,
            };
            if !ok {
                return false;
            }
            if down {
                downs.push((id, i as u32));
            }
        }
        self.downs.extend(downs);
        for (i, op) in e.ops().iter().enumerate() {
            if let SpaceOpBody::Create { kind, .. } = op.body() {
                self.index(derived_id(&id, i), *kind);
            }
        }
        self.registry.extend(local);
        true
    }

    /// Whether the fields a `create` of this kind gives count only if its
    /// author was an admin or the owner (`profiles.md#group`).
    fn admins_fields(&self, kind: NodeKind) -> bool {
        self.profile == GROUP && placeless_kind(self.profile, kind)
    }

    /// The nodes beneath `n` (and `n`) in the current tree, which a
    /// placeless node never is.
    fn subtree(&self, n: &NodeId) -> Vec<NodeId> {
        let mut out = vec![*n];
        let mut i = 0;
        while i < out.len() {
            if let Some(cs) = self.children.get(&out[i]) {
                out.extend(cs.iter().filter(|c| !self.is_placeless(c)));
            }
            i += 1;
        }
        out
    }

    /// What a delete of `n` does where nothing is concurrent with it and
    /// this is the state of its past: it takes what is beneath the node and
    /// not deleted already.
    fn alone(&self, _: u32, n: &NodeId, beside: bool) -> Option<DeleteEffect> {
        let deleted = |m: &NodeId| self.nodes.get(m).is_some_and(|m| m.deleted);
        if deleted(n) {
            return None;
        }
        let mut eff = DeleteEffect::default();
        if !beside {
            eff.take = self.subtree(n);
            eff.take.retain(|m| !deleted(m));
        }
        Some(eff)
    }

    /// The effect of the delete of `n` that is the op at place `at` of the
    /// entry `d`, by the definition
    /// (`state.md#deletion-yields-to-concurrent-work`), were nothing there
    /// deleted already.
    fn delete_effect(
        dag: &Dag<SpaceEntry>,
        accepted: &[EntryId],
        base: &[(NodeId, NodeId)],
        rules: &Rules,
        (d, at): (&EntryId, usize),
        n: &NodeId,
    ) -> DeleteEffect {
        let past = dag.ancestors(d);
        let parent = State::positions_before(dag, accepted, base, rules, d, at);
        let beneath = |m: &NodeId| chain_to(&parent, rules, m, n);
        let mut sub: Vec<NodeId> = parent
            .keys()
            .copied()
            .filter(|m| beneath(m).is_some())
            .collect();
        if !sub.contains(n) {
            sub.push(*n);
        }
        // ops of concurrent accepted entries that touch a node of the
        // subtree touch it and everything above it, up to n
        let mut touched: HashSet<NodeId> = HashSet::new();
        for c in accepted {
            if c == d || past.contains(c) || dag.is_ancestor(d, c) {
                continue;
            }
            // and a restore of one touches what is beneath that too
            for z in rules.restores(c, dag.get(c).expect("entry")) {
                if beneath(&z).is_some() {
                    let under = |m: &&NodeId| chain_to(&parent, rules, m, &z).is_some();
                    touched.extend(sub.iter().filter(under).copied());
                }
            }
            for z in rules.touches(c, dag.get(c).expect("entry")) {
                if let Some(chain) = beneath(&z) {
                    touched.extend(chain);
                }
            }
        }
        let sub = sub.into_iter().map(|m| (m, false)).collect();
        DeleteEffect::of(sub, n, |m| touched.contains(m))
    }

    /// Where nodes are in the causal past of the entry `d` and after the
    /// ops before place `at` in it, from where the carried nodes were.
    fn positions_before(
        dag: &Dag<SpaceEntry>,
        accepted: &[EntryId],
        base: &[(NodeId, NodeId)],
        rules: &Rules,
        d: &EntryId,
        at: usize,
    ) -> HashMap<NodeId, NodeId> {
        let past = dag.ancestors(d);
        let mut parent: HashMap<NodeId, NodeId> = base.iter().copied().collect();
        let before = accepted.iter().filter(|x| past.contains(*x));
        for (x, ops) in before.map(|x| (x, usize::MAX)).chain([(d, at)]) {
            let e = dag.get(x).expect("entry");
            for (i, op) in e.ops().iter().enumerate().take(ops) {
                let Some((n, p)) = puts(&rules.placeless, x, i, op.body()) else {
                    continue;
                };
                let moves = matches!(op.body(), SpaceOpBody::Move { .. });
                if !moves || !would_cycle(&parent, &n, &p) {
                    parent.insert(n, p);
                }
            }
        }
        parent
    }

    fn is_beneath(&self, m: &NodeId, n: &NodeId) -> bool {
        let mut cur = *m;
        let mut steps = 0;
        loop {
            if cur == *n {
                return true;
            }
            match self.nodes.get(&cur) {
                Some(node) => cur = node.parent,
                None => return false,
            }
            steps += 1;
            if steps > self.nodes.len() + 1 {
                return false;
            }
        }
    }

    fn set_parent(&mut self, node: NodeId, new_parent: NodeId) {
        if let Some(old) = self.nodes.get(&node).map(|n| n.parent) {
            if let Some(cs) = self.children.get_mut(&old) {
                cs.remove(&node);
            }
        }
        self.children.entry(new_parent).or_default().insert(node);
    }

    /// Applies an accepted entry's ops in their order. `decide` says what
    /// each of its deletes does, decided against the whole set, when its
    /// turn comes: [`State::alone`] where nothing is concurrent with the
    /// entry.
    /// What of it does not count on a group's settings does nothing.
    fn apply(
        &mut self,
        dag: &Dag<SpaceEntry>,
        e: &SpaceEntry,
        decide: Decide<'_>,
        counts: Counts<'_>,
    ) {
        let id = e.id();
        // The entry's past is the same for all its ops. Whether an entry
        // that left a value is in it is asked once; a field's standing
        // values are gone through at its first plain `set` here, after
        // which only this entry's own values, at the end, are superseded;
        // and a field is put in order once, when the ops are done.
        let mut in_past: HashMap<EntryId, bool> = HashMap::new();
        let mut settled: HashMap<(NodeId, u64), usize> = HashMap::new();
        let mut set: HashSet<(NodeId, u64)> = HashSet::new();
        // asked once, and only where something here turns on it
        let mut admins: Option<bool> = None;
        for (i, op) in e.ops().iter().enumerate() {
            let i = i as u32;
            if admins_word(self.profile, &self.placeless, op.body())
                && !*admins.get_or_insert_with(|| counts(&id))
            {
                continue;
            }
            match op.body() {
                SpaceOpBody::Create {
                    kind, name, fields, ..
                } => {
                    let nid = derived_id(&id, i as usize);
                    let (_, parent) =
                        puts(&self.placeless, &id, i as usize, op.body()).expect("a create");
                    let has_them =
                        !self.admins_fields(*kind) || *admins.get_or_insert_with(|| counts(&id));
                    let fields = fields
                        .iter()
                        .filter(|_| has_them)
                        .map(|(k, v)| {
                            (
                                *k,
                                vec![FieldValue {
                                    entry: id,
                                    op: i,
                                    value: Some(v.clone()),
                                }],
                            )
                        })
                        .collect();
                    self.children.entry(parent).or_default().insert(nid);
                    self.nodes.insert(
                        nid,
                        Node {
                            id: nid,
                            kind: *kind,
                            parent,
                            name: name.clone(),
                            fields,
                            deleted: false,
                            delete_conflict: false,
                            taken_down: false,
                            position_writer: id,
                            creator: e.author(),
                            created_in: id,
                            created: e.time(),
                            created_op: i,
                            arrived: Arrived::At(id, i),
                            took: Vec::new(),
                            left: Vec::new(),
                            down_by: None,
                        },
                    );
                }
                SpaceOpBody::Set {
                    node,
                    key,
                    value,
                    beside,
                } => {
                    let fields = match self.nodes.get_mut(node) {
                        Some(n) => Some(&mut n.fields),
                        None if *node == reach_node_id(&e.author()) => {
                            Some(self.reach.entry(*node).or_default())
                        }
                        None => None,
                    };
                    if let Some(fields) = fields {
                        let vals = fields.entry(*key).or_default();
                        // one written beside supersedes nothing: its value
                        // is added, and is superseded like any other
                        if !*beside {
                            match settled.get(&(*node, *key)) {
                                // what this entry added since is its own
                                Some(others) => vals.truncate(*others),
                                None => {
                                    vals.retain(|v| {
                                        !*in_past.entry(v.entry).or_insert_with(|| {
                                            // a carried value's entry is in
                                            // an earlier space, and the
                                            // genesis descends from it
                                            !dag.contains(&v.entry)
                                                || dag.is_ancestor_or_self(&v.entry, &id)
                                        })
                                    });
                                    settled.insert((*node, *key), vals.len());
                                }
                            }
                        }
                        set.insert((*node, *key));
                        vals.push(FieldValue {
                            entry: id,
                            op: i,
                            value: value.clone(),
                        });
                    }
                }
                // a placeless node stays at the root
                SpaceOpBody::Move { node, .. } if self.is_placeless(node) => {}
                SpaceOpBody::Move { node, parent, name } => {
                    self.moved.insert(*node);
                    let was = self.move_node(id, i, node, parent, name);
                    self.moves.push(MoveRec {
                        entry: id,
                        op: i,
                        node: *node,
                        parent: *parent,
                        name: name.clone(),
                        was,
                    });
                }
                // The owner's word on somebody else's node: the last in log
                // order stands, and it sets and clears no other flag.
                op @ (SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node })
                    if self.downs.contains(&(id, i)) =>
                {
                    let at = |(x, j): (EntryId, u32)| (dag.position(&x), j);
                    if let Some(n) = self.nodes.get_mut(node) {
                        if n.down_by.is_none_or(|by| at(by) < at((id, i))) {
                            n.taken_down = matches!(op, SpaceOpBody::Delete { .. });
                            n.down_by = Some((id, i));
                        }
                    }
                }
                // A delete of a node that was deleted already when it was
                // written does nothing, beside or not: what was made beneath
                // it since comes back with the restore of the delete that
                // took it.
                SpaceOpBody::Delete { node, beside } => {
                    let Some(eff) = decide(self, i, node, *beside) else {
                        continue;
                    };
                    let by = Arc::new(Took::Op(id, i));
                    let mark = || Mark {
                        by: by.clone(),
                        of: *node,
                        beside: *beside,
                    };
                    if !beside {
                        self.deletes_of.entry(*node).or_default().push(by.clone());
                        for o in &eff.one_with {
                            let (a, b) = (self.one(*o), self.one(*by));
                            if a != b {
                                self.same.insert(b, a);
                            }
                        }
                    }
                    for m in &eff.take {
                        if let Some(n) = self.nodes.get_mut(m) {
                            n.took.push(mark());
                            n.flag();
                        }
                    }
                    self.stirred.extend(eff.left);
                    // one written beside deletes nothing, and flags the
                    // node as one that concurrent work had touched does
                    if *beside || eff.conflict {
                        if let Some(n) = self.nodes.get_mut(node) {
                            n.left.push(mark());
                            n.flag();
                        }
                    }
                }
                SpaceOpBody::Restore { node } => self.restore(dag, node, &id, i),
                _ => {}
            }
        }
        for (node, key) in set {
            let fields = match self.nodes.get_mut(&node) {
                Some(n) => Some(&mut n.fields),
                None => self.reach.get_mut(&node),
            };
            if let Some(vals) = fields.and_then(|f| f.get_mut(&key)) {
                vals.sort_by_key(|a| (a.entry, a.op));
            }
        }
        for (op, i) in e.ops().iter().zip(0u32..) {
            if self.downs.contains(&(id, i)) {
                continue;
            }
            match op.body() {
                SpaceOpBody::Delete { beside, .. } => {
                    if !beside {
                        self.deleting.insert(id);
                    }
                    self.flagging.insert(id);
                }
                SpaceOpBody::Restore { .. } => {
                    self.flagging.insert(id);
                }
                SpaceOpBody::Move { .. } => {
                    self.moving.insert(id);
                }
                _ => {}
            }
        }
        self.applied.push(id);
    }

    /// Of deletes that took the node `m`, in log order, the one its flag is
    /// of: the one that names the nearest, `m` itself or above it as the
    /// tree stands now. One whose node is no longer above it counts only
    /// where there is none whose node is, and of two such the later does.
    fn nearest<'a>(&self, m: &NodeId, marks: impl Iterator<Item = &'a Mark>) -> Option<&'a Mark> {
        let marks: Vec<&Mark> = marks.collect();
        if marks.len() > 1 {
            let mut cur = Some(*m);
            for _ in 0..=self.nodes.len() {
                let Some(at) = cur else { break };
                if let Some(k) = marks.iter().rfind(|k| k.of == at) {
                    return Some(k);
                }
                cur = self.nodes.get(&at).map(|n| n.parent);
            }
        }
        marks.last().copied()
    }

    /// The delete a node's flag is of: its deleted flag, or, where a delete
    /// conflict kept it, the delete that yielded there last, whose flags
    /// beneath it a restore of it clears.
    fn flagged_by(&self, n: &Node) -> Option<Took> {
        let kept = || n.left.iter().rfind(|m| !m.beside);
        let by = self.nearest(&n.id, n.took.iter()).or_else(kept);
        by.map(|m| *m.by)
    }

    /// The entry whose delete a deleted node's flag is of, where it is one
    /// of this space's.
    pub fn deleted_in(&self, n: &Node) -> Option<EntryId> {
        match self.flagged_by(n).filter(|_| n.deleted) {
            Some(Took::Op(e, _)) => Some(e),
            _ => None,
        }
    }

    /// The delete all those that are one with `by` are told by.
    fn one(&self, by: Took) -> Took {
        let mut by = by;
        while let Some(to) = self.same.get(&by) {
            by = *to;
        }
        by
    }

    /// The `restore` of `node` at place `i` of the entry `x`: the node's
    /// flag, and those its delete set beneath it or, where its delete
    /// yielded, what that delete took beneath it. It undoes what it was
    /// written knowing of, and nothing else: a delete beside it yields to
    /// it, and says so whichever of the two comes first in log order.
    fn restore(&mut self, dag: &Dag<SpaceEntry>, node: &NodeId, x: &EntryId, i: u32) {
        let known = |by: &Took| by.is_before(dag, x, i);
        let known_mark = |m: &&Mark| known(&m.by);
        let Some(n) = self.nodes.get(node) else {
            return;
        };
        // a restore beside this one may have cleared the node's own flag
        let did = || self.deletes_of.get(node)?.iter().rfind(|by| known(by));
        let by = self
            .nearest(node, n.took.iter().filter(known_mark))
            .or_else(|| n.left.iter().rfind(|m| !m.beside && known(&m.by)))
            .map(|m| &m.by)
            .or_else(did)
            .map(|by| self.one(**by));
        for m in self.subtree(node) {
            let Some(n) = self.nodes.get(&m) else {
                continue;
            };
            if m != *node && n.took.is_empty() && n.left.is_empty() {
                continue;
            }
            self.stirred.insert(m);
            let took = self.nearest(&m, n.took.iter().filter(known_mark));
            let took = took.map(|t| self.one(*t.by));
            // taken by one that names a nearer node, it stays deleted
            if m != *node && (by.is_none() || took != by) {
                continue;
            }
            let n = self.nodes.get_mut(&m).expect("a node");
            let was = n.deleted;
            n.took.retain(|t| !known(&t.by));
            n.left.retain(|t| !known(&t.by));
            n.flag();
            // brought back from deleted, the node it names arrives anew,
            // and gives way to what is there; what comes back beneath it
            // keeps its order
            if m == *node && was && !n.deleted {
                n.arrived = Arrived::At(*x, i);
            }
        }
    }

    /// The `move` at place `i` of entry `id`, as the tree stands: skipped
    /// where the node is not here or it would be its own ancestor. Returns
    /// where the node was, if it moved.
    fn move_node(
        &mut self,
        id: EntryId,
        i: u32,
        node: &NodeId,
        parent: &NodeId,
        name: &str,
    ) -> Option<Placed> {
        if !self.nodes.contains_key(node) || self.is_beneath(parent, node) {
            return None; // a move that would make a cycle is skipped
        }
        self.set_parent(*node, *parent);
        let n = self.nodes.get_mut(node).expect("node");
        let was = (n.parent, n.name.clone(), n.position_writer, n.arrived);
        n.parent = *parent;
        n.name = name.to_owned();
        n.position_writer = id;
        n.arrived = Arrived::At(id, i);
        Some(was)
    }

    /// Takes back a `move` that was applied, putting the node where it was.
    fn unmove(&mut self, r: &MoveRec) {
        if let Some((parent, name, writer, arrived)) = &r.was {
            self.set_parent(r.node, *parent);
            let n = self.nodes.get_mut(&r.node).expect("node");
            n.parent = *parent;
            n.name = name.clone();
            n.position_writer = *writer;
            n.arrived = *arrived;
        }
    }

    /// Whether no node of `a` is one of `b`, or above or beneath one, in any
    /// state there was: none on the way up from either was ever moved.
    fn apart(&self, a: &[NodeId], b: &[NodeId]) -> bool {
        let meets = |from: &[NodeId], to: &[NodeId]| {
            let to: HashSet<&NodeId> = to.iter().collect();
            from.iter().any(|n| {
                let mut cur = *n;
                for _ in 0..=self.nodes.len() {
                    if to.contains(&cur) || self.moved.contains(&cur) {
                        return true;
                    }
                    match self.nodes.get(&cur) {
                        Some(node) => cur = node.parent,
                        None => return false,
                    }
                }
                true
            })
        };
        !meets(a, b) && !meets(b, a)
    }

    /// Whether `z` is `n` or beneath it in the causal past of the entry
    /// `d`: `None` where that cannot be told from the tree as it stands,
    /// because a node on the way up was moved at some time.
    fn beneath_in_past_of(
        &self,
        dag: &Dag<SpaceEntry>,
        rules: &Rules,
        z: &NodeId,
        d: &EntryId,
        n: &NodeId,
    ) -> Option<bool> {
        let held = self.registry.get(z).is_some_and(|m| {
            !dag.contains(&m.created_in) || dag.is_ancestor_or_self(&m.created_in, d)
        });
        if !held {
            // not in its past, where nothing is above it
            return Some(false);
        }
        let mut cur = *z;
        for _ in 0..=self.nodes.len() + 1 {
            if cur == *n {
                return Some(true);
            }
            if self.moved.contains(&cur) {
                return None;
            }
            if rules.placeless(&cur) {
                return Some(false);
            }
            match self.nodes.get(&cur) {
                Some(node) => cur = node.parent,
                None => return Some(false),
            }
        }
        None
    }

    /// What each `delete` of the entry `e` takes (`delete_effect` is the
    /// definition), with the tree as it stood at its place in log order
    /// and no entry concurrent with it before it there that moves: the
    /// positions of its causal past are then those of the tree, less the
    /// nodes made outside that past. `named` is what the entries
    /// concurrent with it name.
    fn effects_of(
        &self,
        dag: &Dag<SpaceEntry>,
        rules: &Rules,
        e: &SpaceEntry,
        named: &HashSet<NodeId>,
    ) -> Vec<(u32, DeleteEffect)> {
        let id = e.id();
        // where the entry's own ops before each delete put nodes
        let mut over: HashMap<NodeId, NodeId> = HashMap::new();
        let in_past = |m: &NodeId, over: &HashMap<NodeId, NodeId>| {
            over.contains_key(m)
                || self.registry.get(m).is_some_and(|meta| {
                    !dag.contains(&meta.created_in) || dag.is_ancestor(&meta.created_in, &id)
                })
        };
        let parent_of = |m: &NodeId, over: &HashMap<NodeId, NodeId>| {
            over.get(m)
                .copied()
                .or_else(|| self.nodes.get(m).map(|n| n.parent))
        };
        let bound = self.nodes.len() + e.ops().len() + 2;
        let mut out = Vec::new();
        for (i, op) in e.ops().iter().enumerate() {
            match op.body() {
                body @ SpaceOpBody::Create { .. } => {
                    over.extend(puts(&rules.placeless, &id, i, body));
                }
                SpaceOpBody::Move { node, .. } if rules.placeless(node) => {}
                SpaceOpBody::Move { node, parent, .. } => {
                    let mut cur = *parent;
                    let mut cycle = false;
                    for _ in 0..bound {
                        if cur == *node {
                            cycle = true;
                            break;
                        }
                        match parent_of(&cur, &over) {
                            Some(p) => cur = p,
                            None => break,
                        }
                    }
                    let here = self.nodes.contains_key(node) || over.contains_key(node);
                    if here && !cycle {
                        over.insert(*node, *parent);
                    }
                }
                SpaceOpBody::Delete {
                    node,
                    beside: false,
                } => {
                    let mut touched: HashSet<NodeId> = HashSet::new();
                    for z in named {
                        let mut cur = *z;
                        while touched.insert(cur) && !rules.placeless(&cur) {
                            if !in_past(&cur, &over) {
                                break;
                            }
                            match parent_of(&cur, &over) {
                                Some(p) => cur = p,
                                None => break,
                            }
                        }
                    }
                    let mut sub = vec![(*node, false)];
                    let mut k = 0;
                    while k < sub.len() && k < bound {
                        let (m, _) = sub[k];
                        let here = self.children.get(&m).into_iter().flatten();
                        let here = here.filter(|c| !over.contains_key(*c));
                        let moved_in = over.iter().filter(|(_, p)| **p == m).map(|(c, _)| c);
                        let kids: Vec<_> = here
                            .chain(moved_in)
                            .filter(|c| in_past(c, &over) && !rules.placeless(c))
                            .map(|c| (*c, false))
                            .collect();
                        sub.extend(kids);
                        k += 1;
                    }
                    out.push((
                        i as u32,
                        DeleteEffect::of(sub, node, |m| touched.contains(m)),
                    ));
                }
                _ => {}
            }
        }
        out
    }

    /// A node (not the root).
    pub fn node(&self, id: &NodeId) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// The values of a field of an identity's reach node: none if it never
    /// set that field, and more than one if its devices set it at the same
    /// moment.
    pub fn reach_values(&self, who: &IdentityId, key: u64) -> &[FieldValue] {
        let fields = self.reach.get(&reach_node_id(who));
        fields
            .and_then(|f| f.get(&key))
            .map_or(&[], |v| v.as_slice())
    }

    /// The reach nodes that have any field set, by node id, with their
    /// fields: for looking at what a space holds (`cardinald` inspection).
    pub fn reach_nodes(&self) -> impl Iterator<Item = (&NodeId, &BTreeMap<u64, Vec<FieldValue>>)> {
        self.reach.iter()
    }

    /// Every node.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.nodes.values()
    }

    /// The number of nodes, not counting the root.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether only the root exists.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// The children of a node, deleted or not, sorted by name then id.
    pub fn children(&self, id: &NodeId) -> Vec<&Node> {
        let mut v: Vec<&Node> = self
            .children
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|c| self.nodes.get(c))
            .collect();
        v.sort_by(|a, b| (&a.name, a.id).cmp(&(&b.name, b.id)));
        v
    }

    /// Whether a node and every node above it are neither deleted nor taken
    /// down: above a placeless node there is none.
    pub fn is_visible(&self, id: &NodeId) -> bool {
        let mut cur = *id;
        let mut steps = 0;
        while cur != ROOT {
            match self.nodes.get(&cur) {
                Some(n) if n.gone() => return false,
                Some(_) if self.is_placeless(&cur) => return true,
                Some(n) => cur = n.parent,
                _ => return false,
            }
            steps += 1;
            if steps > self.nodes.len() + 1 {
                return false;
            }
        }
        true
    }

    /// Whether the space's owner has taken down a node or one above it.
    pub fn is_taken_down(&self, id: &NodeId) -> bool {
        let mut cur = *id;
        for _ in 0..=self.nodes.len() {
            match self.nodes.get(&cur) {
                Some(n) if n.taken_down => return true,
                Some(n) if !self.is_placeless(&cur) => cur = n.parent,
                _ => return false,
            }
        }
        false
    }

    /// The one identity that may set, move, delete or restore a node: its
    /// creator, if it was created author-owned
    /// (`profiles.md#shared-rules-normative`), but that the space's owner
    /// may take it down and put it back. `None` for any other node, which
    /// whoever may write in the space may change.
    pub fn owner_of(&self, node: &NodeId) -> Option<IdentityId> {
        let made = self.registry.get(node).filter(|m| m.author_owned);
        made.map(|m| m.creator)
    }

    /// Whether an entry was accepted for state.
    pub fn is_accepted(&self, e: &EntryId) -> bool {
        self.accepted.contains(e)
    }

    /// The entries accepted for state.
    pub fn accepted(&self) -> impl Iterator<Item = &EntryId> {
        self.accepted.iter()
    }

    /// Valid entries that were not accepted for state.
    pub fn rejected(&self) -> impl Iterator<Item = &EntryId> {
        self.rejected.iter()
    }

    /// Entries applied, in log order.
    pub fn applied(&self) -> &[EntryId] {
        &self.applied
    }

    /// Nodes with a field in conflict, or a delete conflict.
    pub fn conflicts(&self) -> Vec<&Node> {
        let mut v: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.delete_conflict || n.fields.values().any(|vs| vs.len() > 1))
            .collect();
        v.sort_by_key(|n| n.id);
        v
    }

    /// The canonical state record `{0: 13, 1: node records}`, sorted by
    /// node id. The root has no record, and a reach node has one only while
    /// it has a field to record, holding fields 1 and 5 alone
    /// (`state.md#canonical-state`). Every other node's record says where
    /// it comes in the order the nodes were created in (field 10) and when
    /// its creating entry says it was made (field 11), so that a device
    /// starting from a canonical state can show them as they were made; and
    /// a deleted node's, the number of the delete that took it (field 6),
    /// which every node that delete took shares; and, where it is not its
    /// rank, its place in the order the nodes arrived where they are
    /// (field 12), which orders the nodes of one name in a folder; and, where
    /// the owner has taken it down, that (field 13).
    pub fn canonical(&self) -> Record {
        fn fields(fields: &BTreeMap<u64, Vec<FieldValue>>) -> Value {
            let set = fields.iter().filter(|(_, vs)| !vs.is_empty());
            Value::list(set.map(|(k, vs)| {
                Record::new().with(1, *k).with(
                    2,
                    Value::list(
                        vs.iter()
                            .map(|v| Record::new().with(1, v.entry).with_opt(2, v.value.clone())),
                    ),
                )
            }))
        }
        // A node's rank is its place in the order the nodes were created
        // in: log order, and within an entry the order of its ops.
        // The nodes an initial state carried come first, in the order it
        // ranked them.
        let at: HashMap<&EntryId, usize> = self.applied.iter().zip(0..).collect();
        let mut made: Vec<(usize, usize, u32, NodeId)> = self
            .nodes
            .values()
            .map(|n| match self.carried.get(&n.id) {
                Some(r) => (0, *r as usize, 0, n.id),
                None => (1, at[&n.created_in], n.created_op, n.id),
            })
            .collect();
        made.sort_unstable();
        let rank: HashMap<NodeId, u64> = made.iter().map(|(_, _, _, id)| *id).zip(0..).collect();
        // Its arrival is its place in the order the nodes arrived where
        // they are, as their ranks are of creation; it is left out where
        // it is the rank.
        let mut came: Vec<(usize, usize, u32, NodeId)> = self
            .nodes
            .values()
            .map(|n| match n.arrived {
                Arrived::Carried(r) => (0, r as usize, 0, n.id),
                Arrived::At(e, i) => (1, at[&e], i, n.id),
            })
            .collect();
        came.sort_unstable();
        let arrival: HashMap<NodeId, u64> = came.iter().map(|(_, _, _, id)| *id).zip(0..).collect();
        // Each delete that took a node is numbered from 1, in the order the
        // records list the first node it took: so a restore in a successor
        // clears exactly the flags one delete set. A node that a delete
        // conflict kept has the number of the delete that yielded there,
        // so a restore of it brings back what that delete took beneath it.
        let mut ids: Vec<&NodeId> = self.nodes.keys().collect();
        ids.sort_unstable();
        let mut number: HashMap<Took, u64> = HashMap::new();
        for id in ids {
            if let Some(t) = self.flagged_by(&self.nodes[id]).map(|t| self.one(t)) {
                let next = number.len() as u64 + 1;
                number.entry(t).or_insert(next);
            }
        }
        let mut records: Vec<(NodeId, Record)> = Vec::new();
        for (id, n) in &self.nodes {
            let took = self.flagged_by(n).map_or(0, |t| number[&self.one(t)]);
            let r = Record::new()
                .with(1, n.id)
                .with(2, n.kind.to_value())
                .with(3, n.parent)
                .with(4, n.name.as_str())
                .with(5, fields(&n.fields))
                .with(6, took)
                .with(7, n.position_writer)
                .with(8, n.delete_conflict)
                .with(9, n.creator)
                .with(10, rank[id])
                .with_opt(11, n.created)
                .with_opt(12, Some(arrival[id]).filter(|a| *a != rank[id]))
                .with_opt(13, n.taken_down.then_some(true));
            records.push((*id, r));
        }
        for (id, f) in &self.reach {
            if f.values().any(|vs| !vs.is_empty()) {
                records.push((*id, Record::new().with(1, *id).with(5, fields(f))));
            }
        }
        records.sort_by_key(|(id, _)| *id);
        Record::new()
            .with(0, CANONICAL_STATE as u32)
            .with(1, Value::list(records.into_iter().map(|(_, r)| r)))
    }

    /// The state without the nodes deleted or taken down in it, nor
    /// anything beneath one: a fresh start's initial state
    /// (`spaces.md#the-successor`, D294, D335), from which nothing deleted
    /// can be restored. Read back from
    /// its canonical encoding, as a successor reads its initial state.
    pub fn without_deleted(&self) -> Result<State, crate::Error> {
        let mut gone: HashSet<NodeId> = HashSet::new();
        let mut stack: Vec<NodeId> = self
            .nodes
            .values()
            .filter(|n| n.gone())
            .map(|n| n.id)
            .collect();
        while let Some(id) = stack.pop() {
            if gone.insert(id) {
                stack.extend(self.children.get(&id).into_iter().flatten().copied());
            }
        }
        // ranks, arrivals and delete numbers are counted again over what
        // is left, as the canonical form counts them
        let mut left = self.clone();
        left.nodes.retain(|id, _| !gone.contains(id));
        State::from_canonical(self.profile, &left.canonical())
    }

    /// `BLAKE3` of the canonical state's encoding: a checkpoint's state
    /// root.
    pub fn root_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.canonical().encode()).as_bytes()
    }
}

fn would_cycle(parent: &HashMap<NodeId, NodeId>, node: &NodeId, new_parent: &NodeId) -> bool {
    let mut cur = *new_parent;
    let mut steps = 0;
    loop {
        if cur == *node {
            return true;
        }
        match parent.get(&cur) {
            Some(p) => cur = *p,
            None => return false,
        }
        steps += 1;
        if steps > parent.len() + 1 {
            return true;
        }
    }
}
