//! A person's card (`basics/card.md`, D371): the name and the picture they
//! give their contacts, as a node in the space they share with each, and
//! as the node of their account that says what it is now. What goes in one,
//! what of one is malformed, and which of several counts. The picture's
//! bytes are [`crate::picture`]'s, and when a card is written the service's.

use cardinal_encoding::{Record, Value};

use crate::entry::{IdentityId, NodeKind, SpaceOp};
use crate::files::BlobRef;
use crate::picture::SENT_BYTES;
use crate::state::{Node, State, AUTHOR_OWNED_FIELD, ROOT};
use crate::NodeId;

/// The kind of a card's node: the Basic's draft name.
pub fn kind() -> [u8; 32] {
    *blake3::hash(b"cardinal basics card, draft 1").as_bytes()
}

/// What a card says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The name the person gives themselves.
    pub name: Option<String>,
    /// Their picture, a blob of the space the card is in.
    pub picture: Option<BlobRef>,
    /// When the person chose what it says, ms since 1970 by the clock of
    /// the device they chose it on, and always later than the choice
    /// before: of two cards, the later counts.
    pub chosen: u64,
}

/// A name as a card holds it: one line that travels (D181), with nothing
/// at either end that does not show.
pub fn name_ok(t: &str) -> bool {
    !t.is_empty()
        && t.trim() == t
        && cardinal_encoding::name_fits(t)
        && !t.chars().any(char::is_control)
}

impl Card {
    /// The node's fields, but for field 15.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with_opt(1, self.name.as_deref())
            .with_opt(2, self.picture.as_ref().map(BlobRef::to_record))
            .with(3, self.chosen)
    }

    /// Reads a node's fields: `None` where one is not of its type, where
    /// `chosen` is missing, or where one of them was set apart. A field it
    /// does not know is passed over.
    pub fn of(n: &Node) -> Option<Card> {
        let one = |k: u64| match n.values(k) {
            [] => Some(None),
            [v] => Some(v.value.as_ref()),
            _ => None,
        };
        Some(Card {
            name: match one(1)? {
                None => None,
                Some(v) => Some(v.as_text().filter(|t| name_ok(t))?.to_owned()),
            },
            picture: match one(2)? {
                None => None,
                Some(v) => {
                    let b = BlobRef::from_record(v.as_record()?)?;
                    // always of one size, in one piece: another is no
                    // picture, and is never asked for
                    Some(Some(b).filter(|b| b.size == SENT_BYTES as u64 && b.levels == 0)?)
                }
            },
            chosen: one(3)?.and_then(Value::as_uint)?,
        })
    }

    /// The card that counts of those `made`: the one chosen last; of two
    /// chosen at one time, the one with the lower node id.
    fn counts<'a>(made: impl Iterator<Item = &'a Node>) -> Option<Card> {
        let read = made.filter_map(|n| Some((n.id, Card::of(n)?)));
        read.max_by_key(|(id, c)| (c.chosen, std::cmp::Reverse(*id)))
            .map(|(_, c)| c)
    }

    /// The card `who` gives in a space they share with the reader.
    pub fn by(state: &State, who: &IdentityId) -> Option<Card> {
        Card::counts(nodes(state).filter(|n| n.creator == *who && n.author_owned()))
    }

    /// The person's own, in their account.
    pub fn own(account: &State) -> Option<Card> {
        Card::counts(nodes(account))
    }

    /// The ops that put this card in the place of those `me` gave in a
    /// space before: a new node, and the others deleted, so that no card
    /// is half of one choice and half of another.
    pub fn give(&self, state: &State, me: &IdentityId) -> Vec<SpaceOp> {
        let old = nodes(state).filter(|n| n.creator == *me && n.author_owned());
        let mut fields = self.to_record();
        fields.insert(AUTHOR_OWNED_FIELD, 1u32);
        replace(old, fields)
    }

    /// [`give`](Card::give), of the person's own in their account.
    pub fn keep(&self, account: &State) -> Vec<SpaceOp> {
        replace(nodes(account), self.to_record())
    }
}

/// The cards in a space, but for those deleted.
fn nodes(state: &State) -> impl Iterator<Item = &Node> {
    let named = NodeKind::Named(kind());
    let top = state.children(&ROOT).into_iter();
    top.filter(move |n| n.kind == named && !n.gone())
}

fn replace<'a>(old: impl Iterator<Item = &'a Node>, fields: Record) -> Vec<SpaceOp> {
    let old: Vec<NodeId> = old.map(|n| n.id).collect();
    let new = SpaceOp::create(NodeKind::Named(kind()), ROOT, "", fields);
    let gone = old.into_iter().map(SpaceOp::delete);
    std::iter::once(new).chain(gone).collect()
}
