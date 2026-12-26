//! A look (`LOOK.md`) says how a shared space appears. This library reads one,
//! refusing what it does not know, and draws a space by it: what comes out is
//! a [`Screen`], a tree of plain boxes with every word, colour and size worked
//! out and in its place, for a window of any toolkit to put up. A [`Session`]
//! holds an open space for the window, with this person's changes laid over
//! what the service said. There is no window in here, and nothing that reads a
//! file, a clock or a network.
//!
//! ```
//! use look::{Document, Look, Space, View};
//! let doc: Document = serde_json::from_str(r#"{"name": "Shopping", "kinds": [
//!     {"kind": 1, "name": "item", "within": [0], "fields": [
//!         {"key": 1, "name": "what", "type": "text"}, {"key": 2, "name": "got", "type": "boolean"}]}]}"#).unwrap();
//! let look = Look::read(r##"{"mood": {"colour": "#2f7a4f"}, "home": {"each": "item", "show": {"text": "what"}}}"##, &doc).unwrap();
//! let screen = look.draw(&doc, &Space::default(), &View { width: 390.0, ..View::default() });
//! assert_eq!(screen.paper, 0xffffffff);
//! ```

mod arrange;
pub mod carry;
pub mod colour;
pub mod copy;
mod draw;
mod filter;
pub mod fonts;
mod json;
mod lay;
mod library;
mod links;
mod model;
pub mod order;
pub mod own;
mod read;
mod recovery;
mod round;
mod screen;
mod session;
pub mod when;

pub use arrange::guess;
pub use lay::{Measure, Size};
pub use library::{library, open, written, App, Opened, GLYPH};
pub use links::{links, Link};
pub use model::{Op, Writes};
pub use own::{By, Own};
pub use read::{Look, Refused, MOST_BOXES, MOST_BYTES, MOST_DEEP};
pub use recovery::like_recovery_words;
pub use round::{apart, shown, Round, WHOLE};
pub use screen::*;
pub use session::{value, Again, Did, Room, Session, Sort};
pub use when::Zone;

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A thing's, a member's or a file's name for the window: whatever the service
/// calls it, in hex. The root of a space is the empty one.
pub type Id = String;

/// The part of an application's document a look needs: its kinds and fields.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Document {
    pub name: String,
    pub kinds: Vec<Kind>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Kind {
    pub kind: u64,
    pub name: String,
    /// What it goes in: other kinds, 0 for the space itself.
    pub within: Vec<u64>,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    pub key: u64,
    pub name: String,
    #[serde(rename = "type")]
    pub ty: Type,
    #[serde(default)]
    pub list: bool,
    /// What a text may be, in the order it is offered; anything where there
    /// are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
}

/// The types of an application document's fields, by their names there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Type {
    Text,
    Integer,
    Boolean,
    Bytes,
    Time,
    Node,
    Member,
    File,
    Record,
    Day,
}

impl Document {
    pub fn kind(&self, n: u64) -> Option<&Kind> {
        self.kinds.iter().find(|k| k.kind == n)
    }

    pub fn named(&self, name: &str) -> Option<&Kind> {
        self.kinds.iter().find(|k| k.name == name)
    }
}

impl Kind {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    /// The field a thing goes by: its first that is text.
    pub fn title(&self) -> Option<&Field> {
        self.fields
            .iter()
            .find(|f| f.ty == Type::Text && !f.list && f.name != order::FIELD)
    }

    /// Where a thing stands among the others, when the person may move it.
    pub fn order(&self) -> Option<&Field> {
        self.fields
            .iter()
            .find(|f| f.name == order::FIELD && f.ty == Type::Text && !f.list)
    }
}

impl Kind {
    /// How many of these are ticked, and how many there are to tick. One that
    /// is gone round counts for each time round, by how many are expected.
    pub fn progress(&self, all: &[&Thing], field: u64) -> (usize, usize) {
        let round = self.round();
        let one = |t: &&Thing| {
            let number = |key| t.number(key).unwrap_or(1).clamp(1, 100_000) as usize;
            let (lap, laps) = round.map_or((1, 1), |r| (number(r.lap), number(r.laps)));
            (lap - 1 + usize::from(t.has(field)), laps.max(lap))
        };
        let add = |a: (usize, usize), b: (usize, usize)| (a.0 + b.0, a.1 + b.1);
        all.iter().map(one).fold((0, 0), add)
    }
}

/// A space as the window holds it now.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Space {
    pub name: String,
    pub members: Vec<Member>,
    pub things: Vec<Thing>,
    /// Whether this person may change it.
    pub change: bool,
    /// What is known of the files in it, but for those of which nothing is.
    #[serde(default)]
    pub files: BTreeMap<Id, About>,
}

/// What is known of a file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    /// What it is called, as whoever put it there said: to be shown, and never
    /// a path.
    #[serde(default)]
    pub name: Option<String>,
    /// Its media type, as they said.
    #[serde(default)]
    pub media: Option<String>,
    /// Whether it is a picture, by its bytes, once the window has them.
    #[serde(default)]
    pub picture: Option<bool>,
}

impl About {
    /// Whether it is to be shown as a picture: by its bytes, or else by its
    /// media type, or else by its name. One of which nothing is said is:
    /// pictures go in without their names. The service brings in beforehand
    /// what this says is one.
    pub fn is_picture(&self) -> bool {
        const ENDINGS: [&str; 6] = ["jpg", "jpeg", "png", "gif", "webp", "heic"];
        let named = |n: &String| {
            let ending = n.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
            ending.is_some_and(|e| ENDINGS.contains(&&*e))
        };
        let said = || self.media.as_ref().map(|m| m.starts_with("image/"));
        let picture = self.picture.or_else(said);
        picture
            .or_else(|| self.name.as_ref().map(named))
            .unwrap_or(true)
    }

    /// What it is called where it stands for itself.
    pub fn called(&self) -> &str {
        self.name.as_deref().unwrap_or("A file")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Member {
    pub id: Id,
    /// What this person calls them.
    pub name: String,
    /// What they call themselves, which is the same for everyone; empty where
    /// it is not known here.
    #[serde(default)]
    pub own: String,
    /// Whether they have left: shown in what they made, but no longer among the people.
    #[serde(default)]
    pub left: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Thing {
    pub id: Id,
    pub kind: u64,
    /// The thing it is in; empty for one in the space itself.
    #[serde(default)]
    pub within: Id,
    pub by: Id,
    /// When it was made, in milliseconds since 1970.
    pub time: i64,
    pub fields: Vec<(u64, Value)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Value {
    Text(String),
    Number(i64),
    Yes(bool),
    Member(Id),
    File(Id),
}

impl Thing {
    pub fn get(&self, key: u64) -> Option<&Value> {
        self.fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    pub fn text(&self, key: u64) -> &str {
        match self.get(key) {
            Some(Value::Text(t)) => t,
            _ => "",
        }
    }

    /// The number in a field, where it has one.
    pub fn number(&self, key: u64) -> Option<i64> {
        match self.get(key) {
            Some(Value::Number(n)) => Some(*n),
            _ => None,
        }
    }

    /// Whether a field has anything in it, or is set.
    pub fn has(&self, key: u64) -> bool {
        match self.get(key) {
            None | Some(Value::Yes(false)) | Some(Value::Number(0)) => false,
            Some(Value::Text(t)) => !t.is_empty(),
            Some(_) => true,
        }
    }

    pub fn set(&mut self, key: u64, value: Option<Value>) {
        self.fields.retain(|(k, _)| *k != key);
        self.fields.extend(value.map(|v| (key, v)));
    }
}

/// A kind the person sees only some of: those with this in a field, or of a
/// number, no more than this. [`BY`] stands for the field of who made it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Narrow {
    pub kind: u64,
    pub field: u64,
    pub to: Value,
}

/// Who made a thing, where a field's key is asked for: no field has it.
pub const BY: u64 = 0;

/// How it is looked at: the screen, and what this person has folded or picked,
/// which is theirs and on this device only.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct View {
    /// Their device is set to dark: a look on light paper is on dark.
    pub dark: bool,
    /// How wide, in the units sizes are answered in.
    pub width: f32,
    /// How much larger than usual the person has their words: 1.5 is 150 %.
    pub text: f32,
    /// The one thing opened, if one is.
    pub opened: Option<Id>,
    /// The folds they have opened, by the names [`Tap::Fold`] gives.
    pub unfolded: BTreeSet<String>,
    /// The one group they want to see of a kind, by the kind's name, as
    /// [`Tap::Pick`] gives it.
    pub picked: BTreeMap<String, String>,
    /// What they narrowed lists to, by the fields the look offers for it.
    pub narrowed: Vec<Narrow>,
    /// The kind and field whose choices are open.
    pub choosing: Option<(u64, u64)>,
    /// The word they are looking for.
    pub find: String,
    /// How they have the lists of the space stand for themselves, and the order
    /// that is their own.
    pub by: By,
    pub own: Own,
    /// A thing they are moving, or a group by [`Node::group`], and where among
    /// the others it would stand.
    pub held: Option<(Id, usize)>,
    /// What the window has to say of all of it, over the first screen: that it ended.
    pub says: String,
    /// The place they are in, for saying a day and an hour, and what is today.
    pub zone: Zone,
    /// What time it is, in milliseconds since 1970. The library has no clock:
    /// a window draws anew at [`Zone::midnight`].
    pub now: i64,
    /// Their device writes hours up to twelve, twice a day.
    pub twelve: bool,
}

impl Default for View {
    fn default() -> View {
        View {
            dark: false,
            width: 390.0,
            text: 1.0,
            opened: None,
            unfolded: BTreeSet::new(),
            picked: BTreeMap::new(),
            narrowed: Vec::new(),
            choosing: None,
            find: String::new(),
            by: By::List,
            own: Own::default(),
            held: None,
            says: String::new(),
            zone: Zone::default(),
            now: 0,
            twelve: false,
        }
    }
}

/// What several of a kind are called: "recipes", "things to pack".
pub fn many(name: &str) -> String {
    let at = [" to ", " of ", " for ", " in "]
        .iter()
        .filter_map(|w| name.find(w))
        .min()
        .unwrap_or(name.len());
    let (what, more) = name.split_at(at);
    let ending = match what {
        w if w.ends_with(['s', 'x']) || w.ends_with("ch") || w.ends_with("sh") => "es",
        _ => "s",
    };
    format!("{what}{ending}{more}")
}
