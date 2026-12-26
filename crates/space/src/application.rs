//! Application documents (`profiles.md#applications-normative`): what an
//! application's spaces hold, named by the hash of the document; document
//! nodes; and the checks the writer's own service makes of what a program
//! asks to write. An application is one document (D105): no children, no
//! translations, and a space names kind `n` of its document as `n`.
//!
//! State never depends on any of this. A node that fits no document is in
//! the state like any other; only the writer's service refuses to sign
//! one, and a program is told when a node it is given does not fit.

use std::collections::{BTreeMap, HashMap, HashSet};

use cardinal_encoding::{Record, Value};

use crate::entry::{NodeId, NodeKind};
use crate::state::{Node, State, ROOT};

/// The object kind of an application document (`encoding.md`, registry).
pub const DOCUMENT: u64 = cardinal_encoding::kind::APPLICATION_DOCUMENT;
/// The node kind of a document node, in every space of an application.
pub const DOCUMENT_NODE: u64 = 0;
/// The shared rules' author-owned field (`profiles.md#shared-rules-normative`).
pub const AUTHOR_OWNED: u64 = 15;

/// What a field holds (`profiles.md`, the types table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// A square on a calendar, the same for every reader: days since 1970.
    Day,
}

impl Type {
    fn from_u64(n: u64) -> Option<Type> {
        Some(match n {
            1 => Type::Text,
            2 => Type::Integer,
            3 => Type::Boolean,
            4 => Type::Bytes,
            5 => Type::Time,
            6 => Type::Node,
            7 => Type::Member,
            8 => Type::File,
            9 => Type::Record,
            10 => Type::Day,
            _ => return None,
        })
    }

    /// The number a document gives it.
    pub fn number(self) -> u64 {
        self as u64 + 1
    }

    /// Whether `v` is one value of this type.
    pub fn holds(self, v: &Value) -> bool {
        match self {
            Type::Text => v.as_text().is_some(),
            Type::Integer | Type::Time | Type::Day => v.as_int().is_some(),
            Type::Boolean => v.as_bool().is_some(),
            Type::Bytes => v.as_bytes().is_some(),
            Type::Node => v.as_bytes().is_some_and(|b| b.len() == 16),
            Type::Member => v.as_bytes().is_some_and(|b| b.len() == 32),
            Type::File => v.as_record().is_some_and(|r| {
                crate::files::BlobRef::from_record(r).is_some() && Called::of(r).is_ok()
            }),
            Type::Record => v.as_record().is_some(),
        }
    }
}

/// What a file is called, and its media type, as whoever put it there said:
/// fields 5 and 6 beside its reference, in a value of type file alone. Shown,
/// and never a path; what the file is, its bytes say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Called {
    pub name: Option<String>,
    pub media: Option<String>,
}

/// The longest name of a file, and the longest media type, in bytes.
const NAME_AT_MOST: usize = 255;
const MEDIA_AT_MOST: usize = 127;

impl Called {
    /// These, or why they may not be.
    pub fn new(name: Option<String>, media: Option<String>) -> Result<Called, String> {
        if let Some(n) = &name {
            if n.is_empty() {
                return Err("a file's name is empty".into());
            }
            if n.len() > NAME_AT_MOST {
                return Err(format!("a file's name is longer than {NAME_AT_MOST} bytes"));
            }
            if n.chars().any(|c| c == '/' || c.is_control()) {
                return Err("a file's name has a / or a control character in it".into());
            }
        }
        if media
            .as_ref()
            .is_some_and(|m| m.is_empty() || m.len() > MEDIA_AT_MOST)
        {
            return Err(format!(
                "a file's media type is empty or longer than {MEDIA_AT_MOST} bytes"
            ));
        }
        Ok(Called { name, media })
    }

    /// Those a value of type file has.
    pub fn of(r: &Record) -> Result<Called, String> {
        let said = |k| match r.get(k) {
            None => Ok(None),
            Some(v) => match v.as_text() {
                Some(t) => Ok(Some(t.to_owned())),
                None => Err("a file's name or media type is not text".to_owned()),
            },
        };
        Called::new(said(5)?, said(6)?)
    }

    /// These in a record of their own, 1 the name and 2 the media type, as a
    /// copy has them (`basics/copies.md`).
    pub(crate) fn alone(self) -> Record {
        let r = Record::new();
        r.with_opt(1, self.name).with_opt(2, self.media)
    }

    /// Reads such a record, which has nothing else in it.
    pub(crate) fn read(r: &Record) -> Option<Called> {
        let said = |k| match r.get(k) {
            None => Some(None),
            Some(v) => Some(Some(v.as_text()?.to_owned())),
        };
        let known = r.iter().all(|(k, _)| (1..=2).contains(k));
        Called::new(said(1)?, said(2)?).ok().filter(|_| known)
    }

    /// The reference `r` with these beside it.
    pub fn beside(self, r: Record) -> Record {
        r.with_opt(5, self.name).with_opt(6, self.media)
    }
}

/// A field a kind declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub key: u64,
    pub name: String,
    pub ty: Type,
    pub list: bool,
    /// What a text may be, in the order it is offered; anything where there
    /// are none.
    pub choices: Vec<String>,
}

/// The most choices a field has.
const CHOICES_AT_MOST: usize = 100;

impl FieldDef {
    /// Whether `v` is a value of this field: one of its type, or a list of
    /// them for a list.
    pub fn holds(&self, v: &Value) -> bool {
        match self.list {
            false => self.ty.holds(v),
            true => v
                .as_list()
                .is_some_and(|items| items.iter().all(|x| self.ty.holds(x))),
        }
    }

    /// Whether every text in `v` is one of the choices, where there are any,
    /// or in `now`, a value the field holds already.
    fn chosen(&self, v: &Value, now: &[&Value]) -> bool {
        fn texts(v: &Value) -> Vec<&str> {
            match v.as_list() {
                Some(l) => l.iter().filter_map(Value::as_text).collect(),
                None => v.as_text().into_iter().collect(),
            }
        }
        let held = |t: &str| now.iter().any(|v| texts(v).contains(&t));
        self.choices.is_empty()
            || texts(v)
                .iter()
                .all(|t| self.choices.iter().any(|c| c == t) || held(t))
    }
}

/// Where a kind may be created.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    /// Under the root.
    Root,
    /// Under a node of this document's kind.
    Own(u64),
}

/// A kind a document declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindDef {
    pub kind: u64,
    pub name: String,
    pub places: Vec<Place>,
    pub author_owned: bool,
    pub fields: Vec<FieldDef>,
}

impl KindDef {
    pub fn field(&self, key: u64) -> Option<&FieldDef> {
        self.fields.iter().find(|f| f.key == key)
    }
}

/// An application document, read and found well formed on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    /// Its name: `BLAKE3` of its bytes.
    pub name: [u8; 32],
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// Field 1, shown to people.
    pub title: String,
    /// Field 2, one sentence.
    pub sentence: String,
    /// Field 4: whether a space may have members besides its owner, and
    /// the role given to those added.
    pub sharing: Option<(bool, u64)>,
    /// Field 5.
    pub kinds: Vec<KindDef>,
    /// Field 6.
    pub words: String,
}

/// Fields of a document that are retired (D105): 3, a parent; 7, what a
/// translation translates; 8, its language. A document with any of them
/// is malformed.
pub const RETIRED_FIELDS: [u64; 3] = [3, 7, 8];

/// The name of a document of these bytes.
pub fn name_of(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Whether text keeps the words' rules: UTF-8 (it is a `str`), no byte
/// order mark, every line ending in a line feed, single spaces only, no
/// space at either end of a line, and no control character but the line
/// feed.
pub fn words_ok(t: &str) -> bool {
    if t.is_empty() || t.starts_with('\u{feff}') || !t.ends_with('\n') {
        return false;
    }
    if t.chars().any(|c| c != '\n' && c.is_control()) || t.contains("  ") {
        return false;
    }
    t[..t.len() - 1]
        .split('\n')
        .all(|l| !l.starts_with(' ') && !l.ends_with(' '))
}

fn bad(why: &str) -> String {
    format!("a malformed application document: {why}")
}

fn text(r: &Record, k: u64, what: &str) -> Result<Option<String>, String> {
    match r.get(k) {
        None => Ok(None),
        Some(v) => v
            .as_text()
            .map(|t| Some(t.to_owned()))
            .ok_or_else(|| bad(&format!("{what} is not text"))),
    }
}

fn opt_bool(r: &Record, k: u64, what: &str) -> Result<bool, String> {
    match r.get(k) {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| bad(&format!("{what} is not a boolean"))),
    }
}

fn list<'a>(r: &'a Record, k: u64, what: &str) -> Result<&'a [Value], String> {
    match r.get(k) {
        None => Ok(&[]),
        Some(v) => v
            .as_list()
            .ok_or_else(|| bad(&format!("{what} is not a list"))),
    }
}

fn place(v: &Value) -> Result<Place, String> {
    match v.as_uint() {
        Some(0) => Ok(Place::Root),
        Some(n) => Ok(Place::Own(n)),
        // a place that names another document's kind is gone with families
        None => Err(bad("a place is not a kind of this document")),
    }
}

fn field_def(v: &Value) -> Result<FieldDef, String> {
    let r = v
        .as_record()
        .ok_or_else(|| bad("a field is not a record"))?;
    let key = r
        .get(1)
        .and_then(Value::as_uint)
        .ok_or_else(|| bad("a field has no key"))?;
    if key == 0 || key == AUTHOR_OWNED || key >= 1 << 60 {
        return Err(bad(&format!("field key {key} may not be declared")));
    }
    let name = text(r, 2, "a field's name")?.ok_or_else(|| bad("a field has no name"))?;
    let ty = r
        .get(3)
        .and_then(Value::as_uint)
        .and_then(Type::from_u64)
        .ok_or_else(|| bad(&format!("field {key} has no type of the table")))?;
    Ok(FieldDef {
        key,
        name,
        ty,
        list: opt_bool(r, 4, "a field's list")?,
        choices: choices(r, key, ty)?,
    })
}

/// The choices of a field record, if it has any: of a text alone, one to a
/// hundred, none empty and none twice.
fn choices(r: &Record, key: u64, ty: Type) -> Result<Vec<String>, String> {
    if r.get(5).is_none() {
        return Ok(Vec::new());
    }
    let no = |why: &str| bad(&format!("the choices of field {key} {why}"));
    if ty != Type::Text {
        return Err(no("are of a field that is no text"));
    }
    let all: Option<Vec<String>> = list(r, 5, "a field's choices")?
        .iter()
        .map(|v| v.as_text().map(str::to_owned))
        .collect();
    let all = all.ok_or_else(|| no("are not all text"))?;
    if all.is_empty() || all.len() > CHOICES_AT_MOST {
        return Err(no("are none, or more than 100"));
    }
    let mut seen = HashSet::new();
    if !all.iter().all(|c| !c.is_empty() && seen.insert(c)) {
        return Err(no("have an empty one, or one twice"));
    }
    Ok(all)
}

fn kind_def(v: &Value) -> Result<KindDef, String> {
    let r = v.as_record().ok_or_else(|| bad("a kind is not a record"))?;
    let kind = r
        .get(1)
        .and_then(Value::as_uint)
        .filter(|k| *k > 0)
        .ok_or_else(|| bad("a kind is not an integer from 1"))?;
    // the kinds every space allows are no document's (round 1220c)
    if crate::shared::is_shared_kind(&crate::entry::NodeKind::Uint(kind)) {
        return Err(bad(&format!("kind {kind} is one every space allows")));
    }
    let name = text(r, 2, "a kind's name")?.ok_or_else(|| bad("a kind has no name"))?;
    let places = list(r, 3, "where a kind goes")?
        .iter()
        .map(place)
        .collect::<Result<Vec<_>, _>>()?;
    let fields = list(r, 5, "a kind's fields")?
        .iter()
        .map(field_def)
        .collect::<Result<Vec<_>, _>>()?;
    let mut keys = HashSet::new();
    if !fields.iter().all(|f| keys.insert(f.key)) {
        return Err(bad(&format!("kind {kind} declares one key twice")));
    }
    Ok(KindDef {
        kind,
        name,
        places,
        author_owned: opt_bool(r, 4, "author-owned")?,
        fields,
    })
}

impl Document {
    /// Reads a document from its bytes, and checks it: one canonical
    /// record of kind 14, as `profiles.md#applications-normative` has it,
    /// or no document at all.
    pub fn parse(bytes: &[u8]) -> Result<Document, String> {
        let r = Record::decode(bytes).map_err(|e| bad(&format!("{e}")))?;
        if r.get(0).and_then(Value::as_uint) != Some(DOCUMENT) {
            return Err(bad("it is not of kind 14"));
        }
        if let Some(k) = RETIRED_FIELDS.iter().find(|k| r.get(**k).is_some()) {
            return Err(bad(&format!(
                "it has field {k}, which is retired: an application is one document"
            )));
        }
        let name = name_of(bytes);
        let title = text(&r, 1, "the name")?.ok_or_else(|| bad("it has no name"))?;
        let sentence = text(&r, 2, "the sentence")?.ok_or_else(|| bad("it has no sentence"))?;
        let sharing = match r.get(4) {
            None => None,
            Some(v) => {
                let s = v
                    .as_record()
                    .ok_or_else(|| bad("sharing is not a record"))?;
                let shared = opt_bool(s, 1, "shared")?;
                let role = match s.get(2) {
                    None => 0,
                    Some(v) => v
                        .as_uint()
                        .filter(|r| *r <= 1)
                        .ok_or_else(|| bad("the role is neither 0 nor 1"))?,
                };
                Some((shared, role))
            }
        };
        let kinds = list(&r, 5, "the kinds")?
            .iter()
            .map(kind_def)
            .collect::<Result<Vec<_>, _>>()?;
        if kinds.is_empty() {
            return Err(bad("it has no kinds"));
        }
        let words = text(&r, 6, "the words")?.ok_or_else(|| bad("it has no words"))?;
        if !words_ok(&words) {
            return Err(bad("its words break the rules for words"));
        }
        let mut seen = HashSet::new();
        if !kinds.iter().all(|k| seen.insert(k.kind)) {
            return Err(bad("two kinds have one number"));
        }
        for k in &kinds {
            for p in &k.places {
                if let Place::Own(n) = p {
                    if !seen.contains(n) {
                        return Err(bad(&format!(
                            "kind {} goes under kind {n}, which it lacks",
                            k.kind
                        )));
                    }
                }
            }
        }
        Ok(Document {
            name,
            bytes: bytes.to_vec(),
            title,
            sentence,
            sharing,
            kinds,
            words,
        })
    }

    /// This document for writing what a space of it held elsewhere, whatever
    /// texts that has: with no choices.
    pub(crate) fn with_any_text(mut self) -> Document {
        let fields = self.kinds.iter_mut().flat_map(|k| &mut k.fields);
        fields.for_each(|f| f.choices.clear());
        self
    }

    /// How a space names this document's kind `n`: as the integer `n`.
    pub fn node_kind(&self, n: u64) -> NodeKind {
        NodeKind::Uint(n)
    }

    pub fn kind(&self, n: u64) -> Option<&KindDef> {
        self.kinds.iter().find(|k| k.kind == n)
    }
}

/// What a kind of a space is: the document that declares it, and how.
#[derive(Clone, Debug)]
pub struct Known {
    pub document: [u8; 32],
    pub def: KindDef,
    /// Where nodes of it may be, as a space names the parents' kinds;
    /// `None` for the root.
    pub under: Vec<Option<NodeKind>>,
}

/// The documents a program implements, each an application of its own
/// (D105). Each space is of one of them: narrowed to it with
/// [`only`](Self::only), the kinds are that document's alone.
#[derive(Clone, Debug, Default)]
pub struct Family {
    docs: BTreeMap<[u8; 32], Document>,
    kinds: HashMap<([u8; 32], NodeKind), Known>,
}

impl Family {
    /// The documents, each read on its own.
    pub fn new(docs: Vec<Document>) -> Result<Family, String> {
        let mut all: BTreeMap<[u8; 32], Document> = BTreeMap::new();
        let mut kinds = HashMap::new();
        for d in docs {
            for k in &d.kinds {
                let under = k
                    .places
                    .iter()
                    .map(|p| match p {
                        Place::Root => None,
                        Place::Own(n) => Some(d.node_kind(*n)),
                    })
                    .collect();
                kinds.insert(
                    (d.name, d.node_kind(k.kind)),
                    Known {
                        document: d.name,
                        def: k.clone(),
                        under,
                    },
                );
            }
            all.insert(d.name, d);
        }
        Ok(Family { docs: all, kinds })
    }

    /// The document of this name, given.
    pub fn document(&self, name: &[u8; 32]) -> Option<&Document> {
        self.docs.get(name)
    }

    /// Every document given.
    pub fn documents(&self) -> impl Iterator<Item = &Document> {
        self.docs.values()
    }

    /// What a kind is, if one of these documents declares it: narrowed to
    /// one document with [`only`](Self::only), that document's.
    pub fn known(&self, kind: &NodeKind) -> Option<&Known> {
        self.docs.keys().find_map(|d| self.kinds.get(&(*d, *kind)))
    }

    /// These documents, but only those named in `names`.
    pub fn only(&self, names: &[[u8; 32]]) -> Family {
        let keep = |n: &[u8; 32]| names.contains(n);
        Family {
            docs: self
                .docs
                .iter()
                .filter(|(n, _)| keep(n))
                .map(|(n, d)| (*n, d.clone()))
                .collect(),
            kinds: self
                .kinds
                .iter()
                .filter(|((d, _), _)| keep(d))
                .map(|(n, k)| (*n, k.clone()))
                .collect(),
        }
    }

    /// Whether a node of the state fits these documents: its kind is
    /// declared, it is where its kind goes, and every field it holds is
    /// declared and of its type, in every value it has.
    pub fn fits(&self, state: &State, n: &Node) -> bool {
        let Some(k) = self.known(&n.kind) else {
            return false;
        };
        let parent = parent_kind(state, &n.parent);
        if parent.is_none() || !k.under.contains(&parent.expect("checked")) {
            return false;
        }
        n.fields.iter().all(|(key, values)| {
            if *key == AUTHOR_OWNED {
                return k.def.author_owned;
            }
            let Some(f) = k.def.field(*key) else {
                return false;
            };
            values
                .iter()
                .all(|v| v.value.as_ref().is_none_or(|v| f.holds(v)))
        })
    }

    /// Whether the program knows a node: its kind, and every field it holds.
    fn knows(&self, n: &Node) -> bool {
        let Some(k) = self.known(&n.kind) else {
            return false;
        };
        n.fields
            .keys()
            .all(|key| (*key == AUTHOR_OWNED && k.def.author_owned) || k.def.field(*key).is_some())
    }
}

/// The kind of the node `parent` as a place: `Some(None)` for the root,
/// `Some(Some(kind))` for a node of the state, `None` for no node.
fn parent_kind(state: &State, parent: &NodeId) -> Option<Option<NodeKind>> {
    if *parent == ROOT {
        return Some(None);
    }
    state.node(parent).map(|p| Some(p.kind))
}

/// Why the writer's service refuses an op: its place in the write, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub at: usize,
    pub why: String,
}

/// The ops a program asked for, checked against its documents
/// (`profiles.md#what-the-writers-service-checks`), as records of the
/// shared ops with ids, members and files as the space holds them; parents
/// may be the index of an earlier `create` in the same write. Answers the
/// ops to write, with field 15 set on each `create` of an author-owned
/// kind, or which op is refused and why. `me` is whoever writes, for the
/// author-owned rule.
pub fn check(
    family: &Family,
    state: &State,
    me: &[u8; 32],
    ops: &[Record],
) -> Result<Vec<Record>, Refusal> {
    let mut out = Vec::new();
    // the kinds of the nodes this write makes, by their place
    let mut made: HashMap<usize, NodeKind> = HashMap::new();
    for (at, op) in ops.iter().enumerate() {
        let no = |why: String| Refusal { at, why };
        let number = op.get(0).and_then(Value::as_uint);
        let node = || -> Result<&Node, Refusal> {
            let id: NodeId = op
                .get(1)
                .and_then(Value::as_bytes)
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| no("it names no node by its id".into()))?;
            state
                .node(&id)
                .ok_or_else(|| no("there is no such node".into()))
        };
        // where a create or a move puts a node, as a place
        let place = |made: &HashMap<usize, NodeKind>| -> Result<Option<NodeKind>, Refusal> {
            match op.get(2) {
                Some(Value::Bytes(b)) => {
                    let id: NodeId = b
                        .as_slice()
                        .try_into()
                        .map_err(|_| no("a parent is 16 bytes".into()))?;
                    match parent_kind(state, &id) {
                        Some(k) => Ok(k),
                        None => Err(no("its parent is no node".into())),
                    }
                }
                Some(v) => {
                    let i = v
                        .as_uint()
                        .ok_or_else(|| no("a parent is an id or an index".into()))?;
                    made.get(&(i as usize))
                        .filter(|_| (i as usize) < at)
                        .map(|k| Some(*k))
                        .ok_or_else(|| no(format!("no create comes at {i} before it")))
                }
                None => Err(no("it has no parent".into())),
            }
        };
        let own = |n: &Node| -> Result<(), Refusal> {
            if n.author_owned() && n.creator != *me {
                return Err(no("that node is its author's own".into()));
            }
            Ok(())
        };
        match number {
            Some(32) => {
                let kind = op
                    .get(1)
                    .and_then(kind_of)
                    .ok_or_else(|| no("it has no kind".into()))?;
                let k = family
                    .known(&kind)
                    .ok_or_else(|| no("no document of this program declares its kind".into()))?;
                let p = place(&made)?;
                if !k.under.contains(&p) {
                    return Err(no(format!("a {} does not go there", k.def.name)));
                }
                if op.get(3).and_then(Value::as_text).is_none() {
                    return Err(no("it has no name".into()));
                }
                let mut fields = match op.get(4) {
                    None => Record::new(),
                    Some(v) => v
                        .as_record()
                        .cloned()
                        .ok_or_else(|| no("its fields are not a record".into()))?,
                };
                for (key, v) in fields.iter() {
                    let f = k
                        .def
                        .field(*key)
                        .ok_or_else(|| no(format!("a {} has no field {key}", k.def.name)))?;
                    if !f.holds(v) {
                        return Err(no(format!("field {key} ({}) is not of its type", f.name)));
                    }
                    if !f.chosen(v, &[]) {
                        return Err(no(format!(
                            "field {key} ({}) is not one of its choices",
                            f.name
                        )));
                    }
                }
                if k.def.author_owned {
                    fields.insert(AUTHOR_OWNED, 1u64);
                }
                if op.iter().any(|(k, _)| *k > 4) {
                    return Err(no("a create here has fields 1 to 4 only".into()));
                }
                made.insert(at, kind);
                out.push(op.clone().with(4, fields));
            }
            Some(33) => {
                let n = node()?;
                if !family.knows(n) {
                    return Err(no(
                        "this program does not know that node, or a field of it".into()
                    ));
                }
                own(n)?;
                let k = family.known(&n.kind).expect("known");
                let key = op
                    .get(2)
                    .and_then(Value::as_uint)
                    .ok_or_else(|| no("it names no field".into()))?;
                let f = k
                    .def
                    .field(key)
                    .ok_or_else(|| no(format!("a {} has no field {key}", k.def.name)))?;
                if let Some(v) = op.get(3) {
                    if !f.holds(v) {
                        return Err(no(format!("field {key} ({}) is not of its type", f.name)));
                    }
                    let now = n.fields.get(&key).into_iter().flatten();
                    let now: Vec<&Value> = now.filter_map(|v| v.value.as_ref()).collect();
                    if !f.chosen(v, &now) {
                        return Err(no(format!(
                            "field {key} ({}) is not one of its choices",
                            f.name
                        )));
                    }
                }
                if op.iter().any(|(k, _)| *k > 3) {
                    return Err(no("a set here has fields 1 to 3 only".into()));
                }
                out.push(op.clone());
            }
            Some(34) => {
                let n = node()?;
                if !family.knows(n) {
                    return Err(no(
                        "this program does not know that node, or a field of it".into()
                    ));
                }
                own(n)?;
                let k = family.known(&n.kind).expect("known");
                let p = place(&made)?;
                if !k.under.contains(&p) {
                    return Err(no(format!("a {} does not go there", k.def.name)));
                }
                if op.get(3).and_then(Value::as_text).is_none() {
                    return Err(no("it has no name".into()));
                }
                if op.iter().any(|(k, _)| *k > 3) {
                    return Err(no("a move here has fields 1 to 3 only".into()));
                }
                out.push(op.clone());
            }
            Some(35) | Some(36) => {
                let n = node()?;
                if family.known(&n.kind).is_none() {
                    return Err(no("this program does not know that node's kind".into()));
                }
                own(n)?;
                if op.iter().any(|(k, _)| *k > 1) {
                    return Err(no("a delete or restore here has field 1 only".into()));
                }
                out.push(op.clone());
            }
            _ => {
                return Err(no(
                    "a program writes create, set, move, delete and restore only".into(),
                ))
            }
        }
    }
    Ok(out)
}

fn kind_of(v: &Value) -> Option<NodeKind> {
    if let Some(n) = v.as_uint() {
        return Some(NodeKind::Uint(n));
    }
    v.as_bytes()
        .and_then(|b| b.try_into().ok())
        .map(NodeKind::Named)
}

/// `create` of a document node for `doc`, under the root.
pub fn document_node(doc: &Document) -> Record {
    Record::new()
        .with(0, 32u64)
        .with(1, DOCUMENT_NODE)
        .with(2, ROOT)
        // the empty name (D267): the document says its own title
        .with(3, "")
        .with(
            4,
            Record::new().with(1, doc.name).with(2, doc.bytes.clone()),
        )
}

/// The documents a space's document nodes hold, those whose bytes are the
/// name they stand for and are no malformed document.
pub fn documents_in(state: &State) -> Vec<Document> {
    let mut out: Vec<Document> = Vec::new();
    for n in state.children(&ROOT) {
        if n.kind != NodeKind::Uint(DOCUMENT_NODE) || n.deleted {
            continue;
        }
        let name = n.field(1).and_then(Value::as_bytes);
        let bytes = n.field(2).and_then(Value::as_bytes);
        let (Some(name), Some(bytes)) = (name, bytes) else {
            continue;
        };
        if name != name_of(bytes) || out.iter().any(|d| d.name[..] == *name) {
            continue;
        }
        if let Ok(d) = Document::parse(bytes) {
            out.push(d);
        }
    }
    out
}

/// What the application a space was started for calls itself, as the space's
/// genesis has the document: also where nothing vouches yet for what the
/// device that made the space wrote, and its state is empty.
pub fn title_at_start(sp: &crate::Space) -> Option<String> {
    let title = document_at_start(sp)?.title;
    (!title.is_empty()).then_some(title)
}

/// The document of the application a space was started for, as its genesis
/// has it.
pub fn document_at_start(sp: &crate::Space) -> Option<Document> {
    let genesis = sp.dag().get(&sp.id())?;
    let mut docs = genesis.ops().iter().filter_map(|op| {
        let r = op.record();
        let is = r.get(1).and_then(Value::as_uint) == Some(DOCUMENT_NODE);
        let fields = r.get(4).filter(|_| is)?.as_record()?;
        Document::parse(fields.get(2)?.as_bytes()?).ok()
    });
    docs.next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: u64, name: &str, ty: u64) -> Record {
        Record::new().with(1, key).with(2, name).with(3, ty)
    }

    fn doc(kinds: Vec<Record>) -> Vec<u8> {
        let r = Record::new()
            .with(0, DOCUMENT)
            .with(1, "Notes")
            .with(2, "Notes, kept together")
            .with(4, Record::new().with(1, true).with(2, 1u64))
            .with(5, Value::list(kinds.into_iter().map(Value::Record)))
            .with(6, "A note has a text.\n");
        r.encode()
    }

    fn note() -> Record {
        Record::new()
            .with(1, 1u64)
            .with(2, "note")
            .with(3, Value::list([Value::from(0u64)]))
            .with(5, Value::list([Value::Record(field(1, "text", 1))]))
    }

    #[test]
    fn a_document_is_named_by_its_hash_and_read_back() {
        let b = doc(vec![note()]);
        let d = Document::parse(&b).unwrap();
        assert_eq!(d.name, *blake3::hash(&b).as_bytes());
        assert_eq!(d.node_kind(1), NodeKind::Uint(1));
        assert_eq!(d.kind(1).unwrap().fields[0].ty, Type::Text);
    }

    #[test]
    fn malformed_documents_are_none() {
        // not canonical: a trailing byte
        let mut b = doc(vec![note()]);
        b.push(0);
        assert!(Document::parse(&b).is_err());
        // key 15 is the shared rules'
        let k = note().with(5, Value::list([Value::Record(field(15, "x", 1))]));
        assert!(Document::parse(&doc(vec![k])).is_err());
        // a type not in the table
        let k = note().with(5, Value::list([Value::Record(field(1, "x", 11))]));
        assert!(Document::parse(&doc(vec![k])).is_err());
        // under a kind it lacks
        let k = note().with(3, Value::list([Value::from(7u64)]));
        assert!(Document::parse(&doc(vec![k])).is_err());
        // two kinds of one number
        assert!(Document::parse(&doc(vec![note(), note()])).is_err());
        // a kind every space allows (round 1220c)
        for k in [crate::shared::INVITATION, crate::shared::TAKE_ON] {
            assert!(
                Document::parse(&doc(vec![note().with(1, k)])).is_err(),
                "{k}"
            );
        }
        // words with two spaces, or no line feed at the end
        for w in ["a  b\n", "a b", " a\n", "a\r\n"] {
            let r = Record::decode(&doc(vec![note()])).unwrap().with(6, w);
            assert!(Document::parse(&r.encode()).is_err(), "{w:?}");
        }
    }

    #[test]
    fn choices_are_of_a_text_and_each_is_one() {
        let with = |ty: u64, choices: Value| {
            let f = field(1, "shelf", ty).with(5, choices);
            Document::parse(&doc(vec![note().with(5, Value::list([Value::Record(f)]))]))
        };
        let of = |all: &[&str]| Value::list(all.iter().map(|c| Value::from(*c)));
        let d = with(1, of(&["to read", "reading", "read"])).unwrap();
        assert_eq!(d.kinds[0].fields[0].choices, ["to read", "reading", "read"]);
        let many: Vec<String> = (0..101).map(|n| n.to_string()).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(with(1, of(&many[..100])).is_ok());
        for wrong in [
            of(&[]),
            of(&many),
            of(&["read", ""]),
            of(&["read", "read"]),
            Value::from("read"),
            Value::list([Value::from(1u64)]),
        ] {
            assert!(with(1, wrong.clone()).is_err(), "{wrong:?}");
        }
        assert!(with(2, of(&["1"])).is_err(), "of an integer");
    }

    /// Whoever does not know a key goes by the rest
    /// (`profiles.md#what-may-be-added`).
    #[test]
    fn a_key_nobody_knows_is_passed_by() {
        let f = field(1, "text", 1).with(9, "later");
        let k = note()
            .with(5, Value::list([Value::Record(f)]))
            .with(9, 1u64);
        let r = Record::decode(&doc(vec![k])).unwrap().with(12, "later");
        let d = Document::parse(&r.encode()).unwrap();
        assert_eq!(d.kinds[0].fields.len(), 1);
    }

    #[test]
    fn a_file_may_say_what_it_is_called() {
        let blob = crate::files::BlobRef {
            id: [1; 32],
            key: [2; 32],
            size: 9,
            levels: 0,
        };
        let r = blob.to_record();
        let called = |name: &str| Called::new(Some(name.into()), Some("application/pdf".into()));
        let with = called("Pattern, page 1.pdf").unwrap().beside(r.clone());
        assert!(Type::File.holds(&Value::Record(with.clone())));
        assert_eq!(Called::of(&with), called("Pattern, page 1.pdf"));
        assert_eq!(crate::files::BlobRef::from_record(&with), Some(blob));
        assert!(
            Type::File.holds(&Value::Record(r.clone())),
            "or say nothing"
        );
        for name in ["", "a/b", "a\nb", &"x".repeat(256)] {
            assert!(called(name).is_err(), "{name:?}");
            let r = Value::Record(r.clone().with(5, name));
            assert!(!Type::File.holds(&r), "{name:?}");
        }
        assert!(called(&"x".repeat(255)).is_ok());
        assert!(!Type::File.holds(&Value::Record(r.clone().with(6, "x".repeat(128)))));
        assert!(!Type::File.holds(&Value::Record(r.with(5, 7u64))));
    }

    #[test]
    fn a_day_is_a_whole_number_on_either_side_of_1970() {
        assert!(Type::Day.holds(&Value::from(-20_000i64)));
        assert!(!Type::Day.holds(&Value::from("24 December")));
        let k = note().with(5, Value::list([Value::Record(field(1, "on", 10))]));
        let d = Document::parse(&doc(vec![k])).unwrap();
        assert_eq!(d.kinds[0].fields[0].ty, Type::Day);
        assert_eq!(Type::Day.number(), 10);
    }

    #[test]
    fn children_translations_and_their_places_are_malformed() {
        // D105: fields 3, 7 and 8 are retired, and a place is a kind of
        // this document or the root
        let plain = Record::decode(&doc(vec![note()])).unwrap();
        for (k, v) in [
            (3, Value::from([7u8; 32])),
            (7, Value::from([7u8; 32])),
            (8, Value::from("en")),
        ] {
            let mut r = plain.clone();
            r.insert(k, v);
            assert!(Document::parse(&r.encode()).is_err(), "field {k}");
        }
        let elsewhere = note().with(
            3,
            Value::list([Value::Record(
                Record::new().with(1, [7u8; 32]).with(2, 1u64),
            )]),
        );
        assert!(Document::parse(&doc(vec![elsewhere])).is_err());
    }

    #[test]
    fn two_documents_of_one_program_keep_their_kinds_apart() {
        let a = Document::parse(&doc(vec![note()])).unwrap();
        let other = Record::decode(&doc(vec![note().with(2, "memo")]))
            .unwrap()
            .with(1, "Memos");
        let b = Document::parse(&other.encode()).unwrap();
        let f = Family::new(vec![a.clone(), b.clone()]).unwrap();
        let k = NodeKind::Uint(1);
        assert_eq!(f.only(&[a.name]).known(&k).unwrap().document, a.name);
        assert_eq!(f.only(&[b.name]).known(&k).unwrap().def.name, "memo");
    }
}
