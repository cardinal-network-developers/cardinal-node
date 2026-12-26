//! A copy of an application's space, or of one thing in it, given to
//! someone to keep (`basics/copies.md`, D368): what goes in it, its form,
//! what of it is malformed, and what is written to keep one. The files'
//! bytes, and where a copy is sent and kept, are the service's.

use std::collections::{HashMap, HashSet, VecDeque};

use cardinal_encoding::{Record, Value};

use crate::application::{self, Called, Document, Family, Type};
use crate::entry::{derived_id, IdentityId, NodeKind};
use crate::files::BlobRef;
use crate::space::Space;
use crate::state::{Node, State, AUTHOR_OWNED_FIELD, ROOT};
use crate::NodeId;
use cardinal_identity::EntryId;

/// The kind of a copy's node, under a message: the Basic's draft name.
pub fn kind() -> [u8; 32] {
    *blake3::hash(b"cardinal basics copies, draft 1").as_bytes()
}

/// The most things in one copy.
pub const MOST_THINGS: usize = 65_536;

/// The most bytes of its record.
pub const MOST_RECORD: usize = 8 << 20;

/// The most characters of what a copy is called, and of what it holds.
pub const MOST_WORDS: usize = 120;

/// Whether `t` is the one line a copy's words are.
pub fn words_ok(t: &str) -> bool {
    !t.trim().is_empty() && t.chars().count() <= MOST_WORDS && !t.chars().any(char::is_control)
}

/// A copy's node under a message (`basics/copies.md`, "Where it lives").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    /// What it is called, in the sender's words.
    pub called: String,
    /// What it holds, in the program's words.
    pub holds: Option<String>,
    /// The application, by its document's hash.
    pub application: [u8; 32],
    /// One thing, not a whole space.
    pub thing: bool,
    /// The content.
    pub content: BlobRef,
    /// The look the space brings, as its node holds it, unchecked (D372).
    pub look: Option<Vec<u8>>,
}

impl Sent {
    /// The node's fields, but for field 15.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.called.as_str())
            .with_opt(2, self.holds.as_deref())
            .with(3, self.application)
            .with_opt(4, self.thing.then_some(true))
            .with(5, self.content.to_record())
            .with_opt(6, self.look.as_deref())
    }

    /// Reads a node's fields: `None` where one is missing or not of its
    /// type, or where one of them was set apart.
    pub fn of(n: &Node) -> Option<Sent> {
        let one = |k: u64| match n.values(k) {
            [] => Some(None),
            [v] => Some(v.value.as_ref()),
            _ => None,
        };
        let line = |v: &Value| {
            let t = v.as_text().filter(|t| words_ok(t))?;
            Some(t.to_owned())
        };
        Some(Sent {
            called: line(one(1)??)?,
            holds: match one(2)? {
                None => None,
                Some(v) => Some(line(v)?),
            },
            application: one(3)??.as_bytes()?.try_into().ok()?,
            thing: match one(4)? {
                None => false,
                Some(v) => v.as_bool()?,
            },
            content: BlobRef::from_record(one(5)??.as_record()?)?,
            // one that is wrong takes nothing from the copy
            look: one(6)
                .flatten()
                .and_then(Value::as_bytes)
                .map(<[u8]>::to_vec),
        })
    }

    /// The copy a message carries, with its node: the only one of its kind
    /// there that the message's own author made.
    pub fn under(state: &State, message: &NodeId, author: &IdentityId) -> Option<(NodeId, Sent)> {
        let named = NodeKind::Named(kind());
        let mut made = state
            .children(message)
            .into_iter()
            .filter(|n| n.kind == named && !n.gone() && n.creator == *author && n.author_owned());
        match (made.next(), made.next()) {
            (Some(n), None) => Some((n.id, Sent::of(n)?)),
            _ => None,
        }
    }
}

/// One thing in a copy.
#[derive(Clone, Debug, PartialEq)]
struct Thing {
    kind: u64,
    /// What it stands under, by its place; `None` at the top.
    under: Option<usize>,
    name: String,
    /// Each value as the document types it, but a node by its place among
    /// the things and a file by its place among the files.
    fields: Record,
}

/// What a copy holds, but for its files' bytes.
#[derive(Clone, Debug)]
pub struct Content {
    /// The application document.
    pub document: Document,
    things: Vec<Thing>,
    /// The size of each file, in their order.
    pub files: Vec<u64>,
    /// What each is called, in the same order; none where none says it.
    called: Vec<Called>,
}

/// Whether a value holds what is shaped as a blob reference, at any depth.
fn holds_reference(v: &Value) -> bool {
    if let Some(r) = v.as_record() {
        return BlobRef::from_record(r).is_some() || r.iter().any(|(_, x)| holds_reference(x));
    }
    v.as_list().is_some_and(|l| l.iter().any(holds_reference))
}

/// `f` of each value of a list, or of the one: a list keeps what `f`
/// gives something for.
fn each(list: bool, v: &Value, mut f: impl FnMut(&Value) -> Option<Value>) -> Option<Value> {
    match list {
        false => f(v),
        true => Some(Value::List(v.as_list()?.iter().filter_map(f).collect())),
    }
}

/// Where a node stands among the others of its space, in the order they
/// were made: by the time of its entry; and of one time, those the space's
/// initial state carried first, as it ranked them, then in log order, and
/// within an entry by the order of its ops.
pub fn made_order(sp: &Space, n: &Node) -> (Option<u64>, u8, usize, u32, NodeId) {
    match sp.state().carried_rank(&n.id) {
        Some(r) => (n.created, 0, r as usize, 0, n.id),
        None => {
            let at = sp.dag().position(&n.created_in).unwrap_or(usize::MAX);
            (n.created, 1, at, n.created_op(), n.id)
        }
    }
}

/// The field that says where a thing of this kind stands among the others
/// (`basics/looks.md`, "The order of things"), if it has one.
fn order_field(k: &application::KindDef) -> Option<u64> {
    let named = |f: &&application::FieldDef| f.name == "order" && f.ty == Type::Text && !f.list;
    let f = k.fields.iter().find(named)?;
    f.choices.is_empty().then_some(f.key)
}

/// Where a thing stands: by its place, or where it has none, by when it was made.
fn place(n: &Node, field: u64) -> String {
    let own = n.fields.get(&field).and_then(|all| {
        let v = all.iter().rev().find_map(|v| v.value.as_ref())?;
        let is = |p: &&str| {
            (1..=200).contains(&p.len())
                && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        v.as_text().filter(is).map(str::to_owned)
    });
    own.unwrap_or_else(|| format!("{:012x}", n.created.unwrap_or(0).min(0xffff_ffff_ffff)))
}

impl Content {
    /// Takes a copy of what `sp`, a space of the application `document`,
    /// shows now, or of `node` and what is beneath it; with the files it
    /// holds, in the order the copy lists them. Or says why there is none.
    ///
    /// The things are listed as they were made, which is how groups stand.
    /// Kept, they are all made in one instant, so each is given a place of
    /// its own, as the lists stand here. The places only count: they do not
    /// say when anything was made or moved, and come before that of whatever
    /// is added to the copy later.
    pub fn take(
        sp: &Space,
        document: &Document,
        node: Option<&NodeId>,
    ) -> Result<(Content, Vec<BlobRef>), String> {
        let st = sp.state();
        let family = Family::new(vec![document.clone()])?;
        let goes = |n: &Node| {
            let known = family.known(&n.kind);
            known.is_some_and(|k| !k.def.author_owned)
                && !n.gone()
                && family.fits(st, n)
                && !crate::looks::passed_over(sp, document, n)
        };
        let children = |at: &NodeId| {
            let mut all: Vec<&Node> = st.children(at).into_iter().filter(|n| goes(n)).collect();
            all.sort_by_key(|n| made_order(sp, n));
            all
        };
        let top: Vec<&Node> = match node {
            None => children(&ROOT),
            Some(id) => {
                let n = st.node(id).filter(|n| st.is_visible(&n.id) && goes(n));
                let n = n.ok_or("there is no such thing there to copy")?;
                let k = family.known(&n.kind).expect("it goes");
                if !k.under.contains(&None) {
                    return Err(format!("a {} cannot be sent alone", k.def.name));
                }
                vec![n]
            }
        };
        // each before what is beneath it, in the order they were made
        let mut nodes: Vec<(&Node, Option<usize>)> = Vec::new();
        let mut places: HashMap<NodeId, usize> = HashMap::new();
        let mut waiting: Vec<(&Node, Option<usize>)> =
            top.into_iter().rev().map(|n| (n, None)).collect();
        while let Some((n, under)) = waiting.pop() {
            if places.contains_key(&n.id) {
                continue;
            }
            let at = nodes.len();
            if at == MOST_THINGS {
                return Err("there is too much in it for one copy".into());
            }
            places.insert(n.id, at);
            nodes.push((n, under));
            waiting.extend(children(&n.id).into_iter().rev().map(|c| (c, Some(at))));
        }
        if nodes.is_empty() {
            return Err("there is nothing in it to copy".into());
        }
        // where each stands among those of its kind in one thing; one sent
        // alone stands nowhere yet
        let def = |n: &Node| &family.known(&n.kind).expect("it goes").def;
        let mut listed: Vec<_> = nodes
            .iter()
            .skip(usize::from(node.is_some()))
            .filter_map(|(n, under)| {
                let key = order_field(def(n))?;
                Some(((*under, def(n).kind), place(n, key), n.id))
            })
            .collect();
        listed.sort_unstable();
        let mut stands: HashMap<NodeId, String> = HashMap::new();
        for list in listed.chunk_by(|a, b| a.0 == b.0) {
            let all = list.iter().enumerate();
            stands.extend(all.map(|(i, (.., id))| (*id, format!("{i:011x}8"))));
        }
        let mut files: Vec<BlobRef> = Vec::new();
        let mut called: Vec<Called> = Vec::new();
        let mut things = Vec::with_capacity(nodes.len());
        for (n, under) in &nodes {
            let def = def(n);
            let order = order_field(def);
            let mut fields = Record::new();
            for (key, values) in &n.fields {
                let Some(f) = def.field(*key).filter(|_| *key != AUTHOR_OWNED_FIELD) else {
                    continue;
                };
                if order == Some(*key) {
                    continue;
                }
                // of one set apart, the last by entry, as a reader takes it
                let Some(v) = values.iter().rev().find_map(|v| v.value.as_ref()) else {
                    continue;
                };
                let v = match f.ty {
                    Type::Member => None,
                    Type::Node => each(f.list, v, |x| {
                        let id: NodeId = x.as_bytes()?.try_into().ok()?;
                        places.get(&id).map(|at| Value::from(*at as u64))
                    }),
                    Type::File => each(f.list, v, |x| {
                        let r = x.as_record()?;
                        let (b, c) = (BlobRef::from_record(r)?, Called::of(r).ok()?);
                        // one file by two names is there twice
                        let mut all = files.iter().zip(&called);
                        let at = all.position(|(f, n)| f.id == b.id && *n == c);
                        let at = at.unwrap_or_else(|| {
                            files.push(b);
                            called.push(c);
                            files.len() - 1
                        });
                        Some(Value::from(at as u64))
                    }),
                    _ if holds_reference(v) => None,
                    _ => Some(v.clone()),
                };
                if let Some(v) = v {
                    fields.insert(*key, v);
                }
            }
            if let (Some(key), Some(place)) = (order, stands.remove(&n.id)) {
                fields.insert(key, place);
            }
            things.push(Thing {
                kind: match n.kind {
                    NodeKind::Uint(k) => k,
                    NodeKind::Named(_) => return Err("it holds what cannot be copied".into()),
                },
                under: *under,
                name: n.name.clone(),
                fields,
            });
        }
        let content = Content {
            document: document.clone(),
            things,
            files: files.iter().map(|b| b.size).collect(),
            called: match called.iter().any(|c| *c != Called::default()) {
                true => called,
                false => Vec::new(),
            },
        };
        if content.to_record().encoded_len() > MOST_RECORD {
            return Err("there is too much in it for one copy".into());
        }
        Ok((content, files))
    }

    /// The bytes before the files': the record's length, and the record.
    pub fn head(&self) -> Vec<u8> {
        let r = self.to_record().encode();
        [&(r.len() as u32).to_be_bytes()[..], &r].concat()
    }

    fn to_record(&self) -> Record {
        let things = self.things.iter().map(|t| {
            let has = |r: &Record| r.iter().next().is_some();
            Value::Record(
                Record::new()
                    .with(1, t.kind)
                    .with_opt(2, t.under.map(|u| u as u64))
                    .with_opt(3, (!t.name.is_empty()).then_some(t.name.as_str()))
                    .with_opt(4, has(&t.fields).then(|| t.fields.clone())),
            )
        });
        let files: Vec<Value> = self.files.iter().map(|s| Value::from(*s)).collect();
        let called = self.called.iter().map(|c| c.clone().alone());
        let called: Vec<Value> = called.map(Value::Record).collect();
        Record::new()
            .with(1, self.document.bytes.clone())
            .with(2, Value::List(things.collect()))
            .with_opt(3, (!files.is_empty()).then_some(Value::List(files)))
            .with_opt(4, (!called.is_empty()).then_some(Value::List(called)))
    }

    /// How long the record is, from a content's first 4 bytes, where the
    /// content is `size` bytes.
    pub fn record_len(first: [u8; 4], size: u64) -> Result<usize, String> {
        let n = u32::from_be_bytes(first) as usize;
        if n > MOST_RECORD || n as u64 + 4 > size {
            return Err(bad("its record is longer than it may be"));
        }
        Ok(n)
    }

    /// Reads the record of a copy whose node is `sent`, whose content is
    /// `size` bytes in all, and checks all of it: what is not as
    /// `basics/copies.md` says is no copy at all.
    pub fn read(record: &[u8], size: u64, sent: &Sent) -> Result<Content, String> {
        let r = Record::decode(record).map_err(|e| bad(&format!("{e}")))?;
        only(&r, 4)?;
        let document = r.get(1).and_then(Value::as_bytes);
        let document = Document::parse(document.ok_or_else(|| bad("it has no document"))?)?;
        if document.name != sent.application {
            return Err(bad("its document is not the one it names"));
        }
        let files: Vec<u64> = match r.get(3) {
            None => Vec::new(),
            Some(v) => v
                .as_list()
                .filter(|l| !l.is_empty())
                .and_then(|l| l.iter().map(Value::as_uint).collect())
                .ok_or_else(|| bad("the sizes of its files are not a list of sizes"))?,
        };
        let called: Vec<Called> = match r.get(4) {
            None => Vec::new(),
            Some(v) => v
                .as_list()
                .filter(|l| l.len() == files.len())
                .and_then(|l| l.iter().map(|v| Called::read(v.as_record()?)).collect())
                .filter(|l: &Vec<Called>| l.iter().any(|c| *c != Called::default()))
                .ok_or_else(|| bad("what its files are called is not as it may be"))?,
        };
        let all = files
            .iter()
            .try_fold(record.len() as u64 + 4, |a, s| a.checked_add(*s));
        if all != Some(size) {
            return Err(bad("it is not as long as it says"));
        }
        let given = r.get(2).and_then(Value::as_list).unwrap_or(&[]);
        if given.is_empty() || given.len() > MOST_THINGS {
            return Err(bad("it has nothing in it, or too much"));
        }
        let family = Family::new(vec![document.clone()])?;
        let mut things: Vec<Thing> = Vec::with_capacity(given.len());
        let mut named: HashSet<u64> = HashSet::new();
        for (at, v) in given.iter().enumerate() {
            let t = v
                .as_record()
                .ok_or_else(|| bad("a thing is not a record"))?;
            only(t, 4)?;
            let kind = t.get(1).and_then(Value::as_uint);
            let kind = kind.ok_or_else(|| bad("a thing has no kind"))?;
            let known = family.known(&document.node_kind(kind));
            let known = known
                .filter(|k| !k.def.author_owned)
                .ok_or_else(|| bad("a thing is of no kind a copy may have"))?;
            let under = match t.get(2) {
                None => None,
                Some(v) => {
                    let u = v.as_uint().filter(|u| (*u as usize) < at);
                    Some(u.ok_or_else(|| bad("a thing stands under none before it"))? as usize)
                }
            };
            let place = under.map(|u| document.node_kind(things[u].kind));
            if !known.under.contains(&place) {
                return Err(bad(&format!("a {} does not go there", known.def.name)));
            }
            if sent.thing && under.is_none() != (at == 0) {
                return Err(bad("it is of one thing and holds more"));
            }
            let name = match t.get(3) {
                None => String::new(),
                Some(v) => v
                    .as_text()
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| bad("a name is not text"))?
                    .to_owned(),
            };
            let fields = match t.get(4) {
                None => Record::new(),
                Some(v) => v
                    .as_record()
                    .filter(|r| r.iter().next().is_some())
                    .cloned()
                    .ok_or_else(|| bad("a thing's fields are not a record"))?,
            };
            for (key, v) in fields.iter() {
                let f = known.def.field(*key);
                let f = f.ok_or_else(|| bad("a field is not one its kind has"))?;
                let one = |x: &Value| match f.ty {
                    Type::Member => false,
                    Type::Node => x.as_uint().is_some_and(|n| n < given.len() as u64),
                    Type::File => x.as_uint().is_some_and(|n| {
                        named.insert(n);
                        n < files.len() as u64
                    }),
                    t => t.holds(x) && !holds_reference(x),
                };
                let ok = match f.list {
                    false => Some(v).into_iter().all(one),
                    true => v.as_list().is_some_and(|l| l.iter().all(one)),
                };
                if !ok {
                    return Err(bad(&format!("field {key} ({}) is not of its type", f.name)));
                }
            }
            things.push(Thing {
                kind,
                under,
                name,
                fields,
            });
        }
        if named.len() != files.len() {
            return Err(bad("it has a file nothing names"));
        }
        Ok(Content {
            document,
            things,
            files,
            called,
        })
    }

    /// How many things it holds.
    pub fn len(&self) -> usize {
        self.things.len()
    }

    /// Never: a copy holds one thing at least.
    pub fn is_empty(&self) -> bool {
        self.things.is_empty()
    }
}

fn bad(why: &str) -> String {
    format!("this copy is malformed: {why}")
}

/// Whether a record has no key but 1 to `most`.
fn only(r: &Record, most: u64) -> Result<(), String> {
    match r.iter().all(|(k, _)| (1..=most).contains(k)) {
        true => Ok(()),
        false => Err(bad("it has a key it may not have")),
    }
}

/// The most bytes of one field written with its node, and of all of them;
/// what is over goes in a `set` of its own.
const MOST_BESIDE: usize = 16 * 1024;

/// Writes a copy into a space: gives the ops of each entry, told the entry
/// each time ([`Making::wrote`]), until there are none.
pub struct Making<'a> {
    content: &'a Content,
    /// The files as the space holds them, in the copy's order.
    files: &'a [BlobRef],
    family: Family,
    /// The nodes made, by the things' places.
    made: Vec<NodeId>,
    /// Which thing each `create` of the entry being written makes.
    writing: usize,
    /// Fields to set once every thing is there.
    later: VecDeque<(usize, u64, Value)>,
    most: usize,
}

impl<'a> Making<'a> {
    /// Of `content`, in entries of at most about `most` bytes.
    pub fn new(content: &'a Content, files: &'a [BlobRef], most: usize) -> Result<Self, String> {
        if files.len() != content.files.len() {
            return Err("its files are not all here".into());
        }
        Ok(Making {
            content,
            files,
            // what was in the space it is of stays as it stood, also a text
            // that is none of a field's choices
            family: Family::new(vec![content.document.clone().with_any_text()])?,
            made: Vec::with_capacity(content.things.len()),
            writing: 0,
            later: VecDeque::new(),
            most,
        })
    }

    /// The first thing's node, once it is made.
    pub fn first(&self) -> Option<NodeId> {
        self.made.first().copied()
    }

    /// The ops of the next entry, checked against `state` as any write of
    /// `me` is; `None` once all is written.
    pub fn next(&mut self, state: &State, me: &IdentityId) -> Result<Option<Vec<Record>>, String> {
        let mut ops: Vec<Record> = Vec::new();
        let mut size = 0;
        let start = self.made.len();
        self.writing = 0;
        while let Some(t) = self.content.things.get(start + ops.len()) {
            let at = start + ops.len();
            let (op, later) = self.create(at, t, start);
            let n = op.encoded_len() + 8;
            if !ops.is_empty() && size + n > self.most {
                break;
            }
            size += n;
            ops.push(op);
            self.later.extend(later);
        }
        self.writing = ops.len();
        if ops.is_empty() {
            while let Some((at, key, v)) = self.later.front() {
                let op = Record::new()
                    .with(0, 33u64)
                    .with(1, self.made[*at])
                    .with(2, *key)
                    .with(3, self.with_nodes(*at, *key, v));
                let n = op.encoded_len() + 8;
                if !ops.is_empty() && size + n > self.most {
                    break;
                }
                size += n;
                ops.push(op);
                self.later.pop_front();
            }
        }
        if ops.is_empty() {
            return Ok(None);
        }
        application::check(&self.family, state, me, &ops)
            .map(Some)
            .map_err(|r| r.why)
    }

    /// The entry the last ops were written in.
    pub fn wrote(&mut self, entry: &EntryId) {
        let made = (0..self.writing).map(|i| derived_id(entry, i));
        self.made.extend(made);
        self.writing = 0;
    }

    fn field_type(&self, at: usize, key: u64) -> (Type, bool) {
        let kind = self
            .content
            .document
            .node_kind(self.content.things[at].kind);
        let f = self.family.known(&kind).and_then(|k| k.def.field(key));
        let f = f.expect("read and checked");
        (f.ty, f.list)
    }

    /// A value whose nodes are given by their places, by their ids.
    fn with_nodes(&self, at: usize, key: u64, v: &Value) -> Value {
        match self.field_type(at, key) {
            (Type::Node, list) => each(list, v, |x| {
                Some(Value::from(self.made[x.as_uint()? as usize]))
            })
            .expect("read and checked"),
            _ => v.clone(),
        }
    }

    /// The `create` of the thing at `at`, in an entry whose first is at
    /// `start`, and the fields to set later: those that name nodes, and
    /// what is too large to go with it.
    #[allow(clippy::type_complexity)]
    fn create(&self, at: usize, t: &Thing, start: usize) -> (Record, Vec<(usize, u64, Value)>) {
        let mut fields = Record::new();
        let mut later = Vec::new();
        let mut size = 0;
        for (key, v) in t.fields.iter() {
            let (ty, list) = self.field_type(at, *key);
            let v = match ty {
                Type::File => each(list, v, |x| {
                    let at = x.as_uint()? as usize;
                    let called = self.content.called.get(at).cloned().unwrap_or_default();
                    Some(Value::Record(called.beside(self.files[at].to_record())))
                })
                .expect("read and checked"),
                _ => v.clone(),
            };
            let n = v.encoded_len();
            if ty == Type::Node || size + n > MOST_BESIDE {
                later.push((at, *key, v));
                continue;
            }
            size += n;
            fields.insert(*key, v);
        }
        let under: Value = match t.under {
            None => Value::from(ROOT),
            Some(u) if u < start => Value::from(self.made[u]),
            Some(u) => Value::from((u - start) as u64),
        };
        let kind = self.content.document.node_kind(t.kind);
        let op = Record::new()
            .with(0, 32u64)
            .with(1, kind.to_value())
            .with(2, under)
            .with(3, t.name.as_str())
            .with(4, fields);
        (op, later)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: u64, name: &str, ty: u64, list: bool) -> Value {
        let f = Record::new().with(1, key).with(2, name).with(3, ty);
        Value::Record(f.with_opt(4, list.then_some(true)))
    }

    fn kind_of(n: u64, name: &str, under: u64, own: bool, fields: Vec<Value>) -> Value {
        let k = Record::new()
            .with(1, n)
            .with(2, name)
            .with(3, Value::list([Value::from(under)]))
            .with_opt(4, own.then_some(true));
        Value::Record(k.with(5, Value::List(fields)))
    }

    /// Recipes, with steps and comments under them.
    fn doc() -> Vec<u8> {
        let recipe = vec![
            field(1, "name", 1, false),
            field(2, "photo", 8, false),
            field(3, "more photos", 8, true),
            field(4, "cook", 7, false),
            field(5, "goes with", 6, true),
            field(6, "minutes", 2, false),
            field(7, "loose", 9, false),
        ];
        let words = || vec![field(1, "words", 1, false)];
        Record::new()
            .with(0, application::DOCUMENT)
            .with(1, "Recipes")
            .with(2, "What you cook.")
            .with(
                5,
                Value::list([
                    kind_of(1, "recipe", 0, false, recipe),
                    kind_of(2, "step", 1, false, words()),
                    kind_of(3, "comment", 1, true, words()),
                ]),
            )
            .with(6, "A recipe has steps.\n")
            .encode()
    }

    fn sent(thing: bool) -> Sent {
        Sent {
            called: "Recipes".into(),
            holds: Some("2 recipes".into()),
            application: application::name_of(&doc()),
            thing,
            content: BlobRef {
                id: [1; 32],
                key: [2; 32],
                size: 9,
                levels: 0,
            },
            look: None,
        }
    }

    fn thing(kind: u64, under: Option<u64>, fields: Record) -> Record {
        let some = fields.iter().next().is_some();
        Record::new()
            .with(1, kind)
            .with_opt(2, under)
            .with_opt(4, some.then_some(fields))
    }

    fn whole(things: Vec<Record>, files: &[u64]) -> Record {
        let things = things.into_iter().map(Value::Record);
        let sizes: Vec<Value> = files.iter().map(|f| Value::from(*f)).collect();
        Record::new()
            .with(1, doc())
            .with(2, Value::List(things.collect()))
            .with_opt(3, (!sizes.is_empty()).then_some(Value::List(sizes)))
    }

    /// Two recipes that name each other, the first with a photo, and a step.
    fn good() -> Record {
        let photo = Record::new()
            .with(1, "Pie")
            .with(2, 0u64)
            .with(5, Value::list([Value::from(1u64)]));
        let other = Record::new()
            .with(3, Value::list([Value::from(1u64), Value::from(0u64)]))
            .with(5, Value::list([Value::from(0u64)]));
        whole(
            vec![
                thing(1, None, photo),
                thing(1, None, other),
                thing(2, Some(0), Record::new().with(1, "Bake")),
            ],
            &[5, 7],
        )
    }

    fn read_as(r: &Record, files: u64, s: &Sent) -> Result<Content, String> {
        let b = r.encode();
        Content::read(&b, b.len() as u64 + 4 + files, s)
    }

    #[test]
    fn a_copy_is_read_back_as_it_was() {
        let c = read_as(&good(), 12, &sent(false)).unwrap();
        assert_eq!((c.len(), &c.files[..]), (3, &[5, 7][..]));
        assert_eq!(c.to_record(), good());
        let head = c.head();
        let n = Content::record_len(head[..4].try_into().unwrap(), head.len() as u64);
        assert_eq!(&head[4..], good().encode());
        assert_eq!(n.unwrap(), head.len() - 4);
    }

    #[test]
    fn what_is_malformed_is_no_copy() {
        let bad = |r: Record, files: u64, why: &str| {
            let e = read_as(&r, files, &sent(false)).err();
            assert!(e.is_some(), "taken: {why}");
        };
        let one = |f: Record| whole(vec![thing(1, None, f)], &[]);
        bad(good(), 11, "shorter than it says");
        bad(good(), 13, "longer than it says");
        bad(good().with(5, 1u64), 12, "another key");
        let called = |all: Vec<Record>| Value::list(all.into_iter().map(Value::Record));
        let pdf = || Record::new().with(1, "Pie.pdf").with(2, "application/pdf");
        let none = Record::new;
        assert!(read_as(
            &good().with(4, called(vec![none(), pdf()])),
            12,
            &sent(false)
        )
        .is_ok());
        for (all, why) in [
            (vec![pdf()], "fewer names than files"),
            (vec![pdf(), pdf(), pdf()], "more names than files"),
            (vec![none(), none()], "names, and none in them"),
            (vec![none(), pdf().with(3, 1u64)], "more than a name"),
            (vec![none(), pdf().with(1, "a/b")], "a name that is a path"),
        ] {
            bad(good().with(4, called(all)), 12, why);
        }
        bad(good().with(4, 1u64), 12, "names that are none");
        bad(good().without(&[1]), 12, "no document");
        bad(good().with(1, vec![1u8, 2]), 12, "a malformed document");
        let mut other = Record::decode(&doc()).unwrap();
        other.insert(1, "Recipes 2");
        bad(good().with(1, other.encode()), 12, "another document");
        bad(whole(vec![], &[]), 0, "nothing in it");
        bad(good().without(&[2]), 12, "nothing in it");
        bad(
            good().with(3, Value::List(vec![])),
            0,
            "an empty list of files",
        );
        bad(good().with(3, "x"), 12, "sizes that are none");
        let huge = Value::List(vec![Value::from((1u64 << 60) - 1); 17]);
        bad(good().with(3, huge), 12, "sizes past counting");
        bad(
            whole(vec![thing(9, None, Record::new())], &[]),
            0,
            "no such kind",
        );
        bad(
            whole(vec![thing(2, None, Record::new())], &[]),
            0,
            "a step alone",
        );
        let r = || thing(1, None, Record::new());
        bad(
            whole(vec![r(), thing(3, Some(0), Record::new())], &[]),
            0,
            "a comment, its author's alone",
        );
        bad(
            whole(vec![r(), thing(2, Some(1), Record::new())], &[]),
            0,
            "under itself",
        );
        bad(
            whole(vec![r(), thing(2, Some(2), Record::new()), r()], &[]),
            0,
            "under one after it",
        );
        bad(
            whole(vec![r().with(5, 1u64)], &[]),
            0,
            "a thing's other key",
        );
        bad(whole(vec![r().with(3, "")], &[]), 0, "an empty name");
        bad(
            whole(vec![r().with(4, Record::new())], &[]),
            0,
            "no fields, said",
        );
        bad(whole(vec![r().without(&[1])], &[]), 0, "no kind");
        bad(one(Record::new().with(9, "x")), 0, "no such field");
        bad(one(Record::new().with(15, 1u64)), 0, "whose it is");
        bad(
            one(Record::new().with(1, 5u64)),
            0,
            "a name that is a number",
        );
        bad(one(Record::new().with(4, [7u8; 32])), 0, "a member");
        bad(one(Record::new().with(4, 0u64)), 0, "a member by number");
        bad(
            one(Record::new().with(5, Value::list([Value::from(1u64)]))),
            0,
            "a node that is not there",
        );
        bad(
            one(Record::new().with(5, Value::list([Value::from([1u8; 16])]))),
            0,
            "a node by its id",
        );
        bad(one(Record::new().with(5, 0u64)), 0, "one node for a list");
        bad(
            one(Record::new().with(2, 0u64)),
            0,
            "a file that is not there",
        );
        let reference = sent(false).content.to_record();
        bad(
            one(Record::new().with(2, reference.clone())),
            0,
            "a file by reference",
        );
        let deep = Record::new().with(1, Value::list([Value::Record(reference)]));
        bad(
            one(Record::new().with(7, deep)),
            0,
            "a reference within a record",
        );
        bad(whole(vec![r()], &[3]), 3, "a file nothing names");
        // not canonical
        let mut b = good().encode();
        b.push(0);
        assert!(Content::read(&b, b.len() as u64 + 16, &sent(false)).is_err());
        assert!(Content::read(b"photo", 21, &sent(false)).is_err());
        // a length past the content, or past what a record may be
        assert!(Content::record_len([0, 0, 0, 6], 9).is_err());
        assert!(Content::record_len([0, 0, 0, 5], 9).is_ok());
        assert!(Content::record_len([0xff; 4], u64::MAX).is_err());
    }

    #[test]
    fn one_thing_is_one_with_what_is_beneath_it() {
        let step = || thing(2, Some(0), Record::new());
        let r = || thing(1, None, Record::new());
        assert!(read_as(&whole(vec![r(), step(), step()], &[]), 0, &sent(true)).is_ok());
        assert!(read_as(&whole(vec![r(), r()], &[]), 0, &sent(true)).is_err());
        assert!(read_as(&whole(vec![r(), step(), r()], &[]), 0, &sent(false)).is_ok());
        assert!(read_as(&whole(vec![r(), step(), r()], &[]), 0, &sent(true)).is_err());
    }

    #[test]
    fn a_copy_s_words_are_one_line() {
        assert!(words_ok("Apple pie"));
        assert!(words_ok(&"é".repeat(MOST_WORDS)));
        for t in ["", "  ", "a\nb", "a\u{7}"] {
            assert!(!words_ok(t), "{t:?}");
        }
        assert!(!words_ok(&"a".repeat(MOST_WORDS + 1)));
    }
}
