//! What the work that awaits review did in a space, in one line for each of the
//! latest entries `review` lists, but for a message, which stands for itself:
//!
//! `Deleted "Butter". Before that: added "Milk" and "Eggs", and 4 more`
//!
//! The first sentence is that entry alone, since that is what "Not me from
//! here" leaves out; the second is what came before it, which the same answer
//! keeps. Things go by the names the windows give them (`look::Kind::title`),
//! or by their kind. Whoever had the lost device may have written those: they
//! are text in the line and no more.
//!
//! What a device writes by itself, such as where the person's devices are
//! reached, is not told, and never listed as the latest while anything a
//! person did awaits review ([`by_itself`]): "not me" there would leave out
//! that note alone, and keep for good what whoever had the device did.

use std::collections::{HashMap, HashSet};

use cardinal_identity::EntryId;
use cardinal_space::application::{self, DOCUMENT_NODE};
use cardinal_space::entry::{derived_id, NodeKind};
use cardinal_space::files::{FileKind, Kinds};
use cardinal_space::{
    card, copy, group, looks, reach_node_id, relationship, shared, NodeId, Profile, Space,
    SpaceEntry, SpaceOpBody, State, ROOT,
};

/// The most characters of a name that are shown.
const NAME: usize = 40;
/// And of each of the two a rename has.
const RENAMED: usize = 30;
/// The most characters of a line: some seven rows of a phone whose text is
/// set twice as large.
const LINE: usize = 140;
/// The most things named of the latest entry, and of what came before it.
const LATEST: usize = 3;
const BEFORE: usize = 4;

/// What stands where nothing can be said.
pub const SOMETHING: &str = "Changed something";

/// Those of `waiting` in which the device that wrote them did only what
/// devices do by themselves.
pub fn by_itself(sp: &Space, waiting: &[EntryId]) -> HashSet<EntryId> {
    let talks = talks(sp);
    let mut kinds: HashMap<NodeId, NodeKind> = HashMap::new();
    for x in waiting {
        let ops = sp.dag().get(x).map_or(&[][..], |e| e.ops());
        for (i, op) in ops.iter().enumerate() {
            if let SpaceOpBody::Create { kind, .. } = op.body() {
                kinds.insert(derived_id(x, i), *kind);
            }
        }
    }
    let kind = |id: &NodeId| {
        let made = kinds.get(id).copied();
        made.or_else(|| sp.state().node(id).map(|n| n.kind))
    };
    let only = |x: &&EntryId| {
        sp.dag().get(x).is_some_and(|e| {
            let mut ops = e.ops().iter();
            !e.ops().is_empty() && ops.all(|o| itself(o.body(), &e.author(), talks, kind).is_some())
        })
    };
    waiting.iter().filter(only).copied().collect()
}

/// Whether the space is a conversation, of two people or a group.
fn talks(sp: &Space) -> bool {
    [Profile::RELATIONSHIP, group::GROUP].contains(&sp.profile())
}

/// What `op` did, where a device does it with nobody asking it to: none for
/// what a person did, and for what is not known.
fn itself(
    op: &SpaceOpBody,
    author: &[u8; 32],
    talks: bool,
    kind: impl Fn(&NodeId) -> Option<NodeKind>,
) -> Option<&'static str> {
    let kind = match op {
        SpaceOpBody::Rotate { .. } => return Some("changed the key"),
        SpaceOpBody::Checkpoint { .. } => return Some("noted how things stood"),
        // the genesis and the members (D338); a review is the person's word
        SpaceOpBody::Keep {
            reviewed: false, ..
        } => return Some("kept what others build on"),
        SpaceOpBody::Create { kind, .. } => *kind,
        SpaceOpBody::Set { node, .. }
        | SpaceOpBody::Move { node, .. }
        | SpaceOpBody::Delete { node, .. }
        | SpaceOpBody::Restore { node } => {
            if *node == reach_node_id(author) {
                return Some("noted where your devices are");
            }
            kind(node)?
        }
        _ => return None,
    };
    if kind == NodeKind::Named(card::kind()) {
        return Some("passed on your name and picture");
    }
    match kind {
        NodeKind::Uint(relationship::READ_MARKER) if talks => Some("noted how far you had read"),
        NodeKind::Uint(
            relationship::HELD_COPY
            | relationship::HELD_FULL
            | relationship::CARRIED
            | relationship::HOST_SERVING,
        ) if talks => Some("made a note of its own"),
        _ => None,
    }
}

/// The line of each of `latest`, those of `waiting` nothing else of it
/// descends from but what a device wrote by itself. None for a space whose
/// things have no names here. What is before two of them is told at the
/// first.
pub fn lines(
    sp: &Space,
    latest: &[EntryId],
    waiting: &[EntryId],
) -> Option<HashMap<EntryId, String>> {
    let of = Of::the(sp)?;
    let dag = sp.dag();
    let mut order: Vec<(usize, EntryId)> = waiting
        .iter()
        .filter_map(|x| Some((dag.position(x)?, *x)))
        .collect();
    order.sort();
    let mut told: HashSet<EntryId> = latest.iter().copied().collect();
    let mut out = HashMap::new();
    for tip in latest {
        let past = dag.past(&[*tip]);
        let mut book = Book {
            state: sp.state(),
            of: &of,
            known: HashMap::new(),
            at: 0,
        };
        let mut before = Span::default();
        for (_, x) in order.iter().filter(|(_, x)| x != tip && past.contains(x)) {
            if let Some(e) = dag.get(x) {
                book.read(x, e, told.insert(*x).then_some(&mut before));
            }
        }
        let before = book.sum(before);
        let mut it = Span::default();
        if let Some(e) = dag.get(tip) {
            book.read(tip, e, Some(&mut it));
        }
        out.insert(*tip, line(&book.sum(it), &before));
    }
    Some(out)
}

/// What the things of a space go by.
enum Of {
    Files(Kinds),
    Application(look::Document),
    /// Of two people or a group, with their shared folder.
    Conversation,
}

impl Of {
    fn the(sp: &Space) -> Option<Of> {
        let root = match sp.profile() {
            Profile::Named(root) => root,
            p if p == Profile::FILES => return Some(Of::Files(Kinds::of(p))),
            _ if talks(sp) => return Some(Of::Conversation),
            Profile::Core(_) => return None,
        };
        let held = application::documents_in(sp.state()).into_iter();
        let mut all = held.chain(application::document_at_start(sp));
        let doc = all.find(|d| d.name == root)?;
        look::Document::decode(&doc.bytes).map(Of::Application)
    }

    fn kind(&self, kind: &NodeKind) -> Option<&look::Kind> {
        match (self, kind) {
            (Of::Application(doc), NodeKind::Uint(n)) => doc.kind(*n),
            _ => None,
        }
    }

    /// The kinds of its folders and files, where it has any.
    fn files(&self) -> Option<Kinds> {
        match self {
            Of::Files(k) => Some(*k),
            Of::Conversation => Some(Kinds::SHARED),
            Of::Application(_) => None,
        }
    }

    /// Whether a thing of this kind goes by its node's own name.
    fn is_file(&self, kind: &NodeKind) -> bool {
        let is = |k: Kinds| k.file_kind(*kind) != FileKind::Other;
        self.files().is_some_and(is)
    }

    /// The field with the name of a thing of this kind, where it is in one.
    fn title(&self, kind: &NodeKind) -> Option<u64> {
        match (self, kind) {
            (Of::Conversation, NodeKind::Uint(k)) => match *k {
                relationship::CONVERSATION | relationship::MESSAGE | relationship::REACTION => {
                    Some(1)
                }
                group::MEMBER | group::OFFER => Some(2),
                relationship::INTRODUCTION => Some(3),
                _ => None,
            },
            // what the sender called it
            (Of::Conversation, k) if *k == NodeKind::Named(copy::kind()) => Some(1),
            _ => self.kind(kind)?.title().map(|f| f.key),
        }
    }

    /// The name of a thing, of its node's and its fields'.
    fn name<'v>(
        &self,
        kind: &NodeKind,
        node: &str,
        field: impl Fn(u64) -> Option<&'v str>,
    ) -> String {
        match self.is_file(kind) {
            true => node.to_owned(),
            false => {
                let text = self.title(kind).and_then(field);
                text.unwrap_or_default().to_owned()
            }
        }
    }

    /// How `did` is said of a thing of this kind, where it is said in words of
    /// its own, and whether its name follows.
    fn verb(&self, kind: Option<NodeKind>, did: &str, below: bool) -> Option<(&'static str, bool)> {
        use relationship as rel;
        let kind = kind?;
        match (kind, did) {
            (NodeKind::Uint(shared::INVITATION), "added") => {
                return Some(("invited someone to be a contact", false))
            }
            (NodeKind::Uint(shared::INVITATION), "deleted") => {
                return Some(("took back an invitation", false))
            }
            (NodeKind::Uint(shared::TAKE_ON), "added") if below => {
                return Some(("took it over", false))
            }
            (NodeKind::Uint(shared::TAKE_ON), "added") => {
                return Some(("asked someone to take it over", false))
            }
            _ => {}
        }
        if !matches!(self, Of::Conversation) {
            return None;
        }
        let NodeKind::Uint(k) = kind else {
            let sent = kind == NodeKind::Named(copy::kind()) && did == "added";
            return sent.then_some(("sent a copy of", true));
        };
        Some(match (k, did) {
            (rel::MESSAGE, "added") => ("wrote", true),
            (rel::MESSAGE, "renamed" | "changed") => ("edited", true),
            (rel::REACTION, "added" | "renamed" | "changed") => ("reacted with", true),
            (rel::REACTION | group::OFFER, "deleted") => ("took back", true),
            (rel::CONVERSATION, "changed") => ("changed how it is set up", false),
            (group::OFFER, "added") => ("offered", true),
            (rel::INTRODUCTION, "added") => ("introduced", true),
            (rel::INTRODUCTION, "changed") => ("answered an introduction", false),
            (rel::GUARDIAN_REQUEST, "added") => ("asked for a guardian", false),
            (rel::GUARDIAN_REQUEST, "deleted") => ("no longer asked for a guardian", false),
            (rel::GUARDIAN_PERSONA, "added") => ("became a guardian", false),
            (rel::GUARDIAN_PERSONA, "deleted") => ("stopped being a guardian", false),
            (rel::RECOVERY_PROPOSAL, "added") => ("helped with a recovery", false),
            (rel::HOST_OFFER, "added") => ("offered to host", false),
            (rel::HOST_ACCEPT, "added") => ("accepted hosting", false),
            (rel::HOST_END, "added") => ("ended hosting", false),
            _ => return None,
        })
    }

    fn is_look(&self, kind: &NodeKind) -> bool {
        matches!(self, Of::Application(_))
            && (*kind == NodeKind::Named(looks::kind())
                || self.kind(kind).is_some_and(|k| k.name == "look"))
    }

    /// What a thing without a name is.
    fn called(&self, kind: Option<&NodeKind>) -> Option<String> {
        let kind = kind?;
        match self {
            Of::Application(_) => self.kind(kind).map(|k| plain(&k.name, NAME)),
            Of::Files(_) | Of::Conversation => match self.files()?.file_kind(*kind) {
                FileKind::Folder => Some("folder".into()),
                FileKind::File => Some("file".into()),
                FileKind::Link => Some("link".into()),
                FileKind::Other => match (self, kind) {
                    (Of::Conversation, NodeKind::Uint(k)) => match *k {
                        relationship::MESSAGE => Some("message".into()),
                        relationship::REACTION => Some("reaction".into()),
                        group::MEMBER => Some("member".into()),
                        _ => None,
                    },
                    _ => None,
                },
            },
        }
        .filter(|n| !n.is_empty())
    }
}

/// A thing as it is at one point of the log.
#[derive(Clone)]
struct Thing {
    kind: NodeKind,
    parent: NodeId,
    name: String,
    deleted: bool,
}

/// What was done to a thing over some entries.
struct Touched {
    /// The last entry that did, and the place in it.
    last: (usize, usize),
    /// Its name before.
    was: String,
    created: bool,
    deleted: bool,
    restored: bool,
    changed: bool,
    moved: bool,
}

/// What some entries did.
#[derive(Default)]
struct Span {
    things: HashMap<NodeId, Touched>,
    /// What was done to no thing.
    besides: Vec<(&'static str, (usize, usize))>,
    started: bool,
    moved_on: bool,
    /// What Cardinal did by itself, said only where there is nothing else.
    itself: Option<&'static str>,
}

/// One thing said: `deleted "Butter"`, `added 3 rows`.
#[derive(Debug)]
struct Said {
    last: (usize, usize),
    did: &'static str,
    what: String,
    /// How many of a kind that have no name; else none.
    unnamed: Option<usize>,
}

#[derive(Default)]
struct Sum {
    started: bool,
    moved_on: bool,
    itself: Option<&'static str>,
    all: Vec<Said>,
}

/// The things of the space, as each entry read leaves them: at first as the
/// state has them, where nothing that awaits review counts.
struct Book<'a> {
    state: &'a State,
    of: &'a Of,
    known: HashMap<NodeId, Thing>,
    /// How many entries were read.
    at: usize,
}

impl Book<'_> {
    fn thing(&mut self, id: &NodeId) -> Option<&mut Thing> {
        if !self.known.contains_key(id) {
            let n = self.state.node(id)?;
            // of more than one, the first is as good
            let name = self.of.name(&n.kind, &n.name, |key| {
                let all = n.fields.get(&key).into_iter().flatten();
                let mut all = all.filter_map(|v| v.value.as_ref()?.as_text());
                all.next()
            });
            let thing = Thing {
                kind: n.kind,
                parent: n.parent,
                name,
                deleted: n.deleted,
            };
            self.known.insert(*id, thing);
        }
        self.known.get_mut(id)
    }

    /// Reads an entry, and into `span` what it did, where that is asked.
    fn read(&mut self, x: &EntryId, e: &SpaceEntry, span: Option<&mut Span>) {
        self.at += 1;
        let mut unasked = Span::default();
        let span = span.unwrap_or(&mut unasked);
        let genesis = matches!(
            e.ops().first().map(|o| o.body()),
            Some(SpaceOpBody::Start { .. })
        );
        span.started |= genesis;
        let talks = matches!(self.of, Of::Conversation);
        // whoever is added is told by the name they are given beside it
        let named = |o: &cardinal_space::SpaceOp| {
            let member = NodeKind::Uint(group::MEMBER);
            talks && matches!(o.body(), SpaceOpBody::Create { kind, .. } if *kind == member)
        };
        let members = e.ops().iter().any(named);
        for (i, op) in e.ops().iter().enumerate() {
            let last = (self.at, i);
            let kind = |id: &NodeId| {
                let known = self.known.get(id).map(|t| t.kind);
                known.or_else(|| self.state.node(id).map(|n| n.kind))
            };
            let by_itself = itself(op.body(), &e.author(), talks, kind);
            span.itself = by_itself.or(span.itself);
            if by_itself.is_some() && !matches!(op.body(), SpaceOpBody::Create { .. }) {
                continue;
            }
            let id = match op.body() {
                SpaceOpBody::Create {
                    kind,
                    parent,
                    name,
                    fields,
                } => {
                    let text = |key| fields.get(key).and_then(|v| v.as_text());
                    let name = self.of.name(kind, name, text);
                    let id = derived_id(x, i);
                    let thing = Thing {
                        kind: *kind,
                        parent: *parent,
                        name,
                        deleted: false,
                    };
                    self.known.insert(id, thing);
                    id
                }
                SpaceOpBody::Set { node, .. }
                | SpaceOpBody::Move { node, .. }
                | SpaceOpBody::Delete { node, .. }
                | SpaceOpBody::Restore { node } => *node,
                SpaceOpBody::Leave => {
                    span.besides.push(("left", last));
                    continue;
                }
                SpaceOpBody::AddMember { .. } if !genesis && !members => {
                    span.besides.push(("added someone", last));
                    continue;
                }
                SpaceOpBody::Keep { .. } => {
                    span.besides.push(("kept earlier work", last));
                    continue;
                }
                SpaceOpBody::Succeed { .. } => {
                    span.moved_on = true;
                    continue;
                }
                _ => continue,
            };
            if by_itself.is_some() {
                continue;
            }
            let was = self.thing(&id).map(|t| t.name.clone()).unwrap_or_default();
            let t = span.things.entry(id).or_insert(Touched {
                last,
                was,
                created: false,
                deleted: false,
                restored: false,
                changed: false,
                moved: false,
            });
            t.last = last;
            let of = self.of;
            let thing = self.thing(&id);
            match op.body() {
                SpaceOpBody::Create { .. } => t.created = true,
                SpaceOpBody::Set {
                    key, value, beside, ..
                } => {
                    let kind = thing.as_ref().and_then(|n| of.kind(&n.kind));
                    let ordered = kind.and_then(|k| k.order()).map(|f| f.key);
                    if ordered == Some(*key) {
                        t.moved = true;
                    } else {
                        t.changed = true;
                    }
                    let titled = thing.as_ref().and_then(|n| of.title(&n.kind));
                    if let Some(n) = thing.filter(|_| titled == Some(*key) && !beside) {
                        let text = value.as_ref().and_then(|v| v.as_text());
                        n.name = text.unwrap_or_default().to_owned();
                    }
                }
                SpaceOpBody::Move { parent, name, .. } => {
                    t.moved = true;
                    if let Some(n) = thing {
                        n.parent = *parent;
                        if of.is_file(&n.kind) {
                            n.name = name.clone();
                        }
                    }
                }
                SpaceOpBody::Delete { beside: false, .. } => {
                    t.deleted = true;
                    if let Some(n) = thing {
                        n.deleted = true;
                    }
                }
                SpaceOpBody::Restore { .. } => {
                    t.restored = true;
                    if let Some(n) = thing {
                        n.deleted = false;
                    }
                }
                _ => {}
            }
        }
    }

    /// What `span` comes to, the newest first: each thing once, one added and
    /// deleted again not at all, and what is in a thing that was added or
    /// deleted goes with it.
    fn sum(&mut self, span: Span) -> Sum {
        let mut all: Vec<Said> = Vec::new();
        for (did, last) in &span.besides {
            all.push(Said {
                last: *last,
                did,
                what: String::new(),
                unnamed: None,
            });
        }
        for (id, t) in &span.things {
            all.extend(self.said(id, t, &span));
        }
        all.sort_by(|a, b| {
            let entry = b.last.0.cmp(&a.last.0);
            entry.then(a.last.1.cmp(&b.last.1))
        });
        // those of a kind with no name are one, and so is what repeats
        let mut out: Vec<Said> = Vec::new();
        for s in all {
            let same = out.iter_mut().find(|o| {
                o.did == s.did
                    && o.what == s.what
                    && (s.what.is_empty() || s.unnamed.is_some())
                    && o.unnamed.is_some() == s.unnamed.is_some()
            });
            match same {
                Some(o) => o.unnamed = o.unnamed.zip(s.unnamed).map(|(a, b)| a + b),
                None => out.push(s),
            }
        }
        Sum {
            started: span.started,
            moved_on: span.moved_on,
            itself: span.itself,
            all: out,
        }
    }

    fn said(&mut self, id: &NodeId, t: &Touched, span: &Span) -> Option<Said> {
        let now = self.thing(id).cloned();
        let said = |did, what, unnamed| {
            Some(Said {
                last: t.last,
                did,
                what,
                unnamed,
            })
        };
        let kind = now.as_ref().map(|n| n.kind);
        if kind.is_some_and(|k| self.of.is_look(&k)) {
            return match span.started {
                true => None,
                false => said("changed", "the look".into(), None),
            };
        }
        let document = matches!(self.of, Of::Application(_));
        if document && kind == Some(NodeKind::Uint(DOCUMENT_NODE)) {
            return None;
        }
        // a message with nothing but a file or a copy is told as that
        let talks = matches!(self.of, Of::Conversation);
        let bare = |t: &Thing| {
            let message = NodeKind::Uint(relationship::MESSAGE);
            talks && t.kind == message && t.name.trim().is_empty()
        };
        if t.created && now.as_ref().is_some_and(bare) {
            let mut others = span.things.iter().filter(|(o, _)| *o != id);
            if others.any(|(_, o)| o.created && o.last.0 == t.last.0) {
                return None;
            }
        }
        let below = now.as_ref().is_some_and(|n| n.parent != ROOT);
        let mut above = now.as_ref().map_or(ROOT, |n| n.parent);
        let mut seen = HashSet::from([*id]);
        while above != ROOT && seen.insert(above) {
            let went = |t: &Touched| t.created || t.deleted || t.restored;
            let up = self.thing(&above).cloned();
            if !up.as_ref().is_some_and(bare) && span.things.get(&above).is_some_and(went) {
                return None;
            }
            above = up.map_or(ROOT, |n| n.parent);
        }
        let gone = now.as_ref().map_or(t.deleted, |n| n.deleted);
        let name = now.as_ref().map(|n| n.name.as_str()).unwrap_or_default();
        let (was, is) = (plain(&t.was, RENAMED), plain(name, RENAMED));
        let did = match () {
            _ if t.created && gone => return None,
            _ if t.created => "added",
            _ if t.deleted && gone => "deleted",
            _ if t.restored && !t.deleted => "brought back",
            _ if was != is && !was.is_empty() && !is.is_empty() => "renamed",
            _ if t.changed => "changed",
            _ if t.moved => "moved",
            _ => return None,
        };
        let did = match self.of.verb(kind, did, below) {
            Some((all, false)) => return said(all, String::new(), None),
            Some((did, true)) => did,
            None if did == "renamed" => {
                return said("renamed", format!("\"{was}\" to \"{is}\""), None);
            }
            None => did,
        };
        match plain(name, NAME) {
            n if !n.is_empty() => said(did, format!("\"{n}\""), None),
            _ => {
                let kind = self.of.called(kind.as_ref());
                said(did, kind.unwrap_or_default(), Some(1))
            }
        }
    }
}

/// The whole line: as many names as it has room for.
fn line(latest: &Sum, before: &Sum) -> String {
    // a window knows it by these words, and tells it as a change of the group
    if latest.moved_on {
        return "Moved it".into();
    }
    let mut text = String::new();
    for names in (1..=LATEST).rev() {
        for earlier in (0..=BEFORE).rev() {
            let it = words(latest, names);
            let it = it.unwrap_or_else(|| latest.itself.unwrap_or(SOMETHING).to_owned());
            let mut all = it.chars();
            text = all
                .next()
                .into_iter()
                .flat_map(char::to_uppercase)
                .collect();
            text.push_str(all.as_str());
            if let Some(b) = words(before, earlier) {
                text = format!("{text}. Before that: {b}");
            }
            if text.chars().count() <= LINE {
                return text;
            }
        }
    }
    text
}

/// What was done, with at most `most` things named; none for nothing.
fn words(sum: &Sum, most: usize) -> Option<String> {
    let (named, rest) = sum.all.split_at(most.min(sum.all.len()));
    let mut groups: Vec<(&str, Vec<String>)> = Vec::new();
    for s in named {
        let what = match s.unnamed {
            None => s.what.clone(),
            Some(n) => unnamed(&s.what, n),
        };
        let mut same = groups.iter_mut();
        match same.find(|(did, _)| *did == s.did && s.did != "renamed") {
            Some((_, all)) => all.push(what),
            None => groups.push((s.did, vec![what])),
        }
    }
    let mut out: Vec<String> = Vec::new();
    if sum.started {
        out.push("started it".into());
    }
    for (did, whats) in groups {
        let whats = match whats.split_last() {
            Some((last, all)) if !all.is_empty() => format!("{} and {last}", all.join(", ")),
            _ => whats.concat(),
        };
        out.push(format!("{did} {whats}").trim_end().to_owned());
    }
    let more: usize = rest.iter().map(|s| s.unnamed.unwrap_or(1)).sum();
    match (out.is_empty(), more) {
        (true, 0) => return None,
        (true, 1) => out.push("1 change".into()),
        (true, n) => out.push(format!("{n} changes")),
        (false, 0) => {}
        (false, n) => out.push(format!("and {n} more")),
    }
    Some(out.join(", "))
}

/// `a row`, `an item`, `3 rows`; of a kind nobody can tell, `something`.
fn unnamed(kind: &str, n: usize) -> String {
    match (kind, n) {
        ("", 1) => "something".into(),
        ("", n) => format!("{n} things"),
        (k, 1) if k.starts_with(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U']) => {
            format!("an {k}")
        }
        (k, 1) => format!("a {k}"),
        (k, n) => format!("{n} {}", look::many(k)),
    }
}

/// A name as text within a line: its words with one space between, none of
/// the characters that break a line, turn its direction or are not seen, no
/// quotation mark that would seem to end it, and cut where it is very long.
pub fn plain(name: &str, most: usize) -> String {
    let unseen = |c: &char| {
        matches!(c, '\u{ad}' | '\u{200b}' | '\u{2060}' | '\u{feff}'
            | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let spaced: String = name
        .chars()
        .filter(|c| !unseen(c))
        .map(|c| match c {
            '"' => '\u{201d}',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let mut out = String::new();
    for w in spaced.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
        // no more of a long text than is needed to know that it is
        if out.len() > most * 4 {
            break;
        }
    }
    if out.chars().count() > most {
        let cut: String = out.chars().take(most - 1).collect();
        return format!("{}\u{2026}", cut.trim_end());
    }
    out
}
