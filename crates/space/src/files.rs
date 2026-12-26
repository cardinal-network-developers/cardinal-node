//! The files profile (`profiles.md#files`): folders, files, and links, and
//! the view a mount shows. A relationship's shared folder has the same
//! nodes under other kinds (`profiles.md#shared-folder`), so all of this
//! works on either, with the [`Kinds`] of the space's profile.

use std::collections::HashMap;
use std::sync::Arc;

use cardinal_encoding::{Record, Value};
use cardinal_identity::{EntryId, KeyId};

use crate::entry::{derived_id, IdentityId, NodeId, NodeKind, Profile, SpaceOp, SpaceOpBody};
use crate::space::Space;
use crate::state::{Arrived, FieldValue, Node, ROOT};
use crate::versions::Told;

/// Folder kind.
pub const FOLDER: u64 = 1;
/// File kind.
pub const FILE: u64 = 2;
/// Link kind.
pub const LINK: u64 = 3;

/// The node kinds a profile gives folders, files and links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kinds {
    /// A folder's kind.
    pub folder: u64,
    /// A file's kind.
    pub file: u64,
    /// A link's kind.
    pub link: u64,
}

impl Kinds {
    /// Those of a files space.
    pub const FILES: Kinds = Kinds {
        folder: FOLDER,
        file: FILE,
        link: LINK,
    };
    /// Those of a relationship's shared folder.
    pub const SHARED: Kinds = Kinds {
        folder: 5,
        file: 6,
        link: 7,
    };

    /// Those of a space with this profile.
    pub fn of(profile: Profile) -> Kinds {
        if profile == Profile::FILES {
            Kinds::FILES
        } else {
            Kinds::SHARED
        }
    }

    /// What a node of kind `k` is.
    pub fn file_kind(&self, k: NodeKind) -> FileKind {
        match k {
            NodeKind::Uint(n) if n == self.folder => FileKind::Folder,
            NodeKind::Uint(n) if n == self.file => FileKind::File,
            NodeKind::Uint(n) if n == self.link => FileKind::Link,
            _ => FileKind::Other,
        }
    }

    /// `create` of a folder.
    pub fn create_folder(&self, parent: NodeId, name: &str) -> SpaceOp {
        SpaceOp::create(NodeKind::Uint(self.folder), parent, name, Record::new())
    }

    /// `create` of a file.
    pub fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        content: &Content,
        mode: u32,
        mtime_ms: Option<u64>,
    ) -> SpaceOp {
        let fields = Record::new()
            .with(FILE_CONTENT, content.to_value())
            .with(FILE_MODE, mode)
            .with_opt(
                FILE_MTIME,
                mtime_ms.and_then(|t| cardinal_encoding::Int::from_u64(t).map(Value::Int)),
            );
        SpaceOp::create(NodeKind::Uint(self.file), parent, name, fields)
    }

    /// `create` of a symbolic link.
    pub fn create_link(&self, parent: NodeId, name: &str, target: &str) -> SpaceOp {
        SpaceOp::create(
            NodeKind::Uint(self.link),
            parent,
            name,
            Record::new().with(LINK_TARGET, target),
        )
    }
}

/// File field 1: content.
pub const FILE_CONTENT: u64 = 1;
/// File field 2: mode bits.
pub const FILE_MODE: u64 = 2;
/// File field 3: modified time (display only).
pub const FILE_MTIME: u64 = 3;
/// Link field 1: target.
pub const LINK_TARGET: u64 = 1;

/// A blob reference (`blobs.md#references`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobRef {
    /// The chunk id, or the top index id.
    pub id: [u8; 32],
    /// The key.
    pub key: [u8; 32],
    /// Total plaintext length.
    pub size: u64,
    /// 0 for a single chunk; otherwise top index level + 1.
    pub levels: u64,
}

impl BlobRef {
    /// The record form.
    pub fn to_record(&self) -> Record {
        Record::new()
            .with(1, self.id)
            .with(2, self.key)
            .with(
                3,
                Value::Int(
                    cardinal_encoding::Int::from_u64(self.size)
                        .unwrap_or(cardinal_encoding::Int::MAX),
                ),
            )
            .with(4, self.levels as u32)
    }

    /// Reads the record form.
    pub fn from_record(r: &Record) -> Option<BlobRef> {
        Some(BlobRef {
            id: r.bytes_n(1).ok()?,
            key: r.bytes_n(2).ok()?,
            size: r.uint(3).ok()?,
            levels: r.uint(4).ok()?,
        })
    }
}

/// A file's content: a blob reference, or bytes under 1 KiB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// Stored as a blob.
    Blob(BlobRef),
    /// Inline bytes.
    Inline(Vec<u8>),
}

impl Content {
    /// The value form.
    pub fn to_value(&self) -> Value {
        match self {
            Content::Blob(b) => Value::Record(b.to_record()),
            Content::Inline(b) => Value::Bytes(b.clone()),
        }
    }

    /// Reads the value form.
    pub fn from_value(v: &Value) -> Option<Content> {
        match v {
            Value::Bytes(b) => Some(Content::Inline(b.clone())),
            Value::Record(r) => BlobRef::from_record(r).map(Content::Blob),
            _ => None,
        }
    }

    /// The plaintext length.
    pub fn size(&self) -> u64 {
        match self {
            Content::Blob(b) => b.size,
            Content::Inline(b) => b.len() as u64,
        }
    }
}

/// `create` of a folder in a files space.
pub fn create_folder(parent: NodeId, name: &str) -> SpaceOp {
    Kinds::FILES.create_folder(parent, name)
}

/// `create` of a file in a files space.
pub fn create_file(
    parent: NodeId,
    name: &str,
    content: &Content,
    mode: u32,
    mtime_ms: Option<u64>,
) -> SpaceOp {
    Kinds::FILES.create_file(parent, name, content, mode, mtime_ms)
}

/// `create` of a symbolic link in a files space.
pub fn create_link(parent: NodeId, name: &str, target: &str) -> SpaceOp {
    Kinds::FILES.create_link(parent, name, target)
}

/// `set` of a file's content, whatever it holds: every version of a file in
/// conflict is replaced. A save of one is
/// [`Files::replace_version`].
pub fn set_content(node: NodeId, content: &Content) -> SpaceOp {
    SpaceOp::set(node, FILE_CONTENT, Some(content.to_value()))
}

/// `set` of a file's mode bits.
pub fn set_mode(node: NodeId, mode: u32) -> SpaceOp {
    SpaceOp::set(node, FILE_MODE, Some(Value::from(mode)))
}

/// `set` of a file's modified time.
pub fn set_mtime(node: NodeId, mtime_ms: u64) -> SpaceOp {
    SpaceOp::set(
        node,
        FILE_MTIME,
        cardinal_encoding::Int::from_u64(mtime_ms).map(Value::Int),
    )
}

/// The node id a `create` at position `index` of entry `entry` makes.
pub fn created_node(entry: &EntryId, index: usize) -> NodeId {
    derived_id(entry, index)
}

/// What a node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// A folder.
    Folder,
    /// A file.
    File,
    /// A symbolic link.
    Link,
    /// Something this profile does not define.
    Other,
}

/// Names one version of a field: the op that wrote it. One entry may write
/// several ([`Files::without_versions`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VersionId {
    /// The entry.
    pub entry: EntryId,
    /// The op's position in it.
    pub op: u32,
}

/// One version of a file, with who wrote it: whoever did so first, however
/// often the save of another version wrote it again
/// (`profiles.md#mapping-to-a-disk-guidance`, D383).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// The content (`None` if cleared or unreadable).
    pub content: Option<Content>,
    /// The entry that wrote it.
    pub entry: EntryId,
    /// The op's position in that entry.
    pub op: u32,
    /// The author identity.
    pub author: IdentityId,
    /// The device key that signed it.
    pub device: KeyId,
    /// The author's clock, display only.
    pub time: Option<u64>,
    /// For a copy, the device it is named for: its writer, or that of the
    /// copy it was saved over. Zeros where that is not known.
    pub named_for: Option<KeyId>,
}

impl Version {
    /// What names it.
    pub fn id(&self) -> VersionId {
        VersionId {
            entry: self.entry,
            op: self.op,
        }
    }
}

/// One name in a folder listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// The name to show, disambiguated.
    pub name: String,
    /// The node's own name, which [`DirEntry::name`] is shown for.
    pub stored_name: String,
    /// The node.
    pub node: NodeId,
    /// Its kind.
    pub kind: FileKind,
    /// For a conflict copy, the version it shows.
    pub conflict_version: Option<VersionId>,
}

/// What `stat` reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    /// The node.
    pub node: NodeId,
    /// Its kind.
    pub kind: FileKind,
    /// Its name.
    pub name: String,
    /// Its parent.
    pub parent: NodeId,
    /// Content size of the main version.
    pub size: Option<u64>,
    /// Mode bits, if all who set them agree.
    pub mode: Option<u64>,
    /// Modified time, if settled.
    pub mtime: Option<u64>,
    /// Number of content versions (more than one is a conflict).
    pub versions: usize,
    /// Someone deleted it while someone else was still changing it.
    pub delete_conflict: bool,
    /// Link target.
    pub target: Option<String>,
}

/// One change to a node.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryItem {
    /// The entry.
    pub entry: EntryId,
    /// The author identity.
    pub author: IdentityId,
    /// The device key that signed it.
    pub device: KeyId,
    /// The author's clock, display only.
    pub time: Option<u64>,
    /// The op.
    pub op: SpaceOpBody,
}

/// A path resolved to a node, or to one version of a file in conflict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The node.
    pub node: NodeId,
    /// For a conflict copy, the version it names.
    pub version: Option<VersionId>,
}

fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    }
}

/// The longest file name that every system this runs on can hold, in bytes.
pub const LONGEST_NAME: usize = 255;

/// `name` with something in brackets before its extension, as
/// `doc (2).txt`, cut where it would be longer than a file name may be.
pub fn name_with(name: &str, word: &str) -> String {
    let (mut stem, ext) = split_ext(name);
    let mut tail = format!(" ({word}){ext}");
    if tail.len() > LONGEST_NAME {
        // (what is so long is no extension)
        (stem, tail) = (name, format!(" ({word})"));
    }
    let room = LONGEST_NAME.saturating_sub(tail.len());
    format!("{}{tail}", cut(stem, room))
}

/// A node's name as the name of a file: itself, wherever a disk can hold it.
/// Whoever writes to a space may give a node any text as its name, and a
/// folder that holds one name no disk takes cannot be listed at all.
pub fn as_file_name(name: &str) -> String {
    let mut s = name.replace(['/', '\0'], "-");
    if matches!(s.as_str(), "" | "." | "..") {
        s.insert(0, '_');
    }
    if s.len() > LONGEST_NAME {
        let (stem, ext) = split_ext(&s);
        let whole = ext.len() < LONGEST_NAME;
        let (stem, ext) = if whole { (stem, ext) } else { (&s[..], "") };
        s = format!("{}{ext}", cut(stem, LONGEST_NAME - ext.len()));
    }
    s
}

/// A name someone gave something, such as a device, as part of a file's
/// name: without what a file name cannot hold, on whichever system.
fn plain_words(name: &str) -> String {
    let no = |c: char| c.is_control() || r#"/\:*?"<>|"#.contains(c);
    let s: String = name.chars().map(|c| if no(c) { '-' } else { c }).collect();
    cut(s.trim(), 64).to_owned()
}

/// The start of `s`, no longer than `room` bytes.
fn cut(s: &str, room: usize) -> &str {
    let mut end = room.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// A field's value, where it has one or several devices set the same.
fn agreed(values: &[FieldValue]) -> Option<&Value> {
    let (first, rest) = values.split_first()?;
    let same = rest.iter().all(|v| v.value == first.value);
    first.value.as_ref().filter(|_| same)
}

fn value_id(v: &FieldValue) -> VersionId {
    VersionId {
        entry: v.entry,
        op: v.op,
    }
}

/// The ops that leave a file's content with just these values, the last of
/// them under the file's own name. They belong in one entry: between two,
/// the rest would be gone.
fn only_these(node: NodeId, values: impl Iterator<Item = Option<Value>>) -> Vec<SpaceOp> {
    let op = |(k, v): (usize, Option<Value>)| match k {
        0 => SpaceOp::set(node, FILE_CONTENT, v),
        _ => SpaceOp::set_beside(node, FILE_CONTENT, v),
    };
    values.enumerate().map(op).collect()
}

/// The files view of a space.
pub struct Files<'a> {
    space: &'a Space,
    kinds: Kinds,
    device_name: Box<dyn Fn(&KeyId) -> String + 'a>,
}

impl<'a> Files<'a> {
    /// The view, naming devices by the start of their key.
    pub fn new(space: &'a Space) -> Files<'a> {
        Files {
            space,
            kinds: Kinds::of(space.profile()),
            device_name: Box::new(crate::account::short_key),
        }
    }

    /// The view, naming devices with `name` (normally from the account
    /// space, [`crate::account::device_name`]).
    pub fn with_device_names(space: &'a Space, name: impl Fn(&KeyId) -> String + 'a) -> Files<'a> {
        Files {
            space,
            kinds: Kinds::of(space.profile()),
            device_name: Box::new(name),
        }
    }

    /// The version that `id` wrote, with the content `value`.
    fn version(&self, id: VersionId, value: Option<&Value>, copy: Option<VersionId>) -> Version {
        let e = self.space.entry(&id.entry);
        let device = |id: &VersionId| {
            let e = self.space.entry(&id.entry);
            e.map(|e| self.space.device_of(e)).unwrap_or_default()
        };
        Version {
            content: value.and_then(Content::from_value),
            entry: id.entry,
            op: id.op,
            author: e.map(|e| e.author()).unwrap_or_default(),
            device: device(&id),
            time: e.and_then(|e| e.time()),
            named_for: copy.as_ref().map(device),
        }
    }

    /// The versions of a file, the copies in the order their names are
    /// given and the main one, shown under the file's own name, last.
    pub fn content(&self, node: &NodeId) -> Vec<Version> {
        match self.told(node) {
            Ok(one) => {
                let one = one.into_iter();
                one.map(|v| self.version(value_id(v), v.value.as_ref(), None))
                    .collect()
            }
            Err(told) => {
                let now = told.now.iter();
                now.map(|o| self.version(o.id, o.value.as_ref(), o.copy))
                    .collect()
            }
        }
    }

    /// The one value the state has for a file's content, or, where it has
    /// several, which versions they are: the history says so
    /// ([`crate::versions`]).
    fn told(&self, node: &NodeId) -> Result<Option<&'a FieldValue>, Arc<Told>> {
        let state = self.space.state();
        match state.node(node).map_or(&[][..], |n| n.values(FILE_CONTENT)) {
            [] => Ok(None),
            [one] => Ok(Some(one)),
            several => {
                let now: Vec<VersionId> = several.iter().map(value_id).collect();
                Err(self.space.file_versions(node, FILE_CONTENT, now))
            }
        }
    }

    /// Every version a file ever had here, in log order, each once: not
    /// again for each save of another version that wrote it again.
    pub fn ever(&self, node: &NodeId) -> Vec<Version> {
        let told = self.space.tell_versions(node, FILE_CONTENT);
        let ever = told.ever.iter();
        ever.filter(|(id, _)| self.space.dag().contains(&id.entry))
            .map(|(id, v)| self.version(*id, v.as_ref(), None))
            .collect()
    }

    /// What the history says of a file's versions, also where it has one.
    fn history_of(&self, node: &NodeId) -> Arc<Told> {
        match self.told(node) {
            Err(told) => told,
            Ok(one) => {
                let now = one.map(value_id).into_iter().collect();
                self.space.file_versions(node, FILE_CONTENT, now)
            }
        }
    }

    /// Whether one of these entries wrote the version `v` of a file, as its
    /// writer or again beside another.
    pub fn written_by(&self, node: &NodeId, v: &VersionId, entries: &[EntryId]) -> bool {
        if entries.contains(&v.entry) {
            return true;
        }
        let told = self.history_of(node);
        told.written_by(&told.version_of(v).unwrap_or(*v), entries)
    }

    /// The versions of a file, by id and value, as [`content`](Self::content)
    /// has them, and which of them `shown` is: the version an op wrote, or
    /// wrote again.
    fn versions(
        &self,
        node: &NodeId,
        shown: Option<VersionId>,
    ) -> (Vec<(VersionId, Option<Value>)>, Option<VersionId>) {
        if let Ok(one) = self.told(node) {
            // (one that another device wrote again when it deleted the
            // others goes by another id, which the history knows)
            if shown.is_none() || shown == one.map(value_id) {
                let one = one.map(|v| (value_id(v), v.value.clone()));
                return (one.into_iter().collect(), shown);
            }
        }
        let told = self.history_of(node);
        let now = told.now.iter().map(|o| (o.id, o.value.clone()));
        let shown = shown.map(|s| told.version_of(&s).unwrap_or(s));
        (now.collect(), shown)
    }

    /// The ops that leave a file in conflict without the versions `dropped`
    /// and with every other it has: a `set` of the first, which replaces
    /// all of them, and each of the rest written beside it, the main one
    /// last; with `last`, that one is it instead. None if it has none of
    /// those versions, or no other.
    pub fn without_versions(
        &self,
        node: &NodeId,
        dropped: impl Fn(&VersionId) -> bool,
        last: Option<VersionId>,
    ) -> Vec<SpaceOp> {
        let (all, last) = self.versions(node, last);
        let mut kept = all.clone();
        kept.retain(|(id, _)| !dropped(id));
        if kept.len() == all.len() {
            return Vec::new();
        }
        kept.sort_by_key(|(id, _)| Some(*id) == last); // (keeps the order of the rest)
        only_these(*node, kept.into_iter().map(|(_, v)| v))
    }

    /// The ops of a save: they put `content` in the place of the version
    /// `replaced`, under the file's own name, and keep every other version
    /// the file has (`profiles.md#mapping-to-a-disk-guidance`, D383).
    pub fn replace_version(
        &self,
        node: &NodeId,
        replaced: Option<VersionId>,
        content: &Content,
    ) -> Vec<SpaceOp> {
        let value = Some(content.to_value());
        let (all, replaced) = self.versions(node, replaced);
        let stays = |(id, v): &(VersionId, Option<Value>)| Some(*id) != replaced && *v != value;
        let kept: Vec<Option<Value>> = all
            .iter()
            .filter(|x| stays(x))
            .map(|x| x.1.clone())
            .collect();
        if !all.is_empty() && kept.len() == all.len() {
            // what it was saved over is there no longer
            return vec![SpaceOp::set_beside(*node, FILE_CONTENT, value)];
        }
        only_these(*node, kept.into_iter().chain([value]))
    }

    /// The same for a save over the copy `replaced`: the main version
    /// stays, under the file's own name.
    pub fn replace_copy(
        &self,
        node: &NodeId,
        replaced: VersionId,
        content: &Content,
    ) -> Vec<SpaceOp> {
        let value = Some(content.to_value());
        let (mut all, replaced) = self.versions(node, Some(replaced));
        let Some((main, main_value)) = all.pop() else {
            return only_these(*node, [value].into_iter());
        };
        if Some(main) == replaced || main_value == value {
            all.push((main, main_value));
            return self.replace_version(node, replaced, content);
        }
        all.retain(|(id, v)| Some(*id) != replaced && *v != value);
        let kept = all.into_iter().map(|(_, v)| v);
        only_these(*node, kept.chain([value, main_value]))
    }

    /// The kinds this space gives folders, files and links.
    pub fn kinds(&self) -> Kinds {
        self.kinds
    }

    /// The visible children of a folder, with display names: duplicates as
    /// `name (2)`, and each copy of a file in conflict as
    /// `name (conflict, <device>).ext`. Display names are unique and
    /// depend only on the state: a node whose own name is `name (2)` keeps
    /// it, and a duplicate `name` then shows as `name (3)`.
    ///
    /// Only folders, files and links are listed, and only in a folder: a
    /// node of a kind this view does not know, or in a place where its
    /// kind means nothing, such as a file inside a file, is in the state
    /// and is stepped over here, with whatever is beneath it
    /// (`state.md#operations`).
    pub fn list(&self, dir: &NodeId) -> Vec<DirEntry> {
        let st = self.space.state();
        let dag = self.space.dag();
        let folder = |n: &Node| self.kinds.file_kind(n.kind) == FileKind::Folder;
        if *dir != ROOT && !(st.node(dir).is_some_and(folder) && self.belongs(dir)) {
            return Vec::new();
        }
        let kids: Vec<&Node> = st
            .children(dir)
            .into_iter()
            .filter(|n| !n.deleted)
            .filter(|n| self.kinds.file_kind(n.kind) != FileKind::Other)
            .collect();
        // Of each name, the node there longest keeps it, and the others
        // give way: a `create`, a `move` or a `restore` from deleted is
        // when a node arrives, and what an initial state carried came
        // first, in the order it gave (`profiles.md#mapping-to-a-disk-guidance`).
        let came = |n: &Node| match n.arrived() {
            Arrived::Carried(r) => (0, r as usize, 0),
            Arrived::At(e, i) => (1, dag.position(&e).unwrap_or(usize::MAX), i),
        };
        // (a name no disk can hold is shown as one it can)
        let mut kids: Vec<(String, &Node)> = kids
            .into_iter()
            .map(|n| (as_file_name(&n.name), n))
            .collect();
        kids.sort_by_key(|(name, n)| (name.clone(), came(n), n.id));
        // The first node of each name keeps it; the others take the next
        // free `name (n)`, from n = their rank among those of that name.
        let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut rank: HashMap<&str, usize> = HashMap::new();
        let mut names: Vec<Option<String>> = Vec::with_capacity(kids.len());
        for (own, _) in &kids {
            let k = rank.entry(own).or_insert(0);
            *k += 1;
            if *k == 1 {
                taken.insert(own.clone());
                names.push(Some(own.clone()));
            } else {
                names.push(None);
            }
        }
        let mut rank: HashMap<&str, usize> = HashMap::new();
        for ((own, _), name) in kids.iter().zip(names.iter_mut()) {
            let k = rank.entry(own).or_insert(0);
            *k += 1;
            if name.is_none() {
                let mut i = *k;
                let mut candidate = name_with(own, &i.to_string());
                while taken.contains(&candidate) {
                    i += 1;
                    candidate = name_with(own, &i.to_string());
                }
                taken.insert(candidate.clone());
                *name = Some(candidate);
            }
        }
        let mut out = Vec::new();
        for ((_, n), name) in kids.into_iter().zip(names) {
            let name = name.expect("named");
            let kind = self.kinds.file_kind(n.kind);
            if kind == FileKind::File {
                let mut versions = self.content(&n.id);
                versions.pop();
                for v in &versions {
                    let of = v.named_for.filter(|k| *k != KeyId::default());
                    let words = match of.map(|k| plain_words(&(self.device_name)(&k))) {
                        Some(device) => format!("conflict, {device}"),
                        None => "conflict".to_owned(),
                    };
                    // (one device may have written several)
                    let copy = (1..)
                        .map(|k| match k {
                            1 => name_with(&name, &words),
                            k => name_with(&name, &format!("{words} {k}")),
                        })
                        .find(|c| !taken.contains(c))
                        .expect("a free name");
                    taken.insert(copy.clone());
                    out.push(DirEntry {
                        name: copy,
                        stored_name: n.name.clone(),
                        node: n.id,
                        kind,
                        conflict_version: Some(v.id()),
                    });
                }
            }
            out.push(DirEntry {
                name,
                stored_name: n.name.clone(),
                node: n.id,
                kind,
                conflict_version: None,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Whether a node holds something in the state that is not deleted and
    /// that `listed`, its listing, leaves out: a node of a kind this
    /// software does not know, or one in a place where its kind means
    /// nothing.
    pub fn leaves_out(&self, node: &NodeId, listed: &[DirEntry]) -> bool {
        let shown: std::collections::HashSet<NodeId> = listed.iter().map(|e| e.node).collect();
        let mut held = self.space.state().children(node).into_iter();
        held.any(|n| !n.gone() && !shown.contains(&n.id))
    }

    /// Whether a node belongs to this view: a folder, file or link, in the
    /// root or in folders all the way up. Whether it is deleted is another
    /// matter ([`shows`](Self::shows)).
    pub fn belongs(&self, node: &NodeId) -> bool {
        let st = self.space.state();
        let Some(n) = st.node(node) else {
            return false;
        };
        if self.kinds.file_kind(n.kind) == FileKind::Other {
            return false;
        }
        let mut up = n.parent;
        // a parent chain is no longer than the tree is large
        for _ in 0..=st.len() {
            if up == ROOT {
                return true;
            }
            let folder = |p: &&Node| self.kinds.file_kind(p.kind) == FileKind::Folder;
            match st.node(&up).filter(folder) {
                Some(p) => up = p.parent,
                None => return false,
            }
        }
        false
    }

    /// Whether this view shows a node: one that belongs to it, with
    /// neither it nor anything above it deleted.
    pub fn shows(&self, node: &NodeId) -> bool {
        self.belongs(node) && self.space.state().is_visible(node)
    }

    /// Resolves a `/`-separated path of display names.
    pub fn resolve(&self, path: &str) -> Option<Resolved> {
        let mut cur = Resolved {
            node: ROOT,
            version: None,
        };
        for part in path.split('/').filter(|p| !p.is_empty()) {
            if cur.version.is_some() {
                return None;
            }
            let e = self.list(&cur.node).into_iter().find(|e| e.name == part)?;
            cur = Resolved {
                node: e.node,
                version: e.conflict_version,
            };
        }
        Some(cur)
    }

    /// The listing of the folder at `path`.
    pub fn list_path(&self, path: &str) -> Option<Vec<DirEntry>> {
        let r = self.resolve(path)?;
        if r.version.is_some() {
            return None;
        }
        Some(self.list(&r.node))
    }

    /// Facts about a node.
    pub fn stat(&self, node: &NodeId) -> Option<Stat> {
        let n = self.space.state().node(node)?;
        let versions = self.content(node);
        Some(Stat {
            node: n.id,
            kind: self.kinds.file_kind(n.kind),
            name: n.name.clone(),
            parent: n.parent,
            size: versions
                .last()
                .and_then(|v| v.content.as_ref())
                .map(Content::size),
            mode: agreed(n.values(FILE_MODE)).and_then(|v| v.as_uint()),
            mtime: n.field(FILE_MTIME).and_then(|v| v.as_uint()),
            versions: versions.len(),
            delete_conflict: n.delete_conflict,
            target: if n.kind == NodeKind::Uint(self.kinds.link) {
                n.field(LINK_TARGET)
                    .and_then(|v| v.as_text())
                    .map(str::to_owned)
            } else {
                None
            },
        })
    }

    /// Every change to a node by an accepted entry, in log order.
    pub fn history(&self, node: &NodeId) -> Vec<HistoryItem> {
        let st = self.space.state();
        let mut out = Vec::new();
        for id in st.applied() {
            let e = self.space.entry(id).expect("entry");
            for (i, op) in e.ops().iter().enumerate() {
                let hit = match op.body() {
                    SpaceOpBody::Create { .. } => derived_id(id, i) == *node,
                    SpaceOpBody::Set { node: n, .. }
                    | SpaceOpBody::Move { node: n, .. }
                    | SpaceOpBody::Delete { node: n, .. }
                    | SpaceOpBody::Restore { node: n } => n == node,
                    _ => false,
                };
                if hit {
                    out.push(HistoryItem {
                        entry: *id,
                        author: e.author(),
                        device: self.space.device_of(e),
                        time: e.time(),
                        op: op.body().clone(),
                    });
                }
            }
        }
        out
    }
}
