//! The tree the mount shows: the files space's state, overlaid with local
//! changes that have not been committed as an entry yet.
//!
//! Each inode maps to a node of the space once it has been created there
//! (`node`), or to one version of a file in conflict. Local changes set
//! dirty flags; the committer turns them into ops after the quiet period
//! and records the node ids that entries created. When entries arrive
//! from other devices, [`Tree::apply`] brings committed inodes up to date
//! without touching what is dirty.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cardinal_identity::{EntryId, KeyId};
use cardinal_space::files::{self, Content, FileKind, Files, VersionId};
use cardinal_space::{NodeId, Space, ROOT};

pub use super::staging::Staged;
use super::staging::{old_journal, Place, FETCHED, PLACE};
use crate::order::{self, Held, Rank};

/// The tree of one space, locked (`order.rs`).
#[track_caller]
pub(crate) fn lock(t: &Mutex<Tree>) -> Held<'_, Tree> {
    order::take(t, Rank::Tree)
}

/// The folder for files a crash left that nothing is known of
/// ([`Tree::take_up`]).
const RECOVERED_FILES: &str = "Recovered files";

/// The root inode.
pub const ROOT_INO: u64 = 1;

/// What an inode is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A folder.
    Dir,
    /// A file.
    File,
    /// A symbolic link.
    Symlink,
    /// A copy: another version of a file in conflict
    /// (`profiles.md#mapping-to-a-disk-guidance`, D383).
    Conflict(VersionId),
}

impl Kind {
    /// Whether it has content: a file, or a copy of one.
    pub fn has_content(self) -> bool {
        matches!(self, Kind::File | Kind::Conflict(_))
    }
}

/// An inode as an entry found it: see [`Inode::as_written`].
pub type Written = (u64, (u64, String), u16, SystemTime, Dirty);

/// Local changes not yet committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dirty {
    /// Parent or name changed.
    pub pos: bool,
    /// Content changed.
    pub content: bool,
    /// Mode bits changed.
    pub mode: bool,
    /// Modified time changed.
    pub mtime: bool,
}

impl Dirty {
    /// Whether anything changed (for diagnostics).
    pub fn any_change(&self) -> bool {
        self.any()
    }

    fn any(&self) -> bool {
        self.pos || self.content || self.mode || self.mtime
    }
    pub(crate) fn all() -> Dirty {
        Dirty {
            pos: true,
            content: true,
            mode: true,
            mtime: true,
        }
    }
}

/// One inode.
pub struct Inode {
    /// Its number.
    pub ino: u64,
    /// Parent inode; 0 when detached (unlinked but still open).
    pub parent: u64,
    /// Name in the parent.
    pub name: String,
    /// What it is.
    pub kind: Kind,
    /// The space node, once created there.
    pub node: Option<NodeId>,
    /// Children by name (folders).
    pub children: BTreeMap<String, u64>,
    /// Permission bits.
    pub perm: u16,
    /// Modified time.
    pub mtime: SystemTime,
    /// Changed time.
    pub ctime: SystemTime,
    /// Size in bytes.
    pub size: u64,
    /// The committed content (files and conflict copies).
    pub content: Option<Content>,
    /// The entries of the content versions the local view is based on:
    /// those last applied, or the entry that committed the local content.
    /// A local edit supersedes these and only these.
    pub seen: Vec<EntryId>,
    /// The version its content is, or was before it was changed here.
    pub version: Option<VersionId>,
    /// Local content, authoritative when present.
    pub staged: Option<Arc<Staged>>,
    /// Link target.
    pub target: String,
    /// The name in the state, when the item came from it. [`Inode::name`]
    /// may be the view's `name (2)`; created again, it takes this one.
    pub stored_name: Option<String>,
    /// Uncommitted changes.
    pub dirty: Dirty,
    /// Open handles that may write.
    pub writers: u32,
    /// Open handles.
    pub opens: u32,
    /// When it was last written.
    pub last_write: Option<Instant>,
    /// When the writes not yet committed began.
    pub first_write: Option<Instant>,
    /// Bumped on every write.
    pub write_gen: u64,
    /// The `write_gen` that [`Inode::content`] was encoded at.
    pub content_gen: u64,
    /// The `write_gen` that its staging file was last flushed at.
    flushed_gen: Option<u64>,
    /// Kernel lookups outstanding.
    pub nlookup: u64,
    /// How many operations wait for its content to change it: what
    /// arrives from other devices meanwhile is kept beside the change, as
    /// it is once the change is made.
    fetching: u32,
    /// Kept on this device only (`fs/local.rs`): never committed; its
    /// content and metadata are a real file or folder under `local/`.
    pub local: bool,
    /// Someone else's alone to change: shown read-only, a change to it is
    /// refused where it is made, and it is never put in an entry
    /// (`profiles.md#mapping-to-a-disk-guidance`).
    pub locked: bool,
    /// A folder that holds, in the state, something not deleted that the
    /// view does not show: it is not empty, whatever it lists.
    pub holds_unshown: bool,
    /// Where a file with copies was before it was renamed here: some
    /// editors save by moving the old file aside, writing a new one in its
    /// place and deleting the old ([`Tree::take_place`]).
    pub was_at: Option<(u64, String)>,
}

impl Inode {
    fn new(ino: u64, kind: Kind) -> Inode {
        let now = SystemTime::now();
        Inode {
            ino,
            parent: 0,
            name: String::new(),
            kind,
            node: None,
            children: BTreeMap::new(),
            perm: match kind {
                Kind::Dir => 0o755,
                Kind::File | Kind::Conflict(_) => 0o644,
                Kind::Symlink => 0o777,
            },
            mtime: now,
            ctime: now,
            size: 0,
            content: None,
            seen: Vec::new(),
            version: None,
            staged: None,
            target: String::new(),
            stored_name: None,
            dirty: Dirty::default(),
            writers: 0,
            opens: 0,
            last_write: None,
            first_write: None,
            write_gen: 0,
            content_gen: 0,
            flushed_gen: None,
            nlookup: 0,
            fetching: 0,
            local: false,
            locked: false,
            holds_unshown: false,
            was_at: None,
        }
    }

    /// Whether it is a file made here that no entry carries yet.
    pub fn is_new_file(&self) -> bool {
        self.kind == Kind::File && self.node.is_none() && !self.local && self.parent != 0
    }

    /// What the commit path holds of an inode whose changes went into an
    /// entry that was not accepted: while nothing of this changes, it is
    /// not written again.
    pub fn as_written(&self) -> Written {
        let place = (self.parent, self.name.clone());
        (self.write_gen, place, self.perm, self.mtime, self.dirty)
    }

    /// Whether it is being written right now (written within `quiet` and
    /// still open for writing).
    pub fn busy(&self, quiet: Duration) -> bool {
        self.writers > 0 && self.last_write.is_some_and(|t| t.elapsed() < quiet)
    }

    /// Whether its content is being changed here: changed and not
    /// committed, or about to be, once it is fetched.
    fn holds_content(&self) -> bool {
        self.dirty.content || self.fetching > 0
    }

    /// Records a change to its content.
    pub fn wrote(&mut self) {
        self.write_gen += 1;
        self.first_write.get_or_insert_with(Instant::now);
    }

    /// Whether its uncommitted writes began at least `longest` ago.
    pub fn overdue(&self, longest: Duration) -> bool {
        self.first_write.is_some_and(|t| t.elapsed() >= longest)
    }

    /// Whether a commit should wait for it: it is being written right now,
    /// but not yet for `longest`. A file written continuously is committed
    /// every `longest` as it stands, as a copy would take it
    /// (`profiles.md#mapping-to-a-disk-guidance`).
    pub fn held_back(&self, quiet: Duration, longest: Duration) -> bool {
        self.busy(quiet) && !self.overdue(longest)
    }

    /// After a commit of its content: clean if nothing was written since
    /// the content was encoded, otherwise still dirty, with a new burst.
    pub fn content_committed(&mut self) {
        if self.write_gen == self.content_gen {
            self.dirty.content = false;
            self.first_write = None;
        } else {
            self.dirty.content = true;
            self.first_write = Some(Instant::now());
        }
    }
}

/// A kernel cache entry to invalidate after a change from elsewhere.
#[derive(Clone, Debug)]
pub enum Inval {
    /// A name in a folder.
    Entry(u64, String),
    /// An inode's attributes and data.
    Inode(u64),
}

/// One node of the files space, as the mount shows it.
#[derive(Clone, Debug)]
pub struct SnapEntry {
    /// The parent's node (ROOT for the top).
    pub parent: NodeId,
    /// The display name.
    pub name: String,
    /// The node's own name.
    pub stored_name: String,
    /// The node.
    pub node: NodeId,
    /// For a conflict copy, the version.
    pub version: Option<VersionId>,
    /// The version shown, of a conflict copy or a file.
    pub shown: Option<VersionId>,
    /// The kind.
    pub kind: FileKind,
    /// The content shown.
    pub content: Option<Content>,
    /// The entries of every current content version (files).
    pub versions: Vec<EntryId>,
    /// Mode bits.
    pub mode: Option<u64>,
    /// Modified time (ms).
    pub mtime: Option<u64>,
    /// Link target.
    pub target: Option<String>,
    /// Someone else's to change and nobody's but theirs: created
    /// author-owned by another identity
    /// (`profiles.md#shared-rules-normative`).
    pub locked: bool,
    /// For a folder: the state holds something in it that is not deleted
    /// and that the view does not show.
    pub holds_unshown: bool,
}

/// The state of a files space, flattened for [`Tree::apply`].
pub struct Snapshot {
    /// The holder's version when it was taken.
    pub version: u64,
    /// What the person's devices were called then: copies are named after
    /// them.
    pub names: HashMap<KeyId, String>,
    /// The space's heads when it was taken.
    pub heads: Vec<EntryId>,
    /// Entries, parents before children.
    pub entries: Vec<SnapEntry>,
}

impl Snapshot {
    /// Takes a snapshot of a space's state.
    pub fn take(space: &Space, version: u64, names: &HashMap<KeyId, String>) -> Snapshot {
        Snapshot::take_as(space, version, names, None)
    }

    /// [`take`](Self::take), for the person `me`: what only someone else
    /// may change is marked, so that the view shows it read-only and
    /// refuses a change where it is made.
    pub fn take_as(
        space: &Space,
        version: u64,
        names: &HashMap<KeyId, String>,
        me: Option<[u8; 32]>,
    ) -> Snapshot {
        let theirs = |n: &NodeId| {
            let owner = space.state().owner_of(n);
            me.is_some() && owner.is_some() && owner != me
        };
        let files = Files::with_device_names(space, |k| {
            names
                .get(k)
                .cloned()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| cardinal_space::account::short_key(k))
        });
        let mut entries: Vec<SnapEntry> = Vec::new();
        // where each folder's own entry is, for when it is listed
        let mut folder_at: HashMap<NodeId, usize> = HashMap::new();
        let mut stack = vec![ROOT];
        while let Some(dir) = stack.pop() {
            let listed = files.list(&dir);
            if let Some(at) = folder_at.get(&dir) {
                entries[*at].holds_unshown = files.leaves_out(&dir, &listed);
            }
            for e in listed {
                let mut se = SnapEntry {
                    parent: dir,
                    name: e.name.clone(),
                    stored_name: e.stored_name.clone(),
                    node: e.node,
                    version: e.conflict_version,
                    shown: None,
                    kind: e.kind,
                    content: None,
                    versions: Vec::new(),
                    mode: None,
                    mtime: None,
                    target: None,
                    locked: theirs(&e.node),
                    holds_unshown: false,
                };
                match e.kind {
                    FileKind::Folder => {
                        stack.push(e.node);
                        folder_at.insert(e.node, entries.len());
                    }
                    FileKind::File => {
                        let versions = files.content(&e.node);
                        let v = match e.conflict_version {
                            Some(id) => versions.iter().find(|v| v.id() == id),
                            None => versions.last(),
                        };
                        se.shown = v.map(|v| v.id());
                        se.content = v.and_then(|v| v.content.clone());
                        se.versions = versions.iter().map(|v| v.entry).collect();
                        let st = files.stat(&e.node);
                        se.mode = st.as_ref().and_then(|s| s.mode);
                        se.mtime = match e.conflict_version {
                            Some(_) => v.and_then(|v| v.time),
                            None => st.as_ref().and_then(|s| s.mtime),
                        };
                    }
                    FileKind::Link => {
                        se.target = files.stat(&e.node).and_then(|s| s.target);
                    }
                    FileKind::Other => continue,
                }
                entries.push(se);
            }
        }
        Snapshot {
            version,
            names: names.clone(),
            heads: space.heads(),
            entries,
        }
    }
}

fn ms_to_time(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

/// Milliseconds since the epoch of a time.
pub fn time_to_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The mount's tree.
pub struct Tree {
    /// The root's inode: [`ROOT_INO`] for the person's own files, and
    /// above a base of its own for each shared folder beside them, so that
    /// one mount's inodes never collide (`fs/onefs.rs`).
    pub root: u64,
    /// Inodes.
    pub inodes: HashMap<u64, Inode>,
    /// Committed node -> inode.
    pub by_node: HashMap<NodeId, u64>,
    /// Conflict copy (node, version) -> inode.
    pub by_conflict: HashMap<(NodeId, VersionId), u64>,
    next_ino: u64,
    next_stage: u64,
    staging: PathBuf,
    /// Where local items live (`fs/local.rs`).
    pub local_dir: PathBuf,
    /// `.cardinalignore` matchers.
    pub ignores: super::local::Ignores,
    /// The `.cardinalignore` files' text as last applied
    /// ([`Tree::reevaluate`]).
    pub ignore_seen: Option<super::local::IgnoreTexts>,
    /// Nodes to delete at the next commit.
    pub deleted: Vec<Deleted>,
    /// Inodes whose changes were written in an entry that was not accepted
    /// for state, as they stood then. What the person wrote is kept, on
    /// disk and not committed; it is not written again until it changes.
    pub refused: HashMap<u64, Written>,
    /// Changes of other kinds (a delete, a conflict settled) that went the
    /// same way, and are undone: there is nothing of them to keep. Counted
    /// until a commit goes through with nothing refused.
    pub undone: usize,
    /// The versions of files in conflict that were deleted here, to be
    /// dropped at the next commit. Until then the others stay as they are
    /// shown: whoever deletes a folder deletes them one by one, by the
    /// names it listed.
    pub settle: HashMap<NodeId, Dropped>,
    /// First uncommitted change.
    pub first_change: Option<Instant>,
    /// Last change.
    pub last_change: Option<Instant>,
    /// Told when the first change comes, and when the commits are to stop:
    /// what commits sleeps until then (`commit::spawn_scheduler`).
    pub told: Arc<Condvar>,
    /// Snapshots older than this version are stale (a commit happened).
    pub min_version: u64,
    /// The version last applied.
    pub applied_version: u64,
    /// [`Snapshot::names`] of what was last applied: a device that is new
    /// here, or renamed, gives copies another name.
    pub applied_names: HashMap<KeyId, String>,
    /// The heads of the state this tree shows, apart from the remote
    /// changes to what has local changes (which [`Tree::apply`] skips):
    /// what a local change made now has seen.
    pub seen_heads: Vec<EntryId>,
    /// Kernel caches to invalidate from an apply made by the committer.
    pub pending_inval: Vec<Inval>,
    /// Not shown any more: nothing written to it now would be kept.
    pub closed: bool,
    /// How many files a crash left that were set aside under a name of
    /// their own ([`Tree::take_up`]).
    pub recovered: usize,
}

/// Versions of one file in conflict that are to be dropped.
#[derive(Clone, Debug, Default)]
pub struct Dropped {
    /// Which.
    pub versions: HashSet<VersionId>,
    /// The one to be shown under the file's own name, if one was chosen.
    pub last: Option<VersionId>,
    /// Where the main version was, if it is one of them, with that version
    /// and [`Inode::seen`] of it: a new file put there before the next
    /// commit is a save of it ([`Tree::take_place`]).
    pub main: Option<((u64, String), VersionId, Vec<EntryId>)>,
}

/// A node deleted locally, not yet committed.
#[derive(Clone, Debug)]
pub struct Deleted {
    /// The node.
    pub node: NodeId,
    /// [`Tree::seen_heads`] when it was deleted: the delete has seen
    /// these entries and no others.
    pub base: Vec<EntryId>,
    /// For a file, the content versions it showed ([`Inode::seen`]): its
    /// remote changes may have been skipped while it had local ones.
    pub seen: Option<Vec<EntryId>>,
}

impl Tree {
    /// An empty tree, staging changes in `staging` and keeping local items
    /// in `local_dir`.
    pub fn new(staging: PathBuf, local_dir: PathBuf) -> Tree {
        Tree::with_base(staging, local_dir, 0)
    }

    /// The same, numbering its inodes from `base`.
    pub fn with_base(staging: PathBuf, local_dir: PathBuf, base: u64) -> Tree {
        let root_ino = base + ROOT_INO;
        let mut inodes = HashMap::new();
        let mut root = Inode::new(root_ino, Kind::Dir);
        root.node = Some(ROOT);
        root.parent = root_ino;
        inodes.insert(root_ino, root);
        let mut by_node = HashMap::new();
        by_node.insert(ROOT, root_ino);
        Tree {
            root: root_ino,
            inodes,
            by_node,
            by_conflict: HashMap::new(),
            next_ino: root_ino + 1,
            next_stage: 1,
            staging,
            local_dir,
            ignores: Default::default(),
            ignore_seen: None,
            deleted: Vec::new(),
            refused: HashMap::new(),
            undone: 0,
            settle: HashMap::new(),
            first_change: None,
            last_change: None,
            told: Arc::default(),
            min_version: 0,
            applied_version: 0,
            applied_names: HashMap::new(),
            seen_heads: Vec::new(),
            pending_inval: Vec::new(),
            closed: false,
            recovered: 0,
        }
    }

    /// Where the staging file of `ino` belongs: its path, its mode, its
    /// node and the versions it was written over.
    fn place_of(&self, ino: u64, flushed: bool) -> Option<Place> {
        let i = self.inodes.get(&ino)?;
        if i.local || !i.kind.has_content() {
            return None;
        }
        // (a copy has no node of its own: the name it is shown by says
        // which it is)
        let copy = i.kind != Kind::File;
        let mut path = Vec::new();
        let mut at = ino;
        // (a tree has no cycles; the bound is for one that is damaged)
        while at != self.root && path.len() <= self.inodes.len() {
            let x = self.inodes.get(&at)?;
            if x.parent == 0 {
                return None; // detached
            }
            let stored = x.stored_name.clone().filter(|_| !(copy && at == ino));
            path.push(stored.unwrap_or_else(|| x.name.clone()));
            at = x.parent;
        }
        path.reverse();
        Some(Place {
            path,
            perm: i.perm,
            node: i.node.filter(|_| !copy).map(hex::encode),
            seen: i.seen.iter().map(hex::encode).collect(),
            flushed,
        })
    }

    /// Says beside the staging file of `ino`, if it has one, where it
    /// belongs now; with `flush`, on the disk when this returns.
    fn say_place(&self, ino: u64, flushed: bool, flush: bool) -> io::Result<()> {
        let Some(st) = self.inodes.get(&ino).and_then(|i| i.staged.as_ref()) else {
            return Ok(());
        };
        match self.place_of(ino, flushed) {
            Some(place) => st.say_place(place, flush),
            None => Ok(()),
        }
    }

    /// Says it after the first bytes were written, or once something that
    /// it says has changed. Nothing was promised of these, so that it
    /// cannot be said fails nothing: a start then finds a file it knows
    /// less of.
    pub fn note_place(&self, ino: u64) {
        let flushed = |st: &Arc<Staged>| st.is_flushed();
        let Some(i) = self.inodes.get(&ino) else {
            return;
        };
        let flushed = i.staged.as_ref().is_some_and(flushed);
        if let Err(e) = self.say_place(ino, flushed, false) {
            tracing::warn!("cannot note where {} belongs: {e}", self.path(ino));
        }
    }

    /// After the staging file of `ino` was flushed: says so, on the disk
    /// when this returns.
    pub fn flushed(&mut self, ino: u64) -> io::Result<()> {
        self.say_place(ino, true, true)?;
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.flushed_gen = Some(i.write_gen);
        }
        Ok(())
    }

    /// Says again where every staging file belongs that is not where it
    /// was, or whose node or versions are others now: after a commit, and
    /// when a folder is flushed, from when a rename in it is durable. What
    /// was flushed stays so: its place is on the disk when this returns.
    pub fn say_places(&mut self) -> io::Result<()> {
        let staged = |i: &&Inode| !i.local && i.staged.is_some();
        let each: Vec<u64> = self.inodes.values().filter(staged).map(|i| i.ino).collect();
        for ino in each {
            let i = &self.inodes[&ino];
            // (what an entry carries is what was flushed no longer)
            let waits = i.dirty.content || i.node.is_none();
            let flushed = waits && i.staged.as_ref().is_some_and(|st| st.is_flushed());
            self.say_place(ino, flushed, flushed)?;
        }
        Ok(())
    }

    /// The staging files whose content waits for an entry that did not
    /// come, or not yet, and is not flushed: with the inode and the
    /// `write_gen` of each. What is being written right now is left out
    /// unless `all`.
    pub fn waiting(&self, all: bool) -> Vec<(u64, u64, Arc<Staged>)> {
        let waits = |i: &&Inode| {
            i.parent != 0
                && !i.local
                && i.kind.has_content()
                && (i.dirty.content || i.node.is_none())
                && i.flushed_gen != Some(i.write_gen)
                && (all
                    || i.last_write
                        .is_none_or(|t| t.elapsed() >= super::commit::QUIET))
        };
        let each = self.inodes.values().filter(waits);
        each.filter_map(|i| Some((i.ino, i.write_gen, i.staged.clone()?)))
            .collect()
    }

    /// Stops showing the tree: what waits for an entry stays on the disk
    /// for the next start, which knows it from its place
    /// ([`keep_waiting`](super::commit::keep_waiting) flushed it).
    pub fn close(&mut self) {
        self.closed = true;
        for i in self.inodes.values_mut().filter(|i| !i.local) {
            if i.parent != 0 && (i.dirty.content || i.node.is_none()) {
                if let Some(st) = &i.staged {
                    st.retain();
                }
            }
            i.staged = None;
        }
    }

    /// Whether a run before this one left staging files.
    pub fn has_leftovers(&self) -> bool {
        let rd = std::fs::read_dir(&self.staging);
        rd.is_ok_and(|rd| {
            rd.flatten()
                .any(|e| e.file_type().is_ok_and(|t| t.is_file()))
        })
    }

    /// At start, before anything is written: takes up every staging file
    /// that a run before this one left, whose last writes no entry carries
    /// yet. None is deleted for not being known:
    ///
    /// - one with the content that its file has is done;
    /// - one that was [flushed](Place::flushed) is an edit of its file, or
    ///   a new file at its path;
    /// - one that was not may have been cut short. A new file is at its
    ///   path, as on any disk; an edit is a file beside the one it was to
    ///   change, `name (recovered)`, and changes nothing;
    /// - one that nothing is said of is a file in the folder
    ///   `Recovered files`.
    ///
    /// What is set aside is so in the folder, among the person's files, for
    /// them to look at and delete.
    ///
    /// `own` are the entries of the content shown that this device wrote:
    /// a staging file of its own was written over those too, whether its
    /// place says so or the crash came between the entry and the place.
    /// `same` says whether a content is that of a file on the disk. Returns
    /// how many files were taken up.
    pub fn take_up(
        &mut self,
        own: &HashSet<EntryId>,
        same: impl Fn(&Content, &std::path::Path) -> bool,
    ) -> io::Result<usize> {
        let journal = self.staging.join("journal");
        // (read before anything is deleted: an error here deletes nothing)
        let old: HashMap<String, Place> = old_journal(&journal)?.into_iter().collect();
        let mut left: Vec<(SystemTime, String, PathBuf)> = Vec::new();
        for e in std::fs::read_dir(&self.staging)? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if !e.file_type()?.is_file() || name.starts_with("journal") {
                continue;
            }
            if name.starts_with(FETCHED) {
                std::fs::remove_file(e.path())?;
            } else if let Some(of) = name.strip_suffix(PLACE) {
                if !self.staging.join(of).exists() {
                    std::fs::remove_file(e.path())?;
                }
            } else {
                left.push((e.metadata()?.modified()?, name, e.path()));
            }
        }
        // the last written first: where two are for one name, it has it
        left.sort_by(|a, b| b.cmp(a));
        let (mut taken, mut still_old) = (0, false);
        for (_, name, at) in left {
            let mut beside = at.clone().into_os_string();
            beside.push(PLACE);
            let beside = Place::read(beside.as_ref());
            let st = Staged::left(at, beside.clone());
            let place = beside.or_else(|| old.get(&name).cloned());
            let len = st.len()?;
            let Some((ino, aside)) = self.take_up_one(&st, len, place, own, &same) else {
                st.delete();
                continue;
            };
            if aside {
                self.recovered += 1;
                tracing::warn!(
                    "a file that was being written when the service stopped short is kept as {}",
                    self.path(ino)
                );
            }
            let i = self.inodes.get_mut(&ino).expect("taken up");
            i.staged = Some(st.clone());
            i.size = len;
            i.dirty.content = true;
            i.mtime = SystemTime::now();
            i.ctime = i.mtime;
            i.wrote();
            st.taken();
            taken += 1;
            // as it is now, so that a second crash finds it here
            if let Err(e) = st.sync_data().and_then(|()| self.flushed(ino)) {
                tracing::warn!("cannot note where {} belongs: {e}", self.path(ino));
                still_old = true;
            }
        }
        if !still_old {
            // every file it named has a place of its own now
            let _ = std::fs::remove_file(journal);
            let _ = std::fs::remove_file(self.staging.join("journal.new"));
        }
        if taken > 0 {
            self.touch();
        }
        Ok(taken)
    }

    /// Finds the inode a staging file of `len` bytes is for
    /// ([`take_up`](Self::take_up)), made if it has to be, and whether it
    /// was set aside; `None` if there is nothing in it that is not saved.
    fn take_up_one(
        &mut self,
        st: &Staged,
        len: u64,
        place: Option<Place>,
        own: &HashSet<EntryId>,
        same: &impl Fn(&Content, &std::path::Path) -> bool,
    ) -> Option<(u64, bool)> {
        let Some(place) = place else {
            if len == 0 {
                return None;
            }
            let path = [RECOVERED_FILES.to_owned(), "file".to_owned()];
            return Some((self.new_at(&path).0, true)); // (named by its folder)
        };
        let unhex = |h: &String| -> Option<Vec<u8>> { hex::decode(h).ok() };
        let node: Option<NodeId> = place.node.as_ref().and_then(|h| unhex(h)?.try_into().ok());
        // the file it changes, if it is still there; for a new file, one
        // that its entry may have made just before the crash
        let there = match node {
            Some(n) => self.by_node.get(&n).copied(),
            None => self.at_path(&place.path),
        };
        let there = there.filter(|i| {
            let x = &self.inodes[i];
            x.kind.has_content() && !x.local && x.staged.is_none()
        });
        if let Some(i) = there.map(|i| &self.inodes[&i]) {
            let content = i.content.as_ref();
            let done = match content.map_or(0, |c| c.size()) == len {
                false => false,
                true => len == 0 || content.is_some_and(|c| same(c, st.path())),
            };
            if done {
                return None;
            }
        }
        let seen_there = |i: u64| {
            let v = self.inodes[&i].version;
            v.is_some_and(|v| place.seen.contains(&hex::encode(v.entry)))
        };
        match there {
            // a copy that is what it was
            Some(ino)
                if self.inodes[&ino].kind != Kind::File
                    && place.flushed
                    && seen_there(ino)
                    && !self.inodes[&ino].locked =>
            {
                Some((ino, false))
            }
            Some(ino) if node.is_some() && place.flushed && !self.inodes[&ino].locked => {
                let mut seen: Vec<EntryId> = place
                    .seen
                    .iter()
                    .filter_map(|h| unhex(h)?.try_into().ok())
                    .collect();
                let i = self.inodes.get_mut(&ino).expect("there");
                seen.extend(i.seen.iter().filter(|e| own.contains(*e)));
                i.seen = seen;
                i.perm = place.perm;
                Some((ino, false))
            }
            // cut to nothing, to be written anew
            Some(_) if len == 0 => None,
            _ => {
                let (ino, aside) = self.new_at(&place.path);
                self.inodes.get_mut(&ino).expect("new").perm = place.perm;
                Some((ino, aside))
            }
        }
    }

    /// The inode at a path of the state's names.
    fn at_path(&self, path: &[String]) -> Option<u64> {
        let mut at = self.root;
        for name in path {
            at = self.child(at, name)?;
        }
        Some(at)
    }

    /// Makes a new file at `path` and the folders on the way that are not
    /// there. Where a name is taken by something else, it is `name
    /// (recovered)`; says whether that is so for the file.
    fn new_at(&mut self, path: &[String]) -> (u64, bool) {
        let (last, dirs) = path.split_last().expect("a path names something");
        let mut parent = self.root;
        for name in dirs {
            parent = match self.child(parent, name) {
                Some(c) if self.inodes[&c].kind == Kind::Dir => c,
                _ => {
                    let n = self.alloc(Kind::Dir);
                    let shown = self.free_name(parent, name);
                    self.attach(n, parent, &shown);
                    n
                }
            };
        }
        let n = self.alloc(Kind::File);
        let shown = self.free_name(parent, last);
        self.attach(n, parent, &shown);
        (n, shown != *last)
    }

    /// `name`, or `name (recovered)`, `name (recovered 2)` … if a child of
    /// `parent` has it; as a disk can hold it, since a place says the name
    /// the state has.
    fn free_name(&self, parent: u64, name: &str) -> String {
        let name = &files::as_file_name(name);
        if self.child(parent, name).is_none() {
            return name.to_owned();
        }
        (1..)
            .map(|n| match n {
                1 => files::name_with(name, "recovered"),
                n => files::name_with(name, &format!("recovered {n}")),
            })
            .find(|c| self.child(parent, c).is_none())
            .expect("a free name")
    }

    /// Records a local change, for the quiet-period scheduler.
    pub fn touch(&mut self) {
        self.last_change = Some(Instant::now());
        if self.first_change.is_none() {
            self.waits_from_now();
        }
    }

    /// Starts the longest time that what waits to be committed may wait.
    pub fn waits_from_now(&mut self) {
        let now = Instant::now();
        self.first_change = Some(now);
        self.last_change.get_or_insert(now);
        self.told.notify_all();
    }

    /// Whether a folder may be removed as an empty one: it lists nothing,
    /// and the state holds nothing in it that is not deleted. A `delete`
    /// takes everything beneath a node with it, so a folder that holds
    /// only what the view does not show is not empty
    /// (`profiles.md#mapping-to-a-disk-guidance`).
    pub fn dir_is_empty(&self, ino: u64) -> bool {
        let empty = |i: &Inode| i.children.is_empty() && !i.holds_unshown;
        self.inodes.get(&ino).is_some_and(empty)
    }

    /// Whether a change of this inode's is held back: it was written in
    /// an entry that was not accepted, and has not changed since.
    pub fn is_refused(&self, i: &Inode) -> bool {
        self.refused
            .get(&i.ino)
            .is_some_and(|w| *w == i.as_written())
    }

    /// Whether an inode waits behind an entry that was not accepted: its
    /// own change was in one ([`is_refused`](Self::is_refused)), or it has
    /// no node yet and is in a new folder that was. Such a folder is not
    /// made again until it changes, so what is put in it has nowhere to
    /// go: it is neither written nor encoded, and is counted as not saved.
    pub fn is_held(&self, i: &Inode) -> bool {
        if self.is_refused(i) {
            return true;
        }
        let mut cur = i;
        // (a tree has no cycles; the bound is for one that is damaged)
        for _ in 0..self.inodes.len() {
            let Some(parent) = self.inodes.get(&cur.parent) else {
                return false;
            };
            if parent.node.is_some() {
                return false;
            }
            if self.is_refused(parent) {
                return true;
            }
            cur = parent;
        }
        false
    }

    /// How many changes are not saved because an entry was not accepted:
    /// what is kept on this device and waits, and what was undone
    /// ([`undone`](Self::undone)).
    pub fn refused_count(&self) -> usize {
        let waits = |i: &&Inode| i.parent != 0 && !i.local && (i.node.is_none() || i.dirty.any());
        let held = self.inodes.values().filter(waits);
        held.filter(|i| self.is_held(i)).count() + self.undone
    }

    /// Whether anything waits that a commit would write: what is pending,
    /// less what is someone else's to change and what was refused.
    pub fn has_committable(&self) -> bool {
        let waits = |i: &&Inode| i.parent != 0 && !i.local && (i.node.is_none() || i.dirty.any());
        let mine = self.inodes.values().filter(waits);
        !self.deleted.is_empty()
            || !self.settle.is_empty()
            || mine.into_iter().any(|i| !i.locked && !self.is_held(i))
    }

    /// Whether anything waits to be committed.
    pub fn has_pending(&self) -> bool {
        !self.deleted.is_empty()
            || !self.settle.is_empty()
            || self
                .inodes
                .values()
                .any(|i| i.parent != 0 && !i.local && (i.node.is_none() || i.dirty.any()))
    }

    /// Records a node to delete at the next commit; `seen`, for a file,
    /// the content versions its view was based on.
    pub fn delete_node(&mut self, node: NodeId, seen: Option<Vec<EntryId>>) {
        self.deleted.push(Deleted {
            node,
            base: self.seen_heads.clone(),
            seen,
        });
    }

    /// Allocates a detached inode.
    pub fn alloc(&mut self, kind: Kind) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        self.inodes.insert(ino, Inode::new(ino, kind));
        ino
    }

    /// A child by name.
    pub fn child(&self, parent: u64, name: &str) -> Option<u64> {
        self.inodes.get(&parent)?.children.get(name).copied()
    }

    /// Attaches a detached inode under `parent` as `name`.
    pub fn attach(&mut self, ino: u64, parent: u64, name: &str) {
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.parent = parent;
            i.name = name.to_owned();
            i.stored_name = None;
        }
        if let Some(p) = self.inodes.get_mut(&parent) {
            p.children.insert(name.to_owned(), ino);
        }
    }

    /// Detaches an inode from its parent.
    pub fn detach(&mut self, ino: u64) {
        let Some(i) = self.inodes.get(&ino) else {
            return;
        };
        let (parent, name) = (i.parent, i.name.clone());
        if let Some(p) = self.inodes.get_mut(&parent) {
            if p.children.get(&name) == Some(&ino) {
                p.children.remove(&name);
            }
        }
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.parent = 0;
        }
    }

    /// Removes an inode from the tree as a deletion: its node is deleted
    /// at the next commit; the inode lives on while open or looked up.
    pub fn remove(&mut self, ino: u64) {
        let at = self.inodes.get(&ino).map(|i| (i.parent, i.name.clone()));
        let at = at.unwrap_or_default();
        self.detach(ino);
        let Some(i) = self.inodes.get_mut(&ino) else {
            return;
        };
        let (node, kind) = (i.node.take(), i.kind);
        let (seen, version) = (i.seen.clone(), i.version);
        let (moved, was_at) = (i.dirty.pos, i.was_at.take());
        i.dirty = Dirty::default();
        self.let_go(ino);
        // moved aside, with a new file in its place by now: that is a save
        if let (Some(n), Kind::File, Some(v), Some(was)) = (node, kind, version, was_at) {
            let new = self.child(was.0, &was.1);
            let new = new.filter(|x| self.inodes[x].is_new_file());
            if let Some(x) = new.filter(|_| self.has_copies(&n)) {
                self.by_node.remove(&n);
                self.stand_for(x, n, Some(v), seen, !moved);
                self.gc(ino);
                return;
            }
        }
        if let Some(n) = node {
            match kind {
                Kind::Conflict(v) => {
                    self.by_conflict.remove(&(n, v));
                    self.leave_file(n, Some(v), seen);
                }
                Kind::File => {
                    self.by_node.remove(&n);
                    self.leave_file(n, version, seen.clone());
                    if let (Some(d), Some(v)) = (self.settle.get_mut(&n), version) {
                        d.main = Some((at, v, seen));
                    }
                }
                Kind::Dir | Kind::Symlink => {
                    self.by_node.remove(&n);
                    self.delete_node(n, None);
                }
            }
        }
        self.gc(ino);
    }

    /// Whether a copy of the file `node` is shown.
    pub fn has_copies(&self, node: &NodeId) -> bool {
        self.by_conflict.keys().any(|(n, _)| n == node)
    }

    /// Makes the file `ino`, which has no node, the file `node`, with what
    /// it holds as a save over `version`. With `moved`, the node is
    /// elsewhere by now, and is moved to where `ino` is.
    pub fn stand_for(
        &mut self,
        ino: u64,
        node: NodeId,
        version: Option<VersionId>,
        seen: Vec<EntryId>,
        moved: bool,
    ) {
        self.by_node.insert(node, ino);
        let Some(i) = self.inodes.get_mut(&ino) else {
            return;
        };
        i.node = Some(node);
        i.seen = seen;
        i.version = version;
        i.dirty = Dirty {
            pos: moved,
            ..Dirty::all()
        };
        i.wrote();
        self.note_place(ino);
    }

    /// Whether the new file `ino` is where the main version of a file in
    /// conflict was until it was deleted just now: then it is a save of
    /// that version, as it is where a program writes a file anew under the
    /// name it deleted, and the copies stay copies. Does that.
    pub fn take_place(&mut self, ino: u64) {
        let Some(i) = self.inodes.get(&ino).filter(|i| i.is_new_file()) else {
            return;
        };
        let at = (i.parent, i.name.clone());
        let was = |d: &Dropped| d.main.as_ref().is_some_and(|(p, _, _)| *p == at);
        let found = self.settle.iter().find(|(_, d)| was(d)).map(|(n, _)| *n);
        let Some(node) = found.filter(|n| !self.by_node.contains_key(n)) else {
            return;
        };
        let Some(d) = self.settle.get_mut(&node) else {
            return;
        };
        let Some((_, version, seen)) = d.main.take() else {
            return;
        };
        d.versions.remove(&version);
        if d.versions.is_empty() {
            self.settle.remove(&node);
        }
        self.stand_for(ino, node, Some(version), seen, false);
    }

    /// Makes a copy a file of its own with the same content, which has no
    /// node yet: the version it was goes (`profiles.md`: renaming a copy).
    pub fn set_free(&mut self, ino: u64) {
        let Some(i) = self.inodes.get_mut(&ino) else {
            return;
        };
        let (Some(node), Kind::Conflict(v)) = (i.node, i.kind) else {
            return;
        };
        i.node = None;
        i.kind = Kind::File;
        i.dirty = Dirty::all();
        let seen = std::mem::take(&mut i.seen);
        i.version = None;
        self.by_conflict.remove(&(node, v));
        self.leave_file(node, Some(v), seen);
    }

    /// After what showed `version` of the file `node` is gone from the
    /// view, deleted here: that version is dropped, and no other. With the
    /// last one that was shown, the file is deleted. `seen` is
    /// [`Inode::seen`] of what is gone.
    pub fn leave_file(&mut self, node: NodeId, version: Option<VersionId>, mut seen: Vec<EntryId>) {
        let others = self.by_node.contains_key(&node) || self.has_copies(&node);
        match version.filter(|_| others) {
            Some(v) => {
                self.settle.entry(node).or_default().versions.insert(v);
            }
            None => {
                let dropped = self.settle.remove(&node).unwrap_or_default();
                seen.extend(dropped.versions.iter().map(|v| v.entry));
                self.delete_node(node, Some(seen));
            }
        }
    }

    /// Chooses the version that the conflict copy `copy` shows for the file
    /// itself, `main`, whose own version is dropped with what was changed
    /// in it here. The copy is gone from the view.
    pub fn choose(&mut self, main: u64, copy: u64) {
        self.detach(copy);
        let taken = self.inodes.get_mut(&copy).map(|i| {
            let shows = (i.content.clone(), i.size, i.seen.clone());
            (i.node.take(), i.kind, shows)
        });
        let Some((Some(node), Kind::Conflict(v), shows)) = taken else {
            return;
        };
        self.by_conflict.remove(&(node, v));
        self.gc(copy);
        self.let_go(main);
        let Some(i) = self.inodes.get_mut(&main) else {
            return;
        };
        i.dirty.content = false;
        i.first_write = None;
        i.staged = None;
        let was = i.version.replace(v);
        i.seen.extend(shows.2);
        (i.content, i.size) = (shows.0, shows.1);
        let dropped = self.settle.entry(node).or_default();
        dropped.versions.extend(was);
        dropped.last = Some(v);
        self.pending_inval.push(Inval::Inode(main));
    }

    /// Lets the staging file of a deleted or replaced file go from the
    /// disk, though an application may still have it open: a crash does
    /// not bring it back.
    pub fn let_go(&mut self, ino: u64) {
        let Some(i) = self.inodes.get_mut(&ino).filter(|i| !i.local) else {
            return;
        };
        let Some(st) = &i.staged else {
            return;
        };
        if i.opens == 0 {
            i.staged = None;
        } else if let Err(e) = st.delete_name() {
            tracing::warn!("cannot delete a staging file: {e}");
        }
    }

    /// Frees a detached inode nobody refers to.
    pub fn gc(&mut self, ino: u64) {
        if ino == self.root {
            return;
        }
        let free = self
            .inodes
            .get(&ino)
            .is_some_and(|i| i.parent == 0 && i.opens == 0 && i.nlookup == 0);
        if free {
            if let Some(i) = self.inodes.remove(&ino) {
                if let Some(n) = i.node {
                    if self.by_node.get(&n) == Some(&ino) {
                        self.by_node.remove(&n);
                    }
                }
            }
        }
    }

    /// Whether `a` is `b` or an ancestor of `b`.
    pub fn is_ancestor(&self, a: u64, mut b: u64) -> bool {
        for _ in 0..10_000 {
            if a == b {
                return true;
            }
            if b == self.root || b == 0 {
                return false;
            }
            b = match self.inodes.get(&b) {
                Some(i) => i.parent,
                None => return false,
            };
        }
        false
    }

    /// A path of an inode, for messages.
    pub fn path(&self, mut ino: u64) -> String {
        let mut parts = Vec::new();
        // (bounded, as in `place_of`)
        while ino != self.root && ino != 0 && parts.len() <= self.inodes.len() {
            let Some(i) = self.inodes.get(&ino) else {
                break;
            };
            parts.push(i.name.clone());
            ino = i.parent;
        }
        parts.reverse();
        parts.join("/")
    }

    /// A name for a new staging file that no file of this or an earlier
    /// run has: a process with the same id after a restart must not reuse
    /// a file the journal names.
    fn stage_name(&mut self) -> PathBuf {
        let n = self.next_stage;
        self.next_stage += 1;
        let r: [u8; 8] = cardinal_crypto::random_bytes();
        self.staging.join(format!(
            "{}-{n}-{:016x}",
            std::process::id(),
            u64::from_le_bytes(r)
        ))
    }

    /// Moves the file at `src` into staging, as staged content.
    pub fn stage_from(&mut self, src: &std::path::Path) -> std::io::Result<Arc<Staged>> {
        let path = self.stage_name();
        std::fs::rename(src, &path)?;
        Ok(Staged::new(path, None))
    }

    /// Before an operation waits for the content of `ino`.
    pub fn fetch_begins(&mut self, ino: u64) {
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.fetching += 1;
        }
    }

    /// After the wait: what was held back of the state meanwhile is
    /// applied at the next refresh, unless the content is changed now.
    pub fn fetch_ends(&mut self, ino: u64) {
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.fetching = i.fetching.saturating_sub(1);
        }
        self.applied_version = 0;
    }

    /// Where a file's content is copied to before it is changed. Such a
    /// file is a copy of what the store has, never the person's own work.
    pub fn fetch_name(&mut self) -> PathBuf {
        let name = self.stage_name();
        let name = name.file_name().expect("named").to_string_lossy();
        self.staging.join(format!("{FETCHED}{name}"))
    }

    /// Creates a staging file holding `initial` bytes.
    pub fn new_staged(&mut self) -> std::io::Result<Arc<Staged>> {
        let path = self.stage_name();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        Ok(Staged::new(path, Some(file)))
    }

    /// Whether going up from `ino` leads back to it.
    fn in_loop(&self, ino: u64) -> bool {
        let up = |i: u64| self.inodes.get(&i).map(|x| x.parent);
        let mut at = up(ino);
        for _ in 0..self.inodes.len() {
            match at {
                Some(i) if i == ino => return true,
                Some(i) if i != self.root && i != 0 => at = up(i),
                _ => return false,
            }
        }
        false
    }

    /// The copy of `node` at `at` that shows a version no longer there
    /// shows `v` from now on: it was saved over elsewhere, and a program
    /// that has it open goes on with it, as with any file. Not one that was
    /// changed here meanwhile.
    fn go_on_with(
        &mut self,
        node: NodeId,
        v: VersionId,
        at: (u64, &str),
        there: &HashSet<(NodeId, VersionId)>,
    ) {
        if self.by_conflict.contains_key(&(node, v)) {
            return;
        }
        let Some(ino) = self.child(at.0, at.1) else {
            return;
        };
        let Some(i) = self.inodes.get_mut(&ino) else {
            return;
        };
        let Kind::Conflict(old) = i.kind else { return };
        if i.node == Some(node) && !there.contains(&(node, old)) && !i.holds_content() {
            i.kind = Kind::Conflict(v);
            self.by_conflict.remove(&(node, old));
            self.by_conflict.insert((node, v), ino);
        }
    }

    /// Brings committed inodes up to date with a snapshot of the space,
    /// keeping local changes. Returns kernel caches to invalidate.
    pub fn apply(&mut self, snap: &Snapshot) -> Vec<Inval> {
        let mut inval = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        seen.insert(self.root);
        // desired parent inode and name for each committed inode
        let mut placed: Vec<(u64, u64, String)> = Vec::new();
        // the same for each that was moved here, which stays where it was
        // put unless that makes a loop
        let mut moved: Vec<(u64, u64, String)> = Vec::new();
        // deleted here and not committed yet: stays gone
        let deleting: HashSet<NodeId> = self.deleted.iter().map(|d| d.node).collect();
        let versions: HashSet<(NodeId, VersionId)> = snap
            .entries
            .iter()
            .filter_map(|e| Some((e.node, e.version?)))
            .collect();
        for e in &snap.entries {
            if deleting.contains(&e.node) {
                continue;
            }
            let Some(&pino) = self.by_node.get(&e.parent) else {
                continue;
            };
            if let Some(v) = e.version {
                self.go_on_with(e.node, v, (pino, &e.name), &versions);
            }
            let key_ino = match e.version {
                Some(v) => self.by_conflict.get(&(e.node, v)).copied(),
                None => self.by_node.get(&e.node).copied(),
            };
            // Dropped here and not committed yet: stays gone, or as it is
            // where another version was chosen for it.
            if let (Some(d), Some(v)) = (self.settle.get(&e.node), e.shown) {
                if d.versions.contains(&v) || (e.version.is_some() && d.last == Some(v)) {
                    seen.extend(key_ino);
                    continue;
                }
            }
            let kind = match (e.kind, e.version) {
                (FileKind::File, Some(v)) => Kind::Conflict(v),
                (FileKind::File, None) => Kind::File,
                (FileKind::Folder, _) => Kind::Dir,
                (FileKind::Link, _) => Kind::Symlink,
                (FileKind::Other, _) => continue,
            };
            let ino = match key_ino {
                Some(i) if self.inodes.get(&i).is_some_and(|x| x.kind == kind) => i,
                _ => {
                    let i = self.alloc(kind);
                    self.inodes.get_mut(&i).expect("new").node = Some(e.node);
                    match e.version {
                        Some(v) => {
                            self.by_conflict.insert((e.node, v), i);
                        }
                        None => {
                            self.by_node.insert(e.node, i);
                        }
                    }
                    i
                }
            };
            seen.insert(ino);
            let inode = self.inodes.get_mut(&ino).expect("ino");
            inode.stored_name = Some(e.stored_name.clone());
            if inode.locked != e.locked {
                inode.locked = e.locked;
                inval.push(Inval::Inode(ino));
            }
            inode.holds_unshown = e.holds_unshown;
            match inode.dirty.pos {
                false => placed.push((ino, pino, e.name.clone())),
                true => moved.push((ino, pino, e.name.clone())),
            }
            match kind {
                Kind::File | Kind::Conflict(_) => {
                    if !inode.holds_content() {
                        inode.seen = match e.version {
                            Some(v) => vec![v.entry],
                            None => e.versions.clone(),
                        };
                        inode.version = e.shown;
                    }
                    if !inode.holds_content() && inode.content != e.content {
                        inode.content = e.content.clone();
                        inode.size = e.content.as_ref().map(|c| c.size()).unwrap_or(0);
                        inode.staged = None;
                        inode.ctime = SystemTime::now();
                        inval.push(Inval::Inode(ino));
                    }
                    if !inode.dirty.mode {
                        // (a copy has the mode of its file)
                        let p = e.mode.map(|m| (m & 0o7777) as u16).unwrap_or(0o644);
                        if p != inode.perm {
                            inode.perm = p;
                            inval.push(Inval::Inode(ino));
                        }
                    }
                    if !inode.dirty.mtime {
                        if let Some(m) = e.mtime {
                            let t = ms_to_time(m);
                            if t != inode.mtime {
                                inode.mtime = t;
                                inval.push(Inval::Inode(ino));
                            }
                        }
                    }
                }
                Kind::Symlink => {
                    let t = e.target.clone().unwrap_or_default();
                    if t != inode.target {
                        inode.size = t.len() as u64;
                        inode.target = t;
                        inval.push(Inval::Inode(ino));
                    }
                }
                Kind::Dir => {}
            }
        }

        // Committed inodes no longer in the state were deleted elsewhere.
        // Keep those with local changes (or local changes beneath them),
        // to be created again; the folder a move here went to is one. A
        // folder with only local items beneath it (`fs/local.rs`) becomes
        // local itself: kept here, not created again on every device.
        let mut needed: HashSet<u64> = HashSet::new();
        let mut needed_local: HashSet<u64> = HashSet::new();
        for i in self.inodes.values() {
            let changed = i.node.is_none() || i.holds_content();
            if i.parent != 0 && (changed || i.dirty.pos) {
                let set = if i.local {
                    &mut needed_local
                } else {
                    &mut needed
                };
                let mut p = if changed { i.ino } else { i.parent };
                for _ in 0..10_000 {
                    if !set.insert(p) || p == self.root {
                        break;
                    }
                    p = match self.inodes.get(&p) {
                        Some(x) => x.parent,
                        None => break,
                    };
                    if p == 0 {
                        break;
                    }
                }
            }
        }
        let there: HashSet<NodeId> = snap.entries.iter().map(|e| e.node).collect();
        let gone: Vec<u64> = self
            .inodes
            .values()
            .filter(|i| i.node.is_some() && i.parent != 0 && !seen.contains(&i.ino))
            .map(|i| i.ino)
            .collect();
        for ino in gone {
            let Some(i) = self.inodes.get_mut(&ino) else {
                continue;
            };
            // A copy changed here whose version was saved over or deleted
            // elsewhere stays until it is saved; without its file, it is
            // one of its own.
            if let (Kind::Conflict(v), true, Some(node)) = (i.kind, i.holds_content(), i.node) {
                if self.by_node.contains_key(&node) && there.contains(&node) {
                    continue;
                }
                i.kind = Kind::File;
                self.by_conflict.remove(&(node, v));
            }
            let kind = self.inodes.get(&ino).map(|i| i.kind);
            let keep = needed.contains(&ino);
            let to_local = !keep && kind == Some(Kind::Dir) && needed_local.contains(&ino);
            let i = self.inodes.get_mut(&ino).expect("ino");
            let node = i.node.take().expect("committed");
            let name = i.name.clone();
            match i.kind {
                Kind::Conflict(v) => {
                    self.by_conflict.remove(&(node, v));
                }
                _ => {
                    if self.by_node.get(&node) == Some(&ino) {
                        self.by_node.remove(&node);
                    }
                }
            }
            if keep {
                tracing::info!(
                    "{name} was deleted on another device while it had changes here; keeping it"
                );
                self.inodes.get_mut(&ino).expect("ino").dirty = Dirty::all();
                self.rekey_local(&node, ino);
            } else if to_local {
                tracing::info!(
                    "{name} was deleted on another device; keeping it on this device for what \
                     it holds that is not synced"
                );
                self.become_local(ino, &node);
            } else {
                let i = self.inodes.get_mut(&ino).expect("ino");
                inval.push(Inval::Entry(i.parent, i.name.clone()));
                inval.push(Inval::Inode(ino));
                i.parent = 0;
                i.dirty = Dirty::default();
                self.let_go(ino);
            }
        }

        // Positions.
        let place = |t: &mut Tree, (ino, pino, name)| {
            let i = t.inodes.get_mut(&ino).expect("ino");
            let was = (i.parent, std::mem::replace(&mut i.name, name));
            i.parent = pino;
            i.dirty.pos = false;
            let changed = was.0 != i.parent || was.1 != i.name;
            (changed && was.0 != 0).then_some(Inval::Entry(was.0, was.1))
        };
        for p in placed {
            inval.extend(place(self, p));
        }
        // A folder moved here into one that was moved into it on another
        // device: both cannot be, and the move made here is the later one,
        // which the state would not take (`state.md#merge-rules`). It goes
        // back where the state has it, before anything walks round the loop.
        while let Some(k) = moved.iter().position(|(ino, _, _)| self.in_loop(*ino)) {
            let back = moved.swap_remove(k);
            tracing::info!(
                "{} was moved into a folder that was moved into it on another device; \
                 leaving it where it was",
                back.2
            );
            inval.extend(place(self, back));
        }
        self.rebuild_children();
        let detached: Vec<u64> = self
            .inodes
            .values()
            .filter(|i| i.parent == 0)
            .map(|i| i.ino)
            .collect();
        for ino in detached {
            self.gc(ino);
        }
        self.applied_version = snap.version;
        self.applied_names = snap.names.clone();
        self.seen_heads = snap.heads.clone();
        inval
    }

    /// Recomputes every folder's children from the inodes' positions. A
    /// name taken twice (a local new file and one from elsewhere) shows
    /// the later as `name (n)`.
    pub(crate) fn rebuild_children(&mut self) {
        for i in self.inodes.values_mut() {
            i.children.clear();
        }
        let mut items: Vec<(u64, u64, String, bool, Option<NodeId>)> = self
            .inodes
            .values()
            .filter(|i| i.ino != self.root && i.parent != 0)
            .map(|i| {
                (
                    i.ino,
                    i.parent,
                    i.name.clone(),
                    i.node.is_none() || i.dirty.pos,
                    i.node,
                )
            })
            .collect();
        // Local changes first, so they keep their names; then the rest by
        // name and node, so a name taken here makes the same choice on
        // every device and after every restart.
        items.sort_by(|a, b| {
            (!a.3, if a.3 { a.0 } else { 0 }, &a.2, a.4).cmp(&(
                !b.3,
                if b.3 { b.0 } else { 0 },
                &b.2,
                b.4,
            ))
        });
        for (ino, parent, name, _, _) in items {
            if !self.inodes.contains_key(&parent) {
                if let Some(i) = self.inodes.get_mut(&ino) {
                    i.parent = 0;
                }
                continue;
            }
            let mut final_name = name.clone();
            let mut n = 2;
            while self.inodes[&parent].children.contains_key(&final_name) {
                let (stem, ext) = match name.rfind('.') {
                    Some(i) if i > 0 => (&name[..i], &name[i..]),
                    _ => (name.as_str(), ""),
                };
                final_name = format!("{stem} ({n}){ext}");
                n += 1;
            }
            self.inodes
                .get_mut(&parent)
                .expect("parent")
                .children
                .insert(final_name.clone(), ino);
            self.inodes.get_mut(&ino).expect("ino").name = final_name;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct At {
        dir: tempfile::TempDir,
    }

    impl At {
        fn new() -> At {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("staging")).unwrap();
            At { dir }
        }

        fn staging(&self) -> PathBuf {
            self.dir.path().join("staging")
        }

        fn tree(&self) -> Tree {
            Tree::new(self.staging(), self.dir.path().join("local"))
        }

        /// What a start does; how many files it took up.
        fn start(&self) -> (Tree, usize) {
            let mut t = self.tree();
            let n = t.take_up(&HashSet::new(), |_, _| false).unwrap();
            (t, n)
        }

        fn left(&self) -> usize {
            std::fs::read_dir(self.staging()).unwrap().count()
        }
    }

    /// A new file, written as an application would.
    fn write(t: &mut Tree, parent: u64, name: &str, bytes: &[u8]) -> u64 {
        let f = t.alloc(Kind::File);
        t.attach(f, parent, name);
        let st = t.new_staged().unwrap();
        st.write_all_at(bytes, 0).unwrap();
        t.inodes.get_mut(&f).unwrap().staged = Some(st);
        t.note_place(f);
        f
    }

    /// The process dies: what it had written stays.
    fn die(t: Tree) {
        std::mem::forget(t);
    }

    fn holds(t: &Tree, ino: u64) -> Vec<u8> {
        std::fs::read(t.inodes[&ino].staged.as_ref().unwrap().path()).unwrap()
    }

    fn mkdir(t: &mut Tree, name: &str) -> u64 {
        let folder = t.alloc(Kind::Dir);
        t.attach(folder, t.root, name);
        folder
    }

    #[test]
    fn what_was_written_is_taken_up_where_it_was() {
        let at = At::new();
        let mut t = at.tree();
        // files in a folder none of which is committed yet: one flushed,
        // one not
        let notes = mkdir(&mut t, "notes");
        let f = write(&mut t, notes, "today.md", b"flushed");
        t.inodes.get_mut(&f).unwrap().perm = 0o600;
        t.flushed(f).unwrap();
        write(&mut t, notes, "later.md", b"not flushed");
        // one deleted, one deleted while it is open, and one downloaded
        // to be changed
        let gone = write(&mut t, notes, "gone.md", b"deleted");
        t.remove(gone);
        let open = write(&mut t, notes, "open.md", b"deleted too");
        t.inodes.get_mut(&open).unwrap().opens = 1;
        t.remove(open);
        std::fs::write(t.fetch_name(), b"a copy").unwrap();
        die(t);

        for start in 1..3 {
            let (t, n) = at.start();
            assert_eq!((n, t.recovered), (2, 0), "start {start}");
            let notes = t.child(t.root, "notes").expect("folder made again");
            assert_eq!(t.inodes[&notes].kind, Kind::Dir);
            let names: Vec<&String> = t.inodes[&notes].children.keys().collect();
            assert_eq!(names, ["later.md", "today.md"]);
            let f = t.child(notes, "today.md").unwrap();
            let i = &t.inodes[&f];
            assert!(i.dirty.content && i.node.is_none() && i.perm == 0o600 && i.size == 7);
            assert_eq!(holds(&t, f), b"flushed");
            assert!(t.has_pending() && t.first_change.is_some());
            assert_eq!(at.left(), 4, "two files and their places");
            die(t); // before the commit: a second start finds the same
        }

        // renamed, then flushed again: it comes back once, where it went;
        // and a new staging file never has the name of an old one
        let (mut t, _) = at.start();
        let notes = t.child(t.root, "notes").unwrap();
        let f = t.child(notes, "today.md").unwrap();
        t.detach(f);
        t.attach(f, notes, "final.md");
        t.flushed(f).unwrap();
        write(&mut t, notes, "other.md", b"something else");
        assert_eq!(holds(&t, f), b"flushed");
        // and with its folder, which only a commit or a flush of a folder
        // says again
        t.detach(notes);
        let root = t.root;
        t.attach(notes, root, "old notes");
        t.say_places().unwrap();
        die(t);
        let (t, n) = at.start();
        assert_eq!(n, 3);
        assert!(t.child(t.root, "notes").is_none());
        let notes = t.child(t.root, "old notes").unwrap();
        let f = t.child(notes, "final.md").expect("renamed");
        assert_eq!(holds(&t, f), b"flushed");
        assert!(t.child(notes, "today.md").is_none());
    }

    /// Review of 2026-12-21, findings 3 and 5: nothing is deleted for not
    /// being known, and what is damaged costs nothing but itself.
    #[test]
    fn a_file_of_which_nothing_is_known_is_set_aside_in_the_folder() {
        let at = At::new();
        let mut t = at.tree();
        let root = t.root;
        let ino = write(&mut t, root, "one.txt", b"one");
        t.flushed(ino).unwrap();
        let ino = write(&mut t, root, "two.txt", b"two");
        let two = t.inodes[&ino].staged.as_ref().unwrap().path().to_owned();
        die(t);
        std::fs::write(at.staging().join("99999-1"), b"whose?").unwrap();
        std::fs::write(at.staging().join("99999-2"), b"").unwrap();
        // the place of one is damaged
        std::fs::write(format!("{}{PLACE}", two.display()), b"{\"path\":[\"R\xc3").unwrap();
        let (t, n) = at.start();
        assert_eq!((n, t.recovered), (3, 2));
        assert_eq!(holds(&t, t.child(t.root, "one.txt").unwrap()), b"one");
        let dir = t.child(t.root, RECOVERED_FILES).unwrap();
        let mut found: Vec<Vec<u8>> = t.inodes[&dir]
            .children
            .values()
            .map(|i| holds(&t, *i))
            .collect();
        found.sort();
        assert_eq!(found, [b"two".to_vec(), b"whose?".to_vec()]);
        // from here on they are files like any other
        die(t);
        let (t, n) = at.start();
        assert_eq!((n, t.recovered), (3, 0));
        assert_eq!(
            t.inodes[&t.child(t.root, RECOVERED_FILES).unwrap()]
                .children
                .len(),
            2
        );
    }

    /// A service from before each file had its place left a journal: every
    /// line of it that is whole counts, whatever the others are.
    #[test]
    fn the_journal_of_an_earlier_version_is_read() {
        let at = At::new();
        let line = |staged: &str, name: &str| {
            format!("{{\"path\":[\"{name}\"],\"staged\":\"{staged}\",\"perm\":384}}\n")
        };
        for n in ["1-1", "1-2", "1-3"] {
            std::fs::write(at.staging().join(n), n).unwrap();
        }
        let mut journal = line("1-1", "early.txt").into_bytes();
        journal.extend(line("1-1", "a.txt").bytes());
        journal.extend(b"{\"path\":[\"b.t"); // a write that failed half way
        journal.extend(line("1-2", "b.txt").bytes());
        journal.extend(line("1-3", "c.txt").bytes());
        journal.extend(b"{\"path\":[\"R\xc3"); // cut inside a letter
        std::fs::write(at.staging().join("journal"), journal).unwrap();
        let (t, n) = at.start();
        assert_eq!(n, 3);
        assert_eq!(holds(&t, t.child(t.root, "a.txt").unwrap()), b"1-1");
        assert_eq!(holds(&t, t.child(t.root, "c.txt").unwrap()), b"1-3");
        // the one whose line another ran into is kept without its name
        assert_eq!(t.recovered, 1);
        assert!(!at.staging().join("journal").exists());
        die(t);
        let (t, n) = at.start();
        assert_eq!((n, t.recovered), (3, 0), "each has its own place now");
        assert!(t.child(t.root, "early.txt").is_none());
    }
}
