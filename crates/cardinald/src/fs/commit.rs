//! Turning local changes into space entries (`profiles.md#files`):
//! after writes have been quiet for 200 ms, or after 2 seconds of
//! continuous activity, everything pending becomes one burst of entries.
//!
//! A new folder and what is put in it are one entry: no op can hold the
//! id of a node its own entry creates (the id follows from the entry's),
//! so what goes in a folder made earlier in the entry names it by the
//! place of its `create` there (`state.md#a-node-made-in-the-same-entry`).
//! A burst too large for one entry is cut where it has to be, and what
//! comes after a cut names by id what an earlier entry made.
//!
//! A local change supersedes only what the mount had shown when it was
//! made: see [`write_pending`].

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cardinal_blob::{
    BlobReader, BlobWriter, ConvergenceSecret, FsStore, NoFetch, ObjectStore, ReuseMap,
    INLINE_LIMIT,
};
use cardinal_identity::EntryId;
use cardinal_space::files::{self, Content, Files, VersionId};
use cardinal_space::state::named_nodes;
use cardinal_space::{NodeId, Space, SpaceId, SpaceOp, SpaceOpBody, ROOT};

#[cfg(test)]
use super::tree::ROOT_INO;
use super::tree::{lock, time_to_ms, Inode, Kind, Snapshot, Staged, Tree};
use crate::core::{split_ops, Core, MAX_ENTRY_OPS_BYTES};
use crate::daemon::Daemon;
use crate::order;

/// Quiet period before a burst is committed.
pub const QUIET: Duration = Duration::from_millis(200);
/// Longest a burst may run before it is committed anyway.
pub const MAX_BURST: Duration = Duration::from_secs(2);

/// A store that defers durability to one [`ObjectStore::sync`] of the
/// real store after a whole burst is encoded: a blob writer syncs at the
/// end of every blob, which for thousands of small files is thousands of
/// rounds of `fsync`.
struct Unsynced<'a>(&'a FsStore);

impl ObjectStore for Unsynced<'_> {
    fn has(&self, id: &cardinal_blob::Id) -> std::io::Result<bool> {
        self.0.has(id)
    }
    fn get(&self, id: &cardinal_blob::Id) -> std::io::Result<Option<Vec<u8>>> {
        self.0.get(id)
    }
    fn put(&self, id: &cardinal_blob::Id, bytes: &[u8]) -> std::io::Result<bool> {
        self.0.put(id, bytes)
    }
    fn delete(&self, id: &cardinal_blob::Id) -> std::io::Result<bool> {
        self.0.delete(id)
    }
    fn list(&self) -> std::io::Result<Vec<cardinal_blob::ObjectInfo>> {
        self.0.list()
    }
    fn usage(&self) -> cardinal_blob::Usage {
        self.0.usage()
    }
    fn touch(&self, id: &cardinal_blob::Id) -> std::io::Result<()> {
        self.0.touch(id)
    }
    fn sync(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Files up to this size are encoded on one thread each, several files at
/// once; larger ones use the blob writer's own threads.
const SMALL: u64 = 4 << 20;

/// The convergence secrets a commit encodes with: the current epoch's,
/// which new chunks are made under, and every epoch's this device holds,
/// the current one first, which a file's earlier content may have been
/// made under (`blobs.md#encryption`).
pub(crate) struct Secrets {
    current: ConvergenceSecret,
    all: Vec<ConvergenceSecret>,
}

impl Secrets {
    fn of(sp: &Space) -> anyhow::Result<Secrets> {
        let ep = sp
            .current_epoch()
            .ok_or_else(|| anyhow::anyhow!("no current epoch"))?;
        let key = sp
            .keyring()
            .get(&ep)
            .ok_or_else(|| anyhow::anyhow!("no epoch key"))?;
        let current = ConvergenceSecret::from_epoch_key(key.bytes());
        let mut all = vec![current.clone()];
        let earlier = sp.keyring().iter().filter(|k| k.id() != ep);
        all.extend(earlier.map(|k| ConvergenceSecret::from_epoch_key(k.bytes())));
        Ok(Secrets { current, all })
    }
}

/// What a file's content was before this edit, where it was a blob: its
/// unchanged chunks keep their references (`blobs.md#encryption`).
fn was_blob(c: &Option<Content>) -> Option<cardinal_blob::BlobRef> {
    match c {
        Some(Content::Blob(r)) => Some(cardinal_blob::BlobRef {
            id: r.id,
            key: r.key,
            size: r.size,
            levels: r.levels,
        }),
        _ => None,
    }
}

/// Encodes a staged file as content: inline under 1 KiB, else a blob.
/// The blob's objects are not synced: the caller syncs the store before
/// an entry names them.
///
/// A chunk the content it replaces had keeps its reference, whichever
/// epoch it was made in (`blobs.md#encryption`): after a rotation only
/// what changed is new, and nothing unchanged is encrypted again. Only
/// that content's indexes are read for this, as far as they are here.
fn encode(
    staged: &Staged,
    secrets: &Secrets,
    was: Option<cardinal_blob::BlobRef>,
    store: &FsStore,
) -> anyhow::Result<Content> {
    let len = staged.len()?;
    if len < INLINE_LIMIT as u64 {
        let mut b = vec![0u8; len as usize];
        staged.read_exact_at(&mut b, 0)?;
        return Ok(Content::Inline(b));
    }
    let mut reuse = ReuseMap::new();
    if let Some(was) = was {
        // what could not be read is not reused
        let _ = reuse.add_keys_of(Unsynced(store), &NoFetch, was);
        for s in &secrets.all {
            reuse.add_secret(s.clone());
        }
    }
    let mut w = BlobWriter::new(&secrets.current, Unsynced(store)).with_reuse(&reuse);
    if len <= SMALL {
        w = w.with_threads(1);
    }
    let mut buf = vec![0u8; len.clamp(1, 1 << 20) as usize];
    let mut off = 0u64;
    loop {
        let n = staged.read_at(&mut buf, off)?;
        if n == 0 {
            break;
        }
        std::io::Write::write_all(&mut w, &buf[..n])?;
        off += n as u64;
    }
    let (r, _) = w.finish()?;
    Ok(Content::Blob(files::BlobRef {
        id: r.id,
        key: r.key,
        size: r.size,
        levels: r.levels,
    }))
}

/// A file a commit encodes: its inode, write generation, local content,
/// and the content that replaces where it was a blob.
type ToEncode = (u64, u64, Arc<Staged>, Option<cardinal_blob::BlobRef>);

/// Encodes staged files, several at once, then makes every object they
/// stored durable (one batch of `fsync`s) before returning.
fn encode_all(
    items: Vec<ToEncode>,
    secrets: &Secrets,
    store: &FsStore,
) -> anyhow::Result<Vec<(u64, u64, Content)>> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8)
        .min(items.len().max(1));
    let next = AtomicUsize::new(0);
    let items = &items;
    let results: Vec<anyhow::Result<Vec<(u64, u64, Content)>>> = std::thread::scope(|sc| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                sc.spawn(|| {
                    let mut out = Vec::new();
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some((ino, gen, st, was)) = items.get(k) else {
                            break;
                        };
                        let c = encode(st, secrets, *was, store);
                        st.close();
                        match c {
                            Ok(c) => out.push((*ino, *gen, c)),
                            // moved or removed since it was picked: the next
                            // commit finds it where it is now
                            Err(_) if !st.path().exists() => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(out)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("encoding thread panicked"))
            .collect()
    });
    let mut encoded = Vec::new();
    for r in results {
        encoded.extend(r?);
    }
    store.sync()?;
    Ok(encoded)
}

/// One commit at a time (the scheduler and `cardinal2 flush`).
static COMMITTING: Mutex<()> = Mutex::new(());

/// Runs `f` while no commit runs: a commit writes chunks before the entry
/// that names them, so freeing old versions (`cleanup.rs`) must not see
/// one half done.
pub fn without_commits<R>(f: impl FnOnce() -> R) -> R {
    let _one = order::take(&COMMITTING, order::Rank::Commits);
    f()
}

/// Commits everything pending. Returns the number of entries written.
/// What was written and is still not in an entry after that, because one
/// failed or was not accepted, is flushed: it may wait for long, and is no
/// less the person's work for that.
pub fn commit(d: &Arc<Daemon>, tree: &Mutex<Tree>, space: &SpaceId) -> anyhow::Result<usize> {
    let done = commit_once(d, tree, space);
    keep_waiting(tree, false);
    done
}

/// Flushes the staging files whose content waits for an entry
/// ([`Tree::waiting`]), as an application's own flush does.
pub fn keep_waiting(tree: &Mutex<Tree>, all: bool) {
    let waiting = lock(tree).waiting(all);
    for (ino, gen, st) in waiting {
        let flushed = st.sync_data().and_then(|()| {
            let mut t = lock(tree);
            let same = |i: &Inode| {
                let its = i.staged.as_ref().is_some_and(|s| Arc::ptr_eq(s, &st));
                its && i.write_gen == gen
            };
            match t.inodes.get(&ino).is_some_and(same) {
                true => t.flushed(ino),
                false => Ok(()),
            }
        });
        if let Err(e) = flushed {
            tracing::warn!("cannot flush a file that waits to be saved: {e}");
        }
    }
}

fn commit_once(d: &Arc<Daemon>, tree: &Mutex<Tree>, space: &SpaceId) -> anyhow::Result<usize> {
    let _one = order::take(&COMMITTING, order::Rank::Commits);
    let start = Instant::now();
    if d.core().removed() {
        return Ok(0);
    }
    // Content is keyed by the epoch, so a new one must come first.
    let rotated = d.core().rotate_if_due(space)?;
    if let Some(entry) = rotated {
        d.push(space, vec![entry]);
    }
    // A: what needs encoding.
    let to_encode = to_encode(&lock(tree));
    // B: encode, without holding the tree.
    let mut encoded = Vec::new();
    if !to_encode.is_empty() {
        let secrets = {
            let core = d.core();
            let sp = core
                .spaces
                .get(space)
                .and_then(|h| h.space.as_ref())
                .ok_or_else(|| anyhow::anyhow!("files space not open"))?;
            Secrets::of(sp)?
        };
        encoded = encode_all(to_encode, &secrets, &d.store)?;
    }
    let files = encoded.len();
    let encoding = start.elapsed();

    // C: build ops and write, holding the space then the tree.
    let written = {
        let mut core = d.core();
        let mut t = lock(tree);
        write_pending(&mut core, &mut t, space, encoded)?
    };
    let n = written.len();
    if n > 0 {
        tracing::debug!(
            "committed {n} entries, {files} files encoded in {:?}, written in {:?}",
            encoding,
            start.elapsed() - encoding
        );
        d.push(space, written);
        d.bump();
    }
    Ok(n)
}

/// Whether the file at `at` holds just `content`, as far as this device has
/// that: nothing is fetched for it.
pub fn same_content(store: &FsStore, content: &Content, at: &std::path::Path) -> bool {
    let r = match content {
        Content::Inline(b) => return std::fs::read(at).is_ok_and(|have| have == *b),
        Content::Blob(r) => r,
    };
    let compare = || -> std::io::Result<bool> {
        let mut file = std::fs::File::open(at)?;
        let mut blob = BlobReader::new(store, &NoFetch, crate::fetch::blob_ref(r));
        let (mut want, mut have) = (vec![0; 1 << 20], vec![0; 1 << 20]);
        let mut off = 0;
        loop {
            let n = blob
                .read_at(off, &mut want)
                .map_err(std::io::Error::other)?;
            if n == 0 {
                return Ok(file.read(&mut have)? == 0);
            }
            file.read_exact(&mut have[..n])?;
            if want[..n] != have[..n] {
                return Ok(false);
            }
            off += n as u64;
        }
    };
    compare().unwrap_or(false)
}

/// What a commit encodes now: each file that [`wants_encoding`], with the
/// content it replaces where that was a blob.
fn to_encode(t: &Tree) -> Vec<ToEncode> {
    let wanted = t.inodes.values().filter(|i| wants_encoding(t, i));
    wanted
        .filter_map(|i| Some((i.ino, i.write_gen, i.staged.clone()?, was_blob(&i.content))))
        .collect()
}

/// Whether a commit reads and stores a file's content now: it has content
/// to write, its burst is over, and it does not wait behind an entry that
/// was not accepted, which would have it read, encrypted and stored again
/// at every commit for nothing (S4).
fn wants_encoding(t: &Tree, i: &Inode) -> bool {
    i.parent != 0
        && !i.local
        && i.kind.has_content()
        && (i.dirty.content || i.node.is_none())
        && !i.held_back(QUIET, MAX_BURST)
        && !t.is_held(i)
}

/// The current content versions of `node` that the local view has not
/// seen (`seen` are the versions it was based on).
fn unseen_versions(sp: &Space, node: &NodeId, seen: &[EntryId]) -> Vec<EntryId> {
    let files = Files::new(sp);
    let unseen = files.content(node).into_iter();
    unseen
        .filter(|v| !files.written_by(node, &v.id(), seen))
        .map(|v| v.entry)
        .collect()
}

/// The ops of a save of what the inode `i` shows of the file `node`: they
/// replace the version it was written over, where this device has seen that
/// one, and leave every other
/// (`profiles.md#mapping-to-a-disk-guidance`, D383).
fn save(sp: &Space, node: &NodeId, i: &Inode) -> Vec<SpaceOp> {
    let files = Files::new(sp);
    let content = i.content.clone().unwrap_or(Content::Inline(Vec::new()));
    if let Kind::Conflict(v) = i.kind {
        return files.replace_copy(node, v, &content);
    }
    let over = i.version.filter(|v| files.written_by(node, v, &i.seen));
    files.replace_version(node, over, &content)
}

/// Entries not seen by a delete made after `base` that touch `node` or a
/// node beneath it (`state.md#deletion-yields-to-concurrent-work`).
fn unseen_touching(sp: &Space, base: &[EntryId], node: &NodeId) -> Vec<EntryId> {
    if base.is_empty() {
        return Vec::new();
    }
    let dag = sp.dag();
    let known = dag.past(base);
    // the entries since base: walk back from the heads to what base knew
    let mut new: Vec<EntryId> = Vec::new();
    let mut seen: HashSet<EntryId> = HashSet::new();
    let mut todo: Vec<EntryId> = sp.heads();
    while let Some(x) = todo.pop() {
        if !seen.insert(x) || known.contains(&x) {
            continue;
        }
        new.push(x);
        todo.extend(dag.parents(&x).iter().copied());
    }
    if new.is_empty() {
        return Vec::new();
    }
    let st = sp.state();
    let mut under: HashSet<NodeId> = HashSet::new();
    let mut stack = vec![*node];
    while let Some(n) = stack.pop() {
        if under.insert(n) {
            stack.extend(st.children(&n).iter().map(|c| c.id));
        }
    }
    new.into_iter()
        .filter(|x| {
            dag.get(x).is_some_and(|e| {
                e.ops()
                    .iter()
                    .any(|op| named_nodes(op.body()).iter().any(|n| under.contains(n)))
            })
        })
        .collect()
}

/// Whether a value of `key` on `node` now was written by one of `unseen`.
fn written_by(sp: &Space, node: &NodeId, key: u64, unseen: &[EntryId]) -> bool {
    let n = sp.state().node(node);
    n.is_some_and(|n| n.values(key).iter().any(|v| unseen.contains(&v.entry)))
}

/// The same `set`, written beside: it supersedes nothing
/// (`state.md#fields-are-multi-value-registers`).
fn beside(op: SpaceOp) -> SpaceOp {
    match op.body() {
        SpaceOpBody::Set {
            node, key, value, ..
        } => SpaceOp::set_beside(*node, *key, value.clone()),
        _ => op,
    }
}

/// Turns the tree's pending changes into entries in `core` (the commit's
/// step C; `encoded` is the content encoded for files, by inode and write
/// generation). Returns the sealed entries written, to push.
///
/// Every entry builds on everything the space holds. A local change of
/// something whose change from elsewhere the tree has not shown (because
/// the file had local changes, or the change had not been applied yet)
/// replaces nothing of that (designer, 2026-11-22): an edit replaces the
/// version it was made over and no other (D383), and its mode or time is a
/// `set` **beside** where the change from elsewhere set that too; a delete
/// is a `delete` beside, which deletes nothing and flags a delete conflict.
pub fn write_pending(
    core: &mut Core,
    t: &mut Tree,
    space: &SpaceId,
    encoded: Vec<(u64, u64, Content)>,
) -> anyhow::Result<Vec<Vec<u8>>> {
    // Show the tree everything the space holds first, so that what it
    // has seen after this commit is everything (see Tree::seen_heads).
    if let Some(h) = core.spaces.get(space) {
        if let Some(sp) = h.space.as_ref() {
            if t.applied_version != h.version {
                let snap = Snapshot::take_as(sp, h.version, &core.device_names(), core.me());
                let inval = t.apply(&snap);
                t.pending_inval.extend(inval);
            }
        }
    }
    let mut ready: HashSet<u64> = HashSet::new();
    for (ino, gen, c) in encoded {
        if let Some(i) = t.inodes.get_mut(&ino) {
            // Written while it was encoded: a burst that has run its length
            // is committed as it was read, and stays dirty for what came after.
            if i.write_gen == gen || i.overdue(MAX_BURST) {
                if i.write_gen == gen {
                    // later writes may have made it longer: the size stays theirs
                    i.size = c.size();
                }
                i.content = Some(c);
                i.content_gen = gen;
                ready.insert(ino);
            }
        }
    }
    // Without a staged file, the content held is the content written.
    for i in t.inodes.values_mut() {
        if i.staged.is_none() {
            i.content_gen = i.write_gen;
        }
    }
    // A new folder that was held back and has changed is tried again, and
    // with it what was held back beneath it: none of that could be saved
    // without the folder, whatever it was that the entry was refused for.
    let again: Vec<u64> = t
        .inodes
        .values()
        .filter(|i| i.kind == Kind::Dir && i.node.is_none())
        .filter(|i| t.refused.contains_key(&i.ino) && !t.is_refused(i))
        .map(|i| i.ino)
        .collect();
    for dir in again {
        let mut beneath = vec![dir];
        while let Some(ino) = beneath.pop() {
            t.refused.remove(&ino);
            if let Some(i) = t.inodes.get(&ino) {
                beneath.extend(i.children.values().copied());
            }
        }
    }
    let mut written: Vec<Vec<u8>> = Vec::new();
    // Whether any entry written here was accepted, and whether any was not.
    let (mut accepted, mut refused) = (false, false);
    let mut rounds = 0;
    loop {
        rounds += 1;
        if rounds > 64 {
            break;
        }
        let sp = core
            .spaces
            .get(space)
            .and_then(|h| h.space.as_ref())
            .ok_or_else(|| anyhow::anyhow!("files space not open"))?;
        // a shared folder's nodes have kinds of their own
        let kinds = files::Kinds::of(sp.profile());
        // (op, what it does to which inode)
        let mut ops: Vec<SpaceOp> = Vec::new();
        let mut effects: Vec<Effect> = Vec::new();
        // By inode, the place among `ops` of the `create` this round
        // writes for it; and by the place of an op, the place of the
        // `create` of the parent it names, where this round makes that.
        let mut made: HashMap<u64, usize> = HashMap::new();
        let mut under: HashMap<usize, usize> = HashMap::new();
        // The places of ops that belong in one entry with the one before:
        // the versions that stay at a save, and the new one. And the files
        // saved in this round: another version of one is saved in the next,
        // over what this one leaves.
        let mut tied: HashSet<usize> = HashSet::new();
        let mut saved: HashSet<NodeId> = HashSet::new();
        // What is new first, so that whatever is put in a new folder
        // finds its `create` earlier in the round; each in the order it
        // was made here, which has a folder before what was made in it.
        let mut inos: Vec<u64> = t.inodes.keys().copied().collect();
        // (one look at each inode, not one for each comparison)
        inos.sort_by_cached_key(|ino| (t.inodes[ino].node.is_some(), *ino));
        for ino in inos {
            if ino == t.root {
                continue;
            }
            let i = &t.inodes[&ino];
            // local items are never committed (`fs/local.rs`)
            if i.parent == 0 || i.local {
                continue;
            }
            // Nor is a change to what is someone else's to change: one op
            // that is not allowed takes its whole entry with it. Nor one
            // that an entry already carried and that was not accepted,
            // until it changes, nor what is in a new folder that waits so.
            if i.locked || t.is_held(i) {
                continue;
            }
            // The parent: a node, or one an earlier op of this round
            // makes, for which the root stands until the ops are cut into
            // entries. One made by a later op waits for the next round.
            let parent = t.inodes.get(&i.parent).and_then(|p| p.node);
            let (pnode, made_at) = match (parent, made.get(&i.parent)) {
                (Some(node), _) => (node, None),
                (None, Some(place)) => (ROOT, Some(*place)),
                (None, None) => continue,
            };
            let content_ready = !i.kind.has_content()
                || i.staged.is_none()
                || ready.contains(&ino)
                || !(i.dirty.content || i.node.is_none());
            match i.node {
                None => {
                    if !content_ready || (i.kind == Kind::File && i.held_back(QUIET, MAX_BURST)) {
                        continue;
                    }
                    let name = i.stored_name.as_deref().unwrap_or(&i.name);
                    let op = match i.kind {
                        Kind::Dir => kinds.create_folder(pnode, name),
                        Kind::File => kinds.create_file(
                            pnode,
                            name,
                            i.content.as_ref().unwrap_or(&Content::Inline(Vec::new())),
                            i.perm as u32,
                            Some(time_to_ms(i.mtime)),
                        ),
                        Kind::Symlink => kinds.create_link(pnode, name, &i.target),
                        Kind::Conflict(_) => unreachable!(),
                    };
                    made.insert(ino, ops.len());
                    under.extend(made_at.map(|place| (ops.len(), place)));
                    effects.push(Effect::Created(ino));
                    ops.push(op);
                    // what was read is in this round's ops: once per commit
                    ready.remove(&ino);
                }
                Some(node) => {
                    if i.dirty.pos {
                        under.extend(made_at.map(|place| (ops.len(), place)));
                        ops.push(SpaceOp::mv(node, pnode, &i.name));
                        effects.push(Effect::Clean(ino, Flag::Pos));
                    }
                    let mut own: Vec<(SpaceOp, Effect)> = Vec::new();
                    let edit = i.kind.has_content()
                        && i.dirty.content
                        && content_ready
                        && !i.held_back(QUIET, MAX_BURST)
                        && saved.insert(node);
                    if edit {
                        let new = i.content.as_ref().map_or_else(
                            || Content::Inline(Vec::new()).to_value(),
                            Content::to_value,
                        );
                        for (k, op) in save(sp, &node, i).into_iter().enumerate() {
                            if k > 0 {
                                tied.insert(ops.len());
                            }
                            let its = matches!(op.body(),
                                SpaceOpBody::Set { value: Some(v), .. } if *v == new);
                            effects.push(match its {
                                true => Effect::Clean(ino, Flag::Content),
                                false => Effect::Stays,
                            });
                            ops.push(op);
                        }
                        // what was read is in this round's ops: once per commit
                        ready.remove(&ino);
                    }
                    if i.kind == Kind::File && i.dirty.mode {
                        own.push((
                            files::set_mode(node, i.perm as u32),
                            Effect::Clean(ino, Flag::Mode),
                        ));
                    }
                    if i.kind == Kind::File && i.dirty.mtime {
                        own.push((
                            files::set_mtime(node, time_to_ms(i.mtime)),
                            Effect::Clean(ino, Flag::Mtime),
                        ));
                    }
                    // A version from elsewhere this edit has not seen: its
                    // mode and time go beside what that version set of them.
                    let unseen = if edit {
                        unseen_versions(sp, &node, &i.seen)
                    } else {
                        Vec::new()
                    };
                    for (op, eff) in own {
                        let key = match op.body() {
                            SpaceOpBody::Set { key, .. } => *key,
                            _ => 0,
                        };
                        let replaces_unseen =
                            !unseen.is_empty() && written_by(sp, &node, key, &unseen);
                        ops.push(if replaces_unseen { beside(op) } else { op });
                        effects.push(eff);
                    }
                }
            }
        }
        // The deletes that wait. Each stays in the tree until an entry that
        // carries it is written, so that one behind an entry that was not
        // accepted, or in a commit that failed, is written by the next
        // round or the next commit (S5).
        let me = core.me();
        // not this person's to delete: one op that is not allowed takes its
        // whole entry with it
        let theirs = |node: &NodeId| {
            let owner = sp.state().owner_of(node);
            owner.is_some() && owner != me
        };
        for del in t.deleted.clone() {
            if theirs(&del.node) {
                drop_delete(t, &del.node);
                continue;
            }
            let mut unseen = unseen_touching(sp, &del.base, &del.node);
            if let Some(seen) = &del.seen {
                for v in unseen_versions(sp, &del.node, seen) {
                    if !unseen.contains(&v) {
                        unseen.push(v);
                    }
                }
            }
            // something changed elsewhere unseen: the delete goes beside,
            // and the node stays, flagged a delete conflict
            ops.push(match unseen.is_empty() {
                true => SpaceOp::delete(del.node),
                false => SpaceOp::delete_beside(del.node),
            });
            effects.push(Effect::Deleted(del.node));
        }
        if ops.is_empty() {
            break;
        }
        // write, one entry per batch, mapping created ops to node ids
        let mut idx = 0;
        let mut nodes: HashMap<usize, NodeId> = HashMap::new();
        for mut batch in split_tied(ops, &tied) {
            let n = batch.len();
            name_parents(&mut batch, idx, &under, &nodes);
            // If this fails, what was not written is all still in the
            // tree: the files dirty, the deletes and what was settled
            // where they were.
            let (eid, bytes) = core.write_entry(space, batch)?;
            written.push(bytes);
            nodes.extend((0..n).map(|k| (idx + k, files::created_node(&eid, k))));
            // What follows may name what this entry made: if it made
            // nothing, the rest waits for the next round, which leaves
            // out what was refused.
            if !finish_if_accepted(core, space, t, &eid, &effects[idx..idx + n]) {
                refused = true;
                break;
            }
            accepted = true;
            idx += n;
        }
    }
    match write_dropped(core, t, space, &mut written)? {
        Some(true) => accepted = true,
        Some(false) => refused = true,
        None => {}
    }
    if let Some(sp) = core.spaces.get(space).and_then(|h| h.space.as_ref()) {
        t.seen_heads = sp.heads();
    }
    // Staged content that is committed and closed is no longer needed:
    // reads come from the blob store.
    for i in t.inodes.values_mut() {
        if i.staged.is_some() && i.writers == 0 && !i.dirty.content && i.node.is_some() {
            i.staged = None;
        }
    }
    // What was undone is said until a commit goes through whole; and no
    // note is kept of what is gone.
    if accepted && !refused {
        t.undone = 0;
    }
    let here: HashSet<u64> = t.inodes.keys().copied().collect();
    t.refused.retain(|ino, _| here.contains(ino));
    if let Err(e) = t.say_places() {
        tracing::warn!("cannot note where files not saved yet belong: {e}");
    }
    if t.has_committable() {
        // what is left (files still being written) waits for its own quiet
        t.waits_from_now();
    } else {
        t.first_change = None;
        t.last_change = None;
    }
    Ok(written)
}

/// Drops the versions of files in conflict that were deleted here
/// ([`Tree::settle`]), and shows what is left of each. Each file's ops are an
/// entry of their own, since one entry has to hold all of them
/// ([`Files::without_versions`]). Says whether every entry written was
/// accepted, if any was written. If this fails, what was not written is all
/// still in the tree.
fn write_dropped(
    core: &mut Core,
    t: &mut Tree,
    space: &SpaceId,
    written: &mut Vec<Vec<u8>>,
) -> anyhow::Result<Option<bool>> {
    let me = core.me();
    let mut accepted = None;
    let mut done = false;
    for node in t.settle.keys().copied().collect::<Vec<_>>() {
        // An edit of the file that waits goes first: with it saved, there
        // is a version to be the main one.
        let main = t.by_node.get(&node).and_then(|i| t.inodes.get(i));
        if main.is_some_and(|i| i.dirty.content && !t.is_held(i)) {
            continue;
        }
        let sp = core
            .spaces
            .get(space)
            .and_then(|h| h.space.as_ref())
            .ok_or_else(|| anyhow::anyhow!("files space not open"))?;
        let dropped = &t.settle[&node];
        let owner = sp.state().owner_of(&node);
        let ops = match owner.is_some() && owner != me {
            true => Vec::new(), // not this person's to say
            false => {
                let gone = |v: &VersionId| dropped.versions.contains(v);
                Files::new(sp).without_versions(&node, gone, dropped.last)
            }
        };
        done = true;
        if ops.is_empty() {
            t.settle.remove(&node);
            continue;
        }
        if split_ops(ops.clone()).len() > 1 {
            tracing::error!("a file has too many versions at once to delete one of them");
            t.settle.remove(&node);
            t.undone += 1;
            continue;
        }
        let (eid, bytes) = core.write_entry(space, ops)?;
        written.push(bytes);
        let ok = finish_if_accepted(core, space, t, &eid, &[Effect::Settled(node)]);
        accepted = Some(ok && accepted != Some(false));
    }
    if let Some(h) = core.spaces.get(space).filter(|_| done) {
        if let Some(sp) = h.space.as_ref() {
            let snap = Snapshot::take_as(sp, h.version, &core.device_names(), core.me());
            let inval = t.apply(&snap);
            t.pending_inval.extend(inval);
        }
    }
    Ok(accepted)
}

/// [`split_ops`], keeping each op whose place is among `tied` in one entry
/// with the one before it: a save writes the versions that stay again, and
/// between two entries they would be gone. Only more of them than an entry
/// can hold are split.
fn split_tied(ops: Vec<SpaceOp>, tied: &HashSet<usize>) -> Vec<Vec<SpaceOp>> {
    let size = |op: &SpaceOp| op.record().encode().len() + 8;
    let mut groups: Vec<Vec<SpaceOp>> = Vec::new();
    for (k, op) in ops.into_iter().enumerate() {
        match groups.last_mut().filter(|_| tied.contains(&k)) {
            Some(group) => group.push(op),
            None => groups.push(vec![op]),
        }
    }
    let mut out: Vec<Vec<SpaceOp>> = Vec::new();
    let mut room = 0;
    for group in groups {
        let n: usize = group.iter().map(size).sum();
        match out.last_mut().filter(|_| n <= room) {
            Some(batch) => {
                batch.extend(group);
                room -= n;
            }
            None if n > MAX_ENTRY_OPS_BYTES => {
                out.extend(split_ops(group));
                room = 0;
            }
            None => {
                out.push(group);
                room = MAX_ENTRY_OPS_BYTES - n;
            }
        }
    }
    out
}

/// Gives the ops of one entry the parents their round made
/// (`state.md#a-node-made-in-the-same-entry`). `batch` is the round's ops
/// from place `first` on, `under` says for an op's place in the round the
/// place of the `create` of its parent, and `nodes` what the entries
/// written so far made, by place. A parent made in this entry is named by
/// its index there, and one made in an earlier entry by its id.
fn name_parents(
    batch: &mut [SpaceOp],
    first: usize,
    under: &HashMap<usize, usize>,
    nodes: &HashMap<usize, NodeId>,
) {
    for (k, op) in batch.iter_mut().enumerate() {
        let Some(place) = under.get(&(first + k)) else {
            continue;
        };
        *op = match place.checked_sub(first) {
            Some(index) => op.with_parent(index as u32),
            None => op.with_parent(nodes[place]),
        };
    }
}

/// [`finish`], once the entry is known to count: software checks that
/// each entry it wrote for the folder was accepted for state
/// (`profiles.md#mapping-to-a-disk-guidance`). If one was not, nothing it
/// carried is marked as committed: what the person wrote stays on disk,
/// dirty, and is not written again until it changes, and they are told.
/// Says whether the entry was accepted.
fn finish_if_accepted(
    core: &Core,
    space: &SpaceId,
    t: &mut Tree,
    eid: &EntryId,
    effects: &[Effect],
) -> bool {
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    if sp.is_some_and(|sp| sp.validity().is_valid(eid) && sp.state().is_accepted(eid)) {
        finish(t, eid, effects);
        return true;
    }
    let mut undone = 0;
    for eff in effects {
        match eff {
            Effect::Created(ino) | Effect::Clean(ino, _) => {
                if let Some(i) = t.inodes.get(ino) {
                    t.refused.insert(*ino, i.as_written());
                }
            }
            // There is nothing of these to keep: they are undone, and
            // not tried again.
            Effect::Deleted(node) => {
                drop_delete(t, node);
                undone += 1;
            }
            Effect::Settled(node) => {
                t.settle.remove(node);
                undone += 1;
            }
            Effect::Stays => {}
        }
    }
    t.undone += undone;
    tracing::error!(
        "{} changes to your files were not saved: the entry written for them ({}) was not \
         accepted. What you wrote is kept on this device; {undone} of them were deletions or \
         choices between two versions, which are undone.",
        effects.len(),
        hex::encode(&eid[..8])
    );
    false
}

/// Records what an entry `eid` with these effects (one per op, in order)
/// did to the tree.
fn finish(t: &mut Tree, eid: &EntryId, effects: &[Effect]) {
    for (k, eff) in effects.iter().enumerate() {
        let version = VersionId {
            entry: *eid,
            op: k as u32,
        };
        match eff {
            Effect::Created(ino) => {
                let node = files::created_node(eid, k);
                if let Some(i) = t.inodes.get_mut(ino) {
                    i.node = Some(node);
                    i.dirty = Default::default();
                    i.seen = vec![*eid];
                    i.version = Some(version);
                    if i.kind == Kind::File {
                        i.content_committed();
                    }
                }
                t.by_node.insert(node, *ino);
                t.committed_dir(*ino, &node);
            }
            Effect::Clean(ino, f) => {
                if let Some(i) = t.inodes.get_mut(ino) {
                    match f {
                        Flag::Pos => i.dirty.pos = false,
                        Flag::Content => {
                            i.content_committed();
                            i.seen = vec![*eid];
                            i.version = Some(version);
                            if let (Kind::Conflict(was), Some(node)) = (i.kind, i.node) {
                                i.kind = Kind::Conflict(version);
                                t.by_conflict.remove(&(node, was));
                                t.by_conflict.insert((node, version), *ino);
                            }
                        }
                        Flag::Mode => i.dirty.mode = false,
                        Flag::Mtime => i.dirty.mtime = false,
                    }
                }
            }
            Effect::Deleted(node) => drop_delete(t, node),
            Effect::Settled(node) => drop(t.settle.remove(node)),
            Effect::Stays => {}
        }
    }
}

/// Takes one delete of `node` off those that wait: an entry carries it.
fn drop_delete(t: &mut Tree, node: &NodeId) {
    if let Some(at) = t.deleted.iter().position(|d| d.node == *node) {
        t.deleted.remove(at);
    }
}

enum Flag {
    Pos,
    Content,
    Mode,
    Mtime,
}

/// What an op does to the tree once its entry is written.
enum Effect {
    /// The inode has its node.
    Created(u64),
    /// One of the inode's changes is saved.
    Clean(u64, Flag),
    /// A delete of the node waits no longer.
    Deleted(NodeId),
    /// The versions dropped of the node wait no longer.
    Settled(NodeId),
    /// Another version of a file saved stays what it is.
    Stays,
}

/// The least time between two commits that write something.
const BETWEEN: Duration = Duration::from_millis(20);

/// Commits after each quiet period until `stop` is set and the tree's
/// `told` is notified. It sleeps while there is nothing to commit.
pub fn spawn_scheduler(
    d: Arc<Daemon>,
    tree: Arc<Mutex<Tree>>,
    space: SpaceId,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("cardinal-commit".into())
        .spawn(move || {
            let mut failures = 0u32;
            let mut not_before = Instant::now();
            while wait_until_due(&tree, &stop, not_before) {
                let pause = match commit(&d, &tree, &space) {
                    Ok(written) => {
                        failures = 0;
                        // (what is still left waits for something else)
                        match written {
                            0 => QUIET,
                            _ => BETWEEN,
                        }
                    }
                    Err(e) => {
                        failures += 1;
                        tracing::error!("cannot save changes: {e:#}");
                        Duration::from_millis(500 * failures.min(20) as u64)
                    }
                };
                not_before = Instant::now() + pause;
            }
        })
        .expect("spawn committer")
}

/// Sleeps until a commit is due, but not before `not_before`: the changes
/// have been quiet for [`QUIET`], or the first was [`MAX_BURST`] ago. False if
/// `stop` is set, which is looked at under the tree's lock, so that whoever
/// sets it and then notifies under that lock is always heard.
fn wait_until_due(tree: &Mutex<Tree>, stop: &AtomicBool, not_before: Instant) -> bool {
    let mut t = lock(tree);
    let told = t.told.clone();
    while !stop.load(Ordering::Relaxed) {
        let due = match (t.first_change, t.last_change) {
            (Some(first), Some(last)) => Some((last + QUIET).min(first + MAX_BURST)),
            _ => None,
        };
        let now = Instant::now();
        match due.map(|at| at.max(not_before)) {
            Some(at) if at <= now => return true,
            due => t.wait(&told, due.map(|at| at - now)),
        }
    }
    false
}

#[cfg(test)]
mod tests {
    //! Local changes against changes from elsewhere the tree has not
    //! shown yet. A change "from elsewhere" is an entry written to the
    //! space directly, as an entry received from another device is: it
    //! descends from everything, and the tree has not applied it.

    use super::*;

    /// Everything under `from`, copied under `to` (`cp -a from/. to`, but
    /// on every system the tests run on).
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let there = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_tree(&e.path(), &there);
            } else {
                std::fs::copy(e.path(), &there).unwrap();
            }
        }
    }
    use crate::config::Config;
    use crate::keys::Keys;
    use crate::paths::Paths;
    use crate::setup;
    use cardinal_crypto::HybridKeyPair;
    use cardinal_encoding::{Record, Value};
    use cardinal_space::NodeKind;
    use std::path::PathBuf;

    struct Fx {
        _dir: tempfile::TempDir,
        keys: Arc<Keys>,
        core: Core,
        space: SpaceId,
        t: Tree,
    }

    impl Fx {
        fn new() -> Fx {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::at(dir.path());
            let p = setup::prepare(&paths).unwrap();
            setup::install(&paths, p, &Config::default(), "Me").unwrap();
            let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
            let core = Core::load(&paths, keys.clone()).unwrap();
            let space = core.files_id().unwrap();
            std::fs::create_dir_all(paths.staging()).unwrap();
            let t = Tree::new(paths.staging(), paths.local());
            let mut fx = Fx {
                _dir: dir,
                keys,
                core,
                space,
                t,
            };
            fx.refresh();
            fx
        }

        fn sp(&self) -> &Space {
            self.core.spaces[&self.space].space.as_ref().unwrap()
        }

        /// As a removal on another device does, once its log entry
        /// arrives: the identity moves to a new encryption key.
        fn new_identity_key(&mut self) {
            let keys = self.keys.clone();
            let ident = self.core.identity.as_mut().unwrap();
            let new = HybridKeyPair::generate();
            let e = ident
                .log
                .set_encryption_key(&keys.device.signing, &new, &ident.enc)
                .unwrap();
            ident.record_own(&e).unwrap();
            self.core.identity_updated();
        }

        /// What a restart loads from disk.
        fn restart(&mut self) {
            let paths = Paths::at(self._dir.path());
            self.core = Core::load(&paths, self.keys.clone()).unwrap();
        }

        /// What the mount's refresh does when entries arrive.
        fn refresh(&mut self) {
            let h = &self.core.spaces[&self.space];
            let snap = Snapshot::take_as(
                h.space.as_ref().unwrap(),
                h.version,
                &self.core.device_names(),
                self.core.me(),
            );
            self.t.apply(&snap);
        }

        fn commit(&mut self) -> usize {
            write_pending(&mut self.core, &mut self.t, &self.space, Vec::new())
                .unwrap()
                .len()
        }

        /// Writes a file under `parent`, as an application would.
        fn write_in(&mut self, parent: u64, name: &str, bytes: &[u8]) -> u64 {
            let ino = match self.t.child(parent, name) {
                Some(i) => i,
                None => {
                    let i = self.t.alloc(Kind::File);
                    self.t.attach(i, parent, name);
                    i
                }
            };
            let i = self.t.inodes.get_mut(&ino).unwrap();
            i.content = Some(Content::Inline(bytes.to_vec()));
            i.size = bytes.len() as u64;
            i.dirty.content = true;
            i.wrote();
            self.t.touch();
            ino
        }

        fn write(&mut self, name: &str, bytes: &[u8]) -> u64 {
            self.write_in(ROOT_INO, name, bytes)
        }

        fn node(&self, ino: u64) -> NodeId {
            self.t.inodes[&ino].node.expect("committed")
        }

        /// A change from another device, not shown by the tree yet.
        fn remote(&mut self, op: SpaceOp) -> EntryId {
            self.core.write_entry(&self.space, vec![op]).unwrap().0
        }

        /// The content versions of a file, in log order.
        fn versions(&self, node: &NodeId) -> Vec<Vec<u8>> {
            Files::new(self.sp())
                .content(node)
                .into_iter()
                .map(|v| match v.content {
                    Some(Content::Inline(b)) => b,
                    other => panic!("unexpected content {other:?}"),
                })
                .collect()
        }

        /// The names the mount shows in the root.
        fn names(&self) -> Vec<String> {
            self.t.inodes[&ROOT_INO].children.keys().cloned().collect()
        }

        fn shown(&self, name: &str) -> Vec<u8> {
            let ino = self.t.child(ROOT_INO, name).expect(name);
            match &self.t.inodes[&ino].content {
                Some(Content::Inline(b)) => b.clone(),
                other => panic!("unexpected content {other:?}"),
            }
        }
    }

    fn sorted(mut v: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        v.sort();
        v
    }

    /// The reported bug: a remote edit that arrives in the quiet period
    /// before a local commit of the same file was overwritten.
    #[test]
    fn remote_edit_before_local_commit_is_kept_as_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.write("a.txt", b"local");
        fx.commit();
        assert_eq!(
            sorted(fx.versions(&node)),
            vec![b"local".to_vec(), b"remote".to_vec()]
        );
        fx.refresh();
        let names = fx.names();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(names.contains(&"a.txt".to_string()));
        assert!(
            names.iter().any(|n| n.starts_with("a (conflict, ")),
            "{names:?}"
        );
    }

    /// Same race, but the remote edit was applied to the tree (and skipped,
    /// the file having local changes) before the commit.
    #[test]
    fn remote_edit_applied_while_dirty_is_kept_as_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.write("a.txt", b"local");
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.refresh();
        assert_eq!(fx.shown("a.txt"), b"local", "local changes win in the view");
        fx.commit();
        assert_eq!(
            sorted(fx.versions(&node)),
            vec![b"local".to_vec(), b"remote".to_vec()]
        );
    }

    /// The same, for an edit that waits for the content it changes to be
    /// downloaded: what arrives in that time was not seen by it.
    #[test]
    fn remote_edit_during_the_download_before_a_change_is_kept_as_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        let remote = Content::Inline(b"remote".to_vec());
        fx.t.fetch_begins(ino);
        fx.remote(files::set_content(node, &remote));
        fx.refresh();
        assert_eq!(fx.shown("a.txt"), b"v1", "it is about to be changed");
        fx.t.fetch_ends(ino);
        fx.write("a.txt", b"v1 and more");
        fx.commit();
        assert_eq!(
            sorted(fx.versions(&node)),
            vec![b"remote".to_vec(), b"v1 and more".to_vec()]
        );
        // A change that came to nothing, its download having failed, leaves
        // the file as the state has it.
        let ino = fx.write("b.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.t.fetch_begins(ino);
        fx.remote(files::set_content(node, &remote));
        fx.refresh();
        fx.t.fetch_ends(ino);
        assert_eq!(fx.t.applied_version, 0, "the next refresh applies it all");
        fx.refresh();
        assert_eq!(fx.shown("b.txt"), b"remote");
        assert!(!fx.t.has_pending());
    }

    impl Fx {
        /// Writes a file through its staging file, as the folder does.
        fn stage(&mut self, name: &str, bytes: &[u8]) -> u64 {
            let old = self.t.child(ROOT_INO, name);
            let ino = old.unwrap_or_else(|| {
                let i = self.t.alloc(Kind::File);
                self.t.attach(i, ROOT_INO, name);
                i
            });
            let st = match self.t.inodes[&ino].staged.clone() {
                Some(st) => st,
                None => self.t.new_staged().unwrap(),
            };
            st.set_len(0).unwrap();
            st.write_all_at(bytes, 0).unwrap();
            let i = self.t.inodes.get_mut(&ino).unwrap();
            i.staged = Some(st);
            i.size = bytes.len() as u64;
            i.dirty.content = true;
            i.wrote();
            self.t.touch();
            self.t.note_place(ino);
            ino
        }

        /// The process dies, and a start takes up what it left; how many
        /// files that was.
        fn crash(&mut self) -> usize {
            let paths = Paths::at(self._dir.path());
            let t = Tree::new(paths.staging(), paths.local());
            std::mem::forget(std::mem::replace(&mut self.t, t));
            self.restart();
            self.refresh();
            let me = self.keys.key();
            let sp = self.core.spaces[&self.space].space.as_ref().unwrap();
            let own = |e: &EntryId| sp.entry(e).is_some_and(|x| sp.device_of(x) == me);
            let shown = self.t.inodes.values().flat_map(|i| &i.seen);
            let own: HashSet<EntryId> = shown.copied().filter(own).collect();
            let store = FsStore::open(paths.blobs(), cardinal_blob::Fsync::Never).unwrap();
            let same = |c: &Content, at: &std::path::Path| same_content(&store, c, at);
            self.t.take_up(&own, same).unwrap()
        }

        /// Commits with the content of every staging file read as it is.
        fn commit_staged(&mut self) {
            let each = to_encode(&self.t);
            let read = |(ino, gen, st, _): ToEncode| {
                (ino, gen, Content::Inline(std::fs::read(st.path()).unwrap()))
            };
            let encoded = each.into_iter().map(read).collect();
            write_pending(&mut self.core, &mut self.t, &self.space, encoded).unwrap();
        }

        fn staged(&self, name: &str) -> Vec<u8> {
            let ino = self.t.child(ROOT_INO, name).expect(name);
            let st = self.t.inodes[&ino].staged.as_ref().expect("staged");
            std::fs::read(st.path()).unwrap()
        }
    }

    /// Review of 2026-12-21, finding 4: a program writes and flushes, the
    /// commit reads that, and the program writes and flushes again before
    /// the entry is there. The second write was promised too.
    #[test]
    fn a_flush_during_a_commit_survives_a_crash_after_it() {
        // with what was said after the commit, and with a crash before it
        for said in [true, false] {
            let mut fx = Fx::new();
            let ino = fx.stage("mail.db", b"v0");
            fx.commit_staged();
            fx.refresh();
            let node = fx.node(ino);
            fx.stage("mail.db", b"transaction 1");
            fx.t.flushed(ino).unwrap();
            let gen = fx.t.inodes[&ino].write_gen;
            fx.stage("mail.db", b"transaction 2");
            fx.t.flushed(ino).unwrap();
            // the burst has run its length: committed as it was read
            fx.t.inodes.get_mut(&ino).unwrap().first_write = Instant::now().checked_sub(MAX_BURST);
            let read = Content::Inline(b"transaction 1".to_vec());
            match said {
                true => drop(
                    write_pending(&mut fx.core, &mut fx.t, &fx.space, vec![(ino, gen, read)])
                        .unwrap(),
                ),
                false => drop(fx.remote(files::set_content(node, &read))),
            }
            assert_eq!(fx.versions(&node), vec![b"transaction 1".to_vec()]);
            assert_eq!(fx.crash(), 1, "said {said}");
            assert_eq!(fx.staged("mail.db"), b"transaction 2");
            fx.commit_staged();
            // written over what this device wrote before it: no conflict
            assert_eq!(fx.versions(&node), vec![b"transaction 2".to_vec()]);
            assert_eq!(fx.names(), ["mail.db"]);
        }
    }

    /// Finding 3: what an entry that was not accepted carried is on this
    /// device, whatever happens to the service.
    #[test]
    fn what_waits_after_a_refusal_survives_a_crash() {
        let mut fx = Fx::new();
        let ino = fx.stage("kept.txt", b"what the person wrote");
        let w = fx.t.inodes[&ino].as_written();
        fx.t.refused.insert(ino, w);
        fx.commit_staged();
        let tree = Mutex::new(std::mem::replace(
            &mut fx.t,
            Tree::new(PathBuf::new(), PathBuf::new()),
        ));
        keep_waiting(&tree, false);
        fx.t = tree.into_inner().unwrap();
        assert!(fx.t.inodes[&ino].staged.as_ref().unwrap().is_flushed());
        assert!(fx.t.waiting(true).is_empty(), "flushed once");
        assert_eq!(fx.crash(), 1);
        assert_eq!(fx.staged("kept.txt"), b"what the person wrote");
        fx.commit_staged();
        assert_eq!(fx.crash(), 0, "saved: nothing is left");
        assert_eq!(fx.shown("kept.txt"), b"what the person wrote");
    }

    /// The place of a staging file says the name the state has, which may
    /// be one no disk can hold: what is set aside gets one it can.
    #[test]
    fn what_is_set_aside_has_a_name_a_disk_can_hold() {
        let mut fx = Fx::new();
        let text = Content::Inline(b"theirs".to_vec());
        fx.remote(files::create_file(ROOT, "a/b.txt", &text, 0o644, None));
        fx.refresh();
        assert_eq!(fx.names(), ["a-b.txt"]);
        fx.stage("a-b.txt", b"half an edit");
        assert_eq!(fx.crash(), 1);
        fx.commit_staged();
        fx.refresh();
        let mut names = fx.names();
        names.sort();
        assert_eq!(names, ["a-b (recovered).txt", "a-b.txt"]);
        assert_eq!(fx.shown("a-b (recovered).txt"), b"half an edit");
    }

    /// An edit nobody flushed may have been cut short by the crash: it is
    /// kept beside the file and changes nothing. One that is saved, in a
    /// file still open, is nothing to take up.
    #[test]
    fn an_edit_that_was_not_flushed_is_set_aside_after_a_crash() {
        let mut fx = Fx::new();
        for (name, text) in [("a.txt", "a, whole"), ("b.txt", "b"), ("c.txt", "c")] {
            let ino = fx.stage(name, text.as_bytes());
            fx.t.inodes.get_mut(&ino).unwrap().writers = 1;
        }
        fx.commit_staged();
        fx.refresh();
        fx.stage("a.txt", b"a, cut sh");
        fx.stage("b.txt", b"");
        assert_eq!(fx.crash(), 1);
        assert_eq!(fx.t.recovered, 1);
        assert_eq!(fx.names(), ["a (recovered).txt", "a.txt", "b.txt", "c.txt"]);
        assert_eq!(fx.shown("a.txt"), b"a, whole");
        assert_eq!(fx.staged("a (recovered).txt"), b"a, cut sh");
        let staging = Paths::at(fx._dir.path()).staging();
        assert_eq!(std::fs::read_dir(staging).unwrap().count(), 2);
        // it is a file like any other from here on, under that name
        fx.commit_staged();
        fx.refresh();
        assert_eq!(fx.crash(), 0);
        assert_eq!(fx.names(), ["a (recovered).txt", "a.txt", "b.txt", "c.txt"]);
    }

    /// What a folder's listing leaves out would be lost if the folder were
    /// copied to another space and then deleted here.
    #[test]
    fn a_folder_with_something_unreadable_in_it_is_not_whole() {
        let mut fx = Fx::new();
        let mkdir = |fx: &mut Fx, under, name| {
            files::created_node(&fx.remote(files::create_folder(under, name)), 0)
        };
        let whole = |fx: &Fx, node| crate::onefolder::whole(&Files::new(fx.sp()), node).is_ok();
        let trip = mkdir(&mut fx, ROOT, "Trip");
        let days = mkdir(&mut fx, trip, "Days");
        let text = Content::Inline(b"x".to_vec());
        fx.remote(files::create_file(days, "a.txt", &text, 0o644, None));
        assert!(whole(&fx, trip));

        let kind = NodeKind::Uint(99);
        let later = fx.remote(SpaceOp::create(kind, days, "later", Record::new()));
        assert!(!whole(&fx, trip) && !whole(&fx, days));
        fx.remote(SpaceOp::delete(files::created_node(&later, 0)));
        assert!(whole(&fx, trip));
        // a file whose content is of a form this software does not read
        let file = Record::new().with(files::FILE_CONTENT, 7u32);
        let kind = NodeKind::Uint(files::FILE);
        fx.remote(SpaceOp::create(kind, days, "b.txt", file));
        assert!(!whole(&fx, trip));
    }

    /// Two folders moved into each other, one here and one elsewhere: the
    /// tree never holds the loop, which walking up from either would
    /// follow for ever, and nothing in them is lost.
    #[test]
    fn folders_moved_into_each_other_make_no_loop() {
        let mut fx = Fx::new();
        let a = fx.t.alloc(Kind::Dir);
        fx.t.attach(a, ROOT_INO, "a");
        let b = fx.t.alloc(Kind::Dir);
        fx.t.attach(b, ROOT_INO, "b");
        let f = fx.write("f", b"kept");
        fx.t.detach(f);
        fx.t.attach(f, a, "f");
        fx.t.touch();
        fx.commit();
        fx.refresh();
        let (na, nb) = (fx.node(a), fx.node(b));
        fx.remote(SpaceOp::mv(nb, na, "b"));
        // here a goes into b, before the other move was shown
        fx.t.detach(a);
        fx.t.attach(a, b, "a");
        fx.t.inodes.get_mut(&a).unwrap().dirty.pos = true;
        for _ in 0..2 {
            fx.refresh();
            assert_eq!(fx.names(), ["a"]);
            assert_eq!(fx.t.path(b), "a/b");
            assert_eq!(fx.t.path(f), "a/f");
            fx.commit();
        }
        let st = fx.sp().state();
        assert_eq!(st.node(&na).unwrap().parent, ROOT);
        assert_eq!(st.node(&nb).unwrap().parent, na);
    }

    /// The other order: an edit made after the remote one was shown
    /// replaces it, with no conflict.
    #[test]
    fn edit_after_seeing_remote_edit_replaces_it() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.refresh();
        assert_eq!(fx.shown("a.txt"), b"remote");
        fx.write("a.txt", b"local");
        fx.commit();
        assert_eq!(fx.versions(&node), vec![b"local".to_vec()]);
    }

    /// Successive local commits, with or without a refresh between them,
    /// never conflict with each other.
    #[test]
    fn own_edits_do_not_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        let node = fx.node(ino);
        fx.write("a.txt", b"v2");
        fx.commit();
        fx.write("a.txt", b"v3");
        fx.commit();
        fx.refresh();
        fx.write("a.txt", b"v4");
        fx.commit();
        assert_eq!(fx.versions(&node), vec![b"v4".to_vec()]);
        assert_eq!(fx.sp().heads().len(), 1);
    }

    /// Editing the main file of a conflict leaves the other version where it
    /// is, under its name (D383); deleting that one settles it.
    #[test]
    fn editing_the_main_file_leaves_the_copy() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.write("a.txt", b"local");
        fx.commit();
        fx.refresh();
        assert_eq!(fx.versions(&node).len(), 2);
        fx.write("a.txt", b"merged");
        fx.commit();
        fx.refresh();
        let both = vec![b"remote".to_vec(), b"merged".to_vec()];
        assert_eq!(fx.versions(&node), both);
        assert_eq!(fx.shown("a.txt"), b"merged");
        let copy = fx.copies("a.txt").remove(0);
        fx.delete(&copy);
        fx.commit();
        fx.refresh();
        assert_eq!(fx.names(), vec!["a.txt".to_string()]);
    }

    /// A local delete of a file edited elsewhere, unseen: a delete
    /// conflict; the file stays.
    #[test]
    fn delete_of_unseen_remote_edit_is_a_delete_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.t.remove(ino);
        fx.commit();
        let n = fx.sp().state().node(&node).unwrap();
        assert!(!n.deleted && n.delete_conflict, "{n:?}");
        fx.refresh();
        assert_eq!(fx.shown("a.txt"), b"remote");
    }

    /// An entry whose parents are missing waits, unannounced. Hearing of it
    /// again is the cue to look for them again, and when they come, the
    /// notice names the heads, which cover both.
    #[test]
    fn an_entry_waiting_for_parents_is_not_announced() {
        let mut fx = Fx::new();
        let dir = tempfile::tempdir().unwrap();
        copy_tree(fx._dir.path(), dir.path());
        let (_, first) = fx
            .core
            .write_entry(&fx.space, vec![files::create_folder(ROOT, "a")])
            .unwrap();
        let (_, second) = fx
            .core
            .write_entry(&fx.space, vec![files::create_folder(ROOT, "b")])
            .unwrap();
        let paths = Paths::at(dir.path());
        let keys = Arc::new(Keys::load_or_create(&paths.device_key()).unwrap());
        let mut other = Core::load(&paths, keys).unwrap();

        let out = other
            .ingest_space(fx.space, std::slice::from_ref(&second))
            .unwrap();
        assert_eq!((out.new, out.complete), (1, 0));
        assert!(out.missing_parents);

        let out = other
            .ingest_space(fx.space, std::slice::from_ref(&second))
            .unwrap();
        assert_eq!((out.new, out.complete), (0, 0));
        assert!(out.missing_parents, "still looking");
        assert!(other.is_waiting(&fx.space));

        let out = other.ingest_space(fx.space, &[first]).unwrap();
        assert_eq!(out.complete, 2);
        assert_eq!(out.objects.len(), 1, "the notice names the heads");
        assert!(!out.missing_parents);
        assert!(!other.is_waiting(&fx.space));
    }

    /// A file moved away while a commit encodes does not stop the others.
    #[test]
    fn a_file_gone_during_encoding_is_left_for_the_next_commit() {
        let mut fx = Fx::new();
        let gone = fx.t.new_staged().unwrap();
        gone.write_all_at(b"gone", 0).unwrap();
        gone.close();
        std::fs::remove_file(gone.path()).unwrap();
        let kept = fx.t.new_staged().unwrap();
        kept.write_all_at(b"kept", 0).unwrap();
        let secrets = Secrets::of(fx.sp()).unwrap();
        let store = FsStore::open(
            fx._dir.path().join("test-blobs"),
            cardinal_blob::Fsync::Never,
        )
        .unwrap();
        let both = vec![(1, 1, gone, None), (2, 1, kept, None)];
        let out = encode_all(both, &secrets, &store).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 2);
    }

    /// `blobs.md#encryption`: after a rotation, an edit of a large file
    /// keeps the references of the chunks it did not change, so only what
    /// changed is stored and sent, and so does the next edit, made in the
    /// new epoch.
    #[test]
    fn an_edit_after_a_rotation_stores_only_what_changed() {
        let mut fx = Fx::new();
        let store = FsStore::open(
            fx._dir.path().join("test-blobs"),
            cardinal_blob::Fsync::Never,
        )
        .unwrap();
        let mut data: Vec<u8> = (0..8u64 << 20)
            .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 29) as u8)
            .collect();
        let f = fx.write("big.bin", b"");
        // the commit's encoding, as `commit` does it, and the entry
        let commits = |fx: &mut Fx, data: &[u8]| -> u64 {
            let st = fx.t.new_staged().unwrap();
            st.write_all_at(data, 0).unwrap();
            let i = fx.t.inodes.get_mut(&f).unwrap();
            i.staged = Some(st);
            i.size = data.len() as u64;
            i.dirty.content = true;
            i.wrote();
            let before = store.usage().bytes;
            let secrets = Secrets::of(fx.sp()).unwrap();
            let encoded = encode_all(to_encode(&fx.t), &secrets, &store).unwrap();
            assert_eq!(encoded.len(), 1);
            let n = write_pending(&mut fx.core, &mut fx.t, &fx.space, encoded).unwrap();
            assert_eq!(n.len(), 1);
            fx.t.inodes.get_mut(&f).unwrap().staged = None;
            store.usage().bytes - before
        };
        let first = commits(&mut fx, &data);
        let epoch = fx.sp().current_epoch();
        fx.new_identity_key();
        assert!(fx.core.rotate_if_due(&fx.space).unwrap().is_some());
        assert_ne!(fx.sp().current_epoch(), epoch);
        data[3 << 20] ^= 0xff;
        let after_rotation = commits(&mut fx, &data);
        data[5 << 20] ^= 0xff;
        let next = commits(&mut fx, &data);
        eprintln!("stored: first {first}, after a rotation {after_rotation}, next {next}");
        assert!(first >= 8 << 20);
        // a chunk or two, and the index
        assert!(after_rotation < 1 << 20, "{after_rotation}");
        assert!(next < 1 << 20, "{next}");
        // and it reads back as written
        let Some(Content::Blob(r)) = fx.t.inodes[&f].content.clone() else {
            panic!("a blob");
        };
        let r = was_blob(&Some(Content::Blob(r))).unwrap();
        let back = cardinal_blob::BlobReader::new(&store, &NoFetch, r)
            .read_range(0, data.len())
            .unwrap();
        assert!(back == data);
    }

    /// The same with the edit applied to the tree before the delete: the
    /// delete was made knowing it, and stands.
    #[test]
    fn delete_after_seeing_remote_edit_deletes() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.refresh();
        let ino = fx.t.child(ROOT_INO, "a.txt").unwrap();
        fx.t.remove(ino);
        fx.commit();
        assert!(fx.sp().state().node(&node).unwrap().deleted);
        fx.refresh();
        assert!(fx.names().is_empty());
    }

    /// A local edit and then delete of a file whose remote edit was
    /// skipped (the file had local changes): the delete has not seen it.
    #[test]
    fn delete_of_dirty_file_with_skipped_remote_edit_is_a_delete_conflict() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.write("a.txt", b"local");
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.refresh();
        fx.t.remove(ino);
        fx.commit();
        let n = fx.sp().state().node(&node).unwrap();
        assert!(!n.deleted && n.delete_conflict, "{n:?}");
    }

    /// A file moved into a folder deleted elsewhere, unseen: the folder is
    /// created again with the file in it, and nothing stays pending.
    #[test]
    fn move_into_a_folder_deleted_elsewhere_is_kept() {
        let mut fx = Fx::new();
        let dir = fx.t.alloc(Kind::Dir);
        fx.t.attach(dir, ROOT_INO, "d");
        fx.t.touch();
        let file = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let dnode = fx.node(dir);
        let node = fx.node(file);
        fx.t.detach(file);
        fx.t.attach(file, dir, "a.txt");
        fx.t.inodes.get_mut(&file).unwrap().dirty.pos = true;
        fx.t.touch();
        fx.remote(SpaceOp::delete(dnode));
        fx.refresh();
        // ...and it stays through whatever arrives before the commit
        fx.remote(files::create_folder(ROOT, "other"));
        fx.refresh();
        fx.commit();
        fx.refresh();
        assert!(!fx.t.has_pending());
        let again = fx.t.child(ROOT_INO, "d").expect("the folder is back");
        assert_ne!(fx.node(again), dnode, "created again");
        assert_eq!(fx.t.child(again, "a.txt"), Some(file));
        let st = fx.sp().state();
        assert_eq!(st.node(&node).unwrap().parent, fx.node(again));
    }

    /// A folder shown as `d (2)`, deleted elsewhere while it holds a change
    /// here, is created again as `d`: the number belongs to the view.
    #[test]
    fn a_kept_folder_is_created_again_under_its_own_name() {
        let mut fx = Fx::new();
        let first = fx.remote(files::create_folder(ROOT, "d"));
        let second = fx.remote(files::create_folder(ROOT, "d"));
        let (first, second) = (
            files::created_node(&first, 0),
            files::created_node(&second, 0),
        );
        fx.refresh();
        assert_eq!(fx.names(), vec!["d".to_string(), "d (2)".to_string()]);
        let shown = fx.t.child(ROOT_INO, "d (2)").unwrap();
        assert_eq!(fx.node(shown), second);
        fx.write_in(shown, "a.txt", b"local");
        fx.remote(SpaceOp::delete(second));
        fx.refresh();
        fx.commit();
        fx.refresh();
        let again = fx.t.child(ROOT_INO, "d (2)").expect("shown as before");
        let node = fx.node(again);
        assert_ne!(node, second);
        assert_eq!(fx.sp().state().node(&node).unwrap().name, "d");
        // no number once the other one is gone
        fx.remote(SpaceOp::delete(first));
        fx.refresh();
        assert_eq!(fx.names(), vec!["d".to_string()]);
    }

    /// A local edit of a file deleted elsewhere, unseen: the edit is kept.
    #[test]
    fn edit_of_unseen_remote_delete_is_kept() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(SpaceOp::delete(node));
        fx.write("a.txt", b"local");
        fx.commit();
        fx.refresh();
        assert_eq!(fx.names(), vec!["a.txt".to_string()]);
        assert_eq!(fx.shown("a.txt"), b"local");
        let ino = fx.t.child(ROOT_INO, "a.txt").unwrap();
        let now = fx.node(ino);
        assert_eq!(fx.versions(&now), vec![b"local".to_vec()]);
    }

    /// A folder deleted here while a file was added to it elsewhere,
    /// unseen: the folder and the new file stay.
    #[test]
    fn folder_delete_yields_to_unseen_remote_create_inside() {
        let mut fx = Fx::new();
        let d = fx.t.alloc(Kind::Dir);
        fx.t.attach(d, ROOT_INO, "d");
        fx.t.touch();
        fx.commit();
        fx.refresh();
        let dnode = fx.node(d);
        let e = fx.remote(files::create_file(
            dnode,
            "x.txt",
            &Content::Inline(b"x".to_vec()),
            0o644,
            None,
        ));
        fx.t.remove(d);
        fx.commit();
        let st = fx.sp().state();
        assert!(!st.node(&dnode).unwrap().deleted);
        assert!(!st.node(&files::created_node(&e, 0)).unwrap().deleted);
    }

    /// A burst of new folders and files commits, with every file under
    /// its folder.
    #[test]
    fn a_file_written_continuously_is_committed_once_its_burst_has_run() {
        let mut fx = Fx::new();
        let f = fx.write("db", b"one");
        assert_eq!(fx.commit(), 1);
        let node = fx.node(f);
        // still open and written just now: it waits, while the burst is young
        fx.write("db", b"two");
        let i = fx.t.inodes.get_mut(&f).unwrap();
        i.writers = 1;
        i.last_write = Some(Instant::now());
        assert_eq!(fx.commit(), 0, "held back for its first {MAX_BURST:?}");
        assert!(fx.t.inodes[&f].dirty.content);
        // written for longer than that: committed as it stands
        let i = fx.t.inodes.get_mut(&f).unwrap();
        i.first_write = Some(Instant::now() - MAX_BURST - Duration::from_millis(100));
        i.last_write = Some(Instant::now());
        assert_eq!(fx.commit(), 1);
        assert_eq!(fx.versions(&node), vec![b"two".to_vec()]);
        assert!(!fx.t.inodes[&f].dirty.content);
    }

    #[test]
    fn a_snapshot_read_while_written_is_committed_once_and_keeps_the_size() {
        let mut fx = Fx::new();
        let f = fx.write("log", b"start");
        assert_eq!(fx.commit(), 1);
        let node = fx.node(f);
        // staged, written for longer than a burst, read at one point and
        // written again after, then closed before the commit is written
        let st = fx.t.new_staged().unwrap();
        st.write_all_at(b"0123456789abcdefghij", 0).unwrap();
        let i = fx.t.inodes.get_mut(&f).unwrap();
        i.staged = Some(st);
        i.dirty.content = true;
        i.wrote();
        let read_at = i.write_gen;
        i.wrote();
        i.size = 20;
        i.first_write = Some(Instant::now() - MAX_BURST - Duration::from_millis(100));
        let snapshot = Content::Inline(b"0123456789a".to_vec());
        let n = write_pending(
            &mut fx.core,
            &mut fx.t,
            &fx.space,
            vec![(f, read_at, snapshot)],
        )
        .unwrap()
        .len();
        assert_eq!(n, 1, "one entry for one snapshot");
        assert_eq!(fx.versions(&node), vec![b"0123456789a".to_vec()]);
        let i = &fx.t.inodes[&f];
        assert_eq!(i.size, 20, "the size is the file's, not the snapshot's");
        assert!(
            i.dirty.content,
            "what came after the read is still to commit"
        );
    }

    #[test]
    fn content_written_after_it_was_read_stays_dirty() {
        let mut i = Tree::new("/nonexistent".into(), "/nonexistent".into())
            .inodes
            .remove(&ROOT_INO)
            .unwrap();
        i.dirty.content = true;
        i.wrote();
        i.content_gen = i.write_gen;
        i.wrote();
        i.content_committed();
        assert!(
            i.dirty.content,
            "the second write is not in what was committed"
        );
        assert!(i.first_write.is_some(), "and starts a burst of its own");
        i.content_gen = i.write_gen;
        i.content_committed();
        assert!(!i.dirty.content && i.first_write.is_none());
    }

    #[test]
    fn burst_of_nested_creates() {
        let mut fx = Fx::new();
        for k in 0..20 {
            let d = fx.t.alloc(Kind::Dir);
            fx.t.attach(d, ROOT_INO, &format!("d{k}"));
            let e = fx.t.alloc(Kind::Dir);
            fx.t.attach(e, d, "e");
            for j in 0..10 {
                fx.write_in(e, &format!("f{j}"), format!("{k}/{j}").as_bytes());
            }
        }
        // New folders and what is in them are one entry.
        assert_eq!(fx.commit(), 1);
        assert!(!fx.t.has_pending());
        let list = Files::new(fx.sp()).list_path("d7/e").unwrap();
        assert_eq!(list.len(), 10);
        let last = *fx.sp().dag().log_order().last().unwrap();
        assert!(fx.sp().state().is_accepted(&last));
        let entry = fx.sp().entry(&last).unwrap();
        assert_eq!(entry.ops().len(), 20 * 12);
        // Each names its parent by the place of the op that made it, and
        // is kept as it was written; the state holds ids alone.
        let by_index = |op: &SpaceOp| op.record().get(2).and_then(|v| v.as_uint()).is_some();
        assert_eq!(
            entry.ops().iter().filter(|op| by_index(op)).count(),
            20 * 11
        );
        let d7 = fx.t.child(ROOT_INO, "d7").unwrap();
        let e = fx.t.child(d7, "e").unwrap();
        let f3 = fx.t.child(e, "f3").unwrap();
        let st = fx.sp().state();
        assert_eq!(st.node(&fx.node(f3)).unwrap().parent, fx.node(e));
        assert_eq!(st.node(&fx.node(e)).unwrap().parent, fx.node(d7));
        assert_eq!(st.node(&fx.node(d7)).unwrap().parent, ROOT);
        // Nothing is left to say: a second commit writes nothing.
        assert_eq!(fx.commit(), 0);
    }

    /// A burst too large for one entry is cut, and what comes after a cut
    /// names by id what an earlier entry made, and by index what its own
    /// entry makes.
    #[test]
    fn a_burst_cut_into_entries_names_each_parent_where_it_was_made() {
        let mut fx = Fx::new();
        let top = fx.t.alloc(Kind::Dir);
        fx.t.attach(top, ROOT_INO, "top");
        // Enough inline content that the files do not fit one entry.
        let body = vec![7u8; 900];
        let count = 2 * crate::core::MAX_ENTRY_OPS_BYTES / body.len();
        for j in 0..count {
            fx.write_in(top, &format!("f{j}"), &body);
        }
        let inner = fx.t.alloc(Kind::Dir);
        fx.t.attach(inner, top, "inner");
        let last = fx.write_in(inner, "last", b"x");
        let written = fx.commit();
        assert!(written >= 2, "{written}");
        assert!(!fx.t.has_pending());
        let ids: Vec<EntryId> = fx.sp().dag().log_order().to_vec();
        let ids = &ids[ids.len() - written..];
        assert!(ids.iter().all(|id| fx.sp().state().is_accepted(id)));
        let f = Files::new(fx.sp());
        assert_eq!(f.list_path("top").unwrap().len(), count + 1);
        assert_eq!(f.list_path("top/inner").unwrap().len(), 1);
        let st = fx.sp().state();
        assert_eq!(st.node(&fx.node(last)).unwrap().parent, fx.node(inner));
        assert_eq!(st.node(&fx.node(inner)).unwrap().parent, fx.node(top));
        // In the first entry the files name the folder by its place; in
        // the last they name it by the id the first gave it, and `last`
        // names `inner` by its place there.
        let parents = |id: &EntryId| -> Vec<Value> {
            let ops = fx.sp().entry(id).unwrap().ops().to_vec();
            let all = ops.iter().filter_map(|op| op.record().get(2).cloned());
            all.collect()
        };
        let first = parents(&ids[0]);
        assert_eq!(first[0], Value::from(ROOT));
        assert!(first[1..].iter().all(|p| *p == Value::from(0u32)));
        let end = parents(ids.last().unwrap());
        let n = end.len();
        assert!(end[..n - 2].iter().all(|p| *p == Value::from(fx.node(top))));
        assert_eq!(end[n - 1], Value::from((n - 2) as u32));
    }

    /// A new folder and what is moved into it are one entry: the move
    /// names the folder by the place of its `create`, which comes first
    /// whichever of the two is the older here.
    #[test]
    fn a_move_into_a_folder_made_in_the_same_burst_is_one_entry() {
        let mut fx = Fx::new();
        let file = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let dir = fx.t.alloc(Kind::Dir);
        fx.t.attach(dir, ROOT_INO, "d");
        fx.t.detach(file);
        fx.t.attach(file, dir, "a.txt");
        fx.t.inodes.get_mut(&file).unwrap().dirty.pos = true;
        fx.t.touch();
        assert_eq!(fx.commit(), 1);
        let last = *fx.sp().dag().log_order().last().unwrap();
        let ops = fx.sp().entry(&last).unwrap().ops().to_vec();
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[1].record().get(2), Some(&Value::from(0u32)));
        let st = fx.sp().state();
        assert!(st.is_accepted(&last));
        assert_eq!(st.node(&fx.node(file)).unwrap().parent, fx.node(dir));
        fx.refresh();
        assert_eq!(fx.t.child(dir, "a.txt"), Some(file));
        assert!(!fx.t.has_pending());
        assert_eq!(fx.commit(), 0);
    }

    /// Nothing tells this device a removal happened, and it may restart
    /// first: the rule follows from the identity log, which every device
    /// has (`spaces.md#when-to-rotate`).
    #[test]
    fn the_next_write_after_the_identity_key_changed_starts_a_new_epoch() {
        let mut fx = Fx::new();
        let before = fx.sp().current_epoch().unwrap();
        fx.new_identity_key();
        fx.restart();
        assert_eq!(fx.sp().current_epoch(), Some(before));

        fx.write_in(ROOT_INO, "a", b"a");
        assert_eq!(fx.commit(), 1);
        let after = fx.sp().current_epoch().unwrap();
        assert_ne!(after, before);

        // Once is enough.
        fx.write_in(ROOT_INO, "b", b"b");
        fx.commit();
        assert_eq!(fx.sp().current_epoch(), Some(after));
        assert!(fx.core.rotate_if_due(&fx.space).unwrap().is_none());
    }

    /// D1. A rotation that comes due and is started in the entry a burst
    /// goes in takes no place in front of the burst's ops: each index was
    /// numbered, and each node's id worked out, from the burst's own first
    /// op (`state.md#a-node-made-in-the-same-entry`).
    #[test]
    fn a_rotation_started_with_a_burst_leaves_its_ops_where_they_were_numbered() {
        let mut fx = Fx::new();
        let before = fx.sp().current_epoch().unwrap();
        fx.new_identity_key();
        let dir = fx.t.alloc(Kind::Dir);
        fx.t.attach(dir, ROOT_INO, "Trip");
        let file = fx.write_in(dir, "plan.txt", b"hi");
        // `write_pending` is what a commit runs once it has encoded: by
        // then a rotation may have come due that was not when it began.
        assert_eq!(fx.commit(), 1);
        assert_ne!(fx.sp().current_epoch(), Some(before));
        let last = *fx.sp().dag().log_order().last().unwrap();
        let entry = fx.sp().entry(&last).unwrap();
        assert!(entry.starts_epoch());
        assert!(
            fx.sp().state().is_accepted(&last),
            "the burst is not in the state"
        );
        let st = fx.sp().state();
        let (d, f) = (fx.node(dir), fx.node(file));
        assert_eq!(st.node(&d).map(|n| n.parent), Some(ROOT));
        assert_eq!(st.node(&f).map(|n| n.parent), Some(d));
        let list = Files::new(fx.sp()).list_path("Trip").unwrap();
        assert_eq!(list.len(), 1);
        fx.refresh();
        assert_eq!(fx.t.child(dir, "plan.txt"), Some(file));
        assert!(!fx.t.has_pending());
    }

    /// D1, on two devices. The entry a burst goes in also starts an epoch:
    /// its ops come first and `rotate` after them, and it is sealed under
    /// the epoch it starts. Someone else's device opens it with the key
    /// the entry itself wraps for them, and comes to the same nodes: the
    /// folder and the file in it, with the ids the writer worked out.
    #[test]
    fn a_rotation_started_with_a_burst_is_read_the_same_on_another_device() {
        let (mut me, mut them, _hers) = shared_with_a_file_of_theirs();
        let rel = me.space;
        let sealed = |fx: &Fx| -> Vec<Vec<u8>> {
            let sp = fx.core.spaces[&rel].space.as_ref().unwrap();
            sp.sealed_entries().map(|(_, s)| s.encode()).collect()
        };
        let before = me.sp().current_epoch().unwrap();
        me.new_identity_key();
        let dir = me.mkdir(ROOT_INO, "Trip");
        let file = me.write_in(dir, "plan.txt", b"hi");
        assert_eq!(me.commit(), 1);
        let last = *me.sp().dag().log_order().last().unwrap();
        let entry = me.sp().entry(&last).unwrap();
        assert!(entry.starts_epoch() && me.sp().state().is_accepted(&last));
        assert_ne!(me.sp().current_epoch(), Some(before));
        // The ops, then `rotate`: nothing in front of what was numbered.
        let ops = entry.ops();
        assert!(matches!(
            ops[0].body(),
            cardinal_space::SpaceOpBody::Create { .. }
        ));
        let rotate = |op: &SpaceOp| matches!(op.body(), cardinal_space::SpaceOpBody::Rotate { .. });
        assert!(rotate(ops.last().unwrap()));
        let (d, f) = (me.node(dir), me.node(file));

        // The other person's device: their log of me, then the space.
        let mine = me.core.identity.as_ref().unwrap();
        let (my_id, my_log) = (mine.id(), mine.all_entries());
        them.core.ingest_other(my_id, &my_log).unwrap();
        them.core.ingest_space(rel, &sealed(&me)).unwrap();
        them.space = rel;
        let theirs = them.sp();
        assert_eq!(theirs.current_epoch(), me.sp().current_epoch());
        assert!(theirs.state().is_accepted(&last), "they do not accept it");
        let st = theirs.state();
        assert_eq!(
            st.node(&d).map(|n| (n.parent, n.name.as_str())),
            Some((ROOT, "Trip"))
        );
        assert_eq!(st.node(&f).map(|n| n.parent), Some(d));
        assert_eq!(st.canonical(), me.sp().state().canonical());
        let list = Files::new(theirs).list_path("Trip").unwrap();
        assert_eq!(list.len(), 1);
        // And they write under the epoch it started.
        let (reply, _) = them
            .core
            .write_entry(&rel, vec![files::create_folder(d, "theirs")])
            .unwrap();
        assert!(theirs_accepts(&them, &rel, &reply));
    }

    /// ASK 7 (designer, 2026-11-22), in a shared folder. The other person
    /// edits a file while this person has it open with changes of their
    /// own, and then their identity key changes, so their next entry starts
    /// a new epoch. The local edit builds on everything held, theirs
    /// included, and is written under the epoch that is current; its `set`
    /// is written beside, so the two versions stand in conflict and
    /// neither replaces the other. A delete of something they changed,
    /// unseen here, goes beside too: it deletes nothing and flags a delete
    /// conflict.
    #[test]
    fn a_change_of_what_came_unshown_to_a_shared_folder_is_written_beside() {
        let (mut me, mut them, _hers) = shared_with_a_file_of_theirs();
        let rel = me.space;
        let sealed = |fx: &Fx| -> Vec<Vec<u8>> {
            let sp = fx.core.spaces[&rel].space.as_ref().unwrap();
            sp.sealed_entries().map(|(_, s)| s.encode()).collect()
        };
        let ours = me.write("ours.txt", b"v1");
        let gone = me.write("gone.txt", b"g1");
        assert_eq!(me.commit(), 1);
        let (node, gone_node) = (me.node(ours), me.node(gone));
        them.core.ingest_space(rel, &sealed(&me)).unwrap();
        // changed here, its mode too, not committed yet
        me.write("ours.txt", b"mine");
        let i = me.t.inodes.get_mut(&ours).unwrap();
        i.perm = 0o640;
        i.dirty.mode = true;
        me.write("gone.txt", b"g-local");
        // theirs, under a new epoch
        them.space = rel;
        them.new_identity_key();
        let (theirs, _) = them
            .core
            .write_entry(
                &rel,
                vec![
                    files::set_content(node, &Content::Inline(b"theirs".to_vec())),
                    files::set_mode(node, 0o600),
                    files::set_content(gone_node, &Content::Inline(b"g2".to_vec())),
                ],
            )
            .unwrap();
        assert!(them.sp().entry(&theirs).unwrap().starts_epoch());
        let log = them.core.identity.as_ref().unwrap().all_entries();
        let who = them.core.identity.as_ref().unwrap().id();
        me.core.ingest_other(who, &log).unwrap();
        me.core.ingest_space(rel, &sealed(&them)).unwrap();
        me.refresh();
        assert_eq!(
            me.shown("ours.txt"),
            b"mine",
            "local changes win in the view"
        );
        // and this person deletes the other file, which kept its own
        // changes in the view, not having seen its edit
        me.t.remove(gone);
        assert_eq!(me.commit(), 1);
        let last = *me.sp().dag().log_order().last().unwrap();
        let sp = me.sp();
        assert!(
            sp.dag().is_ancestor(&theirs, &last),
            "it builds on everything held"
        );
        let entry = sp.entry(&last).unwrap();
        assert_eq!(
            entry.epoch(),
            sp.current_epoch().unwrap(),
            "the current epoch"
        );
        let written: Vec<&SpaceOpBody> = entry.ops().iter().map(|o| o.body()).collect();
        assert!(written.iter().any(|o| matches!(o,
            SpaceOpBody::Set { node: n, key: files::FILE_CONTENT, beside: true, .. } if *n == node)));
        assert!(written.iter().any(|o| matches!(o,
            SpaceOpBody::Delete { node: n, beside: true } if *n == gone_node)));
        assert_eq!(
            sorted(me.versions(&node)),
            vec![b"mine".to_vec(), b"theirs".to_vec()]
        );
        let n = sp.state().node(&gone_node).unwrap();
        assert!(!n.deleted && n.delete_conflict, "{n:?}");
        // the mode they set and the one here stand beside each other too
        let modes = sp
            .state()
            .node(&node)
            .unwrap()
            .values(files::FILE_MODE)
            .len();
        assert_eq!(modes, 2);
        // the same on their device
        them.core.ingest_space(rel, &sealed(&me)).unwrap();
        assert_eq!(them.sp().state().canonical(), me.sp().state().canonical());
    }

    fn theirs_accepts(fx: &Fx, space: &SpaceId, entry: &EntryId) -> bool {
        let sp = fx.core.spaces[space].space.as_ref().unwrap();
        sp.state().is_accepted(entry) && !sp.entry(entry).unwrap().starts_epoch()
    }

    /// Two people and the folder they share: `me` sees it through a tree,
    /// and `them` has put in it a file that is theirs alone to change
    /// (`profiles.md#shared-rules-normative`), which the folder shows like
    /// any other file. Returns the two and that file's inode.
    fn shared_with_a_file_of_theirs() -> (Fx, Fx, u64) {
        let (mut me, mut them) = (Fx::new(), Fx::new());
        let id = |fx: &Fx| fx.core.identity.as_ref().unwrap().id();
        let log = |fx: &Fx| fx.core.identity.as_ref().unwrap().all_entries();
        let (mine, theirs) = (id(&me), id(&them));
        me.core.ingest_other(theirs, &log(&them)).unwrap();
        them.core.ingest_other(mine, &log(&me)).unwrap();
        let (rel, genesis) = them.core.create_relationship(&mine).unwrap();
        me.core.accept_relationship(&genesis, &theirs).unwrap();
        let kinds = files::Kinds::of(them.core.spaces[&rel].profile().unwrap());
        let plain = kinds.create_file(
            ROOT,
            "hers.txt",
            &Content::Inline(b"hers".to_vec()),
            0o644,
            None,
        );
        let fields = plain.record().get(4).and_then(|v| v.as_record()).unwrap();
        let owned = fields
            .clone()
            .with(cardinal_space::state::AUTHOR_OWNED_FIELD, 1u64);
        let op = SpaceOp::from_record(plain.record().clone().with(4, owned));
        let (entry, sealed) = them.core.write_entry(&rel, vec![op]).unwrap();
        assert!(them.core.spaces[&rel]
            .space
            .as_ref()
            .unwrap()
            .state()
            .is_accepted(&entry));
        me.core.ingest_space(rel, &[sealed]).unwrap();
        me.space = rel;
        let paths = Paths::at(me._dir.path());
        me.t = Tree::new(paths.staging(), paths.local());
        me.refresh();
        let hers =
            me.t.child(ROOT_INO, "hers.txt")
                .expect("the folder shows it");
        (me, them, hers)
    }

    /// D3 (`profiles.md#mapping-to-a-disk-guidance`). A node its person
    /// may not change is never put in an entry: one op that is not allowed
    /// takes the whole burst with it, and everything else the person did
    /// in those two seconds is gone.
    #[test]
    fn a_change_that_is_not_allowed_does_not_take_the_burst_with_it() {
        let (mut me, _them, hers) = shared_with_a_file_of_theirs();
        // An edit of their file, as a view that did not refuse it would
        // leave it, and a new file beside it.
        let i = me.t.inodes.get_mut(&hers).unwrap();
        i.content = Some(Content::Inline(b"mine now".to_vec()));
        i.dirty.content = true;
        i.wrote();
        me.t.touch();
        let new = me.write("new.txt", b"new");
        me.commit();
        me.refresh();
        assert_eq!(
            me.t.child(ROOT_INO, "new.txt"),
            Some(new),
            "the new file is gone"
        );
        let node = me.node(new);
        assert!(me.sp().state().node(&node).is_some_and(|n| !n.deleted));
        assert_eq!(me.shown("new.txt"), b"new");
        // Their file is as they left it, in the state and in the view.
        assert_eq!(me.versions(&me.node(hers)), [b"hers".to_vec()]);
    }

    /// D3. What only someone else may change is marked so in the view of
    /// everyone but them, which shows it read-only and refuses a change
    /// where it is made (`fs/ops.rs`).
    #[test]
    fn what_is_someone_elses_to_change_is_marked_in_the_view() {
        let (me, mut them, hers) = shared_with_a_file_of_theirs();
        assert!(me.t.inodes[&hers].locked);
        assert!(me.t.inodes.values().filter(|i| i.locked).count() == 1);
        them.space = me.space;
        let paths = Paths::at(them._dir.path());
        them.t = Tree::new(paths.staging(), paths.local());
        them.refresh();
        let own = them.t.child(ROOT_INO, "hers.txt").unwrap();
        assert!(!them.t.inodes[&own].locked);
    }

    /// D3. Software checks that each entry it wrote for the folder was
    /// accepted for state. If one was not, it keeps what the person wrote,
    /// on disk and marked as not yet committed, and tells them; and it
    /// does not write the same again each time it looks.
    #[test]
    fn what_an_entry_that_was_not_accepted_carried_is_kept_and_not_written_again() {
        let (mut me, _them, hers) = shared_with_a_file_of_theirs();
        // A view that failed to refuse: nothing else here can make this
        // device write an entry that is not accepted.
        let i = me.t.inodes.get_mut(&hers).unwrap();
        i.locked = false;
        i.content = Some(Content::Inline(b"mine now".to_vec()));
        i.dirty.content = true;
        i.wrote();
        me.t.touch();
        let new = me.write("new.txt", b"new");
        let before = me.sp().dag().len();
        assert_eq!(me.commit(), 1);
        let last = *me.sp().dag().log_order().last().unwrap();
        assert!(!me.sp().state().is_accepted(&last));
        // Nothing it carried is taken for committed.
        let i = &me.t.inodes[&new];
        assert!(i.node.is_none() && i.dirty.content);
        assert_eq!(i.content, Some(Content::Inline(b"new".to_vec())));
        assert!(me.t.inodes[&hers].dirty.content);
        assert!(me.t.has_pending() && !me.t.has_committable());
        assert_eq!(me.t.refused_count(), 2);
        assert!(
            me.t.first_change.is_none(),
            "nothing to commit: no commit is due"
        );
        // It is not written again while nothing changes.
        assert_eq!(me.commit(), 0);
        assert_eq!(me.sp().dag().len(), before + 1);
        // What changes is tried again, by itself, and what was allowed is
        // saved.
        me.write("new.txt", b"newer");
        assert!(me.t.has_committable());
        assert_eq!(me.commit(), 1);
        let last = *me.sp().dag().log_order().last().unwrap();
        assert!(me.sp().state().is_accepted(&last));
        assert_eq!(me.t.refused_count(), 1);
        me.refresh();
        assert_eq!(me.shown("new.txt"), b"newer");
        assert_eq!(me.versions(&me.node(hers)), [b"hers".to_vec()]);
    }

    /// What `shared_with_a_file_of_theirs` gives, with an edit of their
    /// file pending as a view that failed to refuse it would leave it:
    /// whatever entry carries it is not accepted.
    fn with_an_edit_that_is_not_allowed() -> (Fx, Fx, u64) {
        let (mut me, them, hers) = shared_with_a_file_of_theirs();
        let i = me.t.inodes.get_mut(&hers).unwrap();
        i.locked = false;
        i.content = Some(Content::Inline(b"mine now".to_vec()));
        i.dirty.content = true;
        i.wrote();
        me.t.touch();
        (me, them, hers)
    }

    impl Fx {
        fn mkdir(&mut self, parent: u64, name: &str) -> u64 {
            let dir = self.t.alloc(Kind::Dir);
            self.t.attach(dir, parent, name);
            self.t.touch();
            dir
        }

        fn last_accepted(&self) -> bool {
            let last = *self.sp().dag().log_order().last().unwrap();
            self.sp().state().is_accepted(&last)
        }
    }

    /// S4. A new folder went in an entry that was not accepted, and is
    /// held back. A file put in it afterwards, as by a copy still running,
    /// has no node and no parent to be made under: it waits with the
    /// folder, is counted as not saved, calls for no commit, and is not
    /// encoded again, and nor is what was held back already. Once the
    /// folder changes, it is all tried again.
    #[test]
    fn what_is_put_in_a_folder_that_was_not_accepted_waits_with_it() {
        let (mut me, _them, _hers) = with_an_edit_that_is_not_allowed();
        let dir = me.mkdir(ROOT_INO, "D");
        let first = me.write_in(dir, "a.txt", b"a");
        assert_eq!(me.commit(), 1);
        assert!(!me.last_accepted());
        assert_eq!(me.t.refused_count(), 3);
        let late = me.write_in(dir, "late.txt", b"late");
        let inner = me.mkdir(dir, "inner");
        let deep = me.write_in(inner, "deep.txt", b"deep");
        assert_eq!(me.commit(), 0);
        assert_eq!(me.t.refused_count(), 6, "what waits is not counted");
        assert!(!me.t.has_committable(), "a commit is due for good");
        assert!(me.t.first_change.is_none());
        for ino in [first, late, deep] {
            assert!(!wants_encoding(&me.t, &me.t.inodes[&ino]), "encoded again");
        }
        assert_eq!(me.commit(), 0);
        // The folder is renamed: it and what is in it are tried again,
        // without what was not allowed, and saved.
        me.t.inodes.get_mut(&dir).unwrap().name = "E".into();
        me.t.touch();
        assert!(me.t.has_committable());
        assert!(wants_encoding(&me.t, &me.t.inodes[&late]));
        assert!(me.commit() >= 1);
        assert!(me.last_accepted());
        assert_eq!(me.t.refused_count(), 1);
        let st = me.sp().state();
        for ino in [first, late, deep] {
            assert!(st.node(&me.node(ino)).is_some_and(|n| !n.deleted));
        }
        assert!(!me.t.has_committable() && me.t.first_change.is_none());
    }

    /// S5. A burst too long for one entry, whose first entry is not
    /// accepted. The delete the person made went in a later entry that
    /// was then not written: it was dropped, uncounted, and the file was
    /// back at the next refresh. A delete goes only when an entry that
    /// carries it is written.
    #[test]
    fn a_delete_behind_an_entry_that_was_not_accepted_is_still_written() {
        let (mut me, _them, hers) = with_an_edit_that_is_not_allowed();
        // Files enough for two entries, saved on their own.
        let old = me.write("old.txt", b"old");
        let body = vec![7u8; 900];
        let count = 2 * crate::core::MAX_ENTRY_OPS_BYTES / body.len();
        for j in 0..count {
            me.write(&format!("f{j}"), &body);
        }
        me.t.inodes.get_mut(&hers).unwrap().locked = true;
        assert!(me.commit() >= 2);
        assert!(me.last_accepted());
        me.refresh();
        let node = me.node(old);
        // The burst: the edit that is not allowed, which comes first; an
        // edit of each file; and the delete, which comes last.
        let i = me.t.inodes.get_mut(&hers).unwrap();
        i.locked = false;
        i.content = Some(Content::Inline(b"mine now".to_vec()));
        i.dirty.content = true;
        i.wrote();
        let body = vec![8u8; 900];
        for j in 0..count {
            me.write(&format!("f{j}"), &body);
        }
        me.t.remove(old);
        me.t.touch();
        let before = me.sp().dag().len();
        assert!(me.commit() >= 2);
        let ids = me.sp().dag().log_order()[before..].to_vec();
        let first = ids.first().unwrap();
        assert!(!me.sp().state().is_accepted(first), "nothing was refused");
        assert!(me.t.deleted.is_empty());
        assert!(
            me.sp().state().node(&node).unwrap().deleted,
            "the delete was dropped"
        );
        assert_eq!(me.t.undone, 0);
        assert!(!me.t.has_committable());
    }

    impl Fx {
        /// `a.txt` in as many versions as `texts`, the last one shown under
        /// that name; its node.
        fn in_conflict(&mut self, texts: &[&str]) -> NodeId {
            let ino = self.write("a.txt", texts[0].as_bytes());
            self.commit();
            let node = self.node(ino);
            for text in &texts[1..] {
                let c = Content::Inline(text.as_bytes().to_vec());
                self.remote(beside(files::set_content(node, &c)));
            }
            self.refresh();
            assert_eq!(self.names().len(), texts.len());
            assert_eq!(self.all_shown(), sorted_texts(texts));
            node
        }

        /// The names of the conflict copies of `name`.
        fn copies(&self, name: &str) -> Vec<String> {
            let (stem, _) = name.rsplit_once('.').unwrap();
            let copy = format!("{stem} (conflict, ");
            let mut names = self.names();
            names.retain(|n| n.starts_with(&copy));
            names
        }

        fn delete(&mut self, name: &str) {
            let ino = self.t.child(ROOT_INO, name).expect(name);
            self.t.remove(ino);
            self.t.touch();
        }

        fn all_shown(&self) -> Vec<String> {
            let text = |n: &String| String::from_utf8(self.shown(n)).unwrap();
            let mut all: Vec<String> = self.names().iter().map(text).collect();
            all.sort();
            all
        }

        fn is_deleted(&self, node: &NodeId) -> bool {
            self.sp().state().node(node).unwrap().deleted
        }
    }

    fn sorted_texts(texts: &[&str]) -> Vec<String> {
        let mut all: Vec<String> = texts.iter().map(|t| t.to_string()).collect();
        all.sort();
        all
    }

    /// Review of 2026-12-21, finding 6: deleting `doc.txt` deleted the
    /// other versions with it. Each name is one version, and deleting it
    /// drops that one.
    #[test]
    fn deleting_a_version_of_a_file_in_conflict_drops_that_one_only() {
        for texts in [&["one", "two"][..], &["one", "two", "three", "four"][..]] {
            for gone in 0..texts.len() {
                let mut fx = Fx::new();
                let node = fx.in_conflict(texts);
                let names = fx.names();
                let name = names.iter().find(|n| fx.shown(n) == texts[gone].as_bytes());
                let name = name.unwrap().clone();
                assert_eq!(name == "a.txt", gone == texts.len() - 1);
                fx.delete(&name);
                let mut left: Vec<&str> = texts.to_vec();
                left.remove(gone);
                // what is left goes by the names it had until it is saved
                fx.refresh();
                assert!(!fx.names().contains(&name));
                assert_eq!(fx.all_shown(), sorted_texts(&left));
                assert_eq!(fx.commit(), 1, "one entry");
                assert_eq!(fx.all_shown(), sorted_texts(&left));
                assert_eq!(fx.versions(&node).len(), left.len());
                assert!(!fx.is_deleted(&node) && !fx.t.has_pending());
                // the last of them in log order has the name
                assert_eq!(fx.shown("a.txt"), left.last().unwrap().as_bytes());
                assert_eq!(fx.copies("a.txt").len(), left.len() - 1);
                // and an edit of it leaves the rest where they are
                let names = fx.names();
                fx.write("a.txt", b"merged");
                fx.commit();
                fx.refresh();
                left.pop();
                left.push("merged");
                assert_eq!(fx.shown("a.txt"), b"merged");
                assert_eq!(fx.all_shown(), sorted_texts(&left));
                assert_eq!(fx.names(), names);
            }
        }
    }

    /// D383. The file and a copy of it, both saved in one burst: each
    /// replaces its own version, and the third stays. The names stay too,
    /// and nothing is written twice.
    #[test]
    fn a_file_and_its_copy_saved_at_once_replace_their_own_versions() {
        let mut fx = Fx::new();
        let node = fx.in_conflict(&["one", "two", "three"]);
        let names = fx.names();
        let copy = names.iter().find(|n| fx.shown(n) == b"one").unwrap();
        fx.write("a.txt", b"three, on");
        fx.write(copy, b"one, on");
        fx.commit();
        for _ in 0..2 {
            assert_eq!(fx.names(), names);
            assert_eq!(fx.shown("a.txt"), b"three, on");
            assert_eq!(fx.shown(copy), b"one, on");
            assert_eq!(fx.versions(&node).len(), 3);
            assert!(!fx.t.has_pending());
            assert_eq!(fx.commit(), 0);
            fx.refresh();
        }
    }

    /// D383. A copy being changed here while its version is saved over, or
    /// deleted, or the whole file is, on another device: what was written
    /// is there, and so is what came.
    #[test]
    fn a_copy_changed_here_is_kept_whatever_happened_elsewhere() {
        for what in ["saved", "deleted", "the file deleted"] {
            let mut fx = Fx::new();
            let node = fx.in_conflict(&["one", "two"]);
            let copy = fx.copies("a.txt").remove(0);
            fx.write(&copy, b"mine");
            let gone = Files::new(fx.sp()).content(&node)[0].id();
            let theirs = Content::Inline(b"theirs".to_vec());
            let ops = {
                let files = Files::new(fx.sp());
                match what {
                    "saved" => files.replace_copy(&node, gone, &theirs),
                    "deleted" => files.without_versions(&node, |v| *v == gone, None),
                    _ => vec![SpaceOp::delete(node)],
                }
            };
            fx.core.write_entry(&fx.space, ops).unwrap();
            fx.refresh();
            assert!(fx.all_shown().contains(&"mine".to_owned()), "{what}");
            fx.commit();
            fx.refresh();
            let want: &[&str] = match what {
                "saved" => &["mine", "theirs", "two"],
                "deleted" => &["mine", "two"],
                _ => &["mine"],
            };
            assert_eq!(fx.all_shown(), sorted_texts(want), "{what}");
            assert!(!fx.t.has_pending(), "{what}");
            if what != "the file deleted" {
                assert_eq!(fx.shown("a.txt"), b"two", "{what}");
            }
        }
    }

    /// D383. A copy saved elsewhere is the same file here still, with what
    /// was saved: a program that has it open goes on with it.
    #[test]
    fn a_copy_saved_elsewhere_is_the_same_file_here() {
        let mut fx = Fx::new();
        let node = fx.in_conflict(&["one", "two"]);
        let copy = fx.copies("a.txt").remove(0);
        let ino = fx.t.child(ROOT_INO, &copy).unwrap();
        let ops = {
            let files = Files::new(fx.sp());
            let was = files.content(&node)[0].id();
            files.replace_copy(&node, was, &Content::Inline(b"theirs".to_vec()))
        };
        fx.core.write_entry(&fx.space, ops).unwrap();
        fx.refresh();
        assert_eq!(fx.t.child(ROOT_INO, &copy), Some(ino));
        assert_eq!(fx.shown(&copy), b"theirs");
        fx.write(&copy, b"theirs, on");
        fx.commit();
        fx.refresh();
        assert_eq!(fx.t.child(ROOT_INO, &copy), Some(ino));
        assert_eq!(fx.all_shown(), sorted_texts(&["theirs, on", "two"]));
    }

    /// D383. A copy saved and flushed, and then a crash: the save is one of
    /// that copy after the next start, as it is for a file.
    #[test]
    fn a_copy_saved_before_a_crash_is_taken_up() {
        for flushed in [true, false] {
            let mut fx = Fx::new();
            fx.in_conflict(&["one", "two"]);
            let copy = fx.copies("a.txt").remove(0);
            let ino = fx.stage(&copy, b"one, on");
            if flushed {
                fx.t.flushed(ino).unwrap();
            }
            assert_eq!(fx.crash(), 1);
            let aside = files::name_with(&copy, "recovered");
            let at = if flushed { &copy } else { &aside };
            assert_eq!(fx.staged(at), b"one, on");
            fx.commit_staged();
            fx.refresh();
            assert_eq!(fx.shown("a.txt"), b"two");
            assert_eq!(fx.shown(at), b"one, on");
            assert_eq!(fx.names().len(), if flushed { 2 } else { 3 });
        }
    }

    /// Ops that belong in one entry are not split between two.
    #[test]
    fn a_save_is_one_entry_with_what_it_leaves() {
        let node = [1; 16];
        let body = Content::Inline(vec![7; 900]);
        let ops: Vec<SpaceOp> = (0..400).map(|_| files::set_content(node, &body)).collect();
        // three belong together, every seven
        let tied: HashSet<usize> = (0..400).filter(|k| matches!(k % 7, 1 | 2)).collect();
        let batches = split_tied(ops, &tied);
        assert!(batches.len() > 3);
        let mut at = 0;
        for b in &batches {
            assert!(!tied.contains(&at), "split at {at}");
            let size: usize = b.iter().map(|o| o.record().encode().len() + 8).sum();
            assert!(size <= MAX_ENTRY_OPS_BYTES);
            at += b.len();
        }
        assert_eq!(at, 400);
        // more than an entry holds is split all the same
        let ops: Vec<SpaceOp> = (0..200).map(|_| files::set_content(node, &body)).collect();
        let tied: HashSet<usize> = (1..200).collect();
        let all: usize = split_tied(ops, &tied).iter().map(Vec::len).sum();
        assert_eq!(all, 200);
    }

    /// `rm -r` deletes the names it listed, whatever each stands for: when
    /// all of them are gone, so is the file, and its folder is empty.
    #[test]
    fn deleting_every_version_deletes_the_file() {
        for backwards in [false, true] {
            for each_saved in [false, true] {
                let mut fx = Fx::new();
                let node = fx.in_conflict(&["one", "two", "three"]);
                for n in 0..3 {
                    let mut names = fx.names();
                    assert_eq!(names.len(), 3 - n);
                    if backwards {
                        names.reverse();
                    }
                    fx.delete(&names[0]);
                    if each_saved {
                        fx.commit();
                    }
                    fx.refresh();
                }
                fx.commit();
                fx.refresh();
                assert!(fx.is_deleted(&node));
                assert!(fx.names().is_empty() && !fx.t.has_pending());
            }
        }
    }

    /// A copy moved onto the file takes its place: the version that was
    /// there is dropped, and a third one stays.
    #[test]
    fn a_version_chosen_replaces_the_one_shown_and_no_other() {
        let mut fx = Fx::new();
        let node = fx.in_conflict(&["one", "two", "three"]);
        let copies = fx.copies("a.txt");
        let copy = copies.iter().find(|n| fx.shown(n) == b"one").unwrap();
        let main = fx.t.child(ROOT_INO, "a.txt").unwrap();
        let copy = fx.t.child(ROOT_INO, copy).unwrap();
        fx.t.choose(main, copy);
        fx.t.touch();
        fx.refresh();
        assert_eq!(fx.names().len(), 2);
        fx.commit();
        assert_eq!(fx.shown("a.txt"), b"one");
        assert_eq!(fx.all_shown(), ["one", "two"]);
        assert_eq!(fx.versions(&node), [b"two".to_vec(), b"one".to_vec()]);
    }

    /// Deleting a copy in the burst that changed the file itself takes
    /// nothing from the change.
    #[test]
    fn a_change_and_the_delete_of_a_copy_in_one_burst_are_both_kept() {
        let mut fx = Fx::new();
        let node = fx.in_conflict(&["one", "two"]);
        fx.write("a.txt", b"two, with the best of one");
        let copy = fx.copies("a.txt").remove(0);
        fx.delete(&copy);
        fx.commit();
        fx.refresh();
        assert_eq!(fx.versions(&node), [b"two, with the best of one".to_vec()]);
        assert_eq!(fx.names(), ["a.txt"]);
        assert!(!fx.t.has_pending());
    }

    /// A version that arrives after the person looked is dropped by
    /// nothing they did.
    #[test]
    fn a_version_nobody_saw_is_not_dropped() {
        for main in [true, false] {
            let mut fx = Fx::new();
            let node = fx.in_conflict(&["one", "two"]);
            let name = match main {
                true => "a.txt".to_owned(),
                false => fx.copies("a.txt").remove(0),
            };
            fx.delete(&name);
            let new = Content::Inline(b"new".to_vec());
            fx.remote(beside(files::set_content(node, &new)));
            fx.commit();
            fx.refresh();
            let left = if main { "one" } else { "two" };
            assert_eq!(fx.all_shown(), sorted_texts(&[left, "new"]));
        }
    }

    /// S5. A commit that cannot write its entry leaves a settled conflict
    /// to be written again, as it leaves a delete.
    #[test]
    fn a_commit_that_fails_keeps_what_it_settled() {
        let mut fx = Fx::new();
        let ino = fx.write("a.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(ino);
        fx.remote(files::set_content(
            node,
            &Content::Inline(b"remote".to_vec()),
        ));
        fx.write("a.txt", b"local");
        fx.commit();
        fx.refresh();
        assert_eq!(fx.versions(&node).len(), 2);
        // The person removes the conflict copy: the version shown stays.
        let copy = fx.copies("a.txt").remove(0);
        fx.delete(&copy);
        fx.core.break_log_for_test(&fx.space);
        let failed = write_pending(&mut fx.core, &mut fx.t, &fx.space, Vec::new());
        assert!(failed.is_err());
        assert!(fx.t.has_pending(), "what was settled is forgotten");
        assert_eq!(fx.commit(), 1);
        assert_eq!(fx.versions(&node).len(), 1);
        assert!(!fx.t.has_pending());
    }

    /// S6. A conflict in a file that is someone else's to change is not
    /// this person's to settle: the `set` would not be allowed, and would
    /// take the burst's entry with it. It is left out, as a delete of
    /// such a file is.
    #[test]
    fn a_conflict_in_someone_elses_file_is_not_settled_here() {
        let (mut me, mut them, hers) = shared_with_a_file_of_theirs();
        let node = me.node(hers);
        // Their two devices wrote at the same moment.
        let rel = me.space;
        let one = files::set_content(node, &Content::Inline(b"one".to_vec()));
        let two = files::set_content(node, &Content::Inline(b"two".to_vec()));
        let (first, a) = them.core.write_entry(&rel, vec![one]).unwrap();
        let b = them.core.write_entry_concurrent(&rel, &[first], vec![two]);
        let (_, b) = b.unwrap();
        me.core.ingest_space(rel, &[a, b]).unwrap();
        me.refresh();
        assert_eq!(me.versions(&node).len(), 2);
        // What a rename of the copy onto the file would leave, had the
        // view not refused it, and a new file in the same burst.
        let (main, copy) = (hers, me.copies("hers.txt").remove(0));
        let copy = me.t.child(ROOT_INO, &copy).unwrap();
        me.t.choose(main, copy);
        let new = me.write("new.txt", b"new");
        let before = me.sp().dag().len();
        assert_eq!(me.commit(), 1);
        assert!(me.last_accepted(), "the burst went with the settle");
        assert_eq!(me.sp().dag().len(), before + 1);
        assert!(me.t.inodes[&new].node.is_some());
        assert_eq!(me.versions(&node).len(), 2, "their conflict was settled");
        assert!(me.t.settle.is_empty() && !me.t.has_committable());
        assert_eq!(me.t.refused_count(), 0);
    }

    /// S7. A delete or a settled conflict that went in an entry that was
    /// not accepted is undone, and said so, apart from what is kept. It
    /// is said until the next commit that goes through, not for as long
    /// as the service runs; and no note is kept of files that are gone.
    #[test]
    fn what_was_undone_is_counted_until_a_commit_goes_through() {
        let (mut me, _them, hers) = with_an_edit_that_is_not_allowed();
        me.t.inodes.get_mut(&hers).unwrap().locked = true;
        let old = me.write("old.txt", b"old");
        assert_eq!(me.commit(), 1);
        me.refresh();
        me.t.inodes.get_mut(&hers).unwrap().locked = false;
        me.t.remove(old);
        me.t.touch();
        assert_eq!(me.commit(), 1);
        assert!(!me.last_accepted());
        assert_eq!((me.t.refused_count(), me.t.undone), (2, 1));
        assert!(!me.t.has_committable() && me.t.deleted.is_empty());
        // The file is back.
        me.refresh();
        assert!(me.t.child(ROOT_INO, "old.txt").is_some());
        // Something else is saved: nothing is undone any more, and what
        // is kept still counts.
        me.write("new.txt", b"new");
        assert_eq!(me.commit(), 1);
        assert!(me.last_accepted());
        assert_eq!((me.t.refused_count(), me.t.undone), (1, 0));
        // A file that was held back and is removed is forgotten.
        me.refresh();
        let gone = me.write("gone.txt", b"x");
        let i = me.t.inodes.get_mut(&hers).unwrap();
        i.locked = false;
        i.dirty.content = true;
        i.wrote();
        assert_eq!(me.commit(), 1);
        assert!(!me.last_accepted() && me.t.refused.contains_key(&gone));
        me.t.remove(gone);
        me.commit();
        assert!(!me.t.refused.contains_key(&gone));
    }

    /// D6 (`profiles.md#mapping-to-a-disk-guidance`). A folder is empty
    /// only if the state holds nothing in it that is not deleted. One that
    /// holds only what the view does not show is not: a `delete` takes
    /// everything beneath a node with it, and removing a folder that looks
    /// empty would delete what another application keeps there.
    #[test]
    fn a_folder_that_holds_what_is_not_shown_is_not_empty() {
        let mut fx = Fx::new();
        let made = fx.remote(files::create_folder(ROOT, "F"));
        let f = files::created_node(&made, 0);
        let other = SpaceOp::create(NodeKind::Uint(99), f, "theirs", Record::new().with(1, 7u32));
        let made = fx.remote(other);
        let theirs = files::created_node(&made, 0);
        fx.remote(files::create_folder(ROOT, "G"));
        fx.refresh();
        let (dir, plain) = (
            fx.t.child(ROOT_INO, "F").unwrap(),
            fx.t.child(ROOT_INO, "G").unwrap(),
        );
        // The view shows nothing in either.
        assert!(fx.t.inodes[&dir].children.is_empty());
        assert!(fx.t.inodes[&plain].children.is_empty());
        assert!(
            !fx.t.dir_is_empty(dir),
            "it would be removed, and the node with it"
        );
        assert!(fx.t.dir_is_empty(plain));
        // Once what it holds is deleted, it is empty.
        fx.remote(SpaceOp::delete(theirs));
        fx.refresh();
        assert!(fx.t.dir_is_empty(dir));
    }

    /// D10. A commit that cannot write its entry leaves everything to be
    /// written again: the deletes it had taken up as much as the files,
    /// which stay dirty. A log that stays broken fails the next commit
    /// the same way, and loses nothing either.
    #[test]
    fn a_commit_that_fails_keeps_its_deletes() {
        let mut fx = Fx::new();
        let file = fx.write("a.txt", b"v1");
        let kept = fx.write("b.txt", b"v1");
        fx.commit();
        fx.refresh();
        let node = fx.node(file);
        fx.t.remove(file);
        // an edit and a new file in the same commit
        fx.write("b.txt", b"v2");
        let new = fx.write("c.txt", b"new");
        fx.t.touch();
        for _ in 0..2 {
            fx.core.break_log_for_test(&fx.space);
            let failed = write_pending(&mut fx.core, &mut fx.t, &fx.space, Vec::new());
            assert!(failed.is_err());
            assert_eq!(fx.t.deleted.len(), 1, "the delete is forgotten, or doubled");
            assert!(fx.t.inodes[&kept].dirty.content, "the edit is forgotten");
            assert!(fx.t.inodes[&new].node.is_none());
            assert!(fx.t.has_committable());
            assert_eq!(fx.t.refused_count(), 0, "a failure is not a refusal");
        }
        assert_eq!(fx.commit(), 1);
        assert!(fx.sp().state().node(&node).unwrap().deleted);
        assert_eq!(fx.versions(&fx.node(kept)), [b"v2".to_vec()]);
        assert!(fx.t.inodes[&new].node.is_some());
        assert!(!fx.t.has_pending());
    }

    /// Content is keyed by the epoch, so a commit asks for the rotation by
    /// itself before it encodes anything.
    #[test]
    fn a_rotation_due_can_be_written_on_its_own() {
        let mut fx = Fx::new();
        let before = fx.sp().current_epoch().unwrap();
        assert!(fx.core.rotate_if_due(&fx.space).unwrap().is_none());
        fx.new_identity_key();
        assert!(fx.core.rotate_if_due(&fx.space).unwrap().is_some());
        assert_ne!(fx.sp().current_epoch(), Some(before));
        assert!(fx.core.rotate_if_due(&fx.space).unwrap().is_none());
    }

    /// A change made without having seen others cannot go under an epoch
    /// that is due to end.
    #[test]
    fn nothing_is_written_beside_a_rotation_that_is_due() {
        let mut fx = Fx::new();
        let (first, _) = fx.core.write_entry(&fx.space, Vec::new()).unwrap();
        fx.new_identity_key();
        let refused = fx
            .core
            .write_entry_concurrent(&fx.space, &[first], Vec::new());
        assert!(refused.unwrap_err().to_string().contains("rotation"));
    }
}
