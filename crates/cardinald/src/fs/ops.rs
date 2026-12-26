//! The FUSE filesystem over [`Tree`].

use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use cardinal_blob::{BlobReader, FsStore};
use cardinal_space::files::Content;
use fuser::{
    FileAttr, FileType, Filesystem, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request, TimeOrNow,
};
use libc::{c_int, EACCES, EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY, EPERM, EXDEV};

use super::local::IGNORE_FILE;
use super::tree::{lock, Dirty, Kind, Staged, Tree, ROOT_INO};
use crate::daemon::Daemon;
use crate::fetch::{blob_ref, Fetcher};
use crate::order::Held;

const TTL: Duration = Duration::from_secs(1);
const BLOCK: u64 = 4096;

type Reader = BlobReader<'static, Arc<FsStore>, Fetcher>;

struct Handle {
    ino: u64,
    write: bool,
    reader: Arc<Mutex<Option<Reader>>>,
}

/// The filesystem.
pub struct CardinalFs {
    ops: Ops,
    handles: HashMap<u64, Handle>,
    next_fh: u64,
}

/// What an operation needs, apart from the open handles: cheap to clone,
/// for one that goes on after its content was downloaded.
#[derive(Clone)]
pub struct Ops {
    d: Arc<Daemon>,
    tree: Arc<Mutex<Tree>>,
    fetcher: &'static Fetcher,
    uid: u32,
    gid: u32,
}

impl std::ops::Deref for CardinalFs {
    type Target = Ops;
    fn deref(&self) -> &Ops {
        &self.ops
    }
}

/// Why an operation did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// It cannot be done: what the application is told.
    Errno(c_int),
    /// It needs the content of this file, which has to be copied out of
    /// the store and perhaps downloaded first. That is never done under
    /// the tree's lock ([`Ops::fetch_then`]).
    Fetch(u64),
}

impl From<c_int> for Stop {
    fn from(e: c_int) -> Stop {
        Stop::Errno(e)
    }
}

/// Logs a local I/O failure and returns its errno, so the application
/// reports the real cause ("No space left on device", not "I/O error").
fn errno(what: &str, e: std::io::Error) -> c_int {
    tracing::warn!("{what}: {e}");
    e.raw_os_error().unwrap_or(EIO)
}

/// Refuses a change once the folder is about to be unmounted: nothing would
/// save it.
fn open_tree(t: &Tree) -> Result<(), c_int> {
    match t.closed {
        true => Err(EIO),
        false => Ok(()),
    }
}

fn name_str(name: &OsStr) -> Result<&str, c_int> {
    std::str::from_utf8(name.as_bytes()).map_err(|_| EINVAL)
}

impl CardinalFs {
    /// A filesystem over `tree`.
    pub fn new(d: Arc<Daemon>, tree: Arc<Mutex<Tree>>) -> CardinalFs {
        CardinalFs::shared_with(d, tree, None)
    }

    /// A filesystem over `tree`, a folder shared with `others`, whose
    /// devices may hold what is in it too.
    pub fn shared_with(
        d: Arc<Daemon>,
        tree: Arc<Mutex<Tree>>,
        others: Option<crate::fetch::Others>,
    ) -> CardinalFs {
        let priority = cardinal_link::Priority::Interactive;
        let fetcher: &'static Fetcher =
            Box::leak(Box::new(Fetcher::from_others(&d, priority, others)));
        CardinalFs {
            ops: Ops {
                d,
                tree,
                fetcher,
                // SAFETY: getuid and getgid cannot fail.
                uid: unsafe { libc::getuid() },
                gid: unsafe { libc::getgid() },
            },
            handles: HashMap::new(),
            next_fh: 1,
        }
    }

    fn open_handle(&mut self, ino: u64, write: bool) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(
            fh,
            Handle {
                ino,
                write,
                reader: Arc::new(Mutex::new(None)),
            },
        );
        fh
    }
}

impl Ops {
    /// Removes a file or a link; of a file in conflict, the one version
    /// that goes by this name. What the operation of that name does, apart
    /// from the reply: done, or an errno.
    pub(crate) fn do_unlink(&self, parent: u64, name: &OsStr) -> Result<(), c_int> {
        let Ok(name) = name_str(name) else {
            return Err(ENOENT);
        };
        let mut t = lock(&self.tree);
        open_tree(&t)?;
        let Some(ino) = t.child(parent, name) else {
            return Err(ENOENT);
        };
        if t.inodes[&ino].locked {
            return Err(EACCES);
        }
        if t.inodes[&ino].kind == Kind::Dir {
            return Err(EISDIR);
        }
        let local = t.inodes[&ino].local;
        if local {
            if let Err(e) = remove_local(&t, ino) {
                return Err(errno("cannot delete a file", e));
            }
        }
        t.remove(ino);
        if let Some(p) = t.inodes.get_mut(&parent) {
            p.mtime = SystemTime::now();
        }
        if !local {
            t.touch();
        }
        if name == IGNORE_FILE {
            self.ignores_changed(&mut t);
        }
        Ok(())
    }

    /// Removes an empty folder.
    /// What the operation of that name does, apart from the reply: done,
    /// or an errno.
    pub(crate) fn do_rmdir(&self, parent: u64, name: &OsStr) -> Result<(), c_int> {
        let Ok(name) = name_str(name) else {
            return Err(ENOENT);
        };
        let mut t = lock(&self.tree);
        open_tree(&t)?;
        let Some(ino) = t.child(parent, name) else {
            return Err(ENOENT);
        };
        let i = &t.inodes[&ino];
        if i.kind != Kind::Dir {
            return Err(ENOTDIR);
        }
        if !t.dir_is_empty(ino) {
            return Err(ENOTEMPTY);
        }
        if i.locked {
            return Err(EACCES);
        }
        let local = i.local;
        if local {
            if let Err(e) = remove_local(&t, ino) {
                return Err(errno("cannot delete a folder", e));
            }
        }
        t.remove(ino);
        if !local {
            t.touch();
        }
        Ok(())
    }

    /// Moves or renames, replacing what is there if that is allowed.
    /// What the operation of that name does, apart from the reply: done,
    /// or why not. When a file's content has to be fetched first, nothing
    /// has been changed yet.
    pub(crate) fn do_rename(
        &self,
        t: &mut Tree,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
    ) -> Result<(), Stop> {
        let (Ok(name), Ok(newname)) = (name_str(name), name_str(newname)) else {
            return Err(EINVAL.into());
        };
        open_tree(t)?;
        if flags & libc::RENAME_EXCHANGE != 0 {
            return Err(EINVAL.into());
        }
        let Some(src) = t.child(parent, name) else {
            return Err(ENOENT.into());
        };
        match t.inodes.get(&newparent) {
            Some(p) if p.kind == Kind::Dir && p.parent != 0 => {}
            Some(_) => return Err(ENOTDIR.into()),
            None => return Err(ENOENT.into()),
        }
        let mut skind = t.inodes[&src].kind;
        if let Kind::Conflict(_) = skind {
            // Renaming a copy onto the file's own name picks that version
            // instead of the one shown there (unless it was changed here
            // just now: then it is saved there as any file is).
            let node = t.inodes[&src].node;
            let main = node.and_then(|n| t.by_node.get(&n).copied());
            let itself = |m: &u64| {
                let m = &t.inodes[m];
                m.parent == newparent && m.name == newname
            };
            let changed = t.inodes[&src].dirty.content;
            if let Some(main) = main.filter(itself).filter(|_| !changed) {
                // Which version stands is for whoever may change the file
                // to say, as deleting the copy is (S6).
                if t.inodes[&src].locked || t.inodes[&main].locked {
                    return Err(EACCES.into());
                }
                t.choose(main, src);
                t.touch();
                return Ok(());
            }
        }
        if skind == Kind::Dir && t.is_ancestor(src, newparent) {
            return Err(EINVAL.into());
        }
        let dst = t.child(newparent, newname);
        if dst == Some(src) {
            return Ok(());
        }
        // Neither what is moved nor what it would replace may be someone
        // else's to change.
        if t.inodes[&src].locked || dst.is_some_and(|d| t.inodes[&d].locked) {
            return Err(EACCES.into());
        }
        // Where it goes: a local place or a synced one (`fs/local.rs`).
        let store = self.d.store.clone();
        let src_local = t.inodes[&src].local;
        let to_local = t.ignored(&store, newparent, newname, skind == Kind::Dir);
        if !src_local && to_local && skind == Kind::Dir {
            // A synced folder does not become local in one step: `mv`
            // copies it instead.
            return Err(EXDEV.into());
        }
        if let Some(dst) = dst {
            if flags & libc::RENAME_NOREPLACE != 0 {
                return Err(EEXIST.into());
            }
            match (skind, t.inodes[&dst].kind) {
                (Kind::Dir, Kind::Dir) if !t.dir_is_empty(dst) => return Err(ENOTEMPTY.into()),
                (Kind::Dir, Kind::Dir) => {}
                (Kind::Dir, _) => return Err(ENOTDIR.into()),
                (_, Kind::Dir) => return Err(EISDIR.into()),
                _ => {}
            }
        }
        // Anywhere else, a copy is a file of its own from here on
        // (`profiles.md#mapping-to-a-disk-guidance`, D383). One that would
        // be kept on this device alone is copied by `mv` instead.
        if let Kind::Conflict(_) = skind {
            if to_local {
                return Err(EXDEV.into());
            }
            t.set_free(src);
            skind = Kind::File;
        }
        let old_local = if src_local { t.local_path(src) } else { None };
        // A synced file going local: its content first (it may be fetched).
        let going_local = if !src_local && to_local && skind == Kind::File {
            match self.stage(t, src) {
                Ok(st) => Some(st),
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        // A local file going synced is staged in place first, so that it
        // replaces a synced file as an edit of it.
        if src_local && !to_local && skind != Kind::Dir {
            let Some(old) = old_local.clone() else {
                return Err(ENOENT.into());
            };
            if let Err(e) = t.local_to_synced(&store, src, old) {
                return Err(errno("cannot sync a file", e).into());
            }
        }
        // Local to local: the real file moves first (replacing a local
        // destination), so a failure changes nothing.
        if src_local && to_local {
            let (Some(old), Some(new)) =
                (old_local.clone(), t.local_child_path(newparent, newname))
            else {
                return Err(ENOENT.into());
            };
            let r = new
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::rename(&old, &new));
            if let Err(e) = r {
                return Err(errno("cannot move a file", e).into());
            }
            t.prune(&old);
        }
        let mut took_over = false;
        if let Some(dst) = dst {
            let dlocal = t.inodes[&dst].local;
            if dlocal && !(src_local && to_local) {
                if let Err(e) = remove_local(t, dst) {
                    return Err(errno("cannot replace a file", e).into());
                }
            }
            let (dkind, dnode) = (t.inodes[&dst].kind, t.inodes[&dst].node);
            let take_over = match dnode {
                Some(dn) if !to_local && skind == Kind::File && dkind.has_content() => Some(dn),
                _ => None,
            };
            if let Some(dn) = take_over {
                // Replacing a file keeps the replaced file's identity, so
                // the change is an edit of it (history, conflicts): the
                // source inode takes over the destination's node.
                let (snode, sseen, sversion) = {
                    let s = &t.inodes[&src];
                    (s.node, s.seen.clone(), s.version)
                };
                let (ddirty, dseen, dversion) = {
                    let d = &t.inodes[&dst];
                    (d.dirty, d.seen.clone(), d.version)
                };
                // forget the destination without deleting its node
                t.detach(dst);
                if let Some(di) = t.inodes.get_mut(&dst) {
                    di.node = None;
                    di.dirty = Default::default();
                }
                t.let_go(dst);
                t.gc(dst);
                if let Some(sn) = snode {
                    t.by_node.remove(&sn);
                    t.leave_file(sn, sversion, sseen);
                }
                t.detach(src);
                if let Kind::Conflict(v) = dkind {
                    // a save over a copy, by its own name
                    t.by_conflict.insert((dn, v), src);
                    let s = t.inodes.get_mut(&src).expect("src");
                    s.kind = dkind;
                    s.node = Some(dn);
                    s.seen = dseen;
                    s.version = dversion;
                    s.dirty = Dirty {
                        content: true,
                        ..Dirty::default()
                    };
                    s.wrote();
                } else {
                    t.stand_for(src, dn, dversion, dseen, ddirty.pos);
                }
                t.attach(src, newparent, newname);
                took_over = true;
            } else {
                t.remove(dst);
            }
        }
        if !took_over {
            t.detach(src);
            t.attach(src, newparent, newname);
            if src_local && to_local {
                t.repath_local(src);
            } else if src_local && skind == Kind::Dir {
                // a local folder going synced, with what is in it
                if let Some(old) = old_local {
                    if let Err(e) = t.local_to_synced(&store, src, old) {
                        tracing::warn!("cannot sync {}: {e}", t.path(src));
                    }
                }
            } else if !src_local && to_local {
                if let Err(e) = synced_to_local(t, src, going_local) {
                    return Err(errno("cannot keep a file on this device", e).into());
                }
            } else if let Some(s) = t.inodes.get_mut(&src) {
                if s.node.is_some() {
                    s.dirty.pos = true;
                    // (a save may be on its way: `Tree::take_place`)
                    s.was_at = Some((parent, name.to_owned()));
                } else {
                    t.take_place(src);
                }
            }
            if let Some(s) = t.inodes.get_mut(&src) {
                s.ctime = SystemTime::now();
            }
            let now = SystemTime::now();
            for p in [parent, newparent] {
                if let Some(pi) = t.inodes.get_mut(&p) {
                    pi.mtime = now;
                }
            }
        }
        t.note_place(src);
        t.touch();
        if name == IGNORE_FILE || newname == IGNORE_FILE {
            self.ignores_changed(t);
        }
        Ok(())
    }

    /// Answers a lookup of this tree's root, from the folder it is listed in.
    pub(crate) fn root_entry(&self, reply: ReplyEntry) {
        let mut t = lock(&self.tree);
        let root = t.root;
        if let Some(i) = t.inodes.get_mut(&root) {
            i.nlookup += 1;
        }
        match self.attr(&t, root) {
            Some(a) => reply.entry(&TTL, &a, 0),
            None => reply.error(ENOENT),
        }
    }

    /// The owner of everything shown.
    pub(crate) fn owner(&self) -> (u32, u32) {
        (self.uid, self.gid)
    }

    fn attr(&self, t: &Tree, ino: u64) -> Option<FileAttr> {
        let i = t.inodes.get(&ino)?;
        let kind = match i.kind {
            Kind::Dir => FileType::Directory,
            Kind::File | Kind::Conflict(_) => FileType::RegularFile,
            Kind::Symlink => FileType::Symlink,
        };
        let size = match i.kind {
            Kind::Dir => 4096,
            Kind::Symlink => i.target.len() as u64,
            _ => i.size,
        };
        Some(FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: i.mtime,
            mtime: i.mtime,
            ctime: i.ctime,
            crtime: i.ctime,
            kind,
            // what is someone else's to change is shown read-only
            perm: if i.locked { i.perm & !0o222 } else { i.perm },
            nlink: if i.kind == Kind::Dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: BLOCK as u32,
            flags: 0,
        })
    }

    /// Makes sure a file has staged content holding its current bytes, or
    /// says that they have to be fetched first.
    fn stage(&self, t: &mut Tree, ino: u64) -> Result<Arc<Staged>, Stop> {
        open_tree(t)?;
        let i = t.inodes.get(&ino).ok_or(ENOENT)?;
        if let Some(s) = &i.staged {
            return Ok(s.clone());
        }
        let bytes = match &i.content {
            None => Vec::new(),
            Some(Content::Inline(b)) => b.clone(),
            Some(Content::Blob(_)) => return Err(Stop::Fetch(ino)),
        };
        let st = t
            .new_staged()
            .map_err(|e| errno("cannot stage a change", e))?;
        st.write_all_at(&bytes, 0)
            .map_err(|e| errno("cannot stage a change", e))?;
        t.inodes.get_mut(&ino).ok_or(ENOENT)?.staged = Some(st.clone());
        Ok(st)
    }

    /// Does `op` once the content of `ino` is here as a file it can change,
    /// and tells `reply` how it went. The content is copied out of the
    /// store, and downloaded if it has to be, on a thread of its own with
    /// no lock held, so that everything else goes on meanwhile. Then the
    /// lock is taken again and `op` is done from the start, on whatever
    /// the tree is by then.
    fn fetch_then<R: 'static>(
        &self,
        mut t: Held<'_, Tree>,
        ino: u64,
        mut op: impl FnMut(&Ops, &mut Tree) -> Result<R, Stop> + Send + 'static,
        reply: impl FnOnce(&Ops, Result<R, c_int>) + Send + 'static,
    ) {
        t.fetch_begins(ino);
        drop(t);
        let ops = self.clone();
        self.d.rt.spawn_blocking(move || {
            let mut ino = ino;
            let done = loop {
                let (mut t, r) = ops.fetch(ino);
                if let Err(e) = r {
                    break Err(e);
                }
                match op(&ops, &mut t) {
                    Ok(r) => break Ok(r),
                    Err(Stop::Errno(e)) => break Err(e),
                    // something else is there by now
                    Err(Stop::Fetch(other)) => {
                        t.fetch_begins(other);
                        ino = other;
                    }
                }
            };
            // what arrived from other devices meanwhile
            ops.d.bump();
            reply(&ops, done);
        });
    }

    /// Copies the content of `ino`, which [`Tree::fetch_begins`] was told
    /// of, into a staging file, and gives it to the inode if that content
    /// is still what it has. Returns the tree, locked since.
    fn fetch(&self, ino: u64) -> (Held<'_, Tree>, Result<(), c_int>) {
        let (content, to, name) = {
            let mut t = lock(&self.tree);
            let content = t.inodes.get(&ino).and_then(|i| match i.staged {
                Some(_) => None,
                None => i.content.clone(),
            });
            (content, t.fetch_name(), t.path(ino))
        };
        let Some(Content::Blob(r)) = content else {
            let mut t = lock(&self.tree);
            t.fetch_ends(ino);
            return (t, Ok(()));
        };
        crate::order::may_wait();
        let copied = self.copy_out(&r, &to, &name);
        let mut t = lock(&self.tree);
        t.fetch_ends(ino);
        let done = copied.and_then(|()| {
            open_tree(&t)?;
            let same = |i: &super::tree::Inode| {
                i.staged.is_none() && i.content == Some(Content::Blob(r.clone()))
            };
            if t.inodes.get(&ino).is_some_and(same) {
                let st = t
                    .stage_from(&to)
                    .map_err(|e| errno("cannot stage a change", e))?;
                t.inodes.get_mut(&ino).expect("ino").staged = Some(st);
                t.note_place(ino);
            }
            Ok(())
        });
        // Whatever of it was not taken is a copy of what the store has.
        let _ = std::fs::remove_file(&to);
        (t, done)
    }

    /// Writes a blob's bytes to a new file at `to`.
    fn copy_out(
        &self,
        r: &cardinal_space::files::BlobRef,
        to: &Path,
        name: &str,
    ) -> Result<(), c_int> {
        let failed = |e| errno("cannot stage a change", e);
        let file = std::fs::File::create_new(to).map_err(failed)?;
        let mut rd = BlobReader::new(self.d.store.clone(), self.fetcher, blob_ref(r));
        let mut buf = vec![0u8; 1 << 20];
        let mut off = 0u64;
        loop {
            let n = rd.read_at(off, &mut buf).map_err(|e| {
                tracing::warn!("cannot read {name} to change it: {e}");
                EIO
            })?;
            if n == 0 {
                return Ok(());
            }
            std::io::Write::write_all(&mut &file, &buf[..n]).map_err(failed)?;
            off += n as u64;
        }
    }

    fn new_child(
        &self,
        parent: u64,
        name: &OsStr,
        kind: Kind,
        perm: u16,
    ) -> Result<(u64, FileAttr), c_int> {
        let name = name_str(name)?;
        let mut t = lock(&self.tree);
        open_tree(&t)?;
        let p = t.inodes.get(&parent).ok_or(ENOENT)?;
        if p.kind != Kind::Dir || p.parent == 0 {
            return Err(ENOTDIR);
        }
        if p.children.contains_key(name) {
            return Err(EEXIST);
        }
        let local = t.ignored(&self.d.store, parent, name, kind == Kind::Dir);
        let ino = t.alloc(kind);
        {
            let i = t.inodes.get_mut(&ino).expect("new");
            i.perm = perm;
            if kind == Kind::File {
                i.content = Some(Content::Inline(Vec::new()));
            }
            i.nlookup = 1;
            i.local = local;
        }
        t.attach(ino, parent, name);
        if local {
            if let Err(e) = make_local(&mut t, ino) {
                t.detach(ino);
                t.gc(ino);
                return Err(errno("cannot keep a file on this device", e));
            }
        }
        t.take_place(ino);
        if let Some(p) = t.inodes.get_mut(&parent) {
            p.mtime = SystemTime::now();
        }
        if !local {
            t.touch();
        }
        let a = self.attr(&t, ino).expect("attr");
        Ok((ino, a))
    }

    fn truncate(&self, t: &mut Tree, ino: u64, size: u64) -> Result<(), Stop> {
        open_tree(t)?;
        let kind = t.inodes.get(&ino).ok_or(ENOENT)?.kind;
        match kind {
            _ if t.inodes[&ino].locked => return Err(EACCES.into()),
            Kind::File | Kind::Conflict(_) => {}
            Kind::Dir => return Err(EISDIR.into()),
            _ => return Err(EACCES.into()),
        }
        let local = t.inodes[&ino].local;
        let st = if size == 0 && !local {
            let st = t
                .new_staged()
                .map_err(|e| errno("cannot stage a change", e))?;
            t.inodes.get_mut(&ino).expect("ino").staged = Some(st.clone());
            st
        } else {
            self.stage(t, ino)?
        };
        st.set_len(size)
            .map_err(|e| errno("cannot change a file's size", e))?;
        let i = t.inodes.get_mut(&ino).expect("ino");
        i.size = size;
        i.wrote();
        i.mtime = SystemTime::now();
        i.ctime = i.mtime;
        if !local {
            i.dirty.content = true;
            t.touch();
        }
        if !st.has_place() {
            t.note_place(ino);
        }
        Ok(())
    }
}

/// Creates the real file or folder of a new local item
/// (`fs/local.rs`); a link's is made once its target is known.
fn make_local(t: &mut Tree, ino: u64) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = t.local_place(ino)?;
    let (kind, perm) = {
        let i = &t.inodes[&ino];
        (
            i.kind,
            std::fs::Permissions::from_mode(t.inodes[&ino].perm.into()),
        )
    };
    match kind {
        Kind::Dir => {
            std::fs::create_dir_all(&path)?;
            std::fs::set_permissions(&path, perm)?;
        }
        Kind::File => {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)?;
            std::fs::set_permissions(&path, perm)?;
            t.inodes.get_mut(&ino).expect("ino").staged = Some(Staged::local_open(path, f));
        }
        _ => {}
    }
    Ok(())
}

/// Deletes a local item's real file, link or (empty) folder. An open
/// file stays readable until it is closed.
fn remove_local(t: &Tree, ino: u64) -> std::io::Result<()> {
    let i = &t.inodes[&ino];
    let Some(path) = t.local_path(ino) else {
        return Ok(());
    };
    if let (Some(st), true) = (&i.staged, i.opens > 0) {
        st.keep_open()?;
    }
    let r = match i.kind {
        Kind::Dir => std::fs::remove_dir(&path),
        _ => std::fs::remove_file(&path),
    };
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        r => r?,
    }
    t.prune(&path);
    Ok(())
}

/// Sets a local item's modified time on its real file.
fn set_local_mtime(t: &Tree, ino: u64, when: SystemTime) {
    let i = &t.inodes[&ino];
    let r = match (i.kind, &i.staged) {
        (Kind::File, Some(st)) => st.set_modified(when),
        (Kind::Dir, _) => t.local_path(ino).map_or(Ok(()), |p| {
            std::fs::File::open(p).and_then(|f| f.set_modified(when))
        }),
        _ => Ok(()),
    };
    if let Err(e) = r {
        tracing::debug!("cannot set the time of {}: {e}", t.path(ino));
    }
}

/// A synced file or link, just moved to a local place, becomes local: it
/// is deleted from the space and kept here, its content in `staged`.
fn synced_to_local(t: &mut Tree, ino: u64, staged: Option<Arc<Staged>>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Local first: its real path is beneath its parent's.
    t.inodes.get_mut(&ino).expect("ino").local = true;
    let made = (|| {
        let path = t.local_place(ino)?;
        let (kind, perm, mtime, target) = {
            let i = &t.inodes[&ino];
            (i.kind, i.perm, i.mtime, i.target.clone())
        };
        match kind {
            Kind::File => {
                let st = staged.ok_or_else(|| std::io::Error::from_raw_os_error(EIO))?;
                std::fs::rename(st.path(), &path)?;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(perm.into()))?;
                let st = st.moved(path);
                let _ = st.set_modified(mtime);
                t.inodes.get_mut(&ino).expect("ino").staged = Some(st);
            }
            Kind::Symlink => std::os::unix::fs::symlink(&target, &path)?,
            _ => return Err(std::io::Error::from_raw_os_error(EXDEV)),
        }
        Ok(())
    })();
    if let Err(e) = made {
        t.inodes.get_mut(&ino).expect("ino").local = false;
        return Err(e);
    }
    let i = t.inodes.get_mut(&ino).expect("ino");
    let (node, kind) = (i.node.take(), i.kind);
    let (seen, version) = (i.seen.clone(), i.version);
    i.dirty = Default::default();
    if let Some(n) = node {
        t.by_node.remove(&n);
        match kind {
            Kind::File => t.leave_file(n, version, seen),
            _ => t.delete_node(n, None),
        }
    }
    Ok(())
}

impl Ops {
    /// Changes a file's size, mode and modified time, as far as each is
    /// given. When its content has to be fetched first, nothing has been
    /// changed yet.
    fn do_setattr(
        &self,
        t: &mut Tree,
        ino: u64,
        mode: Option<u32>,
        size: Option<u64>,
        mtime: Option<TimeOrNow>,
    ) -> Result<FileAttr, Stop> {
        let Some(kind) = t.inodes.get(&ino).map(|i| i.kind) else {
            return Err(ENOENT.into());
        };
        // (a copy has the mode of its file)
        if matches!(kind, Kind::Conflict(_)) && mode.is_some() {
            return Err(EACCES.into());
        }
        // Someone else's to change: refused here, where it is made.
        if t.inodes[&ino].locked && (size.is_some() || mode.is_some() || mtime.is_some()) {
            return Err(EACCES.into());
        }
        if let Some(s) = size {
            self.truncate(t, ino, s)?;
        }
        if let Some(m) = mode {
            let p = (m & 0o7777) as u16;
            if t.inodes[&ino].local && t.inodes[&ino].kind != Kind::Symlink {
                if let Some(path) = t.local_path(ino) {
                    use std::os::unix::fs::PermissionsExt;
                    let r =
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(p.into()));
                    if let Err(e) = r {
                        return Err(errno("cannot change a file's mode", e).into());
                    }
                }
            }
            let i = t.inodes.get_mut(&ino).expect("ino");
            if p != i.perm {
                i.perm = p;
                i.ctime = SystemTime::now();
                if i.kind == Kind::File && !i.local {
                    i.dirty.mode = true;
                    t.touch();
                    t.note_place(ino);
                }
            }
        }
        if let Some(mt) = mtime {
            let when = match mt {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(x) => x,
            };
            if t.inodes[&ino].local {
                set_local_mtime(t, ino, when);
            }
            let i = t.inodes.get_mut(&ino).expect("ino");
            if !matches!(i.kind, Kind::Conflict(_)) && i.mtime != when {
                i.mtime = when;
                if i.kind == Kind::File && !i.local {
                    i.dirty.mtime = true;
                    t.touch();
                }
            }
        }
        Ok(self.attr(t, ino).ok_or(ENOENT)?)
    }

    /// Writes `data` at `offset`. When the content before it has to be
    /// fetched first, nothing has been written yet.
    fn do_write(&self, t: &mut Tree, ino: u64, offset: u64, data: &[u8]) -> Result<u32, Stop> {
        let i = t.inodes.get(&ino).ok_or(ENOENT)?;
        if i.locked {
            return Err(EACCES.into());
        }
        let st = self.stage(t, ino)?;
        st.write_all_at(data, offset)
            .map_err(|e| errno("cannot save a write", e))?;
        let i = t.inodes.get_mut(&ino).expect("ino");
        i.size = i.size.max(offset + data.len() as u64);
        i.wrote();
        i.last_write = Some(Instant::now());
        i.mtime = SystemTime::now();
        i.ctime = i.mtime;
        if !i.local {
            i.dirty.content = true;
            t.touch();
        }
        if !st.has_place() {
            t.note_place(ino);
        }
        Ok(data.len() as u32)
    }

    /// After a `.cardinalignore` changed here: local items it no longer
    /// names become synced.
    fn ignores_changed(&self, t: &mut Tree) {
        t.reevaluate(&self.d.store);
    }
}

impl Filesystem for CardinalFs {
    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let Ok(name) = name_str(name) else {
            return reply.error(ENOENT);
        };
        let mut t = lock(&self.tree);
        let Some(ino) = t.child(parent, name) else {
            return reply.error(ENOENT);
        };
        if let Some(i) = t.inodes.get_mut(&ino) {
            i.nlookup += 1;
        }
        match self.attr(&t, ino) {
            Some(a) => reply.entry(&TTL, &a, 0),
            None => reply.error(ENOENT),
        }
    }

    fn forget(&mut self, _req: &Request<'_>, ino: u64, nlookup: u64) {
        let mut t = lock(&self.tree);
        if let Some(i) = t.inodes.get_mut(&ino) {
            i.nlookup = i.nlookup.saturating_sub(nlookup);
        }
        t.gc(ino);
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        let t = lock(&self.tree);
        match self.attr(&t, ino) {
            Some(a) => reply.attr(&TTL, &a),
            None => reply.error(ENOENT),
        }
    }

    fn setattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<u64>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let mut t = lock(&self.tree);
        let done = |r: Result<FileAttr, c_int>| match r {
            Ok(a) => reply.attr(&TTL, &a),
            Err(e) => reply.error(e),
        };
        match self.do_setattr(&mut t, ino, mode, size, mtime) {
            Ok(a) => done(Ok(a)),
            Err(Stop::Errno(e)) => done(Err(e)),
            Err(Stop::Fetch(f)) => self.fetch_then(
                t,
                f,
                move |ops, t| ops.do_setattr(t, ino, mode, size, mtime),
                move |_, r| done(r),
            ),
        }
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        let t = lock(&self.tree);
        match t.inodes.get(&ino) {
            Some(i) if i.kind == Kind::Symlink => reply.data(i.target.as_bytes()),
            Some(_) => reply.error(EINVAL),
            None => reply.error(ENOENT),
        }
    }

    fn mknod(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        if mode & libc::S_IFMT != libc::S_IFREG {
            return reply.error(EPERM);
        }
        match self.new_child(parent, name, Kind::File, ((mode & !umask) & 0o7777) as u16) {
            Ok((_, a)) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        reply: ReplyEntry,
    ) {
        match self.new_child(parent, name, Kind::Dir, ((mode & !umask) & 0o7777) as u16) {
            Ok((_, a)) => reply.entry(&TTL, &a, 0),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.do_unlink(parent, name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        match self.do_rmdir(parent, name) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let Some(target) = target.to_str().map(str::to_owned) else {
            return reply.error(EINVAL);
        };
        match self.new_child(parent, link_name, Kind::Symlink, 0o777) {
            Ok((ino, _)) => {
                let mut t = lock(&self.tree);
                if t.inodes[&ino].local {
                    let r = t
                        .local_place(ino)
                        .and_then(|p| std::os::unix::fs::symlink(&target, p));
                    if let Err(e) = r {
                        t.detach(ino);
                        t.gc(ino);
                        return reply.error(errno("cannot keep a link on this device", e));
                    }
                }
                let i = t.inodes.get_mut(&ino).expect("new");
                i.size = target.len() as u64;
                i.target = target;
                let a = self.attr(&t, ino).expect("attr");
                reply.entry(&TTL, &a, 0)
            }
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let done = |r: Result<(), c_int>| match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        };
        let mut t = lock(&self.tree);
        match self.do_rename(&mut t, parent, name, newparent, newname, flags) {
            Ok(()) => done(Ok(())),
            Err(Stop::Errno(e)) => done(Err(e)),
            Err(Stop::Fetch(f)) => {
                let (name, newname) = (name.to_owned(), newname.to_owned());
                self.fetch_then(
                    t,
                    f,
                    move |ops, t| ops.do_rename(t, parent, &name, newparent, &newname, flags),
                    move |_, r| done(r),
                )
            }
        }
    }

    fn link(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        _newparent: u64,
        _newname: &OsStr,
        reply: ReplyEntry,
    ) {
        // Hard links do not exist in a files space; git falls back to
        // rename.
        reply.error(EPERM);
    }

    fn open(&mut self, _req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let write = flags & libc::O_ACCMODE != libc::O_RDONLY;
        let mut t = lock(&self.tree);
        let Some(i) = t.inodes.get(&ino) else {
            return reply.error(ENOENT);
        };
        match i.kind {
            Kind::Dir => return reply.error(EISDIR),
            _ if write && i.locked => return reply.error(EACCES),
            _ => {}
        }
        if write && flags & libc::O_TRUNC != 0 {
            match self.truncate(&mut t, ino, 0) {
                Ok(()) => {}
                Err(Stop::Errno(e)) => return reply.error(e),
                // (nothing is kept of the content, so nothing is fetched)
                Err(Stop::Fetch(_)) => return reply.error(EIO),
            }
        }
        let i = t.inodes.get_mut(&ino).expect("ino");
        i.opens += 1;
        if write {
            i.writers += 1;
        }
        // A local file stays readable while open, even once deleted.
        if i.local {
            if let Some(st) = &i.staged {
                if let Err(e) = st.keep_open() {
                    i.opens -= 1;
                    if write {
                        i.writers -= 1;
                    }
                    return reply.error(errno("cannot open a file", e));
                }
            }
        }
        drop(t);
        let fh = self.open_handle(ino, write);
        reply.opened(fh, 0);
    }

    fn create(
        &mut self,
        _req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let perm = ((mode & !umask) & 0o7777) as u16;
        match self.new_child(parent, name, Kind::File, perm) {
            Ok((ino, a)) => {
                let write = flags & libc::O_ACCMODE != libc::O_RDONLY;
                {
                    let mut t = lock(&self.tree);
                    let i = t.inodes.get_mut(&ino).expect("new");
                    i.opens += 1;
                    if write {
                        i.writers += 1;
                    }
                }
                let fh = self.open_handle(ino, write);
                reply.created(&TTL, &a, 0, fh, 0)
            }
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        let offset = offset.max(0) as u64;
        let (staged, content) = {
            let t = lock(&self.tree);
            let Some(i) = t.inodes.get(&ino) else {
                return reply.error(ENOENT);
            };
            (i.staged.clone(), i.content.clone())
        };
        if let Some(st) = staged {
            let mut buf = vec![0u8; size as usize];
            let mut got = 0usize;
            while got < buf.len() {
                match st.read_at(&mut buf[got..], offset + got as u64) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) => return reply.error(errno("cannot read a changed file", e)),
                }
            }
            return reply.data(&buf[..got]);
        }
        match content {
            None => reply.data(&[]),
            Some(Content::Inline(b)) => {
                let s = (offset as usize).min(b.len());
                let e = (s + size as usize).min(b.len());
                reply.data(&b[s..e])
            }
            Some(Content::Blob(r)) => {
                let Some(h) = self.handles.get(&fh) else {
                    return reply.error(EIO);
                };
                let slot = h.reader.clone();
                let store = self.d.store.clone();
                let fetcher = self.fetcher;
                let br = blob_ref(&r);
                self.d.rt.spawn_blocking(move || {
                    let mut g = slot.lock().unwrap_or_else(|e| e.into_inner());
                    if g.as_ref().is_none_or(|rd| rd.reference() != &br) {
                        *g = Some(BlobReader::new(store, fetcher, br));
                    }
                    let rd = g.as_mut().expect("reader");
                    match rd.read_range(offset, size as usize) {
                        Ok(b) => reply.data(&b),
                        Err(e) => {
                            tracing::warn!("cannot read a file: {e} (is a device with it online?)");
                            reply.error(EIO)
                        }
                    }
                });
            }
        }
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let offset = offset.max(0) as u64;
        let done = |r: Result<u32, c_int>| match r {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        };
        let mut t = lock(&self.tree);
        match self.do_write(&mut t, ino, offset, data) {
            Ok(n) => done(Ok(n)),
            Err(Stop::Errno(e)) => done(Err(e)),
            Err(Stop::Fetch(f)) => {
                let data = data.to_vec();
                self.fetch_then(
                    t,
                    f,
                    move |ops, t| ops.do_write(t, ino, offset, &data),
                    move |_, r| done(r),
                )
            }
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _lo: u64, reply: ReplyEmpty) {
        reply.ok();
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let h = self.handles.remove(&fh);
        let mut t = lock(&self.tree);
        if let Some(i) = t.inodes.get_mut(&ino) {
            i.opens = i.opens.saturating_sub(1);
            if i.opens == 0 {
                if let Some(st) = &i.staged {
                    st.close();
                }
            }
            let mut ignores = false;
            if h.as_ref().is_some_and(|h| h.write) {
                i.writers = i.writers.saturating_sub(1);
                ignores = i.name == IGNORE_FILE;
                if i.dirty.content {
                    // a closed file is quiet now
                    i.last_write = None;
                    t.touch();
                }
            }
            if ignores {
                self.ignores_changed(&mut t);
            }
        }
        t.gc(ino);
        let _ = h.map(|h| h.ino);
        reply.ok();
    }

    fn fsync(&mut self, _req: &Request<'_>, ino: u64, _fh: u64, _ds: bool, reply: ReplyEmpty) {
        // What is flushed survives a crash, as on any disk: the staging
        // file's data, then what is said of where it belongs, which a
        // restart takes it up from (`profiles.md#mapping-to-a-disk-guidance`).
        let st = lock(&self.tree)
            .inodes
            .get(&ino)
            .and_then(|i| i.staged.clone());
        if let Some(st) = st {
            if let Err(e) = st.sync_data() {
                return reply.error(errno("cannot flush a file", e));
            }
            if let Err(e) = lock(&self.tree).flushed(ino) {
                return reply.error(errno("cannot flush a file", e));
            }
        }
        reply.ok();
    }

    fn fsyncdir(&mut self, _req: &Request<'_>, _ino: u64, _fh: u64, _ds: bool, reply: ReplyEmpty) {
        // Renames of flushed files are durable from here.
        if let Err(e) = lock(&self.tree).say_places() {
            return reply.error(errno("cannot flush a folder", e));
        }
        reply.ok();
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        let t = lock(&self.tree);
        match t.inodes.get(&ino) {
            Some(i) if i.kind == Kind::Dir => reply.opened(0, 0),
            Some(_) => reply.error(ENOTDIR),
            None => reply.error(ENOENT),
        }
    }

    fn readdir(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        _fh: u64,
        offset: i64,
        mut reply: ReplyDirectory,
    ) {
        let t = lock(&self.tree);
        let Some(i) = t.inodes.get(&ino) else {
            return reply.error(ENOENT);
        };
        let mut entries: Vec<(u64, FileType, String)> = vec![
            (ino, FileType::Directory, ".".into()),
            (
                if i.parent == 0 { ino } else { i.parent },
                FileType::Directory,
                "..".into(),
            ),
        ];
        for (name, c) in &i.children {
            let k = match t.inodes.get(c).map(|x| x.kind) {
                Some(Kind::Dir) => FileType::Directory,
                Some(Kind::Symlink) => FileType::Symlink,
                Some(_) => FileType::RegularFile,
                None => continue,
            };
            entries.push((*c, k, name.clone()));
        }
        for (n, (ino, k, name)) in entries.into_iter().enumerate().skip(offset.max(0) as usize) {
            if reply.add(ino, (n + 1) as i64, k, &name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        let path =
            std::ffi::CString::new(self.d.paths.home.as_os_str().as_bytes()).unwrap_or_default();
        // SAFETY: statvfs fills the struct; the path is a valid C string.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        let ok = unsafe { libc::statvfs(path.as_ptr(), &mut s) } == 0;
        let n = lock(&self.tree).inodes.len() as u64;
        if ok {
            reply.statfs(
                s.f_blocks as u64,
                s.f_bfree as u64,
                s.f_bavail as u64,
                n + s.f_ffree as u64,
                s.f_ffree as u64,
                s.f_bsize as u32,
                255,
                s.f_frsize as u32,
            )
        } else {
            reply.statfs(0, 0, 0, n, 0, BLOCK as u32, 255, BLOCK as u32)
        }
    }

    fn access(&mut self, _req: &Request<'_>, ino: u64, _mask: i32, reply: ReplyEmpty) {
        if lock(&self.tree).inodes.contains_key(&ino) {
            reply.ok()
        } else {
            reply.error(ENOENT)
        }
    }
}

/// The inode of the root, for tests.
pub const ROOT: u64 = ROOT_INO;

#[cfg(test)]
mod tests {
    //! What the operations answer, called as the kernel's requests call
    //! them (`do_unlink`, `do_rmdir`, `do_rename` are the whole of each
    //! but the reply): what is someone else's to change is refused with
    //! `EACCES`, and a folder that holds something is `ENOTEMPTY`, in the
    //! order the checks are made (S6, S11).

    use super::*;
    use crate::core::Core;
    use crate::fs::tree::Snapshot;
    use cardinal_encoding::Record;
    use cardinal_space::files;
    use cardinal_space::{NodeKind, SpaceId, SpaceOp};

    /// A folder shared by two people, as the first sees it through a
    /// service in this process. The other has put in it `hers.txt`, which
    /// is theirs alone to change and has two versions (their two devices
    /// wrote at once), so a conflict copy is shown beside it. There is a
    /// folder `F` that holds only a node the view does not show, an empty
    /// folder `G`, and a file `mine.txt` anyone may change.
    struct Shared {
        fs: CardinalFs,
        d: Arc<Daemon>,
        rel: SpaceId,
        _dirs: [tempfile::TempDir; 2],
    }

    impl Shared {
        async fn new() -> Shared {
            let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
            let (paths, config) = crate::testing::set_up(dirs[0].path());
            let d = Daemon::start(paths.clone(), config).await.unwrap();
            let (theirs_at, _) = crate::testing::set_up(dirs[1].path());
            let keys = crate::keys::Keys::load_or_create(&theirs_at.device_key()).unwrap();
            let mut them = Core::load(&theirs_at, Arc::new(keys)).unwrap();
            let (mine, theirs) = (d.core().me().unwrap(), them.me().unwrap());
            let log = |c: &Core| c.identity.as_ref().unwrap().all_entries();
            let (my_log, their_log) = (log(&d.core()), log(&them));
            d.core().ingest_other(theirs, &their_log).unwrap();
            them.ingest_other(mine, &my_log).unwrap();
            let (rel, genesis) = them.create_relationship(&mine).unwrap();
            d.core().accept_relationship(&genesis, &theirs).unwrap();
            let kinds = files::Kinds::of(them.spaces[&rel].profile().unwrap());
            let file = |name: &str, bytes: &[u8]| {
                kinds.create_file(
                    ROOT_NODE,
                    name,
                    &Content::Inline(bytes.to_vec()),
                    0o644,
                    None,
                )
            };
            let plain = file("hers.txt", b"hers");
            let fields = plain.record().get(4).and_then(|v| v.as_record()).unwrap();
            let owned = fields
                .clone()
                .with(cardinal_space::state::AUTHOR_OWNED_FIELD, 1u64);
            let hers = SpaceOp::from_record(plain.record().clone().with(4, owned));
            let ops = vec![
                hers,
                file("mine.txt", b"mine"),
                kinds.create_folder(ROOT_NODE, "F"),
                kinds.create_folder(ROOT_NODE, "G"),
            ];
            let (made, _) = them.write_entry(&rel, ops).unwrap();
            let (hers, f) = (files::created_node(&made, 0), files::created_node(&made, 2));
            let other =
                SpaceOp::create(NodeKind::Uint(99), f, "theirs", Record::new().with(1, 7u32));
            them.write_entry(&rel, vec![other]).unwrap();
            let one = files::set_content(hers, &Content::Inline(b"one".to_vec()));
            let two = files::set_content(hers, &Content::Inline(b"two".to_vec()));
            let (first, _) = them.write_entry(&rel, vec![one]).unwrap();
            them.write_entry_concurrent(&rel, &[first], vec![two])
                .unwrap();
            let all: Vec<Vec<u8>> = {
                let sp = them.spaces[&rel].space.as_ref().unwrap();
                sp.sealed_entries().map(|(_, s)| s.encode()).collect()
            };
            d.core().ingest_space(rel, &all).unwrap();
            std::fs::create_dir_all(paths.staging()).unwrap();
            let mut tree = Tree::new(paths.staging(), paths.local());
            {
                let core = d.core();
                let h = &core.spaces[&rel];
                let sp = h.space.as_ref().unwrap();
                let snap = Snapshot::take_as(sp, h.version, &core.device_names(), core.me());
                tree.apply(&snap);
            }
            let fs = CardinalFs::new(d.clone(), Arc::new(Mutex::new(tree)));
            Shared {
                fs,
                d,
                rel,
                _dirs: dirs,
            }
        }

        /// The name of the conflict copy shown beside `hers.txt`.
        fn copy(&self) -> String {
            let t = lock(&self.fs.tree);
            let root = &t.inodes[&ROOT_INO];
            let mut copies = root.children.iter();
            let copy = copies.find(|(_, ino)| matches!(t.inodes[*ino].kind, Kind::Conflict(_)));
            copy.expect("a conflict copy is shown").0.clone()
        }

        fn names(&self) -> Vec<String> {
            let t = lock(&self.fs.tree);
            t.inodes[&ROOT_INO].children.keys().cloned().collect()
        }

        fn unlink(&mut self, name: &str) -> Result<(), c_int> {
            self.fs.do_unlink(ROOT_INO, OsStr::new(name))
        }

        fn rmdir(&mut self, name: &str) -> Result<(), c_int> {
            self.fs.do_rmdir(ROOT_INO, OsStr::new(name))
        }

        fn rename(&mut self, from: &str, to: &str) -> Result<(), c_int> {
            let (from, to) = (OsStr::new(from), OsStr::new(to));
            let mut t = lock(&self.fs.tree);
            let r = self.fs.do_rename(&mut t, ROOT_INO, from, ROOT_INO, to, 0);
            r.map_err(|e| match e {
                Stop::Errno(e) => e,
                Stop::Fetch(_) => panic!("nothing here is to be fetched"),
            })
        }

        /// Whether anything waits to be written for what was done.
        fn pending(&self) -> bool {
            let t = lock(&self.fs.tree);
            !t.deleted.is_empty() || !t.settle.is_empty() || t.has_committable()
        }
    }

    const ROOT_NODE: cardinal_space::NodeId = cardinal_space::ROOT;

    #[tokio::test(flavor = "multi_thread")]
    async fn what_is_someone_elses_to_change_is_refused_where_it_is_asked() {
        let mut s = Shared::new().await;
        let copy = s.copy();
        let before = s.names();
        // Removing their file, or the copy of it, which would settle
        // their conflict.
        assert_eq!(s.unlink("hers.txt"), Err(EACCES));
        assert_eq!(s.unlink(&copy), Err(EACCES));
        // Moving it, or putting something in its place.
        assert_eq!(s.rename("hers.txt", "ours.txt"), Err(EACCES));
        assert_eq!(s.rename("mine.txt", "hers.txt"), Err(EACCES));
        // S6. Renaming the copy onto the file picks that version: the
        // check that the file is theirs came after this was taken.
        assert_eq!(s.rename(&copy, "hers.txt"), Err(EACCES));
        // Nor does the copy move away, which deletes that version (D383),
        // and nothing is saved over it.
        assert_eq!(s.rename(&copy, "a copy.txt"), Err(EACCES));
        assert_eq!(s.rename("mine.txt", &copy), Err(EACCES));
        assert_eq!(s.names(), before);
        assert!(!s.pending(), "something of it was taken up");
        // What anyone may change is changed.
        assert_eq!(s.rename("mine.txt", "ours.txt"), Ok(()));
        assert_eq!(s.unlink("ours.txt"), Ok(()));
        assert!(s.pending());
        let _ = (&s.d, s.rel);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_that_holds_something_is_not_removed_or_replaced() {
        let mut s = Shared::new().await;
        // `F` lists nothing, and holds a node of a kind not shown.
        assert_eq!(s.rmdir("F"), Err(ENOTEMPTY));
        assert_eq!(s.rename("G", "F"), Err(ENOTEMPTY));
        assert_eq!(s.rmdir("hers.txt"), Err(ENOTDIR));
        assert_eq!(s.unlink("F"), Err(EISDIR));
        assert_eq!(s.rmdir("nothing"), Err(ENOENT));
        assert!(!s.pending());
        // An empty one is replaced, and removed.
        assert_eq!(s.rename("F", "G"), Ok(()));
        assert_eq!(s.rmdir("G"), Err(ENOTEMPTY));
        assert!(s.names().contains(&"G".to_owned()) && !s.names().contains(&"F".to_owned()));
    }
}
