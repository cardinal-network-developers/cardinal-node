//! The files space as a folder, through FUSE.
//!
//! Mounting needs `/dev/fuse` and `fusermount3` (package `fuse3`); no
//! libfuse headers or library are linked.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cardinal_space::SpaceId;
use fuser::MountOption;

use super::bare::Bare;
use super::commit;
use super::onefs::{self, OneFs, Part, Parts};
use super::tree::{lock, Inval, Snapshot, Tree};
use crate::daemon::Daemon;

/// The one folder, mounted (`fs/onefs.rs`).
pub struct Mounted {
    session: Option<fuser::BackgroundSession>,
    parts: Arc<Mutex<Parts>>,
    /// Stops applying changes from other devices.
    stop: Arc<AtomicBool>,
    d: Arc<Daemon>,
    /// Where.
    pub path: PathBuf,
}

impl Mounted {
    /// Commits what is pending now in every space shown (for `cardinal
    /// flush` and shutdown).
    pub fn flush(&self) -> anyhow::Result<usize> {
        let parts: Vec<(Arc<Mutex<Tree>>, SpaceId)> = onefs::lock(&self.parts)
            .parts
            .values()
            .map(|p| (p.tree.clone(), p.space))
            .collect();
        let mut n = 0;
        for (tree, space) in parts {
            n += commit::commit(&self.d, &tree, &space)?;
        }
        Ok(n)
    }

    /// [`Self::flush`], with the files still being written too: for a person
    /// who says "now". A program's close reaches the folder a moment after
    /// the program goes on, so what it just wrote may still look open.
    pub fn flush_now(&self) -> anyhow::Result<usize> {
        for p in onefs::lock(&self.parts).parts.values() {
            let mut t = lock(&p.tree);
            for i in t.inodes.values_mut() {
                i.last_write = None;
            }
        }
        self.flush()
    }

    /// Commits pending changes and unmounts.
    pub fn unmount(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let schedulers: Vec<_> = {
            let mut g = onefs::lock(&self.parts);
            g.parts.values_mut().filter_map(Part::stop).collect()
        };
        for h in schedulers {
            let _ = h.join();
        }
        if let Err(e) = self.flush_now() {
            tracing::error!("could not save the last changes: {e:#}");
        }
        // What is still not committed is kept for the next start, as a
        // disk keeps what was written before an unmount. From here nothing
        // more is taken.
        let trees: Vec<Arc<Mutex<Tree>>> = {
            let g = onefs::lock(&self.parts);
            g.parts.values().map(|p| p.tree.clone()).collect()
        };
        for tree in trees {
            commit::keep_waiting(&tree, true);
            let mut t = lock(&tree);
            if let Err(e) = t.say_places() {
                tracing::warn!("cannot note where files not saved yet belong: {e}");
            }
            t.close();
        }
        drop(self.session.take());
        tracing::info!("unmounted {}", self.path.display());
    }

    /// The tree of the person's own files.
    pub fn tree(&self) -> Arc<Mutex<Tree>> {
        onefs::lock(&self.parts).parts[&0].tree.clone()
    }

    /// How many changes are not saved because an entry was not accepted:
    /// what is kept on this device and waits, and what was undone.
    pub fn refused_count(&self) -> usize {
        let parts = onefs::lock(&self.parts);
        let each = parts.parts.values().map(|p| lock(&p.tree).refused_count());
        each.sum()
    }

    /// How many of those were deletions or choices between two versions,
    /// which are undone: nothing of them is kept.
    pub fn undone_count(&self) -> usize {
        let parts = onefs::lock(&self.parts);
        let each = parts.parts.values().map(|p| lock(&p.tree).undone);
        each.sum()
    }

    /// How many files that a crash left were set aside at this start.
    pub fn recovered_count(&self) -> usize {
        let parts = onefs::lock(&self.parts);
        let each = parts.parts.values().map(|p| lock(&p.tree).recovered);
        each.sum()
    }

    /// Whether any space shown has changes not yet committed.
    pub fn has_pending(&self) -> bool {
        onefs::lock(&self.parts)
            .parts
            .values()
            .any(|p| lock(&p.tree).has_pending())
    }
}

/// Whether FUSE can be used here.
pub fn available() -> Result<(), String> {
    if !Path::new("/dev/fuse").exists() {
        return Err("/dev/fuse does not exist (is the fuse kernel module loaded?)".into());
    }
    let found = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("fusermount3").exists()))
        .unwrap_or(false);
    if !found {
        return Err("fusermount3 is not installed (install the `fuse3` package)".into());
    }
    Ok(())
}

fn unmount_stale(path: &Path) {
    // A daemon that died leaves "Transport endpoint is not connected".
    if let Err(e) = std::fs::metadata(path) {
        if e.raw_os_error() == Some(libc::ENOTCONN) {
            tracing::info!("cleaning up a stale mount at {}", path.display());
            let _ = std::process::Command::new("fusermount3")
                .arg("-u")
                .arg("-z")
                .arg(path)
                .status();
        }
    }
}

/// What a folder holds, by the first few names, or `None` if nothing.
fn what_is_in(path: &Path) -> std::io::Result<Option<String>> {
    let entries = std::fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
    let mut names: Vec<_> = entries.iter().map(|e| e.file_name()).collect();
    names.sort();
    let shown: Vec<_> = names.iter().take(3).map(|n| format!("{n:?}")).collect();
    let more = match names.len() - shown.len() {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Ok((!shown.is_empty()).then(|| shown.join(", ") + &more))
}

/// Brings the tree up to date with the space and tells the kernel.
pub fn refresh(
    d: &Daemon,
    tree: &Mutex<Tree>,
    space: &SpaceId,
    notifier: Option<&fuser::Notifier>,
) {
    let invals = {
        let core = d.core();
        let Some(h) = core.spaces.get(space) else {
            return;
        };
        let Some(sp) = h.space.as_ref() else {
            return;
        };
        let mut t = lock(tree);
        // what the committer applied
        let mut invals = std::mem::take(&mut t.pending_inval);
        let names = core.device_names();
        if t.applied_version != h.version || t.applied_names != names {
            let snap = Snapshot::take_as(sp, h.version, &names, core.me());
            invals.extend(t.apply(&snap));
            // A `.cardinalignore` that changed elsewhere may no longer name
            // what is local here.
            if t.ignore_seen.as_ref() != Some(&t.ignore_texts(&d.store)) {
                t.reevaluate(&d.store);
            }
        }
        invals
    };
    if let Some(n) = notifier {
        for i in invals {
            let _ = match i {
                Inval::Entry(p, name) => n.inval_entry(p, std::ffi::OsStr::new(&name)),
                Inval::Inode(ino) => n.inval_inode(ino, 0, 0),
            };
        }
    }
}

/// Mounts the one folder at `path`: the files space at its root, and each
/// relationship's shared folder beside it (`onefolder.rs`).
pub fn mount(d: Arc<Daemon>, space: SpaceId, path: &Path) -> anyhow::Result<Mounted> {
    available().map_err(|e| anyhow::anyhow!(e))?;
    unmount_stale(path);
    std::fs::create_dir_all(path)?;
    if let Some(held) = what_is_in(path)? {
        anyhow::bail!(
            "{} holds something that is not in Cardinal: {held}. Move it somewhere else, or \
             choose another folder for your files.",
            path.display()
        );
    }
    let bare = Bare::open(path)?;
    // from before the space is read: a change that arrives while mounting is
    // shown too, not only once something else changes
    let mut changed = d.changed.subscribe();
    let parts = Arc::new(Mutex::new(Parts::new(Part::open(&d, 0, space, None))));
    onefs::update(&d, &parts);
    let fs = OneFs::new(d.clone(), parts.clone());
    let opts = [
        MountOption::FSName("cardinal".into()),
        MountOption::Subtype("cardinal".into()),
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::RW,
    ];
    let session = match fuser::Session::new(fs, path, &opts) {
        Ok(session) => session,
        Err(e) => {
            bare.leave();
            anyhow::bail!("mount failed: {e}");
        }
    };
    if let Err(e) = bare.close(&d.paths) {
        tracing::warn!(
            "{} cannot be made read-only for while your files are not shown there: {e}. What a \
             program saves in it then stays on this computer, and is in the way of showing them",
            path.display()
        );
    }
    let notifier = session.notifier();
    let bg = session.spawn()?;
    let stop = Arc::new(AtomicBool::new(false));
    // Apply changes from other devices as they arrive, and show
    // relationships as they come and change.
    {
        let (d2, parts2, stop2) = (d.clone(), parts.clone(), stop.clone());
        d.rt.spawn(async move {
            let notifier = Arc::new(notifier);
            loop {
                if changed.changed().await.is_err() || stop2.load(Ordering::Relaxed) {
                    break;
                }
                let (d3, p3, n3) = (d2.clone(), parts2.clone(), notifier.clone());
                let _ = tokio::task::spawn_blocking(move || {
                    let invals = onefs::update(&d3, &p3);
                    let each: Vec<(Arc<Mutex<Tree>>, SpaceId)> = onefs::lock(&p3)
                        .parts
                        .values()
                        .map(|p| (p.tree.clone(), p.space))
                        .collect();
                    for (tree, space) in each {
                        refresh(&d3, &tree, &space, Some(&n3));
                    }
                    for i in invals {
                        if let Inval::Entry(p, name) = i {
                            let _ = n3.inval_entry(p, std::ffi::OsStr::new(&name));
                        }
                    }
                })
                .await;
            }
        });
    }
    Ok(Mounted {
        session: Some(bg),
        parts,
        stop,
        d,
        path: path.to_path_buf(),
    })
}
