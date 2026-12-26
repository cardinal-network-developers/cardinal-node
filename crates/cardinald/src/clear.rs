//! Removing what the node wrote in a data directory (`cardinal2 clear`), so
//! that a device can start again in the same place.
//!
//! It works on a store of any format, because it parses none of it: it
//! counts files and removes them by name. The names are those of
//! [`IN_HOME`], with what happens to each, and the node makes no path in
//! the directory that is not on it. It removes this device's keys,
//! the identity log, the spaces, the objects, files being written, other
//! people's logs, the mailbox, contacts' pictures, the state files and the
//! format marker. It removes what this device stores for contacts, sealed:
//! that is theirs, and may be the only copy away from their own devices, so
//! the person is told of it first ([`Found::stored`]). It
//! leaves `config.toml`, the note of which folder is read-only while no
//! files are shown in it (`fs/bare.rs`), and anything in the directory that the node did
//! not write. It leaves the files kept on this device only (`local/`,
//! `local-shared/`), which are the person's own and exist nowhere else,
//! unless it is told to remove them too.

use std::io;
use std::path::{Path, PathBuf};

use crate::fs::staging::PLACE;
use crate::paths::{Clears, Paths, IN_HOME};

/// What `clear` does with something in the data directory: what
/// [`IN_HOME`] says of each.
fn all(what: Clears) -> impl Iterator<Item = &'static str> {
    let of = move |(n, c): &'static (&'static str, Clears)| (*c == what).then_some(*n);
    IN_HOME.iter().filter_map(of)
}

/// What is in a data directory, counted without reading any of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Whether this device's keys or an identity log are there.
    pub identity: bool,
    /// How many spaces.
    pub spaces: u64,
    /// How many objects, and their bytes.
    pub objects: (u64, u64),
    /// How many files being written that were never saved, and their bytes.
    pub staged: (u64, u64),
    /// How many files kept on this device only, and their bytes.
    pub local: (u64, u64),
    /// How many people this device keeps sealed pieces for, and their
    /// bytes.
    pub stored: (u64, u64),
    /// Whether anything else the node wrote is there.
    pub other: bool,
}

impl Found {
    /// Whether there is anything to remove.
    pub fn anything(&self, including_local: bool) -> bool {
        self.identity
            || self.spaces > 0
            || self.objects.0 > 0
            || self.staged.0 > 0
            || self.stored.0 > 0
            || self.other
            || (including_local && self.local.0 > 0)
    }
}

/// Counts the regular files beneath `dir`, and their bytes. A link is
/// counted and never followed.
fn count(dir: &Path) -> (u64, u64) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return (0, 0);
    };
    let (mut files, mut bytes) = (0, 0);
    for e in rd.flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => {
                let (f, b) = count(&e.path());
                files += f;
                bytes += b;
            }
            // (says where the staging file beside it belongs)
            Ok(_) if e.file_name().to_string_lossy().ends_with(PLACE) => {}
            Ok(_) => {
                files += 1;
                bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
            }
            Err(_) => {}
        }
    }
    (files, bytes)
}

/// The folders in `dir`.
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let dirs = entries.filter(|e| e.file_type().is_ok_and(|t| t.is_dir()));
    dirs.map(|e| e.path()).collect()
}

fn exists(p: &Path) -> bool {
    p.symlink_metadata().is_ok()
}

/// What `cardinal2 clear` would find in a data directory.
pub fn found(paths: &Paths) -> Found {
    let home = &paths.home;
    let entries = |dir: PathBuf| {
        std::fs::read_dir(dir)
            .map(|rd| rd.flatten().count() as u64)
            .unwrap_or(0)
    };
    let local = all(Clears::Asked).map(|d| count(&home.join(d)));
    let local = local.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    // `stored/<person>/<set>/objects` (`stored.rs`)
    let stored = subdirs(&paths.stored()).iter().fold((0, 0), |sum, who| {
        let sets = subdirs(who);
        let bytes: u64 = sets.iter().map(|s| count(&s.join("objects")).1).sum();
        (sum.0 + u64::from(bytes > 0), sum.1 + bytes)
    });
    let mut any = all(Clears::Folder).chain(all(Clears::File));
    Found {
        identity: exists(&paths.device_key()) || exists(&paths.identity_log()),
        spaces: entries(paths.spaces()),
        objects: count(&paths.blobs().join("objects")),
        staged: count(&paths.staging()),
        local,
        stored,
        other: any.any(|n| !["device.key", "identity.log"].contains(&n) && exists(&home.join(n))),
    }
}

fn remove(p: &Path) -> io::Result<()> {
    let gone = |r: io::Result<()>| match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    };
    match p.symlink_metadata() {
        Ok(m) if m.is_dir() => gone(std::fs::remove_dir_all(p)),
        Ok(_) => gone(std::fs::remove_file(p)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Removes what the node wrote in a data directory, unless a service is
/// running on it: this takes the directory as a service does
/// ([`crate::lock`]) and holds it until it is done.
///
/// The marker goes first and the identity log last. If this is interrupted
/// the directory still holds an identity and has no marker, so nothing
/// opens it as it is, and running this again finishes the job.
pub fn clear(paths: &Paths, including_local: bool) -> io::Result<()> {
    if !paths.home.is_dir() {
        return Ok(());
    }
    let Some(lock) = crate::lock::take(paths)? else {
        let running = "a Cardinal service is running on this data";
        return Err(io::Error::new(io::ErrorKind::ResourceBusy, running));
    };
    let home = &paths.home;
    let tmp = |p: &Path| p.with_extension("tmp");
    let marker = crate::format::marker(paths);
    remove(&marker)?;
    remove(&tmp(&marker))?;
    for d in all(Clears::Folder) {
        remove(&home.join(d))?;
    }
    if including_local {
        for d in all(Clears::Asked) {
            remove(&home.join(d))?;
        }
    }
    for name in std::fs::read_dir(home)?.flatten().map(|e| e.file_name()) {
        let numbered = |n: &str| n.starts_with("identity.log.damaged-");
        if name.to_str().is_some_and(numbered) {
            remove(&home.join(name))?;
        }
    }
    let last = [paths.device_key(), paths.identity_log()];
    let files = all(Clears::File).map(|f| home.join(f));
    for f in files.filter(|f| !last.contains(f)).chain(last.clone()) {
        remove(&tmp(&f))?;
        remove(&f)?;
    }
    drop(lock);
    // The lock is a file only on Windows. On Unix the directory itself was
    // held and nothing called `lock` is the node's: it stays (S8).
    #[cfg(windows)]
    remove(&crate::lock::file(paths))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::format::{self, Store};

    /// A data directory with one of everything in it.
    fn full() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::at(dir.path());
        let home = &paths.home;
        let put = |rel: &str, bytes: &[u8]| {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        };
        put("device.key", b"key");
        put("identity.log", b"log");
        put("format", b"3\n");
        put("spaces/aa/entries.log", b"entries");
        put("spaces/aa/epochs.json", b"{}");
        put("spaces/bb/entries.log", b"entries");
        put("blobs/objects/ab/cd/abcd", &[0; 10]);
        put("blobs/objects/ab/ce/abce", &[0; 20]);
        put("blobs/tmp/1-2-3", b"half");
        put("staging/1-1", &[0; 7]);
        put("others/cc", b"log");
        put("mailbox/state.json", b"{}");
        put("mailbox/1", b"envelope");
        put("stored/aa/state", &[0; 3]);
        put("stored/aa/cc/objects/ab/cd/abcd", &[0; 9]);
        put("local/notes/draft.txt", &[0; 5]);
        put("local-shared/Bo/todo.txt", &[0; 6]);
        // and of everything else on the list something
        for (name, clears) in IN_HOME {
            if !home.join(name).exists() && *name != "lock" {
                match clears {
                    Clears::Folder => put(&format!("{name}/x"), b"x"),
                    _ => put(name, b"{}"),
                }
            }
        }
        put("peers.tmp", b"{");
        put("config.toml", b"[daemon]\nname = \"here\"\n");
        put("mine.txt", b"not the node's");
        (dir, paths)
    }

    fn names(home: &Path) -> Vec<String> {
        let rd = std::fs::read_dir(home).unwrap();
        let mut all: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        all.sort();
        all
    }

    #[test]
    fn it_says_what_is_there_without_reading_it() {
        let (_dir, paths) = full();
        let f = found(&paths);
        let all = Found {
            identity: true,
            spaces: 2,
            objects: (2, 30),
            staged: (1, 7),
            local: (2, 11),
            stored: (1, 9),
            other: true,
        };
        assert_eq!(f, all);
        assert!(f.anything(false));
        // nothing was touched: all but `lock`, `peers.tmp` and `mine.txt`
        assert_eq!(names(&paths.home).len(), IN_HOME.len() + 1);
        let empty = tempfile::tempdir().unwrap();
        let none = found(&Paths::at(empty.path()));
        assert_eq!(none, Found::default());
        assert!(!none.anything(true));
        // a directory with only someone's own files in it
        std::fs::create_dir_all(empty.path().join("local")).unwrap();
        std::fs::write(empty.path().join("local/x"), b"mine").unwrap();
        let only = found(&Paths::at(empty.path()));
        assert!(!only.anything(false) && only.anything(true));
    }

    #[test]
    fn it_removes_what_the_node_wrote_and_nothing_else() {
        let (_dir, paths) = full();
        clear(&paths, false).unwrap();
        assert_eq!(
            names(&paths.home),
            [
                "closed-folder",
                "config.toml",
                "local",
                "local-shared",
                "mine.txt"
            ]
        );
        assert!(paths.home.join("local/notes/draft.txt").exists());
        assert!(paths.home.join("local-shared/Bo/todo.txt").exists());
        // the settings are as they were
        assert_eq!(Config::load(&paths.config()).unwrap().name, "here");
        // and it is no store any more: a device can be set up here again
        assert_eq!(format::of(&paths), Store::Empty);
        assert!(!found(&paths).anything(false));
        // again changes nothing
        clear(&paths, false).unwrap();
        assert_eq!(names(&paths.home).len(), 5);
    }

    /// Q9 of the D148 round: the names others gave themselves that this
    /// device saw say whom its person has seen, and go with the rest, a
    /// write cut short with them.
    #[test]
    fn who_this_device_has_seen_goes_too() {
        let (_dir, paths) = full();
        std::fs::write(paths.home.join("names-seen.tmp"), b"half").unwrap();
        assert!(paths.names_seen().exists());
        clear(&paths, false).unwrap();
        assert!(!paths.names_seen().exists(), "names-seen survived a clear");
        assert!(!paths.home.join("names-seen.tmp").exists());
    }

    /// What the host names this device dialled resolved to says whom it
    /// reached and where, and goes with the rest, a write cut short with
    /// it.
    #[test]
    fn where_names_resolved_goes_too() {
        let (_dir, paths) = full();
        std::fs::write(paths.resolved(), b"{}").unwrap();
        std::fs::write(paths.home.join("resolved.tmp"), b"{").unwrap();
        clear(&paths, false).unwrap();
        assert!(!paths.resolved().exists(), "resolved.json survived a clear");
        assert!(!paths.home.join("resolved.tmp").exists());
    }

    /// A damaged identity log is set aside beside it, with a number from the
    /// second on, and says who this person is as the log does.
    #[test]
    fn a_damaged_identity_log_goes_too() {
        let (_dir, paths) = full();
        std::fs::write(paths.home.join("identity.log.damaged-2"), b"log").unwrap();
        clear(&paths, false).unwrap();
        let left = names(&paths.home);
        assert!(
            !left.iter().any(|n| n.starts_with("identity.log")),
            "{left:?}"
        );
    }

    /// S8. On Unix the directory itself is held and no `lock` file is ever
    /// made: something called `lock` there is not the node's, and stays.
    #[cfg(unix)]
    #[test]
    fn something_called_lock_is_not_the_nodes_here() {
        let (_dir, paths) = full();
        let kept = paths.home.join("lock/keep.txt");
        std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
        std::fs::write(&kept, b"mine").unwrap();
        clear(&paths, true).unwrap();
        assert!(kept.exists(), "a folder called lock was removed");
        assert_eq!(
            names(&paths.home),
            ["closed-folder", "config.toml", "lock", "mine.txt"]
        );
        let (_dir, paths) = full();
        std::fs::write(paths.home.join("lock"), b"mine").unwrap();
        clear(&paths, true).unwrap();
        assert!(
            paths.home.join("lock").exists(),
            "a file called lock was removed"
        );
    }

    #[test]
    fn the_persons_own_files_go_only_when_asked() {
        let (_dir, paths) = full();
        clear(&paths, true).unwrap();
        assert_eq!(
            names(&paths.home),
            ["closed-folder", "config.toml", "mine.txt"]
        );
    }

    #[test]
    fn a_store_of_any_format_is_cleared() {
        // What 0.1.12 left: no marker, and nothing this version can parse.
        let (_dir, paths) = full();
        std::fs::remove_file(format::marker(&paths)).unwrap();
        std::fs::write(paths.identity_log(), [0xff; 64]).unwrap();
        assert_eq!(format::of(&paths), Store::Other(Some(1)));
        assert_eq!(found(&paths).spaces, 2);
        clear(&paths, false).unwrap();
        assert_eq!(format::of(&paths), Store::Empty);
        // One from a version yet to come.
        let (_dir, paths) = full();
        std::fs::write(format::marker(&paths), b"9\n").unwrap();
        clear(&paths, false).unwrap();
        assert_eq!(format::of(&paths), Store::Empty);
    }

    #[test]
    fn interrupted_it_leaves_a_directory_that_nothing_opens() {
        // The marker goes first and the identity log last: whatever is
        // left between the two is refused, and clearing again finishes.
        let (_dir, paths) = full();
        std::fs::remove_file(format::marker(&paths)).unwrap();
        std::fs::remove_dir_all(paths.spaces()).unwrap();
        std::fs::remove_dir_all(paths.blobs()).unwrap();
        std::fs::remove_file(paths.device_key()).unwrap();
        assert_eq!(format::of(&paths), Store::Other(Some(1)));
        assert!(format::check(&paths).is_err());
        clear(&paths, false).unwrap();
        assert_eq!(format::of(&paths), Store::Empty);
    }
}
