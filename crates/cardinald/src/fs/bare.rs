//! The folder underneath the mount, as it is while no files are shown in it.
//!
//! A program that saves there while the service is stopped, for an update
//! say, would write a file no other device gets, and the folder could not be
//! mounted again, not being empty. So once the files are shown, the folder
//! beneath them is made read-only for its owner, and stays so after a stop,
//! a kill or `cardinal2 unmount`: the program says at once that it cannot
//! save. It is made writable just before the next mount, which `fusermount3`
//! asks for, when the files are shown somewhere else, and when Cardinal is
//! uninstalled or an older version put back (`cardinal-update`'s
//! `folder.rs`). `closed-folder` in the data directory names it.

use std::fs::{File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cardinal_update::folder::{make_writable, noted};

use crate::paths::{write_private, Paths};

/// The owner's permission to write, which is all that is taken away.
const WRITE: u32 = 0o200;

/// A folder about to be mounted on, held open from before, so that it can
/// be reached while the mount hides it.
pub struct Bare {
    dir: File,
    path: PathBuf,
    /// Its permissions as they were found.
    was: u32,
}

impl Bare {
    /// Holds the folder at `path`, which nothing is mounted on, and makes
    /// it writable.
    pub fn open(path: &Path) -> io::Result<Bare> {
        let dir = File::open(path)?;
        let was = dir.metadata()?.permissions().mode() & 0o7777;
        if was & WRITE == 0 {
            // where this fails, mounting says why
            let _ = dir.set_permissions(Permissions::from_mode(was | WRITE));
        }
        let path = std::fs::canonicalize(path)?;
        Ok(Bare { dir, path, was })
    }

    /// Nothing was mounted: as it was found.
    pub fn leave(self) {
        if self.was & WRITE == 0 {
            let _ = self.dir.set_permissions(Permissions::from_mode(self.was));
        }
    }

    /// The files are shown over it: it is read-only from here on, and the
    /// one that was before, if another, is not any more. Noted first, so
    /// that no folder is read-only that nothing knows of.
    pub fn close(self, paths: &Paths) -> io::Result<()> {
        let note = paths.closed_folder();
        if let Some(before) = noted(&note).filter(|b| *b != self.path) {
            if let Err(e) = make_writable(&before) {
                tracing::warn!("cannot make {} writable again: {e}", before.display());
            }
        }
        write_private(&note, self.path.as_os_str().as_bytes(), 0o600)?;
        let mode = self.was & !WRITE;
        self.dir.set_permissions(Permissions::from_mode(mode))?;
        // a file system without permissions may say yes and do nothing
        if self.dir.metadata()?.permissions().mode() & WRITE != 0 {
            return Err(io::Error::other("this file system does not keep it"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(p: &Path) -> u32 {
        p.metadata().unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn one_folder_at_a_time_is_read_only() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::at(&root.path().join("home"));
        std::fs::create_dir(&paths.home).unwrap();
        let [one, two] = ["one", "two"].map(|n| root.path().join(n));
        for p in [&one, &two] {
            std::fs::create_dir(p).unwrap();
            std::fs::set_permissions(p, Permissions::from_mode(0o750)).unwrap();
        }
        Bare::open(&one).unwrap().close(&paths).unwrap();
        assert_eq!(mode(&one), 0o550);
        // writable for the next mount, and as before where that fails
        let held = Bare::open(&one).unwrap();
        assert_eq!(mode(&one), 0o750);
        held.leave();
        assert_eq!(mode(&one), 0o550);
        Bare::open(&two).unwrap().close(&paths).unwrap();
        assert_eq!((mode(&one), mode(&two)), (0o750, 0o550));
        // nothing is done to a folder that was never mounted on
        std::fs::set_permissions(&one, Permissions::from_mode(0o700)).unwrap();
        Bare::open(&one).unwrap().leave();
        assert_eq!(mode(&one), 0o700);
    }

    /// `/proc` keeps no change of permissions, whoever asks.
    #[test]
    fn one_that_keeps_no_permissions_is_said() {
        let root = tempfile::tempdir().unwrap();
        let paths = Paths::at(root.path());
        let held = Bare::open(Path::new("/proc/self/task")).unwrap();
        assert!(held.close(&paths).is_err());
    }
}
