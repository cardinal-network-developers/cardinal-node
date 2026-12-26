//! Files in one folder and nowhere else. Whoever made the folder is a stranger,
//! and an agent has written in it: so every step of a path is opened by itself,
//! no link is followed, and only ordinary files are read.

use crate::Res;
use nix::dir::Dir;
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, AtFlags, OFlag};
use nix::sys::stat::{fstat, fstatat, mkdirat, Mode, SFlag};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The most names that are looked at in one folder.
const MOST_NAMES: usize = 10_000;

#[derive(Debug)]
pub(crate) struct Safe {
    root: OwnedFd,
    /// As the person gave it, for what is shown.
    pub shown: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum What {
    File,
    Folder,
    Link,
    Other,
}

fn said(rel: &str) -> impl Fn(Errno) -> String + '_ {
    move |e| match e {
        Errno::ELOOP | Errno::EMLINK => format!("{rel} is a link, and no link is followed here."),
        Errno::ENOTDIR => format!("{rel} leads through what is no folder, or a link."),
        e => format!("{rel} cannot be opened: {}.", e.desc()),
    }
}

/// The names a path has, each a plain one.
fn names(rel: &str) -> Res<Vec<&str>> {
    let all: Vec<&str> = rel.split('/').collect();
    let plain = |n: &&str| !n.is_empty() && *n != "." && *n != ".." && !n.contains('\0');
    match all.iter().all(plain) {
        true => Ok(all),
        false => Err(format!("{rel} is no path in this folder.")),
    }
}

impl Safe {
    /// The folder itself is one the person named, and may be a link.
    pub fn open(path: &Path) -> Res<Safe> {
        let how = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let fd = nix::fcntl::open(path, how, Mode::empty())
            .map_err(|e| format!("{} cannot be opened: {}.", path.display(), e.desc()))?;
        Ok(Safe {
            // it was opened just now, and is nobody else's
            root: unsafe { OwnedFd::from_raw_fd(fd) },
            shown: path.to_owned(),
        })
    }

    fn at(from: &OwnedFd, name: &str, how: OFlag) -> Result<OwnedFd, Errno> {
        let how = how | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = openat(
            Some(from.as_raw_fd()),
            name,
            how,
            Mode::from_bits_truncate(0o644),
        )?;
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn folder(&self, names: &[&str], make: bool) -> Result<OwnedFd, Errno> {
        let mut on = self.root.try_clone().map_err(|_| Errno::EMFILE)?;
        for n in names {
            if make {
                match mkdirat(Some(on.as_raw_fd()), *n, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(e) => return Err(e),
                }
            }
            on = Safe::at(&on, n, OFlag::O_RDONLY | OFlag::O_DIRECTORY)?;
        }
        Ok(on)
    }

    /// What is in a file, or None where there is none.
    pub fn read(&self, rel: &str, most: u64) -> Res<Option<Vec<u8>>> {
        let all = names(rel)?;
        let (name, within) = all.split_last().expect("a path has a name");
        let file = self.folder(within, false).and_then(|d| {
            // a pipe would wait for ever
            Safe::at(&d, name, OFlag::O_RDONLY | OFlag::O_NONBLOCK)
        });
        let file = match file {
            Err(Errno::ENOENT) => return Ok(None),
            f => f.map_err(said(rel))?,
        };
        let s = fstat(file.as_raw_fd()).map_err(said(rel))?;
        if SFlag::from_bits_truncate(s.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG {
            return Err(format!("{rel} is no ordinary file."));
        }
        let mut b = Vec::new();
        let read = File::from(file).take(most + 1).read_to_end(&mut b);
        read.map_err(|e| format!("{rel} cannot be read: {e}."))?;
        match b.len() as u64 > most {
            true => Err(format!("{rel} is larger than {} MB.", (most >> 20).max(1))),
            false => Ok(Some(b)),
        }
    }

    pub fn text(&self, rel: &str, most: u64) -> Res<Option<String>> {
        let b = self.read(rel, most)?;
        Ok(b.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// Writes a file whole or not at all, and makes the folders it is in.
    pub fn write(&self, rel: &str, b: &[u8]) -> Res<()> {
        let all = names(rel)?;
        let (name, within) = all.split_last().expect("a path has a name");
        let folder = self.folder(within, true).map_err(said(rel))?;
        let part = format!(".{name}.part");
        let fd = folder.as_raw_fd();
        let _ = nix::unistd::unlinkat(
            Some(fd),
            part.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
        let how = OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL;
        let mut file = File::from(Safe::at(&folder, &part, how).map_err(said(rel))?);
        file.write_all(b)
            .map_err(|e| format!("{rel} cannot be written: {e}."))?;
        drop(file);
        renameat(Some(fd), part.as_str(), Some(fd), *name).map_err(said(rel))
    }

    /// What is in a folder, by name; empty where there is none. `rel` may be
    /// empty, for all of it.
    pub fn list(&self, rel: &str) -> Vec<(String, What)> {
        let all = match rel.is_empty() {
            true => Ok(Vec::new()),
            false => names(rel),
        };
        let Some(folder) = all.ok().and_then(|n| self.folder(&n, false).ok()) else {
            return Vec::new();
        };
        let fd = folder.as_raw_fd();
        let own = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let Ok(mut dir) = Dir::openat(Some(fd), ".", own, Mode::empty()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in dir.iter().take(MOST_NAMES).flatten() {
            // one that is no text cannot be named to anybody
            let Ok(name) = e.file_name().to_str() else {
                continue;
            };
            if name == "." || name == ".." {
                continue;
            }
            let Ok(s) = fstatat(Some(fd), name, AtFlags::AT_SYMLINK_NOFOLLOW) else {
                continue;
            };
            let kind = SFlag::from_bits_truncate(s.st_mode) & SFlag::S_IFMT;
            let what = match kind {
                k if k == SFlag::S_IFREG => What::File,
                k if k == SFlag::S_IFDIR => What::Folder,
                k if k == SFlag::S_IFLNK => What::Link,
                _ => What::Other,
            };
            out.push((name.to_owned(), what));
        }
        out.sort_by_cached_key(|e| natural(&e.0));
        out
    }
}

/// A name to sort by, in which `page 10` comes after `page 9`.
pub(crate) fn natural(name: &str) -> (Vec<(String, u64)>, String) {
    let (mut out, mut word, mut digits) = (Vec::new(), String::new(), String::new());
    for c in name.to_lowercase().chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        if !digits.is_empty() {
            let n = digits.parse().unwrap_or(u64::MAX);
            out.push((std::mem::take(&mut word), n));
            digits.clear();
        }
        word.push(c);
    }
    out.push((word, digits.parse().unwrap_or(0)));
    (out, name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn nothing_leads_out_of_it() {
        let top = std::env::temp_dir().join(format!("safe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        std::fs::create_dir_all(top.join("in/sub")).unwrap();
        std::fs::write(top.join("secret"), "no").unwrap();
        std::fs::write(top.join("in/sub/a"), "yes").unwrap();
        symlink(top.join("secret"), top.join("in/link")).unwrap();
        symlink(&top, top.join("in/up")).unwrap();
        nix::unistd::mkfifo(&top.join("in/pipe"), Mode::from_bits_truncate(0o600)).unwrap();
        let s = Safe::open(&top.join("in")).unwrap();
        assert_eq!(s.text("sub/a", 9).unwrap().as_deref(), Some("yes"));
        assert_eq!(s.text("sub/b", 9).unwrap(), None);
        assert!(s.read("sub/a", 2).unwrap_err().contains("larger"));
        for no in [
            "../secret",
            "/etc/hostname",
            "link",
            "up/secret",
            "pipe",
            "sub",
            "sub/../../secret",
            "",
            "sub//a",
        ] {
            assert!(s.read(no, 99).is_err(), "{no}");
        }
        for no in ["../x", "up/x", "link/x", "/tmp/x"] {
            assert!(s.write(no, b"x").is_err(), "{no}");
        }
        // over a link is in its place, and not where it leads
        s.write("link", b"new").unwrap();
        s.write("new/deep/x", b"x").unwrap();
        assert_eq!(std::fs::read(top.join("secret")).unwrap(), b"no");
        assert_eq!(s.text("link", 9).unwrap().as_deref(), Some("new"));
        let kinds: Vec<What> = s.list("").into_iter().map(|e| e.1).collect();
        assert_eq!(
            kinds,
            [
                What::File,
                What::Folder,
                What::Other,
                What::Folder,
                What::Link
            ]
        );
        assert!(s.list("up").is_empty() && s.list("..").is_empty());
        std::fs::remove_dir_all(top).unwrap();
    }

    #[test]
    fn numbers_in_names_count() {
        let mut all = vec!["IMG_10", "IMG_9", "b 2", "B 1", "b"];
        all.sort_by_cached_key(|n| natural(n));
        assert_eq!(all, ["b", "B 1", "b 2", "IMG_9", "IMG_10"]);
    }
}
