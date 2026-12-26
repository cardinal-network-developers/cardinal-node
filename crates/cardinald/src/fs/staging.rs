//! Files being written through the folder, until an entry carries them
//! (`staging/`).
//!
//! Beside each staging file lies one that says where it belongs, its
//! *place* ([`Place`]): written with the first bytes, and again whenever
//! one of the things it says changes. A start after a crash takes up what
//! it finds there from those ([`Tree::take_up`](super::tree::Tree::take_up)).
//! Each file has its own, so that a damaged one costs no other file
//! anything; and lines are only ever added to it, so that one the crash cut
//! short leaves the line before it.
//!
//! A staging file is deleted when an entry carries its content, or when
//! the person or an application deleted the file or wrote it anew. Nothing
//! else deletes one: not an error, and not a start that finds one it knows
//! nothing about.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use crate::fsat::FileExt;

/// What the name of a staging file's place ends with.
pub const PLACE: &str = ".place";

/// What the names of files in staging begin with that hold only content
/// copied from the store
/// ([`Tree::fetch_name`](super::tree::Tree::fetch_name)).
pub const FETCHED: &str = "fetch-";

/// Where a staging file belongs.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Place {
    /// Its path from the root of its space.
    pub path: Vec<String>,
    /// Its mode.
    pub perm: u16,
    /// The node it changes, if it was committed before (hex).
    #[serde(default)]
    pub node: Option<String>,
    /// The versions its content was written over (hex entry ids), so that
    /// a version from elsewhere it never saw is kept beside it.
    #[serde(default)]
    pub seen: Vec<String>,
    /// Whether the content is as whole as whoever wrote it meant it to be:
    /// an application flushed it, or it waited, written, for an entry. (The
    /// old journal did not say it, and named only what was flushed.)
    #[serde(default = "flushed")]
    pub flushed: bool,
}

fn flushed() -> bool {
    true
}

impl Place {
    /// The last whole line of a place's file. Read as bytes, line by line,
    /// so that a line cut in the middle of a letter spoils no other.
    pub fn read(at: &Path) -> Option<Place> {
        let bytes = std::fs::read(at).ok()?;
        let lines = bytes.split(|b| *b == b'\n').rev();
        lines
            .filter_map(|l| serde_json::from_slice::<Place>(l).ok())
            .find(|p| !p.path.is_empty())
    }
}

/// The journal that was kept up to 0.2.4 instead of a place for each file:
/// the last line for each staging file it names.
pub fn old_journal(at: &Path) -> io::Result<Vec<(String, Place)>> {
    #[derive(serde::Deserialize)]
    struct Line {
        staged: String,
        #[serde(flatten)]
        place: Place,
    }
    let bytes = match std::fs::read(at) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r?,
    };
    let mut out: Vec<(String, Place)> = Vec::new();
    for line in bytes.split(|b| *b == b'\n') {
        if let Ok(l) = serde_json::from_slice::<Line>(line) {
            out.retain(|(name, _)| *name != l.staged);
            out.push((l.staged, l.place));
        }
    }
    Ok(out)
}

/// A file's content being written locally.
///
/// The staging file is opened on demand and closed when no application
/// has the file open, so copying many files does not hold one descriptor
/// per file until the next commit. A local item's content
/// ([`Staged::local`]) is its real file under `local/`, which outlives
/// the `Staged`.
pub struct Staged {
    file: Mutex<Option<File>>,
    path: PathBuf,
    /// The file is not deleted with this: it is a local item's own, or a
    /// later start's to take up, or its name is gone already.
    keep: AtomicBool,
    said: Mutex<Said>,
}

/// What a staging file's place says on the disk.
#[derive(Default)]
struct Said {
    /// Its last line.
    place: Option<Place>,
    /// Whether that line is flushed.
    on_disk: bool,
    /// Whether the names of both files are.
    named: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Staged {
    fn at(path: PathBuf, file: Option<File>, keep: bool) -> Arc<Staged> {
        Arc::new(Staged {
            file: Mutex::new(file),
            path,
            keep: keep.into(),
            said: Default::default(),
        })
    }

    /// A staging file at `path`, just made as `file` or opened when first
    /// used.
    pub fn new(path: PathBuf, file: Option<File>) -> Arc<Staged> {
        Staged::at(path, file, false)
    }

    /// The content of a local item: the real file at `path`, opened when
    /// first used.
    pub fn local(path: PathBuf) -> Arc<Staged> {
        Staged::at(path, None, true)
    }

    /// The content of a local item just created as `file` at `path`.
    pub fn local_open(path: PathBuf, file: File) -> Arc<Staged> {
        Staged::at(path, Some(file), true)
    }

    /// The same content, now at `path` (its file was moved there): a local
    /// item's, keeping the open file.
    pub fn moved(&self, path: PathBuf) -> Arc<Staged> {
        Staged::at(path, lock(&self.file).take(), true)
    }

    /// Where the content is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the file if it is not open, so it stays readable after its
    /// name is removed.
    pub fn keep_open(&self) -> io::Result<()> {
        self.with(|_| Ok(()))
    }

    fn with<R>(&self, f: impl FnOnce(&File) -> io::Result<R>) -> io::Result<R> {
        let mut g = lock(&self.file);
        if g.is_none() {
            let rw = OpenOptions::new().read(true).write(true).open(&self.path);
            *g = Some(match rw {
                // a read-only local file: the kernel refuses writes to it
                Err(e) if self.kept() && e.kind() == io::ErrorKind::PermissionDenied => {
                    File::open(&self.path)?
                }
                r => r?,
            });
        }
        f(g.as_ref().expect("opened"))
    }

    pub fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        self.with(|f| f.read_at(buf, off))
    }

    pub fn read_exact_at(&self, buf: &mut [u8], off: u64) -> io::Result<()> {
        self.with(|f| f.read_exact_at(buf, off))
    }

    pub fn write_all_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        self.with(|f| f.write_all_at(buf, off))
    }

    pub fn set_len(&self, len: u64) -> io::Result<()> {
        self.with(|f| f.set_len(len))
    }

    #[allow(clippy::len_without_is_empty)] // a length that can fail
    pub fn len(&self) -> io::Result<u64> {
        if let Some(f) = lock(&self.file).as_ref() {
            return Ok(f.metadata()?.len());
        }
        Ok(std::fs::metadata(&self.path)?.len())
    }

    pub fn sync_data(&self) -> io::Result<()> {
        self.with(|f| f.sync_data())
    }

    pub fn set_modified(&self, t: SystemTime) -> io::Result<()> {
        self.with(|f| f.set_modified(t))
    }

    fn kept(&self) -> bool {
        self.keep.load(Ordering::Relaxed)
    }

    /// Keeps the file when this is dropped, for the next start to take up.
    pub fn retain(&self) {
        self.keep.store(true, Ordering::Relaxed);
    }

    /// A staging file that a run before this one left, with what its place
    /// says. It is kept, whatever fails, until it is [taken up](Self::taken)
    /// or [found saved](Self::delete).
    pub fn left(path: PathBuf, place: Option<Place>) -> Arc<Staged> {
        let st = Staged::at(path, None, true);
        *lock(&st.said) = Said {
            on_disk: true,
            named: true,
            place,
        };
        st
    }

    /// It is in the tree now, as one made in this run is.
    pub fn taken(&self) {
        self.keep.store(false, Ordering::Relaxed);
    }

    /// Deletes a file that is left, since what it holds is saved.
    pub fn delete(&self) {
        self.remove_files();
    }

    /// Closes the staging file; the next access reopens it.
    pub fn close(&self) {
        lock(&self.file).take();
    }

    fn place_file(&self) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(PLACE);
        name.into()
    }

    /// Whether a start would know where the file belongs.
    pub fn has_place(&self) -> bool {
        self.kept() || lock(&self.said).place.is_some()
    }

    /// Whether [`Place::flushed`] was said of it.
    pub fn is_flushed(&self) -> bool {
        lock(&self.said).place.as_ref().is_some_and(|p| p.flushed)
    }

    /// Says where the file belongs, unless that is what was said last;
    /// with `flush`, on the disk when this returns.
    pub fn say_place(&self, place: Place, flush: bool) -> io::Result<()> {
        if self.kept() {
            return Ok(());
        }
        let mut said = lock(&self.said);
        let same = said.place.as_ref() == Some(&place);
        if same && (said.on_disk || !flush) {
            return Ok(());
        }
        let at = self.place_file();
        let mut f = OpenOptions::new().create(true).append(true).open(at)?;
        if !same {
            // Begun on a line of its own, whatever a write that failed
            // half way left before it.
            let line = serde_json::to_string(&place).map_err(io::Error::other)?;
            f.write_all(format!("\n{line}\n").as_bytes())?;
            said.place = Some(place);
            said.on_disk = false;
        }
        if flush {
            f.sync_data()?;
            if let (false, Some(dir)) = (said.named, self.path.parent()) {
                crate::paths::flush_dir(dir)?;
                said.named = true;
            }
            said.on_disk = true;
        }
        Ok(())
    }

    /// Deletes the file now, though an application may still have it open
    /// and go on reading and writing it, as on any disk: the person or an
    /// application deleted it, and a crash does not bring it back.
    pub fn delete_name(&self) -> io::Result<()> {
        if self.kept() {
            return Ok(());
        }
        self.keep_open()?;
        self.remove_files();
        self.retain();
        Ok(())
    }

    fn remove_files(&self) {
        // the content first: a place alone says nothing
        let _ = std::fs::remove_file(&self.path);
        if lock(&self.said).place.is_some() {
            let _ = std::fs::remove_file(self.place_file());
        }
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.kept() {
            self.remove_files();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str) -> Place {
        Place {
            path: vec!["R\u{e9}sum\u{e9}s".into(), name.into()],
            perm: 0o600,
            node: None,
            seen: vec!["ab".repeat(16)],
            flushed: false,
        }
    }

    #[test]
    fn a_place_is_the_last_whole_line_said() {
        let dir = tempfile::tempdir().unwrap();
        let st = Staged::new(dir.path().join("1"), None);
        std::fs::write(st.path(), b"x").unwrap();
        let at = st.place_file();
        assert!(!st.has_place() && Place::read(&at).is_none());
        st.say_place(place("a"), false).unwrap();
        st.say_place(place("a"), false).unwrap();
        let once = std::fs::read(&at).unwrap();
        assert_eq!(once.iter().filter(|b| **b == b'{').count(), 1);
        assert_eq!(Place::read(&at), Some(place("a")));
        // A line cut anywhere, as a crash or a full disk leaves it, in the
        // middle of a letter too, leaves the one before it; and one said
        // after it counts.
        let line = serde_json::to_vec(&place("b")).unwrap();
        for cut in 0..line.len() {
            let mut bytes = once.clone();
            bytes.push(b'\n');
            bytes.extend(&line[..cut]);
            std::fs::write(&at, &bytes).unwrap();
            assert_eq!(Place::read(&at), Some(place("a")), "cut at {cut}");
            st.say_place(place("c"), true).unwrap();
            assert_eq!(Place::read(&at), Some(place("c")), "cut at {cut}");
            st.say_place(place("a"), false).unwrap();
        }
        // Both files go with it, unless they are kept.
        st.retain();
        drop(st);
        assert!(at.exists() && dir.path().join("1").exists());
        let st = Staged::left(dir.path().join("1"), Some(place("a")));
        st.retain();
        assert!(at.exists());
        st.taken();
        drop(st);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_deleted_file_is_read_and_written_while_it_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let st = Staged::new(dir.path().join("1"), None);
        std::fs::write(st.path(), b"some").unwrap();
        st.say_place(place("a"), false).unwrap();
        st.delete_name().unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        st.write_all_at(b"more", 4).unwrap();
        let mut buf = [0; 8];
        st.read_exact_at(&mut buf, 0).unwrap();
        assert_eq!(&buf, b"somemore");
        assert_eq!(st.len().unwrap(), 8);
        st.say_place(place("b"), true).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
