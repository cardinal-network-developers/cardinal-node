//! An append-only file of records: `u32` little-endian length, then the
//! bytes. Used for identity entries and sealed space entries, which are
//! immutable objects. A torn record at the end (a crash mid-append) is cut
//! off when the file is opened. An append that fails part way is cut off
//! again at once, and nothing is appended behind what could not be cut.
//! Where a length in the middle is damaged, the records after it are looked
//! for and kept, and the file as it was is set aside.

use crate::fsat::FileExt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Where a record lives in the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Loc {
    /// Offset of the record's bytes.
    pub offset: u64,
    /// Their length.
    pub len: u32,
}

/// Records read when opening: where each is, and its bytes.
pub type Records = Vec<(Loc, Vec<u8>)>;

/// An append-only record file.
pub struct AppendLog {
    file: File,
    path: PathBuf,
    end: u64,
    /// Something is at the end that is no record and could not be cut:
    /// nothing more is appended, since its place could not be told.
    broken: bool,
}

impl AppendLog {
    /// Opens (or creates) the file and returns every record in it.
    pub fn open(path: &Path) -> std::io::Result<(AppendLog, Records)> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)?;
        let mut all = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut all)?;
        let mut out: Records = Vec::new();
        let mut pos = 0usize;
        while let Some(bytes) = record_at(&all, pos) {
            out.push((
                Loc {
                    offset: (pos + 4) as u64,
                    len: bytes.len() as u32,
                },
                bytes.to_vec(),
            ));
            pos += 4 + bytes.len();
        }
        if pos != all.len() {
            let sound = out.iter().filter(|(_, b)| is_entry(b)).count();
            let found = entries_in(&all);
            if found.len() > sound {
                return Self::mend(path, &found);
            }
            tracing::warn!(
                path = %path.display(),
                "cutting a torn record at the end of the log"
            );
            // On a handle of its own: Windows does not let one that only
            // appends change a file's length.
            OpenOptions::new()
                .write(true)
                .open(path)?
                .set_len(pos as u64)?;
        }
        Ok((
            AppendLog {
                file,
                path: path.to_path_buf(),
                end: pos as u64,
                broken: false,
            },
            out,
        ))
    }

    /// Sets aside a file that is damaged in the middle, as
    /// `<name>.damaged`, and goes on with one of the entries found in it.
    /// What is lost of it other devices may have.
    fn mend(path: &Path, found: &[&[u8]]) -> std::io::Result<(AppendLog, Records)> {
        let aside = (1..)
            .map(|n| match n {
                1 => "damaged".to_owned(),
                n => format!("damaged-{n}"),
            })
            .map(|end| {
                let mut name = path.as_os_str().to_owned();
                name.push(format!(".{end}"));
                PathBuf::from(name)
            })
            .find(|p| !p.exists())
            .expect("a free name");
        std::fs::copy(path, &aside)?;
        OpenOptions::new().write(true).open(&aside)?.sync_all()?;
        tracing::error!(
            "{} is damaged: {} entries in it can be read and are kept, and the file as it was \
             is {}. This disk may be failing.",
            path.display(),
            found.len(),
            aside.display()
        );
        let mut buf = Vec::new();
        for r in found {
            buf.extend_from_slice(&(r.len() as u32).to_le_bytes());
            buf.extend_from_slice(r);
        }
        crate::paths::write_private(path, &buf, 0o600)?;
        Self::open(path)
    }

    /// Appends a record and makes it durable.
    pub fn append(&mut self, bytes: &[u8]) -> std::io::Result<Loc> {
        let mut buf = Vec::with_capacity(bytes.len() + 4);
        buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(bytes);
        self.write(&buf)?;
        let loc = Loc {
            offset: self.end + 4,
            len: bytes.len() as u32,
        };
        self.end += buf.len() as u64;
        Ok(loc)
    }

    /// Appends several records with one sync.
    pub fn append_many(&mut self, records: &[&[u8]]) -> std::io::Result<Vec<Loc>> {
        let mut buf = Vec::new();
        let mut locs = Vec::new();
        let mut at = self.end;
        for r in records {
            buf.extend_from_slice(&(r.len() as u32).to_le_bytes());
            buf.extend_from_slice(r);
            locs.push(Loc {
                offset: at + 4,
                len: r.len() as u32,
            });
            at += 4 + r.len() as u64;
        }
        if !buf.is_empty() {
            self.write(&buf)?;
        }
        self.end = at;
        Ok(locs)
    }

    /// Writes whole records at the end and makes them durable, or leaves
    /// the file ending where it did. Records are found by where the log
    /// ended when they were written, so nothing may lie between: bytes a
    /// failed write left there are cut first, and a write that fails is
    /// cut back. If that cannot be done the log takes nothing more.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if !self.broken && self.file.metadata()?.len() != self.end {
            self.cut();
        }
        if self.broken {
            return Err(std::io::Error::other(format!(
                "{} ends in something that is not a record and could not be removed",
                self.path.display()
            )));
        }
        let written = self.file.write_all(buf);
        let written = written.and_then(|()| self.file.sync_data());
        if written.is_err() {
            self.cut();
        }
        written
    }

    /// Cuts the file back to its last whole record.
    fn cut(&mut self) {
        tracing::warn!(path = %self.path.display(), "cutting what a failed write left in the log");
        // On a handle of its own, as when opening.
        let cut = OpenOptions::new().write(true).open(&self.path);
        let cut = cut.and_then(|f| f.set_len(self.end).and_then(|()| f.sync_data()));
        let len = self.file.metadata().map(|m| m.len());
        self.broken = cut.is_err() || len.ok() != Some(self.end);
    }

    /// Makes the log refuse what is appended from now on, as it does once
    /// it cannot cut what a failed write left.
    #[cfg(test)]
    pub fn break_for_test(&mut self) {
        self.broken = true;
    }

    /// Reads a record.
    pub fn read(&self, loc: Loc) -> std::io::Result<Vec<u8>> {
        let mut b = vec![0u8; loc.len as usize];
        self.file.read_exact_at(&mut b, loc.offset)?;
        Ok(b)
    }
}

/// The record that begins at `pos`, if its length is one that `all` holds.
fn record_at(all: &[u8], pos: usize) -> Option<&[u8]> {
    let head = all.get(pos..pos + 4)?;
    let len = u32::from_le_bytes(head.try_into().expect("4")) as usize;
    all.get(pos + 4..(pos + 4).checked_add(len)?)
}

/// Whether these bytes are an entry of an identity's or a space's log: one
/// record, whole, and long enough for a signature or a seal.
fn is_entry(bytes: &[u8]) -> bool {
    bytes.len() >= 32 && cardinal_encoding::Record::decode(bytes).is_ok()
}

/// Every entry in a file whose lengths cannot be followed, wherever the
/// next one begins.
fn entries_in(all: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < all.len() {
        match record_at(all, pos).filter(|b| is_entry(b)) {
            Some(b) => {
                out.push(b);
                pos += 4 + b.len();
            }
            None => pos += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review of 2026-12-21, finding 18: one wrong length in the middle cut
    /// off everything after it, which no other device may have.
    #[test]
    fn a_wrong_length_in_the_middle_costs_that_record_only() {
        let entry = |n: u8| {
            let r = cardinal_encoding::Record::new();
            r.with(1, vec![n; 100 + n as usize]).encode()
        };
        let all: Vec<Vec<u8>> = (0..5).map(entry).collect();
        // past the end, within the next record, and none
        for wrong in [u32::MAX, 150, 0] {
            let d = tempfile::tempdir().unwrap();
            let p = d.path().join("x.log");
            let (mut l, _) = AppendLog::open(&p).unwrap();
            let refs: Vec<&[u8]> = all.iter().map(|b| b.as_slice()).collect();
            let locs = l.append_many(&refs).unwrap();
            drop(l);
            let mut bytes = std::fs::read(&p).unwrap();
            let at = locs[2].offset as usize - 4;
            bytes[at..at + 4].copy_from_slice(&wrong.to_le_bytes());
            std::fs::write(&p, &bytes).unwrap();

            let (mut l, recs) = AppendLog::open(&p).unwrap();
            let got: Vec<&[u8]> = recs.iter().map(|(_, r)| r.as_slice()).collect();
            assert_eq!(got, [refs[0], refs[1], refs[3], refs[4]], "{wrong}");
            assert_eq!(l.read(recs[3].0).unwrap(), all[4]);
            let aside = d.path().join("x.log.damaged");
            assert_eq!(std::fs::read(&aside).unwrap(), bytes, "as it was");
            l.append(&all[2]).unwrap();
            let (_, recs) = AppendLog::open(&p).unwrap();
            assert_eq!(recs.len(), 5);
            assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2);
        }
        // a torn end is cut, as ever, though it ends in zeros
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.log");
        let (mut l, _) = AppendLog::open(&p).unwrap();
        l.append(&all[0]).unwrap();
        drop(l);
        let mut bytes = std::fs::read(&p).unwrap();
        bytes.extend((all[4].len() as u32).to_le_bytes());
        bytes.extend(&all[4][..50]);
        bytes.extend([0; 30]);
        std::fs::write(&p, &bytes).unwrap();
        let (_, recs) = AppendLog::open(&p).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }

    #[test]
    fn round_trip_and_torn_tail() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.log");
        {
            let (mut l, recs) = AppendLog::open(&p).unwrap();
            assert!(recs.is_empty());
            let a = l.append(b"hello").unwrap();
            let bs = l.append_many(&[b"a", b"bc"]).unwrap();
            assert_eq!(l.read(a).unwrap(), b"hello");
            assert_eq!(l.read(bs[1]).unwrap(), b"bc");
        }
        // a torn record
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[9, 0, 0, 0, 1]).unwrap();
        }
        let (mut l, recs) = AppendLog::open(&p).unwrap();
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].1, b"bc");
        let x = l.append(b"z").unwrap();
        assert_eq!(l.read(x).unwrap(), b"z");
        let (_, recs) = AppendLog::open(&p).unwrap();
        assert_eq!(recs.len(), 4);
    }

    /// D2. An append that failed part way leaves part of a record at the
    /// end. The next one must not land behind it: its place would be
    /// reckoned from where the log ended before, and on opening again
    /// everything from the torn bytes on would be cut.
    #[test]
    fn what_a_failed_append_left_is_cut_before_the_next() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.log");
        let (mut l, _) = AppendLog::open(&p).unwrap();
        let a = l.append(b"first").unwrap();
        // half a record, as a write that failed part way leaves it
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            f.write_all(&[9, 0, 0, 0, b'h', b'a']).unwrap();
        }
        let b = l.append(b"second").unwrap();
        let cs = l.append_many(&[b"third", b"fourth"]).unwrap();
        assert_eq!(l.read(a).unwrap(), b"first");
        assert_eq!(l.read(b).unwrap(), b"second");
        assert_eq!(l.read(cs[1]).unwrap(), b"fourth");
        let (_, recs) = AppendLog::open(&p).unwrap();
        let all: Vec<&[u8]> = recs.iter().map(|(_, r)| r.as_slice()).collect();
        assert_eq!(all, [&b"first"[..], b"second", b"third", b"fourth"]);
    }
}
