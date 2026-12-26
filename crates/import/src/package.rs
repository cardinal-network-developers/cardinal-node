//! A whole package from a model that can hand over files: a zip with
//! `answer.txt` and the pictures it names. It is a stranger's file: what it
//! says of itself is not believed, what is large or odd is refused, and the
//! names in it are names and never paths.

use crate::MOST_BYTES;
use miniz_oxide::inflate::decompress_to_vec_with_limit;

/// The most files a package has, and the most bytes, unpacked.
pub const MOST_FILES: usize = 300;
pub const MOST_UNPACKED: usize = 64 * 1024 * 1024;

/// An answer and the pictures that came with it, by name.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Package {
    pub answer: String,
    pub pictures: Vec<(String, Vec<u8>)>,
}

/// Whether a file is a zip, by how it begins.
pub fn is_zip(b: &[u8]) -> bool {
    b.starts_with(b"PK\x03\x04")
}

/// What a picture file is, by how it begins: `None` for what is no JPEG or PNG.
pub fn picture(b: &[u8]) -> Option<&'static str> {
    match b {
        _ if b.starts_with(&[0xff, 0xd8, 0xff]) => Some("jpg"),
        _ if b.starts_with(b"\x89PNG\r\n\x1a\n") => Some("png"),
        _ => None,
    }
}

const BROKEN: &str = "That zip file is broken.";

fn le(b: &[u8], at: usize, n: usize) -> Result<usize, String> {
    let end = at.checked_add(n).ok_or(BROKEN)?;
    let all = b.get(at..end).ok_or(BROKEN)?;
    Ok(all.iter().rev().fold(0, |v, x| v << 8 | usize::from(*x)))
}

/// Opens a zip. Folders in it count for nothing, and neither does anything
/// that is no picture and not the answer.
pub fn open(b: &[u8]) -> Result<Package, String> {
    // the list of what is in it is at its end, before a comment of 64 KiB at most
    let from = b.len().saturating_sub(22 + 65_535);
    let end = (from..b.len().saturating_sub(21))
        .rev()
        .find(|i| b[*i..].starts_with(b"PK\x05\x06"))
        .ok_or(BROKEN)?;
    let many = le(b, end + 10, 2)?;
    if many > MOST_FILES {
        return Err(format!(
            "There are {many} files in that zip, and {MOST_FILES} is the most."
        ));
    }
    let mut at = le(b, end + 16, 4)?;
    let mut left = MOST_UNPACKED;
    let mut out = Package::default();
    let mut answer: Option<Vec<u8>> = None;
    for _ in 0..many {
        if !b.get(at..).is_some_and(|b| b.starts_with(b"PK\x01\x02")) {
            return Err(BROKEN.into());
        }
        let (flags, how) = (le(b, at + 8, 2)?, le(b, at + 10, 2)?);
        let (packed, size) = (le(b, at + 20, 4)?, le(b, at + 24, 4)?);
        let (name, extra, note) = (le(b, at + 28, 2)?, le(b, at + 30, 2)?, le(b, at + 32, 2)?);
        let local = le(b, at + 42, 4)?;
        let named = b.get(at + 46..at + 46 + name).ok_or(BROKEN)?;
        at += 46 + name + extra + note;
        let named = String::from_utf8_lossy(named);
        let base = named
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned();
        if base.is_empty() || base.starts_with('.') || named.starts_with("__MACOSX") {
            continue;
        }
        if flags & 1 != 0 {
            return Err("That zip has a password.".into());
        }
        if size > left {
            return Err(format!(
                "What is in that zip is larger than {} MB.",
                MOST_UNPACKED / 1024 / 1024
            ));
        }
        if !b.get(local..).is_some_and(|b| b.starts_with(b"PK\x03\x04")) {
            return Err(BROKEN.into());
        }
        let data = local + 30 + le(b, local + 26, 2)? + le(b, local + 28, 2)?;
        let data = b
            .get(data..data.checked_add(packed).ok_or(BROKEN)?)
            .ok_or(BROKEN)?;
        let whole = match how {
            0 => data.to_vec(),
            // it stops at the size the file said it has
            8 => decompress_to_vec_with_limit(data, size).map_err(|_| BROKEN)?,
            _ => return Err("That zip is packed in a way this cannot open.".into()),
        };
        if whole.len() != size {
            return Err(BROKEN.into());
        }
        left -= size;
        if picture(&whole).is_some() {
            if out.pictures.iter().any(|(n, _)| *n == base) {
                return Err(format!("There are two pictures called {base} in that zip."));
            }
            out.pictures.push((base, whole));
        } else if base.to_lowercase().ends_with(".txt") {
            // answer.txt before any other
            if answer.is_none() || base.eq_ignore_ascii_case("answer.txt") {
                answer = Some(whole);
            }
        }
    }
    let answer = answer.ok_or("There is no answer.txt in that zip.")?;
    if answer.len() > MOST_BYTES {
        return Err("The answer in that zip is longer than a megabyte.".into());
    }
    out.answer = String::from_utf8_lossy(&answer).into_owned();
    Ok(out)
}
