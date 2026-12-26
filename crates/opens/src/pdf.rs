//! The pages of a PDF as pictures, for a program on a computer: by
//! `pdftoppm`, a program of its own, so that a file somebody sent is not read
//! in the one that holds the person's spaces.

use crate::Res;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a PDF may take to be made into pictures.
pub(crate) const PATIENCE: Duration = Duration::from_secs(120);

/// Whether a file is a PDF, by how it begins.
pub fn is_pdf(b: &[u8]) -> bool {
    let head = &b[..b.len().min(1024)];
    head.windows(4).any(|w| w == b"%PDF")
}

const GONE: &str = "This PDF cannot be opened. It may be damaged, or locked with a password.";

/// Runs one of poppler's programs on a file, and answers whether it did it.
fn run(program: &str, args: &[&str], paths: &[&Path]) -> Res<bool> {
    let child = Command::new(program)
        .args(args)
        .args(paths)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let mut child = child.map_err(|_| {
        format!(
            "A PDF needs the program {program}, of the package poppler-utils, which is not here."
        )
    })?;
    let from = Instant::now();
    loop {
        if let Some(s) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(s.success());
        }
        if from.elapsed() > PATIENCE {
            let _ = child.kill();
            let _ = child.wait();
            return Err("This PDF takes too long to be opened.".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Its pages, each as a JPEG of its own in `dir`, which is this call's alone;
/// one more than `most`, where it has more. Large enough that small print is
/// read when it is made larger.
pub fn pages(pdf: &Path, dir: &Path, most: usize) -> Res<Vec<PathBuf>> {
    let last = (most + 1).to_string();
    let args = [
        "-jpeg",
        "-jpegopt",
        "quality=82",
        "-scale-to",
        "2400",
        "-l",
        &last,
    ];
    let done = run("pdftoppm", &args, &[pdf, &dir.join("page")])?;
    let mut all: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "jpg"))
        .collect();
    if !done || all.is_empty() {
        return Err(GONE.into());
    }
    // page-01.jpg and page-10.jpg are of one length
    all.sort();
    Ok(all)
}

/// The text of each page, empty where it has none: in the order it is read, or
/// `laid` out as it stands on the page. `out` is a file to be written.
pub fn texts(pdf: &Path, out: &Path, laid: bool, most: usize) -> Res<Vec<String>> {
    let last = most.to_string();
    let mut args = vec!["-enc", "UTF-8", "-l", &last];
    args.extend(laid.then_some("-layout"));
    if !run("pdftotext", &args, &[pdf, out])? {
        return Err(GONE.into());
    }
    let all = std::fs::read(out).map_err(|e| e.to_string())?;
    let all = String::from_utf8_lossy(&all[..all.len().min(16 * 1024 * 1024)]).into_owned();
    Ok(all.split('\u{c}').map(str::to_owned).collect())
}
