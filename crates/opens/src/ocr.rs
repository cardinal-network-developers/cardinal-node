//! An ordinary program that reads print, as a second reader of a page that is
//! only a picture: `tesseract`, where it is installed. Nothing hangs on it.

use crate::pdf::PATIENCE;
use import::typed::Line;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How sure of a word it has to be, of 100, for the word to count as read.
const SURE: f64 = 60.0;

/// Whether there is one, and the languages it knows, at most three.
pub fn languages() -> Option<String> {
    let out = Command::new("tesseract")
        .arg("--list-langs")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let out = String::from_utf8_lossy(&out.stdout).into_owned();
    let name = |l: &&str| {
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
        !l.is_empty() && *l != "osd" && l.len() < 20 && l.chars().all(plain)
    };
    let mut all: Vec<&str> = out.lines().skip(1).map(str::trim).filter(name).collect();
    // the first weighs most
    all.sort_by_key(|l| *l != "eng");
    all.truncate(3);
    (!all.is_empty()).then(|| all.join("+"))
}

/// What it read of a picture.
#[derive(Default)]
pub struct Read {
    /// The lines, with where each is on it.
    pub lines: Vec<Line>,
    /// Letters and numbers in the words it is sure of, and in all.
    pub sure: usize,
    pub all: usize,
}

/// Reads a picture. `out` is a file to be written, without its ending. None
/// where it could not be read. `even` where the light on it is.
pub fn read(picture: &Path, out: &Path, languages: &str, even: bool) -> Option<Read> {
    let mut child = Command::new("tesseract")
        .arg(picture)
        .arg(out)
        .args(["-l", languages, "-c"])
        // light that falls from one side
        .arg(match even {
            true => "thresholding_method=0",
            false => "thresholding_method=2",
        })
        .arg("tsv")
        .env("OMP_THREAD_LIMIT", "2")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let from = Instant::now();
    loop {
        match child.try_wait().ok()? {
            Some(s) if s.success() => break,
            Some(_) => return None,
            None if from.elapsed() > PATIENCE => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    let table = std::fs::read(out.with_extension("tsv")).ok()?;
    let table = String::from_utf8_lossy(&table);
    let mut read = Read {
        lines: lines(&table),
        ..Read::default()
    };
    for l in table.lines().skip(1) {
        let mut f = l.split('\t').skip(10);
        let (sure, word) = (f.next().unwrap_or(""), f.next().unwrap_or(""));
        let many = word.chars().filter(|c| c.is_alphanumeric()).count();
        read.all += many;
        if sure.parse::<f64>().is_ok_and(|n| n >= SURE) {
            read.sure += many;
        }
    }
    Some(read)
}

/// Of its table, one word to a line: the words of each line together.
fn lines(table: &str) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    let mut on = None;
    for l in table.lines().skip(1) {
        let f: Vec<&str> = l.split('\t').collect();
        let [level, _, block, par, line, _, left, top, wide, high, _, word] = f[..] else {
            continue;
        };
        let n = |s: &str| s.parse::<u32>().unwrap_or(0).min(100_000);
        if level != "5" || word.trim().is_empty() {
            continue;
        }
        let at = [n(left), n(top), n(left) + n(wide), n(top) + n(high)];
        let id = Some((block.to_owned(), par.to_owned(), line.to_owned()));
        // two columns are not one line, however level they stand
        let before = out.last().map_or(0, |l: &Line| l.at[2]);
        let gap = at[0].saturating_sub(before) > 2 * (at[3] - at[1]).max(12);
        if on != id || gap {
            on = id;
            out.push(Line {
                text: word.to_owned(),
                at,
            });
            continue;
        }
        if let Some(l) = out.last_mut() {
            l.text.push(' ');
            l.text.push_str(word);
            let a = l.at;
            l.at = [
                a[0].min(at[0]),
                a[1].min(at[1]),
                a[2].max(at[2]),
                a[3].max(at[3]),
            ];
        }
    }
    out
}

/// As it is kept in a file, and read from one.
pub(crate) fn kept(all: &[Line]) -> String {
    let one = |l: &Line| {
        let [a, b, c, d] = l.at;
        format!(
            "{a} {b} {c} {d}\t{}\n",
            l.text.replace(['\t', '\n', '\r'], " ")
        )
    };
    all.iter().map(one).collect()
}

pub(crate) fn from_kept(text: &str) -> Vec<Line> {
    let one = |l: &str| {
        let (at, text) = l.split_once('\t')?;
        let mut n = at.split(' ').map(|n| n.parse().unwrap_or(0));
        let mut next = || n.next().unwrap_or(0);
        Some(Line {
            at: [next(), next(), next(), next()],
            text: text.to_owned(),
        })
    };
    text.lines().take(2000).filter_map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_come_together_to_lines() {
        let table = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n\
            4\t1\t1\t1\t1\t0\t10\t20\t90\t12\t-1\t\n\
            5\t1\t1\t1\t1\t1\t10\t20\t30\t12\t96\tRow\n\
            5\t1\t1\t1\t1\t2\t50\t18\t50\t16\t96\t1:\n\
            5\t1\t1\t1\t2\t1\t10\t40\t30\t12\t96\tK2\n";
        let all = lines(table);
        assert_eq!(all.len(), 2);
        let wide = table.replace("5\t1\t1\t1\t1\t2\t50", "5\t1\t1\t1\t1\t2\t150");
        assert_eq!(lines(&wide).len(), 3);
        assert_eq!(
            (all[0].text.as_str(), all[0].at),
            ("Row 1:", [10, 18, 100, 34])
        );
        assert_eq!(from_kept(&kept(&all)), all);
    }
}
