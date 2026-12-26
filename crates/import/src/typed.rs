//! A page that is only a picture, typed up as text once, so that every later step
//! works from words (`basics/import.md`, "Pages that are only pictures", D380).
//!
//! A model that types up a page makes few mistakes, and nobody sees them: a 6
//! where an 8 stands comes out as a fine row. So the page is read a second time
//! by something else, best by an ordinary program that reads print, which makes
//! more mistakes, but others. Where the two differ in what matters, that line
//! alone is looked at once more; and what stays open is told to the person.

use crate::steps::{bad, brief, lines, Fault, BLIND, NO_END};
use std::fmt::Write;

/// A line of the other reading, with where it is on the picture: left, top,
/// right, bottom. All 0 where nobody knows.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Line {
    pub text: String,
    pub at: [u32; 4],
}

/// A line the two readings do not agree on.
#[derive(Clone, Debug, PartialEq)]
pub struct Doubt {
    /// Which of the typed lines; or where one would come that was not typed.
    pub line: usize,
    pub missing: bool,
    pub was: String,
    pub other: String,
    pub at: Option<[u32; 4]>,
}

/// The most lines of a page that are looked at again.
pub const MOST_DOUBTS: usize = 16;
/// The most words of one page that are compared.
const MOST_WORDS: usize = 4_000;

/// What to do for a page that is only a picture.
pub fn ask_page(n: u32) -> String {
    format!(
        "Page {n} is only a picture. Type up what stands on it, as a typist would, so that others \
         can work from your text without seeing the page.\n\n\
         - One line of the page is one line of yours, from top to bottom. Where the page has \
         columns, type the left one to its end, and then the next.\n\
         - Leave nothing out, and add nothing. Do not correct, complete, sort, shorten or explain. \
         Keep every number, bracket, star and comma as it stands, also where it looks wrong.\n\
         - Read each number by itself. Do not go by what would fit.\n\
         - Put [?] in the place of a word or number you cannot read.\n\
         - What is crossed out, type as [crossed out: the words].\n\
         - For a photo, drawing or chart, write one line in its place: [picture: a chart of 12 \
         rows, called Leaf Panel].\n\
         - A page with nothing on it is the one line [nothing].\n\
         - The last line is [end].\n"
    )
}

/// The lines that were typed, and what is wrong with them; None where whoever
/// typed cannot see.
pub fn page(text: &str) -> (Option<Vec<String>>, Vec<Fault>) {
    let (all, whole) = lines(text);
    if all.iter().any(|l| l.1.eq_ignore_ascii_case(BLIND)) {
        return (None, Vec::new());
    }
    let mut out = Vec::new();
    if !whole {
        out.push(bad(0, NO_END));
    }
    if all.is_empty() {
        out.push(bad(
            0,
            "There is nothing in it. An empty page is [nothing].",
        ));
    }
    (Some(all.into_iter().map(|l| l.1).collect()), out)
}

#[derive(Clone, Debug)]
struct Word {
    is: String,
    line: usize,
}

fn words(all: &[impl AsRef<str>]) -> Vec<Word> {
    let mut out = Vec::new();
    for (line, l) in all.iter().enumerate() {
        let l = l.as_ref().to_lowercase();
        if l.starts_with("[picture") || l.starts_with("[nothing") {
            continue;
        }
        let some = l.split(|c: char| !c.is_alphanumeric() && c != '?');
        out.extend(some.filter(|w| !w.is_empty()).map(|w| Word {
            is: w.to_owned(),
            line,
        }));
    }
    out.truncate(MOST_WORDS);
    out
}

/// Signs a program that reads print takes for each other: they are no doubt.
fn alike(c: char) -> char {
    match c {
        'l' | 'i' | '|' | 't' | '1' => '1',
        'o' | '0' | 'q' => '0',
        's' | '5' => '5',
        'b' | '8' => '8',
        'g' | '9' => '9',
        'z' | '2' => '2',
        'a' | '4' => '4',
        c => c,
    }
}

fn digits(w: &str) -> bool {
    w.contains(|c: char| c.is_numeric())
}

/// The short words that say what to do with a stitch: one for another is a
/// mistake nobody sees.
fn stitch(w: &str) -> bool {
    let known = [
        "k", "p", "yo", "yf", "yb", "sl", "ssk", "ssp", "skp", "psso", "tog", "tbl", "inc", "dec",
        "kfb", "pfb", "m1", "mil", "mir", "sc", "dc", "hdc", "tr", "ch", "rs", "ws", "knit",
        "purl", "right", "left", "front", "back", "cn", "wyif", "wyib", "st", "sts", "twice",
        "once",
    ];
    known.contains(&w)
}

/// Whether two words may be one, badly read, and nothing hangs on it. With
/// `print`, the second is a program's reading.
fn same(a: &str, b: &str, print: bool) -> bool {
    if a == b {
        return true;
    }
    if !print {
        return false;
    }
    let shape = |w: &str| w.chars().map(alike).collect::<String>();
    if shape(a) == shape(b) {
        // 8 and B are one sign to it, and 8 and 3 are not
        return true;
    }
    !(digits(a) || digits(b) || stitch(a) && stitch(b))
}

/// How well two words go together, to lay two readings beside each other.
fn near(a: &str, b: &str) -> i32 {
    if a == b {
        return 4;
    }
    let (x, y): (Vec<char>, Vec<char>) = (
        a.chars().map(alike).collect(),
        b.chars().map(alike).collect(),
    );
    if x == y {
        return 3;
    }
    let alike = x.iter().filter(|c| y.contains(c)).count();
    match 2 * alike >= x.len().max(y.len()) {
        true => 1,
        false => -2,
    }
}

/// Lays two readings beside each other: for each word of the first, the one of
/// the second that is it.
fn beside(a: &[Word], b: &[Word]) -> Vec<Option<usize>> {
    let (n, m) = (a.len(), b.len());
    let wide = m + 1;
    let mut best = vec![0i32; (n + 1) * wide];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let skip = best[(i + 1) * wide + j].max(best[i * wide + j + 1]) - 1;
            let both = best[(i + 1) * wide + j + 1] + near(&a[i].is, &b[j].is);
            best[i * wide + j] = both.max(skip);
        }
        best[i * wide + m] = best[(i + 1) * wide + m] - 1;
    }
    let mut out = vec![None; n];
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        let both = best[(i + 1) * wide + j + 1] + near(&a[i].is, &b[j].is);
        if best[i * wide + j] == both {
            out[i] = Some(j);
            (i, j) = (i + 1, j + 1);
        } else if best[(i + 1) * wide + j] >= best[i * wide + j + 1] {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

/// Whether the other reading is good enough to say anything: it has most of the
/// longer words. A program that reads print cannot read most hands.
fn of_use(a: &[Word], b: &[Word], with: &[Option<usize>]) -> bool {
    let long = |w: &Word| w.is.chars().count() > 2 && !digits(&w.is);
    let (mut all, mut found) = (0, 0);
    for (w, to) in a.iter().zip(with).filter(|x| long(x.0)) {
        all += 1;
        found += usize::from(to.is_some_and(|j| b[j].is == w.is));
    }
    found * 10 >= all * 7
}

/// How much of two lines is the same, from 0 to 1.
fn close(a: &[Word], b: &[Word]) -> f64 {
    let shape = |w: &Word| w.is.chars().map(alike).collect::<String>();
    let mut left: Vec<String> = b.iter().map(shape).collect();
    let mut both = 0;
    for w in a.iter().map(shape) {
        if let Some(n) = left.iter().position(|x| *x == w) {
            left.swap_remove(n);
            both += 1;
        }
    }
    2.0 * both as f64 / (a.len() + b.len()).max(1) as f64
}

/// The lines of the other reading in the order of those that were typed: of two
/// columns, one reader goes down each, and another across both.
fn in_order(typed: &[String], other: &[Line]) -> Vec<Line> {
    let of = |l: &str| words(&[l]);
    let theirs: Vec<Vec<Word>> = other.iter().map(|l| of(&l.text)).collect();
    let mut order: Vec<usize> = Vec::new();
    let mut next = 0usize;
    for l in typed.iter().take(1000) {
        let own = of(l);
        let good = |n: usize| close(&own, &theirs[n]) - (n.abs_diff(next) as f64 * 0.02).min(0.2);
        let free = (0..theirs.len()).filter(|n| !order.contains(n));
        let best = free
            .map(|n| (good(n), n))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        if let Some((_, n)) = best.filter(|b| b.0 >= 0.4) {
            order.push(n);
            next = n + 1;
        }
    }
    // the others stay behind the one they came after
    for n in 0..other.len() {
        if !order.contains(&n) {
            let before = n
                .checked_sub(1)
                .and_then(|b| order.iter().position(|o| *o == b));
            order.insert(before.map_or(0, |b| b + 1), n);
        }
    }
    order.into_iter().map(|n| other[n].clone()).collect()
}

/// Compares what was typed with another reading of the same page. None where
/// that one is of no use.
pub fn compare(typed: &[String], other: &[Line], print: bool) -> Option<Vec<Doubt>> {
    let other = &in_order(typed, other)[..];
    let texts: Vec<&str> = other.iter().map(|l| l.text.as_str()).collect();
    let (a, b) = (words(typed), words(&texts));
    let with = beside(&a, &b);
    if !of_use(&a, &b, &with) {
        return None;
    }
    let mut taken = vec![false; b.len()];
    with.iter().flatten().for_each(|j| taken[*j] = true);
    // the lines of the other each line has words with
    let mut lines: Vec<Vec<usize>> = vec![Vec::new(); typed.len()];
    let mut wrong = vec![false; typed.len()];
    for (w, to) in a.iter().zip(&with) {
        let matters = digits(&w.is) || stitch(&w.is) || w.is == "?";
        match to {
            Some(j) => {
                lines[w.line].push(b[*j].line);
                wrong[w.line] |= !same(&w.is, &b[*j].is, print);
            }
            None => wrong[w.line] |= matters,
        }
    }
    // a number the other has, and what was typed has not
    let mut on = 0;
    for (j, w) in b.iter().enumerate() {
        if let Some(i) = with.iter().position(|t| *t == Some(j)) {
            on = a[i].line;
        } else if !taken[j]
            && digits(&w.is)
            && w.is.len() < 6
            && lines.get(on).is_some_and(|l| l.contains(&w.line))
        {
            wrong[on] = true;
        }
    }
    let join = |some: &[usize]| {
        let mut some = some.to_vec();
        some.sort_unstable();
        some.dedup();
        some
    };
    // where a line is that the other has no word of: between those beside it
    let place = |i: usize| -> Option<[u32; 4]> {
        let of = |i: usize| around(join(&lines[i]).iter().map(|l| other[*l].at));
        if let Some(own) = of(i) {
            return Some(own);
        }
        let (above, below) = ((0..i).rev().find_map(of), (i + 1..typed.len()).find_map(of));
        let (a, b) = (above.or(below)?, below.or(above)?);
        let (top, end) = match b[1] > a[3] + 12 {
            true => (a[3], b[1]),
            false => (a[1].min(b[1]), a[3].max(b[3])),
        };
        Some([a[0].min(b[0]), top, a[2].max(b[2]), end])
    };
    let mut out = Vec::new();
    for (i, _) in wrong.iter().enumerate().filter(|w| *w.1) {
        let some = join(&lines[i]);
        let text: Vec<&str> = some.iter().map(|l| texts[*l]).collect();
        out.push(Doubt {
            line: i,
            missing: false,
            was: typed[i].clone(),
            other: text.join(" "),
            at: place(i),
        });
    }
    // a line the other has, and nobody typed
    for (n, l) in other.iter().enumerate() {
        let own: Vec<usize> = (0..b.len()).filter(|j| b[*j].line == n).collect();
        let good = own
            .iter()
            .filter(|j| b[**j].is.len() > 1 || digits(&b[**j].is));
        let free = own.iter().filter(|j| !taken[**j]).count();
        if good.count() < 3 || free * 10 < own.len() * 7 {
            continue;
        }
        let before = own.first().and_then(|f| {
            let last = with.iter().rposition(|t| t.is_some_and(|j| j < *f));
            last.map(|i| a[i].line + 1)
        });
        out.push(Doubt {
            line: before.unwrap_or(0),
            missing: true,
            was: String::new(),
            other: l.text.clone(),
            at: around(std::iter::once(l.at)),
        });
    }
    out.sort_by_key(|d| (d.line, d.missing));
    Some(out)
}

/// All of some places on a picture, if it is known where they are.
fn around(all: impl Iterator<Item = [u32; 4]>) -> Option<[u32; 4]> {
    let all = all.filter(|a| a[2] > a[0] && a[3] > a[1]);
    all.reduce(|a, b| {
        [
            a[0].min(b[0]),
            a[1].min(b[1]),
            a[2].max(b[2]),
            a[3].max(b[3]),
        ]
    })
}

/// What to do for the lines two readings differ in. `cut` says of each whether
/// it has a picture of its own.
pub fn ask_lines(n: u32, all: &[Doubt], cut: bool) -> String {
    let mut t = match cut {
        true => format!(
            "Below are {} small pictures, each of a line of page {n}, made larger. Type up what \
             stands in the middle of each, exactly, and read each number by itself.\n\n",
            all.len()
        ),
        false => format!(
            "Look at page {n} once more, for these lines alone, and type each up exactly as it \
             stands there. Read each number by itself.\n\n"
        ),
    };
    if !cut {
        for (i, d) in all.iter().enumerate() {
            let words = if d.missing { &d.other } else { &d.was };
            let begins: Vec<&str> = words.split_whitespace().take(3).collect();
            let _ = writeln!(
                t,
                "{}: the line that begins with “{}”",
                i + 1,
                begins.join(" ")
            );
        }
        t.push('\n');
    }
    let _ = write!(
        t,
        "Write one line for each, with its number, and [end] last:\n1: what stands there\n2: what \
         stands there\n[end]\n\n\
         - Where a line goes on over two lines of the picture, type both as one.\n\
         - What is cut off at the edge above or below belongs to another line. Leave it out.\n\
         - Put [?] in the place of what you cannot read. Where nothing stands, write [nothing].\n"
    );
    t
}

/// The page as it is from now on, with what is still open: what a line is taken
/// for, and what it was read as besides.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Settled {
    pub lines: Vec<String>,
    pub open: Vec<(String, String)>,
}

/// Numbers, stitches and what could not be read: what a mistake is made of.
fn matters(w: &str) -> bool {
    digits(w) || stitch(w) || w == "?"
}

/// Whether this line begins with the row that comes after the one before it:
/// Row 7, and then Row 8.
fn follows(typed: &[String], i: usize) -> bool {
    let row = |l: &String| {
        let w = words(&[l]);
        let is = ["row", "rnd", "round", "r"].contains(&w.first()?.is.as_str());
        w.get(1)?.is.parse::<u32>().ok().filter(|_| is)
    };
    let before = typed.iter().take(i).rev().find_map(row);
    let own = typed.get(i).and_then(row);
    own.is_some() && own == before.map(|n| n + 1)
}

/// Whether two readings of a line say the same in all that matters.
fn agree(a: &str, b: &str, print: bool) -> bool {
    let (x, y) = (words(&[a]), words(&[b]));
    // 1c and 1 c
    let all = |w: &[Word]| w.iter().map(|w| w.is.as_str()).collect::<String>();
    if all(&x) == all(&y) {
        return true;
    }
    let with = beside(&x, &y);
    let each = x.iter().zip(&with).all(|(w, to)| match to {
        Some(j) => same(&w.is, &y[*j].is, print),
        None => !matters(&w.is),
    });
    let rest = (0..y.len()).filter(|j| !with.contains(&Some(*j)));
    each && rest.into_iter().all(|j| !matters(&y[j].is))
}

/// Whether two readings of a line have the same numbers and stitches.
fn counts(a: &str, b: &str) -> bool {
    let all = |l: &str| -> Vec<String> {
        let some = words(&[l]).into_iter().map(|w| w.is);
        some.filter(|w| matters(w)).collect()
    };
    all(a) == all(b) || agree(a, b, false)
}

/// Whether the words of a line stand in a longer one, one after another.
fn within(line: &str, long: &str) -> bool {
    let (a, b) = (words(&[line]), words(&[long]));
    let same = |w: &[Word]| w.iter().zip(&a).all(|(x, y)| x.is == y.is);
    a.len() > 1 && b.len() > a.len() && b.windows(a.len()).any(same)
}

/// Whether a word at the edge of a picture is this one, cut off there.
fn cut_off(edge: &str, whole: &str, first: bool) -> bool {
    match first {
        true => whole.ends_with(edge),
        false => whole.starts_with(edge),
    }
}

/// Whether what a line was read as says nothing else than these lines, as far
/// as it goes: which of their words it has. A picture of a line may lose its
/// ends, or show some of the next.
fn covers(now: &str, all: &[&str]) -> Option<(Vec<Word>, Vec<bool>)> {
    let (x, y) = (words(&[now]), words(all));
    let with = beside(&x, &y);
    let mut has = vec![false; y.len()];
    let mut same = 0;
    for (i, (w, to)) in x.iter().zip(&with).enumerate() {
        let edge = i == 0 || i + 1 == x.len();
        match to {
            Some(j) if w.is == y[*j].is => {
                has[*j] = true;
                same += 1;
            }
            // a part of a word is no reading of it
            Some(j) if edge && cut_off(&w.is, &y[*j].is, i == 0) => {
                // but the 4 of a K4 is
                let all = |w: &str| w.chars().filter(|c| c.is_numeric()).count();
                has[*j] = digits(&w.is) && all(&w.is) == all(&y[*j].is);
            }
            None if edge && !digits(&w.is) && !stitch(&w.is) => {}
            _ => return None,
        }
    }
    let first = has.iter().position(|h| *h)?;
    let last = has.iter().rposition(|h| *h)?;
    let gap = (first..=last).any(|j| !has[j]);
    (same >= 2 && !gap).then_some((y, has))
}

/// What was typed, with what the last look says otherwise in the middle of it:
/// the ends of the line are not lost to a picture that has not all of it.
fn put_in(was: &str, now: &str) -> String {
    let split = |s: &str| -> (Vec<String>, Vec<Word>) {
        let part = |c: &char| c.is_alphanumeric() || *c == '?';
        let all = s.split_whitespace().map(str::to_owned);
        let all: Vec<String> = all.collect();
        let word = |(line, w): (usize, &String)| Word {
            is: w.chars().filter(part).collect::<String>().to_lowercase(),
            line,
        };
        let some = all.iter().enumerate().map(word);
        let some = some.filter(|w| !w.is.is_empty()).collect();
        (all, some)
    };
    let ((a, x), (b, y)) = (split(was), split(now));
    let with = beside(&x, &y);
    let pairs = || (with.iter().enumerate()).filter_map(|(i, j)| Some((&x[i], &y[(*j)?])));
    let sure = |p: &(&Word, &Word)| p.0.is == p.1.is;
    let (Some(first), Some(last)) = (pairs().find(sure), pairs().rfind(sure)) else {
        return now.to_owned();
    };
    // before the first word both have: whoever has more of it
    let (from, to) = (first.0.line, last.0.line);
    let head = match from >= first.1.line {
        true => &a[..from],
        false => &b[..first.1.line],
    };
    let (after, more) = (&a[to + 1..], &b[last.1.line + 1..]);
    let tail = match after.len() >= more.len() {
        true => after,
        false => more,
    };
    let own = b[first.1.line..=last.1.line].iter();
    let all: Vec<&str> = (head.iter().chain(own).chain(tail))
        .map(String::as_str)
        .collect();
    all.join(" ")
}

/// The answer to that, for each line; and what is wrong with it.
pub fn again(text: &str, many: usize) -> (Vec<Option<String>>, Vec<Fault>) {
    let (all, whole) = lines(text);
    let mut out = vec![None; many];
    for (_, l) in &all {
        let Some((n, v)) = l.split_once([':', '.']) else {
            continue;
        };
        let at = n
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1));
        if let Some(o) = at.and_then(|n| out.get_mut(n)) {
            let v = v.trim();
            *o = Some(
                if v.eq_ignore_ascii_case("[nothing]") {
                    ""
                } else {
                    v
                }
                .to_owned(),
            );
        }
    }
    let mut faults = Vec::new();
    if !whole {
        faults.push(bad(0, NO_END));
    }
    let gone: Vec<String> = (1..=many)
        .filter(|n| out[n - 1].is_none())
        .map(|n| n.to_string())
        .collect();
    if !gone.is_empty() {
        faults.push(bad(0, format!("There is no line for {}.", gone.join(", "))));
    }
    (out, faults)
}

/// Settles each doubt by two of three: what was typed, the other reading, and the
/// line looked at alone. Where all three differ, what was typed stays, and is told:
/// the last may have looked at another line.
pub fn settle(
    typed: &[String],
    doubts: &[Doubt],
    third: &[Option<String>],
    print: bool,
) -> Settled {
    let mut s = Settled::default();
    let mut at = doubts
        .iter()
        .zip(third.iter().chain(std::iter::repeat(&None)))
        .peekable();
    let text = |i: Option<usize>| i.and_then(|i| typed.get(i)).map_or("", String::as_str);
    for i in 0..=typed.len() {
        let mut line = typed.get(i).cloned();
        while let Some((d, now)) = at.next_if(|x| x.0.line == i) {
            let now = now.as_deref().map(str::trim);
            if d.missing {
                let there = |n: &str| typed.iter().any(|t| agree(n, t, false));
                let part = |n: &str| {
                    typed
                        .windows(2)
                        .any(|w| covers(n, &[&w[0], &w[1]]).is_some())
                };
                match now {
                    // it was dirt
                    Some("") => {}
                    // it may stand there twice
                    Some(now) if there(now) => {
                        let some = words(&[now]);
                        let much = some.iter().any(|w| matters(&w.is));
                        let whole = |t: &String| close(&some, &words(&[t])) > 0.9;
                        if much && typed.iter().any(whole) && agree(now, &d.other, print) {
                            s.open.push((now.to_owned(), String::new()));
                        }
                    }
                    // or it is part of what is there
                    Some(now) if part(now) => {}
                    Some(now) => {
                        s.lines.push(now.to_owned());
                        if !agree(now, &d.other, print) {
                            s.open.push((now.to_owned(), d.other.clone()));
                        }
                    }
                    None => s.open.push((d.other.clone(), String::new())),
                }
                continue;
            }
            // what the other has in its place may be of another line
            let like = close(&words(&[&d.other]), &words(&[&d.was])) >= 0.5;
            let other = if like { d.other.clone() } else { String::new() };
            let Some(now) = now else {
                s.open.push((d.was.clone(), other));
                continue;
            };
            // yarn taken for yam is no other reading of its numbers
            let nearly = close(&words(&[&d.was]), &words(&[now])) >= 0.8;
            let kept = agree(&d.was, now, false) || nearly && counts(&d.was, now);
            if kept || agree(&d.was, &d.other, print) {
                // three looks of one reader are not two of three: what it took for
                // something else once, it may take so again
                if !print && !counts(&d.was, &d.other) {
                    s.open.push((d.was.clone(), other));
                }
                continue;
            }
            let (above, below) = (text(i.checked_sub(1)), text(Some(i + 1)));
            let seen = [
                (covers(now, &[&d.was]), 0),
                (covers(now, &[above, &d.was]), 1),
                (covers(now, &[&d.was, below]), 0),
                (covers(now, &[above, &d.was, below]), 1),
            ];
            let seen = seen.into_iter().find_map(|(c, n)| Some((c?, n)));
            if let Some(((all, has), line)) = seen {
                // where it did not look, the other has to have the same; but the
                // number of a row that comes after the one before needs nobody
                let theirs = words(&[&d.other]);
                let next = follows(typed, i);
                let own = all.iter().zip(&has).filter(|w| w.0.line == line);
                let mut left = own.clone().enumerate().filter(|(n, w)| {
                    let known = *w.1 || next && *n == 1;
                    let both = theirs.iter().any(|o| same(&w.0.is, &o.is, print));
                    !known && matters(&w.0.is) && !both
                });
                if !own.clone().any(|w| *w.1) || left.next().is_some() {
                    s.open.push((d.was.clone(), other));
                }
                continue;
            }
            // this line, and more: a column beside it, or what was left out
            if within(&d.was, now) {
                s.open.push((d.was.clone(), now.to_owned()));
                continue;
            }
            // or it was of another line
            if close(&words(&[now]), &words(&[&d.was])) < 0.5 {
                s.open.push((d.was.clone(), other));
                continue;
            }
            let now = put_in(&d.was, now);
            match agree(&now, &d.other, print) {
                true => {
                    if !print && !counts(&d.was, &now) {
                        s.open.push((now.clone(), d.was.clone()));
                    }
                    line = Some(now);
                }
                // all three say something else, or it looked at a line like it
                false => s.open.push((d.was.clone(), now)),
            }
        }
        s.lines.extend(line);
    }
    s
}

/// Whether a row holds a line of its page, or a good part of it.
pub fn holds(row: &str, line: &str) -> bool {
    let (a, b) = (words(&[line]), words(&[row]));
    let with = beside(&a, &b);
    let same = a
        .iter()
        .zip(&with)
        .filter(|(w, t)| t.is_some_and(|j| b[j].is == w.is));
    let same = same.count();
    same >= 2 && same * 10 >= a.len().min(b.len()) * 6
}

/// How a line that is open is told.
pub fn told(page: u32, open: &(String, String)) -> String {
    if open.1.trim().is_empty() {
        return format!(
            "Page {page}: only one of two readings has “{}”. Look whether it stands there so.",
            brief(&open.0)
        );
    }
    format!(
        "Page {page} was read in two ways: “{}” and “{}”. Look which it is.",
        brief(&open.0),
        brief(&open.1)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(s: &str) -> Vec<String> {
        s.lines().map(str::to_owned).collect()
    }

    fn print(s: &str) -> Vec<Line> {
        let line = |(n, l): (usize, &str)| Line {
            text: l.into(),
            at: [10, 10 + 50 * n as u32, 500, 50 + 50 * n as u32],
        };
        s.lines().enumerate().map(line).collect()
    }

    const PAGE: &str =
        "Pebble the Whale\nWork in a spiral, and mark the first stitch\nR1: 6 sc in MR (6)\n\
        R2: inc x 6 (12)\nR3: (sc 1, inc) x 6 (18)\nR20: (sc 2, dec) x 6 (18)\nFinish stuffing now";

    #[test]
    fn what_print_is_taken_for_is_no_doubt() {
        let other = PAGE
            .replace("R1: 6", "Ri: 6")
            .replace("inc x 6 (12)", "inc x 6 (l2)")
            .replace("spiral", "spical");
        assert_eq!(compare(&typed(PAGE), &print(&other), true), Some(vec![]));
        // and one that reads another hand is of no use
        assert_eq!(
            compare(&typed(PAGE), &print("Pcbb1 tbe Wbo1e\n~~ 7"), true),
            None
        );
    }

    #[test]
    fn a_changed_number_is_settled_by_two_of_three() {
        let wrong = PAGE.replace("(sc 2, dec)", "(sc 3, dec)");
        let d = compare(&typed(&wrong), &print(PAGE), true).unwrap();
        assert_eq!((d.len(), d[0].line), (1, 5));
        assert_eq!(d[0].at, Some([10, 260, 500, 300]));
        let third = |s: &str| vec![Some(s.to_owned())];
        let s = settle(
            &typed(&wrong),
            &d,
            &third("R20: (sc 2, dec) x 6 (18)"),
            true,
        );
        assert_eq!((s.lines.join("\n"), s.open.len()), (PAGE.into(), 0));
        // it stays, where the line alone says so too
        let s = settle(
            &typed(&wrong),
            &d,
            &third("R20: (sc 3, dec) x 6 (18)"),
            true,
        );
        assert_eq!((s.lines.join("\n"), s.open.len()), (wrong.clone(), 0));
        let s = settle(
            &typed(&wrong),
            &d,
            &third("R20: (sc 8, dec) x 6 (18)"),
            true,
        );
        assert_eq!(s.open.len(), 1);
        assert!(told(1, &s.open[0]).contains("sc 8"));
        // and a letter it misreads there is no doubt
        let s = settle(
            &typed(&wrong),
            &d,
            &third("R2O: (sc 3, dec) x 6 (18)"),
            true,
        );
        assert_eq!(s.open.len(), 1);
        let long = ["Cut 40 pieces of yarn 24 cm long and knot them in pairs".to_owned()];
        let d = Doubt {
            line: 0,
            missing: false,
            was: long[0].clone(),
            other: "Cut 4O pieces 24 cm long and".into(),
            at: None,
        };
        let now = long[0].replace("yarn", "yam");
        let s = settle(&long, &[d], &third(&now), true);
        assert_eq!((s.lines, s.open.len()), (long.to_vec(), 0));
        // but three looks of one reader are only told
        let d = compare(&typed(&wrong), &print(PAGE), false).unwrap();
        for (now, is) in [("3", &wrong), ("2", &PAGE.to_owned())] {
            let now = format!("R20: (sc {now}, dec) x 6 (18)");
            let s = settle(&typed(&wrong), &d, &third(&now), false);
            assert_eq!((&s.lines.join("\n"), s.open.len()), (is, 1));
        }
        assert!(agree("1c hot water", "1 c hot water", false));
        let s = settle(&typed(&wrong), &d, &[], true);
        assert_eq!((s.lines.join("\n"), s.open.len()), (wrong, 1));
    }

    #[test]
    fn a_line_nobody_typed_is_put_in() {
        let short = PAGE.replace("R3: (sc 1, inc) x 6 (18)\n", "");
        let d = compare(&typed(&short), &print(PAGE), true).unwrap();
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].missing);
        let third = [Some("R3: (sc 1, inc) x 6 (18)".to_owned())];
        let s = settle(&typed(&short), &d, &third, true);
        assert_eq!((s.lines.join("\n"), s.open.len()), (PAGE.into(), 0));
        let s = settle(&typed(&short), &d, &[Some(String::new())], true);
        assert_eq!(s.lines.join("\n"), short);
    }

    #[test]
    fn answers_are_read_by_their_numbers() {
        let (a, f) = again("1: K2, p2\n2: [nothing]\n[end]", 2);
        assert_eq!(a, [Some("K2, p2".to_owned()), Some(String::new())]);
        assert!(f.is_empty());
        assert_eq!(again("1: K2\n[end]", 2).1.len(), 1);
        assert!(page("[cannot see]\n[end]").0.is_none());
        assert_eq!(page("K2").1.len(), 1);
        assert!(holds(
            "*K2, p2; rep from * to end.",
            "Row 3: *K2, p2; rep from * to end."
        ));
        assert!(!holds("Purl.", "Row 3: *K2, p2; rep from * to end."));
    }

    /// The cut of a line lost its ends in a trial, and with them went the row.
    #[test]
    fn a_cut_that_lost_an_end_takes_nothing_away() {
        let page = "Cast on 41 sts. Knit 4 rows.\nRow 2: Knit.\nRow 3: K4, *k3, p3; rep from * to \
                    last 7 sts,\nk7.\nRow 4: K4, p to last 4 sts, k4.";
        let at = |line: usize, missing: bool, other: &str| Doubt {
            line,
            missing,
            was: if missing {
                String::new()
            } else {
                typed(page)[line].clone()
            },
            other: other.into(),
            at: None,
        };
        let one = |d: Doubt, now: &str| {
            let s = settle(&typed(page), &[d], &[Some(now.into())], true);
            (s.lines.join("\n"), s.open)
        };
        let row = "Row 3: K4, *k3, p3; rep from * to last 7 sts,";
        let same = |x: (String, Vec<_>)| x == (page.to_owned(), Vec::new());
        assert!(same(one(
            at(2, false, "Row 3: Kd, *k3, p3; rep from *"),
            "4, *k3, p3; rep from * to last 7 sts, k7."
        )));
        assert!(same(one(
            at(4, false, "Row 4: K4, p to iast 4 sts, k4."),
            ", p to last 4 sts, k4."
        )));
        // the number of the row nobody needs to see: it follows the one before
        let other = "Row 8: K4, *k3, p3; rep from * to last 7 sts,";
        let now = "4, *k3, p3; rep from * to last 7 sts,";
        assert!(same(one(at(2, false, other), now)));
        // it did not see the p3, and the other had p8
        let other = "Row 3: K4, *k3, p8; rep from * to last 7 sts,";
        let (all, open) = one(at(2, false, other), "rep from * to last 7 sts,");
        assert_eq!((all.as_str(), open.len()), (page, 1));
        assert_eq!(open[0].0, row);
        // it looked at the row above, and two say 7
        let above = "; rep from * to last 10 sts, p3; rep from * to last 10 sts,";
        let (all, _) = one(
            at(2, false, "Row 3: K4, *k3, p3; reP from * to last 7 sts,"),
            above,
        );
        assert_eq!(all, page);
        // what differs in the middle is put there, and the ends stay
        let (all, open) = one(
            at(2, false, "Row 3: K4, *k3, p8; rep from * to last 7 sts,"),
            "4, *k3, p8; rep from * to last 7 s",
        );
        assert_eq!((all, open.len()), (page.replace("*k3, p3;", "*k3, p8;"), 0));
        // a piece of what is there is no line of its own
        assert!(same(one(
            at(3, true, "*k3, p3; rep from * to last 7"),
            "*k3, p3; rep from * to la"
        )));
        // but the same line may stand there twice
        let (all, open) = one(at(5, true, "Row 2: Knit."), "Row 2: Knit.");
        assert_eq!((all.as_str(), open.len()), (page, 1));
        assert!(told(1, &open[0]).contains("only one of two"));
    }

    /// A card with two columns, as a trial had it: the typist went down each, the
    /// program across both.
    #[test]
    fn two_columns_are_read_in_any_order() {
        let card = "Gingerbread makes 1 pan, serves 9\n1½ c butter\n1½ c brown sugar\n1 egg\n\
                    2 tsp ginger\n1 tsp cinnamon\n¼ tsp cloves\nCream butter and sugar.";
        let across = "Gingerbread makes 1 pan, serves 9\n1½ c butter\n2 tsp ginger\n\
                      1½ c brown sugar\n1 tsp cinnamon\n1 egg\n¼ tsp cloves\nCream butter and sugar.";
        assert_eq!(compare(&typed(card), &print(across), true), Some(vec![]));
        let d = compare(
            &typed(card),
            &print(&across.replace("2 tsp", "7 tsp")),
            true,
        )
        .unwrap();
        assert_eq!((d.len(), d[0].was.as_str()), (1, "2 tsp ginger"));
        assert_eq!(d[0].at, Some([10, 110, 500, 150]));
        // a look at the wrong place changes nothing, and is told
        let s = settle(&typed(card), &d, &[Some("1½ c brown sugar".into())], true);
        assert_eq!((s.lines.join("\n"), s.open.len()), (card.into(), 1));
        let s = settle(
            &typed(card),
            &d,
            &[Some("1½ c butter 2 tsp ginger".into())],
            true,
        );
        assert_eq!((s.lines.join("\n"), s.open.len()), (card.into(), 1));
    }
}
