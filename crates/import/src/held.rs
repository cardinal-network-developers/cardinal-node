//! What was copied, held against the text of the page it was copied from.
//!
//! A PDF often has its text in it. It comes without its places, two columns
//! mixed, the numbers of all sizes: too poor to make a pattern of, and good
//! enough to see that a word was changed. What cannot be found is only told;
//! whether the page or the copy is right is for whoever looks.

use std::collections::{BTreeMap, BTreeSet};

/// The words of a text, each with where it stands in it.
#[derive(Clone, Debug, Default)]
struct Read {
    text: String,
    words: Vec<Word>,
    /// For each, what it was last copied by, and 0 where nothing did.
    copied: Vec<u32>,
}

#[derive(Clone, Debug)]
struct Word {
    is: String,
    from: usize,
    to: usize,
    /// A number that stands beside others for more sizes, 88 (96, 104): the
    /// words these are, from and to, where it is not none.
    sizes: (usize, usize),
}

impl Word {
    fn sized(&self) -> bool {
        self.sizes.1 > 0
    }
}

/// The texts of some pages. A page may be read in more than one way, for its
/// columns: it is enough if one of them has the words.
#[derive(Clone, Debug, Default)]
pub struct Pages {
    ways: Vec<BTreeMap<u32, Read>>,
    /// What was found among numbers for several sizes: who asked for it, and for
    /// each place it stands in, the numbers there and which was taken.
    taken: Vec<(u32, Vec<Vec<Taken>>)>,
}

/// One of the numbers for several sizes, or all of them.
#[derive(Clone, Debug, PartialEq)]
struct Taken {
    all: Vec<String>,
    nth: Option<usize>,
}

/// The words of a text in small letters, without what stands between them.
fn words(s: &str) -> Vec<Word> {
    let mut out: Vec<Word> = Vec::new();
    let mut now: Option<usize> = None;
    let end = [(s.len(), ' ')];
    for (at, c) in s.char_indices().chain(end) {
        // a soft hyphen, and the joined letters some fonts have, are let be
        match (c.is_alphanumeric(), now) {
            (true, None) => now = Some(at),
            (false, Some(from)) => {
                now = None;
                out.push(Word {
                    is: plain(&s[from..at]),
                    from,
                    to: at,
                    sizes: (0, 0),
                });
            }
            _ => {}
        }
    }
    sizes(s, &mut out);
    out
}

fn plain(w: &str) -> String {
    let w = w.replace('ﬁ', "fi").replace('ﬂ', "fl").replace('ﬀ', "ff");
    w.replace('ﬃ', "ffi").replace('ﬄ', "ffl").to_lowercase()
}

fn number(w: &Word) -> bool {
    w.is.chars().all(|c| c.is_numeric())
}

/// Marks the numbers that are for several sizes: `88 (96, 104)`, `K16 (19, 22)`.
fn sizes(s: &str, all: &mut Vec<Word>) {
    let mut i = 0;
    while i + 1 < all.len() {
        i += 1;
        let between = &s[all[i - 1].to..all[i].from];
        if !between.contains('(') || !number(&all[i]) {
            continue;
        }
        let Some(close) = s[all[i].from..].find(')').map(|c| all[i].from + c) else {
            continue;
        };
        let within = |w: &&mut Word| w.to <= close;
        let last = all[i..].iter_mut().take_while(within).count() + i;
        if !all[i..last].iter().all(number) {
            continue;
        }
        let next = between.trim_matches(' ') == "(";
        // the 16 of K16 is a number by itself
        let digits = all[i - 1].is.trim_start_matches(char::is_alphabetic).len();
        let own = all[i - 1].is.len() - digits;
        let glued = next && last - i > 1 && own > 0 && digits > 0;
        if glued && all[i - 1].is[own..].bytes().all(|b| b.is_ascii_digit()) {
            let whole = all[i - 1].clone();
            let cut = whole.to - digits;
            let part = |from, to| Word {
                is: plain(&s[from..to]),
                from,
                to,
                sizes: (0, 0),
            };
            all[i - 1] = part(whole.from, cut);
            all.insert(i, part(cut, whole.to));
            continue;
        }
        let near = next && number(&all[i - 1]);
        // (88, 88) sts has none before it, and one number alone is a count
        if near || last - i > 1 {
            let from = i - usize::from(near);
            all[from..last]
                .iter_mut()
                .for_each(|w| w.sizes = (from, last));
        }
    }
}

/// How far some words go on from a place, and where that ends. What of them was
/// one of the numbers for several sizes is put in `took`.
fn along(all: &[Word], from: usize, want: &[Word], took: &mut Vec<usize>) -> (usize, usize) {
    let (mut i, mut at) = (0, from);
    while i < want.len() {
        let Some(w) = all.get(at) else { break };
        let next = |n: usize| all.get(at + n).map_or("", |w| w.is.as_str());
        let more = want.get(i + 1).map_or("", |w| w.is.as_str());
        // K19 of K16 (19, 22)
        let of = all.get(at + 1).map_or(0..0, |n| n.sizes.0..n.sizes.1);
        let rest = want[i]
            .is
            .strip_prefix(&w.is)
            .filter(|_| of.start == at + 1);
        let glued = rest.and_then(|r| of.clone().find(|n| all[*n].is == r));
        if w.is == want[i].is {
            took.extend(w.sized().then_some(at));
            (i, at) = (i + 1, at + 1);
        } else if let Some(n) = glued {
            took.push(n);
            (i, at) = (i + 1, n + 1);
        } else if want[i].is.len() == w.is.len() + next(1).len()
            && want[i].is.starts_with(&w.is)
            && want[i].is.ends_with(next(1))
        {
            // a word broken at the end of a line
            (i, at) = (i + 1, at + 2);
        } else if w.is.len() == want[i].is.len() + more.len()
            && w.is.starts_with(&want[i].is)
            && w.is.ends_with(more)
        {
            (i, at) = (i + 2, at + 1);
        } else if w.sized() {
            at += 1;
        } else {
            break;
        }
    }
    (i, at)
}

/// How many of some words stand from a place on, one being changed, left out or
/// put in here and there, and where that ends.
fn nearly(all: &[Word], from: usize, want: &[Word]) -> (usize, usize) {
    let (mut i, mut at, mut same) = (0, from, 0);
    let is = |at: usize, i: usize| match (all.get(at), want.get(i)) {
        (Some(a), Some(b)) => a.is == b.is,
        _ => false,
    };
    while i < want.len() && at < all.len() {
        if is(at, i) {
            (i, at, same) = (i + 1, at + 1, same + 1);
        } else if all[at].sized() || is(at + 1, i) {
            at += 1;
        } else if is(at, i + 1) {
            i += 1;
        } else {
            (i, at) = (i + 1, at + 1);
        }
    }
    (same, at)
}

/// Whether some words stand on a page.
#[derive(Clone, Debug, PartialEq)]
pub enum Stands {
    Yes,
    /// The same words with other numbers, which are these.
    Like(String),
    /// No, and what stands there instead, where something like it does.
    No(Option<String>),
    /// The pages have no text to look in.
    Unknown,
}

impl Read {
    /// The sentences that send to another place: "as the first, reversing the
    /// shapings".
    fn referring(&self) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
        let mut from = 0;
        let all = self.text.split_inclusive(['.', ':', ';']).map(move |s| {
            from += s.len();
            from - s.len()..from
        });
        all.filter(|s| {
            let low = self.text[s.clone()].to_lowercase();
            let low = low.split_whitespace().collect::<Vec<_>>().join(" ");
            let on = [
                "as the first",
                "as for the",
                "reversing",
                "at the other end",
                "mirror",
            ];
            on.iter().any(|w| low.contains(w))
        })
    }

    /// Whether a line begins with this word, and it is the name of a numbered row.
    fn row(&self, i: usize) -> bool {
        let w = &self.words[i];
        let row = ["row", "rows", "rnd", "rnds", "round", "rounds"];
        let before = self.text[..w.from].rsplit('\n').next();
        row.contains(&w.is.as_str())
            && before.is_some_and(|l| l.trim().is_empty())
            && self.words.get(i + 1).is_some_and(number)
    }
}

impl Pages {
    /// One more text of a page, read in the way with this number.
    pub fn add(&mut self, way: usize, page: u32, text: &str) {
        while self.ways.len() <= way {
            self.ways.push(BTreeMap::new());
        }
        let words = words(text);
        let read = Read {
            copied: vec![0; words.len()],
            text: text.to_owned(),
            words,
        };
        self.ways[way].insert(page, read);
    }

    /// Whether a page has text.
    pub fn has(&self, page: u32) -> bool {
        let some = |w: &BTreeMap<u32, Read>| w.get(&page).is_some_and(|r| !r.words.is_empty());
        self.ways.iter().any(some)
    }

    /// Looks for some words on one page, or with none given, on them all. `by`
    /// is who asks, a number above 0: [`Pages::left`] tells who was last.
    pub fn find(&mut self, copied: &str, page: Option<u32>, by: u32) -> Stands {
        let want = words(copied);
        if want.is_empty() {
            return Stands::Yes;
        }
        let (mut found, mut some) = (false, false);
        let mut places: Vec<Vec<Taken>> = Vec::new();
        let here = |n: &u32| page.is_none_or(|p| p == *n);
        for way in &mut self.ways {
            for (_, r) in way.iter_mut().filter(|w| here(w.0)) {
                some |= !r.words.is_empty();
                for from in 0..r.words.len() {
                    let mut took = Vec::new();
                    let (far, end) = along(&r.words, from, &want, &mut took);
                    if far == want.len() {
                        found = true;
                        places.push(taken(&r.words, &took));
                        // "Knit" stands everywhere, and says nothing of who is near
                        let own = r.copied[from..end].iter_mut();
                        own.filter(|c| **c == 0 || want.len() > 3)
                            .for_each(|c| *c = by.max(1));
                    }
                }
            }
        }
        if !places.is_empty() {
            self.taken.push((by, places));
        }
        match (found, some) {
            (true, _) => return Stands::Yes,
            (_, false) => return Stands::Unknown,
            _ => {}
        }
        let mut best = ((0, false, 0), None);
        for (_, r) in self.ways.iter().flatten().filter(|w| here(w.0)) {
            for from in 0..r.words.len() {
                let (same, end) = nearly(&r.words, from, &want);
                // as many alike as can be, and no more beside them than need be
                let good = (
                    same,
                    r.words[from].is == want[0].is,
                    usize::MAX - (end - from),
                );
                if same > 0 && good > best.0 {
                    best = (good, Some((r, from, end)));
                }
            }
        }
        // a word or two alike say nothing
        let like = best.1.filter(|_| best.0 .0 * 2 >= want.len());
        let Some((r, from, end)) = like else {
            return Stands::No(None);
        };
        let is = short(&r.text[r.words[from].from..r.words[end - 1].to]);
        let there: Vec<&Word> = r.words[from..end].iter().filter(|w| !w.sized()).collect();
        let same =
            there.len() == want.len() && there.iter().zip(&want).all(|(a, b)| bare(a) == bare(b));
        match same {
            true => Stands::Like(is),
            false => Stands::No(Some(is)),
        }
    }

    /// Where these pages say that rows go on with other numbers, which nobody can
    /// copy word for word: `with 2 sts fewer each time`.
    pub fn goes_on(&self, near: Option<u32>) -> Option<String> {
        let says = |l: &str| {
            let low = l.to_lowercase();
            let on = [
                "each time",
                "every time",
                "sts fewer",
                "sts less",
                "fewer sts",
                "stitches fewer",
                "fewer stitches",
                "in this way",
                "this manner",
                "as established",
                "as set",
            ];
            on.iter().any(|w| low.contains(w))
        };
        let of = |r: &Read| r.text.lines().find(|l| says(l)).map(short);
        let mut all = self.ways.iter().flatten();
        let own = all.find_map(|(n, r)| of(r).filter(|_| Some(*n) == near));
        own.or_else(|| self.ways.iter().flatten().find_map(|(_, r)| of(r)))
    }

    /// Where a page only says to do what was done elsewhere, or the other way
    /// round. Who writes that out has words no page has.
    pub fn refers(&self, page: Option<u32>) -> Option<String> {
        let here = |n: &u32| page.is_none_or(|p| p == *n);
        let mut all = self.ways.iter().flatten().filter(|w| here(w.0));
        all.find_map(|(_, r)| r.referring().next().map(|s| short(&r.text[s])))
    }

    /// Those of these sentences that were not copied, each with its page: somebody
    /// wrote them out, or left them away.
    pub fn written_out(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for (page, r) in self.ways.iter().take(1).flatten() {
            for s in r.referring() {
                let of = |w: &Word| w.from >= s.start && w.to <= s.end;
                let own = r.words.iter().zip(&r.copied).filter(|w| of(w.0));
                let (all, copied) =
                    own.fold((0, 0), |(a, c), w| (a + 1, c + usize::from(*w.1 > 0)));
                if copied * 2 < all {
                    out.push((*page, short(&r.text[s])));
                }
            }
        }
        out
    }

    /// For how many sizes the numbers of these pages are, where they are for some.
    pub fn sizes(&self) -> Option<usize> {
        let mut many: BTreeMap<usize, usize> = BTreeMap::new();
        for r in self.ways.iter().take(1).flat_map(|w| w.values()) {
            let firsts = r
                .words
                .iter()
                .enumerate()
                .filter(|(i, w)| w.sized() && w.sizes.0 == *i);
            for (_, w) in firsts {
                *many.entry(w.sizes.1 - w.sizes.0).or_default() += 1;
            }
        }
        let all = many.into_iter().filter(|(of, n)| *of > 2 && *n > 2);
        all.max_by_key(|m| m.1).map(|m| m.0)
    }

    /// Which of the sizes most of what was found is of, counted from 0.
    pub fn most_taken(&self) -> Option<usize> {
        let of = self.sizes()?;
        let mut votes = vec![0usize; of];
        let mut all = 0;
        for (_, places) in &self.taken {
            let [one] = &places[..] else { continue };
            for t in one.iter().filter(|t| t.all.len() == of) {
                let Some(n) = t.nth else { continue };
                all += 1;
                (0..of)
                    .filter(|c| t.all[*c] == t.all[n])
                    .for_each(|c| votes[c] += 1);
            }
        }
        let best = (0..of).rev().max_by_key(|c| votes[*c])?;
        (votes[best] >= 3 && votes[best] * 3 >= all * 2).then_some(best)
    }

    /// The numbers that are of another size than the one with this number, from
    /// 0: who asked for each, and what is wrong with it.
    pub fn of_other_sizes(&self, size: usize) -> Vec<(u32, String)> {
        let Some(of) = self.sizes().filter(|of| size < *of) else {
            return Vec::new();
        };
        let ours = |t: &&Taken| t.all.len() == of;
        let good = |t: &Taken| t.nth.is_some_and(|n| t.all[n] == t.all[size]);
        let mut out = Vec::new();
        for (by, places) in &self.taken {
            if places.iter().any(|p| p.iter().filter(ours).all(good)) {
                continue;
            }
            let first = places.iter().flatten().filter(ours).find(|t| !good(t));
            let Some(t) = first else { continue };
            let all = format!("{} ({})", t.all[0], t.all[1..].join(", "));
            let what = match t.nth {
                None => format!("It has the numbers of all sizes, {all}."),
                Some(n) => format!("{} is of another size: the page has {all}.", t.all[n]),
            };
            out.push((
                *by,
                format!("{what} For the size that is wanted it is {}.", t.all[size]),
            ));
        }
        out.dedup();
        out
    }

    /// Whether these pages have rows to work, stitch by stitch: some words that
    /// say so.
    pub fn rows(&self) -> Option<String> {
        let mut rows = Vec::new();
        let mut stitches = Vec::new();
        for (_, r) in self.ways.iter().take(1).flatten() {
            for (i, w) in r.words.iter().enumerate() {
                let line = || {
                    let from = r.text[..w.from].rfind('\n').map_or(0, |n| n + 1);
                    short(r.text[from..].lines().next().unwrap_or_default())
                };
                if r.row(i) {
                    rows.push(line());
                } else if ["sts", "rnds", "rnd", "k2tog", "ssk", "sc", "dc"]
                    .contains(&w.is.as_str())
                {
                    stitches.push(line());
                }
            }
        }
        match (rows.len(), stitches.len()) {
            (2.., _) => rows.into_iter().next(),
            (_, 4..) => stitches.into_iter().next(),
            _ => None,
        }
    }

    /// Four words or more, one after another, that nobody copied, by what was
    /// looked for until now; but for these pages.
    pub fn passed_by(&self, but: &[u32]) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for (page, r) in self.ways.iter().take(1).flatten() {
            if but.contains(page) {
                continue;
            }
            let mut from = 0;
            for run in r.copied.chunk_by(|a, b| (*a == 0) == (*b == 0)) {
                let to = from + run.len();
                // "1 hr 10 min, serves 4" is kept as numbers
                let known = [
                    "hr", "hrs", "hour", "hours", "min", "mins", "minutes", "serves", "makes",
                    "servings", "time",
                ];
                let own = r.words[from..to].iter().filter(|w| {
                    !known.contains(&w.is.as_str()) && !w.is.contains(|c: char| c.is_numeric())
                });
                if run[0] == 0 && own.count() >= 4 {
                    let text = &r.text[r.words[from].from..r.words[to - 1].to];
                    if !text.contains("[picture") {
                        out.push((*page, short(text)));
                    }
                }
                from = to;
            }
        }
        out
    }

    /// Words put together from here and there, such as what is said about a
    /// pattern: each sentence of it that a page has is one somebody copied.
    pub fn put_together(&mut self, words: &str, by: u32) {
        let before = self.taken.len();
        for s in sentences(words) {
            if s.split_whitespace().count() > 2 {
                self.find(s, None, by);
            }
        }
        // what they say of sizes is no choice of one
        self.taken.truncate(before);
    }

    /// Whole sentences that nobody copied, after the first row that somebody did,
    /// on each page. `rows` are who asked for a row. Only those that tell
    /// something to do by themselves: repeats, sizes and charts are told in other
    /// words than the page has.
    pub fn sentences_left(&self, rows: &BTreeSet<u32>) -> Vec<(u32, String)> {
        let of_others = [
            "row", "rows", "rnd", "rnds", "round", "rounds", "rep", "repeat", "size", "sizes",
            "chart", "picture", "pattern", "pat", "multiple", "photo",
        ];
        let mut out = Vec::new();
        for (page, r) in self.ways.iter().take(1).flatten() {
            let Some(first) = r.copied.iter().position(|c| rows.contains(c)) else {
                continue;
            };
            let mut from = 0;
            for s in sentences(&r.text) {
                let (start, end) = (from, from + s.len());
                from = end;
                let inside = |i: &usize| r.words[*i].from >= start && r.words[*i].to <= end;
                let all: Vec<usize> = (first..r.words.len()).filter(inside).collect();
                let new = all.iter().filter(|i| r.copied[**i] == 0).count();
                let plain = |i: &&usize| !r.words[**i].is.contains(|c: char| c.is_numeric());
                // that has a sentence of its own in the check
                let sends = r.referring().any(|o| o.start < end && start < o.end);
                let other = |i: &usize| of_others.contains(&r.words[*i].is.as_str());
                if all.iter().filter(plain).count() >= 5
                    && !sends
                    && new + 1 >= all.len()
                    && !all.iter().any(other)
                    && !s.contains(['[', ']', ':'])
                {
                    out.push((*page, short(s)));
                }
            }
        }
        out
    }

    /// The numbered rows these pages have of which nothing was copied, by what
    /// was looked for until now: each with its page, and who copied what stands
    /// before it, or 0.
    pub fn left(&self) -> Vec<(u32, String, u32)> {
        let mut out = Vec::new();
        for (page, r) in self.ways.iter().take(1).flatten() {
            for (i, w) in r.words.iter().enumerate() {
                if !r.row(i) {
                    continue;
                }
                let head = &r.text[r.words[i + 1].to..];
                let line = head.find(':').filter(|c| *c < 40);
                let Some(colon) = line.map(|c| r.words[i + 1].to + c) else {
                    continue;
                };
                let first = r.words.iter().position(|w| w.from > colon);
                // "Rows 9 to 16: Rep rows 5 to 8" is a repeat, and not copied
                let first = first.filter(|f| !r.words[*f].is.starts_with("rep"));
                if first.is_some_and(|f| r.copied[f] == 0) {
                    let line = r.text[w.from..].lines().next().unwrap_or_default();
                    let near = r.copied[..i].iter().rev().find(|c| **c > 0);
                    out.push((*page, short(line), near.copied().unwrap_or(0)));
                }
            }
        }
        out
    }
}

/// A word without its numbers: k8 is like k14.
fn bare(w: &Word) -> Vec<String> {
    let parts = w.is.split(|c: char| c.is_ascii_digit());
    let digit = w.is.contains(|c: char| c.is_ascii_digit());
    let mut all: Vec<String> = parts.map(str::to_owned).collect();
    all.dedup_by(|a, b| a.is_empty() && b.is_empty());
    all.push(digit.to_string());
    all
}

/// Whether two say the same but for their numbers.
pub(crate) fn alike(a: &str, b: &str) -> bool {
    let (a, b) = (words(a), words(b));
    a.len() == b.len() && a.iter().zip(&b).all(|(a, b)| bare(a) == bare(b))
}

/// What the words at these places are, among the numbers for several sizes.
fn taken(all: &[Word], took: &[usize]) -> Vec<Taken> {
    let mut out: Vec<((usize, usize), Vec<usize>)> = Vec::new();
    for at in took {
        let of = all[*at].sizes;
        match out.last_mut().filter(|l| l.0 == of) {
            Some(l) => l.1.push(*at),
            None => out.push((of, vec![*at])),
        }
    }
    let one = |((from, to), at): ((usize, usize), Vec<usize>)| Taken {
        all: all[from..to].iter().map(|w| w.is.clone()).collect(),
        nth: (at.len() == 1).then(|| at[0] - from),
    };
    out.into_iter().map(one).collect()
}

/// One line of it, and not too long.
fn short(s: &str) -> String {
    let all = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match all.char_indices().nth(140) {
        Some((at, _)) => format!("{}…", all[..at].trim_end()),
        None => all,
    }
}

/// A text sentence by sentence. The point in 3.5 ends none.
fn sentences(mut text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let end = |t: &str| {
        let mut ends = t.match_indices(['.', '!', '?', ';']).map(|e| e.0 + 1);
        ends.find(|n| !t[*n..].starts_with(|c: char| c.is_ascii_digit()))
    };
    while let Some(n) = end(text) {
        let (one, rest) = text.split_at(n);
        out.push(one);
        text = rest;
    }
    out.push(text);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "Brim\nCast on 88 (96, 104) sts. Join.\nRnd 1: *K2, p2; rep from * to\n\
        end.\nRnd 2: K9, k2-\ntog. (88, 88) sts. Rnds 3–5: Purl.\nRnd 6: K4 (5 times), p1.\n";

    fn pages() -> Pages {
        let mut p = Pages::default();
        p.add(0, 1, PAGE);
        p
    }

    #[test]
    fn a_number_ends_no_sentence() {
        let all = sentences("With 3.5 mm needles. Knit; turn");
        assert_eq!(all, ["With 3.5 mm needles.", " Knit;", " turn"]);
    }

    #[test]
    fn what_is_put_together_was_copied() {
        let text = "Cast on 40 sts. Change to the longer needles when they fit. Knit 9 rows. \
                    Block it wet under a clean towel.";
        let mut p = Pages::default();
        p.add(0, 1, text);
        p.find("Cast on 40 sts.", None, 1);
        let rows = [1].into();
        assert_eq!(p.sentences_left(&rows).len(), 2);
        p.put_together(
            "Block it wet under a clean towel. Change to the longer needles when they fit.",
            9,
        );
        assert!(p.sentences_left(&rows).is_empty());
        assert_eq!(p.taken.len(), 1);
    }

    #[test]
    fn what_was_copied_is_found_in_one_size_and_over_lines() {
        for yes in [
            "Cast on 96 sts.",
            "Cast on 88 (96, 104) sts",
            "*K2, p2; rep from * to end.",
            "K9, k2tog. 88 sts.",
            "K 9, k2tog",
            "K4 (5 times), p1",
            "",
        ] {
            assert_eq!(pages().find(yes, Some(1), 1), Stands::Yes, "{yes}");
        }
    }

    #[test]
    fn what_was_changed_is_told_with_what_the_page_has() {
        let no = |s: &str| match pages().find(s, None, 1) {
            Stands::No(Some(is)) | Stands::Like(is) => is,
            other => panic!("{s}: {other:?}"),
        };
        assert_eq!(
            no("Cast on 98 sts. Join."),
            "Cast on 88 (96, 104) sts. Join"
        );
        assert_eq!(
            no("*K2, p3; rep from * to end"),
            "K2, p2; rep from * to end"
        );
        // a number that is no size's is not let out
        assert_eq!(no("K4 times, p1"), "K4 (5 times), p1");
        assert_eq!(pages().find("Work the sleeve", None, 1), Stands::No(None));
        assert_eq!(pages().find("Purl", Some(2), 1), Stands::Unknown);
    }

    #[test]
    fn a_number_of_another_size_is_told() {
        let mut p = Pages::default();
        let page = "Cast on 74 (82, 90) sts.\nCast off 4 sts, k to end. 70 (78, 86) sts.\n\
                    K16 (19, 22), cast off the middle 26 (28, 30) sts, k to end.\n\
                    Work 28 (32, 36) rows. Cuff: 38 (42, 42) sts.\nWork 6 (6, 8) more.";
        p.add(0, 1, page);
        assert_eq!(p.sizes(), Some(3));
        let all = [
            (1, "Cast on 82 sts", Stands::Yes),
            (2, "70 sts", Stands::Yes),
            (3, "K19, cast off the middle 28 sts, k to end.", Stands::Yes),
            (4, "Work 32 rows", Stands::Yes),
            (5, "42 sts", Stands::Yes),
            (6, "Work 6 (6, 8) more", Stands::Yes),
        ];
        for (by, words, is) in all {
            assert_eq!(p.find(words, Some(1), by), is, "{words}");
        }
        assert_eq!(p.most_taken(), Some(1));
        let other = p.of_other_sizes(1);
        assert_eq!(
            other.iter().map(|o| o.0).collect::<Vec<_>>(),
            [2, 6],
            "{other:?}"
        );
        assert!(other[0].1.contains("70 (78, 86)") && other[0].1.ends_with("it is 78."));
        assert_eq!(p.of_other_sizes(7), []);
        // what stands in no text is not of a size
        assert!(matches!(
            p.find("K14, cast off the middle 28 sts", None, 7),
            Stands::No(_) | Stands::Like(_)
        ));
    }

    #[test]
    fn what_goes_on_with_other_numbers_is_known() {
        let mut p = Pages::default();
        p.add(
            0,
            1,
            "Rnd 33: *K1, ssk, k14, k2tog, k1; rep from * once more. 36 sts.\n\
                     Rep these 2 rnds 3 more times, with 2 sts fewer each time.",
        );
        let row = "*K1, ssk, k12, k2tog, k1; rep from * once more.";
        assert!(matches!(p.find(row, None, 1), Stands::Like(_)));
        let short = row.replace("k12", "k8");
        assert!(matches!(p.find(&short, None, 1), Stands::Like(_)));
        assert!(p.goes_on(Some(1)).unwrap().starts_with("Rep these 2"));
        assert!(matches!(
            p.find(&row.replace("ssk", "skp"), None, 1),
            Stands::No(Some(_))
        ));
        assert_eq!(pages().goes_on(None), None);
    }

    #[test]
    fn a_sentence_nobody_copied_is_told() {
        let mut p = Pages::default();
        p.add(
            0,
            4,
            "Fish pie\n1 hr 10 min, serves 4 to 6\nFlake the fish.\nGood with peas. Can be made \
             the day before.",
        );
        p.find("Fish pie", None, 1);
        p.find("Flake the fish.", None, 2);
        let left = p.passed_by(&[]);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].1.starts_with("Good with peas"));
        assert!(p.passed_by(&[4]).is_empty());
        p.find("Good with peas. Can be made the day before.", None, 3);
        assert!(p.passed_by(&[]).is_empty());
    }

    #[test]
    fn a_step_of_a_pattern_nobody_copied_is_told() {
        let mut p = Pages::default();
        let loose = "For a loop to hang it by, leave the last st on the needle.";
        p.add(
            0,
            1,
            &format!(
                "A small cloth to wash up with.\nCast on 41 sts.\nRep rows 1 to 8 six more times \
                 until it is long enough.\nCast off.\n{loose}"
            ),
        );
        p.find("Cast on 41 sts.", None, 5);
        p.find("Cast off.", None, 6);
        let rows = BTreeSet::from([5, 6]);
        assert_eq!(p.sentences_left(&rows), [(1, loose.to_owned())]);
        p.find(loose, None, 7);
        assert!(p.sentences_left(&rows).is_empty());
    }

    #[test]
    fn a_row_nobody_copied_is_told() {
        let mut p = pages();
        p.find("K2, p2; rep from * to end", None, 1);
        p.find("Purl.", None, 1);
        let left = p.left();
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left[0].1.starts_with("Rnd 2: K9"));
        p.find("K9, k2tog", None, 1);
        p.find("K4 (5 times), p1.", None, 1);
        assert!(p.left().is_empty());
    }
}
