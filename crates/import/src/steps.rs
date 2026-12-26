//! Many patterns, by an agent that need not remember anything (`basics/import.md`,
//! "A folder at once", D380). The work is cut into steps: what stands on some
//! pages, what one of those is, and the rows of one part of it. Each step has a
//! text that asks for it and a check of what came; and the parts are joined
//! here, by a program, to one answer in the form of a single import.
//!
//! The rows of a part are asked for as patterns write them, one to a line:
//! `Row 1 (RS): K2, p2. (8 sts)`. That is the least to get wrong.

use crate::form::{asked, field, given, repeats, shared, Form, SIDE};
use crate::held::{alike, Pages, Stands};
use crate::read::{numbered, Lines, Mark};
use look::{Kind, Type};
use std::collections::BTreeSet;
use std::fmt::Write;

/// Something to put right, or to look at again.
#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    /// The line it is on, from 1; 0 for none.
    pub line: u32,
    pub what: String,
    /// Nothing can be made of it as it is.
    pub bad: bool,
    /// Something is not there, and may belong after that line.
    pub gone: bool,
    /// The page it is on, or 0.
    pub page: u32,
    /// Nothing an agent can mend: a person is to look at it.
    pub person: bool,
}

pub(crate) fn bad(line: u32, what: impl Into<String>) -> Fault {
    let what = what.into();
    Fault {
        line,
        what,
        bad: true,
        gone: false,
        page: 0,
        person: false,
    }
}

fn odd(line: u32, what: impl Into<String>) -> Fault {
    Fault {
        bad: false,
        ..bad(line, what)
    }
}

/// One thing that stands on some pages: a pattern, a recipe.
#[derive(Clone, Debug, PartialEq)]
pub struct Piece {
    pub line: u32,
    /// Which of the forms it is for.
    pub form: usize,
    pub name: String,
    pub pages: Vec<u32>,
    /// Those of its pages that another one stands on too.
    pub shared: Vec<u32>,
}

/// What stands on some pages.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Contents {
    pub pieces: Vec<Piece>,
    /// Pages that belong to none, and why.
    pub left: Vec<(Vec<u32>, String)>,
    pub unsure: Vec<String>,
    /// What read them cannot see pictures.
    pub blind: bool,
}

/// A part of a pattern, or a stitch pattern several parts are made of.
#[derive(Clone, Debug, PartialEq)]
pub struct Part {
    pub line: u32,
    pub name: String,
    pub pages: Vec<u32>,
    pub times: u32,
    pub cloth: bool,
}

/// What is said once of a pattern: its lines in the form, and its parts.
#[derive(Clone, Debug, Default)]
pub struct About {
    lines: Vec<(u32, String)>,
    pub parts: Vec<Part>,
    /// The one size it is written out for, in its words.
    pub size: Option<String>,
    /// Which of the numbers for several sizes is for that one, from 0.
    pub column: Option<usize>,
    pub blind: bool,
}

/// The rows of a part, in the form: each line with the one it came from.
#[derive(Clone, Debug, Default)]
pub struct Rows {
    lines: Vec<(u32, String)>,
    pub blind: bool,
}

/// All of one, in the form of a single import.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Joined {
    pub text: String,
    /// For each of its lines, the file it came from, 0 for what it is and from 1
    /// its parts, with the line there.
    pub from: Vec<Option<(usize, u32)>>,
}

/// What an agent that cannot see writes in place of all else.
pub(crate) const BLIND: &str = "[cannot see]";

/// The most parts one has.
const MOST_PARTS: usize = 80;

/// `1 to 3`, `2, 4-5`: the pages, in order.
pub fn pages(s: &str) -> Option<Vec<u32>> {
    let low = s.to_lowercase().replace(['–', '—'], "-");
    let low = low.replace("pages", "").replace("page", "");
    let mut all = BTreeSet::new();
    for some in low.replace(" and ", ",").split([',', '&']) {
        let mut ends = some.split(['-']).flat_map(|p| p.split(" to "));
        let from: u32 = ends.next()?.trim().parse().ok()?;
        let to = ends.next().map_or(Some(from), |n| n.trim().parse().ok())?;
        if ends.next().is_some() || from == 0 || to < from || to - from > 1000 {
            return None;
        }
        all.extend(from..=to);
    }
    Some(all.into_iter().collect())
}

/// `1 to 3, 5`.
pub fn listed(all: &[u32]) -> String {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for n in all {
        match out.last_mut() {
            Some(l) if l.1 + 1 == *n => l.1 = *n,
            _ => out.push((*n, *n)),
        }
    }
    let one = |(from, to): (u32, u32)| match to - from {
        0 => format!("{from}"),
        1 => format!("{from}, {to}"),
        _ => format!("{from} to {to}"),
    };
    out.into_iter().map(one).collect::<Vec<_>>().join(", ")
}

/// The lines of a file an agent wrote, without fences and empty ones, up to its
/// end; and whether it has one.
pub(crate) fn lines(text: &str) -> (Vec<(u32, String)>, bool) {
    let mut out = Vec::new();
    for (at, l) in numbered(text) {
        // the name of the file it was to write, above what stands in it
        let file = l.starts_with('/') && l.ends_with(".txt");
        if l.is_empty() || l.starts_with("```") || l.starts_with("~~~") || file {
            continue;
        }
        if l.eq_ignore_ascii_case("[end]") {
            return (out, true);
        }
        out.push((at, l));
    }
    (out, false)
}

/// `[part: Brim]`, `[recipe]`: what is in the brackets.
fn head(l: &str) -> Option<(String, String)> {
    let l = l.trim_matches(['*', '_', '`', '#', ' ']);
    let said = l.strip_prefix('[')?.strip_suffix(']')?;
    let (name, v) = said.split_once(':').unwrap_or((said, ""));
    Some((name.trim().to_lowercase(), v.trim().to_owned()))
}

/// `pages: 1 to 3`.
fn pair(l: &str) -> Option<(String, &str)> {
    let (name, v) = l.split_once(':')?;
    let name = name.trim_matches(['*', '_', '`', '-', ' ']).to_lowercase();
    Some((name, v.trim_matches(['*', ' '])))
}

pub(crate) const NO_END: &str =
    "The last line is to be [end]. Without it, some of the end may be missing.";

impl Form {
    /// What a thing at the top is called: `pattern`.
    pub fn top(&self) -> Option<&Kind> {
        self.kinds().find(|k| k.within.contains(&0))
    }

    /// Whether what it holds is asked for part by part.
    pub fn in_parts(&self) -> bool {
        shared(&self.kinds().collect::<Vec<_>>()).is_some()
    }

    fn row(&self) -> Option<&Kind> {
        let has = |k: &&Kind| repeats(k) && field(k, "part", Type::Text).is_some();
        self.kinds().find(has)
    }

    /// The lines of the document's words that are about some kinds.
    fn means(&self, some: &[&Kind]) -> String {
        let of = |l: &&str| {
            let first = l.split([',', ':', ' ']).next().unwrap_or_default();
            some.iter().any(|k| k.name.eq_ignore_ascii_case(first))
        };
        let all: Vec<String> = self
            .words
            .lines()
            .filter(of)
            .map(|l| format!("- {l}"))
            .collect();
        all.join("\n")
    }
}

/// What is asked for first: which things stand on these pages. `before` is what
/// the page before them belongs to.
pub fn ask_contents(forms: &[Form], all: &[u32], before: Option<&str>) -> String {
    let tops: Vec<&str> = forms
        .iter()
        .filter_map(|f| Some(f.top()?.name.as_str()))
        .collect();
    let each = tops.join(" or ");
    let mut t = format!(
        "Say what stands on pages {}. Copy nothing else from them yet.\n\n\
         Write one block for each {each}, and [end] as the last line. For example:\n\n",
        listed(all)
    );
    for (i, top) in tops.iter().enumerate() {
        let _ = write!(
            t,
            "[{top}]\nname: {}\npages: {}\n",
            match *top {
                "pattern" => "Moss Cowl",
                "recipe" => "Barley Soup",
                _ => "…",
            },
            ["1 to 2", "3"].get(i).unwrap_or(&"4"),
        );
    }
    let mean = |top: &&str| match *top {
        "pattern" => {
            Some("- [pattern] is something to make by hand, such as knitting or crochet.\n")
        }
        "recipe" => Some("- [recipe] is something to eat or to drink.\n"),
        _ => None,
    };
    let means: Vec<&str> = tops.iter().filter_map(mean).collect();
    let _ = write!(
        t,
        "[left out]\npages: 5\nwhy: an advertisement\n[end]\n\n{}\
         - name: the title, as it is printed or written. Where it has none, say in a few words \
         what it is.\n\
         - pages: all the pages it goes over, by the numbers they have here.\n\
         - One {each} is one block, however many pages, sizes or parts it has. The back of a \
         card, or a page that goes on in the middle, belongs with the page before it.\n\
         - Where one ends and another begins on the same page, both blocks have that page.\n\
         - Every page stands in some block.\n",
        means.concat()
    );
    if let Some(name) = before {
        let _ = writeln!(
            t,
            "- The page before these belongs to “{name}”. If it goes on here, give it a block with \
             just that name."
        );
    }
    t
}

/// What came of that, and what is wrong with it.
pub fn contents(forms: &[Form], all: &[u32], text: &str) -> (Contents, Vec<Fault>) {
    let mut c = Contents::default();
    let mut out = Vec::new();
    let (lines, whole) = lines(text);
    enum On {
        Piece,
        Left,
        No,
    }
    let mut on = On::No;
    for (at, l) in &lines {
        let at = *at;
        if let Some((name, v)) = head(l) {
            let of = |f: &Form| f.top().is_some_and(|k| k.name.eq_ignore_ascii_case(&name));
            on = On::No;
            match name.as_str() {
                "cannot see" => c.blind = true,
                "unsure" => c.unsure.push(v),
                "left out" => {
                    on = On::Left;
                    c.left.push((Vec::new(), v));
                }
                _ => match forms.iter().position(of) {
                    Some(form) => {
                        on = On::Piece;
                        c.pieces.push(Piece {
                            line: at,
                            form,
                            name: v,
                            pages: Vec::new(),
                            shared: Vec::new(),
                        });
                    }
                    None => out.push(bad(at, format!("{l} is no block there is."))),
                },
            }
            continue;
        }
        let of = pair(l);
        let of = of.as_ref().map(|(n, v)| (n.as_str(), *v));
        let mut paged = |v: &str| match pages(v) {
            Some(p) => {
                if let Some(no) = p.iter().find(|p| !all.contains(p)) {
                    let has = listed(all);
                    out.push(bad(
                        at,
                        format!("There is no page {no} here: there are {has}."),
                    ));
                }
                p.into_iter().filter(|p| all.contains(p)).collect()
            }
            None => {
                out.push(bad(at, format!("“{v}”: write pages as 1 to 3, or 1, 4.")));
                Vec::new()
            }
        };
        match (&on, of) {
            (On::Piece, Some(("name", v))) => {
                c.pieces.last_mut().expect("one is on").name = v.chars().take(200).collect();
            }
            (On::Piece, Some(("pages" | "page", v))) => {
                c.pieces.last_mut().expect("one is on").pages = paged(v);
            }
            (On::Left, Some(("pages" | "page", v))) => {
                c.left.last_mut().expect("one is on").0 = paged(v);
            }
            (On::Left, Some((_, v))) => {
                c.left.last_mut().expect("one is on").1 = v.chars().take(200).collect();
            }
            _ => out.push(odd(at, format!("“{}” is not asked for here.", brief(l)))),
        }
    }
    if c.blind {
        return (c, Vec::new());
    }
    if !whole {
        out.push(bad(0, NO_END));
    }
    for p in &c.pieces {
        if p.name.is_empty() || p.name == "…" {
            out.push(bad(p.line, "This one has no name."));
        }
        if p.pages.is_empty() {
            out.push(bad(p.line, "This one has no pages."));
        }
        if p.pages.windows(2).any(|w| w[1] > w[0] + 1) {
            out.push(odd(
                p.line,
                format!(
                    "Its pages {} are not all in a row. Is one missing?",
                    listed(&p.pages)
                ),
            ));
        }
    }
    let same = |a: &Piece, b: &Piece| a.form == b.form && title(&a.name) == title(&b.name);
    for (i, p) in c.pieces.iter().enumerate() {
        if c.pieces[..i].iter().any(|q| same(p, q)) {
            out.push(bad(
                p.line,
                format!(
                    "There are two blocks for “{}”. One is one block, with all its pages.",
                    brief(&p.name)
                ),
            ));
        }
    }
    let named = |n: &&u32| {
        let of = |all: &Vec<u32>| all.contains(n);
        !c.pieces.iter().any(|p| of(&p.pages)) && !c.left.iter().any(|l| of(&l.0))
    };
    let gone: Vec<u32> = all.iter().filter(named).copied().collect();
    if !gone.is_empty() {
        out.push(bad(
            0,
            format!(
                "No block has page {}. Say what it belongs to, or that it is [left out].",
                listed(&gone)
            ),
        ));
    }
    (c, out)
}

/// Whether each of them is what its pages say: one with rows to knit is no
/// recipe, whatever it is called.
pub fn misnamed(forms: &[Form], c: &Contents, held: impl Fn(u32) -> Pages) -> Vec<Fault> {
    let rows = |p: &Piece| forms.get(p.form).is_some_and(|f| f.row().is_some());
    let Some(is) = forms.iter().find(|f| f.row().is_some()).and_then(Form::top) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for p in c.pieces.iter().filter(|p| !rows(p)) {
        let of = |n: &&u32| !c.pieces.iter().any(|q| rows(q) && q.pages.contains(n));
        let found = p.pages.iter().filter(of);
        if let Some((n, l)) = found.filter_map(|n| Some((n, held(*n).rows()?))).next() {
            let what = format!(
                "Page {n} has rows to work, such as “{l}”. Is it a [{}]?",
                is.name
            );
            out.push(odd(p.line, what));
        }
    }
    out
}

/// A title without what makes no difference: `FERRY HAT (continued)`.
pub fn title(s: &str) -> String {
    let low = s.to_lowercase();
    let low = low.split(['(', '[']).next().unwrap_or_default();
    let low = low.replace("continued", " ").replace("cont.", " ");
    let all = low.split(|c: char| !c.is_alphanumeric());
    let all: Vec<&str> = all.filter(|w| !w.is_empty()).collect();
    match all.is_empty() {
        true => s.trim().to_lowercase(),
        false => all.join(" "),
    }
}

pub(crate) fn brief(s: &str) -> String {
    match s.char_indices().nth(80) {
        Some((at, _)) => format!("{}…", s[..at].trim_end()),
        None => s.to_owned(),
    }
}

/// What the person said they want, as a line of the rules.
fn wants(say: &str) -> Option<String> {
    let say = say.split_whitespace().collect::<Vec<_>>().join(" ");
    (!say.is_empty()).then_some(say)
}

const COLUMN: &str = "Under size: add a line that says which of the numbers is for it, such as \
column: 2 where it is always the second.";

const COPY: &str = "\
- Copy word for word, in the language it is in, with its own abbreviations and numbers. Do not \
improve, shorten, translate or explain.
- Do not guess. What you cannot read, or are not sure of, leave as far as you can read it, and add a \
line there such as [unsure: the last number is blurred]. What is crossed out, leave out.
";

impl Form {
    /// What is asked for second: what one of them is. Where it has no parts,
    /// that is all of it.
    pub fn ask_about(&self, p: &Piece, say: &str) -> String {
        let parts = self.in_parts();
        let Some(top) = self.top() else {
            return String::new();
        };
        let kinds: Vec<&Kind> = self.kinds().filter(|k| !parts || !repeats(k)).collect();
        let mut t = match parts {
            true => format!(
                "Say what the {} “{}” is, what it needs, and which parts it has. It stands on \
                 page {}. Do not copy its {} yet: they come later, part by part.\n",
                top.name,
                p.name,
                listed(&p.pages),
                self.row().map(|k| look::many(&k.name)).unwrap_or_default(),
            ),
            false => format!(
                "Copy the {} “{}”, all of it. It stands on page {}. Copy nothing of another one \
                 on the same page.\n",
                top.name,
                p.name,
                listed(&p.pages)
            ),
        };
        t.push_str(
            "\nWrite lines of plain text. A name in square brackets begins a thing, and its fields \
             come under it, one to a line. Leave out a field the pages say nothing about. The last \
             line is [end].\n\nTHE THINGS\n",
        );
        for k in &kinds {
            let _ = writeln!(t, "[{}]", k.name);
            for f in k.fields.iter().filter(|f| asked(k, f)) {
                let is = given(k, f);
                let _ = writeln!(t, "  {}: {is}", f.name);
            }
        }
        let _ = write!(t, "\n{}\n", self.means(&kinds));
        t.push_str("\nEXAMPLE, of the form only\n");
        for k in &kinds {
            let _ = writeln!(t, "[{}]", k.name);
            for f in k.fields.iter().filter(|f| asked(k, f)).take(3) {
                let v = match f.ty {
                    Type::File => "1",
                    Type::Day => "2026-12-24",
                    _ => f.choices.first().map_or("…", String::as_str),
                };
                let _ = writeln!(t, "{}: {v}", f.name);
            }
        }
        if parts {
            t.push_str(
                "[part: Brim]\npages: 1\n[part: Body]\npages: 1 to 2\n[part: Sleeve]\npages: 2\n\
                 made: 2 times\n",
            );
        }
        t.push_str("[end]\n\nRULES\n");
        t.push_str(COPY);
        t.push_str("- There may be many of a kind: give each a block of its own.\n");
        if parts {
            t.push_str(
                "- After those come the parts, in the order they are worked: Brim, Body, Crown, \
                 Finishing. Give each one name of its own, and its pages. Everything there is to do, from casting \
                 on to weaving in ends, is in one of them; notes and materials are in none.\n\
                 - A part that is made several times just alike, as two sleeves, stands once, with \
                 made: 2 times. Where the pattern words the second one differently, it is a part \
                 of its own.\n\
                 - Use the pattern's own headings, where it has some. One with no headings has one part: \
                 Whole.\n",
            );
            if self.sections().is_some() {
                t.push_str(
                    "- Some patterns give a stitch pattern with rows of its own (“Rib: Row 1: … \
                     Row 2: …”), and later only say to work in it. Before the parts, name each of \
                     those: [stitch pattern: Rib], with its pages. It is no part. One that is given \
                     in two widths, as 5 (7), stands once.\n",
                );
            }
            match wants(say) {
                Some(say) => {
                    let _ = writeln!(
                        t,
                        "- If it has several sizes, as 42 (46, 50), choose one, and say in size: \
                         which it is and its measurements. Give only its numbers everywhere. {} The \
                         person says: {say}",
                        COLUMN
                    );
                }
                None => {
                    t.push_str(
                    "- If it has several sizes, as 42 (46, 50), choose the one in the middle, and \
                     say in size: which it is and its measurements. Give only its numbers \
                     everywhere, and add [unsure: which size is wanted; there are …]. ",
);
                    let _ = writeln!(t, "{COLUMN}");
                }
            }
        } else if let Some(say) = wants(say) {
            let _ = writeln!(t, "- The person says: {say}");
        }
        t
    }

    /// What came of that, and what is wrong with it.
    pub fn about(&self, p: &Piece, text: &str, held: &mut Pages) -> (About, Vec<Fault>) {
        let mut a = About::default();
        let mut out = Vec::new();
        let (all, whole) = lines(text);
        let parts = self.in_parts();
        let mut in_part = false;
        for (at, l) in all {
            if l.eq_ignore_ascii_case(BLIND) {
                a.blind = true;
                return (a, Vec::new());
            }
            if let Some((name, v)) = head(&l) {
                let cloth = name == "stitch pattern" && self.sections().is_some();
                in_part = parts && (name == "part" || cloth);
                if in_part {
                    a.parts.push(Part {
                        line: at,
                        name: v.chars().take(100).collect(),
                        pages: p.pages.clone(),
                        times: 1,
                        cloth,
                    });
                    continue;
                }
                let row = self.row().filter(|k| k.name.eq_ignore_ascii_case(&name));
                if row.is_some_and(|_| parts) || name.starts_with("repeat") {
                    out.push(bad(
                        at,
                        format!("{l} is for a later step. Leave it out here."),
                    ));
                }
            } else if in_part {
                let part = a.parts.last_mut().expect("one is on");
                match pair(&l).as_ref().map(|(n, v)| (n.as_str(), *v)) {
                    Some(("pages" | "page", v)) => match pages(v) {
                        Some(all) if all.iter().all(|n| p.pages.contains(n)) => part.pages = all,
                        _ => out.push(bad(
                            at,
                            format!("“{v}”: its pages are among {}.", listed(&p.pages)),
                        )),
                    },
                    Some(("made", v)) => {
                        let n = v.chars().take_while(char::is_ascii_digit);
                        let n: Option<u32> = n.collect::<String>().parse().ok();
                        part.times = n.filter(|n| (1..=50).contains(n)).unwrap_or(1);
                    }
                    _ => out.push(odd(
                        at,
                        format!("“{}” is not asked for of a part here.", brief(&l)),
                    )),
                }
                continue;
            }
            let column = pair(&l).filter(|p| parts && p.0 == "column");
            if let Some((_, v)) = column {
                let n = v.chars().skip_while(|c| !c.is_ascii_digit());
                let n = n
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
                    .parse::<usize>();
                a.column = n.ok().and_then(|n| n.checked_sub(1));
                continue;
            }
            a.lines.push((at, l));
        }
        if !whole {
            out.push(bad(0, NO_END));
        }
        let of = held.sizes().filter(|_| parts);
        if let Some(of) = of.filter(|of| a.column.is_none_or(|c| c >= *of)) {
            a.column = None;
            out.push(odd(
                0,
                format!(
                    "The pages have numbers for {of} sizes. Say under size: which of them is for \
                     the one you chose, such as column: 2 where it is the second."
                ),
            ));
        }
        if parts && !a.parts.iter().any(|p| !p.cloth) {
            out.push(bad(
                0,
                "It names no part. Give each a line such as [part: Brim], and its pages.",
            ));
        }
        if a.parts.len() > MOST_PARTS {
            out.push(bad(0, format!("It has more than {MOST_PARTS} parts.")));
        }
        for (i, x) in a.parts.iter().enumerate() {
            if x.name.is_empty() {
                out.push(bad(x.line, "This part has no name."));
            }
            let same = |y: &&Part| y.cloth == x.cloth && y.name.eq_ignore_ascii_case(&x.name);
            if a.parts[..i].iter().any(|y| same(&y)) {
                out.push(bad(
                    x.line,
                    format!(
                        "There are two parts called {}. Give each a name of its own, such as {} 2.",
                        x.name, x.name
                    ),
                ));
            }
        }
        if out.iter().any(|f| f.bad) {
            return (a, out);
        }
        let j = self.join(&p.pages, &a, &[]);
        let r = match self.read(&[&j.text]) {
            Ok(r) => r,
            Err(e) => {
                out.push(bad(j.line(e.line).map_or(0, |l| l.1), e.why));
                return (a, out);
            }
        };
        let top = self.top().expect("it has one");
        if r.items.len() != 1 {
            out.push(bad(
                0,
                format!(
                    "It is about one {}, and there are {} here. The others have steps of their own.",
                    top.name,
                    r.items.len()
                ),
            ));
        }
        a.size = r.items.iter().find_map(|i| match i {
            crate::read::Item::One(n) => crate::lay::text(top, n, "size").map(str::to_owned),
            _ => None,
        });
        self.faults(&r, &j, held, &mut out);
        if !parts {
            for k in self.kinds().filter(|k| k.within.contains(&top.kind)) {
                if !r.told.iter().any(|t| t.kind == k.kind) {
                    out.push(odd(0, format!("There is no [{}] in it.", k.name)));
                }
            }
        }
        let at = |f: &Fault| (f.line == 0, f.line);
        out.sort_by_key(at);
        (a, out)
    }

    /// What reading it says, and what its pages say, in the lines of the step.
    fn faults(&self, r: &crate::Answer, j: &Joined, held: &mut Pages, out: &mut Vec<Fault>) {
        for (at, what) in &r.faults {
            out.push(odd(j.line(*at).map_or(0, |l| l.1), what));
        }
        for (at, what) in self.beside(r, held).0 {
            out.push(odd(j.line(at).map_or(0, |l| l.1), what));
        }
    }

    /// Holds every thing against the page it says it is on. Each fault with the
    /// line in the answer; and the lines of what is on no page so, but follows
    /// from one that says how it goes on.
    pub fn beside(&self, r: &crate::Answer, held: &mut Pages) -> (Lines, Lines) {
        let (mut out, mut follows) = (Vec::new(), Vec::new());
        let (mut many, mut not) = (0, 0);
        let mut copied_rows: Vec<&str> = Vec::new();
        let chart = |v: &str| v.to_lowercase().contains("chart");
        for t in &r.told {
            let Some(k) = self.doc.kind(t.kind) else {
                continue;
            };
            let top = k.within.contains(&0);
            let title = k.title().map(|f| f.key);
            let own = t
                .texts
                .iter()
                .any(|(_, v)| v.contains("(not in the pattern)"));
            let words = t.texts.iter().find(|x| Some(x.0) == title);
            // worked out from one before it that does stand there
            let on = words.filter(|w| repeats(k) && !chart(&w.1)).and_then(|w| {
                match held.find(&w.1, None, t.line) {
                    Stands::Like(_) if copied_rows.iter().any(|c| alike(c, &w.1)) => {
                        held.goes_on(t.page)
                    }
                    Stands::Yes => {
                        copied_rows.push(&w.1);
                        None
                    }
                    _ => None,
                }
            });
            if let Some(on) = &on {
                follows.push((t.line, on.clone()));
            }
            for (key, v) in &t.texts {
                let Some(f) = k.fields.iter().find(|f| f.key == *key) else {
                    continue;
                };
                // of the one at the top, all but its name may be put together,
                // and one of some choices is the document's word, not the page's
                let copied = f.choices.is_empty()
                    && (Some(*key) == title || !top && f.name != "name" && f.name != "side");
                if own || !copied || Some(&f.name) == self.shared_name().as_ref() {
                    if !own {
                        // it is there, and that is all there is to ask
                        held.find(v, t.page, t.line);
                        held.put_together(v, t.line);
                    }
                    continue;
                }
                if repeats(k) && Some(*key) == title && !t.cloth && every_other(v) {
                    out.push((
                        t.line,
                        format!(
                            "“{}” is no step of its own: it says how some of the rows before it \
                             are worked. Write each of those rows on its own line, with its own \
                             words.",
                            brief(v)
                        ),
                    ));
                }
                let count = f.name == "count" && repeats(k);
                if on.is_some() && (Some(*key) == title || count) {
                    continue;
                }
                let stands = held.find(v, t.page, t.line);
                // which line of a chart it is, no text says
                if chart(v) {
                    continue;
                }
                let stands = match stands {
                    Stands::No(is) if t.page.is_some() => match held.find(v, None, t.line) {
                        Stands::Yes => Stands::Yes,
                        _ => Stands::No(is),
                    },
                    Stands::Like(is) => match held.find(v, None, t.line) {
                        Stands::Yes => Stands::Yes,
                        _ => Stands::No(Some(is)),
                    },
                    s => s,
                };
                // [repeat 16 times] with "Work in rib" in it: "Work 16 rows in rib"
                let stands = match (stands, v.split_once(' ')) {
                    (Stands::No(is), Some((w, rest)))
                        if repeats(k) && w.eq_ignore_ascii_case("work") =>
                    {
                        let mut some = ["rows", "rnds", "rounds"].iter();
                        let mut there = |w: &str| {
                            ["", "of "].iter().any(|of| {
                                let so = format!("{w} {of}{rest}");
                                matches!(held.find(&so, None, t.line), Stands::Yes)
                            })
                        };
                        match some.any(|w| there(w)) {
                            true => Stands::Yes,
                            false => Stands::No(is),
                        }
                    }
                    (s, _) => s,
                };
                if count && matches!(stands, Stands::No(_)) {
                    if !r.proved.contains(&t.line) {
                        many += 1;
                        not += 1;
                        out.push((
                            t.line,
                            format!(
                                "The page has no “{}”. Give a number of stitches only where the \
                                 page gives one.",
                                brief(v)
                            ),
                        ));
                    }
                    continue;
                }
                if v.contains("[?]") {
                    out.push((
                        t.line,
                        format!("Something in “{}” could not be read.", brief(v)),
                    ));
                }
                if let Some(said) = lazy(v).filter(|_| repeats(k)) {
                    out.push((
                        t.line,
                        format!(
                            "“{said}” is no help on a small screen. Write out what it stands for."
                        ),
                    ));
                }
                if repeats(k) && Some(*key) == title && again(v) && !t.cloth {
                    out.push((
                        t.line,
                        format!(
                            "“{}” is a repeat. Write the rows once, between [repeat 4 times] and \
                             [end repeat], and count the first time too. Where their numbers change \
                             each time, write each row out.",
                            brief(v)
                        ),
                    ));
                    continue;
                }
                match stands {
                    Stands::Unknown => {}
                    Stands::Yes => many += 1,
                    Stands::Like(_) => {}
                    Stands::No(is) => {
                        (many, not) = (many + 1, not + 1);
                        let from = held.refers(t.page).filter(|_| repeats(k));
                        let out_of = from.map_or(String::new(), |f| {
                            format!(" If you wrote it out from “{f}”, leave it.")
                        });
                        out.push((
                            t.line,
                            match is {
                                Some(is) => format!(
                                    "“{}” does not stand so on the page. In its text is: “{is}”.{out_of}",
                                    brief(v)
                                ),
                                None => format!(
                                    "“{}” does not stand in the page's text.{out_of}",
                                    brief(v)
                                ),
                            },
                        ));
                    }
                }
            }
        }
        for (line, to) in &r.until {
            // "68 sts": the words round it may be the reader's own
            let from = to.find(|c: char| c.is_ascii_digit());
            let Some(from) = from.map(|n| &to[n..]) else {
                continue;
            };
            let what: Vec<&str> = from.split_whitespace().take(2).collect();
            let what = what.join(" ");
            if let Stands::No(_) = held.find(&what, None, *line) {
                out.push((
                    *line,
                    format!("“{what}”, which this goes on until, does not stand on the page."),
                ));
            }
        }
        if many >= 6 && not * 2 > many {
            // a text in signs of its own, or none of what is seen on the page
            out.retain(|o| !o.1.contains("page"));
        }
        (out, follows)
    }

    fn shared_name(&self) -> Option<String> {
        shared(&self.kinds().collect::<Vec<_>>()).cloned()
    }

    /// What is asked for third: the rows of one part.
    ///
    /// `sent` is where its pages only send to another place, and the pages that
    /// may be: “as for the right mitten”.
    pub fn ask_rows(
        &self,
        p: &Piece,
        a: &About,
        part: &Part,
        say: &str,
        sent: Option<&(String, Vec<u32>)>,
    ) -> String {
        let Some((top, row)) = self.top().zip(self.row()) else {
            return String::new();
        };
        let rows = look::many(&row.name);
        let mut t = match part.cloth {
            true => format!(
                "Copy the {rows} of the stitch pattern “{}”, of the {} “{}”, page {}. Only those: \
                 where it is used comes in other steps.\n",
                part.name,
                top.name,
                p.name,
                listed(&part.pages)
            ),
            false => format!(
                "Copy everything there is to do in the part “{}” of the {} “{}”, page {}. Copy \
                 nothing of its other parts.\n",
                part.name,
                top.name,
                p.name,
                listed(&part.pages)
            ),
        };
        let others = a.parts.iter().filter(|x| !x.cloth && x.line != part.line);
        let others: Vec<&str> = others.map(|x| x.name.as_str()).collect();
        if !others.is_empty() && !part.cloth {
            let _ = writeln!(t, "The others are: {}.", others.join(", "));
        }
        let first = part.pages.first().copied().unwrap_or(1);
        match part.cloth {
            true => {
                let _ = write!(
                    t,
                    "\nWrite each row on one line, as the pattern says it, and [end] last:\n\n\
                     [page: {first}]\n\
                     repeats: 8 rows\n\
                     Row 1 (RS): K1, *p1, k1; rep from * to end.\n\
                     Row 2 and all WS rows: Purl.\n\
                     Row 3: Rep Row 1.\n\
                     [end]\n\nRULES\n\
                     - repeats: is after how many rows it begins again. “Rep Rows 1–8 for pat” is \
                     repeats: 8 rows, and no row.\n\
                     - “Row 2 and all WS rows” and “Rep Row 1” stay as they are, and so do numbers \
                     for several widths, as 5 (7).\n"
                );
            }
            false => {
                let _ = write!(
                    t,
                    "\nWrite each row or round on one line, and each step that is none, in the \
                     order they are done, and [end] last. For example:\n\n\
                     [page: {first}]\n\
                     Cast on 80 sts.\n\
                     Rows 1 to 4: *K2, p2; rep from * to end.\n\
                     Row 5 (RS): K2, k2tog, k to end. (79 sts)\n\
                     Row 6: Purl.\n\
                     note: Place a marker here.\n\
                     [repeat 3 times]\n\
                     Row 7: Knit.\n\
                     Row 8: Purl.\n\
                     [end repeat]\n\
                     Cast off.\n\
                     [end]\n\nRULES\n\
                     - What the pattern calls a row comes first, then a colon, then its words. A step \
                     without a name has no colon before it. Two sentences that are two things to do \
                     are two lines.\n\
                     - Where it gives the number of stitches after a row, that comes last, in \
                     brackets.\n\
                     - note: is for what is to be done besides in the row above it.\n\
                     - [page: 2] stands where the page changes.\n"
                );
                t.push_str(
                    "- What is repeated stands once, between [repeat 4 times] and [end repeat]. The \
                     number is how often it is done in all, the first time too: “work rows 5 to 8, \
                     then repeat them 3 more times” is [repeat 4 times]. One may stand inside \
                     another.\n\
                     - “Work 16 rows in rib” is [repeat 16 times] with one line in it, unless rib \
                     is a stitch pattern with rows of its own.\n\
                     - Where there is something to reach and no number, it is [repeat until it \
                     measures 30 cm].\n\
                     - A repeat within one row, as *k2, p2* to the end, stays in its words.\n\
                     - “Rnd 2 and every even rnd: Knit” goes in each place it is done: Rnd 1, Rnd 2, \
                     Rnd 3, Rnd 4, each on its line.\n\
                     - “Repeat these 2 rows, with 2 stitches fewer each time” is no repeat. Write \
                     each row out, with its own number and words.\n\
                     - “As before” or “like the back” is no help on a small screen. Write out what it \
                     stands for.\n\
                     - What stands only in a chart, do not read out. Name its line: Row 3: Work row 3 \
                     of chart A.\n",
                );
                if part.times > 1 {
                    let _ = writeln!(
                        t,
                        "- This part is made {} times. Write it once: that is known already.",
                        part.times
                    );
                }
            }
        }
        if let Some((words, pages)) = sent.filter(|_| !part.cloth) {
            let _ = writeln!(
                t,
                "- The page says “{words}”. If that is in this part, write out all of its {rows}: \
                 those it names as it gives them, and the others as they are in the place it means. \
                 Page {} is there for that alone. Work out no number yourself: where one is to be \
                 other than there, mark it [unsure: …].",
                listed(pages)
            );
        }
        t.push_str(COPY);
        if let Some(size) = &a.size {
            let which = a.column.and_then(|c| {
                let nth = ["first", "second", "third", "fourth", "fifth", "sixth"].get(c)?;
                let one = ["42", "46", "50"].get(c);
                let one = one.map_or(String::new(), |o| format!(": of 42 (46, 50) that is {o}"));
                Some(format!(" Always the {nth} number{one}."))
            });
            let _ = writeln!(
                t,
                "- If there are numbers for several sizes, as 42 (46, 50), give only the one for the \
                 size.{} The size is: {size}",
                which.unwrap_or_default()
            );
        } else if let Some(say) = wants(say) {
            let _ = writeln!(t, "- The person says: {say}");
        }
        let cloths: Vec<&str> = (a.parts.iter())
            .filter(|x| x.cloth)
            .map(|x| x.name.as_str())
            .collect();
        if !cloths.is_empty() && !part.cloth {
            let _ = write!(
                t,
                "\nThese stitch patterns were copied already: {}. Where this part only says to work \
                 in them, or puts them side by side, do not write their rows out. Write, among the \
                 other lines:\n{}",
                cloths.join(", "),
                SIDE.split_once("[across]").map_or(String::new(), |s| {
                    let s = s.1.replace("- A pattern that has nothing side by side needs none of this.\n", "");
                    let cut = |l: &&str| {
                        !l.starts_with("- Inside a [stitch") && !l.starts_with("- A border before")
                            && !l.starts_with("[part: First")
                            && !l.starts_with("are: my app")
                    };
                    let all: Vec<&str> = s.lines().filter(cut).collect();
                    format!("[across]{}\n", all.join("\n"))
                }),
            );
        }
        t
    }

    /// What came of that, and what is wrong with it. `cloths` are the stitch
    /// patterns there are already.
    pub fn rows(
        &self,
        p: &Piece,
        a: &About,
        part: &Part,
        text: &str,
        cloths: &[(Part, Rows)],
        held: &mut Pages,
    ) -> (Rows, Vec<Fault>) {
        let mut out = Vec::new();
        let (all, whole) = lines(text);
        let r = self.formed(part, all, &p.pages, &mut out);
        if r.blind {
            return (r, Vec::new());
        }
        if !whole {
            out.push(bad(0, NO_END));
        }
        if r.lines
            .iter()
            .all(|l| l.1.starts_with('[') && !l.1.starts_with("[row"))
        {
            let across = r.lines.iter().any(|l| l.1 == "[across]");
            if !across {
                out.push(bad(0, "Nothing that is to be done stands in it."));
            }
        }
        if out.iter().any(|f| f.bad) {
            return (r, out);
        }
        // alone, but for the stitch patterns it may name
        let known = cloths.iter().filter(|_| !part.cloth);
        let (mut parts, mut each): (Vec<Part>, Vec<Option<Rows>>) =
            known.map(|(p, r)| (p.clone(), Some(r.clone()))).unzip();
        parts.push(part.clone());
        each.push(Some(r.clone()));
        let own = parts.len();
        let about = About {
            lines: a.lines.clone(),
            parts,
            ..About::default()
        };
        let j = self.join(&p.pages, &about, &each);
        let at = |l: u32| j.line(l).filter(|l| l.0 == own).map(|l| l.1);
        match self.read(&[&j.text]) {
            Err(e) => match at(e.line) {
                None if e.line > 0 => {}
                at => out.push(bad(at.unwrap_or(0), e.why)),
            },
            Ok(mut got) => {
                got.told.retain(|t| at(t.line).is_some());
                let mut all = got.faults.clone();
                all.extend(self.beside(&got, held).0);
                if let Some(c) = a.column.filter(|_| !part.cloth) {
                    // a number the stitches come to is right, wherever else it stands
                    let mut own = held.of_other_sizes(c);
                    own.retain(|o| at(o.0).is_some() && !got.proved.contains(&o.0));
                    all.extend(own);
                }
                for (line, what) in all {
                    // the others have steps of their own
                    match at(line) {
                        None if line > 0 => {}
                        at => out.push(odd(at.unwrap_or(0), what)),
                    }
                }
            }
        }
        out.sort_by_key(|f| (f.line == 0, f.line));
        out.dedup();
        (r, out)
    }

    /// Makes the form of the lines a pattern has.
    fn formed(
        &self,
        part: &Part,
        all: Vec<(u32, String)>,
        its: &[u32],
        out: &mut Vec<Fault>,
    ) -> Rows {
        let mut r = Rows::default();
        let Some(row) = self.row() else { return r };
        let title = row.title().map_or("words", |f| f.name.as_str());
        let has = |name: &str| field(row, name, Type::Text).is_some();
        // whether the lines of a row stand in the form already, or in an [across]
        let (mut fields, mut across) = (false, false);
        // the words of the last row, to go on with
        let mut last: Option<usize> = None;
        for (at, l) in all {
            if l.eq_ignore_ascii_case(BLIND) {
                r.blind = true;
                return r;
            }
            let mark = self.mark(&l);
            if let Some(m) = mark {
                match m {
                    Mark::Page(n) if !its.contains(&n) => {
                        out.push(bad(
                            at,
                            format!("Its pages are {}, and not {n}.", listed(its)),
                        ));
                        continue;
                    }
                    Mark::Page(_) | Mark::Unsure(_) => {}
                    Mark::Shared(name, v) => {
                        if !v.eq_ignore_ascii_case(&part.name) {
                            out.push(bad(
                                at,
                                format!(
                                    "[{name}: {v}] does not belong here: this is {} alone.",
                                    part.name
                                ),
                            ));
                        }
                        continue;
                    }
                    Mark::Begin(_) => continue,
                    Mark::Def(_) | Mark::EndDef if part.cloth => continue,
                    Mark::Def(name) => {
                        out.push(bad(
                            at,
                            format!(
                                "The rows of {name} are a step of their own. Leave them out here."
                            ),
                        ));
                        continue;
                    }
                    Mark::Kind(k) => {
                        if k != row.kind {
                            out.push(bad(
                                at,
                                format!("{l} is not asked for here, but rows alone."),
                            ));
                        }
                        (fields, across) = (true, false);
                        last = None;
                    }
                    Mark::Repeat(_) | Mark::EndRepeat if part.cloth => {
                        out.push(bad(
                            at,
                            "A stitch pattern has each of its rows once, and no repeat. After how \
                             many it begins again is said with repeats: 8 rows.",
                        ));
                        continue;
                    }
                    Mark::Across => (across, fields, last) = (true, false, None),
                    _ => (across, fields, last) = (false, false, None),
                }
                r.lines.push((at, l));
                continue;
            }
            if fields || across {
                r.lines.push((at, l));
                continue;
            }
            let low = l.to_lowercase();
            if part.cloth && low.starts_with("rep") && !low.contains('*') && !low.contains("k") {
                // "repeats: 8 rows", "Rep Rows 1-8 for pat."
                let all = low.split(|c: char| !c.is_ascii_digit());
                let most = all.filter_map(|n| n.parse::<u32>().ok()).max();
                if let Some(n) = most
                    .filter(|_| low.contains("row") || low.contains("rnd") || low.contains("round"))
                {
                    let to = r
                        .lines
                        .iter()
                        .take_while(|x| x.1.starts_with("[page"))
                        .count();
                    r.lines.insert(to, (at, format!("repeats: {n} rows")));
                    last = last.map(|n| n + 1);
                    continue;
                }
            }
            let l = l.trim_start_matches(['-', '•', ' ']).to_owned();
            if let (Some((name, v)), Some(_)) = (pair(&l), last) {
                if name == "note" && has("note") && !v.is_empty() {
                    r.lines.push((at, format!("note: {v}")));
                    continue;
                }
            }
            let (name, side, words, count) = parted(&l);
            if let Some(n) = name.as_ref().filter(|_| !part.cloth) {
                let low = n.to_lowercase();
                let many = [
                    "all ws",
                    "all rs",
                    "every",
                    "all even",
                    "all odd",
                    "all other",
                ];
                if many.iter().any(|m| low.contains(m)) {
                    let what = format!(
                        "“{n}” is more than one. Write it in each place it is done, with its own \
                         number."
                    );
                    out.push(odd(at, what));
                }
            }
            let goes_on = name.is_none()
                && l.starts_with(char::is_lowercase)
                && last.is_some_and(|n| !r.lines[n].1.ends_with(['.', '!', ')', ':']));
            if goes_on {
                let n = last.expect("there is one");
                let more = format!(" {l}");
                r.lines[n].1.push_str(&more);
                continue;
            }
            r.lines.push((at, format!("[{}]", row.name)));
            last = Some(r.lines.len());
            r.lines.push((at, format!("{title}: {words}")));
            for (f, v) in [("name", name), ("side", side), ("count", count)] {
                if let Some(v) = v.filter(|_| has(f)) {
                    r.lines.push((at, format!("{f}: {v}")));
                }
            }
        }
        r
    }

    /// Joins the steps of one to an answer in the form of a single import. A part
    /// that is not there is marked as one that could not be read.
    pub fn join(&self, its: &[u32], a: &About, parts: &[Option<Rows>]) -> Joined {
        let mut j = Joined::default();
        let first = its.first().copied().unwrap_or(1);
        j.push(None, &format!("[cardinal: {}]", self.doc.name));
        j.push(None, &format!("[page: {first}]"));
        for (at, l) in &a.lines {
            j.push(Some((0, *at)), l);
        }
        let name = self.shared_name().unwrap_or_default();
        for cloth in [true, false] {
            for (i, (part, rows)) in a.parts.iter().zip(parts).enumerate() {
                if part.cloth != cloth {
                    continue;
                }
                let own = Some((i + 1, 0));
                let page = part.pages.first().copied().unwrap_or(first);
                j.push(own, &format!("[page: {page}]"));
                if part.times > 1 {
                    j.push(own, &format!("[repeat {} times]", part.times));
                }
                match cloth {
                    true => j.push(own, &format!("[stitch pattern: {}]", part.name)),
                    false => j.push(own, &format!("[{name}: {}]", part.name)),
                }
                match rows {
                    Some(r) if !r.blind => {
                        for (at, l) in &r.lines {
                            j.push(Some((i + 1, *at)), l);
                        }
                    }
                    _ => {
                        let what = match cloth {
                            true => "The stitch pattern",
                            false => "The part",
                        };
                        if !cloth {
                            let row = self.row();
                            let title = row.and_then(Kind::title).map_or("", |f| &f.name);
                            let row = row.map_or("", |k| &k.name);
                            j.push(own, &format!("[{row}]"));
                            j.push(
                                own,
                                &format!("{title}: See page {page}. This part was not copied."),
                            );
                        }
                        j.push(
                            own,
                            &format!(
                                "[unsure: {what} {} on page {page} could not be read]",
                                part.name
                            ),
                        );
                    }
                }
                if cloth {
                    j.push(own, "[end stitch pattern]");
                }
                if part.times > 1 {
                    j.push(own, "[end repeat]");
                }
            }
        }
        j.push(None, "[end]");
        j
    }

    /// What is wrong with the whole of one: what reading it finds, what its pages
    /// have, and which of their rows are not in it. Each with its line in it.
    /// `size` is which of several is wanted, from 0, where that is known; and
    /// `shared` are the pages something else stands on too.
    pub fn whole(
        &self,
        r: &crate::Answer,
        held: &mut Pages,
        size: Option<usize>,
        shared: &[u32],
    ) -> Vec<Fault> {
        let mut out: Vec<Fault> = r.faults.iter().map(|(at, w)| odd(*at, w)).collect();
        let (wrong, follows) = self.beside(r, held);
        out.extend(wrong.into_iter().map(|(at, w)| odd(at, w)));
        if let Some(size) = size.or_else(|| held.most_taken()) {
            let other = held.of_other_sizes(size).into_iter();
            let other = other.filter(|o| !r.proved.contains(&o.0));
            out.extend(other.map(|(at, w)| odd(at, w)));
        }
        let mut follows = follows.into_iter().filter(|f| !r.proved.contains(&f.0));
        if let Some((line, on)) = follows.next() {
            let what = match follows.count() {
                0 => "One row is".to_owned(),
                n => format!("{} rows are", n + 1),
            };
            out.push(Fault {
                person: true,
                ..odd(
                    line,
                    format!("{what} not on the page in these words, but worked out from “{on}”."),
                )
            });
        }
        if let Some(top) = self.top() {
            let left = match self.row() {
                None => held.passed_by(shared),
                Some(row) => {
                    let rows = r.told.iter().filter(|t| t.kind == row.kind);
                    held.sentences_left(&rows.map(|t| t.line).collect())
                }
            };
            for (page, words) in left.into_iter().take(6) {
                out.push(Fault {
                    gone: true,
                    page,
                    ..odd(
                        0,
                        format!(
                            "Page {page} has “{words}”, and that is not here. If it belongs to \
                             this {}, add it.",
                            top.name
                        ),
                    )
                });
            }
        }
        if let (None, Some(l), Some(top)) = (self.row(), held.rows(), self.top()) {
            out.push(odd(
                0,
                format!(
                    "Its pages have rows to work, such as “{l}”. Is it no {}?",
                    top.name
                ),
            ));
        }
        for (page, said) in held.written_out().into_iter().take(3) {
            if self.row().is_some() {
                out.push(Fault {
                    person: true,
                    page,
                    ..odd(
                        0,
                        format!("The page says “{said}” That was written out here. Is it right?"),
                    )
                });
            }
        }
        if self.row().is_some() {
            let mut left = held.left();
            // Rows 75–84, where each of them was written out: 75, 76, 77
            let names = r
                .told
                .iter()
                .flat_map(|t| &t.texts)
                .filter_map(|x| ends(&x.1));
            let one: BTreeSet<u32> = names.filter(|e| e.0 == e.1).map(|e| e.0).collect();
            left.retain(|l| match ends(&l.1) {
                Some((a, b)) if a < b && b - a < 200 => !(a..=b).all(|n| one.contains(&n)),
                _ => true,
            });
            let more = left.len().saturating_sub(8);
            for (page, row, near) in left.into_iter().take(8) {
                out.push(Fault {
                    gone: true,
                    page,
                    ..odd(
                        near,
                        format!("Page {page} has “{row}”, and nothing was copied of it."),
                    )
                });
            }
            if more > 0 {
                out.push(odd(0, format!("And {more} more rows like that.")));
            }
        }
        out.sort_by_key(|f| (f.line == 0, f.line));
        out
    }
}

/// "On even rows k3, p to last 3 sts": how rows are worked that stand elsewhere.
fn every_other(v: &str) -> bool {
    let low = v.to_lowercase();
    let low = low.strip_prefix("on ").unwrap_or(&low);
    let low = low.strip_prefix("all ").unwrap_or(low);
    let low = low.strip_prefix("the ").unwrap_or(low);
    [
        "even",
        "odd",
        "ws",
        "rs",
        "wrong side",
        "right side",
        "return",
    ]
    .iter()
    .filter_map(|w| low.strip_prefix(w))
    .any(|l| {
        ["rows", "rnds", "rounds"]
            .iter()
            .any(|r| l.trim_start().starts_with(r))
    })
}

impl crate::Answer {
    /// Whether one of its things has a line of its page in it.
    pub fn has(&self, line: &str) -> bool {
        let all = self.told.iter().flat_map(|t| &t.texts);
        let mut all = all.filter(|t| !t.1.is_empty());
        all.any(|t| crate::typed::holds(&t.1, line))
    }
}

impl Joined {
    fn push(&mut self, from: Option<(usize, u32)>, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
        self.from.push(from);
    }

    /// Where a line of it came from.
    pub fn line(&self, at: u32) -> Option<(usize, u32)> {
        *self.from.get((at as usize).checked_sub(1)?)?
    }
}

/// Whether words are a repeat of whole rows, which has a form of its own.
fn again(v: &str) -> bool {
    let low = v.to_lowercase();
    let mut all = low
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty());
    let first = all.next();
    let rows = ["row", "rows", "rnd", "rnds", "round", "rounds"];
    let what: Vec<&str> = all.take(4).collect();
    matches!(first, Some("rep" | "repeat"))
        && what.first() != Some(&"from")
        && what.iter().any(|w| rows.contains(w))
}

/// `Rows 75–84: …` or `Rnd 5`: the numbers of the first and the last of them.
fn ends(s: &str) -> Option<(u32, u32)> {
    let name = s.split(':').next().filter(|n| n.chars().count() <= 24)?;
    let rest = name.trim_start_matches(|c: char| !c.is_ascii_digit());
    (rest.len() < name.len()).then_some(())?;
    let mut all = rest
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty());
    let first = all.next()?.parse().ok()?;
    let last = all.next().and_then(|n| n.parse().ok());
    Some((first, last.unwrap_or(first)))
}

/// Words that stand for others, which nobody finds on a small screen.
fn lazy(v: &str) -> Option<&'static str> {
    let low = v.to_lowercase();
    let all = [
        "as before",
        "as above",
        "see above",
        "as for the first",
        "same as the first",
        "like the first",
        "as the first",
        "and so on",
        "etc.",
        "...",
        "…",
    ];
    all.into_iter().find(|w| low.contains(w))
}

/// `Row 1 (RS): K2, p2. (8 sts)`: its name, its side, its words, its count.
fn parted(l: &str) -> (Option<String>, Option<String>, String, Option<String>) {
    let (mut name, mut side, mut words) = (None, None, l.to_owned());
    let heads = [
        "row",
        "rnd",
        "round",
        "next",
        "set",
        "setup",
        "foundation",
        "chart",
        "omg",
        "reihe",
        "rang",
        "varv",
        "pind",
    ];
    if let Some((n, rest)) = l.split_once(':') {
        let n = n.trim_matches(['*', '_', ' ']);
        let low = n.to_lowercase();
        let first = low
            .split(|c: char| !c.is_alphabetic())
            .next()
            .unwrap_or_default();
        let known = heads.contains(&first.trim_end_matches('s'))
            || low.contains(" row")
            || low.contains(" rnd")
            || low.contains(" round");
        let digit = low.chars().any(|c| c.is_ascii_digit());
        let short = n.chars().count() <= 40
            && n.split(' ').count() <= 10
            && !n.contains(['*', ',', '.', ';']);
        if short
            && !rest.trim().is_empty()
            && (known || digit && low.starts_with(char::is_alphabetic))
        {
            let mut n = n.to_owned();
            for s in ["RS", "WS"] {
                if let Some(short) = n.strip_suffix(&format!("({s})")) {
                    (side, n) = (Some(s.to_owned()), short.trim_end().to_owned());
                }
            }
            name = Some(n);
            words = rest.trim_matches(['*', ' ']).to_owned();
            if rest.trim_start().starts_with('*') && !rest.trim_start().starts_with("**") {
                words = rest.trim().to_owned();
            }
        }
    }
    // R3: (sc 2, inc) x 6 (24)
    let bare = || {
        let at = words.trim_end().strip_suffix(')')?.rfind(" (")?;
        let n = words.trim_end()[at + 2..].trim_end_matches(')');
        let is = !n.is_empty() && n.chars().all(|c| c.is_ascii_digit());
        is.then(|| (at, n.to_owned()))
    };
    let count = counted(&words).or_else(|| name.as_ref().and_then(|_| bare()));
    let count = count.map(|(at, c)| {
        words.truncate(at);
        words = words.trim_end().to_owned();
        c
    });
    (name, side, words, count)
}

/// `(80 sts)` or `80 sts.` at the end of some words: where it begins, and what
/// it says.
fn counted(words: &str) -> Option<(usize, String)> {
    let end = words.trim_end().trim_end_matches('.');
    let at = match end.strip_suffix([')', ']']) {
        Some(inner) => inner.rfind(['(', '['])?,
        None => end.rfind(". ")? + 1,
    };
    let said = end[at..].trim_matches([' ', '(', ')', '[', ']', '=', '–', '-']);
    let digits = said.find(|c: char| !c.is_ascii_digit())?;
    let unit = said[digits..].trim().to_lowercase();
    let stitches = [
        "st", "m", "mask", "masch", "maill", "sc", "dc", "hdc", "tr", "ch", "loop",
    ];
    let is = digits > 0
        && !unit.is_empty()
        && unit.split_whitespace().count() <= 4
        && stitches.iter().any(|s| match s.len() {
            1 => unit == *s,
            _ => unit.starts_with(s),
        });
    let some = !words[..at].trim().is_empty();
    (is && some).then(|| (at, said.to_owned()))
}
