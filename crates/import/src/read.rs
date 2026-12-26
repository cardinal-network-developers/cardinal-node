//! Reads an answer: finds the form in whatever a chat window put around it,
//! and makes of its lines the things they say, each repeat as one.
//!
//! What cannot be taken in at all is a [`Wrong`], with why in words for the
//! person, and a text for them to give the model. What can be taken in but
//! for a line or two is, and those lines are shown, never silently dropped.

use crate::across::{cloth, works, Across, Cloth, Def};
use crate::form::{asked, field, keeps_pages, past_the_question, repeats, untils, Form};
use crate::{lay, MOST_BYTES, MOST_DEEP, MOST_FIELD, MOST_TEXT, MOST_THINGS, MOST_TIMES};
use look::{Field, Kind, Type, Value};

/// The most lines passed over that are told one by one.
const MOST_TOLD: usize = 20;

/// Why nothing of an answer can be used.
#[derive(Clone, Debug, PartialEq)]
pub struct Wrong {
    /// For the person.
    pub why: String,
    /// For the model that gave it: what to copy to it. Empty where it is
    /// not the model that has to do something.
    pub mend: String,
    /// The line of the answer it is about, from 1; 0 for all of it.
    pub line: u32,
}

impl Wrong {
    pub(crate) fn new(why: impl Into<String>) -> Wrong {
        let why = why.into();
        Wrong {
            mend: format!(
                "My app could not take that in. {why} Please give the whole answer again with \
                 that put right, in the same form."
            ),
            why,
            line: 0,
        }
    }
}

impl std::fmt::Display for Wrong {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Wrong {}

/// An answer that was read.
#[derive(Clone, Debug)]
pub struct Answer {
    pub(crate) form: Form,
    pub(crate) items: Vec<Item>,
    /// The stitch patterns that stand side by side in some of its rows.
    pub(crate) cloths: Vec<Cloth>,
    /// What the model was not sure of, in its own words.
    pub unsure: Vec<String>,
    /// What of the answer is not taken in, and why.
    pub passed_over: Vec<String>,
    /// What does not add up: a row left out, or too few times over.
    pub odd: Vec<String>,
    /// Both of these, each with the line it is about, from 1; 0 for none.
    pub faults: Vec<(u32, String)>,
    /// The lines of the rows whose words come to the stitches they say.
    pub(crate) proved: Vec<u32>,
    /// What it says of each thing, for whoever holds it against a page.
    pub(crate) told: Vec<Told>,
    /// What its repeats go on until, each with its line.
    pub(crate) until: Vec<(u32, String)>,
    /// It stops before its end: what to copy to the model, to go on.
    pub go_on: Option<String>,
}

/// The words of one thing, as they were given.
#[derive(Clone, Debug)]
pub(crate) struct Told {
    pub line: u32,
    pub kind: u64,
    pub page: Option<u32>,
    /// It stands in a stitch pattern.
    pub cloth: bool,
    pub texts: Vec<(u64, String)>,
}

#[derive(Clone, Debug)]
pub(crate) enum Item {
    One(Node),
    Again(Block),
    Across(Across),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Node {
    pub kind: u64,
    pub fields: Vec<(u64, Said)>,
    /// The fields that came from a line for all that follow, and in how many
    /// repeats that line stood.
    pub shared: Vec<(u64, usize)>,
    pub page: Option<u32>,
    pub items: Vec<Item>,
    /// The line it begins on.
    pub at: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Said {
    Value(Value),
    /// The picture of a page.
    Page(u32),
    /// A picture that came with the answer, by its name.
    File(String),
}

#[derive(Clone, Debug)]
pub(crate) struct Block {
    pub how: How,
    pub items: Vec<Item>,
    /// The line it begins on.
    pub at: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum How {
    Times(u32),
    Until(String),
}

/// A line in square brackets.
pub(crate) enum Mark {
    Begin(String),
    End,
    Kind(u64),
    Repeat(How),
    EndRepeat,
    /// A stitch pattern, by its name, and rows with several side by side.
    Def(String),
    EndDef,
    Across,
    EndAcross,
    Page(u32),
    Shared(String, String),
    Unsure(String),
    /// It looks like one, and is none there is.
    Unknown(String),
}

enum Frame {
    Node(Node),
    /// With what was shared before it began.
    Block(Block, Vec<Shared>),
    Def(Def),
}

#[derive(Clone)]
struct Shared {
    name: String,
    value: String,
    deep: usize,
}

struct Reader<'a> {
    form: &'a Form,
    stack: Vec<Frame>,
    items: Vec<Item>,
    defs: Vec<Def>,
    across: Option<Across>,
    shared: Vec<Shared>,
    page: Option<u32>,
    /// The field a line that is none goes on with.
    last: Option<u64>,
    /// Under a thing there is no such kind of: its fields are passed over.
    lost: bool,
    unsure: Vec<String>,
    passed: Vec<String>,
    many_passed: usize,
    count: u64,
    /// The line that is read.
    at: u32,
    faults: Vec<(u32, String)>,
    told: Vec<Told>,
    until: Vec<(u32, String)>,
}

impl Form {
    /// Reads an answer: all that was pasted, one part after another.
    pub fn read(&self, parts: &[&str]) -> Result<Answer, Wrong> {
        if parts.iter().map(|p| p.len()).sum::<usize>() > MOST_BYTES {
            return Err(Wrong::new(
                "The answer is longer than a megabyte, which no page of text is.",
            ));
        }
        let mut own = Vec::new();
        for p in parts {
            own.push(past_the_question(p).ok_or_else(|| {
                Wrong {
                    why: "That is the text for the AI, and not its answer. Give it to the AI with \
                      your pages, and copy what it answers."
                        .into(),
                    mend: String::new(),
                    line: 0,
                }
            })?);
        }
        let (lines, whole) = self.joined(&own);
        let mut r = Reader {
            form: self,
            stack: Vec::new(),
            items: Vec::new(),
            defs: Vec::new(),
            across: None,
            shared: Vec::new(),
            page: None,
            last: None,
            lost: false,
            unsure: Vec::new(),
            passed: Vec::new(),
            many_passed: 0,
            count: 0,
            at: 0,
            faults: Vec::new(),
            told: Vec::new(),
            until: Vec::new(),
        };
        for (at, l) in &lines {
            r.at = *at;
            r.line(l).map_err(|e| Wrong { line: *at, ..e })?;
        }
        r.close(whole)?;
        let (cloths, mut odd) = r.settle()?;
        if r.items.is_empty() {
            return Err(Wrong::new(format!(
                "There is nothing in it that is in the form for {}.",
                self.doc.name
            )));
        }
        if r.many_passed > MOST_TOLD {
            let more = r.many_passed - MOST_TOLD;
            r.passed.push(format!("And {more} more lines."));
        }
        let many = lay::count(self, &r.items);
        if many > MOST_THINGS {
            return Err(Wrong::new(format!(
                "With all its repeats it comes to {many} things, and {MOST_THINGS} is the most."
            )));
        }
        if lay::size(self, &r.items, &cloths) > MOST_TEXT {
            return Err(Wrong::new(
                "With all its repeats it comes to more text than a book has.",
            ));
        }
        let go_on = (!whole).then(|| {
            let last = lines.last().map_or("", |l| l.1.as_str());
            let last: String = last.chars().take(200).collect();
            format!(
                "Your answer was cut off. The last whole line I have is:\n{last}\nGo on with the \
                 line after it, in the same form and in one code block, and finish with [end]. \
                 Do not begin again."
            )
        });
        let (more, proved) = crate::check::odd(self, &r.items, &cloths);
        odd.extend(more);
        odd.truncate(crate::check::MOST);
        let mut faults = r.faults;
        faults.extend(odd.iter().cloned());
        faults.sort_by_key(|f| f.0);
        Ok(Answer {
            odd: odd.into_iter().map(|o| o.1).collect(),
            faults,
            proved,
            told: r.told,
            until: r.until,
            form: self.clone(),
            items: r.items,
            cloths,
            unsure: r.unsure,
            passed_over: r.passed,
            go_on,
        })
    }

    /// The lines of the form in all that was pasted, and whether it came to
    /// its end. Without one, the last line may be half of one, and is left out.
    fn joined(&self, parts: &[&str]) -> (Vec<(u32, String)>, bool) {
        let (mut all, mut whole): (Vec<(u32, String)>, bool) = (Vec::new(), false);
        for (i, p) in parts.iter().enumerate() {
            let (mut lines, begins, ends) = self.lines(p, i > 0);
            if lines.is_empty() {
                continue;
            }
            if i > 0 && begins && !whole {
                // it began again after all
                all.clear();
            }
            if !ends {
                lines.pop();
            }
            // what it says a second time, so as to go on from there
            let most = all.len().min(lines.len()).min(60);
            let twice = (1..=most).rev().find(|n| {
                let mut both = all[all.len() - n..].iter().zip(&lines);
                both.all(|(a, b)| a.1 == b.1)
            });
            all.extend(lines.drain(twice.unwrap_or(0)..));
            whole = ends;
        }
        (all, whole)
    }

    /// The form in one paste, without what a chat window or a model puts
    /// around it; whether its first line is there, and its last.
    fn lines(&self, text: &str, goes_on: bool) -> (Vec<(u32, String)>, bool, bool) {
        let all = numbered(text);
        let fence = |l: &str| l.starts_with("```") || l.starts_with("~~~");
        let begins = |l: &String| matches!(self.mark(l), Some(Mark::Begin(_)));
        let ours = |l: &String| !matches!(self.mark(l), None | Some(Mark::Unknown(_)));
        // only what is in code blocks, where the form is in one
        let mut within = Vec::new();
        let (mut open, mut some) = (false, false);
        let mut block: Vec<&(u32, String)> = Vec::new();
        let last = (0, String::from("```"));
        for l in all.iter().chain([&last]) {
            if fence(&l.1) {
                if open && block.iter().any(|l| ours(&l.1)) {
                    some = true;
                    within.append(&mut block);
                }
                block.clear();
                open = !open;
            } else if open {
                block.push(l);
            }
        }
        // one that never closed: the end was cut off, and is in `block`
        let lines: Vec<&(u32, String)> = match some {
            true => within,
            false => all.iter().filter(|l| !fence(&l.1)).collect(),
        };
        let mut out = Vec::new();
        let (mut on, mut began, mut ended) = (goes_on && some, false, false);
        for (at, l) in lines {
            if begins(l) {
                (on, began, ended) = (true, true, false);
            } else if !on && !ended && (ours(l) || goes_on && self.names_a_field(l)) {
                on = true;
            }
            if matches!(self.mark(l), Some(Mark::End)) && on {
                (on, ended) = (false, true);
            } else if on && !l.is_empty() {
                out.push((*at, l.clone()));
            }
        }
        (out, began, ended)
    }

    /// A line for one of the fields that are asked for. One that goes on may
    /// begin with it, and a chat window's copy has no fence before it.
    fn names_a_field(&self, line: &str) -> bool {
        let bare = line.trim_matches(['*', '_', '`', '-', '•', ' ']);
        let name = bare
            .split_once(':')
            .map(|(n, _)| n.trim_matches(['*', '_', '`', ' ']));
        name.is_some_and(|n| {
            let n = n.to_lowercase();
            self.kinds()
                .any(|k| k.field(&n).is_some_and(|f| asked(k, f)))
        })
    }

    /// What a line in square brackets says, where it is one.
    pub(crate) fn mark(&self, line: &str) -> Option<Mark> {
        let bare = line.trim_matches(['*', '_', '`', '#', '>', '-', '•', ' ']);
        let said = bare.strip_prefix('[')?.strip_suffix(']')?.trim();
        let low = said.to_lowercase();
        let (name, value) = match said.split_once(':') {
            Some((n, v)) => (n.trim().to_lowercase(), Some(v.trim())),
            None => (low.clone(), None),
        };
        if low == "end" {
            return Some(Mark::End);
        }
        if name == "cardinal" {
            return Some(Mark::Begin(value.unwrap_or_default().to_owned()));
        }
        if name == "unsure" {
            return Some(Mark::Unsure(value.unwrap_or_default().to_owned()));
        }
        if ["end repeat", "/repeat", "endrepeat", "end of repeat"].contains(&low.as_str()) {
            return Some(Mark::EndRepeat);
        }
        if self.sections().is_some() {
            match (name.as_str(), value) {
                ("stitch pattern", Some(v)) if !v.is_empty() => {
                    return Some(Mark::Def(v.to_owned()))
                }
                ("end stitch pattern", _) => return Some(Mark::EndDef),
                ("across", _) => return Some(Mark::Across),
                ("end across", _) => return Some(Mark::EndAcross),
                _ => {}
            }
        }
        if let (None, Some(k)) = (value, self.kinds().find(|k| k.name.to_lowercase() == low)) {
            return Some(Mark::Kind(k.kind));
        }
        if name == "page" {
            return Some(match value.and_then(number) {
                Some(n) if n > 0 => Mark::Page(n),
                _ => Mark::Unknown(said.to_owned()),
            });
        }
        if let Some(how) = low.strip_prefix("repeat") {
            if how.starts_with([' ', ':']) {
                let at = said.len().saturating_sub(how.len());
                let how = said.get(at..).unwrap_or(how).trim_matches([' ', ':']);
                return Some(match times(how) {
                    Some(how) => Mark::Repeat(how),
                    None => Mark::Unknown(said.to_owned()),
                });
            }
        }
        if let Some(v) = value {
            let has = |k: &&Kind| {
                let f = field(k, &name, Type::Text).or(field(k, &name, Type::Integer));
                f.is_some_and(|f| asked(k, f) && k.title() != Some(f))
            };
            return Some(match self.kinds().any(|k| has(&k)) {
                true => Mark::Shared(name, v.to_owned()),
                false => Mark::Unknown(said.to_owned()),
            });
        }
        // [k2, p2] is a line that went on; [yarn] is meant for a thing
        let word = !said.is_empty() && said.chars().all(|c| c.is_alphabetic() || c == ' ');
        (word && said.split(' ').count() <= 3).then(|| Mark::Unknown(said.to_owned()))
    }
}

/// How often, of what stands after `repeat`.
fn times(how: &str) -> Option<How> {
    const NUMBERS: [&str; 12] = [
        "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
        "twelve",
    ];
    let low = how.to_lowercase();
    if let Some(at) = low.find("until ").filter(|at| how.is_char_boundary(*at)) {
        let to = how.get(at + 6..)?.trim().trim_end_matches('.').trim();
        return (!to.is_empty()).then(|| How::Until(to.to_owned()));
    }
    let digits: String = low
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    if let Ok(n) = digits.parse() {
        return Some(How::Times(n));
    }
    if !digits.is_empty() {
        return Some(How::Times(u32::MAX));
    }
    let word = low.split([' ', ':']).find(|w| !w.is_empty())?;
    match word {
        "once" => Some(How::Times(1)),
        "twice" => Some(How::Times(2)),
        w => (NUMBERS.iter().position(|n| *n == w)).map(|n| How::Times(n as u32 + 1)),
    }
}

/// `3`, `page 3`, `p. 3`.
fn number(s: &str) -> Option<u32> {
    let low = s.trim().to_lowercase();
    let rest = ["page", "photo", "p."]
        .iter()
        .find_map(|p| low.strip_prefix(p));
    rest.unwrap_or(&low).trim().parse().ok()
}

/// Words, each with the line of the text they are of.
pub(crate) type Lines = Vec<(u32, String)>;

/// The lines of a text, tidied, each with its number from 1.
pub(crate) fn numbered(text: &str) -> Lines {
    let text = text.replace("\r\n", "\n");
    let all = text.split(['\n', '\r', '\u{2028}', '\u{2029}', '\u{85}']);
    (1..).zip(all.map(tidy)).collect()
}

/// A line without what cannot be seen, and with plain spaces.
pub(crate) fn tidy(l: &str) -> String {
    let mut out = String::with_capacity(l.len());
    let mut all = l.chars().peekable();
    while let Some(c) = all.next() {
        match c {
            // a mark that was kept from being one: \[row\]
            '\\' if all.peek().is_some_and(|n| "[]*_`#".contains(*n)) => {}
            '\u{feff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{ad}' => {}
            c if c.is_whitespace() || c.is_control() => {
                if !out.ends_with(' ') {
                    out.push(' ')
                }
            }
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

/// `2026-12-24`, as noon of that day in milliseconds, so that it is that day
/// wherever it is read.
fn day(s: &str) -> Option<i64> {
    let mut p = s.trim().splitn(3, '-').map(|n| n.parse::<i64>().ok());
    let (y, m, d) = (p.next()??, p.next()??, p.next()??);
    let long = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let most = *long.get(usize::try_from(m.checked_sub(1)?).ok()?)?;
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    if !(1000..=9999).contains(&y) || !(1..=most).contains(&d) || m == 2 && d == 29 && !leap {
        return None;
    }
    // days since 1970, counted from March so that a leap day ends its year
    let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719_468;
    Some((days * 24 + 12) * 3_600_000)
}

impl Reader<'_> {
    fn pass(&mut self, what: String) {
        self.many_passed += 1;
        if self.passed.len() < MOST_TOLD {
            let what: String = what.chars().take(300).collect();
            self.faults.push((self.at, what.clone()));
            self.passed.push(what);
        }
    }

    fn line(&mut self, l: &str) -> Result<(), Wrong> {
        let Some(mark) = self.form.mark(l) else {
            if let Some(a) = &mut self.across {
                a.said.push(l.to_owned());
                return Ok(());
            }
            return self.field(l);
        };
        if !matches!(mark, Mark::Unsure(_) | Mark::Page(_) | Mark::Unknown(_)) {
            self.end_across();
        }
        // the line after a note is still the field's before it
        if !matches!(mark, Mark::Unsure(_)) {
            self.last = None;
        }
        match mark {
            Mark::End => {}
            Mark::Begin(name) => {
                let here = &self.form.doc.name;
                if !name.is_empty() && !name.eq_ignore_ascii_case(here) {
                    return Err(Wrong::new(format!(
                        "This is for {name}, and not for {here}."
                    )));
                }
                self.shared.clear();
            }
            Mark::Unsure(w) => {
                if !w.is_empty() && self.unsure.len() < 100 {
                    self.unsure.push(w.chars().take(300).collect());
                }
            }
            Mark::Page(n) => self.page = Some(n),
            Mark::Unknown(w) => {
                self.lost = !w.contains(':');
                self.pass(format!("[{w}] is nothing the form has."));
            }
            Mark::Shared(name, value) => {
                let deep = self.deep();
                self.shared.retain(|s| s.name != name);
                if !value.is_empty() {
                    let value = value.chars().take(MOST_FIELD).collect();
                    self.shared.push(Shared { name, value, deep });
                }
            }
            Mark::Kind(n) => self.thing(n)?,
            Mark::Repeat(how) => self.repeat(how)?,
            Mark::EndRepeat => {
                while let Some(Frame::Node(_)) = self.stack.last() {
                    // one that has a repeat around it ends with it, and no other
                    if self.deep() == 0 {
                        break;
                    }
                    self.pop();
                }
                match self.stack.last() {
                    Some(Frame::Block(..)) => self.pop(),
                    _ => self.pass("[end repeat] stands where no repeat has begun.".into()),
                }
                self.lost = true;
            }
            Mark::Def(name) => {
                self.end_def();
                if !self.room(&self.form.repeated()) {
                    return Err(Wrong::new(format!(
                        "[stitch pattern: {name}] stands before what it belongs to."
                    )));
                }
                if self.deep() > 0 {
                    return Err(Wrong::new(format!(
                        "[stitch pattern: {name}] stands in a repeat, and is no part of one."
                    )));
                }
                if self.defs.len() >= 60 {
                    return Err(Wrong::new("There are more than 60 stitch patterns in it."));
                }
                self.stack.push(Frame::Def(Def {
                    name: name.chars().take(100).collect(),
                    ..Def::default()
                }));
            }
            Mark::EndDef => {
                self.end_def();
                self.lost = true;
            }
            Mark::Across => {
                self.end_def();
                if !self.room(&self.form.repeated()) {
                    return Err(Wrong::new("An [across] stands before what it belongs to."));
                }
                let deep = self.deep();
                let shared = self.shared.iter().filter_map(|s| {
                    let k = self.form.sections()?.0;
                    let f = field(k, &s.name, Type::Text).filter(|f| asked(k, f))?;
                    Some((f.key, s.value.clone(), s.deep.min(deep)))
                });
                self.across = Some(Across {
                    page: self.page,
                    shared: shared.collect(),
                    ..Across::default()
                });
            }
            Mark::EndAcross => {}
        }
        Ok(())
    }

    fn end_across(&mut self) {
        let Some(a) = self.across.take() else { return };
        self.lost = true;
        match self.stack.last_mut() {
            Some(Frame::Block(b, _)) => b.items.push(Item::Across(a)),
            Some(Frame::Node(n)) => n.items.push(Item::Across(a)),
            _ => self.items.push(Item::Across(a)),
        }
    }

    /// Ends the stitch pattern that is open, if one is.
    fn end_def(&mut self) {
        while self.stack.iter().any(|f| matches!(f, Frame::Def(_))) {
            self.pop();
        }
    }

    fn deep(&self) -> usize {
        let block = |f: &&Frame| matches!(f, Frame::Block(..));
        self.stack.iter().filter(block).count()
    }

    /// Ends the innermost thing or repeat, and puts it where it belongs.
    fn pop(&mut self) {
        let it = match self.stack.pop() {
            None => return,
            Some(Frame::Def(d)) => return self.defs.push(d),
            Some(Frame::Node(n)) => {
                let texts = n.fields.iter().filter_map(|(key, v)| match v {
                    Said::Value(Value::Text(t)) => Some((*key, t.clone())),
                    _ => None,
                });
                let cloth = self.stack.iter().any(|f| matches!(f, Frame::Def(_)));
                self.told.push(Told {
                    cloth,
                    line: n.at,
                    kind: n.kind,
                    page: n.page,
                    texts: texts.collect(),
                });
                Item::One(n)
            }
            Some(Frame::Block(b, before)) => {
                self.shared = before;
                if b.items.is_empty() {
                    return self.pass("A repeat has nothing in it.".into());
                }
                Item::Again(b)
            }
        };
        match self.stack.last_mut() {
            None => self.items.push(it),
            Some(Frame::Def(d)) => d.rows.extend(match it {
                Item::One(n) => Some(n),
                _ => None,
            }),
            Some(Frame::Node(n)) => n.items.push(it),
            Some(Frame::Block(b, _)) => b.items.push(it),
        }
    }

    /// The kind of the thing that is open, by the frame at `at`; 0 for none.
    fn holder(&self, at: usize) -> u64 {
        let node = |f: &Frame| match f {
            Frame::Node(n) => Some(n.kind),
            Frame::Block(..) | Frame::Def(_) => None,
        };
        self.stack[..at].iter().rev().find_map(node).unwrap_or(0)
    }

    /// Ends things until one of these kinds may stand here. False where none
    /// may, and nothing is ended.
    fn room(&mut self, may: &[&Kind]) -> bool {
        let own = |n: u64| may.iter().any(|k| k.kind == n);
        let mut at = self.stack.len();
        loop {
            let holder = self.holder(at);
            let here = !own(holder) && may.iter().any(|k| k.within.contains(&holder));
            let after = matches!(
                at.checked_sub(1).map(|i| &self.stack[i]),
                Some(Frame::Node(_))
            );
            if here {
                while self.stack.len() > at {
                    self.pop();
                }
                return true;
            }
            if !after {
                return false;
            }
            at -= 1;
        }
    }

    fn thing(&mut self, kind: u64) -> Result<(), Wrong> {
        let form = self.form;
        let Some(k) = form.doc.kind(kind) else {
            return Ok(());
        };
        self.count += 1;
        if self.count > MOST_THINGS {
            return Err(Wrong::new(format!(
                "There are more than {MOST_THINGS} things in it."
            )));
        }
        if !repeats(k) {
            self.end_def();
        }
        if !self.room(&[k]) {
            return Err(Wrong::new(match self.deep() {
                0 => {
                    let names = k.within.iter().filter_map(|w| form.doc.kind(*w));
                    let names: Vec<_> = names.map(|k| format!("[{}]", k.name)).collect();
                    format!(
                        "A [{}] stands before any {} it could belong to.",
                        k.name,
                        names.join(" or ")
                    )
                }
                _ => format!(
                    "A [{}] stands in a repeat. A [repeat] needs its [end repeat] before it.",
                    k.name
                ),
            }));
        }
        let deep = self.deep();
        if deep > 0 && !repeats(k) {
            return Err(Wrong::new(format!(
                "A [{}] stands in a repeat, and cannot be repeated.",
                k.name
            )));
        }
        if self.stack.len() > MOST_DEEP * 2 {
            return Err(Wrong::new("Its things stand too deep in each other."));
        }
        if self.stack.is_empty() && self.items.last().is_some() {
            // a part of the one before is none of this one's
            self.shared.clear();
        }
        let mut n = Node {
            kind,
            page: self.page,
            at: self.at,
            ..Node::default()
        };
        for s in &self.shared {
            let f = field(k, &s.name, Type::Text).or(field(k, &s.name, Type::Integer));
            let Some(f) = f.filter(|f| asked(k, f)) else {
                continue;
            };
            if let Ok(v) = value(f, &s.value) {
                n.fields.push((f.key, v));
                n.shared.push((f.key, s.deep));
            }
        }
        self.stack.push(Frame::Node(n));
        self.lost = false;
        Ok(())
    }

    fn repeat(&mut self, how: How) -> Result<(), Wrong> {
        let form = self.form;
        if let Some(Frame::Def(d)) = self.stack.iter().rev().find(|f| matches!(f, Frame::Def(_))) {
            return Err(Wrong::new(format!(
                "A [repeat] stands in [stitch pattern: {}], which has each of its rows once.",
                d.name
            )));
        }
        let until = matches!(how, How::Until(_));
        let may: Vec<&Kind> = form
            .kinds()
            .filter(|k| if until { untils(k) } else { repeats(k) })
            .collect();
        if may.is_empty() || !self.room(&may) {
            return Err(Wrong::new(
                "A [repeat] stands where nothing can be repeated.",
            ));
        }
        match &how {
            How::Times(n) if *n == 0 || *n > MOST_TIMES => {
                return Err(Wrong::new(format!(
                    "A repeat is from 1 to {MOST_TIMES} times."
                )))
            }
            How::Until(t) if t.chars().count() > 200 => {
                return Err(Wrong::new(
                    "What a repeat goes on until is too long: a few words are enough.",
                ))
            }
            _ => {}
        }
        if self.deep() >= MOST_DEEP {
            return Err(Wrong::new(format!(
                "Repeats may stand {MOST_DEEP} deep in each other, and no more."
            )));
        }
        let in_one = |f: &Frame| matches!(f, Frame::Block(b, _) if matches!(b.how, How::Until(_)));
        if until && self.stack.iter().any(in_one) {
            return Err(Wrong::new(
                "One repeat until something is reached stands inside another. Write the outer one \
                 as a step of its own, in words.",
            ));
        }
        if let How::Until(to) = &how {
            self.until.push((self.at, to.clone()));
        }
        let block = Block {
            how,
            items: Vec::new(),
            at: self.at,
        };
        self.stack.push(Frame::Block(block, self.shared.clone()));
        self.lost = true;
        Ok(())
    }

    fn field(&mut self, l: &str) -> Result<(), Wrong> {
        let form = self.form;
        if let Some(Frame::Def(d)) = self.stack.last_mut() {
            // repeats: 8 rows
            let long = l.to_lowercase();
            let digits = |c: char| !c.is_ascii_digit();
            let long = long.starts_with("repeat").then(|| {
                let mut all = long.split(digits).filter(|n| !n.is_empty());
                all.next_back()
                    .and_then(|n| n.parse().ok())
                    .filter(|n| *n > 0)
            });
            match long.flatten() {
                Some(n) => d.length = Some(n),
                None => {
                    let name = d.name.clone();
                    self.pass(format!("“{l}”, in the stitch pattern {name}."));
                }
            }
            return Ok(());
        }
        let Some(Frame::Node(n)) = self.stack.last_mut().filter(|_| !self.lost) else {
            self.pass(format!("“{l}”: nothing it could belong to."));
            return Ok(());
        };
        let Some(k) = form.doc.kind(n.kind) else {
            return Ok(());
        };
        let bare = l.trim_start_matches(['-', '•', ' ']);
        let split = bare.split_once(':');
        let name = split.map(|(n, _)| n.trim_matches(['*', '_', '`', ' ']).to_lowercase());
        let of = name
            .as_ref()
            .and_then(|n| k.field(n))
            .filter(|f| asked(k, f));
        if let (Some(f), Some((_, v))) = (of, split) {
            // one of some choices does not go on in the next line
            self.last = Some(f.key).filter(|_| f.choices.is_empty());
            // **words:** k2, as a chat window would have it
            let v = match bare.starts_with("**") {
                true => v.trim_start_matches("**").trim(),
                false => v.trim(),
            };
            if v.is_empty() || v == "…" {
                return Ok(());
            }
            if v.chars().count() > MOST_FIELD {
                return Err(Wrong::new(format!(
                    "One {} is longer than {MOST_FIELD} letters.",
                    f.name
                )));
            }
            match value(f, v) {
                Ok(v) => {
                    n.fields.retain(|(key, _)| *key != f.key);
                    n.shared.retain(|(key, _)| *key != f.key);
                    n.fields.push((f.key, v));
                }
                Err(why) => self.pass(format!("{}: “{v}” {why}", upper(&f.name))),
            }
            return Ok(());
        }
        // the page a thing stands on, given as one of its fields
        if name.as_deref() == Some("page") {
            if let Some(p) = split.and_then(|(_, v)| number(v)).filter(|p| *p > 0) {
                n.page = Some(p);
                self.page = Some(p);
                return Ok(());
            }
        }
        // a word and a colon is meant for a field; anything else went on from above
        let meant = name.as_ref().is_some_and(|n| {
            !n.is_empty()
                && !n.contains(' ')
                && n.chars().all(char::is_alphabetic)
                && bare.starts_with(char::is_lowercase)
        });
        let last = self.last;
        let on = n.fields.iter_mut().find_map(|(key, v)| match v {
            Said::Value(Value::Text(t)) if Some(*key) == last => Some(t),
            _ => None,
        });
        match on {
            Some(t) if !meant => {
                if t.chars().count() + l.chars().count() > MOST_FIELD {
                    return Err(Wrong::new(format!(
                        "One field is longer than {MOST_FIELD} letters."
                    )));
                }
                t.push(' ');
                t.push_str(l);
            }
            _ => {
                let kind = &k.name;
                self.pass(format!("“{l}”: a {kind} has no such field."));
            }
        }
        Ok(())
    }

    /// Works out the stitch patterns and what stands side by side.
    fn settle(&mut self) -> Result<(Vec<Cloth>, Lines), Wrong> {
        let mut odd = Vec::new();
        let mut cloths: Vec<Cloth> = Vec::new();
        for d in &self.defs {
            let same = |c: &&Cloth| c.name.eq_ignore_ascii_case(&d.name);
            if cloths.iter().any(|c| same(&c)) {
                return Err(Wrong::new(format!(
                    "There are two stitch patterns called {}.",
                    d.name
                )));
            }
            let mut some = Vec::new();
            cloths.push(cloth(self.form, d, &mut some));
            let at = d.rows.first().map_or(0, |n| n.at);
            odd.extend(some.into_iter().map(|o| (at, o)));
        }
        fn go(
            form: &Form,
            items: &mut [Item],
            cloths: &[Cloth],
            passed: &mut Vec<String>,
        ) -> Result<(), String> {
            for i in items {
                if let Some(a) = pointed(form, i, cloths) {
                    *i = Item::Across(a);
                }
                match i {
                    Item::Across(a) => a.settle(cloths, passed)?,
                    Item::One(n) => go(form, &mut n.items, cloths, passed)?,
                    Item::Again(b) => go(form, &mut b.items, cloths, passed)?,
                }
            }
            Ok(())
        }
        let mut passed = Vec::new();
        self.at = 0;
        go(self.form, &mut self.items, &cloths, &mut passed).map_err(Wrong::new)?;
        passed.into_iter().for_each(|p| self.pass(p));
        Ok((cloths, odd))
    }

    fn close(&mut self, whole: bool) -> Result<(), Wrong> {
        self.end_across();
        let open = self.stack.iter().rev().find_map(|f| match f {
            Frame::Block(b, _) => Some(b.at),
            _ => None,
        });
        if let Some(line) = open.filter(|_| whole) {
            return Err(Wrong {
                line,
                ..Wrong::new("A [repeat] has no [end repeat].")
            });
        }
        while !self.stack.is_empty() {
            self.pop();
        }
        let form = self.form;
        let mut without = 0;
        prune(form, &mut self.items, &mut without);
        if without > 0 {
            self.pass(match without {
                1 => "One thing has nothing in it that says what it is.".into(),
                n => format!("{n} things have nothing in them that says what they are."),
            });
        }
        Ok(())
    }
}

/// `Work 8 rows in Ribbed Edge`, or 8 times `Work in Ribbed Edge`, where that
/// is a stitch pattern that was given: its rows, and not words that point at
/// them.
fn pointed(form: &Form, i: &Item, cloths: &[Cloth]) -> Option<Across> {
    let (n, how) = match i {
        Item::One(n) => (n, None),
        Item::Again(Block { how, items, .. }) => match &items[..] {
            [Item::One(n)] => (n, Some(how)),
            _ => return None,
        },
        Item::Across(_) => return None,
    };
    let k = form.doc.kind(n.kind).filter(|k| repeats(k))?;
    let title = k.title()?.key;
    // one with more to say is let be
    let alone = |(key, _): &(u64, Said)| *key == title || n.shared.iter().any(|(s, _)| s == key);
    if !n.fields.iter().all(alone) || !n.items.is_empty() {
        return None;
    }
    let words = lay::text(k, n, &k.title()?.name)?;
    let (rows, name) = works(words)?;
    let cloth = cloths.iter().find(|c| c.name.eq_ignore_ascii_case(name))?;
    let mut a = Across {
        said: vec![format!("use: {}", cloth.name)],
        page: n.page,
        ..Across::default()
    };
    a.said.push(match (how, rows) {
        (Some(How::Times(t)), None | Some(1)) => format!("rows: {t}"),
        (Some(How::Until(to)), None | Some(1)) => format!("until: {to}"),
        (None, Some(rows)) => format!("rows: {rows}"),
        _ => return None,
    });
    a.shared = (n.shared.iter())
        .filter_map(
            |(key, deep)| match n.fields.iter().find(|(f, _)| f == key)? {
                (_, Said::Value(Value::Text(t))) => Some((*key, t.clone(), *deep)),
                _ => None,
            },
        )
        .collect();
    Some(a)
}

/// Takes out what has no title, but for one that has a name or things in it.
fn prune(form: &Form, items: &mut Vec<Item>, without: &mut usize) {
    items.retain_mut(|i| match i {
        Item::Again(b) => {
            prune(form, &mut b.items, without);
            !b.items.is_empty()
        }
        Item::Across(_) => true,
        Item::One(n) => {
            prune(form, &mut n.items, without);
            let title = form.doc.kind(n.kind).and_then(Kind::title);
            let some = title.is_some_and(|f| n.fields.iter().any(|(k, _)| *k == f.key));
            *without += usize::from(!some);
            some
        }
    });
}

/// What was written, as a value of the field.
pub(crate) fn value(f: &Field, v: &str) -> Result<Said, String> {
    if !f.choices.is_empty() {
        // as the document has it, whatever was done to its letters or put round it
        let bare = |s: &str| {
            let marks = ['*', '_', '`', '"', '“', '”', '.', ' '];
            s.trim_matches(marks).to_lowercase()
        };
        let same = |c: &&String| bare(c) == bare(v);
        return match f.choices.iter().find(same) {
            Some(c) => Ok(Said::Value(Value::Text(c.clone()))),
            None => Err(format!("is none of {}.", f.choices.join(", "))),
        };
    }
    Ok(match f.ty {
        Type::Text => Said::Value(Value::Text(v.to_owned())),
        Type::Integer => match v.parse() {
            Ok(n) => Said::Value(Value::Number(n)),
            Err(_) => return Err("is not a whole number.".into()),
        },
        Type::Time => match day(v) {
            Some(t) => Said::Value(Value::Number(t)),
            None => return Err("is not a day, such as 2026-12-24.".into()),
        },
        Type::Day => match look::when::read(v) {
            Some(d) => Said::Value(Value::Number(d)),
            None => return Err("is not a day, such as 2026-12-24.".into()),
        },
        _ => match number(v) {
            Some(n) if n > 0 => Said::Page(n),
            _ => Said::File(v.trim_matches(['"', '“', '”', '\'']).to_owned()),
        },
    })
}

pub(crate) fn upper(s: &str) -> String {
    let mut c = s.chars();
    let first = c.next().into_iter().flat_map(char::to_uppercase);
    first.chain(c).collect()
}

/// The kind that pages are kept in, under things of `holder`.
pub(crate) fn page_kind(form: &Form, holder: u64) -> Option<(&Kind, &Field)> {
    let of = |k: &&Kind| k.within.contains(&holder);
    let mut all = form.doc.kinds.iter().filter(of);
    all.find_map(|k| Some((k, keeps_pages(k)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_day_is_noon_of_it() {
        assert_eq!(day("1970-01-01"), Some(43_200_000));
        assert_eq!(day("2026-12-24"), Some(1_798_113_600_000));
        assert_eq!(day("2024-02-29"), Some(1_709_208_000_000));
        for none in [
            "2026-02-29",
            "2026-13-01",
            "2026-00-01",
            "24.12.2026",
            "",
            "9-9-9",
        ] {
            assert_eq!(day(none), None, "{none}");
        }
    }

    #[test]
    fn how_often() {
        let t = |s| times(s);
        assert_eq!(t("4 times"), Some(How::Times(4)));
        assert_eq!(t("x4"), Some(How::Times(4)));
        assert_eq!(t("three times"), Some(How::Times(3)));
        assert_eq!(t("twice"), Some(How::Times(2)));
        assert_eq!(t("99999999999 times"), Some(How::Times(u32::MAX)));
        assert_eq!(
            t("until it measures 30 cm."),
            Some(How::Until("it measures 30 cm".into()))
        );
        assert_eq!(t("now and then"), None);
    }
}
