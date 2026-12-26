//! What an answer looks like at a glance, and what in it does not add up.
//!
//! A pattern numbers its rows, and so says itself whether one was left out or
//! a repeat is too short: after rows 5 to 10, four times over, comes row 29.
//! The mistake models and people make most is one time too few, where a page
//! says "3 more times".

use crate::across::Cloth;
use crate::form::{repeats, Form};
use crate::lay::{ends, is_pages, said, span, text, Laid, Span};
use crate::read::{upper, Answer, How, Item, Node, Said};
use crate::stitches::worked;
use look::Kind;

/// How many oddities are told.
pub(crate) const MOST: usize = 12;

struct Walk<'a> {
    form: &'a Form,
    cloths: &'a [Cloth],
    /// How many stitches there are, by the last words that said so.
    on: Option<i64>,
    /// The line of what is looked at.
    at: u32,
    /// Since when the numbers are of one part, and nothing begins again.
    since: Option<Span>,
    last: Option<Span>,
    /// What may come next beside the next number, and why it may.
    after: Option<(Span, u32, u64)>,
    /// The part that is come to, and how many rows of it.
    part: Option<String>,
    rows: u64,
    out: Vec<(u32, String)>,
    proved: Vec<u32>,
}

/// The part a thing says it is of.
fn part(form: &Form, n: &Node) -> Option<String> {
    text(form.doc.kind(n.kind)?, n, "part").map(str::to_owned)
}

/// What does not add up, by lines; and the lines of the rows whose words come to
/// the number of stitches they say.
pub(crate) fn odd(form: &Form, items: &[Item], cloths: &[Cloth]) -> (Vec<(u32, String)>, Vec<u32>) {
    let mut w = Walk {
        form,
        cloths,
        on: None,
        at: 0,
        since: None,
        last: None,
        after: None,
        part: None,
        rows: 0,
        out: Vec::new(),
        proved: Vec::new(),
    };
    w.items(items);
    w.out.truncate(MOST);
    (w.out, w.proved)
}

/// Whether two are the same row, by its name and its words.
fn same(form: &Form, a: &Item, b: &Item) -> bool {
    let (Item::One(a), Item::One(b)) = (a, b) else {
        return false;
    };
    let get = |n: &Node, name: &str| {
        let t = form.doc.kind(n.kind).and_then(|k| text(k, n, name));
        t.unwrap_or_default().to_lowercase()
    };
    let title = form.doc.kind(a.kind).and_then(Kind::title);
    let title = title.map_or("", |f| f.name.as_str());
    a.kind == b.kind && [title, "name"].iter().all(|f| get(a, f) == get(b, f))
}

/// The first row in it that says how many stitches there are after it.
fn says(form: &Form, items: &[Item]) -> Option<u32> {
    items.iter().find_map(|i| match i {
        Item::One(n) => {
            let k = form.doc.kind(n.kind)?;
            text(k, n, "count").map(|_| n.at)
        }
        Item::Again(b) => says(form, &b.items),
        Item::Across(_) => None,
    })
}

/// How many numbered things some come to, laid out. None where one of them has
/// a number that cannot be read: what cannot be counted is not found wanting.
fn numbered(form: &Form, items: &[Item]) -> Option<u64> {
    let one = |i: &Item| match i {
        Item::One(n) => match span(form, n) {
            Some(s) => Some(u64::from(s.to - s.from) + 1),
            None => (!named(form, n)).then_some(0),
        },
        Item::Again(b) => match b.how {
            How::Times(n) => Some(numbered(form, &b.items)?.saturating_mul(n.into())),
            How::Until(_) => numbered(form, &b.items),
        },
        // these have numbers of their own
        Item::Across(_) => None,
    };
    let add = |a: u64, i: &Item| Some(a.saturating_add(one(i)?));
    items.iter().try_fold(0, add)
}

/// `Cast on 120 sts`: how many.
fn cast_on(form: &Form, n: &Node) -> Option<i64> {
    let k = form.doc.kind(n.kind)?;
    let words = text(k, n, &k.title()?.name)?.to_lowercase();
    let at = ["cast on ", "co ", "chain ", "ch "]
        .iter()
        .find_map(|w| words.strip_prefix(w))?;
    let end = at.find(|c: char| !c.is_ascii_digit()).unwrap_or(at.len());
    at[..end].parse().ok()
}

/// Whether a step that is no row says to work some.
fn works(words: &str) -> bool {
    let low = words.to_lowercase();
    let mut all = low.split(|c: char| !c.is_alphanumeric());
    all.any(|w| {
        let known = [
            "row", "rows", "rnd", "rnds", "round", "rounds", "work", "knit", "purl", "bind",
            "cast", "off", "pick", "slip", "place", "divide", "inc", "dec", "increase", "decrease",
            "repeat", "rep",
        ];
        known.contains(&w)
            || w.starts_with(['k', 'p']) && w[1..].starts_with(|c: char| c.is_ascii_digit())
    })
}

/// Whether a thing has a name with a number in it.
fn named(form: &Form, n: &Node) -> bool {
    let name = form.doc.kind(n.kind).and_then(|k| text(k, n, "name"));
    name.is_some_and(|t| t.contains(|c: char| c.is_ascii_digit()))
}

impl Walk<'_> {
    fn items(&mut self, items: &[Item]) {
        for (n, i) in items.iter().enumerate() {
            match i {
                Item::Across(a) => {
                    self.rows += a.many();
                    let mut some = Vec::new();
                    a.odd(self.cloths, self.on, &mut some);
                    self.out.extend(some.into_iter().map(|o| (self.at, o)));
                    (self.last, self.after, self.since) = (None, None, None);
                }
                Item::One(n) => {
                    self.at = n.at;
                    let own = part(self.form, n);
                    if own.is_some() && own != self.part {
                        // rows side by side were counted before their part was known
                        self.rows = if self.part.is_none() { self.rows } else { 0 };
                        self.part = own;
                        self.since = None;
                    }
                    if let Some(on) = cast_on(self.form, n) {
                        if self.rows > 0 {
                            self.tell(format!(
                                "{on} stitches are cast on only after {} of the same part.",
                                if self.rows == 1 {
                                    "a row".into()
                                } else {
                                    format!("{} rows", self.rows)
                                }
                            ));
                        }
                        self.on = Some(on);
                    } else {
                        self.rows += span(self.form, n).map_or(0, |_| 1);
                        self.counts(n);
                    }
                    match span(self.form, n) {
                        Some(s) => self.next(s),
                        // Row 6 and all the even ones: what follows is anybody's guess
                        None if named(self.form, n) => (self.last, self.after) = (None, None),
                        None => {}
                    }
                    if !n.items.is_empty() {
                        (self.last, self.after, self.since) = (None, None, None);
                        self.items(&n.items);
                        (self.last, self.after, self.since) = (None, None, None);
                    }
                }
                Item::Again(b) => {
                    let before = self.on;
                    let long = b.items.len();
                    let twin = n.checked_sub(long).map(|from| &items[from..n]);
                    let twin = twin.filter(|t| {
                        let mut both = t.iter().zip(&b.items);
                        both.all(|(x, y)| same(self.form, x, y))
                    });
                    let told = |i: &Item| matches!(i, Item::One(x) if named(self.form, x));
                    if let (Some(t), How::Times(times)) = (twin, &b.how) {
                        if long > 1 || t.iter().all(told) {
                            self.at = b.at;
                            self.tell(format!(
                                "What is in this repeat stands right before it too, so it is done \
                                 {} times in all. Is that so? The number of a repeat counts the \
                                 first time.",
                                u64::from(*times) + 1
                            ));
                        }
                    }
                    self.items(&b.items);
                    if let (How::Times(2..), Some(x), Some(y)) = (&b.how, before, self.on) {
                        // one that begins anew each time, as a fin does, is none of these
                        let first = says(self.form, &b.items);
                        if x != y && first.is_some_and(|l| self.proved.contains(&l)) {
                            self.at = b.at;
                            self.tell(format!(
                                "Each time round changes the number of stitches ({x} before the \
                                 first, {y} after it), and it says the same number each time. Is \
                                 each row to be written out, with its own number?"
                            ));
                        }
                    }
                    // one that makes it wider or narrower does so each time
                    if self.on != before {
                        self.on = None;
                    }
                    self.since = None;
                    let (ends, all) = (ends(self.form, &b.items), numbered(self.form, &b.items));
                    match (&b.how, ends, all) {
                        (How::Times(n), Some(s), Some(all)) => {
                            self.after = Some((s, *n, all));
                        }
                        // after those that have no number, any may come
                        _ => (self.last, self.after) = (None, None),
                    }
                }
            }
        }
    }

    fn tell(&mut self, what: String) {
        self.out.push((self.at, what));
    }

    /// Whether the words of a row come to the stitches it says it has, where
    /// every word of it is known.
    fn counts(&mut self, n: &Node) {
        let k = self.form.doc.kind(n.kind).filter(|k| repeats(k));
        if k.is_none() {
            return;
        }
        let get = |name: &str| text(k?, n, name);
        let said = get("count").and_then(|c| {
            let digits: String = c.trim().chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<i64>().ok()
        });
        let words = k.and_then(Kind::title).and_then(|f| get(&f.name));
        let on = self.on.take();
        self.on = said;
        let Some(words) = words else { return };
        let Some((uses, makes)) = on.and_then(|on| worked(words, on)) else {
            // a step that is no row leaves the stitches as they are, or says so
            if said.is_none() && span(self.form, n).is_none() && !works(words) {
                self.on = on;
            }
            return;
        };
        let on = on.unwrap_or(uses);
        let many = span(self.form, n).map_or(1, |s| s.to - s.from + 1);
        if makes < 0 {
            self.tell(format!(
                "There are {on} stitches before it, and its words do not come out even over {on}."
            ));
        } else if uses != on {
            self.tell(format!(
                "There are {on} stitches before it, and its words are over {uses}."
            ));
        } else if said == Some(makes) {
            self.proved.push(self.at);
        } else if let Some(said) = said.filter(|s| *s != makes && many == 1) {
            self.tell(format!(
                "By its words it leaves {makes} stitches, and it says {said}."
            ));
        } else if said.is_none() && (many == 1 || makes == on) {
            self.on = Some(makes);
        }
    }

    /// Of a number that was there already in this part.
    fn back(&mut self, s: &Span, last: &Span) {
        let from = self.since.get_or_insert_with(|| last.clone()).from;
        if s.word != last.word || s.from < from || s.from == 1 && last.to > 1 {
            self.since = Some(s.clone());
            return;
        }
        let what = match s.from == s.to {
            true => upper(&said(s)),
            false => format!("Of {}, some", said(s)),
        };
        self.tell(format!(
            "{what} comes again after {}. Is it there twice, or is a number wrong?",
            last.name(last.to)
        ));
    }

    fn next(&mut self, s: Span) {
        let after = self.after.take();
        let Some(last) = self.last.replace(s.clone()) else {
            return;
        };
        if last.word == s.word && s.from <= last.to && after.is_none() {
            return self.back(&s, &last);
        }
        if last.word != s.word || s.from <= last.to.saturating_add(1) {
            return;
        }
        let is = |s: &Span| s.name(s.from);
        let Some((rows, times, each)) = after else {
            let gap = upper(&said(&Span {
                word: s.word.clone(),
                from: last.to + 1,
                to: s.from - 1,
            }));
            let to = Span {
                from: last.to,
                ..last
            };
            self.tell(format!(
                "{gap} may be missing: after {} comes {}.",
                is(&to),
                is(&s)
            ));
            return;
        };
        let far = u64::from(s.from - rows.from);
        if far == each.saturating_mul(times.into()) {
            return;
        }
        let fits = match far % each.max(1) {
            0 => format!(" With {} times it would fit.", far / each.max(1)),
            _ => String::new(),
        };
        self.tell(format!(
            "After {}, {times} times, comes {}.{fits}",
            said(&rows),
            is(&s)
        ));
    }
}

/// `12 rows`, `1 row`.
fn many(n: usize, k: &Kind) -> String {
    match n {
        1 => format!("1 {}", k.name),
        _ => format!("{n} {}", look::many(&k.name)),
    }
}

/// What the first of them says, or the beginning of that: by it the person
/// finds on the page what has no number.
fn begins(items: &[Item]) -> Option<String> {
    let one = items.iter().find_map(|i| match i {
        Item::One(n) => Some(n),
        _ => None,
    })?;
    let own = |f: &&(u64, Said)| !one.shared.iter().any(|s| s.0 == f.0);
    let texts = one.fields.iter().filter(own).filter_map(|(_, v)| match v {
        Said::Value(look::Value::Text(t)) => Some(t.trim_end_matches('.')),
        _ => None,
    });
    let text = texts.max_by_key(|t| t.chars().count())?;
    let short: String = text.chars().take(40).collect();
    Some(match short == text {
        true => short,
        false => format!("{}…", short.trim_end()),
    })
}

impl Answer {
    /// What to copy to the model where something does not add up, or was
    /// passed over: it has the pages, and can look again.
    pub fn look_again(&self) -> Option<String> {
        let all: Vec<&String> = self.odd.iter().chain(&self.passed_over).collect();
        if all.is_empty() {
            return None;
        }
        let all: String = all.iter().map(|o| format!("- {o}\n")).collect();
        Some(format!(
            "My app read your answer, and these do not add up:\n{all}Look at the pages again. If \
             the answer is wrong there, give the whole of it again in the same form, put right. If \
             the pages say it so themselves, tell me which, and leave it."
        ))
    }

    /// What it makes, to be read before any of it is kept: for each thing at
    /// the top, what it is called and how many of each kind are in it.
    pub fn summary(&self, laid: &Laid) -> Vec<String> {
        let doc = &self.form.doc;
        let mut out = Vec::new();
        for t in laid.things.iter().filter(|t| t.within.is_empty()) {
            let Some(k) = doc.kind(t.kind) else { continue };
            let name = k.title().map_or("", |f| t.text(f.key));
            let of = |k: &Kind| {
                let all = laid.things.iter();
                let n = all.filter(|x| x.within == t.id && x.kind == k.kind).count();
                (n > 0).then(|| many(n, k))
            };
            let mut all: Vec<String> = doc
                .kinds
                .iter()
                .filter(|k| !is_pages(k))
                .filter_map(of)
                .collect();
            all.extend(doc.kinds.iter().filter(|k| is_pages(k)).filter_map(of));
            let holds = all.join(", ");
            out.push(match holds.is_empty() {
                true => name.to_owned(),
                false => format!("{name}: {holds}"),
            });
        }
        out
    }

    /// Every repeat, in words: what the person can hold against the page.
    pub fn repeats(&self) -> Vec<String> {
        fn go(form: &Form, items: &[Item], out: &mut Vec<String>) {
            for i in items {
                match i {
                    Item::One(Node { items, .. }) => go(form, items, out),
                    Item::Across(a) => out.push(match (&a.until, a.rows, a.uses.len()) {
                        (Some(to), _, n) => {
                            format!("{} rows of {n} side by side: until {to}", a.cycle)
                        }
                        (None, rows, 1) => {
                            format!("{} rows of {}", rows.unwrap_or(0), a.uses[0].name)
                        }
                        (None, rows, n) => {
                            format!("{} rows of {n} side by side", rows.unwrap_or(0))
                        }
                    }),
                    Item::Again(b) => {
                        let rows = ends(form, &b.items).map(|s| upper(&said(&s)));
                        let n = crate::lay::count(form, &b.items);
                        let what = rows.unwrap_or_else(|| match (n, begins(&b.items)) {
                            (1, Some(w)) => format!("“{w}”"),
                            (1, None) => "One step".into(),
                            (n, Some(w)) => format!("{n} steps, from “{w}”"),
                            (n, None) => format!("{n} steps"),
                        });
                        out.push(match &b.how {
                            How::Times(t) => format!("{what}: {t} times"),
                            How::Until(to) => format!("{what}: until {to}"),
                        });
                        go(form, &b.items, out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        go(&self.form, &self.items, &mut out);
        out
    }
}
