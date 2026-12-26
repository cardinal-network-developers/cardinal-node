//! Lays an answer out as the things it makes: every repeat written out, each
//! time with which time round it is, and every page and picture in its place.

use crate::across::{rows_to, Across, Cloth, Use};
use crate::form::{asked, field, keeps_pages, repeats, Form};
use crate::read::{page_kind, Answer, Block, How, Item, Node, Said};
use look::{Id, Kind, Thing, Type, Value};
use std::collections::BTreeSet;

/// What the person handed over: how many pages, and the names of the pictures
/// that came with the answer.
#[derive(Clone, Debug, Default)]
pub struct Pages {
    pub many: u32,
    pub named: Vec<String>,
}

/// What an answer makes, each thing after the one it is in, by ids of its own.
#[derive(Clone, Debug, Default)]
pub struct Laid {
    pub things: Vec<Thing>,
    /// Pictures that are named and not there.
    pub missing: Vec<String>,
}

impl Laid {
    /// What a file in the things stands for until the space has it: the page
    /// with this number, from 1.
    pub fn page(file: &str) -> Option<usize> {
        file.strip_prefix("page:")?.parse().ok()
    }

    /// Or the picture with this name.
    pub fn named(file: &str) -> Option<&str> {
        file.strip_prefix("file:")
    }

    /// Every file the things need, each once.
    pub fn files(&self) -> BTreeSet<Id> {
        let of = |v: &Value| match v {
            Value::File(f) => Some(f.clone()),
            _ => None,
        };
        let all = self.things.iter().flat_map(|t| &t.fields);
        all.filter_map(|(_, v)| of(v)).collect()
    }
}

/// `Rows 8 to 14`: the word for one of them, and the numbers. A single one is
/// from itself to itself.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Span {
    /// With the space after it, where there is one: `Row `, `R`.
    pub word: String,
    pub from: u32,
    pub to: u32,
}

impl Span {
    pub fn read(name: &str) -> Option<Span> {
        // Row 5 (RS)
        let name = match name.trim_end().strip_suffix(')') {
            Some(n) => n.rsplit_once('(')?.0,
            None => name,
        };
        let digit = |c: char| c.is_ascii_digit();
        let at = name.find(digit)?;
        let (word, spaced) = (name[..at].trim_end(), name[..at].ends_with(' '));
        let glue = |w: &str| match spaced {
            true => format!("{w} "),
            false => w.to_owned(),
        };
        let letter = |c: char| c.is_alphabetic() || c == ' ' || c == '.';
        if word.is_empty() || !word.chars().all(letter) {
            return None;
        }
        let rest = &name[at..];
        let end = rest.find(|c| !digit(c)).unwrap_or(rest.len());
        let from: u32 = rest[..end].parse().ok()?;
        let rest = rest[end..].trim();
        if rest.is_empty() {
            return Some(Span {
                word: glue(word),
                from,
                to: from,
            });
        }
        let past = |all: &[&str]| all.iter().find_map(|s| rest.strip_prefix(s));
        let next = past(&["and ", "&", "+", "und "]);
        let to = next.or_else(|| past(&["-", "–", "—", "to ", "bis ", "through "]))?;
        // R8 to R10
        let to: u32 = to.trim().trim_start_matches(word).trim().parse().ok()?;
        if next.is_some() && Some(to) != from.checked_add(1) {
            return None;
        }
        // Rows 8 to 14: each is a Row
        let one = word.strip_suffix('s').unwrap_or(word);
        (from < to && to - from < crate::MOST_TIMES).then(|| Span {
            word: glue(one),
            from,
            to,
        })
    }

    /// One of them, by its number: `Row 9`.
    pub fn name(&self, n: u32) -> String {
        format!("{}{n}", self.word)
    }

    fn many(&self) -> u64 {
        u64::from(self.to - self.from) + 1
    }
}

pub(crate) fn text<'a>(k: &Kind, n: &'a Node, name: &str) -> Option<&'a str> {
    let key = field(k, name, Type::Text)?.key;
    n.fields.iter().find_map(|(f, v)| match v {
        Said::Value(Value::Text(t)) if *f == key => Some(t.as_str()),
        _ => None,
    })
}

/// The numbers in a thing's name, where its kind can be repeated.
pub(crate) fn span(form: &Form, n: &Node) -> Option<Span> {
    let k = form.doc.kind(n.kind).filter(|k| repeats(k))?;
    if k.title().is_some_and(|f| f.name == "name") {
        return None;
    }
    Span::read(text(k, n, "name")?)
}

/// How many things they come to, laid out. It is not laid out to be counted.
pub(crate) fn count(form: &Form, items: &[Item]) -> u64 {
    let one = |i: &Item| match i {
        Item::One(n) => {
            let own = span(form, n).map_or(1, |s| s.many());
            own.saturating_add(count(form, &n.items))
        }
        Item::Again(b) => match b.how {
            How::Times(n) => count(form, &b.items).saturating_mul(n.into()),
            How::Until(_) => count(form, &b.items),
        },
        Item::Across(a) => a.many(),
    };
    items.iter().map(one).fold(0, u64::saturating_add)
}

/// How many bytes of text they come to, laid out.
pub(crate) fn size(form: &Form, items: &[Item], cloths: &[Cloth]) -> u64 {
    let one = |i: &Item| match i {
        Item::One(n) => {
            let text = |(_, v): &(u64, Said)| match v {
                Said::Value(Value::Text(t)) => t.len() as u64,
                _ => 8,
            };
            let own: u64 = n.fields.iter().map(text).sum();
            let many = span(form, n).map_or(1, |s| s.many());
            own.saturating_mul(many)
                .saturating_add(size(form, &n.items, cloths))
        }
        Item::Again(b) => match b.how {
            How::Times(n) => size(form, &b.items, cloths).saturating_mul(n.into()),
            How::Until(_) => size(form, &b.items, cloths),
        },
        Item::Across(a) => a.size(cloths),
    };
    items.iter().map(one).fold(0, u64::saturating_add)
}

/// The first and the last number in a repeat, where they have one word.
pub(crate) fn ends(form: &Form, items: &[Item]) -> Option<Span> {
    fn go(form: &Form, items: &[Item], out: &mut Vec<Span>) {
        for i in items {
            match i {
                Item::One(n) => out.extend(span(form, n)),
                Item::Again(b) => go(form, &b.items, out),
                Item::Across(_) => {}
            }
        }
    }
    let mut all = Vec::new();
    go(form, items, &mut all);
    let first = all.first()?.clone();
    let to = all.iter().map(|s| s.to).max()?;
    let same = all
        .iter()
        .all(|s| s.word == first.word && s.from >= first.from);
    same.then_some(Span { to, ..first })
}

/// `rows 5 to 10`, `row 5`.
pub(crate) fn said(s: &Span) -> String {
    let word = s.word.trim_end().to_lowercase();
    match s.from == s.to {
        true => s.name(s.from).to_lowercase(),
        // R8 to R14, and not rs 8 to 14
        _ if word.chars().count() < 3 || word.ends_with('.') => {
            format!("{} to {}", s.name(s.from), s.name(s.to))
        }
        false => format!("{word}s {} to {}", s.from, s.to),
    }
}

/// A repeat around what is laid out: which time round of how many.
struct Round {
    time: u32,
    of: u32,
    rows: Option<String>,
}

/// A part that is made twice is two parts: says so in the fields that came from
/// a line for all that follow, and answers which repeats are told with that.
fn parted(
    fields: &mut [(u64, Value)],
    shared: impl Iterator<Item = (u64, usize)>,
    rounds: &[Round],
) -> Vec<bool> {
    let mut told = vec![false; rounds.len()];
    for (key, deep) in shared {
        for (i, r) in rounds.iter().enumerate().take(deep) {
            told[i] = true;
            if let Some((_, Value::Text(t))) = fields.iter_mut().find(|(f, _)| *f == key) {
                if r.of > 1 {
                    *t = format!("{t}, {} of {}", r.time, r.of);
                }
            }
        }
    }
    told
}

/// Which time round something is, in words: `Repeat 2 of 3`.
fn which(rounds: &[Round], told: &[bool]) -> Option<String> {
    // the innermost first: it is the one that changes soonest
    let mine = rounds.iter().zip(told).rev();
    let mine: Vec<&Round> = mine
        .filter(|(r, t)| r.of > 1 && !**t)
        .map(|x| x.0)
        .collect();
    let nth = |r: &&Round| format!("{} of {}", r.time, r.of);
    match mine[..] {
        [] => None,
        [r] => {
            let rows = r.rows.as_ref().map(|r| format!(", {r}"));
            Some(format!("Repeat {}{}", nth(&r), rows.unwrap_or_default()))
        }
        // which rows each is of would be a long line, and is on the page
        _ => {
            let each: Vec<String> = mine.iter().map(nth).collect();
            Some(format!("Repeat {}", each.join(", in repeat ")))
        }
    }
}

fn titled(k: &Kind, fields: &mut Vec<(u64, Value)>, words: String) {
    fields.extend(k.title().map(|f| (f.key, Value::Text(words))));
}

struct Lay<'a> {
    form: &'a Form,
    cloths: &'a [Cloth],
    pages: &'a Pages,
    now: i64,
    out: Laid,
    /// The repeats that go on until something, counted.
    loops: i64,
}

impl Answer {
    /// The things this makes, all as made at `now`, in milliseconds since
    /// 1970, and in the order they have. A page or a picture is a file by the
    /// name [`Laid::page`] and [`Laid::named`] read.
    pub fn things(&self, pages: &Pages, now: i64) -> Laid {
        let mut l = Lay {
            form: &self.form,
            cloths: &self.cloths,
            pages,
            now,
            out: Laid::default(),
            loops: 0,
        };
        let alone = self.items.len() == 1;
        for i in &self.items {
            l.item(i, &Id::new(), &mut Vec::new(), None);
            if let Item::One(n) = i {
                l.keep(n, alone);
            }
        }
        l.out.missing.sort();
        l.out.missing.dedup();
        l.out
    }
}

impl Answer {
    /// Counts the pages anew: these are the ones that are kept with it, and the
    /// first of them is page 1. One it names besides is one there is not.
    pub fn only(&mut self, pages: &[u32]) {
        let new = |p: &mut u32| {
            let at = pages.iter().position(|n| n == p);
            *p = at.map_or(u32::MAX, |i| i as u32 + 1);
        };
        fn go(items: &mut [Item], new: &impl Fn(&mut u32)) {
            for i in items {
                match i {
                    Item::Again(b) => go(&mut b.items, new),
                    Item::Across(a) => a.page.iter_mut().for_each(new),
                    Item::One(n) => {
                        n.page.iter_mut().for_each(new);
                        for (_, v) in &mut n.fields {
                            if let Said::Page(p) = v {
                                new(p);
                            }
                        }
                        go(&mut n.items, new);
                    }
                }
            }
        }
        go(&mut self.items, &new);
        for r in self.cloths.iter_mut().flat_map(|c| &mut c.rows).flatten() {
            r.page.iter_mut().for_each(new);
        }
    }
}

/// The pages a thing and all in it name.
fn named(n: &Node, all: &mut BTreeSet<u32>) {
    fn go(items: &[Item], all: &mut BTreeSet<u32>) {
        for i in items {
            match i {
                Item::One(n) => named(n, all),
                Item::Again(b) => go(&b.items, all),
                Item::Across(a) => all.extend(a.page),
            }
        }
    }
    all.extend(n.page);
    all.extend(n.fields.iter().filter_map(|(_, v)| match v {
        Said::Page(p) => Some(*p),
        _ => None,
    }));
    go(&n.items, all);
}

impl Lay<'_> {
    fn file(&mut self, v: &Said) -> Option<Value> {
        match v {
            Said::Value(v) => Some(v.clone()),
            Said::Page(p) if (1..=self.pages.many).contains(p) => {
                Some(Value::File(format!("page:{p}")))
            }
            Said::Page(p) => {
                if self.pages.many > 0 {
                    let what = match *p {
                        u32::MAX => "It names a page that is not one of its own.".into(),
                        p => format!("There is no page {p}."),
                    };
                    self.out.missing.push(what);
                }
                None
            }
            Said::File(f) => {
                let there = self.pages.named.iter().any(|n| n == f);
                if !there {
                    self.out.missing.push(format!("There is no picture “{f}”."));
                }
                there.then(|| Value::File(format!("file:{f}")))
            }
        }
    }

    fn put(&mut self, k: &Kind, within: &str, mut fields: Vec<(u64, Value)>) -> Id {
        let i = self.out.things.len();
        if let Some(f) = k.order() {
            fields.push((f.key, Value::Text(format!("{:012x}{i:06x}", self.now))));
        }
        fields.sort_by_key(|(key, _)| *key);
        let id = format!("{:032x}", i + 1);
        self.out.things.push(Thing {
            id: id.clone(),
            kind: k.kind,
            within: within.to_owned(),
            by: Id::new(),
            time: self.now,
            fields,
        });
        id
    }

    /// The pages of a thing at the top, under it, or where its application has
    /// no place for them, the first of them as its picture.
    fn keep(&mut self, n: &Node, alone: bool) {
        let form = self.form;
        let mut all = BTreeSet::new();
        match alone {
            true => all.extend(1..=self.pages.many),
            false => named(n, &mut all),
        }
        all.retain(|p| (1..=self.pages.many).contains(p));
        let Some(at) = (self.out.things.iter()).rposition(|t| t.within.is_empty()) else {
            return;
        };
        if let Some((k, file)) = page_kind(form, n.kind) {
            let id = self.out.things[at].id.clone();
            for p in all {
                let mut fields = vec![(file.key, Value::File(format!("page:{p}")))];
                fields.extend(k.title().map(|f| (f.key, Value::Text(format!("Page {p}")))));
                self.put(k, &id, fields);
            }
            return;
        }
        let k = form.doc.kind(n.kind);
        let file = k.and_then(|k| {
            let mut all = k.fields.iter();
            all.find(|f| f.ty == Type::File && asked(k, f))
        });
        let t = &mut self.out.things[at];
        if let (Some(f), Some(p)) = (file.filter(|f| !t.has(f.key)), all.first()) {
            t.set(f.key, Some(Value::File(format!("page:{p}"))));
        }
    }

    fn item(&mut self, i: &Item, within: &Id, rounds: &mut Vec<Round>, until: Option<(&str, i64)>) {
        match i {
            Item::One(n) => self.one(n, within, rounds, until),
            Item::Again(b) => self.block(b, within, rounds, until),
            Item::Across(a) => self.across(a, within, rounds),
        }
    }

    fn block(
        &mut self,
        b: &Block,
        within: &Id,
        rounds: &mut Vec<Round>,
        until: Option<(&str, i64)>,
    ) {
        let rows = ends(self.form, &b.items).map(|s| said(&s));
        match &b.how {
            How::Times(of) => {
                for time in 1..=*of {
                    rounds.push(Round {
                        time,
                        of: *of,
                        rows: rows.clone(),
                    });
                    for i in &b.items {
                        self.item(i, within, rounds, until);
                    }
                    rounds.pop();
                }
            }
            How::Until(to) => {
                self.loops += 1;
                let own = self.loops;
                let from = self.out.things.len();
                // it is no round that can be counted, but keeps its place among them
                rounds.push(Round {
                    time: 0,
                    of: 0,
                    rows: rows.clone(),
                });
                for i in &b.items {
                    self.item(i, within, rounds, Some((to, own)));
                }
                rounds.pop();
                self.laps(within, from, to);
            }
        }
    }

    /// What says of a thing that it goes round, and until what.
    fn round(&self, k: &Kind, fields: &mut Vec<(u64, Value)>, until: Option<(&str, i64)>) {
        let Some((to, own)) = until else { return };
        self.told(k, fields, [("until", Some(to.to_owned()))]);
        fields.extend(field(k, "loop", Type::Integer).map(|f| (f.key, Value::Number(own))));
    }

    /// About how many times round there will be for each thing from `from` on,
    /// by the gauge the page gives.
    fn laps(&mut self, within: &Id, from: usize, to: &str) {
        let doc = &self.form.doc;
        let gauge = self
            .out
            .things
            .iter()
            .find(|t| t.id == *within)
            .and_then(|t| {
                let f = field(doc.kind(t.kind)?, "gauge", Type::Text)?;
                Some(t.text(f.key).to_owned())
            });
        let Some(k) = self.out.things.get(from).and_then(|t| doc.kind(t.kind)) else {
            return;
        };
        let key = |name, ty| field(k, name, ty).map(|f| f.key);
        let has = |t: &Thing, name| key(name, Type::Text).is_some_and(|key| t.has(key));
        // casting on is no row
        let worked = |t: &&Thing| {
            t.kind == k.kind && (has(t, "name") || has(t, "repeat") || has(t, "until"))
        };
        let each = self.out.things[from..].iter().filter(worked).count();
        let part = |t: &Thing| key("part", Type::Text).map(|p| t.text(p).to_owned());
        let here = part(&self.out.things[from]);
        let low = to.to_lowercase();
        let whole = ["cast", "beginning", "start"]
            .iter()
            .any(|w| low.contains(w));
        let before = self.out.things[..from].iter().filter(worked);
        let before = before.filter(|t| t.within == *within && (whole || part(t) == here));
        let before = before.count() as f64;
        let laps = gauge.and_then(|g| rows_to(&g, to)).filter(|_| each > 0);
        let laps = laps.map(|all| ((all - before) / each as f64).round().max(1.0) as i64);
        let Some((key, laps)) = key("laps", Type::Integer).zip(laps) else {
            return;
        };
        for t in self.out.things[from..]
            .iter_mut()
            .filter(|t| t.kind == k.kind)
        {
            t.set(key, Some(Value::Number(laps)));
            t.fields.sort_by_key(|(key, _)| *key);
        }
    }

    /// Rows with sections side by side: each says what to do in full, and has
    /// its sections in the order they are come to.
    fn across(&mut self, a: &Across, within: &Id, rounds: &[Round]) {
        let Some((k, section)) = self.form.sections() else {
            return;
        };
        let own = a.until.as_ref().map(|_| {
            self.loops += 1;
            self.loops
        });
        let from = self.out.things.len();
        let word = if a.round { "Round" } else { "Row" };
        for n in 0..a.rows.unwrap_or(a.cycle) {
            let mut fields: Vec<(u64, Value)> = a
                .shared
                .iter()
                .map(|(key, v, _)| (*key, Value::Text(v.clone())))
                .collect();
            let told = parted(&mut fields, a.shared.iter().map(|s| (s.0, s.2)), rounds);
            if let (Some(f), Some(is)) = (field(k, "repeat", Type::Text), which(rounds, &told)) {
                fields.push((f.key, Value::Text(is)));
            }
            self.round(k, &mut fields, a.until.as_deref().zip(own));
            let mut order: Vec<&Use> = a.uses.iter().collect();
            // on the way back the last is come to first
            let back = !a.round && n % 2 == 1;
            if back {
                order.reverse();
            }
            // one stitch pattern alone may begin on either
            let first = a.uses.iter().find_map(|u| {
                let right = self.cloths[u.cloth]
                    .right
                    .filter(|_| a.uses.len() > 1 && !a.round)?;
                Some(right == (u.from % 2 == 1))
            });
            let side = first.map(|first| match first == (n % 2 == 0) {
                true => "right side".to_owned(),
                false => "wrong side".to_owned(),
            });
            let name = Some(format!("{word} {}", n + 1));
            let wide = |w: Option<i64>| w.map(|w| format!("{w} stitches"));
            if let [u] = &a.uses[..] {
                let r = self.sewn(u, n);
                let page = r.page.or(a.page);
                self.told(
                    k,
                    &mut fields,
                    [
                        ("name", name),
                        ("side", side),
                        ("count", wide(u.width)),
                        ("note", r.note),
                    ],
                );
                titled(k, &mut fields, r.words);
                self.paged(k, &mut fields, page);
                self.put(k, within, fields);
            } else {
                let all: Vec<String> = order.iter().map(|u| self.called(u, n)).collect();
                self.told(
                    k,
                    &mut fields,
                    [("name", name), ("side", side), ("count", wide(a.width()))],
                );
                titled(k, &mut fields, all.join(", "));
                self.paged(k, &mut fields, a.page);
                let id = self.put(k, within, fields);
                for u in order {
                    let (r, mut fields) = (self.sewn(u, n), Vec::new());
                    let page = r.page.or(a.page);
                    let at = self.nth(u, n).map(|i| format!("{word} {i}"));
                    self.told(
                        section,
                        &mut fields,
                        [
                            ("name", Some(u.name.clone())),
                            ("at", at),
                            ("count", wide(u.width)),
                            ("note", r.note),
                        ],
                    );
                    titled(section, &mut fields, r.words);
                    self.paged(section, &mut fields, page);
                    self.put(section, &id, fields);
                }
            }
        }
        if let Some(to) = &a.until {
            self.laps(within, from, to);
        }
    }

    /// The words of a section in a row. What the answer lacks is on the page.
    fn sewn(&self, u: &Use, n: u32) -> crate::across::Row {
        let of = &self.cloths[u.cloth];
        of.row(u, n.into()).unwrap_or_else(|| crate::across::Row {
            words: format!("{}: look at the page", self.called(u, n)),
            ..Default::default()
        })
    }

    /// Which of its own rows a section is on, where it has more than one.
    fn nth(&self, u: &Use, n: u32) -> Option<u32> {
        match self.cloths[u.cloth].long() {
            0 | 1 => None,
            long => Some((n + u.from - 1) % long + 1),
        }
    }

    /// `Leaf panel 3`.
    fn called(&self, u: &Use, n: u32) -> String {
        match self.nth(u, n) {
            None => u.name.clone(),
            Some(n) => format!("{} {n}", u.name),
        }
    }

    fn told<const N: usize>(
        &self,
        k: &Kind,
        fields: &mut Vec<(u64, Value)>,
        all: [(&str, Option<String>); N],
    ) {
        for (name, v) in all {
            if let (Some(f), Some(v)) = (field(k, name, Type::Text), v) {
                fields.push((f.key, Value::Text(v)));
            }
        }
    }

    fn paged(&mut self, k: &Kind, fields: &mut Vec<(u64, Value)>, page: Option<u32>) {
        if let (Some(f), Some(p)) = (field(k, "page", Type::File), page) {
            fields.extend(self.file(&Said::Page(p)).map(|v| (f.key, v)));
        }
    }

    fn one(&mut self, n: &Node, within: &Id, rounds: &[Round], until: Option<(&str, i64)>) {
        let form = self.form;
        let Some(k) = form.doc.kind(n.kind) else {
            return;
        };
        let mut fields: Vec<(u64, Value)> = Vec::new();
        for (key, v) in &n.fields {
            fields.extend(self.file(v).map(|v| (*key, v)));
        }
        let told = parted(&mut fields, n.shared.iter().copied(), rounds);
        if let (Some(f), Some(is)) = (field(k, "repeat", Type::Text), which(rounds, &told)) {
            fields.push((f.key, Value::Text(is)));
        }
        self.round(k, &mut fields, until);
        if let (Some(f), Some(p)) = (field(k, "page", Type::File), n.page) {
            fields.extend(self.file(&Said::Page(p)).map(|v| (f.key, v)));
        }
        let span = span(form, n).filter(|s| s.from < s.to);
        let Some((s, f)) = span.zip(field(k, "name", Type::Text)) else {
            let id = self.put(k, within, fields);
            return self.under(n, &id);
        };
        for i in s.from..=s.to {
            let mut fields = fields.clone();
            for (key, v) in &mut fields {
                if *key == f.key {
                    *v = Value::Text(s.name(i));
                }
            }
            let id = self.put(k, within, fields);
            self.under(n, &id);
        }
    }

    fn under(&mut self, n: &Node, id: &Id) {
        for i in &n.items {
            self.item(i, id, &mut Vec::new(), None);
        }
    }
}

/// Whether a kind is one pages are kept in.
pub(crate) fn is_pages(k: &Kind) -> bool {
    keeps_pages(k).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_are_several() {
        let s = |n: &str| Span::read(n).map(|s| (s.word, s.from, s.to));
        assert_eq!(s("Row 5"), Some(("Row ".into(), 5, 5)));
        assert_eq!(s("Rounds 8 to 14"), Some(("Round ".into(), 8, 14)));
        assert_eq!(s("Rnds 8–14"), Some(("Rnd ".into(), 8, 14)));
        assert_eq!(s("Rows 8-14"), Some(("Row ".into(), 8, 14)));
        assert_eq!(s("R8–14"), Some(("R".into(), 8, 14)));
        assert_eq!(s("R8 to R10"), Some(("R".into(), 8, 10)));
        assert_eq!(s("Row 8 to Row 10"), Some(("Row ".into(), 8, 10)));
        assert_eq!(s("Rnds 3 and 4"), Some(("Rnd ".into(), 3, 4)));
        assert_eq!(s("Row 5 (RS)"), Some(("Row ".into(), 5, 5)));
        for none in [
            "Row",
            "5",
            "Rows 2 and 4",
            "Row 5)",
            "Row 4294967295 and 0",
            "Rows 2, 4 and 6",
            "Rows 9 to 3",
            "Rows 1 to 99999999999",
            "",
        ] {
            assert_eq!(s(none), None, "{none}");
        }
    }
}
