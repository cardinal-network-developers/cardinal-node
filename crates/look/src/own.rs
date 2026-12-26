//! How one person has the lists of a space stand for themselves (D385,
//! `basics/looks.md`, "Sorted for oneself"): as everyone has them, by name, or
//! as they put them. It is kept in their journal and never in the space, so it
//! names what is there and may be older than it.

use crate::{Id, Kind, Thing};
use cardinal_encoding::{Record, Value as Wire};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use unicode_normalization::{char::is_combining_mark, UnicodeNormalization};

/// No order is larger, encoded.
pub const MOST: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum By {
    /// As the look says, in the order everyone has.
    #[default]
    List,
    Name,
    Own,
}

impl By {
    /// As the journal has it; anything it does not know is the list order.
    pub fn from_number(n: u64) -> By {
        match n {
            1 => By::Name,
            2 => By::Own,
            _ => By::List,
        }
    }

    pub fn number(self) -> u64 {
        match self {
            By::List => 0,
            By::Name => 1,
            By::Own => 2,
        }
    }

    /// What the choice is called in a menu.
    pub fn called(self) -> &'static str {
        match self {
            By::List => "List order",
            By::Name => "A to Z",
            By::Own => "My order",
        }
    }
}

/// An order of one's own: for each kind, its things and its groups.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Own(pub BTreeMap<u64, Put>);

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Put {
    pub things: Vec<Id>,
    /// By the field they are groups by, [`crate::BY`] being who made a thing.
    pub groups: BTreeMap<u64, Vec<String>>,
}

impl Own {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Reads one, or `None` where it is not written as it should be.
    pub fn read(r: &Record) -> Option<Own> {
        if r.encode().len() > MOST {
            return None;
        }
        let mut out = BTreeMap::new();
        for k in r.opt_list(1).ok()?.unwrap_or(&[]) {
            let k = k.as_record()?;
            let mut put = Put::default();
            let mut seen = HashSet::new();
            for t in k.opt_list(2).ok()?.unwrap_or(&[]) {
                let id = t.as_bytes().filter(|b| b.len() == 16)?;
                if !seen.insert(id) {
                    return None;
                }
                put.things.push(hex(id));
            }
            for g in k.opt_list(3).ok()?.unwrap_or(&[]) {
                let g = g.as_record()?;
                let mut all: Vec<String> = Vec::new();
                for name in g.opt_list(2).ok()?.unwrap_or(&[]) {
                    all.push(name.as_text()?.to_owned());
                }
                let once: HashSet<&String> = all.iter().collect();
                if once.len() < all.len() {
                    return None;
                }
                if put.groups.insert(g.uint(1).ok()?, all).is_some() {
                    return None;
                }
            }
            if out.insert(k.uint(1).ok()?, put).is_some() {
                return None;
            }
        }
        Some(Own(out))
    }

    /// As it is kept. What is not one of the service's ids is left out, and
    /// where all of it is too long, the last of the longest list.
    pub fn write(&self) -> Record {
        let mut own = self.clone();
        loop {
            let r = own.written();
            let over = r.encode().len().saturating_sub(MOST);
            if over == 0 {
                return r;
            }
            let longest = own.0.values_mut().max_by_key(|p| p.things.len());
            match longest.filter(|p| !p.things.is_empty()) {
                Some(p) => p
                    .things
                    .truncate(p.things.len() - (over / 18 + 1).min(p.things.len())),
                None => own.0.values_mut().for_each(|p| p.groups.clear()),
            }
        }
    }

    fn written(&self) -> Record {
        let kind = |(kind, put): (&u64, &Put)| {
            let things = put.things.iter().filter_map(|t| bytes(t)).map(Wire::from);
            let group = |(field, all): (&u64, &Vec<String>)| {
                let names = all.iter().map(|n| Wire::from(n.as_str()));
                Wire::Record(Record::new().with(1, *field).with(2, Wire::list(names)))
            };
            let r = Record::new().with(1, *kind);
            let r = r.with(2, Wire::list(things));
            Wire::Record(match put.groups.is_empty() {
                true => r,
                false => r.with(3, Wire::list(put.groups.iter().map(group))),
            })
        };
        match self.is_empty() {
            true => Record::new(),
            false => Record::new().with(1, Wire::list(self.0.iter().map(kind))),
        }
    }

    /// The same with other names for the things in it.
    pub fn named(mut self, to: impl Fn(Id) -> Id) -> Own {
        for p in self.0.values_mut() {
            p.things = std::mem::take(&mut p.things).into_iter().map(&to).collect();
        }
        self
    }

    /// Puts things that stand in the list order in this one. `group` says which
    /// a thing is in, so that one this does not name lands among its like.
    pub fn sort<'a>(
        &self,
        kind: u64,
        all: &mut Vec<&'a Thing>,
        group: impl Fn(&'a Thing) -> String,
    ) {
        let Some(put) = self.0.get(&kind) else { return };
        let place: HashMap<&str, usize> = put
            .things
            .iter()
            .enumerate()
            .map(|(i, t)| (t.as_str(), i))
            .collect();
        let is_named = |t: &Thing| place.contains_key(t.id.as_str());
        let listed = std::mem::take(all);
        let mut out: Vec<&Thing> = listed.iter().copied().filter(|t| is_named(t)).collect();
        out.sort_by_key(|t| place[t.id.as_str()]);
        // for each group, the last named one in the list order
        let mut last: HashMap<String, usize> = HashMap::new();
        for (i, t) in listed.iter().enumerate().filter(|(_, t)| is_named(t)) {
            last.insert(group(t), i);
        }
        let mut before: HashMap<String, &str> = HashMap::new();
        for (i, t) in listed.iter().enumerate() {
            let g = group(t);
            if !is_named(t) {
                let more = last.get(&g).is_some_and(|l| *l > i);
                let at = match before.get(&g) {
                    _ if !more => out.len(),
                    None => 0,
                    Some(id) => 1 + out.iter().position(|o| o.id == **id).unwrap_or(0),
                };
                out.insert(at, t);
            }
            before.insert(g, &t.id);
        }
        *all = out;
    }

    /// Puts the names of groups, which stand in the list order, in this one.
    pub fn sort_groups(&self, kind: u64, field: u64, all: &mut [String]) {
        let place = self.groups(kind, field);
        all.sort_by_key(|g| place.iter().position(|p| p == g).unwrap_or(place.len()));
    }

    fn groups(&self, kind: u64, field: u64) -> &[String] {
        let put = self.0.get(&kind).and_then(|p| p.groups.get(&field));
        put.map_or(&[], Vec::as_slice)
    }

    /// Has the things of a kind stand so from now on.
    pub fn set(&mut self, kind: u64, things: Vec<Id>) {
        self.0.entry(kind).or_default().things = things;
    }

    /// Has the groups stand so, and after them those that are not there now.
    pub fn set_groups(&mut self, kind: u64, field: u64, all: Vec<String>) {
        let was = self.groups(kind, field).to_vec();
        let mut now = all;
        // one that is empty for now goes on standing after the one it stood after
        for (i, g) in was.iter().enumerate().filter(|(_, g)| !g.is_empty()) {
            if now.contains(g) {
                continue;
            }
            let before = was[..i]
                .iter()
                .rev()
                .find_map(|b| now.iter().position(|n| n == b));
            now.insert(before.map_or(0, |b| b + 1), g.clone());
        }
        now.truncate(1000);
        self.0.entry(kind).or_default().groups.insert(field, now);
    }
}

/// Takes `moved` out of a list and puts it before `next`, or after `last`, the
/// one that stands before it then; or leaves the list as it is.
pub(crate) fn moved<T: PartialEq + Clone>(
    all: &mut Vec<T>,
    moved: &T,
    next: Option<&T>,
    last: Option<&T>,
) {
    let Some(from) = all.iter().position(|x| x == moved) else {
        return;
    };
    let it = all.remove(from);
    let find = |x: &T| all.iter().position(|y| y == x);
    let at = next
        .and_then(find)
        .or_else(|| last.and_then(find).map(|i| i + 1));
    all.insert(at.unwrap_or(from), it);
}

/// Puts things in the order of what they are called; those alike stay as they are.
pub fn by_name(kind: &Kind, all: &mut [&Thing]) {
    if let Some(title) = kind.title().map(|f| f.key) {
        all.sort_by_cached_key(|t| alphabet(t.text(title)));
    }
}

/// What a name is sorted by. Capitals and marks on letters do not count, and
/// digits together are one number; what is called nothing is last.
fn alphabet(name: &str) -> (bool, Vec<Part>) {
    let plain = |c: &char| !is_combining_mark(*c);
    let lower: String = name
        .nfkd()
        .filter(plain)
        .flat_map(char::to_lowercase)
        .collect();
    let mut out: Vec<Part> = Vec::new();
    for c in lower.trim().nfkd().filter(plain) {
        match (c.to_digit(10), out.last_mut()) {
            (Some(d), Some(Part::Number(_, n))) => {
                // without the noughts before it, so that a longer one is the higher
                if n != "0" {
                    n.push(c);
                } else if d != 0 {
                    *n = c.to_string();
                }
            }
            (Some(_), _) => out.push(Part::Number(0, c.to_string())),
            // quotes and other signs do not say where a name stands
            (None, Some(Part::Letters(w))) if c.is_alphabetic() || c.is_whitespace() => w.push(c),
            (None, _) if c.is_alphabetic() || c.is_whitespace() => {
                out.push(Part::Letters(c.to_string()))
            }
            _ => {}
        }
    }
    for p in &mut out {
        if let Part::Number(long, n) = p {
            *long = n.len();
        }
    }
    // one of signs alone stands by them, after the names
    let odd = out.is_empty() && !lower.trim().is_empty();
    if odd {
        out.push(Part::Letters(format!("\u{10ffff}{}", lower.trim())));
    }
    (out.is_empty(), out)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// How many digits it has, and those: so they compare as numbers do.
    Number(usize, String),
    Letters(String),
}

fn hex(b: &[u8]) -> Id {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn bytes(id: &str) -> Option<[u8; 16]> {
    let mut out = [0; 16];
    if id.len() != 32 {
        return None;
    }
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(id.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Field, Type, Value};

    fn kind() -> Kind {
        let field = |key, name: &str| Field {
            key,
            name: name.into(),
            ty: Type::Text,
            list: false,
            choices: Vec::new(),
        };
        Kind {
            kind: 1,
            name: "item".into(),
            within: vec![0],
            fields: vec![field(1, "what"), field(3, "aisle")],
        }
    }

    fn id(n: u8) -> Id {
        hex(&[n; 16])
    }

    fn thing(n: u8, name: &str, aisle: &str) -> Thing {
        Thing {
            id: id(n),
            kind: 1,
            within: Id::new(),
            by: Id::new(),
            time: n as i64,
            fields: vec![
                (1, Value::Text(name.into())),
                (3, Value::Text(aisle.into())),
            ],
        }
    }

    fn named(all: &[&Thing]) -> String {
        all.iter().map(|t| t.text(1)).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn names_stand_as_a_person_would_have_them() {
        let names = [
            "10 candles",
            "eggs",
            "",
            "Zucchini",
            "2 candles",
            "Éclair",
            "apples",
            "Äpfel 2",
            "Apfel 10",
            "ångström",
            "002 bags",
            "“Bread”",
            "!!",
            "straße",
            "Strasse",
        ];
        let all: Vec<Thing> = names
            .iter()
            .enumerate()
            .map(|(i, n)| thing(i as u8, n, ""))
            .collect();
        let mut all: Vec<&Thing> = all.iter().collect();
        by_name(&kind(), &mut all);
        let now: Vec<&str> = all.iter().map(|t| t.text(1)).collect();
        assert_eq!(
            now,
            [
                "002 bags",
                "2 candles",
                "10 candles",
                "ångström",
                "Äpfel 2",
                "Apfel 10",
                "apples",
                "“Bread”",
                "Éclair",
                "eggs",
                "Strasse",
                "straße",
                "Zucchini",
                "!!",
                ""
            ]
        );
    }

    #[test]
    fn what_is_new_lands_beside_what_it_follows() {
        let mut own = Own::default();
        own.set(1, vec![id(4), id(2), id(6)]);
        let all: Vec<Thing> = [
            (1, "first", "a"),
            (2, "two", "a"),
            (3, "three", "a"),
            (4, "four", "a"),
            (5, "five", "b"),
            (6, "six", "b"),
            (7, "seven", "a"),
            (8, "eight", "c"),
        ]
        .map(|(n, w, g)| thing(n, w, g))
        .into();
        let mut now: Vec<&Thing> = all.iter().collect();
        own.sort(1, &mut now, |t| t.text(3).to_owned());
        let of = |g: &str| {
            let of: Vec<&Thing> = now.iter().copied().filter(|t| t.text(3) == g).collect();
            named(&of)
        };
        // four was put before two; first had nothing before it, three follows
        // two, and seven comes after everything there was
        assert_eq!(of("a"), "first four two three seven");
        assert_eq!(of("b"), "five six");
        assert_eq!(of("c"), "eight");
        // without one there is nothing to put
        let mut as_listed: Vec<&Thing> = all.iter().collect();
        Own::default().sort(1, &mut as_listed, |_| String::new());
        assert_eq!(
            named(&as_listed),
            "first two three four five six seven eight"
        );
    }

    #[test]
    fn a_group_that_is_empty_for_now_keeps_its_place() {
        let mut own = Own::default();
        let of = |all: &[&str]| all.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        own.set_groups(1, 3, of(&["Bread", "Dairy", "Tins"]));
        own.set_groups(1, 3, of(&["Tins", "Bread"]));
        let mut now = of(&["New", "Bread", "Dairy", "Tins"]);
        own.sort_groups(1, 3, &mut now);
        assert_eq!(now, ["Tins", "Bread", "Dairy", "New"]);
    }

    #[test]
    fn it_is_kept_as_written_and_one_written_wrongly_is_none() {
        let mut own = Own::default();
        own.set(1, vec![id(2), id(1)]);
        own.set_groups(1, 3, vec!["Dairy".into(), "Tins".into()]);
        let r = own.write();
        assert_eq!(
            Own::read(&Record::decode(&r.encode()).unwrap()),
            Some(own.clone())
        );
        assert_eq!(Own::read(&Record::new()), Some(Own::default()));
        assert_eq!(Own::default().write(), Record::new());
        // what this does not know is passed over
        assert_eq!(Own::read(&r.clone().with(9, 1u64)), Some(own));
        let one = |r: Record| Record::new().with(1, Wire::list([Wire::Record(r)]));
        let bad = [
            Record::new().with(1, 1u64),
            Record::new().with(1, Wire::list([Wire::from(1u64)])),
            one(Record::new()),
            one(Record::new()
                .with(1, 1u64)
                .with(2, Wire::list([Wire::from([1u8; 15])]))),
            one(Record::new()
                .with(1, 1u64)
                .with(2, Wire::list([[1u8; 16], [1u8; 16]].map(Wire::from)))),
            one(Record::new().with(1, 1u64).with(
                3,
                Wire::list([Wire::Record(
                    Record::new()
                        .with(1, 3u64)
                        .with(2, Wire::list(["a", "a"].map(Wire::from))),
                )]),
            )),
            Record::new().with(
                1,
                Wire::list([1u64, 1].map(|n| Wire::Record(Record::new().with(1, n)))),
            ),
        ];
        for r in bad {
            assert_eq!(Own::read(&r), None, "{r:?}");
        }
    }

    #[test]
    fn a_long_one_is_cut_off_at_its_end() {
        let ids = (0..9000u32).map(|n| {
            let mut b = [7u8; 16];
            b[..4].copy_from_slice(&n.to_be_bytes());
            hex(&b)
        });
        let mut own = Own::default();
        own.set(1, ids.collect());
        own.set_groups(1, 3, vec!["Dairy".into()]);
        let r = own.write();
        assert!(r.encode().len() <= MOST);
        let read = Own::read(&r).unwrap();
        assert!(read.0[&1].things.len() > 3000);
        assert_eq!(
            read.0[&1].things[..],
            own.0[&1].things[..read.0[&1].things.len()]
        );
        assert_eq!(read.0[&1].groups, own.0[&1].groups);
    }

    #[test]
    fn one_is_moved_among_the_others() {
        let mut all = vec![1, 2, 3, 4];
        moved(&mut all, &4, Some(&2), Some(&1));
        assert_eq!(all, [1, 4, 2, 3]);
        moved(&mut all, &1, None, Some(&2));
        assert_eq!(all, [4, 2, 1, 3]);
        moved(&mut all, &9, Some(&2), None);
        assert_eq!(all, [4, 2, 1, 3]);
    }
}
