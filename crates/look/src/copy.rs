//! A copy of a space, for a new one: what is in it now, in the order it has,
//! without the people, who may not be in the other.

use crate::{order, Document, Id, Look, Thing, Type, Value};
use std::collections::{HashMap, HashSet};

/// At most so many things are written at once.
const MOST: usize = 100;

/// What a copy of a space called `name` is called, where these are taken.
pub fn name(name: &str, taken: &[&str]) -> String {
    let of = match name.rsplit_once(" (copy") {
        Some((of, n))
            if n == ")"
                || n.strip_prefix(' ')
                    .and_then(|n| n.strip_suffix(')'))
                    .is_some_and(|n| n.parse::<u32>().is_ok()) =>
        {
            of
        }
        _ => name,
    };
    let nth = |n| {
        if n == 1 {
            format!("{of} (copy)")
        } else {
            format!("{of} (copy {n})")
        }
    };
    (1..)
        .map(nth)
        .find(|n| !taken.contains(&n.as_str()))
        .unwrap_or_default()
}

/// What to write in the new one, a list for each time it is written: a thing
/// after the one it is in, and by the ids they have in the old one. Things
/// written at once have one time, and groups come as their first things were
/// made; so no two groups that one of `looks` has begin in the same list.
pub fn parts(doc: &Document, looks: &[Look], things: &[Thing]) -> Vec<Vec<Thing>> {
    let mut left: HashMap<&str, Vec<&Thing>> = HashMap::new();
    things
        .iter()
        .for_each(|t| left.entry(&t.within).or_default().push(t));
    // `things` are in the order they were made, those of one instant too
    let made: HashMap<&str, usize> = (things.iter().enumerate())
        .map(|(i, t)| (t.id.as_str(), i))
        .collect();
    let mut out: Vec<Vec<Thing>> = Vec::new();
    let mut level = vec![Id::new()];
    while !level.is_empty() {
        let mut now: Vec<Thing> = Vec::new();
        for within in &level {
            let mut all = left.remove(within.as_str()).unwrap_or_default();
            all.retain(|t| doc.kind(t.kind).is_some_and(|k| k.name != "look"));
            for k in &doc.kinds {
                let mut of: Vec<&Thing> =
                    all.iter().filter(|t| t.kind == k.kind).copied().collect();
                order::sort(k, &mut of);
                let places = k.order().map(|f| (f.key, places(&of, f.key)));
                now.extend(of.iter().enumerate().map(|(i, t)| {
                    let mut t = (*t).clone();
                    t.fields.retain(|(key, _)| {
                        k.fields
                            .iter()
                            .any(|f| f.key == *key && f.ty != Type::Member)
                    });
                    if let Some((key, places)) = &places {
                        t.set(*key, Some(Value::Text(places[i].clone())));
                    }
                    t
                }));
            }
        }
        now.sort_by_key(|t| (t.time, made[t.id.as_str()]));
        level = now.iter().map(|t| t.id.clone()).collect();
        let (mut seen, mut begun) = (HashSet::new(), HashSet::new());
        out.push(Vec::new());
        for t in now {
            let groups: Vec<_> = t
                .fields
                .iter()
                .filter(|(k, _)| looks.iter().any(|l| l.groups_by(t.kind, *k)))
                .map(|(k, v)| (t.kind, *k, v.written()))
                .collect();
            let new: Vec<_> = groups
                .into_iter()
                .filter(|g| seen.insert(g.clone()))
                .map(|g| (g.0, g.1))
                .collect();
            if out.last().is_some_and(|l| l.len() == MOST) || new.iter().any(|g| begun.contains(g))
            {
                out.push(Vec::new());
                begun.clear();
            }
            begun.extend(new);
            out.last_mut().expect("one").push(t);
        }
    }
    out.retain(|l| !l.is_empty());
    out
}

/// One thing and all in it as new, to be made in the same space beside it: a
/// second sock, the same trip packed for again. Nothing is ticked, and what
/// goes round is at its first time. What is no tick by `is_tick` stays.
pub fn another(
    doc: &Document,
    things: &[Thing],
    id: &str,
    is_tick: &dyn Fn(&str) -> bool,
) -> Vec<Thing> {
    let mut left: HashMap<&str, Vec<&Thing>> = HashMap::new();
    for t in things {
        left.entry(&t.within).or_default().push(t);
    }
    let Some(top) = things.iter().find(|t| t.id == id) else {
        return Vec::new();
    };
    let (mut out, mut at) = (vec![top.clone()], 0);
    while let Some(t) = out.get(at) {
        let all = left.remove(t.id.as_str()).unwrap_or_default();
        // they are all made now, so each is given the place it has
        let mut stand: HashMap<&str, (u64, String)> = HashMap::new();
        for k in &doc.kinds {
            let Some(key) = k.order().map(|f| f.key) else {
                continue;
            };
            let mut of: Vec<&Thing> = all.iter().filter(|t| t.kind == k.kind).copied().collect();
            order::sort(k, &mut of);
            let places = places(&of, key).into_iter().map(|p| (key, p));
            stand.extend(of.iter().map(|t| t.id.as_str()).zip(places));
        }
        out.extend(all.into_iter().map(|t| {
            let mut t = t.clone();
            if let Some((key, place)) = stand.remove(t.id.as_str()) {
                t.set(key, Some(Value::Text(place)));
            }
            t
        }));
        at += 1;
    }
    for t in &mut out {
        let Some(k) = doc.kind(t.kind) else { continue };
        let lap = k.field("lap").filter(|f| f.ty == Type::Integer);
        for key in k.ticked_by(is_tick).chain(lap.map(|f| f.key)) {
            t.set(key, None);
        }
    }
    // it goes to the end, and all under it keeps its place
    if let Some(f) = doc.kind(out[0].kind).and_then(crate::Kind::order) {
        out[0].set(f.key, None);
    }
    out
}

/// A place for each of these, which are in order: its own, or where that does
/// not come after the one before it, the next there is after that.
fn places(all: &[&Thing], key: u64) -> Vec<String> {
    let (mut last, mut from, mut n) = (String::new(), String::new(), 0u32);
    let place = |t: &&Thing| {
        let own = order::place(t, Some(key));
        if own > last {
            (from, n) = (own.clone(), 0);
            last = own;
        } else {
            n += 1;
            last = format!("{from}{n:08x}");
        }
        last.clone()
    };
    all.iter().map(place).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_are_counted() {
        assert_eq!(name("Recipes", &["Recipes"]), "Recipes (copy)");
        assert_eq!(
            name("Recipes", &["Recipes", "Recipes (copy)"]),
            "Recipes (copy 2)"
        );
        assert_eq!(
            name("Recipes (copy)", &["Recipes (copy)", "Recipes (copy 2)"]),
            "Recipes (copy 3)"
        );
        assert_eq!(name("Recipes (copy 2)", &[]), "Recipes (copy)");
        assert_eq!(name("Mail (copy room)", &[]), "Mail (copy room) (copy)");
    }

    #[test]
    fn those_of_one_instant_have_places_of_their_own() {
        let thing = |id: &str, place: Option<&str>| Thing {
            id: id.into(),
            kind: 1,
            within: Id::new(),
            by: Id::new(),
            time: 5,
            fields: place
                .map(|p| (9, Value::Text(p.into())))
                .into_iter()
                .collect(),
        };
        let all = [
            thing("a", None),
            thing("b", None),
            thing("c", None),
            thing("d", Some("0000000000050")),
            thing("e", Some("1")),
        ];
        let got = places(&all.iter().collect::<Vec<_>>(), 9);
        assert!(got.windows(2).all(|p| p[0] < p[1]), "{got:?}");
        assert_eq!((got[0].as_str(), got[4].as_str()), ("000000000005", "1"));
    }
}
