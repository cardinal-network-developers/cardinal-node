//! The person's own order. A kind whose things can be dragged has a text field
//! called `order`, and a thing's place is what stands in it. One that nobody
//! has moved stands where it was added: its place is then its time. So moving
//! a thing writes that thing and, as a rule, no other, and two people who move
//! two things at once both get their way.
//!
//! A place is text of the digits `0` to `9` and `a` to `f`, compared letter by
//! letter, so there is always another between two that differ.

use crate::{Kind, Thing};

pub const FIELD: &str = "order";
const DIGITS: &[u8] = b"0123456789abcdef";

/// Where a thing stands: compared, smaller comes first.
pub fn place(t: &Thing, field: Option<u64>) -> String {
    match field.map(|f| t.text(f)) {
        Some(p) if is_place(p) => p.to_owned(),
        _ => format!("{:012x}", t.time.clamp(0, 0xffff_ffff_ffff)),
    }
}

fn is_place(p: &str) -> bool {
    !p.is_empty() && p.len() <= 200 && p.bytes().all(|b| DIGITS.contains(&b))
}

/// Puts things in their order: by place, then by their ids, so that every
/// device has the same one.
pub fn sort(kind: &Kind, things: &mut Vec<&Thing>) {
    let field = kind.order().map(|f| f.key);
    things.sort_by_cached_key(|t| (place(t, field), t.id.clone()));
}

/// Puts things in the order they were made, which is how groups stand. They
/// are of one slice that is in this order already: what was written at once,
/// as a copy or an import is, has one time, and there the slice alone knows.
pub fn as_made(things: &mut [&Thing]) {
    things.sort_by_key(|t| (t.time, std::ptr::from_ref::<Thing>(t)));
}

/// A place after `a` and before `b`; with no `b`, only after `a`. `None` when
/// there is none, which is only where `b` is not after `a`.
fn between(a: &str, b: Option<&str>) -> Option<String> {
    let digit = |s: &str, i: usize| {
        s.as_bytes()
            .get(i)
            .map(|d| DIGITS.iter().position(|x| x == d).unwrap_or(0))
    };
    let mut out = String::new();
    let mut under = b;
    for i in 0..400 {
        let low = digit(a, i).unwrap_or(0);
        let high = match under {
            Some(b) => digit(b, i)?,
            None => 16,
        };
        if high < low {
            return None;
        }
        let mid = (low + high) / 2;
        // past the end of `a`, a digit of its own must be more than nothing
        if mid > low && mid < high {
            out.push(DIGITS[mid] as char);
            return Some(out);
        }
        out.push(DIGITS[low] as char);
        if low < high {
            under = None;
        }
    }
    None
}

/// What to write so that `moved` stands before `next` (or last) in `list`,
/// which is in order and has `moved` in it: the things with their new places.
/// Mostly that is `moved` alone. Things made in the same instant share a
/// place, and those between are given places of their own too.
pub fn put(list: &[&Thing], moved: &str, next: Option<&str>, field: u64) -> Vec<(String, String)> {
    let rest: Vec<&&Thing> = list.iter().filter(|t| t.id != moved).collect();
    let at = next
        .and_then(|n| rest.iter().position(|t| t.id == n))
        .unwrap_or(rest.len());
    let mut low = match at {
        0 => "0".to_owned(),
        n => place(rest[n - 1], Some(field)),
    };
    let mut out = Vec::new();
    // from the moved one on, each must come after the one before it
    for (i, id) in std::iter::once(moved)
        .chain(rest[at..].iter().map(|t| t.id.as_str()))
        .enumerate()
    {
        let here = (i > 0).then(|| place(rest[at + i - 1], Some(field)));
        if here.as_ref().is_some_and(|p| *p > low) {
            break;
        }
        let high = rest[at..]
            .iter()
            .map(|t| place(t, Some(field)))
            .find(|p| *p > low);
        let Some(new) = between(&low, high.as_deref()) else {
            break;
        };
        out.push((id.to_owned(), new.clone()));
        low = new;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_is_always_a_place_between_two() {
        let (mut a, b) = ("018f00".to_owned(), "018f01".to_owned());
        for _ in 0..60 {
            let m = between(&a, Some(&b)).unwrap();
            assert!(a < m && m < b, "{a} {m} {b}");
            a = m;
        }
        let (a, mut b) = ("018f00".to_owned(), "018f01".to_owned());
        for _ in 0..60 {
            let m = between(&a, Some(&b)).unwrap();
            assert!(a < m && m < b, "{a} {m} {b}");
            b = m;
        }
        assert!(between("ffff", None).unwrap().as_str() > "ffff");
        assert_eq!(between("5", Some("5")), None);
        assert_eq!(between("50", Some("5")), None);
    }
}
