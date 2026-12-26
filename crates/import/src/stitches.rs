//! Counting the stitches of a row from its words. A pattern gives a section
//! its width, so its rows can be checked against it, and that finds what an
//! eye does not: a 4 read as a 5, a yarn over left out.
//!
//! It answers only where it understands every word. There are more ways to
//! write a row than this knows, and what it does not know it says nothing of.

/// What some of a row takes from the needle and leaves on it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
struct Some_ {
    uses: i64,
    makes: i64,
}

impl Some_ {
    fn times(self, n: i64) -> Some_ {
        Some_ {
            uses: self.uses.saturating_mul(n),
            makes: self.makes.saturating_mul(n),
        }
    }

    fn and(self, o: Some_) -> Some_ {
        Some_ {
            uses: self.uses.saturating_add(o.uses),
            makes: self.makes.saturating_add(o.makes),
        }
    }
}

/// How many stitches a row uses and makes when worked over `width`. None
/// where a word of it is not understood.
pub(crate) fn worked(words: &str, width: i64) -> Option<(i64, i64)> {
    let low = words.to_lowercase().replace(['–', '—'], "-");
    let low = low.trim().trim_end_matches('.').trim();
    if matches!(
        low,
        "k" | "p"
            | "knit"
            | "purl"
            | "knit across"
            | "purl across"
            | "knit all sts"
            | "purl all sts"
    ) {
        return Some((width, width));
    }
    // crochet: a stitch in each
    if let Some((_, w)) = low.split_once(" in each ") {
        let each = [
            "st",
            "st around",
            "st across",
            "stitch",
            "stitch around",
            "stitch across",
        ];
        if each.contains(&w)
            && one(low.split_once(" in each ")?.0, None)? == (Some_ { uses: 1, makes: 1 })
        {
            return Some((width, width));
        }
    }
    let (before, after) = match low.split_once('*') {
        // K1, *p1, k1; rep from * to end
        Some((before, rest)) => {
            let (again, tail) = rest.split_once("rep")?;
            let again = again.trim().trim_end_matches([';', ',', '.']);
            let tail = tail.trim_start_matches("eat").trim();
            let tail = tail.strip_prefix("from *")?.trim();
            let again = plain(again, None)?;
            let before = plain(before, None)?;
            // rep from * once more
            let more = match tail {
                "once more" | "once" => Some(1),
                "twice more" => Some(2),
                _ => number(tail)
                    .filter(|n| n.1.trim() == "more times")
                    .map(|n| n.0),
            };
            if let Some(more) = more {
                let all = before.and(again.times(more + 1));
                return Some((all.uses, all.makes));
            }
            let (left, tail) = match tail.strip_prefix("to last ") {
                Some(t) => {
                    let (n, t) = number(t)?;
                    let t = t.trim_start().strip_prefix("st")?;
                    (n, t.trim_start_matches(['s', '.', ' ', ',', ';']))
                }
                None => (
                    0,
                    tail.strip_prefix("to end")?.trim_start_matches(" of row"),
                ),
            };
            let room = width - before.uses - left;
            if again.uses <= 0 || room <= 0 || room % again.uses != 0 {
                return Some((before.uses + left + again.uses, -1));
            }
            let end = plain(tail, Some(left))?;
            if end.uses != left {
                return Some((width - left + end.uses, -1));
            }
            (before.and(again.times(room / again.uses)), end)
        }
        None => (Some_::default(), plain(low, Some(width))?),
    };
    let all = before.and(after);
    Some((all.uses, all.makes))
}

fn number(s: &str) -> Option<(i64, &str)> {
    let s = s.trim_start();
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    Some((s[..end].parse().ok().filter(|n| *n < 10_000)?, &s[end..]))
}

/// Steps with commas between them, and those in brackets so many times.
/// `width` is what there is, for a "k to end".
fn plain(s: &str, width: Option<i64>) -> Option<Some_> {
    let mut all = Some_::default();
    let mut rest = s.trim_start_matches([' ', ',', ';', '.']);
    while !rest.is_empty() {
        let open = rest.chars().next()?;
        let step;
        if let Some(close) = [('[', ']'), ('(', ')')]
            .iter()
            .find(|b| b.0 == open)
            .map(|b| b.1)
        {
            let mut deep = 0;
            let end = rest.char_indices().find(|(_, c)| {
                deep += i32::from(*c == open) - i32::from(*c == close);
                deep == 0
            })?;
            let inner = plain(&rest[1..end.0], None)?;
            let end = rest[end.0 + 1..].trim_start();
            let (n, after) = times(end)?;
            all = all.and(inner.times(n));
            rest = after;
        } else {
            let end = rest.find([',', ';', '[', '(', '.']).unwrap_or(rest.len());
            // "pass 2nd st over, and off needle" is one step, and so has no comma here
            (step, rest) = rest.split_at(end);
            let step = step.trim();
            // dec x 6
            let (step, n) = match step.rsplit_once(" x ") {
                Some((s, n)) => (s, n.trim().parse().ok().filter(|n| *n < 10_000)?),
                None => (step, 1),
            };
            all = all.and(one(step, width.map(|w| w - all.uses))?.times(n));
        }
        rest = rest.trim_start_matches([' ', ',', ';', '.']);
        rest = rest.strip_prefix("and ").unwrap_or(rest);
    }
    Some(all)
}

/// `5 times`, `twice`, `x 5`, after a bracket.
fn times(s: &str) -> Option<(i64, &str)> {
    for (w, n) in [
        ("once", 1),
        ("twice", 2),
        ("three times", 3),
        ("four times", 4),
    ] {
        if let Some(rest) = s.strip_prefix(w) {
            return Some((n, rest));
        }
    }
    if let Some(s) = s.strip_prefix(['x', '×']) {
        return number(s);
    }
    let (n, rest) = number(s)?;
    Some((n, rest.trim_start().strip_prefix("times")?))
}

/// One step: `k2`, `yo`, `k2tog`, `sl 1 kwise`.
fn one(s: &str, left: Option<i64>) -> Option<Some_> {
    let get = |uses, makes| Some(Some_ { uses, makes });
    match s {
        "yo" | "yf" | "yfwd" | "yrn" | "m1" | "m1l" | "m1r" | "m1p" => return get(0, 1),
        "k2tog" | "p2tog" | "ssk" | "ssp" | "skp" | "skpo" | "k2tog tbl" | "p2tog tbl" => {
            return get(2, 1)
        }
        "k3tog" | "p3tog" | "sk2p" | "sk2po" | "s2kp" | "cdd" | "sssk" | "k3tog tbl" => {
            return get(3, 1)
        }
        "dec" | "sc2tog" | "dc2tog" | "hdc2tog" => return get(2, 1),
        "kfb" | "pfb" | "inc" => return get(1, 2),
        "psso" | "p2sso" => return get(0, if s == "psso" { -1 } else { -2 }),
        "k to end" | "p to end" | "knit to end" | "purl to end" => return get(left?, left?),
        _ => {}
    }
    // k to last 4 sts: what is left but for those
    let to = ["k to last ", "p to last ", "knit to last ", "purl to last "];
    if let Some(rest) = to.iter().find_map(|w| s.strip_prefix(w)) {
        let (n, rest) = number(rest)?;
        ["st", "sts"].contains(&rest.trim()).then_some(())?;
        let all = left? - n;
        return (all >= 0).then_some(Some_ {
            uses: all,
            makes: all,
        });
    }
    // a slipped stitch goes over others and off the needle: one fewer
    if s.starts_with("pass")
        && s.contains("over")
        && ["slipped st", "sl st", "slip st", "slipped stitch"]
            .iter()
            .any(|w| s.contains(w))
    {
        return get(0, -1);
    }
    let rest = [
        "knit", "purl", "slip", "hdc", "sc", "dc", "tr", "sl", "k", "p",
    ]
    .iter()
    .find_map(|w| s.strip_prefix(w))?;
    if rest.is_empty() {
        return get(1, 1);
    }
    let (n, rest) = number(rest)?;
    let rest = rest.trim();
    let how = [
        "",
        "kwise",
        "pwise",
        "wyif",
        "wyib",
        "tbl",
        "st",
        "sts",
        "pwise wyif",
        "pwise wyib",
        "kwise wyib",
        "knitwise",
        "purlwise",
    ];
    how.contains(&rest).then_some(())?;
    get(n, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_come_to_their_width() {
        for (words, width) in [
            ("K4, yo, ssk, k2.", 8),
            ("[K2, yo, k2tog] 4 times, k1.", 17),
            ("K1, *p1, k1; rep from * to end.", 11),
            ("K3, *yo, k2tog; rep from * to last 4 sts, k4.", 35),
            ("K2, ssk, yo, [k1, yo, sk2p, yo] 3 times, k2tog, yo, k1", 19),
            ("P2, [sl 1, k1, pass slipped st over, yo] twice, p2", 8),
            ("P3, k1, [p2, k1] twice, p3", 13),
            ("Purl.", 40),
            ("K2, k to end", 9),
            ("K2, k to last 2 sts, p2", 9),
            ("Sl 1 wyif, k3, (yo, k2tog) x 3, k1", 11),
            ("sc in each st around", 42),
        ] {
            assert_eq!(worked(words, width), Some((width, width)), "{words}");
        }
    }

    #[test]
    fn one_that_does_not_is_seen_and_one_that_is_not_understood_is_let_be() {
        assert_eq!(worked("[K2, yo, k2tog] 5 times, k1.", 17), Some((21, 21)));
        assert_eq!(worked("K4, ssk, k2.", 8), Some((8, 7)));
        let both = "K2, k2tog, k to last 4 sts, ssk, k2.";
        assert_eq!(worked(both, 82), Some((82, 80)));
        assert_eq!(worked(both, 6), None);
        assert_eq!(worked("(sc 2, inc) x 6", 18), Some((18, 24)));
        assert_eq!(worked("dec x 6", 12), Some((12, 6)));
        assert_eq!(worked("6 sc in MR", 12), None);
        assert_eq!(worked("sl st in each st", 12), None);
        assert_ne!(worked("K2, *p1, k1; rep from * to end.", 11).unwrap().0, 11);
        for strange in [
            "C4F, k2",
            "Work row 3 of the chart",
            "k1, *p1",
            "[k2",
            "K2, bobble",
            "",
            "k99999999999999999999",
            "((((",
            "[k1] 9999 times, wild",
        ] {
            let got = worked(strange, 6);
            assert!(got.is_none() || strange.is_empty(), "{strange}: {got:?}");
        }
    }
}
