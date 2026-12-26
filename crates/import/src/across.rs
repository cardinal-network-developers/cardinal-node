//! Several stitch patterns worked side by side across each row, each with rows
//! of its own: an edging of two rows, a fern of eight, a panel of twelve. A page
//! gives each once and says in what order they stand, and leaves it to whoever
//! knits to know that row 13 of one is row 1 of the next. That is worked out
//! here. So is what a page only points at: "Row 2 and all WS rows", "Rep Row
//! 3", and "5 (7) times" for a section that stands in two widths.

use crate::form::Form;
use crate::lay::text;
use crate::read::Node;
use crate::stitches::worked;

/// The longest a round of rows is, until all begin again together.
const MOST_ROWS: u64 = 5_000;

/// A stitch pattern, as it was given.
#[derive(Clone, Debug, Default)]
pub(crate) struct Def {
    pub name: String,
    pub length: Option<u32>,
    pub rows: Vec<Node>,
}

/// And worked out: what to do in each of its rows.
#[derive(Clone, Debug, Default)]
pub(crate) struct Cloth {
    pub name: String,
    pub rows: Vec<Option<Row>>,
    /// Whether it says that Row 1 is a right side row, or a wrong side one.
    pub right: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Row {
    pub words: String,
    pub note: Option<String>,
    pub page: Option<u32>,
}

/// One section of a row.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Use {
    pub cloth: usize,
    pub name: String,
    pub width: Option<i64>,
    /// Which of the numbers, where a row has them for several widths.
    pub which: Option<usize>,
    /// The row it begins with, from 1.
    pub from: u32,
}

/// Some rows with sections side by side.
#[derive(Clone, Debug, Default)]
pub(crate) struct Across {
    /// The lines they were given in, until all stitch patterns are known.
    pub said: Vec<String>,
    pub uses: Vec<Use>,
    pub round: bool,
    pub rows: Option<u32>,
    pub until: Option<String>,
    pub cycle: u32,
    pub page: Option<u32>,
    pub shared: Vec<(u64, String, usize)>,
}

fn numbers(s: &str) -> Vec<u32> {
    let all = s.split(|c: char| !c.is_ascii_digit());
    all.filter_map(|n| n.parse().ok()).collect()
}

/// The rows a name stands for, in a stitch pattern of `long` rows; and whether
/// it is for those that nothing else is said of.
fn named(name: &str, long: u32) -> (Vec<u32>, bool) {
    // Row 1 (RS)
    let name = match name.split_once('(') {
        Some((n, rest)) => format!("{n} {}", rest.split_once(')').map_or("", |r| r.1)),
        None => name.to_owned(),
    };
    let low = name.to_lowercase().replace(['–', '—'], "-");
    let all = numbers(&low);
    let has = |w: &str| low.split(|c: char| !c.is_alphabetic()).any(|x| x == w);
    let range = low.contains('-') || has("to") || has("through") || has("thru");
    if has("all") || has("every") || has("remaining") || has("even") || has("odd") {
        let from = match all.first() {
            Some(n) => *n,
            None if has("odd") => 1,
            None => 2,
        };
        let to = all.get(1).copied().filter(|_| range).unwrap_or(long);
        return ((from..=to.min(long)).step_by(2).collect(), true);
    }
    match all[..] {
        [from, to] if range && from < to => ((from..=to.min(long)).collect(), false),
        _ => (all, false),
    }
}

/// `Rep Row 3`: the row it stands for.
fn same_as(words: &str) -> Option<u32> {
    let low = words.to_lowercase();
    let low = low.trim().trim_end_matches('.');
    let mut some = false;
    let mut row = None;
    for w in low.split_whitespace() {
        match w {
            "rep" | "repeat" | "as" | "same" | "like" => some = true,
            "work" | "for" | "of" | "the" => {}
            "row" | "rnd" | "round" if some && row.is_none() => row = Some(0),
            n if row == Some(0) => row = Some(n.parse().ok().filter(|n| *n > 0)?),
            _ => return None,
        }
    }
    row.filter(|n| *n > 0)
}

/// Its longest number, or what it says of its length.
fn long(d: &Def, names: &[&str]) -> u32 {
    let most = names
        .iter()
        .flat_map(|n| numbers(n.split('(').next().unwrap_or(n)));
    let most = most.max().unwrap_or(d.rows.len() as u32);
    // "Row 2 and all WS rows", and the last there is is Row 19
    let evens = names.iter().any(|n| named(n, 4).1);
    let most = most + u32::from(evens && most % 2 == 1);
    d.length.unwrap_or(most).min(1_000)
}

/// `Work 8 rows in Rib.`, `Work in Rib`: how many, and in what.
pub(crate) fn works(words: &str) -> Option<(Option<u32>, &str)> {
    let s = words.trim().trim_end_matches('.');
    let rest = s
        .get(..5)
        .filter(|w| w.eq_ignore_ascii_case("work "))
        .map(|_| &s[5..])?;
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (n, rest) = rest.split_at(digits);
    let rest = rest.trim_start();
    let after = |all: &[&str]| all.iter().find_map(|w| rest.strip_prefix(w));
    Some(match n.is_empty() {
        true => (None, after(&["in ", "even in "])?),
        false => (
            Some(n.parse().ok()?),
            after(&["rows in ", "row in ", "rnds in ", "rounds in ", "rows of "])?,
        ),
    })
}

/// `(RS) K1, p1`: which side it is, and the words without it.
fn faces(words: &str) -> Option<(&str, &str)> {
    let at = ["(RS)", "(WS)"]
        .iter()
        .find(|f| words.starts_with(**f))?
        .len();
    let rest = words[at..].trim_start_matches([':', ' ']);
    (!rest.is_empty()).then_some((&words[..at], rest))
}

/// Works a stitch pattern out, and says what in it is not there.
pub(crate) fn cloth(form: &Form, d: &Def, odd: &mut Vec<String>) -> Cloth {
    let of = |n: &Node, name: &str| {
        let k = form.doc.kind(n.kind)?;
        text(k, n, name).map(str::to_owned)
    };
    let title = |n: &Node| {
        let k = form.doc.kind(n.kind)?;
        text(k, n, &k.title()?.name).map(str::to_owned)
    };
    let names: Vec<String> = d
        .rows
        .iter()
        .map(|n| of(n, "name").unwrap_or_default())
        .collect();
    let long = long(d, &names.iter().map(String::as_str).collect::<Vec<_>>());
    let mut rows: Vec<Option<Row>> = vec![None; long as usize];
    for rest in [false, true] {
        for (i, n) in d.rows.iter().enumerate() {
            // one without a number is the one that comes there
            let (which, all) = match numbers(&names[i]).is_empty() && !names[i].contains("all") {
                true => (vec![i as u32 + 1], false),
                false => named(&names[i], long),
            };
            let Some(words) = title(n).filter(|_| all == rest) else {
                continue;
            };
            // "Row 1 (RS): K1" taken apart in the wrong place
            let words = faces(&words).map_or(words.clone(), |(_, w)| w.to_owned());
            for at in which {
                let Some(row) = rows.get_mut((at as usize).wrapping_sub(1)) else {
                    odd.push(format!(
                        "{} has a Row {at}, and is said to have {long}.",
                        d.name
                    ));
                    continue;
                };
                if row.is_none() {
                    *row = Some(Row {
                        words: words.clone(),
                        note: of(n, "note"),
                        page: n.page,
                    });
                }
            }
        }
    }
    for i in 0..rows.len() {
        let mut at = i;
        let mut to = rows[i].as_ref().and_then(|r| same_as(&r.words));
        for _ in 0..rows.len() {
            let Some(n) = to else { break };
            at = n as usize - 1;
            to = rows
                .get(at)
                .and_then(Option::as_ref)
                .and_then(|r| same_as(&r.words));
        }
        if at != i {
            match rows.get(at).cloned().flatten().filter(|_| to.is_none()) {
                Some(r) => rows[i].as_mut().expect("it is one").words = r.words,
                None => odd.push(format!(
                    "Row {} of {} is as a row that is not there.",
                    i + 1,
                    d.name
                )),
            }
        }
    }
    let gone: Vec<String> = (rows.iter().enumerate())
        .filter(|(_, r)| r.is_none())
        .map(|(i, _)| (i + 1).to_string())
        .collect();
    if !gone.is_empty() {
        let s = if gone.len() == 1 { "" } else { "s" };
        odd.push(format!(
            "{} has no words for its row{s} {}.",
            d.name,
            gone.join(", ")
        ));
    }
    // Row 1 (RS), or side: right side
    let right = d.rows.iter().zip(&names).find_map(|(n, name)| {
        let first = numbers(name).first().copied()?;
        let words = title(n).unwrap_or_default();
        let face = faces(&words).map_or("", |(face, _)| face);
        let low = format!("{name} {face} {}", of(n, "side").unwrap_or_default()).to_lowercase();
        let has = |w: &[&str]| w.iter().any(|w| low.contains(w));
        let right = match (
            has(&["right side", "(rs"]),
            has(&["wrong side", "(ws", "ws rows"]),
        ) {
            (true, false) => true,
            (false, true) => false,
            _ => return None,
        };
        Some(right == (first % 2 == 1))
    });
    Cloth {
        name: d.name.clone(),
        rows,
        right,
    }
}

/// `5 (7) times` for the first width, 0, or the second, 1. None where there is
/// no number to choose.
pub(crate) fn choose(words: &str, which: usize) -> Option<String> {
    let mut out = String::new();
    let (mut rest, mut some) = (words, false);
    while let Some(open) = rest.find('(') {
        let before = &rest[..open];
        let number = before.trim_end();
        let from = number.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let close = rest[open..].find(')').map(|c| open + c);
        let more: Option<Vec<&str>> =
            close.map(|c| rest[open + 1..c].split([',', ';']).map(str::trim).collect());
        let more = more.filter(|m| {
            m.iter()
                .all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        });
        match (more, close) {
            (Some(more), Some(close)) if from < number.len() && which <= more.len() => {
                some = true;
                out += &number[..from];
                out += if which == 0 {
                    &number[from..]
                } else {
                    more[which - 1]
                };
                rest = &rest[close + 1..];
            }
            _ => {
                out += &rest[..=open];
                rest = &rest[open + 1..];
            }
        }
    }
    some.then(|| out + rest)
}

impl Cloth {
    pub fn long(&self) -> u32 {
        self.rows.len() as u32
    }

    /// A row of it, by its number from 0, in this section.
    pub fn row(&self, u: &Use, n: u64) -> Option<Row> {
        let n = (n + u64::from(u.from) - 1) % u64::from(self.long().max(1));
        let mut r = self.rows.get(n as usize)?.clone()?;
        if let Some(words) = u.which.and_then(|w| choose(&r.words, w)) {
            r.words = words;
        }
        Some(r)
    }
}

/// Reads `use: Lace, 33 stitches, second number, called Middle`.
fn one_use(s: &str, cloths: &[Cloth], passed: &mut Vec<String>) -> Result<Use, String> {
    let low = s.to_lowercase();
    let is = |c: &&(usize, &Cloth)| {
        let name = c.1.name.to_lowercase();
        low.strip_prefix(&name)
            .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
    };
    let all: Vec<(usize, &Cloth)> = cloths.iter().enumerate().collect();
    let Some((cloth, c)) = all.iter().filter(is).max_by_key(|c| c.1.name.len()) else {
        return Err(format!(
            "“use: {s}” names a stitch pattern there is none of. Each needs a [stitch pattern: …] \
             of the same name."
        ));
    };
    let mut u = Use {
        cloth: *cloth,
        name: c.name.clone(),
        from: 1,
        ..Use::default()
    };
    // a letter may be longer in small than it was, so the rest is had by count
    let rest: String = s.chars().skip(c.name.chars().count()).collect();
    let rest = rest.replace(['(', ')'], ",");
    for part in rest.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let low = part.to_lowercase();
        let nth = ["first", "second", "third", "fourth", "fifth", "sixth"];
        let named = ["called ", "name ", "named "]
            .iter()
            .find(|w| low.starts_with(**w));
        if let Some(w) = named {
            u.name = part.chars().skip(w.len()).collect();
        } else if let (true, Some(n)) = (
            low.contains("number"),
            nth.iter().position(|w| low.contains(w)),
        ) {
            u.which = Some(n);
        } else if let (true, [n]) = (
            low.contains("row") || low.contains("rnd"),
            &numbers(&low)[..],
        ) {
            u.from = (*n).max(1);
        } else if let [n] = numbers(&low)[..] {
            u.width = Some(n.into());
        } else {
            passed.push(format!("“{part}”, of “use: {s}”."));
        }
    }
    Ok(u)
}

impl Across {
    /// Makes of its lines what they say.
    pub fn settle(&mut self, cloths: &[Cloth], passed: &mut Vec<String>) -> Result<(), String> {
        let mut ending = None;
        for l in std::mem::take(&mut self.said) {
            let bare = l.trim_start_matches(['-', '•', '*', ' ']);
            let (name, v) = bare.split_once(':').unwrap_or((bare, ""));
            let v = v.trim();
            match name.trim().to_lowercase().as_str() {
                _ if v.is_empty() => passed.push(format!("“{l}”.")),
                "use" => self.uses.push(one_use(v, cloths, passed)?),
                "worked" => self.round = v.to_lowercase().contains("round"),
                "rows" | "rounds" => self.rows = numbers(v).first().copied(),
                "until" => self.until = Some(v.trim_end_matches('.').to_owned()),
                "ending" => ending = Some(v.to_owned()),
                _ => passed.push(format!("“{l}”: an [across] has no such line.")),
            }
        }
        if self.uses.is_empty() {
            return Err("An [across] has no “use:” line, and so no stitch pattern.".into());
        }
        if self.uses.len() > 60 {
            return Err("An [across] has more than 60 sections.".into());
        }
        let long = |u: &Use| u64::from(cloths[u.cloth].long().max(1));
        let mut all = 1u64;
        for u in &self.uses {
            all = all / gcd(all, long(u)) * long(u);
            if all > MOST_ROWS {
                return Err(format!(
                    "The stitch patterns of an [across] begin again together only after more than \
                     {MOST_ROWS} rows."
                ));
            }
        }
        self.cycle = all as u32;
        match (self.rows, &mut self.until) {
            (Some(0), _) | (None, None) => {
                return Err(
                    "An [across] says neither how many rows it has nor what it goes on \
                            until: it needs “rows:” or “until:”."
                        .into(),
                )
            }
            (Some(n), _) if u64::from(n) > MOST_ROWS => {
                return Err(format!("An [across] has more than {MOST_ROWS} rows."))
            }
            (Some(_), until) => *until = None,
            (None, Some(until)) => {
                if let Some(e) = &ending {
                    *until = format!("{until}, ending with {}", e.trim_end_matches('.'));
                }
            }
        }
        if let (None, Some(e)) = (self.rows, ending) {
            let low = e.to_lowercase();
            let mut of = self.uses.iter().filter(|u| {
                low.contains(&u.name.to_lowercase())
                    || low.contains(&cloths[u.cloth].name.to_lowercase())
            });
            if let (Some(u), Some(n)) = (of.next(), numbers(&e).first()) {
                let at = |r: &u32| {
                    (u64::from(*r) + u64::from(u.from) - 1) % long(u) + 1 == u64::from(*n)
                };
                let stops: Vec<String> = (0..self.cycle)
                    .filter(at)
                    .map(|r| (r + 1).to_string())
                    .collect();
                // which rows of these that are: nobody should have to count
                if let (1..=4, Some(until)) = (stops.len(), &mut self.until) {
                    *until += &format!(" (here Row {})", stops.join(" or "));
                }
            }
        }
        self.numbers(cloths);
        Ok(())
    }

    /// Which of several numbers a section takes, where nothing says so: the
    /// ones its rows come to its width with, if only one does.
    fn numbers(&mut self, cloths: &[Cloth]) {
        for u in &mut self.uses {
            let (None, Some(width)) = (u.which, u.width) else {
                continue;
            };
            let c = &cloths[u.cloth];
            let rows: Vec<&Row> = c.rows.iter().flatten().collect();
            let fits = |w: &usize| {
                let mut some = false;
                let all = rows.iter().all(|r| match choose(&r.words, *w) {
                    Some(words) => {
                        some = true;
                        worked(&words, width) == Some((width, width))
                    }
                    None => true,
                });
                some && all
            };
            let mut good = (0..6).filter(fits);
            if let (Some(w), None) = (good.next(), good.next()) {
                u.which = Some(w);
            }
        }
    }

    /// How many rows are laid out, and how many things they come to.
    pub fn many(&self) -> u64 {
        let rows = u64::from(self.rows.unwrap_or(self.cycle));
        let each = match self.uses.len() {
            1 => 1,
            n => n as u64 + 1,
        };
        rows.saturating_mul(each)
    }

    /// How many bytes of text its rows come to, at the most.
    pub fn size(&self, cloths: &[Cloth]) -> u64 {
        let most = |u: &Use| {
            let rows = cloths[u.cloth].rows.iter().flatten();
            let long = rows.map(|r| r.words.len() + r.note.as_ref().map_or(0, String::len));
            (long.max().unwrap_or(0) + 2 * u.name.len() + 60) as u64
        };
        let row: u64 = self.uses.iter().map(most).sum();
        row.saturating_mul(self.rows.unwrap_or(self.cycle).into())
    }

    /// How wide it is, where every section says so.
    pub fn width(&self) -> Option<i64> {
        self.uses.iter().map(|u| u.width).sum()
    }

    /// What does not add up in it: its width, against the stitches there are,
    /// and each row of each section, where its words can be counted.
    pub fn odd(&self, cloths: &[Cloth], on: Option<i64>, out: &mut Vec<String>) {
        if let (Some(all), Some(on)) = (self.width(), on) {
            if all != on {
                out.push(format!(
                    "The sections beside each other are {all} stitches together, and there are {on} \
                     on the needle."
                ));
            }
        }
        let mut told: Vec<(&str, i64)> = Vec::new();
        for u in &self.uses {
            let c = &cloths[u.cloth];
            let Some(width) = u.width.filter(|w| !told.contains(&(c.name.as_str(), *w))) else {
                continue;
            };
            told.push((&c.name, width));
            for (i, r) in c.rows.iter().enumerate() {
                let Some(r) = r else { continue };
                let words = u.which.and_then(|w| choose(&r.words, w));
                let words = words.unwrap_or_else(|| r.words.clone());
                if u.which.is_none() && choose(&words, 0).is_some() {
                    out.push(format!(
                        "Row {} of {} has numbers for several widths, and nothing says which are \
                         for {width} stitches.",
                        i + 1,
                        c.name
                    ));
                    break;
                }
                match worked(&words, width) {
                    Some((uses, _)) if uses != width => out.push(format!(
                        "Row {} of {} is over {uses} stitches by its words, and its section has \
                         {width}.",
                        i + 1,
                        c.name
                    )),
                    Some((_, makes)) if makes != width => out.push(match makes {
                        -1 => format!(
                            "Row {} of {} does not come out even over {width} stitches.",
                            i + 1,
                            c.name
                        ),
                        _ => format!(
                            "Row {} of {} leaves {makes} stitches of {width}, by its words.",
                            i + 1,
                            c.name
                        ),
                    }),
                    _ => {}
                }
            }
        }
    }
}

fn gcd(a: u64, b: u64) -> u64 {
    match b {
        0 => a,
        _ => gcd(b, a % b),
    }
}

/// About how many rows there are to a length, from the gauge a page prints:
/// "22 sts and 30 rows = 4 inches" and "until it measures 48 inches".
pub(crate) fn rows_to(gauge: &str, until: &str) -> Option<f64> {
    let gauge = gauge.to_lowercase();
    let words = ["rows", "rnds", "rounds", "row", "rnd", "round"];
    let at = words.iter().filter_map(|w| gauge.find(w)).min()?;
    let rows: f64 = numbers(&gauge[..at]).last().copied()?.into();
    let (per, to) = (length(&gauge[at..])?, length(until)?);
    let all = rows * to / per;
    (rows > 0.0 && per > 0.0 && all > 0.0 && all < 100_000.0).then_some(all)
}

/// The first length in some words, in centimetres.
fn length(s: &str) -> Option<f64> {
    let low = s.to_lowercase().replace(',', ".");
    let mut rest = low.as_str();
    while let Some(at) = rest.find(|c: char| c.is_ascii_digit()) {
        let from = &rest[at..];
        let end = from
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(from.len());
        let (n, after) = from.split_at(end);
        let part = after.chars().next().and_then(|c| match c {
            '½' => Some(0.5),
            '¼' => Some(0.25),
            '¾' => Some(0.75),
            _ => None,
        });
        let unit = after.trim_start_matches(['½', '¼', '¾']).trim_start();
        let by = match unit {
            u if u.starts_with("cm") || u.starts_with("centim") => Some(1.0),
            u if u.starts_with(['"', '”', '″']) || u.starts_with("in") => Some(2.54),
            u if u.starts_with("mm") => None,
            _ => None,
        };
        if let (Ok(n), Some(by)) = (n.trim_end_matches('.').parse::<f64>(), by) {
            return Some((n + part.unwrap_or(0.0)) * by);
        }
        rest = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_of_several_rows() {
        let n = |s: &str| named(s, 10).0;
        assert_eq!(n("Row 3"), [3]);
        assert_eq!(n("Row 1 (RS)"), [1]);
        assert_eq!(n("Rows 2 and 4"), [2, 4]);
        assert_eq!(n("Rows 1–3"), [1, 2, 3]);
        assert_eq!(n("Row 2 and all WS rows"), [2, 4, 6, 8, 10]);
        assert_eq!(n("Row 2 and all even rows to Row 6"), [2, 4, 6]);
        assert_eq!(n("All even rows"), [2, 4, 6, 8, 10]);
        assert_eq!(n("Rows 1 to 4000000000").len(), 10);
        assert!(named("Row 2 and every alt row", 10).1 && !named("Row 2", 10).1);
    }

    #[test]
    fn a_row_that_points_at_another() {
        for s in [
            "Rep Row 3.",
            "Repeat row 3",
            "As Row 3.",
            "Work as for Row 3",
            "same as rnd 3",
        ] {
            assert_eq!(same_as(s), Some(3), "{s}");
        }
        for s in [
            "K7",
            "Rep Rows 1 to 7",
            "Row 3",
            "Rep Row 1 but k2 first",
            "Rep row x",
            "as row 0",
        ] {
            assert_eq!(same_as(s), None, "{s}");
        }
    }

    #[test]
    fn words_that_point_at_a_stitch_pattern() {
        assert_eq!(
            works("Work 8 rows in Ribbed Edge."),
            Some((Some(8), "Ribbed Edge"))
        );
        assert_eq!(works("work in Rib"), Some((None, "Rib")));
        for s in [
            "Work",
            "Work é",
            "Work 8 rows",
            "Work k1, p1",
            "Knit 8 rows in Rib",
            "Work 99999999999 rows in Rib",
        ] {
            assert_eq!(works(s), None, "{s}");
        }
    }

    #[test]
    fn one_of_several_numbers() {
        assert_eq!(
            choose("[K2, yo] 3 (5) times, k1.", 0).unwrap(),
            "[K2, yo] 3 times, k1."
        );
        assert_eq!(
            choose("[K2, yo] 3 (5) times, k1 (2).", 1).unwrap(),
            "[K2, yo] 5 times, k2."
        );
        assert_eq!(choose("K4 (6, 8), p 1 (2, 3)", 2).unwrap(), "K8, p 3");
        for s in ["(k2, yo) 3 times", "k2 (yo)", "K2 (", "k2", "k3 ()"] {
            assert_eq!(choose(s, 1), None, "{s}");
        }
    }

    #[test]
    fn how_many_rows_a_length_has() {
        let r = |g, u| rows_to(g, u).map(f64::round);
        assert_eq!(
            r(
                "20 sts and 30 rows = 4 inches/10cm in pattern",
                "it measures about 40 inches"
            ),
            Some(300.0)
        );
        assert_eq!(
            r(
                "18 stitches and 24 rows to 10 cm (4\")",
                "it measures 148 cm (58\")"
            ),
            Some(355.0)
        );
        assert_eq!(r("20 sts = 4\"", "it measures 40\""), None);
        assert_eq!(r("20 sts and 30 rows = 10 cm", "it fits"), None);
    }
}
