//! Reads a look and checks it: every word it may use is in this file, and one
//! that is not, or of the wrong type, or about a field the document does not
//! have, refuses the look, with where and why. What passes is a finite tree in
//! which every name has become a number, so nothing is looked up, and nothing
//! can go wrong, when it is drawn.
//!
//! A look is read twice, for a narrow screen and for a wide one, as `wide`
//! may replace a box's contents. Each reading walks the text once.

use crate::arrange;
use crate::colour::Rgb;
use crate::json::Json;
use crate::screen::{Align, Does, Side, Spread};
use crate::{Document, Kind, Type};
use std::fmt;

/// The longest a look may be, in bytes, as it travels: written as JSON it is
/// longer.
pub const MOST_BYTES: usize = 32 * 1024;
/// The deepest its boxes may stand in each other.
pub const MOST_DEEP: usize = 16;
/// The most boxes it may have.
pub const MOST_BOXES: usize = 500;

/// Why a look is refused.
#[derive(Clone, Debug, PartialEq)]
pub struct Refused {
    /// Where, from the outside in: `home, column 2, show`.
    pub at: String,
    pub why: String,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.at.is_empty() {
            return write!(f, "{}", self.why);
        }
        write!(f, "In {}: {}", self.at, self.why)
    }
}

impl std::error::Error for Refused {}

/// A look that has been read and may be drawn.
#[derive(Clone, Debug)]
pub struct Look {
    pub(crate) mood: Mood,
    pub(crate) add: At3,
    pub(crate) narrow: Tree,
    pub(crate) wide: Tree,
    groups: Vec<(u64, u64)>,
    /// The booleans it has for ticks, by their names: what is ticked, what
    /// says that a thing is done, and what is counted.
    ticks: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Tree {
    pub home: Bx,
    pub open: Vec<(u64, Bx)>,
    /// The fields a tap ticks, each with its kind.
    pub taps: Vec<(u64, u64)>,
}

/// A choice of the words a look may use for one thing, and their meaning here.
macro_rules! words {
    ($name:ident { $($word:literal = $is:ident),+ }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum $name { $($is),+ }
        impl OneOf for $name {
            const ALL: &'static [(&'static str, $name)] = &[$(($word, $name::$is)),+];
        }
    };
}

pub(crate) trait OneOf: Copy + 'static {
    const ALL: &'static [(&'static str, Self)];
}

impl OneOf for Does {
    const ALL: &'static [(&'static str, Does)] = &[
        ("past", Does::Past),
        ("back", Does::Back),
        ("here", Does::Here),
    ];
}

words!(Paper { "white" = White, "cream" = Cream, "mist" = Mist, "tint" = Tint, "deep" = Deep, "night" = Night, "strong" = Strong, "second" = Second });
words!(Voice { "plain" = Plain, "book" = Book, "round" = Round, "hand" = Hand, "poster" = Poster });
words!(Reading { "plain" = Plain, "book" = Book, "round" = Round });
words!(Corners { "square" = Square, "soft" = Soft, "round" = Round });
words!(Air { "snug" = Snug, "easy" = Easy, "wide" = Wide });
words!(At3 { "right" = Right, "left" = Left, "bar" = Bar });
words!(Fill { "card" = Card, "tint" = Tint, "strong" = Strong, "second" = Second, "ink" = Ink, "person" = Person, "none" = None });
words!(Most { "narrow" = Narrow, "reading" = Reading, "broad" = Broad });
words!(Shape { "wide" = Wide, "banner" = Banner, "square" = Square, "tall" = Tall, "circle" = Circle, "fill" = Fill });
words!(Role { "huge" = Huge, "display" = Display, "title" = Title, "heading" = Heading, "large" = Large, "body" = Body, "small" = Small, "tiny" = Tiny });
words!(Ink { "soft" = Soft, "colour" = Colour });
words!(Who { "face" = Face, "name" = Name, "both" = Both });
words!(Count { "bar" = Bar, "ring" = Ring, "words" = Words, "left" = Left });
words!(Then { "stay" = Stay, "last" = Last, "fold" = Fold, "away" = Away });
words!(Edge { "top" = Top, "centre" = Centre, "bottom" = Bottom });
words!(On { "wide" = Wide, "narrow" = Narrow });
words!(Unit { "minutes" = Minutes, "clock" = Clock, "both" = Both });
words!(When { "past" = Past, "today" = Today, "ahead" = Ahead });

impl OneOf for Align {
    const ALL: &'static [(&'static str, Align)] = &[
        ("start", Align::Start),
        ("centre", Align::Centre),
        ("end", Align::End),
        ("stretch", Align::Stretch),
        ("words", Align::Words),
    ];
}
impl OneOf for Spread {
    const ALL: &'static [(&'static str, Spread)] = &[
        ("start", Spread::Start),
        ("centre", Spread::Centre),
        ("end", Spread::End),
        ("apart", Spread::Apart),
    ];
}
impl OneOf for Side {
    const ALL: &'static [(&'static str, Side)] = &[
        ("below", Side::Below),
        ("above", Side::Above),
        ("around", Side::Around),
        ("left", Side::Left),
    ];
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Mood {
    pub colour: Rgb,
    pub second: Rgb,
    pub paper: Paper,
    pub titles: Voice,
    pub words: Reading,
    pub corners: Corners,
    pub air: Air,
}

#[derive(Clone, Debug)]
pub(crate) struct Bx {
    pub set: Set,
    pub is: What,
}

/// What any box may have.
#[derive(Clone, Debug, Default)]
pub(crate) struct Set {
    pub pad: Option<[u8; 4]>,
    pub gap: Option<u8>,
    pub grow: u8,
    pub width: u8,
    pub fill: Option<Fill>,
    pub corners: bool,
    pub line: Option<Side>,
    pub lift: bool,
    pub wrap: bool,
    pub tall: bool,
    pub most: Option<Most>,
    pub align: Option<Align>,
    pub spread: Option<Spread>,
    pub shape: Option<Shape>,
    pub dim: Option<u64>,
    /// Tapped anywhere, it ticks this field.
    pub tap: Option<u64>,
    /// And more than that one thing.
    pub does: Option<Does>,
    /// It is for the other width of screen.
    pub hidden: bool,
}

/// A field of the thing at hand.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Of {
    Field(u64),
    /// Who made it.
    By,
    /// What the group at hand is of.
    Group,
    /// Whether there are any of a kind here; only `when` asks it.
    Any(u64),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Say {
    pub role: Role,
    pub ink: Option<Ink>,
    pub italic: bool,
    pub strong: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum What {
    Column(Vec<Bx>),
    Row(Vec<Bx>),
    Over {
        file: u64,
        shape: Option<Shape>,
        at: Edge,
        els: Option<Box<Bx>>,
        boxes: Vec<Bx>,
    },
    Picture {
        file: u64,
        els: Option<Box<Bx>>,
    },
    Text {
        of: Of,
        say: Say,
        before: String,
        after: String,
        lines: u32,
        strike: Option<u64>,
        unit: Option<Unit>,
    },
    Pill {
        of: Of,
        before: String,
        after: String,
        unit: Option<Unit>,
    },
    Words(String, Say),
    Space(Say),
    Group(Say),
    Person {
        of: Of,
        who: Who,
        size: u8,
    },
    People,
    Tick {
        field: u64,
        size: u8,
    },
    Progress {
        field: u64,
        kind: u64,
        count: Count,
        say: Say,
    },
    /// How many there are.
    Many {
        kind: u64,
        only: Option<(Of, Is1)>,
        not: Option<(Of, Is1)>,
        before: String,
        after: String,
        say: Say,
    },
    First {
        kind: u64,
        show: Box<Bx>,
    },
    Each(Box<Each>),
    When {
        of: Of,
        show: Option<Box<Bx>>,
        els: Option<Box<Bx>>,
    },
    Fold {
        words: String,
        say: Say,
        show: Box<Bx>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct Each {
    pub kind: u64,
    pub show: Bx,
    pub columns: u32,
    pub numbers: bool,
    pub skip: usize,
    pub take: Option<usize>,
    pub sort: Option<Of>,
    /// The highest first, or without `sort` the last of them.
    pub down: bool,
    pub done: Option<u64>,
    pub then: Then,
    pub only: Option<(Of, Is1)>,
    pub not: Option<(Of, Is1)>,
    /// The fields the person may narrow it by; true where the number is minutes.
    pub filter: Vec<(Of, bool)>,
    pub group: Option<Grouped>,
}

#[derive(Clone, Debug)]
pub(crate) struct Grouped {
    pub by: Of,
    pub head: Option<Bx>,
    pub side: bool,
    pub gap: u8,
    pub card: Set,
}

/// What a field is to be, for `only` and `not`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Is1 {
    Text(String),
    Number(i64),
    Yes(bool),
    /// Of a day or a time.
    When(When),
}

/// The settings any box may have, and those of each kind of box alone.
const ANY: &[&str] = &[
    "pad", "gap", "grow", "fill", "corners", "line", "lift", "wrap", "most", "align", "spread",
    "width", "dim", "shape", "tall", "tap", "does", "wide", "on",
];
const BOXES: &[(&str, &[&str])] = &[
    ("column", &[]),
    ("row", &[]),
    ("over", &["in", "at"]),
    ("picture", &["else"]),
    (
        "text",
        &[
            "as", "before", "after", "lines", "ink", "strike", "italic", "strong", "unit",
        ],
    ),
    ("say", &["as", "ink", "italic", "strong"]),
    ("pill", &["before", "after", "unit"]),
    ("person", &["as", "size"]),
    ("people", &[]),
    ("tick", &["size"]),
    ("space", &["as", "ink", "italic", "strong"]),
    ("progress", &["of", "as", "ink", "strong", "size"]),
    (
        "count",
        &[
            "only", "not", "before", "after", "as", "ink", "italic", "strong",
        ],
    ),
    ("first", &["show"]),
    (
        "each",
        &[
            "show", "columns", "numbers", "skip", "take", "sort", "down", "done", "then", "only",
            "not", "filter", "group", "head", "side", "card", "groupGap",
        ],
    ),
    ("group", &["as", "ink", "italic", "strong"]),
    ("when", &["show", "else"]),
    ("fold", &["show", "as", "ink", "italic", "strong"]),
];

type Got<T> = Result<T, Refused>;

/// Where in the space a box stands: in the space itself, in a thing of a kind,
/// or at the head of a group of them.
#[derive(Clone, Copy)]
enum Here<'a> {
    Space,
    Thing(&'a Kind),
    Head(&'a Kind, Of),
}

struct Reader<'a> {
    doc: &'a Document,
    wide: bool,
    path: Vec<String>,
    boxes: usize,
    /// The fields lists are grouped by, each with its kind.
    groups: Vec<(u64, u64)>,
    /// Those a tap ticks, and those that say what is done.
    taps: Vec<(u64, u64)>,
    done: Vec<(u64, u64)>,
}

impl Look {
    /// Reads a look for spaces of an application, or says where it is wrong.
    pub fn read(text: &str, doc: &Document) -> Result<Look, Refused> {
        let whole = |why: String| Refused {
            at: String::new(),
            why,
        };
        let json: Json =
            serde_json::from_str(text).map_err(|e| whole(format!("The look is not JSON: {e}.")))?;
        let reader = |wide| Reader {
            doc,
            wide,
            path: Vec::new(),
            boxes: 0,
            groups: Vec::new(),
            taps: Vec::new(),
            done: Vec::new(),
        };
        let (mut narrow, mut wide) = (reader(false), reader(true));
        let (mood, add) = narrow.top(&json)?;
        let (n, w) = (narrow.tree(&json)?, wide.tree(&json)?);
        narrow.groups.append(&mut wide.groups);
        let all = [&n.taps, &w.taps, &narrow.done, &wide.done];
        let name = |(kind, key): &(u64, u64)| {
            let f = doc.kind(*kind)?.fields.iter().find(|f| f.key == *key)?;
            Some(f.name.clone())
        };
        let ticks = all.into_iter().flatten().filter_map(name).collect();
        crate::carry::encoded(&json)?;
        Ok(Look {
            mood,
            add,
            narrow: n,
            wide: w,
            groups: narrow.groups,
            ticks,
        })
    }

    /// Whether things of a kind are shown in groups by this field: then a
    /// window offers the groups there are, where a new one is written.
    pub fn groups_by(&self, kind: u64, field: u64) -> bool {
        self.groups.contains(&(kind, field))
    }

    /// Whether a boolean of this name is a tick here, and no setting.
    pub fn is_tick(&self, name: &str) -> bool {
        self.ticks.iter().any(|t| t == name)
    }

    /// Whether the person can tick this field on a screen as wide as this one.
    pub(crate) fn taps(&self, wide: bool, kind: u64, field: u64) -> bool {
        let tree = if wide { &self.wide } else { &self.narrow };
        tree.taps.contains(&(kind, field))
    }
}

impl<'a> Reader<'a> {
    fn no<T>(&self, why: impl Into<String>) -> Got<T> {
        Err(Refused {
            at: self.path.join(", "),
            why: why.into(),
        })
    }

    /// Runs `f` with `step` added to where we are.
    fn at<T>(&mut self, step: impl Into<String>, f: impl FnOnce(&mut Self) -> Got<T>) -> Got<T> {
        self.path.push(step.into());
        let got = f(self)?;
        self.path.pop();
        Ok(got)
    }

    // ---- Values ----

    fn known(&self, j: &Json, what: &str, all: &[&str]) -> Got<()> {
        let Json::Named(names) = j else {
            return self.no(format!("{what} is not {}.", j.what()));
        };
        match names.iter().find(|(k, _)| !all.contains(&k.as_str())) {
            Some((k, _)) => self.no(format!("{what} has no “{k}”. It may have {}.", list(all))),
            None => Ok(()),
        }
    }

    fn word<T: OneOf>(&self, j: &Json, name: &str) -> Got<Option<T>> {
        let Some(v) = j.get(name) else {
            return Ok(None);
        };
        let found = match v {
            Json::Text(t) => T::ALL.iter().find(|(w, _)| w == t).map(|(_, v)| *v),
            _ => None,
        };
        match found {
            Some(v) => Ok(Some(v)),
            None => {
                let all: Vec<&str> = T::ALL.iter().map(|(w, _)| *w).collect();
                self.no(format!(
                    "“{name}” is {}, and must be one of {}.",
                    v.what(),
                    list(&all)
                ))
            }
        }
    }

    fn yes(&self, j: &Json, name: &str) -> Got<bool> {
        match j.get(name) {
            None => Ok(false),
            Some(Json::Bool(b)) => Ok(*b),
            Some(v) => self.no(format!(
                "“{name}” is {}, and must be true or false.",
                v.what()
            )),
        }
    }

    fn number(&self, j: &Json, name: &str, from: i64, to: i64) -> Got<Option<i64>> {
        match j.get(name) {
            None => Ok(None),
            Some(Json::Whole(n)) if (from..=to).contains(n) => Ok(Some(*n)),
            Some(v) => self.no(format!(
                "“{name}” is {}, and must be a whole number from {from} to {to}.",
                v.what()
            )),
        }
    }

    fn text(&self, j: &Json, name: &str) -> Got<Option<String>> {
        match j.get(name) {
            None => Ok(None),
            Some(Json::Text(t)) => Ok(Some(t.clone())),
            Some(v) => self.no(format!("“{name}” is {}, and must be words.", v.what())),
        }
    }

    fn colour(&self, j: &Json, name: &str) -> Got<Option<Rgb>> {
        let Some(t) = self.text(j, name)? else {
            return Ok(None);
        };
        match Rgb::parse(&t) {
            Some(c) => Ok(Some(c)),
            None => self.no(format!(
                "“{name}” is “{t}”, and must be a colour such as #2f7a4f."
            )),
        }
    }

    // ---- The document ----

    fn kind(&self, j: &Json, name: &str, here: Here<'a>) -> Got<&'a Kind> {
        let Some(t) = self.text(j, name)? else {
            return self.no(format!("“{name}” is missing."));
        };
        let Some(k) = self.doc.named(&t) else {
            let all: Vec<&str> = self.doc.kinds.iter().map(|k| k.name.as_str()).collect();
            return self.no(format!("There is no kind “{t}”. There is {}.", list(&all)));
        };
        let (fits, what) = match here {
            Here::Space => (k.within.contains(&0), "the space itself".to_owned()),
            Here::Thing(h) => (k.within.contains(&h.kind), one(&h.name)),
            Here::Head(h, _) => (h.kind == k.kind, format!("a group of {}", h.name)),
        };
        match fits {
            true => Ok(k),
            false => self.no(format!("{} is not found in {what}.", upper(&one(&k.name)))),
        }
    }

    /// A field by its name, of one of the types `may`; `by` is a member.
    fn field(&self, name: &str, what: &str, k: &Kind, may: &[Type]) -> Got<Of> {
        if name == "by" && k.field("by").is_none() {
            return match may.contains(&Type::Member) {
                true => Ok(Of::By),
                false => self.no(format!("“{what}” cannot be “by”, which is who made it.")),
            };
        }
        let Some(f) = k.field(name) else {
            let all: Vec<&str> = k
                .fields
                .iter()
                .map(|f| f.name.as_str())
                .chain(["by"])
                .collect();
            return self.no(format!(
                "{} has no field “{name}”. It has {}.",
                upper(&one(&k.name)),
                list(&all)
            ));
        };
        if f.list {
            return self.no(format!(
                "“{name}” holds a list, which a look cannot show yet."
            ));
        }
        if !may.contains(&f.ty) {
            let all: Vec<String> = may
                .iter()
                .map(|t| format!("{t:?}").to_lowercase())
                .collect();
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            let is = format!("{:?}", f.ty).to_lowercase();
            return self.no(format!(
                "“{what}” needs a field that is {}, and “{name}” is {is}.",
                either(&all)
            ));
        }
        Ok(Of::Field(f.key))
    }

    /// The field a setting names, of the thing at hand.
    fn of(&self, j: &Json, name: &str, here: Here<'a>, may: &[Type]) -> Got<Option<Of>> {
        let Some(t) = self.text(j, name)? else {
            return Ok(None);
        };
        match here {
            Here::Thing(k) => self.field(&t, name, k, may).map(Some),
            Here::Head(k, by) if t == "group" => {
                let ty = group_type(k, by);
                match may.contains(&ty) {
                    true => Ok(Some(Of::Group)),
                    false => self.no(format!(
                        "“{name}” cannot be of this group, which is by {}.",
                        format!("{ty:?}").to_lowercase()
                    )),
                }
            }
            Here::Head(..) => self.no(format!(
                "A group has no field “{t}”: only “group” itself can be shown at its head."
            )),
            Here::Space => self.no(format!(
                "There is no “{t}” here: a field is shown inside “each”, “first” or “open”."
            )),
        }
    }

    /// Whether things of a kind are found in one of another, or in what is in it.
    fn deep(&self, k: &Kind, within: u64) -> bool {
        let (mut seen, mut at) = (vec![k.kind], 0);
        while let Some(k) = seen.get(at).and_then(|k| self.doc.kind(*k)) {
            if k.within.contains(&within) {
                return true;
            }
            let more = k.within.iter().filter(|w| !seen.contains(w));
            let more: Vec<u64> = more.copied().collect();
            seen.extend(more);
            at += 1;
        }
        false
    }

    /// What `when` asks of: a field, or else whether there are any of a kind.
    fn whether(&self, j: &Json, here: Here<'a>) -> Got<Option<Of>> {
        let name = self.text(j, "when")?.unwrap_or_default();
        let field = matches!(here, Here::Thing(k) if k.field(&name).is_some());
        if let Some(k) = self.doc.named(&name).filter(|_| !field) {
            if matches!(here, Here::Thing(h) if self.deep(k, h.kind)) {
                return Ok(Some(Of::Any(k.kind)));
            }
            return Ok(Some(Of::Any(self.kind(j, "when", here)?.kind)));
        }
        self.of(
            j,
            "when",
            here,
            &[
                Type::Text,
                Type::Integer,
                Type::Day,
                Type::Time,
                Type::Member,
                Type::Boolean,
                Type::File,
            ],
        )
    }

    fn key(&self, j: &Json, name: &str, here: Here<'a>, may: &[Type]) -> Got<Option<u64>> {
        Ok(match self.of(j, name, here, may)? {
            Some(Of::Field(k)) => Some(k),
            _ => None,
        })
    }

    // ---- The look ----

    fn top(&mut self, j: &Json) -> Got<(Mood, At3)> {
        self.known(j, "A look", &["mood", "home", "open", "add"])?;
        let none = Json::Named(Vec::new());
        let m = j.get("mood").unwrap_or(&none);
        let mood = self.at("mood", |r| {
            r.known(
                m,
                "A mood",
                &[
                    "colour", "second", "paper", "titles", "words", "corners", "air",
                ],
            )?;
            let colour = r.colour(m, "colour")?.unwrap_or(Rgb(0x3f, 0x6f, 0x5b));
            Ok(Mood {
                colour,
                second: r.colour(m, "second")?.unwrap_or(colour),
                paper: r.word(m, "paper")?.unwrap_or(Paper::White),
                titles: r.word(m, "titles")?.unwrap_or(Voice::Plain),
                words: r.word(m, "words")?.unwrap_or(Reading::Plain),
                corners: r.word(m, "corners")?.unwrap_or(Corners::Soft),
                air: r.word(m, "air")?.unwrap_or(Air::Easy),
            })
        })?;
        Ok((mood, self.word(j, "add")?.unwrap_or(At3::Right)))
    }

    fn tree(&mut self, j: &Json) -> Got<Tree> {
        let Some(home) = j.get("home") else {
            return self.no("A look needs a “home”, the space's first screen.");
        };
        let home = self.at("home", |r| r.bx(home, Here::Space, 1))?;
        let mut open = Vec::new();
        match j.get("open") {
            None => {}
            Some(Json::Named(all)) => {
                for (name, b) in all {
                    let Some(k) = self.doc.named(name) else {
                        return self.at("open", |r| {
                            r.no(format!("There is no kind “{name}” to open."))
                        });
                    };
                    open.push((
                        k.kind,
                        self.at(format!("open {name}"), |r| r.bx(b, Here::Thing(k), 1))?,
                    ));
                }
            }
            Some(v) => {
                return self.at("open", |r| {
                    r.no(format!(
                        "“open” has a box for each kind, and is not {}.",
                        v.what()
                    ))
                })
            }
        }
        let taps = std::mem::take(&mut self.taps);
        Ok(Tree { home, open, taps })
    }

    fn list(&mut self, j: &Json, name: &str, here: Here<'a>, deep: usize) -> Got<Vec<Bx>> {
        let Some(Json::List(all)) = j.get(name) else {
            return self.no(format!("“{name}” must be a list of boxes."));
        };
        all.iter()
            .enumerate()
            .map(|(i, b)| self.at(format!("{name} {}", i + 1), |r| r.bx(b, here, deep + 1)))
            .collect()
    }

    fn inner(&mut self, j: &Json, name: &str, here: Here<'a>, deep: usize) -> Got<Option<Box<Bx>>> {
        match j.get(name) {
            None => Ok(None),
            Some(b) => self
                .at(name, |r| r.bx(b, here, deep + 1))
                .map(|b| Some(Box::new(b))),
        }
    }

    fn set(&self, j: &Json, here: Here<'a>) -> Got<Set> {
        let pad =
            match j.get("pad") {
                None => None,
                Some(p) => {
                    let one = |v: &Json| match v {
                        Json::Whole(n) if (0..=6).contains(n) => Some(*n as u8),
                        _ => None,
                    };
                    let all = match p {
                        Json::List(l) => l.iter().map(one).collect::<Option<Vec<u8>>>(),
                        v => one(v).map(|n| vec![n]),
                    };
                    match all.as_deref() {
                        Some([a]) => Some([*a; 4]),
                        Some([a, b]) => Some([*a, *b, *a, *b]),
                        Some([a, b, c, d]) => Some([*a, *b, *c, *d]),
                        _ => return self.no(
                            "“pad” must be a number from 0 to 6, or a list of two or four of them.",
                        ),
                    }
                }
            };
        let grow = match j.get("grow") {
            Some(Json::Bool(b)) => *b as u8,
            _ => self.number(j, "grow", 1, 12)?.unwrap_or(0) as u8,
        };
        let tap = self.key(j, "tap", here, &[Type::Boolean])?;
        let does = self.word(j, "does")?;
        if tap.is_none() && does.is_some() {
            return self.no("“does” is about a tap, and needs “tap”: which field it ticks.");
        }
        Ok(Set {
            pad,
            gap: self.number(j, "gap", 0, 6)?.map(|n| n as u8),
            grow,
            width: self.number(j, "width", 1, 12)?.unwrap_or(0) as u8,
            fill: self.word(j, "fill")?,
            corners: self.yes(j, "corners")?,
            line: self.word(j, "line")?,
            lift: self.yes(j, "lift")?,
            wrap: self.yes(j, "wrap")?,
            tall: self.yes(j, "tall")?,
            most: self.word(j, "most")?,
            align: self.word(j, "align")?,
            spread: self.word(j, "spread")?,
            shape: self.word(j, "shape")?,
            dim: self.key(j, "dim", here, &[Type::Boolean])?,
            tap,
            does,
            hidden: self
                .word::<On>(j, "on")?
                .is_some_and(|on| (on == On::Wide) != self.wide),
        })
    }

    fn say(&self, j: &Json, role: &str) -> Got<Say> {
        Ok(Say {
            role: self.word(j, role)?.unwrap_or(Role::Body),
            ink: self.word(j, "ink")?,
            italic: self.yes(j, "italic")?,
            strong: self.yes(j, "strong")?,
        })
    }

    fn bx(&mut self, j: &Json, here: Here<'a>, deep: usize) -> Got<Bx> {
        self.boxes += 1;
        if self.boxes > MOST_BOXES {
            return self.no(format!("A look may have {MOST_BOXES} boxes at most."));
        }
        if deep > MOST_DEEP {
            return self.no(format!(
                "Boxes may stand {MOST_DEEP} deep in each other at most."
            ));
        }
        let Json::Named(names) = j else {
            return self.no(format!("A box is not {}.", j.what()));
        };
        let merged;
        let mut j = j;
        if let Some(wide) = j.get("wide") {
            let Json::Named(new) = wide else {
                return self.no("“wide” holds the settings for a wide screen.");
            };
            if let Some((k, _)) = new.iter().find(|(k, _)| k == "wide" || k == "on") {
                return self.no(format!("“{k}” cannot stand in “wide”."));
            }
            let lays = |k: &str| ["row", "column", "over"].contains(&k);
            let other = new.iter().any(|(k, _)| lays(k));
            if self.wide {
                let mut all: Vec<(String, Json)> = names
                    .iter()
                    .filter(|(k, _)| {
                        k != "wide" && !new.iter().any(|(n, _)| n == k) && !(other && lays(k))
                    })
                    .cloned()
                    .collect();
                all.extend(new.iter().cloned());
                merged = Json::Named(all);
                j = &merged;
            }
        }
        if j.get("arrange").is_some() {
            let whole = arrange::expand(j).or_else(|why| self.no(why))?;
            return self.at("the ready arrangement", |r| r.bx(&whole, here, deep));
        }
        let mine: Vec<&(&str, &[&str])> = BOXES
            .iter()
            .filter(|(k, _)| j.get(k).is_some() && !(*k == "group" && j.get("each").is_some()))
            .collect();
        let (kind, own) = match mine.as_slice() {
            [one] => **one,
            [] => {
                let all: Vec<&str> = BOXES.iter().map(|(k, _)| *k).chain(["arrange"]).collect();
                return self.no(format!(
                    "This box is of no kind. It needs one of {}.",
                    list(&all)
                ));
            }
            [a, b, ..] => return self.no(format!("This box is both “{}” and “{}”.", a.0, b.0)),
        };
        let all: Vec<&str> = [kind]
            .into_iter()
            .chain(own.iter().copied())
            .chain(ANY.iter().copied())
            .collect();
        self.known(j, &format!("“{kind}”"), &all)?;
        let set = self.set(j, here)?;
        if let (Some(f), Here::Thing(k)) = (set.tap, here) {
            self.taps.push((k.kind, f));
        }
        let is = self.what(j, kind, here, deep)?;
        Ok(Bx { set, is })
    }

    fn what(&mut self, j: &Json, kind: &str, here: Here<'a>, deep: usize) -> Got<What> {
        const SHOWN: &[Type] = &[
            Type::Text,
            Type::Integer,
            Type::Day,
            Type::Time,
            Type::Member,
        ];
        const FILE: &[Type] = &[Type::File];
        let must = |r: &Self, of: Option<Of>| {
            of.map_or_else(|| r.no(format!("“{kind}” must name a field.")), Ok)
        };
        Ok(match kind {
            "column" => What::Column(self.list(j, "column", here, deep)?),
            "row" => What::Row(self.list(j, "row", here, deep)?),
            "over" => {
                let p = j.get("over").expect("chosen by it");
                self.known(p, "The picture in “over”", &["picture", "shape", "else"])?;
                let Some(file) = self.key(p, "picture", here, FILE)? else {
                    return self.no("“over” needs a picture.");
                };
                What::Over {
                    file,
                    shape: self.word(p, "shape")?,
                    at: self.word(j, "at")?.unwrap_or(Edge::Bottom),
                    els: self.inner(p, "else", here, deep)?,
                    boxes: self.list(j, "in", here, deep)?,
                }
            }
            "picture" => {
                let Some(file) = self.key(j, "picture", here, FILE)? else {
                    return self.no("“picture” must name a field.");
                };
                What::Picture {
                    file,
                    els: self.inner(j, "else", here, deep)?,
                }
            }
            "text" | "pill" => {
                let of = must(self, self.of(j, kind, here, SHOWN)?)?;
                let unit = self.word(j, "unit")?;
                match (unit, here) {
                    (None, _) => {}
                    (Some(Unit::Minutes), _) => {
                        self.of(j, kind, here, &[Type::Integer])?;
                    }
                    (_, Here::Head(..)) => {
                        return self.no("A group of times is of one day, and has no hour.")
                    }
                    _ => {
                        self.of(j, kind, here, &[Type::Time])?;
                    }
                }
                let before = self.text(j, "before")?.unwrap_or_default();
                let after = self.text(j, "after")?.unwrap_or_default();
                if kind == "pill" {
                    return Ok(What::Pill {
                        of,
                        before,
                        after,
                        unit,
                    });
                }
                What::Text {
                    of,
                    say: self.say(j, "as")?,
                    before,
                    after,
                    lines: self.number(j, "lines", 1, 20)?.unwrap_or(0) as u32,
                    strike: self.key(j, "strike", here, &[Type::Boolean])?,
                    unit,
                }
            }
            "say" => What::Words(self.text(j, "say")?.unwrap_or_default(), self.say(j, "as")?),
            "space" => match self.text(j, "space")?.as_deref() {
                Some("name") => What::Space(self.say(j, "as")?),
                _ => return self.no("“space” can only be “name”."),
            },
            "group" => match (self.yes(j, "group")?, here) {
                (true, Here::Head(..)) => What::Group(self.say(j, "as")?),
                (true, _) => return self.no("“group” is only at the head of a group."),
                _ => return self.no("“group” can only be true."),
            },
            "person" => What::Person {
                of: must(self, self.of(j, "person", here, &[Type::Member])?)?,
                who: self.word(j, "as")?.unwrap_or(Who::Both),
                size: self.number(j, "size", 1, 5)?.unwrap_or(2) as u8,
            },
            "people" => match self.yes(j, "people")? {
                true => What::People,
                false => return self.no("“people” can only be true."),
            },
            "tick" => {
                let Some(field) = self.key(j, "tick", here, &[Type::Boolean])? else {
                    return self.no("“tick” must name a field.");
                };
                if let Here::Thing(k) = here {
                    self.taps.push((k.kind, field));
                }
                What::Tick {
                    field,
                    size: self.number(j, "size", 1, 3)?.unwrap_or(2) as u8,
                }
            }
            "progress" => {
                let k = self.kind(j, "of", here)?;
                let Some(field) = self.key(j, "progress", Here::Thing(k), &[Type::Boolean])? else {
                    return self.no("“progress” must name a field.");
                };
                self.done.push((k.kind, field));
                let count = self.word(j, "as")?.unwrap_or(Count::Bar);
                let mut say = self.say(j, "size")?;
                if j.get("size").is_none() {
                    say.role = Role::Small;
                }
                What::Progress {
                    field,
                    kind: k.kind,
                    count,
                    say,
                }
            }
            "count" => {
                let k = self.kind(j, "count", here)?;
                What::Many {
                    kind: k.kind,
                    only: self.only(j, "only", k)?,
                    not: self.only(j, "not", k)?,
                    before: self.text(j, "before")?.unwrap_or_default(),
                    after: self.text(j, "after")?.unwrap_or_default(),
                    say: self.say(j, "as")?,
                }
            }
            "first" => {
                let k = self.kind(j, "first", here)?;
                if matches!(here, Here::Head(..)) {
                    return self.no("“first” cannot be at the head of a group.");
                }
                let Some(show) = self.inner(j, "show", Here::Thing(k), deep)? else {
                    return self.no("“first” needs a “show”.");
                };
                What::First { kind: k.kind, show }
            }
            "each" => What::Each(Box::new(self.each(j, here, deep)?)),
            "fold" => {
                let words = self.text(j, "fold")?.unwrap_or_default();
                if words.trim().is_empty() {
                    return self.no("“fold” needs words: the line that is tapped to open it.");
                }
                let Some(show) = self.inner(j, "show", here, deep)? else {
                    return self.no("“fold” needs a “show”: what is behind it.");
                };
                let mut say = self.say(j, "as")?;
                if j.get("as").is_none() {
                    say.role = Role::Heading;
                }
                What::Fold { words, say, show }
            }
            _ => What::When {
                of: must(self, self.whether(j, here)?)?,
                show: self.inner(j, "show", here, deep)?,
                els: self.inner(j, "else", here, deep)?,
            },
        })
    }

    fn each(&mut self, j: &Json, here: Here<'a>, deep: usize) -> Got<Each> {
        const PLAIN: &[Type] = &[
            Type::Text,
            Type::Integer,
            Type::Day,
            Type::Time,
            Type::Boolean,
            Type::Member,
        ];
        if matches!(here, Here::Head(..)) {
            return self.no("“each” cannot be at the head of a group.");
        }
        let k = self.kind(j, "each", here)?;
        let it = Here::Thing(k);
        let Some(show) = self.inner(j, "show", it, deep)? else {
            return self.no("“each” needs a “show”: how one is drawn.");
        };
        let done = self.key(j, "done", it, &[Type::Boolean])?;
        self.done.extend(done.map(|f| (k.kind, f)));
        let then = self.word(j, "then")?;
        if then.is_some() && done.is_none() {
            return self.no("“then” says what becomes of finished ones, and needs “done”: the field that says which are.");
        }
        const GROUPS: &[Type] = &[
            Type::Text,
            Type::Member,
            Type::Integer,
            Type::Day,
            Type::Time,
        ];
        let group = match self.of(j, "group", it, GROUPS)? {
            None => {
                if let Some(odd) = ["head", "side", "card", "groupGap"]
                    .iter()
                    .find(|w| j.get(w).is_some())
                {
                    return self.no(format!(
                        "“{odd}” is for groups, and needs “group”: the field they are by."
                    ));
                }
                None
            }
            Some(by) => {
                if let Of::Field(f) = by {
                    self.groups.push((k.kind, f));
                }
                let head = self.inner(j, "head", Here::Head(k, by), deep)?.map(|b| *b);
                let card = match j.get("card") {
                    None => Set::default(),
                    Some(c) => self.at("card", |r| {
                        r.known(c, "“card”", &["pad", "fill", "corners", "line", "lift"])?;
                        r.set(c, Here::Head(k, by))
                    })?,
                };
                Some(Grouped {
                    by,
                    head,
                    side: self.yes(j, "side")?,
                    gap: self.number(j, "groupGap", 0, 6)?.unwrap_or(5) as u8,
                    card,
                })
            }
        };
        Ok(Each {
            kind: k.kind,
            show: *show,
            columns: self.number(j, "columns", 1, 6)?.unwrap_or(1) as u32,
            numbers: self.yes(j, "numbers")?,
            skip: self.number(j, "skip", 0, 1000)?.unwrap_or(0) as usize,
            take: self.number(j, "take", 1, 1000)?.map(|n| n as usize),
            sort: self.of(j, "sort", it, PLAIN)?,
            down: self.yes(j, "down")?,
            done,
            then: then.unwrap_or(Then::Last),
            only: self.only(j, "only", k)?,
            not: self.only(j, "not", k)?,
            filter: self.filter(j, k)?,
            group,
        })
    }

    /// The fields a list may be narrowed by, each by its name or as a number's
    /// `text` and `unit`.
    fn filter(&mut self, j: &Json, k: &'a Kind) -> Got<Vec<(Of, bool)>> {
        const MAY: &[Type] = &[Type::Text, Type::Integer, Type::Boolean, Type::Member];
        let all = match j.get("filter") {
            None => return Ok(Vec::new()),
            Some(Json::List(all)) if (1..=4).contains(&all.len()) => all,
            Some(_) => return self.no("“filter” must be a list of one to four fields."),
        };
        let mut out: Vec<(Of, bool)> = Vec::new();
        for f in all {
            let (of, minutes) = match f {
                Json::Text(t) => (self.field(t, "filter", k, MAY)?, false),
                _ => {
                    self.known(f, "A field to filter by", &["text", "unit"])?;
                    let Some(t) = self.text(f, "text")? else {
                        return self.no("A field to filter by needs “text”: its name.");
                    };
                    let minutes = match self.word::<Unit>(f, "unit")? {
                        None => false,
                        Some(Unit::Minutes) => true,
                        Some(_) => {
                            return self
                                .no("A field to filter by has only “minutes” as its “unit”.")
                        }
                    };
                    (
                        self.field(
                            &t,
                            "filter",
                            k,
                            if minutes { &[Type::Integer] } else { MAY },
                        )?,
                        minutes,
                    )
                }
            };
            if out.iter().any(|(o, _)| *o == of) {
                return self.no("“filter” names a field twice.");
            }
            out.push((of, minutes));
        }
        Ok(out)
    }

    fn only(&mut self, j: &Json, name: &str, k: &'a Kind) -> Got<Option<(Of, Is1)>> {
        let Some(v) = j.get(name) else {
            return Ok(None);
        };
        let Json::Named(all) = v else {
            return self.no(format!(
                "“{name}” names one field and what it is, as {{\"day\": \"Today\"}}."
            ));
        };
        let [(field, is)] = all.as_slice() else {
            return self.no(format!("“{name}” is about one field, and no more."));
        };
        let of = k.field(field).map(|f| f.ty);
        let boolean = of == Some(Type::Boolean);
        if let Some(ty @ (Type::Day | Type::Time)) = of {
            let is = self.word(&Json::Named(vec![(field.clone(), is.clone())]), field)?;
            let is = Is1::When(is.expect("it is there"));
            return self.field(field, name, k, &[ty]).map(|of| Some((of, is)));
        }
        let (is, ty) = match is {
            // as it travels
            Json::Whole(n @ 0..=1) if boolean => (Is1::Yes(*n == 1), Type::Boolean),
            Json::Text(t) => (Is1::Text(t.clone()), Type::Text),
            Json::Whole(n) => (Is1::Number(*n), Type::Integer),
            Json::Bool(b) => (Is1::Yes(*b), Type::Boolean),
            v => return self.no(format!("“{field}” cannot be {}.", v.what())),
        };
        self.field(field, name, k, &[ty]).map(|of| Some((of, is)))
    }
}

fn group_type(k: &Kind, by: Of) -> Type {
    match by {
        Of::Field(key) => k
            .fields
            .iter()
            .find(|f| f.key == key)
            .map_or(Type::Text, |f| f.ty),
        _ => Type::Member,
    }
}

fn joined(all: &[&str], last: &str) -> String {
    match all {
        [] => "nothing".into(),
        [a] => (*a).into(),
        [most @ .., z] => format!("{} {last} {z}", most.join(", ")),
    }
}

fn list(all: &[&str]) -> String {
    joined(all, "and")
}

fn either(all: &[&str]) -> String {
    joined(all, "or")
}

fn one(name: &str) -> String {
    let an = name.starts_with(['a', 'e', 'i', 'o', 'u', 'A', 'E', 'I', 'O', 'U']);
    format!("{} {name}", if an { "an" } else { "a" })
}

fn upper(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_uppercase().chain(c).collect())
        .unwrap_or_default()
}
