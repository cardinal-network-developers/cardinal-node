//! Draws a space by a look: one walk over the look's boxes and the things in
//! the space, which works out every word, colour and size and says nothing of
//! toolkits. The work is at most the look's boxes times the space's things,
//! and at most [`MOST`] boxes come out.

use crate::colour::{contrast, faintest, fitted, mix, readable, Rgb, EDGES, WHITE, WORDS};
use crate::lay::step;
use crate::order;
use crate::read::*;
use crate::screen::*;
use crate::{
    links, when, About, By, Document, Id, Kind, Member, Space, Thing, Type, Value, View, Zone, BY,
};
use std::cmp::{Ordering, Reverse};
use std::collections::{HashMap, HashSet};

/// The most boxes a screen has. Things beyond it are counted and said, not drawn.
pub const MOST: usize = 60_000;
/// From this width a screen is wide.
pub const WIDE: f32 = 760.0;
/// Groups beside each other are no narrower than this.
const SIDE: f32 = 230.0;
/// Black under words on a picture, at its thinnest: white words on it can be
/// read whatever the picture, as a test holds.
const VEIL: f32 = 0.6;

const LIGHT: Rgb = Rgb(0xf6, 0xf3, 0xee);
const DARK: Rgb = Rgb(0x21, 0x1e, 0x1a);
/// The members' colours: six, and between each two of them a deep one. White
/// can be read on each.
const FACES: [Rgb; 12] = [
    Rgb(0xb0, 0x4f, 0x39),
    Rgb(0x2f, 0x6f, 0x73),
    Rgb(0x87, 0x57, 0x9b),
    Rgb(0x94, 0x64, 0x0c),
    Rgb(0x45, 0x69, 0xa0),
    Rgb(0x52, 0x72, 0x32),
    Rgb(0x77, 0x21, 0x34),
    Rgb(0x72, 0x3e, 0x14),
    Rgb(0x21, 0x4d, 0x2c),
    Rgb(0x00, 0x47, 0x4d),
    Rgb(0x26, 0x39, 0x7c),
    Rgb(0x66, 0x21, 0x62),
];

/// A member's colour, the same in every window, in every space and at every
/// time, whoever joins or leaves: it is told from the name they give
/// themselves and from nothing else, and one whose name is not known is grey.
/// So two may have the same one. To give the later of them another, a window
/// would have to know which of them is the later, and it is not told.
fn colour(m: Option<&Member>) -> Rgb {
    let Some(name) = m
        .map(|m| m.own.trim().to_lowercase())
        .filter(|n| !n.is_empty())
    else {
        return Rgb(0x6b, 0x6b, 0x6b);
    };
    let sum = name.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ b as u32).wrapping_mul(0x0100_0193)
    });
    FACES[(sum >> 16) as usize % FACES.len()]
}

struct Style {
    family: &'static str,
    weight: u32,
    space: f32,
    scale: f32,
    line: f32,
}

const fn voice(v: Voice) -> Style {
    let (family, weight, space, scale, line) = match v {
        Voice::Plain => ("Inter", 650, -0.022, 1.0, 1.12),
        Voice::Book => ("Fraunces", 560, -0.012, 1.06, 1.1),
        Voice::Round => ("Nunito", 800, -0.01, 1.03, 1.14),
        Voice::Hand => ("Caveat", 700, 0.0, 1.36, 0.98),
        Voice::Poster => ("Bricolage Grotesque", 800, -0.035, 1.14, 0.98),
    };
    Style {
        family,
        weight,
        space,
        scale,
        line,
    }
}

/// What boxes stand on: its colour, and those of what is put there.
#[derive(Clone, Copy)]
pub(crate) struct Ground {
    pub(crate) bg: Rgb,
    pub(crate) ink: Rgb,
    pub(crate) soft: Rgb,
    pub(crate) accent: Rgb,
    pub(crate) tint: Rgb,
    pub(crate) hair: Colour,
}

impl Ground {
    pub(crate) fn new(bg: Rgb, ink: Rgb, accent: Rgb, tint: Rgb) -> Ground {
        let ink = readable(ink, bg, WORDS);
        Ground {
            bg,
            ink,
            soft: readable(mix(ink, bg, 0.68), bg, WORDS),
            accent: readable(accent, bg, WORDS),
            tint,
            hair: mix(ink, bg, 0.15).opaque(),
        }
    }
}

/// The colours a mood gives.
#[derive(Clone, Copy)]
struct Colours {
    paper: Ground,
    card: Ground,
    strong: Ground,
    second: Ground,
    ink: Ground,
    dark: bool,
    add: (Rgb, Rgb),
}

fn colours(m: &Mood, dark: bool) -> Colours {
    let paper = match m.paper {
        Paper::White | Paper::Cream | Paper::Mist if dark => Paper::Night,
        Paper::Tint if dark => Paper::Deep,
        p => p,
    };
    let ((strong, on_strong), (second, on_second)) = (fitted(m.colour), fitted(m.second));
    let bright = m.colour.lch(|l, c, h| (l.max(0.8), c.min(0.13), h));
    let deep = m.colour.lch(|l, c, h| (l.min(0.47), c, h));
    let dark = match paper {
        Paper::Deep | Paper::Night => true,
        Paper::Strong => on_strong == WHITE,
        Paper::Second => on_second == WHITE,
        _ => false,
    };
    let bg = match paper {
        Paper::White => WHITE,
        Paper::Cream => Rgb(0xfd, 0xf5, 0xe8),
        Paper::Mist => Rgb(0xf0, 0xf4, 0xf8),
        Paper::Tint => m.colour.lch(|_, _, h| (0.955, 0.028, h)),
        Paper::Deep => m.colour.lch(|_, c, h| (0.29, c.min(0.07), h)),
        Paper::Night => Rgb(0x17, 0x18, 0x1a),
        Paper::Strong => strong,
        Paper::Second => second,
    };
    let ink = if dark { LIGHT } else { DARK };
    let accent = if dark { bright } else { deep };
    let own = matches!(paper, Paper::Strong) || (matches!(paper, Paper::Second) && dark);
    let tint = mix(m.colour, bg, if dark { 0.34 } else { 0.15 });
    let card = match (dark, paper) {
        (true, _) => mix(bg, WHITE, 0.9),
        (_, Paper::White) => m.colour.lch(|_, _, h| (0.97, 0.014, h)),
        _ => Rgb(0xff, 0xfe, 0xfc),
    };
    // a full colour, where everything on it is of its words' colour
    let full = |bg: Rgb, ink: Rgb| Ground::new(bg, ink, ink, mix(ink, bg, 0.14));
    let add = if paper == Paper::Strong {
        fitted(m.second)
    } else {
        (strong, on_strong)
    };
    Colours {
        paper: Ground::new(bg, ink, if own { ink } else { accent }, tint),
        card: Ground::new(
            card,
            ink,
            accent,
            mix(m.colour, card, if dark { 0.34 } else { 0.15 }),
        ),
        strong: full(strong, on_strong),
        second: full(second, on_second),
        ink: Ground::new(DARK, LIGHT, bright, mix(m.colour, DARK, 0.34)),
        dark,
        add,
    }
}

/// Where in the space a box is drawn, as [`Here`] was when it was read.
#[derive(Clone, Copy)]
pub(crate) enum At<'a> {
    Space,
    Thing(&'a Thing, &'a Kind),
    Group {
        of: &'a [&'a Thing],
        name: &'a str,
        member: Option<usize>,
    },
}

/// What is handed down from a box to those in it.
#[derive(Clone, Copy)]
pub(crate) struct Cx<'a> {
    at: At<'a>,
    pub(crate) on: Ground,
    centre: bool,
    /// In something finished: words are as faint as can be read.
    dim: bool,
    /// It is one of a list, and tapped anywhere it is the whole of it that is.
    one: bool,
    /// Across the gap of the row it stands in.
    gap: f32,
    /// The width there is, near enough, for how many groups fit beside each other.
    room: f32,
}

pub(crate) struct Draw<'a> {
    /// Whether it has been said that there is nothing yet.
    bare: bool,
    look: &'a Look,
    tree: &'a Tree,
    doc: &'a Document,
    space: &'a Space,
    pub(crate) view: &'a View,
    colours: Colours,
    wide: bool,
    under: HashMap<(&'a str, u64), Vec<&'a Thing>>,
    find: String,
    left: usize,
    cut: usize,
    finished: Vec<Id>,
    sorts: Sorts,
}

impl Look {
    /// The screen for `view`: the space's first one, or the thing opened.
    pub fn draw(&self, doc: &Document, space: &Space, view: &View) -> Screen {
        let text = view.text.clamp(0.5, 4.0);
        let wide = view.width / text >= WIDE;
        let mut under: HashMap<(&str, u64), Vec<&Thing>> = HashMap::new();
        for t in &space.things {
            under.entry((&t.within, t.kind)).or_default().push(t);
        }
        for k in &doc.kinds {
            for ((_, kind), all) in under.iter_mut() {
                if *kind == k.kind {
                    order::sort(k, all);
                }
            }
        }
        let mut d = Draw {
            look: self,
            tree: if wide { &self.wide } else { &self.narrow },
            doc,
            space,
            view,
            colours: colours(&self.mood, view.dark),
            wide,
            under,
            find: view.find.trim().to_lowercase(),
            left: MOST,
            cut: 0,
            finished: Vec::new(),
            sorts: Sorts::default(),
            bare: false,
        };
        let opened = view.opened.as_ref().and_then(|id| {
            let t = space.things.iter().find(|t| t.id == *id)?;
            let b = d
                .tree
                .open
                .iter()
                .find(|(k, _)| *k == t.kind)
                .map(|(_, b)| b)?;
            Some((t, doc.kind(t.kind)?, b))
        });
        let (at, home, within) = match opened {
            Some((t, k, b)) => (At::Thing(t, k), b, t.id.clone()),
            None => (At::Space, &d.tree.home, Id::new()),
        };
        let paper = d.colours.paper;
        let cx = Cx {
            at,
            on: paper,
            centre: false,
            dim: false,
            one: false,
            gap: 0.0,
            room: view.width,
        };
        let mut root = d.bx(home, &cx).unwrap_or_else(|| Node::new(Is::default()));
        if root.most.is_some() {
            root = Node::new(Is::Box(Boxes::column(vec![keyed(root, "all")])));
        }
        let own = within
            .is_empty()
            .then_some(0)
            .or(opened.map(|(t, ..)| t.kind))
            .unwrap_or(0);
        let kinds: Vec<u64> = doc
            .kinds
            .iter()
            .filter(|k| k.within.contains(&own) && !self.is_look(k))
            .map(|k| k.kind)
            .collect();
        // one opened that has nothing in it yet says what goes there, but for
        // parts that it is only done by: it is whole without them
        let parts = |k: &u64| {
            opened.is_some_and(|(_, of, _)| {
                let ticks = of
                    .fields
                    .iter()
                    .filter(|f| f.ty == Type::Boolean && !f.list);
                let k = doc.kind(*k);
                ticks.into_iter().any(|f| {
                    let same = k.and_then(|k| k.field(&f.name));
                    same.is_some_and(|x| x.ty == Type::Boolean && !x.list)
                })
            })
        };
        let kinds_told: Vec<u64> = kinds.iter().copied().filter(|k| !parts(k)).collect();
        if opened.is_some()
            && space.change
            && !kinds_told.is_empty()
            && !space.things.iter().any(|t| t.within == within)
        {
            let names: Vec<_> = kinds_told
                .iter()
                .filter_map(|k| Some(doc.kind(*k)?.name.as_str()))
                .collect();
            let say = Say {
                role: Role::Body,
                ink: Some(Ink::Soft),
                italic: false,
                strong: false,
            };
            let mut begin = d.words(
                format!("Add each {} with the + button.", names.join(" and ")),
                say,
                &cx,
            );
            begin.pad = [d.px(if d.wide { 6 } else { 4 }); 4];
            // no wider than what it stands under, whose edge it then keeps
            let mut under = Node::new(Is::Box(Boxes::column(vec![keyed(begin, "words")])));
            under.most = match &root.is {
                Is::Box(b) => b.boxes.iter().find_map(|n| n.most),
                _ => None,
            };
            root = Node::new(Is::Box(Boxes::column(vec![
                keyed(root, "all"),
                keyed(under, "bare"),
            ])));
        }
        if opened.is_none() && !view.says.is_empty() {
            let say = Say {
                role: Role::Small,
                ink: Some(Ink::Soft),
                italic: false,
                strong: true,
            };
            let mut says = d.words(view.says.clone(), say, &cx);
            let side = d.px(if wide { 6 } else { 4 });
            says.pad = [side, side, 0.0, side];
            root = Node::new(Is::Box(Boxes::column(vec![
                keyed(says, "says"),
                keyed(root, "all"),
            ])));
        }
        let corners = (
            reach(&mut root, false, paper.bg),
            reach(&mut root, true, paper.bg),
        );
        let onto = |bg: Rgb| {
            readable(
                mix(
                    if contrast(DARK, bg) > contrast(LIGHT, bg) {
                        DARK
                    } else {
                        LIGHT
                    },
                    bg,
                    0.75,
                ),
                bg,
                WORDS,
            )
            .opaque()
        };
        let radius = d.radius();
        let add = (space.change && !kinds.is_empty()).then(|| Add {
            at: match self.add {
                At3::Bar if !wide => AddAt::Bar,
                At3::Left => AddAt::Left,
                _ => AddAt::Right,
            },
            kinds,
            within,
            fill: d.colours.add.0.opaque(),
            ink: d.colours.add.1.opaque(),
            corner: if radius > 0.0 { 18.0 } else { 4.0 },
        });
        let plain = |role| Say {
            role,
            ink: None,
            italic: false,
            strong: false,
        };
        Screen {
            down: 0,
            paper: paper.bg.opaque(),
            theme: Theme {
                dark: d.colours.dark,
                ink: paper.ink.opaque(),
                soft: paper.soft.opaque(),
                hair: paper.hair,
                accent: paper.accent.opaque(),
                tint: paper.tint.opaque(),
                card: d.colours.card.bg.opaque(),
                strong: d.colours.add.0.opaque(),
                on_strong: d.colours.add.1.opaque(),
                corner: radius,
                title: d.font(plain(Role::Title)),
                body: d.font(plain(Role::Body)),
                small: d.font(plain(Role::Small)),
            },
            corners: (onto(corners.0), onto(corners.1)),
            add,
            finished: std::mem::take(&mut d.finished),
            cut: d.cut,
            sorts: std::mem::take(&mut d.sorts),
            root,
        }
    }

    /// Whether a thing of this kind has a screen of its own.
    pub fn opens(&self, kind: u64) -> bool {
        self.narrow.open.iter().any(|(k, _)| *k == kind)
    }

    /// The kind that holds the space's look is not one of the things in it.
    fn is_look(&self, k: &Kind) -> bool {
        k.name == "look"
    }
}

/// The words in it, but for those there are already, and the names of its faces.
fn spoken(n: &Node, all: &mut Vec<String>) {
    let says = match &n.is {
        Is::Words(w) => &w.text,
        Is::Faces { .. } => &n.says,
        Is::Box(b) => return b.boxes.iter().for_each(|k| spoken(k, all)),
        _ => return,
    };
    if !says.is_empty() && !all.contains(says) {
        all.push(says.clone());
    }
}

/// The fill at the top corner of a screen, marking the boxes it comes from as
/// reaching the top, so that the window's bar can take their colours.
fn reach(n: &mut Node, right: bool, mut bg: Rgb) -> Rgb {
    if n.most.is_some() || n.fade < 1.0 {
        return bg;
    }
    if let (Some(f), Is::Box(_)) = (n.fill, &n.is) {
        if n.corner == 0.0 {
            n.top = true;
            bg = Rgb::of(f);
        }
    }
    let edge = if right { n.pad[1] } else { n.pad[3] };
    match &mut n.is {
        Is::Box(b)
            if n.pad[0] == 0.0 && edge == 0.0 && b.behind.is_none() && !b.boxes.is_empty() =>
        {
            let i = if right && b.lay == Lay::Row {
                b.boxes.len() - 1
            } else {
                0
            };
            if matches!(b.lay, Lay::Grid(_)) {
                bg
            } else {
                reach(&mut b.boxes[i], right, bg)
            }
        }
        _ => bg,
    }
}

impl Boxes {
    pub(crate) fn column(boxes: Vec<Node>) -> Boxes {
        Boxes {
            boxes,
            ..Boxes::default()
        }
    }

    pub(crate) fn row(boxes: Vec<Node>, gap: f32) -> Boxes {
        Boxes {
            lay: Lay::Row,
            gap,
            align: Align::Centre,
            ..Boxes::column(boxes)
        }
    }
}

pub(crate) fn keyed(mut n: Node, key: impl Into<String>) -> Node {
    n.key = key.into();
    n
}

/// What a list is put in order by, either way round.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Way {
    Up((i64, String)),
    Down(Reverse<(i64, String)>),
}

impl<'a> Draw<'a> {
    fn px(&self, n: u8) -> f32 {
        let air = match self.look.mood.air {
            Air::Snug => 0.8,
            Air::Easy => 1.0,
            Air::Wide => 1.25,
        };
        ([0.0, 4.0, 8.0, 13.0, 20.0, 32.0, 52.0][n.min(6) as usize] * air as f32).round()
    }

    fn radius(&self) -> f32 {
        match self.look.mood.corners {
            Corners::Square => 0.0,
            Corners::Soft => 12.0,
            Corners::Round => 22.0,
        }
    }

    fn text(&self) -> f32 {
        self.view.text.clamp(0.5, 4.0)
    }

    fn font(&self, s: Say) -> Font {
        let v = voice(self.look.mood.titles);
        let size = match (s.role, self.wide) {
            (Role::Huge, true) => 92.0,
            (Role::Huge, _) => 58.0,
            (Role::Display, true) => 50.0,
            (Role::Display, _) => 36.0,
            (Role::Title, true) => 25.0,
            (Role::Title, _) => 22.0,
            (Role::Large, true) => 21.0,
            (Role::Large, _) => 19.0,
            (Role::Heading, true) => 18.0,
            (Role::Heading, _) => 16.5,
            (Role::Body, true) => 16.5,
            (Role::Body, _) => 16.0,
            (Role::Small, true) => 14.0,
            (Role::Small, _) => 13.5,
            (Role::Tiny, true) => 12.5,
            (Role::Tiny, _) => 12.0,
        } * self.text();
        if matches!(
            s.role,
            Role::Huge | Role::Display | Role::Title | Role::Heading
        ) {
            let line = if matches!(s.role, Role::Huge | Role::Display) {
                v.line
            } else {
                (v.line + 0.1).max(1.05)
            };
            let thin = s.role == Role::Heading
                && matches!(self.look.mood.titles, Voice::Hand | Voice::Poster);
            let size = size * v.scale;
            return Font {
                family: v.family.into(),
                size,
                weight: if thin { 700 } else { v.weight },
                line: size * line,
                space: size * v.space,
                italic: s.italic,
            };
        }
        let family = match self.look.mood.words {
            Reading::Plain => "Inter",
            Reading::Book => "Source Serif 4",
            Reading::Round => "Nunito",
        };
        let line = if s.role == Role::Body { 1.5 } else { 1.4 };
        Font {
            family: family.into(),
            size,
            weight: if s.strong { 650 } else { 400 },
            line: size * line,
            space: 0.0,
            italic: s.italic,
        }
    }

    fn ink(&self, cx: &Cx, ink: Option<Ink>) -> Colour {
        let c = match ink {
            Some(Ink::Soft) => cx.on.soft,
            Some(Ink::Colour) => cx.on.accent,
            None => cx.on.ink,
        };
        if cx.dim { faintest(c, cx.on.bg) } else { c }.opaque()
    }

    pub(crate) fn words(&self, text: String, s: Say, cx: &Cx) -> Node {
        Node::new(Is::Words(Words {
            text,
            font: self.font(s),
            colour: self.ink(cx, s.ink),
            lines: 0,
            centre: cx.centre,
            strike: false,
            even: matches!(
                s.role,
                Role::Huge | Role::Display | Role::Title | Role::Heading
            ),
            links: Vec::new(),
        }))
    }

    // ---- What stands in the space ----

    fn things(&self, cx: &Cx<'a>, kind: u64) -> Vec<&'a Thing> {
        let within = match cx.at {
            At::Space => "",
            At::Thing(t, _) => &t.id,
            At::Group { of, .. } => return of.to_vec(),
        };
        self.under.get(&(within, kind)).cloned().unwrap_or_default()
    }

    /// Whether there are any of a kind in what is in a thing.
    fn deep(&self, t: &Thing, kind: u64) -> bool {
        let of = |t: &'a Thing, k: &Kind| {
            let all = self.under.get(&(t.id.as_str(), k.kind));
            all.into_iter().flatten().copied()
        };
        let Some(t) = self.space.things.iter().find(|x| x.id == t.id) else {
            return false;
        };
        let (mut now, mut left) = (vec![t], 3);
        while !now.is_empty() && left > 0 {
            let next = now.iter().flat_map(|t| {
                let kinds = self.doc.kinds.iter().filter(|k| k.within.contains(&t.kind));
                kinds.flat_map(|k| of(t, k))
            });
            now = next.collect();
            if now.iter().any(|t| t.kind == kind) {
                return true;
            }
            left -= 1;
        }
        false
    }

    pub(crate) fn who(&self, id: &str) -> Option<usize> {
        self.space.members.iter().position(|m| m.id == id)
    }

    pub(crate) fn value(&self, t: &'a Thing, of: Of) -> Option<Value> {
        match of {
            Of::Field(f) => {
                // 1 January 1970 is a day like any other
                let day = || {
                    let k = self.doc.kind(t.kind);
                    k.is_some_and(|k| matches!(self.holds(k, of).0, Type::Day | Type::Time))
                };
                t.get(f).filter(|_| t.has(f) || day()).cloned()
            }
            Of::By => Some(Value::Member(t.by.clone())),
            Of::Group | Of::Any(_) => None,
        }
    }

    /// What a field of a kind holds.
    pub(crate) fn holds<'k>(&self, k: &'k Kind, of: Of) -> (Type, &'k [String]) {
        match of {
            Of::Field(f) => k
                .fields
                .iter()
                .find(|x| x.key == f)
                .map_or((Type::Text, &[]), |x| (x.ty, &x.choices)),
            _ => (Type::Member, &[]),
        }
    }

    /// The day a day or a time is on, where the reader is.
    fn day(&self, n: i64, ty: Type) -> i64 {
        match ty {
            Type::Time => self.view.zone.day(n).0,
            _ => n,
        }
    }

    /// Which group a thing is in, by a field: people by who they are, as two
    /// may have one name, a time by its day, and all else by what is said of it.
    fn group(&self, k: &Kind, t: &Thing, by: Of) -> String {
        match key_of(by) {
            Some(by) => group(k, t, by, &self.view.zone),
            None => String::new(),
        }
    }

    /// Whether a thing is one that `only` or `not` names.
    fn is_one(&self, k: &Kind, t: &'a Thing, (of, want): &(Of, Is1)) -> bool {
        match (self.value(t, *of), want) {
            (Some(Value::Text(a)), Is1::Text(b)) => a == *b,
            (Some(Value::Number(a)), Is1::Number(b)) => a == *b,
            (Some(Value::Number(n)), Is1::When(when)) => {
                let today = self.view.zone.day(self.view.now).0;
                let is = self.day(n, self.holds(k, *of).0).cmp(&today);
                is == match when {
                    When::Past => Ordering::Less,
                    When::Today => Ordering::Equal,
                    When::Ahead => Ordering::Greater,
                }
            }
            (v, Is1::Yes(b)) => v.is_some() == *b,
            (None, Is1::Text(b)) => b.is_empty(),
            _ => false,
        }
    }

    /// Those a list is of, by its `only` and `not`.
    fn those(
        &self,
        k: &Kind,
        every: &[&'a Thing],
        only: &Option<(Of, Is1)>,
        not: &Option<(Of, Is1)>,
    ) -> Vec<&'a Thing> {
        let is = |t: &'a Thing, q: &Option<_>, or| q.as_ref().map_or(or, |q| self.is_one(k, t, q));
        let all = every.iter().copied();
        all.filter(|t| is(t, only, true) && !is(t, not, false))
            .collect()
    }

    /// Puts them in the order of a field, the highest first where it is
    /// `down`. What has nothing in it is last either way, and before it a text
    /// that is none of the choices there are. Those alike stay as they are.
    fn sorted(&self, k: &Kind, by: Of, down: bool, all: &mut [&'a Thing]) {
        let (ty, choices) = self.holds(k, by);
        all.sort_by_cached_key(|t| {
            let (last, n, text) = match self.value(t, by) {
                None if ty == Type::Boolean => (0, 0, String::new()),
                None => (2, 0, String::new()),
                Some(Value::Number(n)) => (0, n, String::new()),
                Some(Value::Yes(_)) => (0, 1, String::new()),
                Some(v) => {
                    let said = self.said(&v, None, Type::Text);
                    let place = choices.iter().position(|c| *c == said);
                    match place {
                        Some(i) => (0, i as i64, String::new()),
                        None => (!choices.is_empty() as u8, 0, said.to_lowercase()),
                    }
                }
            };
            match down {
                false => (last, Way::Up((n, text))),
                true => (last, Way::Down(Reverse((n, text)))),
            }
        });
    }

    pub(crate) fn said(&self, v: &Value, unit: Option<Unit>, ty: Type) -> String {
        match v {
            Value::Text(t) => t.clone(),
            Value::Number(n) if unit == Some(Unit::Minutes) => match (n / 60, n % 60) {
                (0, m) => format!("{m} min"),
                (h, 0) => format!("{h} h"),
                (h, m) => format!("{h} h {m} min"),
            },
            Value::Number(n) if ty == Type::Day => when::date(*n),
            Value::Number(n) if ty == Type::Time => {
                let (day, minutes) = self.view.zone.day(*n);
                let (day, hour) = (when::date(day), when::clock(minutes, self.view.twelve));
                match unit {
                    Some(Unit::Clock) => hour,
                    Some(Unit::Both) => format!("{day}, {hour}"),
                    _ => day,
                }
            }
            Value::Number(n) => n.to_string(),
            Value::Yes(b) => if *b { "yes" } else { "no" }.into(),
            Value::Member(m) => self
                .who(m)
                .map_or("someone", |i| &self.space.members[i].name)
                .into(),
            Value::File(_) => String::new(),
        }
    }

    /// The words for a field of what is at hand, or nothing where it has none.
    fn shown(&self, cx: &Cx<'a>, of: Of, unit: Option<Unit>) -> Option<String> {
        match cx.at {
            At::Group { name, .. } => Some(name.to_owned()).filter(|n| !n.is_empty()),
            At::Thing(t, k) => {
                let (ty, _) = self.holds(k, of);
                self.value(t, of)
                    .map(|v| self.said(&v, unit, ty))
                    .filter(|s| !s.is_empty())
            }
            At::Space => None,
        }
    }

    fn is_set(&self, cx: &Cx<'a>, of: Of) -> bool {
        if let Of::Any(kind) = of {
            return !self.things(cx, kind).is_empty()
                || matches!(cx.at, At::Thing(t, _) if self.deep(t, kind));
        }
        match cx.at {
            At::Group { name, .. } => !name.is_empty(),
            At::Thing(t, _) => self.value(t, of).is_some(),
            At::Space => false,
        }
    }

    /// What is said of a thing that has the screen to itself leads to its sheet.
    fn change(&self, cx: &Cx<'a>, of: Of) -> Option<Tap> {
        match (cx.at, of) {
            (At::Thing(t, _), Of::Field(_)) if self.space.change && !cx.one => Some(Tap::Change {
                thing: t.id.clone(),
            }),
            _ => None,
        }
    }

    /// A file in a field, and what is known of it.
    fn file(&self, t: &'a Thing, key: u64) -> Option<(&'a Id, About)> {
        match t.get(key)? {
            Value::File(f) => Some((f, self.space.files.get(f).cloned().unwrap_or_default())),
            _ => None,
        }
    }

    /// A tap opens a file that is no picture, where the thing it is of has the
    /// screen; in a list, it opens the thing.
    fn open_file(&self, file: &Id, cx: &Cx<'a>) -> Option<Tap> {
        (!cx.one).then(|| Tap::File { file: file.clone() })
    }

    fn opening(&self, mut n: Node, file: Option<&Id>, cx: &Cx<'a>) -> Option<Node> {
        if let Some(tap) = file.and_then(|f| self.open_file(f, cx)) {
            n.tap = Some(tap);
        }
        Some(n)
    }

    /// What stands in the place of a picture where the file is none.
    fn named_file(&self, about: About, s: &Set, mut n: Node, cx: &Cx<'a>) -> Node {
        let tint = cx.on.tint;
        let on = Cx {
            on: Ground::new(tint, cx.on.ink, cx.on.accent, tint),
            ..*cx
        };
        let say = Say {
            role: Role::Small,
            ink: None,
            italic: false,
            strong: true,
        };
        let name = about.called().to_owned();
        let mut words = self.words(name.clone(), say, &on);
        if let Is::Words(w) = &mut words.is {
            w.lines = 4;
        }
        // as wide as its words, and no taller than it must be
        if s.width == 0 && s.shape != Some(Shape::Fill) {
            n.ratio = None;
        }
        n.pad = [self.px(3); 4];
        n.fill = Some(tint.opaque());
        n.says = name;
        n.is = Is::Box(Boxes {
            spread: Spread::Centre,
            ..Boxes::column(vec![keyed(words, "name")])
        });
        n
    }

    // ---- Boxes ----

    /// What a box's own settings make of it, and what those in it stand on.
    fn dress(&self, n: &mut Node, s: &Set, cx: &Cx<'a>) -> Cx<'a> {
        let mut inner = *cx;
        if let Some([t, r, b, l]) = s.pad {
            n.pad = [t, r, b, l].map(|v| self.px(v));
        }
        n.grow = s.grow as f32;
        if s.width > 0 {
            n.share = Some((s.width as f32 / 12.0, cx.gap / 2.0));
            inner.room = cx.room * s.width as f32 / 12.0;
        }
        inner.room -= n.pad[1] + n.pad[3];
        let c = &self.colours;
        let ground = match s.fill {
            None | Some(Fill::None) => None,
            Some(Fill::Card) => Some(c.card),
            Some(Fill::Tint) => Some(Ground::new(
                cx.on.tint,
                cx.on.ink,
                cx.on.accent,
                mix(cx.on.ink, cx.on.tint, 0.12),
            )),
            Some(Fill::Strong) => Some(c.strong),
            Some(Fill::Second) => Some(c.second),
            Some(Fill::Ink) => Some(c.ink),
            Some(Fill::Person) => {
                let who = match cx.at {
                    At::Group { member, .. } => member,
                    At::Thing(t, k) => {
                        let f = k.fields.iter().find(|f| f.ty == Type::Member && !f.list);
                        match f.and_then(|f| t.get(f.key)) {
                            Some(Value::Member(m)) => self.who(m),
                            _ => self.who(&t.by),
                        }
                    }
                    At::Space => None,
                };
                // nobody's is the colour of cards
                Some(who.map_or(c.card, |i| {
                    let bg = colour(self.space.members.get(i));
                    Ground {
                        soft: readable(mix(WHITE, bg, 0.8), bg, WORDS),
                        hair: mix(WHITE, bg, 0.26).opaque(),
                        ..Ground::new(bg, WHITE, WHITE, mix(WHITE, bg, 0.16))
                    }
                }))
            }
        };
        if let Some(g) = ground {
            n.fill = Some(g.bg.opaque());
            inner.on = g;
        }
        if s.corners {
            n.corner = self.radius();
        }
        n.line = s.line.map(|side| Line {
            side,
            width: if side == Side::Left { 3.0 } else { 1.0 },
            colour: if side == Side::Left {
                cx.on.accent.opaque()
            } else {
                cx.on.hair
            },
        });
        n.lift = s.lift;
        n.tall = s.tall;
        n.most = s.most.map(|m| match m {
            Most::Narrow => 460.0,
            Most::Reading => 680.0,
            Most::Broad => 1080.0,
        } * self.text().max(1.0));
        n.ratio = s.shape.and_then(|s| self.ratio(s));
        if let (Some(f), At::Thing(t, _)) = (s.dim, cx.at) {
            inner.dim |= t.has(f);
        }
        inner
    }

    fn ratio(&self, s: Shape) -> Option<f32> {
        match s {
            Shape::Wide => Some(1.5),
            Shape::Banner => Some(if self.wide { 3.0 } else { 16.0 / 9.0 }),
            Shape::Square | Shape::Circle => Some(1.0),
            Shape::Tall => Some(0.75),
            Shape::Fill => None,
        }
    }

    fn list(&mut self, all: &'a [Bx], cx: &Cx<'a>) -> Vec<Node> {
        all.iter()
            .enumerate()
            .filter_map(|(i, b)| self.bx(b, cx).map(|n| keyed(n, i.to_string())))
            .collect()
    }

    /// A box, or nothing where it has nothing to show.
    fn bx(&mut self, b: &'a Bx, cx: &Cx<'a>) -> Option<Node> {
        let s = &b.set;
        if s.hidden {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        let mut n = Node::new(Is::default());
        let mut inner = self.dress(&mut n, s, cx);
        let tap = self.tapped(s, cx);
        inner.one |= tap.is_some();
        let gap = s.gap.map_or(0.0, |g| self.px(g));
        let align = s.align.unwrap_or_default();
        let spread = s.spread.unwrap_or_default();
        let said = |d: &Self, text: Option<String>, say: Say| -> Option<Node> {
            // an empty one with a width keeps its place in the row
            let text = text
                .filter(|t| !t.is_empty())
                .or((s.width > 0).then(String::new))?;
            Some(d.words(text, say, &inner))
        };
        let is = match &b.is {
            What::Column(all) | What::Row(all) => {
                let row = matches!(b.is, What::Row(_));
                inner.gap = if row { gap } else { 0.0 };
                inner.centre = (inner.centre || align == Align::Centre) && !row;
                let boxes = self.list(all, &inner);
                Is::Box(Boxes {
                    lay: if row { Lay::Row } else { Lay::Column },
                    gap,
                    align,
                    spread,
                    wrap: s.wrap,
                    boxes,
                    ..Boxes::default()
                })
            }
            What::Over {
                file,
                shape,
                at,
                els,
                boxes,
            } => {
                let At::Thing(t, _) = cx.at else { return None };
                let spread = match at {
                    Edge::Top => Spread::Start,
                    Edge::Centre => Spread::Centre,
                    Edge::Bottom => Spread::End,
                };
                n.ratio = n.ratio.or(shape.and_then(|s| self.ratio(s)));
                let behind = match self.file(t, *file) {
                    Some((f, about)) if about.is_picture() => {
                        // the lightest it can be behind the words, whatever the picture
                        let worst = mix_black(WHITE, VEIL);
                        inner.on = Ground::new(worst, WHITE, WHITE, mix_black(WHITE, VEIL + 0.12));
                        inner.on.hair = WHITE.with(0.33);
                        Some(Behind {
                            file: f.clone(),
                            veil: VEIL,
                            stops: [(0.0, VEIL); 4],
                        })
                    }
                    other => {
                        let file = other.map(|(f, _)| f);
                        if let Some(e) = els {
                            let n = self.bx(e, cx)?;
                            return self.opening(n, file, cx);
                        }
                        n.tap = file.and_then(|f| self.open_file(f, cx));
                        inner.on = self.colours.strong;
                        n.fill = Some(inner.on.bg.opaque());
                        None
                    }
                };
                let boxes = self.list(boxes, &inner);
                Is::Box(Boxes {
                    gap,
                    spread,
                    behind,
                    ..Boxes::column(boxes)
                })
            }
            What::Picture { file, els } => {
                let At::Thing(t, k) = cx.at else { return None };
                let Some((f, about)) = self.file(t, *file) else {
                    return els.as_ref().and_then(|e| self.bx(e, cx));
                };
                if !about.is_picture() {
                    let it = match els {
                        Some(e) => self.bx(e, cx)?,
                        None => self.named_file(about, s, n, &inner),
                    };
                    return self.opening(it, Some(f), cx);
                }
                // one with no screen of its own is looked at from its list
                let cx = &Cx {
                    one: cx.one && self.opens(k),
                    ..*cx
                };
                n.tap = self.change(cx, Of::Field(*file));
                n.says = format!("Picture of {}", self.title(t, k));
                n.fade = if inner.dim { 0.5 } else { 1.0 };
                n.fill = Some(cx.on.tint.opaque());
                Is::Picture {
                    file: f.clone(),
                    round: s.shape == Some(Shape::Circle),
                }
            }
            What::Text {
                of,
                say,
                before,
                after,
                lines,
                strike,
                unit,
            } => {
                let text = self
                    .shown(cx, *of, *unit)
                    .map(|t| format!("{before}{t}{after}"));
                let mut w = said(self, text, *say)?;
                if let Is::Words(w) = &mut w.is {
                    w.lines = *lines;
                    w.strike = matches!((strike, cx.at), (Some(f), At::Thing(t, _)) if t.has(*f));
                    if !w.text.is_empty() {
                        n.tap = self.change(cx, *of);
                    }
                    if matches!(cx.at, At::Thing(..)) && !cx.one {
                        w.links = links(&w.text);
                    }
                }
                w.is
            }
            What::Words(t, say) => said(self, Some(t.clone()), *say)?.is,
            What::Space(say) => said(self, Some(self.space.name.clone()), *say)?.is,
            What::Group(say) => said(self, self.shown(cx, Of::Group, None), *say)?.is,
            What::Pill {
                of,
                before,
                after,
                unit,
            } => {
                let text = format!("{before}{}{after}", self.shown(cx, *of, *unit)?);
                let mut on = inner;
                let bg = if inner.dim {
                    mix(cx.on.tint, cx.on.bg, 0.5)
                } else {
                    cx.on.tint
                };
                on.on = Ground::new(bg, cx.on.ink, cx.on.accent, bg);
                let mut w = self.words(
                    text,
                    Say {
                        role: Role::Tiny,
                        ink: Some(Ink::Colour),
                        italic: false,
                        strong: true,
                    },
                    &on,
                );
                w.tap = self.change(cx, *of);
                w.pad = [4.0, 10.0, 4.0, 10.0];
                w.fill = Some(bg.opaque());
                w.corner = 99.0;
                n.pad = n.pad.map(|p| p.min(self.px(2)));
                Is::Box(Boxes::row(vec![keyed(w, "0")], 0.0))
            }
            What::Person { of, who, size } => {
                let (i, name) = match (of, cx.at) {
                    (Of::Group, At::Group { member, name, .. }) => (member, name.to_owned()),
                    _ => match self.value(
                        match cx.at {
                            At::Thing(t, _) => t,
                            _ => return None,
                        },
                        *of,
                    )? {
                        Value::Member(m) => (
                            self.who(&m),
                            self.said(&Value::Member(m), None, Type::Member),
                        ),
                        _ => return None,
                    },
                };
                if name.is_empty() {
                    return None;
                }
                let large = *size >= 3 || (*of == Of::Group && *who == Who::Name);
                let px = [22.0, 30.0, 42.0, 64.0, 104.0][*size as usize - 1] * self.text();
                let mut parts = Vec::new();
                if *who != Who::Name {
                    let mut f = Node::new(Is::Faces {
                        faces: vec![self.face(i, &name, &inner)],
                        size: px,
                        step: step(px),
                        ring: inner.on.bg.opaque(),
                    });
                    f.says = name.clone();
                    parts.push(keyed(f, "face"));
                }
                if *who != Who::Face {
                    let say = Say {
                        role: if large { Role::Title } else { Role::Small },
                        ink: None,
                        italic: false,
                        strong: true,
                    };
                    parts.push(keyed(self.words(name, say, &inner), "name"));
                }
                n.tap = self.change(cx, *of);
                Is::Box(Boxes::row(parts, 8.0))
            }
            What::People => {
                let here: Vec<(usize, &str)> = self
                    .space
                    .members
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| !m.left)
                    .map(|(i, m)| (i, m.name.as_str()))
                    .collect();
                if here.is_empty() {
                    return None;
                }
                n.says = format!(
                    "Shared by {}",
                    here.iter().map(|(_, n)| *n).collect::<Vec<_>>().join(", ")
                );
                let faces = here
                    .iter()
                    .take(6)
                    .map(|(i, name)| self.face(Some(*i), name, &inner))
                    .collect();
                Is::Faces {
                    faces,
                    size: 30.0 * self.text(),
                    step: step(30.0 * self.text()),
                    ring: cx.on.bg.opaque(),
                }
            }
            What::Tick { field, size } => {
                let At::Thing(t, k) = cx.at else { return None };
                let on = t.has(*field);
                let fill = cx.on.accent;
                n.says = self.title(t, k);
                n.fade = if inner.dim { 0.55 } else { 1.0 };
                if self.space.change {
                    n.tap = Some(Tap::Tick {
                        thing: t.id.clone(),
                        field: *field,
                        on: !on,
                    });
                }
                let size = [20.0, 25.0, 32.0][*size as usize - 1] * self.text();
                let corner = match self.look.mood.corners {
                    Corners::Square => 3.0,
                    Corners::Soft => 7.0,
                    Corners::Round => size / 2.0,
                };
                let edge = readable(mix(cx.on.ink, cx.on.bg, 0.4), cx.on.bg, EDGES);
                Is::Tick {
                    on,
                    size,
                    corner,
                    edge: edge.opaque(),
                    fill: fill.opaque(),
                    mark: readable(cx.on.bg, fill, EDGES).opaque(),
                }
            }
            What::Progress {
                field,
                kind,
                count,
                say,
            } => {
                let all = self.things(cx, *kind);
                let (set, many) = self.doc.kind(*kind)?.progress(&all, *field);
                let part = if many == 0 {
                    0.0
                } else {
                    set as f32 / many as f32
                };
                let words = format!("{set} of {many}");
                match count {
                    Count::Words => said(self, Some(words), *say)?.is,
                    Count::Left if set == many => said(self, Some("All done".into()), *say)?.is,
                    Count::Left => said(self, Some(format!("{} left", many - set)), *say)?.is,
                    Count::Ring => {
                        n.says = words;
                        Is::Ring {
                            part,
                            size: 56.0 * self.text(),
                            fill: cx.on.accent.opaque(),
                            back: cx.on.hair,
                        }
                    }
                    Count::Bar => {
                        n.says = words;
                        Is::Bar {
                            part,
                            high: 8.0,
                            fill: cx.on.accent.opaque(),
                            back: cx.on.hair,
                        }
                    }
                }
            }
            What::Many {
                kind,
                only,
                not,
                before,
                after,
                say,
            } => {
                let every = self.things(cx, *kind);
                let many = self.those(self.doc.kind(*kind)?, &every, only, not).len();
                said(self, Some(format!("{before}{many}{after}")), *say)?.is
            }
            What::First { kind, show } => {
                let k = self.doc.kind(*kind)?;
                let t = *self.things(cx, *kind).first()?;
                if !self.found(t) {
                    return None;
                }
                let it = self.item(show, k, t, &inner, false)?;
                Is::Box(Boxes::column(vec![it]))
            }
            What::Each(e) => return self.each(e, s, n, &inner),
            What::Fold { words, say, show } => {
                let fold = format!("~{words}");
                let open = self.view.unfolded.contains(&fold);
                let tap = Tap::Fold { fold };
                let line = self.folding(words.clone(), *say, open, tap, &inner);
                let mut boxes = vec![keyed(line, "line")];
                if open {
                    boxes.extend(self.bx(show, &inner).map(|b| keyed(b, "open")));
                }
                Is::Box(Boxes {
                    gap,
                    ..Boxes::column(boxes)
                })
            }
            What::When { of, show, els } => {
                let mut it = match self.is_set(cx, *of) {
                    true => self.bx(show.as_deref()?, cx)?,
                    false => self.bx(els.as_deref()?, cx)?,
                };
                // a width or a share set on the `when` is its row's to give
                it.share = it.share.or(n.share);
                it.grow = it.grow.max(n.grow);
                return Some(it);
            }
        };
        n.is = is;
        if let (Some(tap), At::Thing(t, k)) = (tap, cx.at) {
            n.tap = Some(tap);
            let mut all = vec![self.title(t, k)];
            spoken(&n, &mut all);
            // with no words in it, nothing would tell it from the thing it is in
            if all.len() == 1
                && matches!(
                    &n.tap,
                    Some(Tap::Do {
                        does: Does::Here,
                        ..
                    })
                )
            {
                all.insert(0, "I am here".into());
            }
            n.says = all.join(", ");
        }
        Some(n)
    }

    /// What a tap anywhere in a box does, where the look says that it ticks
    /// (`tap`), and whether it does more than that (`does`).
    fn tapped(&self, s: &Set, cx: &Cx<'a>) -> Option<Tap> {
        let (field, At::Thing(t, _)) = (s.tap.filter(|_| self.space.change)?, cx.at) else {
            return None;
        };
        let thing = t.id.clone();
        Some(match s.does {
            Some(does) => Tap::Do { thing, field, does },
            None => Tap::Tick {
                thing,
                field,
                on: !t.has(field),
            },
        })
    }

    pub(crate) fn face(&self, i: Option<usize>, name: &str, cx: &Cx) -> Face {
        let mut fill = colour(i.and_then(|i| self.space.members.get(i)));
        if cx.dim {
            fill = mix(fill, cx.on.bg, 0.55);
        }
        let (fill, ink) = fitted(fill);
        Face {
            letter: name.chars().next().unwrap_or('?').to_uppercase().collect(),
            fill: fill.opaque(),
            ink: ink.opaque(),
        }
    }

    fn title(&self, t: &Thing, k: &Kind) -> String {
        k.title()
            .map(|f| t.text(f.key).to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| k.name.clone())
    }

    // ---- Lists ----

    /// Whether things of this kind have a screen of their own.
    fn opens(&self, k: &Kind) -> bool {
        self.tree.open.iter().any(|(o, _)| *o == k.kind)
    }

    /// One thing, drawn: what a tap opens, or where it has no screen of its own
    /// shows the sheet of; what a drag moves and a swipe deletes.
    fn item(
        &mut self,
        show: &'a Bx,
        k: &'a Kind,
        t: &'a Thing,
        cx: &Cx<'a>,
        moves: bool,
    ) -> Option<Node> {
        let opens = self.opens(k);
        let mut n = self.bx(
            show,
            &Cx {
                at: At::Thing(t, k),
                one: true,
                gap: 0.0,
                ..*cx
            },
        )?;
        n.key = t.id.clone();
        n.thing = Some(t.id.clone());
        n.moves = moves;
        // one that is ticked wherever it is tapped goes on being so
        if matches!(n.tap, Some(Tap::Tick { .. } | Tap::Do { .. })) && show.set.tap.is_some() {
            return Some(n);
        }
        n.says = self.title(t, k);
        if opens {
            n.tap = Some(Tap::Open {
                thing: t.id.clone(),
            });
        } else if self.space.change {
            n.tap = Some(Tap::Change {
                thing: t.id.clone(),
            });
            // it is read as one, what it is called first
            let mut all = vec![n.says.clone()];
            spoken(&n, &mut all);
            n.says = all.join(", ");
        }
        Some(n)
    }

    /// Whether what the person looks for is in it, or in something under it.
    fn found(&self, t: &'a Thing) -> bool {
        if self.find.is_empty() {
            return true;
        }
        let (mut look, mut seen) = (vec![t], HashSet::new());
        while let Some(t) = look.pop() {
            if !seen.insert(&t.id) {
                continue;
            }
            if t.fields
                .iter()
                .any(|(_, v)| matches!(v, Value::Text(w) if w.to_lowercase().contains(&self.find)))
            {
                return true;
            }
            for k in &self.doc.kinds {
                look.extend(
                    self.under
                        .get(&(t.id.as_str(), k.kind))
                        .into_iter()
                        .flatten()
                        .copied(),
                );
            }
        }
        false
    }

    /// How the person has a list stand, and what they may choose for it: a list
    /// of what is in the space itself, of which nothing is left out for where it
    /// stands.
    fn stands(&mut self, e: &'a Each, k: &Kind, cx: &Cx<'a>, many: usize) -> By {
        if !matches!(cx.at, At::Space) || e.skip > 0 || e.take.is_some() {
            return By::List;
        }
        let name = k.title().is_some();
        let own = e.sort.is_none() && !e.down;
        let group = e.group.as_ref().and_then(|g| key_of(g.by));
        if many > 1 || self.view.by != By::List {
            self.sorts.name |= name;
            self.sorts.own |= own;
            // days stand by the day, and are not moved
            let days = e
                .group
                .as_ref()
                .is_some_and(|g| matches!(self.holds(k, g.by).0, Type::Day | Type::Time));
            self.sorts.groups |= own && group.is_some() && !days;
        }
        match self.view.by {
            By::Name if name => By::Name,
            By::Own if own => {
                let is = self.sorts.kinds.entry(k.kind).or_insert(group);
                // a second list of the kind stands as the first does
                *is = is.or(group);
                By::Own
            }
            _ => By::List,
        }
    }

    fn each(&mut self, e: &'a Each, s: &'a Set, mut outer: Node, cx: &Cx<'a>) -> Option<Node> {
        let k = self.doc.kind(e.kind)?;
        let finding = !self.find.is_empty();
        let every = self.things(cx, e.kind);
        // a list with nothing in it yet says how it begins, once on the screen
        if every.is_empty()
            && !finding
            && matches!(cx.at, At::Space)
            && !std::mem::replace(&mut self.bare, true)
        {
            let say = Say {
                role: Role::Body,
                ink: Some(Ink::Soft),
                italic: false,
                strong: false,
            };
            let begin = if self.space.change {
                "Nothing here yet. Begin with the + button."
            } else {
                "Nothing here yet."
            };
            outer.is = Is::Box(Boxes::column(vec![keyed(
                self.words(begin.into(), say, cx),
                "bare",
            )]));
            return Some(outer);
        }
        let by = self.stands(e, k, cx, every.len());
        let mut all = self.those(k, &every, &e.only, &e.not);
        match (by, e.sort) {
            (By::Name, _) => crate::own::by_name(k, &mut all),
            (By::Own, _) => {
                let g = e.group.as_ref().map(|g| g.by);
                let group = |t: &'a Thing| g.map_or(String::new(), |by| self.group(k, t, by));
                // among all there are, so that a thing stands where it does in every list
                let mut every = every.clone();
                self.view.own.sort(k.kind, &mut every, group);
                let place: HashMap<&str, usize> =
                    (every.iter().enumerate().map(|(i, t)| (t.id.as_str(), i))).collect();
                all.sort_by_key(|t| place[t.id.as_str()]);
            }
            (By::List, Some(by)) => self.sorted(k, by, e.down, &mut all),
            (By::List, None) if e.down => all.reverse(),
            (By::List, None) => {}
        }
        // by name they are one run, and what is finished stands in it
        let one_run = by == By::Name;
        let then = if one_run { Then::Stay } else { e.then };
        let grouped = e.group.as_ref().filter(|_| !one_run);
        // looking for a word looks through all of them
        let mut narrows = None;
        if finding {
            all.retain(|t| self.found(t));
        } else {
            all.drain(..e.skip.min(all.len()));
            narrows = self.narrows(e, k, &all, cx);
            all.retain(|t| e.filter.iter().all(|(of, _)| self.lets(k, *of, t)));
        }
        let narrowed = !finding && e.filter.iter().any(|(of, _)| self.narrow(k, *of).is_some());
        let done = |t: &Thing| e.done.is_some_and(|f| t.has(f));
        if matches!(e.then, Then::Stay | Then::Last) {
            // those in view, and no others: what is cleared, the person has seen
            let picked = grouped.and_then(|g| Some((g.by, self.view.picked.get(&k.name)?)));
            let seen = |t: &'a Thing| picked.is_none_or(|(by, p)| self.group(k, t, by) == *p);
            let shown: Vec<Id> = all
                .iter()
                .filter(|t| done(t) && seen(t))
                .map(|t| t.id.clone())
                .collect();
            self.finished.extend(shown);
        }
        if then == Then::Last {
            all.sort_by_key(|t| done(t));
        }
        if let (Some(n), false) = (e.take, finding) {
            all.truncate(n);
        }
        // On the first screen, one in the list order is not moved while the person
        // looks at another: it would move for everyone. What is in a thing is.
        let everyones = self.view.by == By::List || self.view.opened.is_some();
        let listed = e.sort.is_none() && !e.down && k.order().is_some();
        let moves = !finding
            && match by {
                By::Own => true,
                By::Name => false,
                By::List => everyones && listed && self.space.change,
            };
        let gap = self.px(s.gap.unwrap_or(3));
        let folds = matches!(then, Then::Fold | Then::Away) && !finding;
        let mut parts: Vec<Node> = Vec::new();
        if let Some(mut n) = narrows {
            self.left = self.left.saturating_sub(n.all().len());
            n.pad[2] = if grouped.is_none() { self.px(4) } else { 0.0 };
            parts.push(n);
        }
        if narrowed && all.is_empty() {
            let say = Say {
                role: Role::Body,
                ink: Some(Ink::Soft),
                italic: false,
                strong: false,
            };
            parts.push(keyed(
                self.words("There is none of these now.".into(), say, cx),
                "none",
            ));
        }

        let Some(g) = grouped else {
            let (open, put): (Vec<_>, Vec<_>) = all.into_iter().partition(|t| !(folds && done(t)));
            parts.push(keyed(self.items(e, k, open, cx, gap, moves), "list"));
            parts.extend(self.fold(e, k, put, &k.name, cx, gap));
            outer.is = Is::Box(Boxes::column(parts));
            return Some(outer);
        };

        // the groups, in the order their first things were added; what is in none comes last
        let mut groups: Vec<(String, String, Option<usize>, Vec<&Thing>)> = Vec::new();
        let mut at: HashMap<String, usize> = HashMap::new();
        let mut added = every.clone();
        let (ty, choices) = self.holds(k, g.by);
        order::as_made(&mut added);
        for t in &added {
            let is = self.group(k, t, g.by);
            at.entry(is.clone()).or_insert_with(|| {
                let v = self.value(t, g.by);
                let member = match &v {
                    Some(Value::Member(m)) => self.who(m),
                    _ => None,
                };
                let name = v.map(|v| self.said(&v, None, ty));
                groups.push((is, name.unwrap_or_default(), member, Vec::new()));
                groups.len() - 1
            });
        }
        for t in &all {
            groups[at[&self.group(k, t, g.by)]].3.push(t);
        }
        // days in their order, and so what may only be one of so many
        groups.sort_by_cached_key(|(is, ..)| {
            let place = match ty {
                Type::Day | Type::Time => {
                    let day: i64 = is.parse().unwrap_or(0);
                    if e.down {
                        -day
                    } else {
                        day
                    }
                }
                _ => {
                    let at = choices.iter().position(|c| c == is);
                    at.unwrap_or(choices.len()) as i64
                }
            };
            (is.is_empty(), place)
        });
        let of = key_of(g.by).filter(|_| by == By::Own && !matches!(ty, Type::Day | Type::Time));
        if let Some(f) = of {
            let mut names: Vec<String> = groups.iter().map(|g| g.0.clone()).collect();
            self.view.own.sort_groups(k.kind, f, &mut names);
            let place = |is: &str| names.iter().position(|n| n == is);
            groups.sort_by_key(|(is, ..)| (is.is_empty(), place(is)));
        }
        let picked = self
            .view
            .picked
            .get(&k.name)
            .filter(|p| at.contains_key(*p))
            .cloned();
        let mut put_away = Vec::new();
        let mut boxes = Vec::new();
        for (is, name, member, things) in &groups {
            if things.is_empty() || picked.as_ref().is_some_and(|p| p != is) {
                continue;
            }
            let (open, put): (Vec<_>, Vec<_>) =
                things.iter().copied().partition(|t| !(folds && done(t)));
            if then == Then::Away && folds {
                put_away.extend(put.iter().copied());
                if open.is_empty() {
                    continue;
                }
            }
            let mut card = Node::new(Is::default());
            let head = Cx {
                at: At::Group {
                    of: things,
                    name,
                    member: *member,
                },
                ..*cx
            };
            // `things` lives as long as this turn of the loop, and so does what is drawn of it
            let (mut inside, inner) =
                self.head(g, &mut card, &head, (is, name), k, picked.is_some());
            let on = Cx {
                on: inner,
                room: cx.room,
                ..*cx
            };
            inside.push(keyed(self.items(e, k, open, &on, gap, moves), "list"));
            if then == Then::Fold {
                inside.extend(self.fold(e, k, put, &format!("{}/{is}", k.name), &on, gap));
            }
            card.is = Is::Box(Boxes {
                gap: self.px(1),
                ..Boxes::column(inside)
            });
            if let Some(f) = of.filter(|_| moves && picked.is_none() && !name.is_empty()) {
                card.group = Some(format!("{}/{f}/{is}", k.kind));
                card.moves = true;
                card.says = name.clone();
            }
            boxes.push(keyed(card, format!("group {is}")));
        }
        // one in the person's hand is already where it would go
        if let Some((id, to)) = &self.view.held {
            if let Some(from) = boxes.iter().position(|b| b.group.as_ref() == Some(id)) {
                let most = boxes.iter().filter(|b| b.group.is_some()).count() - 1;
                let b = boxes.remove(from);
                boxes.insert((*to).min(most), b);
            }
        }
        let many = boxes.len().max(1);
        let fit = ((cx.room / (SIDE * self.text())) as usize).clamp(1, 4);
        let across = self.px(g.gap);
        let mut grid = Boxes {
            gap: across,
            ..Boxes::column(boxes)
        };
        if g.side && fit > 1 && many > 1 {
            grid.lay = Lay::Grid(many.min(fit) as u32);
            grid.gap = across.max(24.0);
            grid.align = Align::Start;
        }
        parts.push(keyed(Node::new(Is::Box(grid)), "groups"));
        if picked.is_some() {
            let tap = Tap::Pick {
                kind: k.name.clone(),
                group: None,
            };
            parts.push(keyed(self.line("Show all".into(), false, tap, cx), "all"));
        }
        parts.extend(self.fold(e, k, put_away, &k.name, cx, gap));
        outer.is = Is::Box(Boxes {
            gap: if then == Then::Away {
                self.px(3)
            } else {
                across
            },
            ..Boxes::column(parts)
        });
        Some(outer)
    }

    /// A group's card and head, and what its things then stand on.
    fn head(
        &mut self,
        g: &'a Grouped,
        card: &mut Node,
        cx: &Cx<'_>,
        (is, name): (&str, &str),
        k: &Kind,
        picked: bool,
    ) -> (Vec<Node>, Ground) {
        // drawn by a copy of this drawing, which knows of no things but the group's
        let At::Group { of, member, .. } = cx.at else {
            return (Vec::new(), cx.on);
        };
        let mut d = Draw {
            under: HashMap::new(),
            find: String::new(),
            finished: Vec::new(),
            sorts: Sorts::default(),
            ..*self
        };
        let cx = Cx {
            at: At::Group { of, name, member },
            on: cx.on,
            centre: false,
            dim: false,
            one: false,
            gap: 0.0,
            room: cx.room,
        };
        let inner = d.dress(card, &g.card, &cx);
        let head = match name {
            "" => None,
            _ => g.head.as_ref().and_then(|h| d.bx(h, &inner)),
        };
        self.left = d.left;
        let on = inner.on;
        let head = head.map(|mut h| {
            h.key = "head".into();
            h.says = name.to_owned();
            h.tap = Some(Tap::Pick {
                kind: k.name.clone(),
                group: (!picked).then(|| is.to_owned()),
            });
            h
        });
        (head.into_iter().collect(), on)
    }

    fn items(
        &mut self,
        e: &'a Each,
        k: &'a Kind,
        mut all: Vec<&'a Thing>,
        cx: &Cx<'a>,
        gap: f32,
        moves: bool,
    ) -> Node {
        // one in the person's hand is already where it would go
        if let (Some((id, to)), true) = (&self.view.held, moves) {
            if let Some(from) = all.iter().position(|t| t.id == *id) {
                let t = all.remove(from);
                all.insert((*to).min(all.len()), t);
            }
        }
        let mut boxes = Vec::with_capacity(all.len());
        for (i, t) in all.iter().enumerate() {
            if self.left == 0 {
                self.cut += all.len() - i;
                let more = Say {
                    role: Role::Small,
                    ink: Some(Ink::Soft),
                    italic: false,
                    strong: true,
                };
                boxes.push(keyed(
                    self.words(format!("{} more are not shown", all.len() - i), more, cx),
                    "more",
                ));
                break;
            }
            let Some(n) = self.item(&e.show, k, t, cx, moves) else {
                continue;
            };
            if !e.numbers {
                boxes.push(n);
                continue;
            }
            let title = self.font(Say {
                role: Role::Title,
                ink: None,
                italic: false,
                strong: false,
            });
            let mut num = self.words(
                (i + 1).to_string(),
                Say {
                    role: Role::Title,
                    ink: Some(Ink::Colour),
                    italic: false,
                    strong: false,
                },
                cx,
            );
            num.share = Some((0.0, -title.size * if all.len() < 10 { 1.35 } else { 1.7 }));
            let (key, thing) = (n.key.clone(), n.thing.clone());
            let mut it = n;
            it.thing = None;
            it.key = "it".into();
            it.grow = 1.0;
            it.pad[0] += 2.0;
            let (says, tap) = (it.says.clone(), it.tap.take());
            let mut row = Node::new(Is::Box(Boxes {
                align: Align::Stretch,
                ..Boxes::row(vec![keyed(num, "number"), it], self.px(2))
            }));
            (row.key, row.thing, row.moves, row.says, row.tap) = (key, thing, moves, says, tap);
            boxes.push(row);
        }
        let lay = if e.columns > 1 {
            Lay::Grid(e.columns)
        } else {
            Lay::Column
        };
        Node::new(Is::Box(Boxes {
            lay,
            gap,
            list: true,
            ..Boxes::column(boxes)
        }))
    }

    /// The line finished things are put away behind, and they too when it is open.
    fn fold(
        &mut self,
        e: &'a Each,
        k: &'a Kind,
        put: Vec<&'a Thing>,
        fold: &str,
        cx: &Cx<'a>,
        gap: f32,
    ) -> Vec<Node> {
        if put.is_empty() {
            return Vec::new();
        }
        let open = self.view.unfolded.contains(fold);
        let line = self.line(
            format!("{} done", put.len()),
            open,
            Tap::Fold {
                fold: fold.to_owned(),
            },
            cx,
        );
        let mut out = vec![keyed(line, format!("fold {fold}"))];
        if open {
            out.push(keyed(
                self.items(e, k, put, cx, gap, false),
                format!("put {fold}"),
            ));
        }
        out
    }

    fn line(&self, words: String, open: bool, tap: Tap, cx: &Cx) -> Node {
        let say = Say {
            role: Role::Small,
            ink: Some(Ink::Soft),
            italic: false,
            strong: true,
        };
        self.folding(words, say, open, tap, cx)
    }

    fn folding(&self, words: String, say: Say, open: bool, tap: Tap, cx: &Cx) -> Node {
        let size = 16.0 * self.text();
        let arrow = Node::new(Is::Arrow {
            open,
            size,
            colour: cx.on.soft.opaque(),
        });
        let mut n = Node::new(Is::Box(Boxes::row(
            vec![
                keyed(arrow, "arrow"),
                keyed(self.words(words.clone(), say, cx), "words"),
            ],
            8.0,
        )));
        n.pad = [self.px(3), 0.0, self.px(3), 0.0];
        n.says = words;
        n.tap = Some(tap);
        n
    }
}

/// The key of the field a list is in groups by.
fn key_of(by: Of) -> Option<u64> {
    match by {
        Of::Field(f) => Some(f),
        Of::By => Some(BY),
        Of::Group | Of::Any(_) => None,
    }
}

/// Which group a thing is in by a field, or by who made it.
pub(crate) fn group(k: &Kind, t: &Thing, by: u64, zone: &Zone) -> String {
    if by == BY {
        return t.by.clone();
    }
    let ty = k.fields.iter().find(|f| f.key == by).map(|f| f.ty);
    match t.get(by) {
        Some(Value::Number(n)) if ty == Some(Type::Time) => zone.day(*n).0.to_string(),
        Some(Value::Number(n)) if ty == Some(Type::Day) => n.to_string(),
        _ if !t.has(by) => String::new(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Member(m)) => m.clone(),
        Some(Value::Yes(b)) => if *b { "yes" } else { "no" }.into(),
        Some(Value::Text(s)) => s.clone(),
        Some(Value::File(_)) | None => String::new(),
    }
}

/// `c` under so much black, as a screen lays one on the other.
fn mix_black(c: Rgb, part: f32) -> Rgb {
    let f = |v: u8| (v as f32 * (1.0 - part)).round() as u8;
    Rgb(f(c.0), f(c.1), f(c.2))
}
