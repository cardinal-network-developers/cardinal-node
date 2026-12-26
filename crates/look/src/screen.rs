//! What the library answers. Every number is final: a window multiplies
//! nothing, mixes no colour and chooses no word. All of it goes through serde,
//! so it can cross to a window in another language.

use crate::{Id, Link, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// `0xAARRGGBB`.
pub type Colour = u32;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Screen {
    pub root: Node,
    /// How far down the screen begins, so that the window's bar lies over
    /// nothing but what the look leaves free at its top.
    pub down: i32,
    pub paper: Colour,
    /// The look's colours and voices, for what the window draws of its own:
    /// the sheet a new thing is made on, its bar and its messages.
    pub theme: Theme,
    /// The colour of buttons that stand on the top left and the top right corner.
    pub corners: (Colour, Colour),
    pub add: Option<Add>,
    /// The finished things that stay in view on this screen, which may all be
    /// cleared at once. Those a list puts away are in nobody's way, and are had
    /// again by their names.
    pub finished: Vec<Id>,
    /// How many things were left out, so that drawing stays within its bound.
    pub cut: usize,
    /// For the session, and no part of what is drawn.
    #[serde(default, skip_serializing_if = "Sorts::none")]
    pub sorts: Sorts,
}

/// How this person may have the lists on this screen stand for themselves: by
/// name, and as they put them.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Sorts {
    pub name: bool,
    pub own: bool,
    /// In an order of their own, there are groups they may move too.
    pub groups: bool,
    /// The kinds that stand in their order, each with the field it is in groups by.
    pub kinds: BTreeMap<u64, Option<u64>>,
}

impl Sorts {
    fn none(&self) -> bool {
        *self == Sorts::default()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Theme {
    pub dark: bool,
    pub ink: Colour,
    pub soft: Colour,
    pub hair: Colour,
    pub accent: Colour,
    pub tint: Colour,
    pub card: Colour,
    /// The look's colour with its words, for a button.
    pub strong: Colour,
    pub on_strong: Colour,
    pub corner: f32,
    pub title: Font,
    pub body: Font,
    pub small: Font,
}

/// The button for a new thing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Add {
    pub at: AddAt,
    /// The kinds that can be made here, and what they go in.
    pub kinds: Vec<u64>,
    pub within: Id,
    pub fill: Colour,
    pub ink: Colour,
    pub corner: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AddAt {
    Left,
    Right,
    Bar,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Node {
    /// Tells it from the others in the same box, and stays when it moves.
    pub key: String,
    /// Where it stands in the box it is in.
    pub at: Rect,
    /// Inside its edge: top, right, bottom, left.
    pub pad: [f32; 4],
    /// Its part of what a row (or a tall column) has left over; 0 takes what it needs.
    pub grow: f32,
    /// A fixed part of the row's width, and how much to take off it for the gaps.
    pub share: Option<(f32, f32)>,
    /// Width for height, where it has a shape.
    pub ratio: Option<f32>,
    /// No wider than this, and then in the middle.
    pub most: Option<f32>,
    /// At least as high as the screen.
    pub tall: bool,
    pub fill: Option<Colour>,
    pub corner: f32,
    pub line: Option<Line>,
    pub lift: bool,
    /// How much of it shows, 1 being all. Never on words, which fade by their colour.
    pub fade: f32,
    /// It reaches the top edge of the screen, so its fill goes on under the window's own bar.
    pub top: bool,
    pub tap: Option<Tap>,
    /// The thing this box is, where it is one of a list.
    pub thing: Option<Id>,
    /// The person may move it among its neighbours.
    pub moves: bool,
    /// Where it is a group they may move, that group, to be lifted by as a thing
    /// is by its own id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// What a screen reader says for it, where its own words are not enough.
    pub says: String,
    pub is: Is,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Line {
    pub side: Side,
    pub width: f32,
    pub colour: Colour,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Below,
    Above,
    Around,
    Left,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Is {
    Box(Boxes),
    Picture {
        file: Id,
        round: bool,
    },
    Words(Words),
    /// Members, one or some, each over the last and `step` from it.
    Faces {
        faces: Vec<Face>,
        size: f32,
        step: f32,
        ring: Colour,
    },
    Tick {
        on: bool,
        size: f32,
        corner: f32,
        edge: Colour,
        fill: Colour,
        mark: Colour,
    },
    Bar {
        part: f32,
        high: f32,
        fill: Colour,
        back: Colour,
    },
    Ring {
        part: f32,
        size: f32,
        fill: Colour,
        back: Colour,
    },
    /// The arrow before a fold: down when it is open.
    Arrow {
        open: bool,
        size: f32,
        colour: Colour,
    },
}

impl Default for Is {
    fn default() -> Is {
        Is::Box(Boxes::default())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Boxes {
    pub lay: Lay,
    /// Between them, along; and across, for a grid.
    pub gap: f32,
    pub align: Align,
    pub spread: Spread,
    pub wrap: bool,
    /// A picture behind them all, darkened where they are.
    pub behind: Option<Behind>,
    /// It is a list, and each of these one of it.
    pub list: bool,
    pub boxes: Vec<Node>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lay {
    #[default]
    Column,
    Row,
    /// So many of the same width beside each other.
    Grid(u32),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Align {
    Start,
    Centre,
    End,
    #[default]
    Stretch,
    Words,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Spread {
    #[default]
    Start,
    Centre,
    End,
    Apart,
}

/// The picture under some boxes. Where they stand, black covers at least
/// `veil` of it, and beyond them it fades out: `stops` say how far down and
/// how black.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Behind {
    pub file: Id,
    pub veil: f32,
    pub stops: [(f32, f32); 4],
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Words {
    pub text: String,
    pub font: Font,
    pub colour: Colour,
    /// At most so many lines; 0 is as many as it takes.
    pub lines: u32,
    pub centre: bool,
    pub strike: bool,
    /// Break it so that its lines are of a length.
    pub even: bool,
    /// What in it can be tapped by itself, and goes to the device's own
    /// program for such: where one thing has the screen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Link>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Font {
    pub family: String,
    pub size: f32,
    pub weight: u32,
    /// From one line to the next.
    pub line: f32,
    /// Added between letters.
    pub space: f32,
    pub italic: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Face {
    pub letter: String,
    pub fill: Colour,
    pub ink: Colour,
}

/// What a tap does beyond ticking the one thing it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Does {
    /// Be done with going round: tick all that goes round with this.
    Past,
    /// One back: untick the one before this.
    Back,
    /// I am here: tick all before this, and untick it and all after it.
    Here,
}

/// What a tap does. What a look shows is the look's; this never is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Tap {
    Tick {
        thing: Id,
        field: u64,
        on: bool,
    },
    /// Tick or untick several, by where this one stands among its like.
    Do {
        thing: Id,
        field: u64,
        does: Does,
    },
    /// Show the thing's sheet, where all of it is changed, or it is deleted.
    Change {
        thing: Id,
    },
    Open {
        thing: Id,
    },
    /// Open a file that is no picture, as it is, with whatever program the
    /// device has for such.
    File {
        file: Id,
    },
    Fold {
        fold: String,
    },
    /// Show only this group of a kind, or with none, all of them again.
    Pick {
        kind: String,
        group: Option<String>,
    },
    /// Show the choices there are in a field to narrow a list by, or put them away.
    Choose {
        kind: u64,
        field: u64,
    },
    /// Show only those of a kind with this in the field, or with none, all of them again.
    Narrow {
        kind: u64,
        field: u64,
        to: Option<Value>,
    },
}

impl Node {
    pub fn new(is: Is) -> Node {
        Node {
            fade: 1.0,
            is,
            ..Node::default()
        }
    }

    pub fn boxes(&self) -> &[Node] {
        match &self.is {
            Is::Box(b) => &b.boxes,
            _ => &[],
        }
    }

    /// This box and every one inside it.
    pub fn all(&self) -> Vec<&Node> {
        let mut out = vec![self];
        let mut at = 0;
        while at < out.len() {
            out.extend(out[at].boxes());
            at += 1;
        }
        out
    }
}
