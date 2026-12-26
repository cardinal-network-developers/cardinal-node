//! Where each box of a screen stands. Rows and their shares, columns, lines
//! that wrap, grids and shapes are worked out here, the same for every window;
//! a window is only asked how large words are in its fonts, twice: first how
//! wide they would be, and then how high they are in the width they got.

use crate::screen::*;
use crate::Id;
use std::collections::hash_map::{DefaultHasher, HashMap};
use std::hash::{Hash, Hasher};

/// Each of several faces lies over the last by this much of its size.
const OVER: f32 = 0.27;
/// So many sizes of words are remembered from one drawing to the next.
const KEPT: usize = 40_000;

/// How large some words are.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Size {
    pub width: i32,
    /// The width of the longest word, where no width is given.
    pub word: i32,
    pub height: i32,
    /// Where their first line stands, from the top.
    pub base: i32,
}

/// What only a window knows. It answers one size for each of the words it is
/// asked about, broken to lines in the width given or, without one, all on
/// one line.
pub type Measure<'a> = dyn FnMut(&[(&Words, Option<i32>)]) -> Vec<Size> + 'a;

/// The sizes words had, so that a drawing asks only for what is new in it.
#[derive(Default)]
pub struct Sizes(HashMap<u64, Size>);

impl Sizes {
    fn of(&mut self, words: Vec<(&Words, Option<i32>)>, by: &mut Measure) -> Vec<Size> {
        let name = |(w, wide): &(&Words, Option<i32>)| {
            let mut h = DefaultHasher::new();
            let f = &w.font;
            (
                &w.text,
                w.lines,
                wide,
                &f.family,
                f.size.to_bits(),
                f.weight,
                f.line.to_bits(),
                f.space.to_bits(),
                f.italic,
            )
                .hash(&mut h);
            h.finish()
        };
        let names: Vec<u64> = words.iter().map(name).collect();
        if self.0.len() > KEPT {
            self.0.clear();
        }
        let new: Vec<usize> = (0..words.len())
            .filter(|i| !self.0.contains_key(&names[*i]))
            .collect();
        if !new.is_empty() {
            let all: Vec<_> = new.iter().map(|i| words[*i]).collect();
            let sizes = by(&all);
            self.0.extend(new.iter().map(|i| names[*i]).zip(sizes));
        }
        names
            .iter()
            .map(|n| self.0.get(n).copied().unwrap_or_default())
            .collect()
    }
}

/// What is known of a box on the way: how wide it must be and would be, how
/// wide it is made, and how high it then is.
#[derive(Default)]
struct Box_ {
    least: i32,
    /// The same as one of several columns, where its pictures can be seen too.
    column: i32,
    usual: i32,
    word: i32,
    wide: i32,
    high: i32,
    /// Where its first line of words stands, or -1.
    base: i32,
    boxes: Vec<Box_>,
}

impl Box_ {
    /// It is never made narrower than it must be, though its place may be.
    fn width(&self) -> i32 {
        self.wide.max(self.least)
    }
}

/// Puts everything in `root` in its place on a screen `width` wide, of which
/// `height` is seen at once.
pub fn lay(root: &mut Node, width: i32, height: i32, sizes: &mut Sizes, by: &mut Measure) {
    let mut words = Vec::new();
    each_words(root, None, &mut words);
    let mut got = sizes.of(words, by);
    let mut b = across(root, &mut got.iter().copied());
    b.wide = width;
    widen(root, &mut b);
    let mut words = Vec::new();
    each_words(root, Some(&b), &mut words);
    // only those that do not fit on their one line are asked about again
    let broken: Vec<usize> = (0..got.len())
        .filter(|i| words[*i].1 < Some(got[*i].width))
        .collect();
    let again = sizes.of(broken.iter().map(|i| words[*i]).collect(), by);
    broken.into_iter().zip(again).for_each(|(i, s)| got[i] = s);
    down(root, &mut b, height, &mut got.into_iter());
    root.at = Rect {
        x: 0,
        y: 0,
        w: b.width(),
        h: b.high,
    };
    place(root, &b);
}

fn sides(n: &Node) -> i32 {
    (n.pad[1] + n.pad[3]) as i32
}

fn each_words<'a>(n: &'a Node, wide: Option<&Box_>, out: &mut Vec<(&'a Words, Option<i32>)>) {
    if let Is::Words(w) = &n.is {
        out.push((w, wide.map(|b| (b.width() - sides(n)).max(1))));
    }
    for (i, k) in n.boxes().iter().enumerate() {
        each_words(k, wide.map(|b| &b.boxes[i]), out);
    }
}

fn across(n: &Node, words: &mut dyn Iterator<Item = Size>) -> Box_ {
    let mut out = Box_::default();
    let (least, column, usual) = match &n.is {
        Is::Words(w) => {
            let s = words.next().unwrap_or_default();
            out.word = s.word;
            // its longest word, unless that is very long
            let least = s
                .width
                .min(s.word)
                .min((w.font.size * 5.0).min(140.0) as i32);
            (least, least, s.width)
        }
        Is::Picture { .. } => (0, 40, 120),
        Is::Faces {
            faces, size, step, ..
        } => {
            let w = (size + (faces.len().max(1) - 1) as f32 * step).ceil() as i32;
            (w, w, w)
        }
        Is::Tick { size, .. } | Is::Ring { size, .. } | Is::Arrow { size, .. } => {
            (*size as i32, *size as i32, *size as i32)
        }
        Is::Bar { .. } => (20, 20, 20),
        Is::Box(b) => {
            out.boxes = b.boxes.iter().map(|k| across(k, words)).collect();
            let gaps = b.gap as i32 * (out.boxes.len() as i32 - 1).max(0);
            let sum = |f: fn(&Box_) -> i32| out.boxes.iter().map(f).sum::<i32>();
            let most = |f: fn(&Box_) -> i32| out.boxes.iter().map(f).max().unwrap_or(0);
            match b.lay {
                Lay::Row if b.wrap => (
                    most(|k| k.least),
                    most(|k| k.column),
                    gaps + sum(|k| k.usual),
                ),
                Lay::Row => (
                    gaps + sum(|k| k.least),
                    gaps + sum(|k| k.column),
                    gaps + sum(|k| k.usual),
                ),
                Lay::Column => (most(|k| k.least), most(|k| k.column), most(|k| k.usual)),
                // it may come down to one column
                Lay::Grid(c) => (
                    most(|k| k.least),
                    most(|k| k.column),
                    most(|k| k.usual) * c as i32 + b.gap as i32 * (c as i32 - 1),
                ),
            }
        }
    };
    out.least = least + sides(n);
    out.column = column + sides(n);
    out.usual = (usual + sides(n)).max(out.least);
    out
}

/// Gives each box in `n` its width. A title whose longest word is wider than
/// that is written smaller, and not broken in the word.
fn widen(n: &mut Node, b: &mut Box_) {
    let w = (b.width() - sides(n)).max(0);
    let boxes = match &mut n.is {
        Is::Words(t) if t.even && w > 0 && w < b.word => {
            let by = (w as f32 / b.word as f32 * 0.98).max(0.4);
            (t.font.size, t.font.line, t.font.space) =
                (t.font.size * by, t.font.line * by, t.font.space * by);
            return;
        }
        Is::Box(boxes) => boxes,
        _ => return,
    };
    let gap = boxes.gap as i32;
    match boxes.lay {
        Lay::Column => {
            for (k, b) in boxes.boxes.iter().zip(&mut b.boxes) {
                let most = k.most.map_or(w, |m| w.min(m as i32));
                let fits = matches!(boxes.align, Align::Start | Align::Centre | Align::End)
                    && k.most.is_none();
                b.wide = if fits { most.min(b.usual) } else { most };
            }
        }
        Lay::Row => {
            let mut from = 0;
            for many in lines(boxes, &b.boxes, w) {
                share(
                    &boxes.boxes[from..from + many],
                    &mut b.boxes[from..from + many],
                    gap,
                    w,
                );
                from += many;
            }
        }
        Lay::Grid(most) => {
            // as many of them as fit, and the others go below
            let need = b.boxes.iter().map(|k| k.column).max().unwrap_or(0) + gap;
            let c = ((w + gap) / need.max(1)).clamp(1, most as i32);
            boxes.lay = Lay::Grid(c as u32);
            let from = |i: i32| (w + gap) * i / c;
            for (i, b) in b.boxes.iter_mut().enumerate() {
                let i = i as i32 % c;
                b.wide = from(i + 1) - from(i) - gap;
            }
        }
    }
    boxes
        .boxes
        .iter_mut()
        .zip(&mut b.boxes)
        .for_each(|(k, b)| widen(k, b));
}

/// How many stand on each line of a row `w` wide: all, where it does not wrap.
fn lines(row: &Boxes, all: &[Box_], w: i32) -> Vec<usize> {
    if !row.wrap {
        return vec![all.len()];
    }
    let (mut out, mut x) = (Vec::new(), 0);
    for b in all {
        let need = b.usual.min(w);
        match out.last_mut() {
            Some(n) if x + need <= w => *n += 1,
            _ => {
                out.push(1);
                x = 0;
            }
        }
        x += need + row.gap as i32;
    }
    out
}

/// How wide each in a row is: a share it was given, what it needs, or a part
/// of what is left; and where they do not fit, all that may give way do.
fn share(all: &[Node], out: &mut [Box_], gap: i32, w: i32) {
    let room = w - gap * (all.len() as i32 - 1).max(0);
    let grows = |n: &Node| n.grow > 0.0 && n.share.is_none();
    for (n, b) in all.iter().zip(out.iter_mut()) {
        b.wide = match n.share {
            Some((part, less)) => (part * w as f32 - less).round() as i32,
            None if n.grow > 0.0 => 0,
            None => b.usual,
        };
    }
    let spare = room - out.iter().map(|b| b.wide).sum::<i32>();
    if let (Some(last), true) = (all.iter().rposition(grows), spare > 0) {
        let parts: f32 = all.iter().filter(|n| grows(n)).map(|n| n.grow).sum();
        let mut left = spare;
        for i in (0..all.len()).filter(|i| grows(&all[*i])) {
            let more = if i == last {
                left
            } else {
                (spare as f32 * all[i].grow / parts) as i32
            };
            out[i].wide += more;
            left -= more;
        }
    }
    // those that would be too narrow take it from those that have more: first
    // from those with a share, so that what comes after them stays in line
    for shares in [true, false, false, false] {
        let least: Vec<i32> = all
            .iter()
            .zip(out.iter())
            .map(|(n, b)| {
                if n.grow > 0.0 {
                    b.least.max((w / 4).min(b.usual))
                } else {
                    b.least
                }
            })
            .collect();
        out.iter_mut()
            .zip(&least)
            .for_each(|(b, l)| b.wide = b.wide.max((*l).min(room)));
        let over = out.iter().map(|b| b.wide).sum::<i32>() - room;
        let give: Vec<i32> = out
            .iter()
            .zip(&least)
            .zip(all)
            .map(|((b, l), n)| {
                if shares && n.share.is_none() {
                    0
                } else {
                    (b.wide - l).max(0)
                }
            })
            .collect();
        let sum = give.iter().sum::<i32>();
        if over <= 0 || sum == 0 {
            continue;
        }
        for (b, g) in out.iter_mut().zip(give) {
            b.wide -= (g as i64 * over.min(sum) as i64 / sum as i64) as i32 + (g > 0) as i32;
        }
    }
}

/// How high each box is by what is in it, and where its first line stands.
fn down(n: &Node, b: &mut Box_, seen: i32, words: &mut dyn Iterator<Item = Size>) {
    let (top, bottom) = (n.pad[0] as i32, n.pad[2] as i32);
    b.base = -1;
    let high = match &n.is {
        Is::Words(_) => {
            let s = words.next().unwrap_or_default();
            b.base = top + s.base;
            s.height
        }
        Is::Picture { .. } => 0,
        Is::Faces { size, .. }
        | Is::Tick { size, .. }
        | Is::Ring { size, .. }
        | Is::Arrow { size, .. } => *size as i32,
        Is::Bar { high, .. } => *high as i32,
        Is::Box(boxes) => {
            boxes
                .boxes
                .iter()
                .zip(&mut b.boxes)
                .for_each(|(k, b)| down(k, b, seen, words));
            stand(n, boxes, b, None).0
        }
    };
    b.high = high + top + bottom;
    if let Some(ratio) = n.ratio {
        b.high = b.high.max((b.width() as f32 / ratio).round() as i32);
    }
    if n.tall {
        b.high = b.high.max(seen);
    }
    if let (Is::Box(boxes), Some(base)) =
        (&n.is, b.boxes.first().map(|k| k.base).filter(|b| *b >= 0))
    {
        // with its height known by its shape, those in it have that to stand in
        let room = (n.ratio.is_some() || n.tall).then_some(b.high);
        b.base = stand(n, boxes, b, room)
            .1
            .first()
            .map_or(-1, |r| r.y + base);
    }
}

fn place(n: &mut Node, b: &Box_) {
    let Is::Box(boxes) = &n.is else { return };
    let rects = stand(n, boxes, b, Some(n.at.h)).1;
    let (top, end) = (
        rects.first().map_or(0, |r| r.y),
        rects.last().map_or(0, |r| r.y + r.h),
    );
    let high = n.at.h;
    let Is::Box(boxes) = &mut n.is else { return };
    if let Some(p) = &mut boxes.behind {
        p.stops = veil(p.veil, top as f32, end as f32, high.max(1) as f32);
    }
    for ((k, b), r) in boxes.boxes.iter_mut().zip(&b.boxes).zip(rects) {
        k.at = Rect { w: b.width(), ..r };
        place(k, b);
    }
}

/// Where those in a box stand when it is `high` high, if that is known, and
/// how high they are together.
fn stand(n: &Node, b: &Boxes, of: &Box_, high: Option<i32>) -> (i32, Vec<Rect>) {
    let [top, right, bottom, left] = n.pad.map(|p| p as i32);
    let (w, gap) = ((of.width() - left - right).max(0), b.gap as i32);
    let room = high.map(|h| h - top - bottom);
    let mut out = Vec::with_capacity(of.boxes.len());
    let mut y = 0;
    match b.lay {
        Lay::Column => {
            y = column(b, &of.boxes, w, room, &mut out);
        }
        Lay::Row => {
            let mut from = 0;
            for many in lines(b, &of.boxes, w) {
                y += row(
                    b,
                    &of.boxes[from..from + many],
                    w,
                    room.filter(|_| !b.wrap),
                    y,
                    &mut out,
                ) + gap;
                from += many;
            }
            y = (y - gap).max(0);
        }
        Lay::Grid(c) => {
            for line in of.boxes.chunks(c as usize) {
                let tall = line.iter().map(|k| k.high).max().unwrap_or(0);
                let from = |i: usize| (w + gap) * i as i32 / c as i32;
                out.extend(line.iter().enumerate().map(|(i, k)| Rect {
                    x: from(i),
                    y,
                    w: k.wide,
                    h: if b.align == Align::Start {
                        k.high
                    } else {
                        tall
                    },
                }));
                y += tall + gap;
            }
            y = (y - gap).max(0);
        }
    }
    out.iter_mut()
        .for_each(|r| (r.x, r.y) = (r.x + left, r.y + top));
    (y, out)
}

/// Boxes under each other.
fn column(b: &Boxes, all: &[Box_], w: i32, room: Option<i32>, out: &mut Vec<Rect>) -> i32 {
    let mut y = 0;
    for (k, n) in all.iter().zip(&b.boxes) {
        let x = match b.align {
            Align::Centre => (w - k.wide) / 2,
            Align::End => w - k.wide,
            _ if n.most.is_some() => (w - k.wide) / 2,
            _ => 0,
        };
        out.push(Rect {
            x,
            y,
            w: k.wide,
            h: k.high,
        });
        y += k.high + b.gap as i32;
    }
    let total = (y - b.gap as i32).max(0);
    let spare = room.map_or(0, |r| r - total).max(0);
    let grow: f32 = b.boxes.iter().map(|n| n.grow).sum();
    let last = all.len() as i32 - 1;
    let mut lower = match b.spread {
        _ if grow > 0.0 => 0,
        Spread::Centre => spare / 2,
        Spread::End => spare,
        _ => 0,
    };
    for (i, (r, n)) in out.iter_mut().zip(&b.boxes).enumerate() {
        r.y += lower;
        if grow > 0.0 {
            let more = (spare as f32 * n.grow / grow) as i32;
            r.h += more;
            lower += more;
        } else if b.spread == Spread::Apart && last > 0 {
            r.y += spare * i as i32 / last;
        }
    }
    total
}

/// Boxes beside each other, their line's top at `y`.
fn row(b: &Boxes, all: &[Box_], w: i32, room: Option<i32>, y: i32, out: &mut Vec<Rect>) -> i32 {
    let line = all.iter().map(|k| k.base).max().unwrap_or(-1);
    let drop = |k: &Box_| {
        if b.align == Align::Words && k.base >= 0 {
            line - k.base
        } else {
            0
        }
    };
    let high = all.iter().map(|k| k.high + drop(k)).max().unwrap_or(0);
    let tall = room.unwrap_or(high).max(high);
    let (count, gap) = (all.len() as i32, b.gap as i32);
    let spare = (w - all.iter().map(|k| k.wide).sum::<i32>() - gap * (count - 1).max(0)).max(0);
    let mut x = match b.spread {
        Spread::Centre => spare / 2,
        Spread::End => spare,
        _ => 0,
    };
    for k in all {
        let (dy, h) = match b.align {
            Align::Stretch => (0, tall),
            Align::Centre => ((tall - k.high) / 2, k.high),
            Align::End => (tall - k.high, k.high),
            Align::Start => (0, k.high),
            Align::Words => (drop(k), k.high),
        };
        out.push(Rect {
            x,
            y: y + dy,
            w: k.wide,
            h,
        });
        x += k.wide
            + gap
            + if b.spread == Spread::Apart && count > 1 {
                spare / (count - 1)
            } else {
                0
            };
    }
    high
}

/// Black over a picture where words are, from `top` to `end`: all `part` of it
/// from the edge the words are at to their far end, a little more at the edge,
/// and gone beyond. Each is how far down, and how black.
fn veil(part: f32, top: f32, end: f32, high: f32) -> [(f32, f32); 4] {
    let at = |y: f32| (y / high).clamp(0.0, 1.0);
    let (fade, deep) = (high * 0.35, (part + 0.18).min(1.0));
    if (top - (high - end)).abs() < 8.0 {
        [0.0, 0.3, 0.7, 1.0].map(|y| (y, part))
    } else if top <= high - end {
        [
            (0.0, deep),
            (at(end + 6.0), part),
            (at(end + 6.0 + fade), 0.0),
            (1.0, 0.0),
        ]
    } else {
        [
            (0.0, 0.0),
            (at(top - 6.0 - fade), 0.0),
            (at(top - 6.0), part),
            (1.0, deep),
        ]
    }
}

pub(crate) fn step(size: f32) -> f32 {
    size * (1.0 - OVER)
}

/// How far from the top the first thing to be seen is, all the way across: so
/// much of a window's bar may lie over the screen.
pub(crate) fn free(n: &Node, edge: bool) -> f32 {
    let Is::Box(b) = &n.is else {
        return if edge || n.fill.is_none() {
            n.pad[0]
        } else {
            0.0
        };
    };
    if b.behind.is_some() || n.line.is_some() || n.corner > 0.0 || n.fill.is_some() && !edge {
        return 0.0;
    }
    let first = if b.lay == Lay::Column {
        1
    } else {
        b.boxes.len()
    };
    n.pad[0]
        + b.boxes
            .iter()
            .take(first)
            .map(|k| free(k, edge && n.pad[0] == 0.0))
            .reduce(f32::min)
            .unwrap_or(0.0)
}

impl Node {
    /// This box with only what is in it between `from` and `to`, and the things
    /// and groups of `keep` wherever they are. The rest of a long list need not be made
    /// until it comes near the window.
    pub fn near(&self, from: i32, to: i32, keep: &[Id]) -> Node {
        let is = match &self.is {
            Is::Box(b) => {
                let near = |k: &&Node| {
                    k.at.y + k.at.h >= from && k.at.y <= to || !keep.is_empty() && k.holds(keep)
                };
                let boxes = b
                    .boxes
                    .iter()
                    .filter(near)
                    .map(|k| k.near(from - k.at.y, to - k.at.y, keep))
                    .collect();
                Is::Box(Boxes {
                    boxes,
                    behind: b.behind.clone(),
                    ..*b
                })
            }
            other => other.clone(),
        };
        Node {
            is,
            key: self.key.clone(),
            tap: self.tap.clone(),
            thing: self.thing.clone(),
            group: self.group.clone(),
            says: self.says.clone(),
            ..*self
        }
    }

    fn holds(&self, things: &[Id]) -> bool {
        let is = |id: &Option<Id>| id.as_ref().is_some_and(|t| things.contains(t));
        is(&self.thing) || is(&self.group) || self.boxes().iter().any(|k| k.holds(things))
    }
}
