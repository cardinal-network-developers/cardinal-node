//! A space that is open in a window: what is in it, its look, how this person
//! looks at it, and all they can do to it. What they can do is the same in
//! every look and on every kind of device, so it is here, and a window only
//! hands on what was tapped, moved or written.

use crate::lay::{free, lay, Sizes};
use crate::model::Model;
use crate::round::Raw;
use crate::*;
use std::collections::{BTreeMap, HashSet};

/// How long a line said in Cardinal's own window may be, in characters.
const LINE: usize = 120;

/// The part of the screen a look has.
#[derive(Clone, Copy, Debug)]
pub struct Room {
    pub width: i32,
    pub height: i32,
    /// How high the window's own bar at the top of it is.
    pub bar: i32,
}

/// What came of something the person did.
#[derive(Debug, Default)]
pub struct Did {
    /// To be sent to the service. It shows already.
    pub writes: Option<Writes>,
    /// To be said to the person, with a way to undo it if it is a deletion.
    pub said: Option<String>,
    pub undo: bool,
    /// To be kept by the service, for this person alone. It shows already.
    pub sort: Option<Sort>,
}

/// How the person has the lists of the space stand for themselves, where that is
/// another now: which of the three, or the order that is their own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sort {
    /// Counts these, and is told back with what the service then has.
    pub number: u64,
    pub by: Option<By>,
    pub own: Option<Own>,
}

/// Something finished that can be had again.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Again {
    pub thing: Id,
    pub title: String,
    tick: u64,
}

#[derive(Default)]
pub struct Session {
    pub doc: Document,
    pub name: String,
    /// Whether this person may change it, and whether its look for everyone is
    /// theirs to give, as its owner's is.
    pub change: bool,
    pub mine: bool,
    pub members: Vec<Member>,
    /// What is known of the files in it, but for those of which nothing is.
    pub files: BTreeMap<Id, About>,
    pub view: View,
    pub screen: Option<Screen>,
    /// In the order they count: the look picked on this device; the space's
    /// for everyone; and the one for a space that has none.
    given: Option<String>,
    brought: Option<String>,
    own: String,
    look: Option<(String, Look)>,
    model: Model,
    /// Everything in it, as it is shown.
    now: Vec<Thing>,
    sizes: Sizes,
    dots: f32,
    /// Where the things of a list stood when one was taken hold of, and which it was.
    slots: Vec<Rect>,
    from: usize,
    made: u32,
    /// Whether the service keeps how the lists stand, and the last it was given.
    keeps: bool,
    sorted: u64,
    /// Orders of the person's own, each as it was before a change made after so
    /// many others: undone in one line with those.
    before: Vec<(u64, Own)>,
}

impl Session {
    pub fn new(doc: Document, own: String, given: Option<String>) -> Session {
        Session {
            doc,
            own,
            given,
            ..Session::default()
        }
    }

    // ---- What is in it ----

    pub fn things(&self) -> &[Thing] {
        &self.now
    }

    /// Everything as it is written in the space, which is not all a look has.
    pub fn written(&self) -> &[Thing] {
        self.model.things()
    }

    /// As it is written, which is what a tap changes.
    fn raw(&self) -> Raw<'_> {
        Raw::new(&self.doc, self.model.things())
    }

    fn see(&mut self) {
        self.now = crate::round::shown(&self.doc, self.model.things());
    }

    pub fn thing(&self, id: &str) -> Option<&Thing> {
        self.things().iter().find(|t| t.id == id)
    }

    /// What the service says changed: things as they are now, and those gone;
    /// `whole`, that is all there is; and which change of ours is in it.
    pub fn told(&mut self, whole: bool, now: Vec<Thing>, gone: Vec<Id>, done: Option<u64>) {
        self.model.told(whole, now, gone, done);
        self.see();
    }

    /// What it says of the files in them. What this window saw for itself of a
    /// file stays.
    pub fn told_of(&mut self, files: Vec<(Id, About)>) {
        for (file, about) in files {
            let was = self.files.entry(file).or_default();
            let picture = about.picture.or(was.picture);
            *was = About { picture, ..about };
        }
    }

    /// Whether a file is a picture, by its bytes, now that the window has
    /// them. Answers whether it is to be drawn anew for that.
    pub fn saw(&mut self, file: &str, picture: bool) -> bool {
        let about = self.files.entry(file.to_owned()).or_default();
        let was = about.is_picture();
        about.picture = Some(picture);
        was != picture
    }

    /// The service would not have a change.
    pub fn refused(&mut self, write: u64) {
        self.model.refused(write);
        self.see();
    }

    pub fn can_undo(&self) -> bool {
        self.model.can_undo() || !self.before.is_empty()
    }

    // ---- Sorted for oneself ----

    /// What the service has of how the lists stand, after so many were given to
    /// it: what it says of an earlier one is passed over.
    pub fn sorts(&mut self, by: By, own: Own, number: u64) {
        self.keeps = true;
        if number >= self.sorted {
            (self.view.by, self.view.own) = (by, own);
        }
    }

    /// The ways the lists on the screen can stand, each with whether they do
    /// now; none where there is nothing to choose.
    pub fn ways(&self) -> Vec<(By, bool)> {
        let Some(s) = self
            .screen
            .as_ref()
            .map(|s| &s.sorts)
            .filter(|_| self.keeps)
        else {
            return Vec::new();
        };
        let all = [(By::List, true), (By::Name, s.name), (By::Own, s.own)];
        let can = |by| all.iter().any(|(b, may)| *b == by && *may);
        let now = Some(self.view.by).filter(|by| can(*by)).unwrap_or_default();
        let may: Vec<_> = all.iter().filter(|(_, may)| *may).collect();
        match may.len() {
            1 => Vec::new(),
            _ => may.into_iter().map(|(by, _)| (*by, *by == now)).collect(),
        }
    }

    /// The person has them stand so.
    pub fn stand(&mut self, by: By) -> Did {
        let first = by == By::Own && self.view.own.is_empty();
        self.view.by = by;
        let how = match self.screen.as_ref().is_some_and(|s| s.sorts.groups) {
            true => "Hold and drag things, or a heading with all that is under it.",
            false => "Hold and drag to move things.",
        };
        Did {
            said: first.then(|| format!("Only you see this order. {how}")),
            sort: Some(self.sort(Some(by), None)),
            ..Did::default()
        }
    }

    /// Whether there is an order of their own on the screen to begin again.
    pub fn arranged(&self) -> bool {
        !self.view.own.is_empty() && self.ways().contains(&(By::Own, true))
    }

    /// Their own order is the list order again.
    pub fn as_listed(&mut self) -> Did {
        Did {
            said: Some("It is in the list order again".into()),
            undo: true,
            ..self.arrange(Own::default())
        }
    }

    fn sort(&mut self, by: Option<By>, own: Option<Own>) -> Sort {
        self.sorted += 1;
        Sort {
            number: self.sorted,
            by,
            own,
        }
    }

    fn arrange(&mut self, own: Own) -> Did {
        if own == self.view.own {
            return Did::default();
        }
        let was = std::mem::replace(&mut self.view.own, own.clone());
        self.before.push((self.model.last().0, was));
        Did {
            sort: Some(self.sort(None, Some(own))),
            ..Did::default()
        }
    }

    /// Which group a thing is in where its kind stands in the person's own order.
    fn group_of(&self, t: &Thing) -> Option<String> {
        let kinds = &self.screen.as_ref()?.sorts.kinds;
        let by = kinds.get(&t.kind)?;
        let k = self.doc.kind(t.kind)?;
        Some(by.map_or(String::new(), |by| {
            crate::draw::group(k, t, by, &self.view.zone)
        }))
    }

    /// Everything of a kind that stands in the space itself, in the list order.
    fn listed(&self, kind: &Kind) -> Vec<&Thing> {
        let is = |t: &&Thing| t.kind == kind.kind && t.within.is_empty();
        let mut all: Vec<&Thing> = self.things().iter().filter(is).collect();
        order::sort(kind, &mut all);
        all
    }

    /// The person's own order with a thing or a group at `to` among those beside it.
    fn put_own(&self, id: &str, to: usize) -> Option<Own> {
        let (all, _) = self.list(id)?;
        let name = |n: &&Node| n.group.clone().or(n.thing.clone());
        let mut beside: Vec<Id> = all.iter().filter_map(name).filter(|i| i != id).collect();
        beside.insert(to.min(beside.len()), id.to_owned());
        let next = beside.get(to + 1);
        let last = to.checked_sub(1).and_then(|i| beside.get(i));
        let mut own = self.view.own.clone();
        if let Some(t) = self.thing(id) {
            let kind = self.doc.kind(t.kind)?;
            let mut every = self.listed(kind);
            own.sort(kind.kind, &mut every, |t| {
                self.group_of(t).unwrap_or_default()
            });
            let mut every: Vec<Id> = every.iter().map(|t| t.id.clone()).collect();
            crate::own::moved(&mut every, &id.to_owned(), next, last);
            own.set(kind.kind, every);
            return Some(own);
        }
        let mut parts = id.splitn(3, '/');
        let mut number = || parts.next()?.parse::<u64>().ok();
        let (kind, by) = (self.doc.kind(number()?)?, number()?);
        let is = |g: &Id| g.splitn(3, '/').nth(2).map(str::to_owned);
        // as they stand when all of them are shown: by the first thing of each
        let mut added = self.listed(kind);
        order::as_made(&mut added);
        let mut seen = HashSet::new();
        let all = added.iter().filter_map(|t| self.group_of(t));
        let mut every: Vec<String> = all.filter(|g| seen.insert(g.clone())).collect();
        let choices = kind.fields.iter().find(|f| f.key == by).map(|f| &f.choices);
        if let Some(c) = choices {
            every.sort_by_key(|g| c.iter().position(|c| c == g).unwrap_or(c.len()));
        }
        own.sort_groups(kind.kind, by, &mut every);
        every.retain(|g| !g.is_empty());
        let (next, last) = (next.and_then(is), last.and_then(is));
        crate::own::moved(
            &mut every,
            &is(&id.to_owned())?,
            next.as_ref(),
            last.as_ref(),
        );
        own.set_groups(kind.kind, by, every);
        // from now on it is an order: what is added later comes after these
        if own.0.get(&kind.kind).is_none_or(|p| p.things.is_empty()) {
            let every = self.listed(kind).iter().map(|t| t.id.clone()).collect();
            own.set(kind.kind, every);
        }
        Some(own)
    }

    /// Whether nobody else is in it: not so before it is known who is.
    pub fn alone(&self) -> bool {
        self.members.iter().filter(|m| !m.left).count() == 1
    }

    /// How many of each kind stand in a thing, or in the space itself, as it is
    /// said of a copy: "24 recipes". None where there is nothing.
    pub fn holds(&self, within: &str) -> Option<String> {
        let many = |k: &Kind| {
            let n = self
                .things()
                .iter()
                .filter(|t| t.kind == k.kind && t.within == within)
                .count();
            let name = if n == 1 {
                k.name.clone()
            } else {
                crate::many(&k.name)
            };
            (n > 0).then(|| format!("{n} {name}"))
        };
        let all: Vec<String> = self
            .doc
            .kinds
            .iter()
            .filter(|k| k.name != "look")
            .filter_map(many)
            .collect();
        Some(all.join(", ")).filter(|a| !a.is_empty() && a.chars().count() <= LINE)
    }

    /// What a thing that can be sent alone is called there, in one line: those
    /// that may stand in a space by themselves.
    pub fn called(&self, thing: &str) -> Option<String> {
        let t = self.thing(thing)?;
        let k = self.doc.kind(t.kind).filter(|k| k.within.contains(&0))?;
        let words = k
            .title()
            .map_or("", |f| t.text(f.key))
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        Some(match words.chars().count() {
            0 => format!("One {}", k.name),
            n if n > LINE => words.chars().take(LINE - 1).chain(['…']).collect(),
            _ => words,
        })
    }

    // ---- Drawing ----

    /// So many dots of the screen are in one of the units sizes are answered
    /// in. Words are not quite as wide with others, and are measured again.
    pub fn dots(&mut self, dots: f32) {
        if self.dots != dots {
            (self.dots, self.sizes) = (dots, Sizes::default());
        }
    }

    /// Draws it as it is now, and puts everything in its place. Answers what is
    /// wrong with a look that cannot be used, once; the application's own then is.
    pub fn draw(&mut self, room: Room, by: &mut Measure) -> Option<String> {
        let trouble = self.look_now();
        let (_, look) = self.look.as_ref()?;
        self.view.width = room.width as f32;
        if self
            .view
            .opened
            .as_ref()
            .is_some_and(|o| self.thing(o).is_none())
        {
            self.view.opened = None;
        }
        let space = Space {
            name: self.name.clone(),
            members: self.members.clone(),
            things: self.now.clone(),
            change: self.change,
            files: self.files.clone(),
        };
        let mut s = look.draw(&self.doc, &space, &self.view);
        s.down = if self.view.opened.is_some() {
            room.bar
        } else {
            (room.bar - free(&s.root, true) as i32).max(0)
        };
        lay(
            &mut s.root,
            room.width,
            (room.height - s.down).max(0),
            &mut self.sizes,
            by,
        );
        self.screen = Some(s);
        trouble
    }

    fn look_now(&mut self) -> Option<String> {
        let text = self
            .given
            .clone()
            .unwrap_or_else(|| self.everyones().to_owned());
        if self.look.as_ref().is_some_and(|(t, _)| *t == text) {
            return None;
        }
        let (look, trouble) = match Look::read(&text, &self.doc) {
            Ok(l) => (Some(l), None),
            Err(e) => (
                Look::read(&self.own, &self.doc).ok(),
                Some(format!("This space's look cannot be used. {e}")),
            ),
        };
        self.look = look.map(|l| (text, l));
        trouble
    }

    /// The look the space has for everyone, as the service says it.
    pub fn brings(&mut self, look: Option<String>) {
        self.brought = look;
    }

    fn everyones(&self) -> &str {
        self.brought.as_ref().unwrap_or(&self.own)
    }

    /// Whether the look it is drawn by here could be the one for everyone and
    /// is not: with others in it, that is asked for by itself.
    pub fn for_everyone(&self) -> bool {
        self.mine && self.change && !self.alone() && self.everyones() != self.wears()
    }

    /// The look it is drawn by, as it is written.
    pub fn wears(&self) -> &str {
        self.look.as_ref().map_or(&self.own, |(text, _)| text)
    }

    // ---- What the person does ----

    /// Has it drawn by another look here, whatever look the space has. It is
    /// not undone: another is picked. Answers whether it is to be the space's
    /// too, for those who come to it later to begin with: so where that is
    /// theirs to say and nobody else is in it.
    pub fn wear(&mut self, look: &str) -> bool {
        self.given = Some(look.to_owned());
        self.mine && self.change && self.alone() && self.everyones() != look
    }

    fn new_thing(&mut self, kind: u64, within: &str, fields: Vec<(u64, Value)>, now: i64) -> Thing {
        self.made += 1;
        // the window's own id until the service names it
        let id = format!(
            "{:032x}",
            (now as u128) << 32 | self.made as u128 | 1 << 127
        );
        Thing {
            id,
            kind,
            within: within.to_owned(),
            by: Id::new(),
            time: now,
            fields,
        }
    }

    fn make(&mut self, ops: Vec<Op>) -> Did {
        if ops.is_empty() {
            return Did::default();
        }
        let writes = Some(self.model.make(ops));
        self.see();
        Did {
            writes,
            ..Did::default()
        }
    }

    pub fn undo(&mut self) -> Did {
        // whichever was done last
        let last = self.model.last().1.unwrap_or(0);
        let own = self.before.last().is_some_and(|(after, _)| *after >= last);
        if let Some((_, own)) = own.then(|| self.before.pop()).flatten() {
            self.view.own = own.clone();
            return Did {
                sort: Some(self.sort(None, Some(own))),
                ..Did::default()
            };
        }
        let writes = self.model.undo();
        self.see();
        Did {
            writes,
            ..Did::default()
        }
    }

    /// A tap on what stands for this. The sheet of what is to be changed, the
    /// window shows; the rest is done.
    pub fn tap(&mut self, tap: &Tap) -> Did {
        match tap {
            Tap::Tick { thing, field, on } => {
                return self.make(self.raw().tick(thing, *field, *on))
            }
            Tap::Do { thing, field, does } => {
                return self.make(self.raw().does(thing, *field, *does, None))
            }
            Tap::Open { thing } => self.view.opened = Some(thing.clone()),
            Tap::Fold { fold } => {
                if !self.view.unfolded.remove(fold) {
                    self.view.unfolded.insert(fold.clone());
                }
            }
            Tap::Pick {
                kind,
                group: Some(g),
            } => {
                self.view.picked.insert(kind.clone(), g.clone());
            }
            Tap::Pick { kind, .. } => {
                self.view.picked.remove(kind);
            }
            Tap::Choose { kind, field } => {
                let it = Some((*kind, *field));
                self.view.choosing = if self.view.choosing == it { None } else { it };
            }
            Tap::Narrow { kind, field, to } => {
                self.view.choosing = None;
                self.view
                    .narrowed
                    .retain(|n| (n.kind, n.field) != (*kind, *field));
                self.view.narrowed.extend(to.clone().map(|to| Narrow {
                    kind: *kind,
                    field: *field,
                    to,
                }));
            }
            // these are the window's
            Tap::Change { .. } | Tap::File { .. } => {}
        }
        Did::default()
    }

    /// Which time round a thing is on, and about how many there will be: what
    /// to ask for with "I am here", where it goes round.
    pub fn laps(&self, thing: &str) -> Option<(i64, Option<i64>)> {
        crate::round::laps(&self.doc, self.thing(thing)?)
    }

    /// The person is at this one, and this time round: everything before it is
    /// done, and it and what comes after are not.
    pub fn here(&mut self, thing: &str, field: u64, lap: Option<i64>) -> Did {
        let ops = self.raw().does(thing, field, Does::Here, lap);
        Did {
            undo: !ops.is_empty(),
            ..self.make(ops)
        }
    }

    /// What was on the screen before the thing that is opened: the one it is
    /// in, where that has a screen of its own, or none, which is the space's.
    pub fn up(&self) -> Option<Id> {
        let within = &self.thing(self.view.opened.as_ref()?)?.within;
        let kind = self.thing(within)?.kind;
        let (_, look) = self.look.as_ref()?;
        look.opens(kind).then(|| within.clone())
    }

    /// What is on the screen once the person said they are at `thing`: where
    /// they said it on its own screen, the one before that.
    pub fn after(&self, thing: &str) -> Option<Id> {
        match self.view.opened.as_deref() == Some(thing) {
            true => self.up(),
            false => self.view.opened.clone(),
        }
    }

    /// Whether what is opened is worked through over a long time, with the
    /// hands full: then the screen is to stay on, and nothing is swiped away.
    pub fn at_work(&self) -> bool {
        let opened = self.view.opened.as_ref().and_then(|o| self.thing(o));
        let Some(k) = opened.and_then(|t| self.doc.kind(t.kind)) else {
            return false;
        };
        let near = |r: &&Kind| {
            r.kind == k.kind || r.within.contains(&k.kind) || k.within.contains(&r.kind)
        };
        let mut near = self.doc.kinds.iter().filter(near);
        near.any(|r| r.round().is_some())
    }

    /// One more of the thing that is open, with nothing in it ticked: what a
    /// window is to put in the space, and what it says then.
    pub fn another(&self) -> Option<(Vec<Thing>, String)> {
        let t = self.thing(self.view.opened.as_ref()?)?;
        let k = self.doc.kind(t.kind).filter(|k| k.within.contains(&0))?;
        let all = crate::copy::another(&self.doc, self.model.things(), &t.id, &|n| self.is_tick(n));
        Some((
            all,
            format!("Another {} is there, with nothing ticked", k.name),
        ))
    }

    /// How many ticks there are in a thing: whether it can be started again.
    pub fn ticked(&self, thing: &str) -> usize {
        self.afresh(thing).len()
    }

    fn afresh(&self, thing: &str) -> Vec<Op> {
        let all = self.model.with_all_in_it(thing);
        crate::round::afresh(&self.doc, &all, &|n| self.is_tick(n))
    }

    /// Whether the look has a boolean of this name for a tick; before there is
    /// one, every boolean is.
    fn is_tick(&self, name: &str) -> bool {
        self.look.as_ref().is_none_or(|(_, l)| l.is_tick(name))
    }

    /// Unticks a thing and all that is in it, to do it once more from the
    /// beginning: a second sock, next year's packing.
    pub fn start_again(&mut self, thing: &str) -> Did {
        let ops = self.afresh(thing);
        Did {
            said: (!ops.is_empty()).then(|| "Started again from the beginning".into()),
            undo: !ops.is_empty(),
            ..self.make(ops)
        }
    }

    pub fn delete(&mut self, id: &str) -> Did {
        let was = self.model.with_all_in_it(id);
        let Some(first) = was.first() else {
            return Did::default();
        };
        let name = self
            .doc
            .kind(first.kind)
            .and_then(Kind::title)
            .map(|f| first.text(f.key))
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .or_else(|| Some(format!("one {}", self.doc.kind(first.kind)?.name)))
            .unwrap_or_else(|| "it".into());
        Did {
            said: Some(format!("Deleted {name}")),
            undo: true,
            ..self.make(vec![Op::Delete { was }])
        }
    }

    pub fn clear(&mut self, things: &[Id]) -> Did {
        let ops = things
            .iter()
            .map(|t| Op::Delete {
                was: self.model.with_all_in_it(t),
            })
            .collect();
        Did {
            said: Some(format!("Cleared {} finished", things.len())),
            undo: true,
            ..self.make(ops)
        }
    }

    // ---- Moving ----

    /// The things of the list one is in, or the groups beside one, as they stand
    /// on the screen now, and where among them it is.
    fn list(&self, thing: &str) -> Option<(Vec<&Node>, usize)> {
        let is = |n: &Node| n.group.as_deref() == Some(thing);
        let all = self.screen.as_ref()?.root.all();
        if let Some(n) = all.iter().find(|n| n.boxes().iter().any(is)) {
            let groups: Vec<&Node> = n.boxes().iter().filter(|n| n.group.is_some()).collect();
            let at = groups.iter().position(|n| is(n))?;
            return Some((groups, at));
        }
        let is = |n: &Node| n.thing.as_deref() == Some(thing);
        let all = self.screen.as_ref()?.root.all();
        let list = all
            .into_iter()
            .find(|n| matches!(&n.is, Is::Box(b) if b.list && b.boxes.iter().any(is)))?;
        let things: Vec<&Node> = list.boxes().iter().filter(|n| n.thing.is_some()).collect();
        let at = things.iter().position(|n| is(n))?;
        Some((things, at))
    }

    /// The person took hold of a thing.
    pub fn lift(&mut self, thing: &str) {
        if let Some((all, at)) = self.list(thing) {
            self.slots = all.iter().map(|n| n.at).collect();
            self.from = at;
            self.view.held = Some((thing.to_owned(), at));
        }
    }

    /// They hold it with its middle here, in its list. Answers whether it
    /// would now stand elsewhere, and so is to be drawn.
    pub fn over(&mut self, x: i32, y: i32) -> bool {
        let far = |r: &Rect| (r.x + r.w / 2 - x).pow(2) + (r.y + r.h / 2 - y).pow(2);
        let nearest = || (0..self.slots.len()).min_by_key(|i| far(&self.slots[*i]));
        let group = self
            .view
            .held
            .as_ref()
            .is_some_and(|h| self.thing(&h.0).is_none());
        let Some(to) = (if group { self.passed(y) } else { None }).or_else(nearest) else {
            return false;
        };
        self.view
            .held
            .as_mut()
            .is_some_and(|h| std::mem::replace(&mut h.1, to) != to)
    }

    /// Where a group would stand that is held with its middle at `y`, among others
    /// below each other: groups are of all heights, so it has passed one when its
    /// upper edge has passed that one's middle, or its lower edge going up.
    fn passed(&self, y: i32) -> Option<usize> {
        let held = self.slots.get(self.from)?;
        if self.slots.iter().any(|s| s.x != held.x) {
            return None;
        }
        let (top, foot) = (y - held.h / 2, y + held.h / 2);
        let middle = |s: &Rect| s.y + s.h / 2;
        let up = self.slots[..self.from].iter().filter(|s| top < middle(s));
        let down = self.slots[self.from + 1..]
            .iter()
            .filter(|s| foot > middle(s));
        Some(self.from - up.count() + down.count())
    }

    /// They let go of it, and it stays where it is on the screen.
    pub fn drop(&mut self) -> Did {
        match self.view.held.take() {
            Some((thing, to)) if to != self.from => self.put(&thing, to),
            _ => Did::default(),
        }
    }

    /// One place up or down.
    pub fn step(&mut self, thing: &str, by: i32) -> Did {
        match self.steps(thing, by) {
            Some(to) => self.put(thing, to),
            None => Did::default(),
        }
    }

    /// Where a thing or a group would stand so many places on, if it may.
    pub fn steps(&self, thing: &str, by: i32) -> Option<usize> {
        let (all, at) = self.list(thing).filter(|(all, at)| all[*at].moves)?;
        let to = at.checked_add_signed(by as isize)?;
        (to < all.len()).then_some(to)
    }

    /// Writes the order that has it at `to` among those of its list.
    fn put(&mut self, thing: &str, to: usize) -> Did {
        let own = |t: &Thing| t.within.is_empty() && self.group_of(t).is_some();
        if self.thing(thing).is_none_or(own) {
            return match self.put_own(thing, to) {
                Some(own) => self.arrange(own),
                None => Did::default(),
            };
        }
        let found = (|| {
            let (all, _) = self.list(thing)?;
            let t = self.thing(thing)?;
            let kind = self.doc.kind(t.kind)?;
            let rest: Vec<&str> = all
                .iter()
                .filter_map(|n| n.thing.as_deref())
                .filter(|i| *i != thing)
                .collect();
            // among all of its kind, and not only those of its group: another look may have no groups
            let mut every: Vec<&Thing> = self
                .things()
                .iter()
                .filter(|x| x.kind == t.kind && x.within == t.within)
                .collect();
            order::sort(kind, &mut every);
            let others: Vec<&str> = every
                .iter()
                .map(|x| x.id.as_str())
                .filter(|i| *i != thing)
                .collect();
            let after = |id: &str| others.iter().skip_while(|i| **i != id).nth(1).copied();
            let next = rest
                .get(to)
                .copied()
                .or_else(|| rest.last().and_then(|l| after(l)));
            let key = kind.order()?.key;
            Some(
                order::put(&every, thing, next, key)
                    .into_iter()
                    .map(|(thing, place)| Op::Set {
                        thing,
                        key,
                        value: Some(Value::Text(place)),
                    })
                    .collect(),
            )
        })();
        self.make(found.unwrap_or_default())
    }

    // ---- The sheet a thing is made or changed on ----

    fn taps(&self, kind: u64, field: u64) -> bool {
        let wide = self.view.width / self.view.text.clamp(0.5, 4.0) >= crate::draw::WIDE;
        let look = self.look.as_ref();
        look.is_some_and(|(_, l)| l.taps(wide, kind, field))
    }

    /// The fields there are lines for on it, after what the thing is called.
    pub fn lines(&self, kind: &Kind) -> Vec<Field> {
        let on = |f: &&Field| {
            kind.title().map(|t| t.key) != Some(f.key)
                && f.name != order::FIELD
                && !(kind
                    .round()
                    .is_some_and(|r| [r.same, r.lap].contains(&f.key)))
                && !f.list
                && match f.ty {
                    Type::Text
                    | Type::Integer
                    | Type::Member
                    | Type::File
                    | Type::Day
                    | Type::Time => true,
                    // where it can be ticked, that is how it is set
                    Type::Boolean => {
                        let round = kind.round();
                        !round.is_some_and(|r| [r.done, r.over].contains(&f.key))
                            && !self.taps(kind.kind, f.key)
                    }
                    _ => false,
                }
        };
        kind.fields.iter().filter(on).cloned().collect()
    }

    /// The groups of a kind there are already, to choose from rather than
    /// write; none for a field the look does not group by.
    pub fn groups(&self, kind: u64, field: u64) -> Option<Vec<String>> {
        self.look
            .as_ref()
            .filter(|(_, l)| l.groups_by(kind, field))?;
        let mut seen = HashSet::new();
        let all = self
            .things()
            .iter()
            .filter(|t| t.kind == kind)
            .map(|t| t.text(field))
            .filter(|g| !g.is_empty() && seen.insert(*g));
        Some(all.take(12).map(str::to_owned).collect())
    }

    /// The finished things of a kind here whose name begins with, or has a
    /// word that begins with, what is written.
    pub fn again(&self, kind: &Kind, within: &str, text: &str) -> Vec<Again> {
        let now = text.trim().to_lowercase();
        let Some(title) = kind.title().map(|f| f.key).filter(|_| !now.is_empty()) else {
            return Vec::new();
        };
        let ticks: Vec<u64> = kind.ticked_by(&|n| self.is_tick(n)).collect();
        let mut all: Vec<Again> = self
            .things()
            .iter()
            .filter(|t| t.kind == kind.kind && t.within == within)
            .filter_map(|t| {
                Some(Again {
                    thing: t.id.clone(),
                    title: t.text(title).to_owned(),
                    tick: *ticks.iter().find(|f| t.has(**f))?,
                })
            })
            .filter(|a| {
                a.title
                    .to_lowercase()
                    .split(' ')
                    .any(|w| w.starts_with(&now))
                    || a.title.to_lowercase().starts_with(&now)
            })
            .collect();
        all.sort_by_key(|a| (!a.title.to_lowercase().starts_with(&now), a.title.len()));
        all
    }

    /// Has a finished one again, with what else was given for it.
    pub fn back(&mut self, a: &Again, fields: Vec<(u64, Option<Value>)>) -> Did {
        let set = |key, value| Op::Set {
            thing: a.thing.clone(),
            key,
            value,
        };
        let mut ops = vec![set(a.tick, Some(Value::Yes(false)))];
        ops.extend(
            fields
                .into_iter()
                .filter(|(_, v)| v.is_some())
                .map(|(key, v)| set(key, v)),
        );
        Did {
            said: Some(format!("{} is back", a.title)),
            ..self.make(ops)
        }
    }

    /// Whether what stands on the sheet is a thing to add: it is called
    /// something, or has anything else in it; and of a kind that nothing is
    /// called by, always.
    pub fn enough(kind: &Kind, title: &str, fields: &[(u64, Option<Value>)]) -> bool {
        let set = |v: &Option<Value>| !matches!(v, None | Some(Value::Yes(false)));
        kind.title().is_none() || !title.trim().is_empty() || fields.iter().any(|(_, v)| set(v))
    }

    /// A new thing, at `now` milliseconds since 1970. One with exactly the name
    /// of a finished one is that one again.
    pub fn add(
        &mut self,
        kind: &Kind,
        within: &str,
        title: &str,
        fields: Vec<(u64, Option<Value>)>,
        now: i64,
    ) -> Did {
        if !Session::enough(kind, title, &fields) {
            return Did::default();
        }
        let title = title.trim();
        let key = kind.title().map(|f| f.key).filter(|_| !title.is_empty());
        if let Some(a) = self
            .again(kind, within, title)
            .into_iter()
            .find(|a| a.title.to_lowercase() == title.to_lowercase())
        {
            return self.back(&a, fields);
        }
        let fields = key
            .map(|key| (key, Value::Text(title.to_owned())))
            .into_iter()
            .chain(fields.into_iter().filter_map(|(k, v)| Some((k, v?))))
            .collect();
        let t = self.new_thing(kind.kind, within, fields, now);
        // what was just added is to be seen
        self.view
            .narrowed
            .retain(|n| n.kind != t.kind || n.lets(&t));
        Did {
            said: Some(match key {
                Some(_) => format!("Added {title}"),
                None => format!("Added one {}", kind.name),
            }),
            ..self.make(vec![Op::Make(t)])
        }
    }

    /// What stands on the sheet of a thing now is what is in it.
    pub fn save(&mut self, thing: &str, fields: Vec<(u64, Option<Value>)>) -> Did {
        let Some(t) = self.thing(thing) else {
            return Did::default();
        };
        let ops = fields
            .into_iter()
            .filter(|(key, v)| t.get(*key) != v.as_ref())
            .map(|(key, value)| Op::Set {
                thing: thing.to_owned(),
                key,
                value,
            });
        let ops = ops.collect();
        self.make(ops)
    }
}

impl Value {
    /// As it is written in a field, for what is written.
    pub fn written(&self) -> String {
        match self {
            Value::Text(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        }
    }
}

/// What was written, as a value of the field: nothing when it is empty.
pub fn value(ty: Type, text: &str) -> Result<Option<Value>, &'static str> {
    match (ty, text.trim()) {
        (_, "") => Ok(None),
        (Type::Integer, n) => n
            .parse()
            .map(|n| Some(Value::Number(n)))
            .map_err(|_| "Only a whole number goes there."),
        (_, t) => Ok(Some(Value::Text(t.to_owned()))),
    }
}
