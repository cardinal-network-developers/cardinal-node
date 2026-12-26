//! What an agent made of a folder ([`crate::folder`]), on its way into spaces:
//! for a window that shows it as one list (`basics/import.md`, "In the window").
//!
//! What was kept is written down on this device, by the file it was made of. So a
//! folder that is brought in again brings nothing twice, one that was stopped goes
//! on, and one that was read better since is known for what it is.

use crate::bring::PART;
use crate::folder::{Entry, Folder, State, FIRST, NAME, NOT_YET};
use crate::{bytes, e, hex, thing, wire, App, Bring, Goal, Place, Res, Way};
use cardinal_encoding::Record;
use import::{Form, Pages};
use look::{Document, Id, Session, Thing, Type, Value};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

const KEPT: &str = "kept";
/// The most changes of one that are shown, each with what it was.
const MOST_CHANGES: usize = 500;

/// Makes a page's picture anew: upright, and with nothing in it that a camera
/// wrote.
pub type Anew = Arc<dyn Fn(&[u8]) -> Res<Vec<u8>> + Send + Sync>;

/// Something at the top of a space.
#[derive(Clone, Debug, PartialEq)]
pub struct Top {
    pub space: Id,
    pub thing: Id,
    pub title: String,
}

/// How one stands.
#[derive(Clone, Debug, PartialEq)]
pub enum How {
    /// Nothing in it is in doubt.
    Ready,
    /// To be looked at, and why.
    Look(Vec<String>),
    /// It is there as it is here.
    There(Top),
    /// It is there, and was read anew since.
    Better(Top),
    /// It was kept, and is not there any more.
    Deleted,
    /// The person does not want it.
    Left,
    /// Nothing can be made of it, and why.
    Not(String),
}

pub struct One {
    pub entry: Entry,
    stamp: String,
    pub how: How,
}

/// One place in it that would be other than it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    thing: Id,
    key: u64,
    /// What it is of: “Row 3”.
    pub of: String,
    pub was: Option<Value>,
    pub now: Option<Value>,
    /// The page it is on, by its place among the entry's.
    pub page: Option<usize>,
}

/// What an improved one would change.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Changes {
    pub all: Vec<Change>,
    /// So many places the person has changed themselves: these stay.
    pub own: usize,
}

/// What comes from the threads that ask the service.
#[derive(Debug)]
pub enum Told {
    /// What is at the top of the spaces it goes into; or why nobody can say.
    Tops(Res<Vec<Top>>),
    /// So much of the one that is kept now is there, of so much.
    Putting(usize, usize),
    /// One is there, by its key; or why it is not.
    Kept(String, Res<Top>),
    /// No more are kept now.
    Over,
    /// What an improved one would change. None where it is too different.
    Changes(String, Res<Option<Changes>>),
    Changed(String, Res<Top>),
}

pub type Tell = Arc<dyn Fn(Told) + Send + Sync>;

/// What is written down of one.
#[derive(Clone, Debug, PartialEq)]
struct Kept {
    stamp: String,
    /// Not kept, but passed over by the person.
    left: bool,
    /// Whether all of it is there.
    whole: bool,
    space: Id,
    thing: Id,
}

/// The book of what was kept. It is only ever added to; the last line counts.
#[derive(Clone)]
struct Book(PathBuf);

impl Book {
    fn add(&self, line: &[&str]) -> Res<()> {
        let no = |why| format!("It cannot be written down here: {why}");
        let clean = |s: &&str| s.replace(['\t', '\n', '\r'], " ");
        let line: Vec<String> = line.iter().map(clean).collect();
        fs::create_dir_all(&self.0).map_err(no)?;
        let mut all = fs::OpenOptions::new();
        let f = all.append(true).create(true).open(self.0.join(KEPT));
        let mut f = f.map_err(no)?;
        let line = line.join("\t") + "\n";
        f.write_all(line.as_bytes()).map_err(no)?;
        f.sync_data().map_err(no)
    }

    fn read(&self) -> (HashMap<String, Kept>, BTreeMap<String, Goal>) {
        let text = fs::read(self.0.join(KEPT)).unwrap_or_default();
        let (mut all, mut goals) = (HashMap::new(), BTreeMap::new());
        for l in String::from_utf8_lossy(&text).lines() {
            let l: Vec<&str> = l.split('\t').collect();
            match l[..] {
                ["goal", app, space, name] => {
                    let goal = Goal {
                        space: Some(space.to_owned()).filter(|s| !s.is_empty()),
                        new: space.is_empty(),
                        name: name.to_owned(),
                    };
                    goals.insert(app.to_owned(), goal);
                }
                [what @ ("kept" | "began" | "left"), key, stamp, space, thing] => {
                    let one = Kept {
                        stamp: stamp.to_owned(),
                        left: what == "left",
                        whole: what == "kept",
                        space: space.to_owned(),
                        thing: thing.to_owned(),
                    };
                    all.insert(key.to_owned(), one);
                }
                ["gone", key] => drop(all.remove(key)),
                _ => {}
            }
        }
        (all, goals)
    }

    /// The answer one was made of, to tell later what the person changed in it.
    fn answer(&self, key: &str) -> PathBuf {
        self.0.join(format!("answer-{key}"))
    }
}

pub struct Shelf {
    /// The folder the person chose.
    pub path: PathBuf,
    folder: Arc<Folder>,
    book: Book,
    kept: HashMap<String, Kept>,
    goals: BTreeMap<String, Goal>,
    tops: Option<Vec<Top>>,
    pub all: Vec<One>,
    /// Files there is nothing of, and why.
    pub without: Vec<(String, String)>,
    stop: Arc<AtomicBool>,
}

impl Shelf {
    /// Reads all there is in a folder. `dir` is where this device writes down what
    /// was kept. This takes a moment: it is for a thread of its own.
    pub fn open(dir: &Path, path: &Path, now: i64) -> Res<Shelf> {
        let folder = Folder::open(path)?;
        let book = Book(dir.to_owned());
        let (kept, goals) = book.read();
        let entries = folder.entries(now);
        let one = |mut entry: Entry| {
            let stamp = folder.stamp(&entry);
            if entry.key.is_empty() {
                entry.key = format!("text-{stamp}");
            }
            One {
                entry,
                stamp,
                how: How::Left,
            }
        };
        let mut s = Shelf {
            path: path.to_owned(),
            all: entries.into_iter().map(one).collect(),
            without: folder.without(),
            folder: Arc::new(folder),
            book,
            kept,
            goals,
            tops: None,
            stop: Arc::default(),
        };
        // the same thing twice in one folder is told, and is no reason to mix them up
        let mut seen: HashMap<String, usize> = HashMap::new();
        for o in &mut s.all {
            let n = seen.entry(o.entry.key.clone()).or_default();
            *n += 1;
            if *n > 1 {
                let _ = write!(o.entry.key, "-again-{n}");
            }
        }
        s.settle();
        Ok(s)
    }

    /// The applications there is something for.
    pub fn apps(&self) -> Vec<Arc<App>> {
        let mut out: Vec<Arc<App>> = Vec::new();
        for a in self.all.iter().filter_map(|o| o.entry.app.as_ref()) {
            if !out.contains(a) {
                out.push(a.clone());
            }
        }
        out
    }

    /// The spaces it can go into.
    pub fn fits<'a>(app: &App, places: &'a [Place]) -> Vec<&'a Place> {
        let same = |p: &&Place| {
            let own = p.app.as_ref().is_some_and(|a| a.encoded == app.encoded);
            p.change && p.ended.is_none() && own
        };
        places.iter().filter(same).collect()
    }

    /// Where those of an application go: where the person said, or `open` if
    /// that fits, or the first that does, or a new one.
    pub fn goal(&self, app: &App, places: &[Place], open: Option<&Id>) -> Goal {
        let fits = Shelf::fits(app, places);
        let was = self.goals.get(&app.doc.name);
        if let Some(g) = was.filter(|g| g.new) {
            return g.clone();
        }
        let of = |id: &Id| fits.iter().find(|p| p.id == *id || p.was.contains(id));
        let to = was.and_then(|g| of(g.space.as_ref()?));
        let to = to.or_else(|| of(open?)).or(fits.first());
        Goal {
            new: to.is_none(),
            space: to.map(|p| p.id.clone()),
            name: to.map_or(&app.doc.name, |p| &p.name).clone(),
        }
    }

    pub fn aim(&mut self, app: &App, goal: Goal) -> Res<()> {
        let space = goal.space.clone().filter(|_| !goal.new).unwrap_or_default();
        self.book
            .add(&["goal", &app.doc.name, &space, &goal.name])?;
        self.goals.insert(app.doc.name.clone(), goal);
        self.settle();
        Ok(())
    }

    /// Whether it is known what is there: before, nothing is to be kept.
    pub fn known(&self) -> bool {
        self.tops.is_some()
    }

    /// Asks what is at the top of the spaces things may be in: [`Told::Tops`].
    pub fn ask(&self, way: &Way, places: &[Place], tell: Tell) {
        let apps = self.apps();
        let mut spaces: Vec<(Arc<App>, Id)> = Vec::new();
        for a in &apps {
            let all = Shelf::fits(a, places);
            spaces.extend(all.iter().map(|p| (a.clone(), p.id.clone())));
        }
        let (way, book, kept) = (way.clone(), self.book.clone(), self.kept.clone());
        std::thread::spawn(move || {
            tell(Told::Tops(tops(&way, &spaces, &book, &kept)));
        });
    }

    /// Takes in what a thread told.
    pub fn heard(&mut self, t: &Told) {
        match t {
            Told::Tops(Ok(all)) => self.tops = Some(all.clone()),
            Told::Tops(Err(_)) => self.tops = None,
            Told::Kept(_, Ok(top)) | Told::Changed(_, Ok(top)) => {
                let tops = self.tops.get_or_insert_with(Vec::new);
                tops.retain(|t| t.thing != top.thing);
                tops.push(top.clone());
            }
            _ => {}
        }
        (self.kept, self.goals) = self.book.read();
        self.settle();
    }

    /// Works out how each stands.
    fn settle(&mut self) {
        let empty = Vec::new();
        let tops = self.tops.as_ref().unwrap_or(&empty);
        for o in &mut self.all {
            let has = self.kept.get(&o.entry.key);
            let same = has.is_some_and(|k| k.stamp == o.stamp);
            let there = has.and_then(|k| tops.iter().find(|t| t.thing == k.thing));
            let goal = o.entry.app.as_ref();
            let goal = goal.and_then(|a| self.goals.get(&a.doc.name));
            let own = o.entry.name.trim().to_lowercase();
            // one kept from another device, or typed in by hand
            let named = tops.iter().find(|t| {
                let here = goal.is_none_or(|g| g.space.as_ref() == Some(&t.space));
                here && t.title.trim().to_lowercase() == own
            });
            o.how = match (&o.entry.state, has, there) {
                (State::Not(why), ..) => How::Not(why.clone()),
                (_, Some(k), _) if k.left && same => How::Left,
                (_, Some(k), Some(t)) if !k.left && same => How::There(t.clone()),
                (_, Some(k), Some(t)) if !k.left => How::Better(t.clone()),
                (_, Some(k), None) if !k.left && k.whole && self.tops.is_some() => How::Deleted,
                (state, ..) => {
                    let mut why = match state {
                        State::Look(why) => {
                            let many = o.entry.pages.len();
                            why.iter().map(|w| w.by_page(many)).collect()
                        }
                        _ => Vec::new(),
                    };
                    if named.is_some() {
                        why.push(format!(
                            "There is one called “{}” already. Is it the same?",
                            o.entry.name
                        ));
                    }
                    match why.is_empty() {
                        true => How::Ready,
                        false => How::Look(why),
                    }
                }
            };
        }
    }

    pub fn one(&self, key: &str) -> Option<&One> {
        self.all.iter().find(|o| o.entry.key == key)
    }

    /// How many files an agent has not read to their end.
    pub fn unread(&self) -> usize {
        let not_yet = self.without.iter().filter(|w| w.1 == NOT_YET);
        not_yet.count()
    }

    /// The text that an agent is told to read first.
    pub fn first(&self) -> PathBuf {
        match self.path.join(NAME) {
            at if at.is_dir() => at.join(FIRST),
            _ => self.path.join(FIRST),
        }
    }

    /// All that can be kept without a look at them.
    pub fn ready(&self) -> Vec<String> {
        let ready = self.all.iter().filter(|o| o.how == How::Ready);
        ready.map(|o| o.entry.key.clone()).collect()
    }

    /// The person does not want this one, or not the improved one of it.
    pub fn leave(&mut self, key: &str) -> Res<()> {
        let Some(o) = self.one(key) else {
            return Ok(());
        };
        match (&o.how, self.kept.get(key)) {
            // what is there stays known by its place, and this answer is no news
            (How::Better(t), Some(_)) => {
                let (space, thing) = (t.space.clone(), t.thing.clone());
                let stamp = o.stamp.clone();
                self.book.add(&["kept", key, &stamp, &space, &thing])?;
            }
            _ => {
                let stamp = o.stamp.clone();
                self.book.add(&["left", key, &stamp, "", ""])?;
            }
        }
        (self.kept, self.goals) = self.book.read();
        self.settle();
        Ok(())
    }

    /// What was passed over is to be looked at after all.
    pub fn take_back(&mut self, key: &str) -> Res<()> {
        self.book.add(&["gone", key])?;
        (self.kept, self.goals) = self.book.read();
        self.settle();
        Ok(())
    }

    /// Reads the picture of a page of one, by its place among its pages, for a
    /// thread of its own: a stranger's.
    pub fn pages(&self, key: &str) -> impl Fn(usize) -> Res<Vec<u8>> + Clone + Send + 'static {
        let all = self.one(key).map(|o| o.entry.pages.clone());
        let (all, folder) = (all.unwrap_or_default(), self.folder.clone());
        move |n| folder.page(&all.get(n).ok_or("There is no such page.")?.1)
    }

    /// One as it would look, and nothing can be done to it.
    pub fn trial(&self, key: &str, look: Option<String>, name: &str) -> Option<Session> {
        let e = &self.one(key)?.entry;
        let (app, laid) = (e.app.as_ref()?, e.laid.as_ref()?);
        let mut s = Session::new(app.doc.clone(), app.look.clone(), look);
        name.clone_into(&mut s.name);
        s.told(true, laid.things.clone(), Vec::new(), None);
        let mut top = laid.things.iter().filter(|t| t.within.is_empty());
        s.view.opened = match (top.next(), top.next()) {
            (Some(one), None) => Some(one.id.clone()),
            _ => None,
        };
        Some(s)
    }

    /// Lets the one that is being kept come to its end, and no more after it.
    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
    }

    /// Keeps these, one after another, on a thread of its own. `goals` says
    /// where those of each application go. `beside` keeps an improved one as one
    /// more, and leaves the one that is there.
    pub fn keep(
        &mut self,
        way: &Way,
        keys: &[String],
        goals: BTreeMap<String, Goal>,
        anew: Anew,
        tell: Tell,
    ) {
        self.stop = Arc::default();
        let mut work = Vec::new();
        for key in keys {
            let Some(o) = self.one(key) else { continue };
            let (Some(app), Some(laid)) = (&o.entry.app, &o.entry.laid) else {
                continue;
            };
            work.push(Work {
                key: key.clone(),
                stamp: o.stamp.clone(),
                title: o.entry.name.clone(),
                app: app.clone(),
                things: laid.things.clone(),
                pages: o.entry.pages.iter().map(|p| p.1.clone()).collect(),
                answer: self.folder.answer(&o.entry),
                was: self.kept.get(key).cloned(),
            });
        }
        let doing = Doing {
            way: way.clone(),
            folder: self.folder.clone(),
            book: self.book.clone(),
            goals,
            anew,
            tell,
            stop: self.stop.clone(),
        };
        std::thread::spawn(move || doing.all(work));
    }

    /// Works out what an improved one would change: [`Told::Changes`].
    pub fn compare(&self, way: &Way, key: &str, tell: Tell) {
        let Some(b) = self.better(way, key) else {
            return;
        };
        let key = key.to_owned();
        std::thread::spawn(move || tell(Told::Changes(key, b.changes().map(|c| c.1))));
    }

    /// Changes in it what the person has seen, and nothing else.
    pub fn change(&self, way: &Way, key: &str, seen: Changes, tell: Tell) {
        let Some(b) = self.better(way, key) else {
            return;
        };
        let key = key.to_owned();
        std::thread::spawn(move || {
            let came = b.change(&seen);
            tell(match came {
                Ok(None) => Told::Changed(key, Ok(b.top)),
                // it was changed since they looked
                Ok(Some(now)) => Told::Changes(key, Ok(now)),
                Err(why) => Told::Changed(key, Err(why)),
            });
        });
    }

    fn better(&self, way: &Way, key: &str) -> Option<Better> {
        let o = self.one(key)?;
        let How::Better(top) = &o.how else {
            return None;
        };
        let pages: Vec<u32> = o.entry.pages.iter().map(|p| p.0).collect();
        Some(Better {
            way: way.clone(),
            book: self.book.clone(),
            key: key.to_owned(),
            stamp: o.stamp.clone(),
            top: top.clone(),
            app: o.entry.app.clone()?,
            new: o.entry.laid.as_ref()?.things.clone(),
            answer: self.folder.answer(&o.entry),
            pages,
        })
    }
}

/// What is at the top of these spaces. What was broken off on this device is
/// taken out again.
fn tops(
    way: &Way,
    spaces: &[(Arc<App>, Id)],
    book: &Book,
    kept: &HashMap<String, Kept>,
) -> Res<Vec<Top>> {
    let mut out = Vec::new();
    let mut lines: Vec<(Arc<App>, Bring)> = Vec::new();
    for (app, space) in spaces {
        if !lines.iter().any(|l| l.0 == *app) {
            lines.push((app.clone(), Bring::open(way, app.clone())?));
        }
        let own = lines.iter_mut().find(|l| l.0 == *app);
        let Some((_, b)) = own else { continue };
        for t in there(b, &app.doc, space)? {
            let title = app.doc.kind(t.kind).and_then(|k| k.title());
            if !t.within.is_empty() || title.is_none() {
                continue;
            }
            out.push(Top {
                space: space.clone(),
                title: title.map_or("", |f| t.text(f.key)).to_owned(),
                thing: t.id,
            });
        }
        let half = kept.iter().filter(|(_, k)| !k.whole && !k.left);
        for (key, k) in half.filter(|(_, k)| k.space == *space) {
            let Some(at) = out.iter().position(|t| t.thing == k.thing) else {
                continue;
            };
            if out[at].title == PART {
                let gone = Record::new().with(0, 35u64).with(1, bytes(&k.thing));
                b.line.write(&bytes(space), vec![gone])?;
                out.remove(at);
                book.add(&["gone", key])?;
            } else {
                // it was whole, and only not yet written down
                book.add(&["kept", key, &k.stamp, space, &k.thing])?;
            }
        }
    }
    Ok(out)
}

/// All that is in a space, of one moment.
fn there(b: &mut Bring, doc: &Document, space: &Id) -> Res<Vec<Thing>> {
    for _ in 0..10 {
        let (all, _, changed) = b.line.things(space, None)?;
        if !changed {
            let all = all.iter().map(|n| thing(doc, n));
            let all = all.collect::<Res<Vec<_>>>()?;
            return Ok(all.into_iter().filter_map(|t| t.1).collect());
        }
    }
    Err("It was being changed all the while. Try again.".into())
}

struct Work {
    key: String,
    stamp: String,
    title: String,
    app: Arc<App>,
    things: Vec<Thing>,
    pages: Vec<String>,
    answer: String,
    was: Option<Kept>,
}

/// The thread that keeps them.
struct Doing {
    way: Way,
    folder: Arc<Folder>,
    book: Book,
    goals: BTreeMap<String, Goal>,
    anew: Anew,
    tell: Tell,
    stop: Arc<AtomicBool>,
}

impl Doing {
    fn all(mut self, work: Vec<Work>) {
        let mut wrong = 0;
        for w in work {
            // what stops some one after another, stops the next as well
            if self.stop.load(Relaxed) || wrong == 3 {
                break;
            }
            let came = self.one(&w);
            wrong = came.as_ref().map_or(wrong + 1, |_| 0);
            (self.tell)(Told::Kept(w.key, came));
        }
        (self.tell)(Told::Over);
    }

    fn one(&mut self, w: &Work) -> Res<Top> {
        let mut b = Bring::open(&self.way, w.app.clone())?;
        let name = &w.app.doc.name;
        let goal = self.goals.get(name).cloned().unwrap_or(Goal {
            name: name.clone(),
            ..Goal::default()
        });
        let space = match goal.space.filter(|_| !goal.new) {
            Some(s) => s,
            None => {
                let s = b.start(&goal.name)?;
                self.book.add(&["goal", name, &s, &goal.name])?;
                let made = Goal {
                    space: Some(s.clone()),
                    new: false,
                    name: goal.name,
                };
                self.goals.insert(name.clone(), made);
                s
            }
        };
        let work = self.book.0.join("pages");
        let _ = fs::remove_dir_all(&work);
        let came = (|| {
            fs::create_dir_all(&work).map_err(e)?;
            let mut files = HashMap::new();
            let used = w.things.iter().flat_map(|t| &t.fields);
            for (_, v) in used {
                let Value::File(f) = v else { continue };
                let n = f.strip_prefix("page:").and_then(|n| n.parse().ok());
                let Some(at) = n.and_then(|n: usize| w.pages.get(n.checked_sub(1)?)) else {
                    continue;
                };
                if files.contains_key(f) {
                    continue;
                }
                let to = work.join(format!("{}.jpg", files.len()));
                let picture = (self.anew)(&self.folder.page(at)?)?;
                fs::write(&to, picture).map_err(e)?;
                files.insert(f.clone(), to);
            }
            // a page there is no picture of any more is left out
            let mut things = w.things.clone();
            for t in &mut things {
                let has = |v: &Value| !matches!(v, Value::File(f) if !files.contains_key(f));
                t.fields.retain(|(_, v)| has(v));
            }
            self.book.add(&["began", &w.key, &w.stamp, &space, ""])?;
            let (book, key, stamp, at) = (
                self.book.clone(),
                w.key.clone(),
                w.stamp.clone(),
                space.clone(),
            );
            b.began = Some(Box::new(move |top| {
                let one = top.first().map(|t| hex(t)).unwrap_or_default();
                // without it the half one says itself that it is not whole
                let _ = book.add(&["began", &key, &stamp, &at, &one]);
            }));
            let tell = self.tell.clone();
            let top = b.put(&space, &things, &files, |done, of| {
                tell(Told::Putting(done, of))
            });
            let top = match top {
                Ok(top) => top,
                Err(why) => {
                    // it is as it was before
                    let _ = match &w.was {
                        Some(k) if k.whole => {
                            let all = ["kept", &w.key, &k.stamp, &k.space, &k.thing];
                            self.book.add(&all)
                        }
                        _ => self.book.add(&["gone", &w.key]),
                    };
                    return Err(why);
                }
            };
            Ok(top.into_iter().next().unwrap_or_default())
        })();
        let _ = fs::remove_dir_all(&work);
        let thing = came?;
        self.book.add(&["kept", &w.key, &w.stamp, &space, &thing])?;
        // without it an improved one can only be kept beside it
        let _ = fs::write(self.book.answer(&w.key), &w.answer);
        Ok(Top {
            space,
            thing,
            title: w.title.clone(),
        })
    }
}

// ---------------------------------------------------------- an improved one

struct Better {
    way: Way,
    book: Book,
    key: String,
    stamp: String,
    top: Top,
    app: Arc<App>,
    new: Vec<Thing>,
    answer: String,
    pages: Vec<u32>,
}

impl Better {
    /// What would be changed as things are now, and the way to change it.
    fn changes(&self) -> Res<(Bring, Option<Changes>)> {
        let mut b = Bring::open(&self.way, self.app.clone())?;
        let now = there(&mut b, &self.app.doc, &self.top.space)?;
        let old = fs::read_to_string(self.book.answer(&self.key)).ok();
        let old = old.and_then(|t| {
            let mut a = Form::of(&self.app.encoded)?.read(&[&t]).ok()?;
            a.only(&self.pages);
            let pages = Pages {
                many: self.pages.len() as u32,
                named: Vec::new(),
            };
            Some(a.things(&pages, 0).things)
        });
        let all = old.and_then(|old| {
            let top = |all: &[Thing]| {
                let mut top = all.iter().filter(|t| t.within.is_empty());
                top.next()
                    .filter(|_| top.next().is_none())
                    .map(|t| t.id.clone())
            };
            let from = [top(&old)?, self.top.thing.clone(), top(&self.new)?];
            changes(&self.app.doc, [&old, &now, &self.new], from)
        });
        Ok((b, all))
    }

    /// Changes what was seen. If that is no longer all as it was, nothing is
    /// changed, and what it would be now is the answer.
    fn change(&self, seen: &Changes) -> Res<Option<Option<Changes>>> {
        let (mut b, now) = self.changes()?;
        if now.as_ref() != Some(seen) {
            return Ok(Some(now));
        }
        let set = |c: &Change| {
            let r = Record::new().with(0, 33u64).with(1, bytes(&c.thing));
            r.with(2, c.key).with_opt(3, c.now.as_ref().map(wire))
        };
        for some in seen.all.chunks(50) {
            let ops = some.iter().map(set).collect();
            b.line.write(&bytes(&self.top.space), ops)?;
        }
        let Top { space, thing, .. } = &self.top;
        self.book
            .add(&["kept", &self.key, &self.stamp, space, thing])?;
        let _ = fs::write(self.book.answer(&self.key), &self.answer);
        Ok(None)
    }
}

/// Things under each other, each list in its order.
struct Tree<'a>(HashMap<(&'a str, u64), Vec<&'a Thing>>);

impl<'a> Tree<'a> {
    fn of(doc: &Document, all: &'a [Thing]) -> Tree<'a> {
        let mut t: HashMap<(&str, u64), Vec<&Thing>> = HashMap::new();
        for one in all {
            t.entry((&one.within, one.kind)).or_default().push(one);
        }
        for ((_, kind), all) in &mut t {
            if let Some(k) = doc.kind(*kind) {
                look::order::sort(k, all);
            }
        }
        Tree(t)
    }
}

/// What makes `new` of what `old` was, in `now`: of the three, only words and
/// numbers may differ. None where they are not the same things in the same
/// places. What stands otherwise in `now` than in `old` is the person's, and
/// what `old` and `new` do not have at all, such as a tick or a note, is not
/// looked at.
fn changes(doc: &Document, all: [&[Thing]; 3], from: [Id; 3]) -> Option<Changes> {
    let trees = all.map(|a| Tree::of(doc, a));
    let find = |i: usize| all[i].iter().find(|t| t.id == from[i]);
    let mut out = Changes::default();
    let mut left = vec![([find(0)?, find(1)?, find(2)?], String::new())];
    if left[0].0.iter().any(|t| t.kind != left[0].0[0].kind) {
        return None;
    }
    while let Some(([old, now, new], within)) = left.pop() {
        let k = doc.kind(old.kind)?;
        let by = [k.field("name").filter(|f| f.ty == Type::Text), k.title()];
        let mut called = by.into_iter().flatten().map(|f| now.text(f.key).trim());
        let own = called.find(|t| !t.is_empty());
        let page = new.fields.iter().find_map(|(_, v)| match v {
            Value::File(f) => f
                .strip_prefix("page:")?
                .parse::<usize>()
                .ok()?
                .checked_sub(1),
            _ => None,
        });
        let round: Vec<u64> = k.field("lap").iter().map(|f| f.key).collect();
        for f in &k.fields {
            let words = matches!(f.ty, Type::Text | Type::Integer) && !f.list;
            if !words || f.name == look::order::FIELD || round.contains(&f.key) {
                continue;
            }
            let [a, b, c] = [old, now, new].map(|t| t.get(f.key));
            if a == c || b == c {
                continue;
            }
            if a != b {
                out.own += 1;
                continue;
            }
            let of = match own {
                Some(own) if within.is_empty() => own.to_owned(),
                Some(own) => format!("{within}, {own}"),
                None => within.clone(),
            };
            out.all.push(Change {
                thing: now.id.clone(),
                key: f.key,
                of,
                was: b.cloned(),
                now: c.cloned(),
                page,
            });
            if out.all.len() > MOST_CHANGES {
                return None;
            }
        }
        // the last goes in first, so that they come out in their order
        for k in doc.kinds.iter().rev() {
            let of = |i: usize, t: &'_ Thing| {
                let some = trees[i].0.get(&(t.id.as_str(), k.kind));
                some.map_or(Vec::new(), Vec::clone)
            };
            let [a, b, c] = [of(0, old), of(1, now), of(2, new)];
            if a.is_empty() && c.is_empty() {
                continue;
            }
            if a.len() != b.len() || a.len() != c.len() {
                return None;
            }
            let name = own.unwrap_or_default().to_owned();
            let each = a.into_iter().zip(b).zip(c).rev();
            left.extend(each.map(|((a, b), c)| ([a, b, c], name.clone())));
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str =
        "[cardinal: Patterns]\n[pattern]\nname: Sock\n[row]\nname: Row 1\nwords: Knit 40.\n\
        [row]\nname: Row 2\nwords: Purl.\n[row]\nname: Row 3\nwords: K2, p2 to end.\n[end]\n";

    fn laid(app: &App, text: &str, now: i64) -> Vec<Thing> {
        let answer = Form::of(&app.encoded).unwrap().read(&[text]).unwrap();
        answer.things(&Pages::default(), now).things
    }

    /// The same as they are in a space: by ids of its own.
    fn kept(all: &[Thing]) -> Vec<Thing> {
        let new = |id: &Id| match id.is_empty() {
            true => Id::new(),
            false => format!("aa{id}"),
        };
        let one = |t: &Thing| Thing {
            id: new(&t.id),
            within: new(&t.within),
            ..t.clone()
        };
        all.iter().map(one).collect()
    }

    fn patterns() -> Arc<App> {
        let mut all = crate::apps().into_iter();
        all.find(|a| a.doc.name == "Patterns").unwrap()
    }

    fn differ(old: &str, now: &[Thing], new: &str) -> Option<Changes> {
        let app = patterns();
        let (old, new) = (laid(&app, old, 5), laid(&app, new, 9));
        let from = [&old[0], &now[0], &new[0]].map(|t| t.id.clone());
        changes(&app.doc, [&old, now, &new], from)
    }

    #[test]
    fn an_improved_one_changes_words_and_no_tick() {
        let app = patterns();
        let mut now = kept(&laid(&app, ONE, 5));
        let k = app.doc.named("row").unwrap();
        let done = k.field("done").unwrap().key;
        let words = k.field("words").unwrap().key;
        let row = |now: &[Thing], n: usize| {
            let mut rows = now.iter().enumerate().filter(|t| t.1.kind == k.kind);
            rows.nth(n).unwrap().0
        };
        let (first, last) = (row(&now, 0), row(&now, 2));
        now[first].set(done, Some(Value::Yes(true)));
        let better = ONE
            .replace("Knit 40", "Knit 48")
            .replace("K2, p2", "K1, p1");
        let c = differ(ONE, &now, &better).unwrap();
        assert_eq!((c.all.len(), c.own), (2, 0), "{c:?}");
        assert_eq!(c.all[0].thing, now[first].id);
        assert_eq!(c.all[0].of, "Sock, Row 1");
        assert_eq!(c.all[0].now, Some(Value::Text("Knit 48.".into())));
        assert!(c.all.iter().all(|c| c.key == words));

        // what the person has put right themselves stays as it is
        now[last].set(words, Some(Value::Text("K3, p3 to end.".into())));
        let c = differ(ONE, &now, &better).unwrap();
        assert_eq!((c.all.len(), c.own), (1, 1));
        assert_eq!(differ(ONE, &now, ONE), Some(Changes::default()));

        // a row more or less has no place to go to
        assert_eq!(
            differ(
                ONE,
                &now,
                &ONE.replace("[row]\nname: Row 2\nwords: Purl.\n", "")
            ),
            None
        );
        now.remove(last);
        assert_eq!(differ(ONE, &now, &better), None);
    }

    #[test]
    fn what_was_kept_is_known_again() {
        let at = std::env::temp_dir().join(format!("shelf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&at);
        let b = Book(at.join("book"));
        assert!(b.read().0.is_empty());
        b.add(&["goal", "Patterns", "0a", "Knit\tting\n"]).unwrap();
        b.add(&["began", "k-1", "s1", "0a", ""]).unwrap();
        b.add(&["kept", "k-1", "s1", "0a", "11"]).unwrap();
        b.add(&["began", "k-2", "s2", "0a", "12"]).unwrap();
        b.add(&["left", "k-3", "s3", "", ""]).unwrap();
        // the last line was broken off
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(b.0.join(KEPT))
            .unwrap();
        f.write_all(b"kept\tk-9\ts").unwrap();
        let (all, goals) = b.read();
        assert_eq!(all.len(), 3);
        assert!(all["k-1"].whole && !all["k-2"].whole && all["k-3"].left);
        assert_eq!(goals["Patterns"].name, "Knit ting ");
        b.add(&["gone", "k-1"]).unwrap();
        b.add(&["gone", "k-1"]).unwrap();
        assert_eq!(b.read().0.len(), 2);
        fs::remove_dir_all(at).unwrap();
    }

    #[test]
    fn a_folder_brought_again_is_known_and_an_improved_one_too() {
        let at = std::env::temp_dir().join(format!("shelf-list-{}", std::process::id()));
        let _ = fs::remove_dir_all(&at);
        let made = at.join("in").join(crate::folder::NAME);
        fs::create_dir_all(made.join("results")).unwrap();
        let list =
            "x\nfor: Patterns\n[source: 01-a]\npages: 1\nkey: 00000000000000aa\nfile: a.jpg\n\
                    [source: 02-b]\npages: 1\nkey: 00000000000000bb\nfile: b.jpg\n";
        fs::write(made.join("sources.txt"), list).unwrap();
        for of in ["01-a", "02-b"] {
            fs::create_dir(made.join(of)).unwrap();
            fs::write(made.join(of).join("page-01.txt"), "").unwrap();
        }
        let put = |name: &str, text: &str| {
            let of = name.rsplit_once('-').unwrap().0;
            let text = format!("[from: {of}, pages 1]\n{text}");
            fs::write(made.join(format!("results/{name}.txt")), text).unwrap();
        };
        put("01-a-1", ONE);
        put(
            "02-b-1",
            &ONE.replace("Sock", "Hat")
                .replace("[end]", "[unsure: Row 2]\n[end]"),
        );
        let book = at.join("book");
        let open = || Shelf::open(&book, &at.join("in"), 7).unwrap();
        let mut s = open();
        assert_eq!(s.ready(), ["00000000000000aa-1"]);
        assert!(!s.known() && matches!(&s.all[1].how, How::Look(_)));
        let top = |thing: &str, title: &str| Top {
            space: "0a".into(),
            thing: thing.into(),
            title: title.into(),
        };
        // one of that name is there, from another device
        s.heard(&Told::Tops(Ok(vec![top("99", "sock")])));
        assert!(s.ready().is_empty());
        let How::Look(why) = &s.all[0].how else {
            panic!()
        };
        assert!(why[0].contains("already"), "{why:?}");

        // kept: brought again, it is there
        let (key, stamp) = (s.all[0].entry.key.clone(), s.all[0].stamp.clone());
        s.book.add(&["kept", &key, &stamp, "0a", "11"]).unwrap();
        s.heard(&Told::Kept(key.clone(), Ok(top("11", "Sock"))));
        assert_eq!(s.all[0].how, How::There(top("11", "Sock")));
        // read better since, and deleted since
        put("01-a-1", &ONE.replace("Knit 40", "Knit 48"));
        let mut s = open();
        s.heard(&Told::Tops(Ok(vec![top("11", "Sock")])));
        assert_eq!(s.all[0].how, How::Better(top("11", "Sock")));
        s.heard(&Told::Tops(Ok(vec![])));
        assert_eq!(s.all[0].how, How::Deleted);
        s.heard(&Told::Tops(Ok(vec![top("11", "Sock")])));
        s.leave(&key).unwrap();
        assert_eq!(s.all[0].how, How::There(top("11", "Sock")));

        // not wanted, and taken back
        let other = s.all[1].entry.key.clone();
        s.leave(&other).unwrap();
        assert_eq!(s.all[1].how, How::Left);
        s.take_back(&other).unwrap();
        assert!(matches!(&s.all[1].how, How::Look(_)));
        fs::remove_dir_all(at).unwrap();
    }
}
