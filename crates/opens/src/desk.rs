//! Pages on their way into a space (`basics/import.md`), for a window: what
//! the person has given so far, kept in files. They go to another app with it
//! and come back, and by then the system may have stopped this one: so each
//! step is kept as it is made, and the next start finds it as it was left.
//!
//! Nothing here asks an AI anything. The pictures given to it are to have
//! nothing in them that a camera wrote: a window makes them anew.

use crate::{App, Bring, News, Place, Res, Way};
use import::{Answer, Form, Laid, Pages, Wrong};
use look::{Id, Session, Thing, Type};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// How the files of one are called, each with its number.
const PART: &str = "answer-";
const NAMED: &str = "named-";

/// Stands where the space would.
const NEW: &str = "new";
/// There while it is put in its space.
const PUTTING: &str = "putting";

/// A window has made it a JPEG, and others are to know it as one.
fn paged(n: usize) -> String {
    format!("page-{n}.jpg")
}

/// Where the pages go: a space there is, or a new one.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Goal {
    pub space: Option<Id>,
    /// The person wants a new one, whatever there is.
    pub new: bool,
    pub name: String,
}

pub struct Desk {
    dir: PathBuf,
    pub app: Arc<App>,
    pub goal: Goal,
    /// What the AI is to know, such as the size.
    pub note: String,
    form: Form,
    /// How many pages there are.
    pub pages: usize,
    /// It was being put in its space when the window was stopped: some of it
    /// may be there.
    pub half: bool,
    /// The answer as it came, in its parts.
    parts: Vec<String>,
    named: Vec<String>,
    pub came: Option<Came>,
    pub wrong: Option<Wrong>,
}

/// An answer that was read.
pub struct Came {
    pub answer: Answer,
    pub laid: Laid,
}

fn no(what: &str) -> impl Fn(std::io::Error) -> String + '_ {
    move |why| format!("{what} could not be kept: {why}")
}

/// Whether pages can be brought into spaces of an application: it has a place
/// for a picture, and something to ask for.
pub fn brings(app: &App) -> bool {
    let mut fields = app.doc.kinds.iter().flat_map(|k| &k.fields);
    fields.any(|f| f.ty == Type::File) && Form::of(&app.encoded).is_some()
}

impl Desk {
    /// One begun now, in place of any there was.
    pub fn begin(dir: &Path, app: Arc<App>, goal: Goal) -> Res<Desk> {
        let form = Form::of(&app.encoded).ok_or("Pages cannot be brought into this.")?;
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).map_err(no("It"))?;
        let desk = Desk {
            dir: dir.to_owned(),
            app,
            goal,
            note: String::new(),
            form,
            pages: 0,
            half: false,
            parts: Vec::new(),
            named: Vec::new(),
            came: None,
            wrong: None,
        };
        desk.keep()?;
        Ok(desk)
    }

    /// One for an answer that came by itself, from another app: it says what
    /// it is for, and goes into the first of these spaces it fits.
    pub fn for_answer(
        dir: &Path,
        apps: &[Arc<App>],
        places: &[Place],
        answer: &str,
    ) -> Option<Desk> {
        let name = import::application(answer)?;
        let app = apps
            .iter()
            .find(|a| a.doc.name.eq_ignore_ascii_case(name))?;
        let goal = Goal {
            name: app.doc.name.clone(),
            ..Goal::default()
        };
        let mut desk = Desk::begin(dir, app.clone(), goal).ok()?;
        desk.goal = desk.settle(places);
        desk.keep().ok()?;
        Some(desk)
    }

    /// Where it goes as things are now: where it was to go, if that is still
    /// there; or the first it fits; or a new one.
    pub fn settle(&self, places: &[Place]) -> Goal {
        let mut fits = places.iter().filter(|p| self.fits(p));
        let same = |p: &&Place| {
            let was = self.goal.space.as_ref();
            was.is_some_and(|s| p.id == *s || p.was.contains(s))
        };
        let new = self.goal.new;
        let to = (fits.clone().find(same))
            .or_else(|| fits.next())
            .filter(|_| !new);
        Goal {
            new,
            space: to.map(|p| p.id.clone()),
            name: to.map_or(&self.goal.name, |p| &p.name).clone(),
        }
    }

    /// The one that was begun, as it was left.
    pub fn left(dir: &Path, apps: &[Arc<App>], now: i64) -> Option<Desk> {
        let text = fs::read_to_string(dir.join("desk")).ok()?;
        let mut lines = text.lines();
        let mut next = || lines.next().unwrap_or_default().to_owned();
        let (app, space, name) = (next(), next(), next());
        let app = apps.iter().find(|a| a.doc.name == app)?.clone();
        let note = lines.collect::<Vec<_>>().join("\n");
        let many = |of: &str| {
            let there = |n: &usize| dir.join(format!("{of}{n}")).exists();
            (1..).take_while(there).count()
        };
        let parts = (1..=many(PART))
            .filter_map(|n| fs::read_to_string(dir.join(format!("{PART}{n}"))).ok());
        let named = fs::read_to_string(dir.join("names")).unwrap_or_default();
        let mut desk = Desk {
            dir: dir.to_owned(),
            form: Form::of(&app.encoded)?,
            app,
            goal: Goal {
                new: space == NEW,
                space: Some(space).filter(|s| !s.is_empty() && s != NEW),
                name,
            },
            note,
            pages: (1..).take_while(|n| dir.join(paged(*n)).exists()).count(),
            half: dir.join(PUTTING).exists(),
            parts: parts.collect(),
            named: named.lines().map(str::to_owned).collect(),
            came: None,
            wrong: None,
        };
        desk.read(now);
        Some(desk)
    }

    fn keep(&self) -> Res<()> {
        let line = |s: &str| s.replace(['\n', '\r'], " ");
        let new = self.goal.new.then(|| NEW.to_owned());
        let space = new.or(self.goal.space.clone()).unwrap_or_default();
        let text = [
            &line(&self.app.doc.name),
            &space,
            &line(&self.goal.name),
            &self.note,
        ];
        let text = text.map(String::as_str).join("\n");
        fs::write(self.dir.join("desk"), text).map_err(no("It"))
    }

    pub fn aim(&mut self, goal: Goal) -> Res<()> {
        self.goal = goal;
        self.keep()
    }

    pub fn say(&mut self, note: &str) -> Res<()> {
        self.note = note.trim().chars().take(500).collect();
        self.keep()
    }

    /// The text to give an AI with the pages.
    pub fn question(&self) -> String {
        self.form.question(&self.note)
    }

    /// Where the page with this number is, or is to be put, from 1.
    pub fn page(&self, n: usize) -> PathBuf {
        self.dir.join(paged(n))
    }

    /// One more page, which is taken from where it is.
    pub fn add_page(&mut self, from: &Path) -> Res<()> {
        if self.pages >= import::MOST_PAGES {
            return Err(format!("{} pages is the most.", import::MOST_PAGES));
        }
        let to = self.page(self.pages + 1);
        let moved = fs::rename(from, &to).or_else(|_| fs::copy(from, &to).map(|_| ()));
        moved.map_err(no("A page"))?;
        self.pages += 1;
        Ok(())
    }

    pub fn no_pages(&mut self) {
        for n in 1..=self.pages {
            let _ = fs::remove_file(self.page(n));
        }
        self.pages = 0;
        let _ = fs::remove_file(self.source());
    }

    /// Where the PDF is, or is to be put, that all the pages are of: an AI is
    /// better given that than its pages as pictures.
    pub fn source(&self) -> PathBuf {
        self.dir.join("pages.pdf")
    }

    /// An answer, or the rest of one that stopped before its end.
    pub fn given(&mut self, text: &str, now: i64) -> Res<()> {
        if text.len() > import::MOST_BYTES {
            return Err("That is longer than any answer is.".into());
        }
        let more = self.came.as_ref().is_some_and(|c| c.answer.go_on.is_some());
        if !more {
            for n in 1..=self.parts.len() {
                let _ = fs::remove_file(self.dir.join(format!("{PART}{n}")));
            }
            self.parts.clear();
        }
        self.parts.push(text.to_owned());
        let at = self.dir.join(format!("{PART}{}", self.parts.len()));
        fs::write(at, text).map_err(no("The answer"))?;
        self.read(now);
        Ok(())
    }

    /// A package an AI made: its answer, and pictures by their names. Answers
    /// where the pictures are, for the window to make each anew in its place,
    /// or take it away; it says then that they are [`Desk::settled`].
    pub fn package(&mut self, bytes: &[u8], now: i64) -> Res<Vec<PathBuf>> {
        let p = import::package::open(bytes)?;
        for n in 0..self.named.len() {
            let _ = fs::remove_file(self.dir.join(format!("{NAMED}{n}")));
        }
        self.named = p
            .pictures
            .iter()
            .map(|x| x.0.replace(['\n', '\r'], " "))
            .collect();
        let mut out = Vec::new();
        for (n, (_, b)) in p.pictures.iter().enumerate() {
            let at = self.dir.join(format!("{NAMED}{n}"));
            fs::write(&at, b).map_err(no("A picture"))?;
            out.push(at);
        }
        fs::write(self.dir.join("names"), self.named.join("\n")).map_err(no("The pictures"))?;
        self.given(&p.answer, now)?;
        Ok(out)
    }

    pub fn settled(&mut self, now: i64) {
        self.read(now);
    }

    /// Reads what there is of the answer.
    fn read(&mut self, now: i64) {
        (self.came, self.wrong) = (None, None);
        if self.parts.is_empty() {
            return;
        }
        let parts: Vec<&str> = self.parts.iter().map(String::as_str).collect();
        match self.form.read(&parts) {
            Ok(answer) => {
                let there =
                    |(n, _): &(usize, &String)| self.dir.join(format!("{NAMED}{n}")).exists();
                let named = self.named.iter().enumerate().filter(there);
                let pages = Pages {
                    many: self.pages as u32,
                    named: named.map(|x| x.1.clone()).collect(),
                };
                let laid = answer.things(&pages, now);
                self.came = Some(Came { answer, laid });
            }
            Err(wrong) => self.wrong = Some(wrong),
        }
    }

    /// Whether an answer could be for these pages: it says no other
    /// application's name.
    pub fn takes(&self, answer: &str) -> bool {
        let name = import::application(answer);
        name.is_none_or(|n| n.eq_ignore_ascii_case(&self.app.doc.name))
    }

    /// Where each file is that a thing here names.
    pub fn file(&self, name: &str) -> Option<PathBuf> {
        let at = match Laid::page(name) {
            Some(n) => self.page(n),
            None => {
                let name = Laid::named(name)?;
                let n = self.named.iter().position(|x| x == name)?;
                self.dir.join(format!("{NAMED}{n}"))
            }
        };
        at.exists().then_some(at)
    }

    /// What would be kept, as a space of its own that nothing can be done to:
    /// it is drawn as it will look.
    pub fn trial(&self, look: Option<String>) -> Option<Session> {
        let things = &self.came.as_ref()?.laid.things;
        let mut s = Session::new(self.app.doc.clone(), self.app.look.clone(), look);
        s.name.clone_from(&self.goal.name);
        s.told(true, things.clone(), Vec::new(), None);
        let mut top = things.iter().filter(|t| t.within.is_empty());
        s.view.opened = match (top.next(), top.next()) {
            (Some(one), None) => Some(one.id.clone()),
            _ => None,
        };
        Some(s)
    }

    /// Whether all of it is there to be kept.
    pub fn ready(&self) -> bool {
        self.came.as_ref().is_some_and(|c| c.answer.go_on.is_none())
    }

    /// Puts it in its space, on a thread of its own: what comes of it is told
    /// as [`News::Bringing`] and [`News::Brought`]. What was given here is
    /// kept until [`Desk::done`].
    pub fn put(&self, way: &Way) {
        let Some(things) = self.came.as_ref().map(|c| c.laid.things.clone()) else {
            return;
        };
        let names = things
            .iter()
            .flat_map(|t| &t.fields)
            .filter_map(|(_, v)| match v {
                look::Value::File(f) => Some((f.clone(), self.file(f)?)),
                _ => None,
            });
        let files: HashMap<Id, PathBuf> = names.collect();
        let (way, app, goal) = (way.clone(), self.app.clone(), self.goal.clone());
        let mark = self.dir.join(PUTTING);
        let _ = fs::write(&mark, "");
        std::thread::spawn(move || {
            let came = all(&way, app, goal, &things, &files);
            let _ = fs::remove_file(mark);
            (way.tell)(match came {
                Ok((space, top)) => News::Brought { space, top },
                Err(why) => News::NotBrought(why),
            });
        });
    }

    /// It is in its space, or not wanted: what was given here goes.
    pub fn done(self) {
        let _ = fs::remove_dir_all(&self.dir);
    }

    /// Those of these spaces it could go into.
    pub fn fits(&self, p: &Place) -> bool {
        let same = |a: &Arc<App>| a.encoded == self.app.encoded;
        p.change && p.ended.is_none() && p.app.as_ref().is_some_and(same)
    }
}

fn all(
    way: &Way,
    app: Arc<App>,
    goal: Goal,
    things: &[Thing],
    files: &HashMap<Id, PathBuf>,
) -> Res<(Id, Vec<Id>)> {
    let mut line = Bring::open(way, app)?;
    let space = match goal.space {
        Some(space) => space,
        None => line.start(&goal.name)?,
    };
    let tell = way.tell.clone();
    let top = line.put(&space, things, files, |done, many| {
        tell(News::Bringing(done, many))
    })?;
    Ok((space, top))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = "[cardinal: Patterns]\n[page: 1]\n[pattern]\nname: Sock\n[row]\nname: Row 1\nwords: Knit.\n[row]\nname: Row 2\nwords: Purl.\n[end]\n";

    fn begun(name: &str) -> (PathBuf, Desk) {
        let dir = std::env::temp_dir().join(format!("desk-{name}-{}", std::process::id()));
        let app = crate::apps()
            .into_iter()
            .find(|a| a.doc.name == "Patterns")
            .unwrap();
        let goal = Goal {
            space: Some("0a".into()),
            new: false,
            name: "Knitting".into(),
        };
        let mut d = Desk::begin(&dir, app, goal).unwrap();
        let page = std::env::temp_dir().join(format!("desk-{name}-page-{}", std::process::id()));
        fs::write(&page, "a page").unwrap();
        d.add_page(&page).unwrap();
        d.say("size M\nin wool").unwrap();
        (dir, d)
    }

    #[test]
    fn it_is_found_as_it_was_left_at_every_step() {
        let (dir, mut d) = begun("left");
        assert!(d.page(1).extension().is_some_and(|e| e == "jpg") && !d.half);
        let left = || Desk::left(&dir, &crate::apps(), 5).unwrap();
        let l = left();
        assert_eq!(
            (l.pages, l.note.as_str(), &l.goal),
            (1, "size M\nin wool", &d.goal)
        );
        assert!(l.came.is_none() && l.question().contains("size M"));

        // cut off, and the rest given to one that was started again
        // at the line after the last whole one, as the AI is asked
        let (one, two) = ANSWER.split_at(ANSWER.find("words: Knit").unwrap());
        d.given(&format!("{one}words: Kn"), 5).unwrap();
        assert!(!d.ready());
        let mut l = left();
        assert!(l.came.is_some() && !l.ready());
        l.given(two, 5).unwrap();
        assert!(l.ready());
        let l = left();
        assert!(l.ready());
        let laid = &l.came.as_ref().unwrap().laid;
        assert_eq!(laid.things.iter().filter(|t| t.kind == 2).count(), 2);
        assert!(
            l.file("page:1").is_some() && l.file("page:2").is_none() && l.file("file:x").is_none()
        );
        // drawn as it will look, on the one thing that came
        let s = l.trial(None).unwrap();
        assert_eq!(
            s.thing(s.view.opened.as_ref().unwrap()).unwrap().text(1),
            "Sock"
        );
        assert!(!s.change);

        // a whole one takes the place of one that was there
        let mut l = left();
        l.given(&ANSWER.replace("Sock", "Glove"), 5).unwrap();
        assert!(left().ready());
        // and one that is none says so, and what to tell the AI
        l.given("Sorry, I cannot read that.", 5).unwrap();
        let mut l = left();
        assert!(l.came.is_none() && !l.wrong.as_ref().unwrap().mend.is_empty());
        l.given(&ANSWER.replace("Patterns", "Recipes"), 5).unwrap();
        assert!(l.takes(ANSWER) && !l.takes("[cardinal: Recipes]"));
        l.done();
        assert!(Desk::left(&dir, &crate::apps(), 5).is_none());
    }

    #[test]
    fn an_answer_by_itself_finds_where_it_goes() {
        let dir = std::env::temp_dir().join(format!("desk-alone-{}", std::process::id()));
        let place = |id: &str, app: &str| Place {
            id: id.into(),
            whole: None,
            name: format!("My {app}"),
            app: crate::apps().into_iter().find(|a| a.doc.name == app),
            strange: false,
            change: true,
            rename: true,
            ended: None,
            with: Vec::new(),
            who: Vec::new(),
            was: Vec::new(),
            at: 0,
            bare: false,
        };
        let places = [
            place("0a", "Recipes"),
            place("0b", "Patterns"),
            place("0c", "Patterns"),
        ];
        let to = |places: &[Place]| Desk::for_answer(&dir, &crate::apps(), places, ANSWER).unwrap();
        assert_eq!(to(&places).goal.space.as_deref(), Some("0b"));
        assert_eq!(
            to(&places[..1]).goal,
            Goal {
                name: "Patterns".into(),
                ..Goal::default()
            }
        );
        // where it was to go is gone meanwhile, or goes on in another
        let mut d = to(&places);
        assert_eq!(d.settle(&places[2..]).space.as_deref(), Some("0c"));
        let moved = Place {
            was: vec!["0b".into()],
            ..place("0d", "Patterns")
        };
        assert_eq!(
            d.settle(&[places[2].clone(), moved]).space.as_deref(),
            Some("0d")
        );
        // a new one, by the person's own word
        d.aim(Goal {
            space: None,
            new: true,
            name: "Socks".into(),
        })
        .unwrap();
        assert_eq!(d.settle(&places), d.goal);
        assert_eq!(Desk::left(&dir, &crate::apps(), 5).unwrap().goal, d.goal);
        assert!(Desk::for_answer(&dir, &crate::apps(), &places, "Hello").is_none());
        d.done();
    }

    #[test]
    fn pages_come_into_what_has_a_place_for_a_picture() {
        let names: Vec<String> = crate::apps()
            .iter()
            .filter(|a| brings(a))
            .map(|a| a.doc.name.clone())
            .collect();
        assert_eq!(names, ["Recipes", "Patterns"]);
    }
}
