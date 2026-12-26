//! Applications' spaces, through the service's application interface
//! (`apps.md`) and nothing else, for a window of any toolkit: a program's,
//! which the person lets in, or their own ([`own`], D372). Everything that waits does so on a thread
//! of its own: one for what is asked and written, one that hears of changes, one
//! for pictures, and one for each question the person has to answer in Cardinal.
//! The window only ever sends, and hears what came by [`News`].

mod bring;
mod clear;
mod desk;
pub mod folder;
mod kinds;
pub mod ocr;
pub mod pdf;
mod recent;
mod safe;
pub mod shelf;

pub use bring::Bring;
pub use desk::{brings, Came, Desk, Goal};
pub use import::{package::is_zip, MOST_PAGES};
pub use kinds::{kinds, with, Entry, Listed, Page, Shown, FEW, PROGRAMS};
pub use photo;
pub use recent::now;

use cardinal_encoding::{Record, Value as Wire};
use look::{About, By, Document, Field, Id, Kind, Member, Op, Own, Thing, Type, Value};
use recent::Recent;
use socket2::{Domain, SockAddr, Socket, Type as Sort};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

/// An application this window can show: its document, the look it has where a
/// space brings none, and those that come with it to choose from, by name.
#[derive(Clone, Debug, PartialEq)]
pub struct App {
    pub doc: Document,
    pub encoded: Vec<u8>,
    /// What it is for, in its document's one sentence.
    pub sentence: String,
    /// What stands on its icon, as [`look::GLYPH`] is.
    pub glyph: &'static str,
    pub look: String,
    pub looks: &'static [(&'static str, &'static str)],
}

/// Those that come with this.
pub fn apps() -> Vec<Arc<App>> {
    let app = |a: look::App| {
        Arc::new(App {
            doc: a.doc,
            encoded: a.encoded,
            sentence: a.sentence,
            glyph: a.glyph,
            look: a.looks[0].1.to_owned(),
            looks: a.looks,
        })
    };
    look::library().into_iter().map(app).collect()
}

/// The icon of an application's spaces: the colours of its first look, and
/// what stands on it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Icon {
    pub fill: look::Colour,
    pub ink: look::Colour,
    pub glyph: &'static str,
}

impl App {
    pub fn icon(&self) -> Icon {
        let look = look::Look::read(&self.look, &self.doc);
        let look = look.or_else(|_| look::Look::read(&look::guess(&self.doc), &self.doc));
        let theme = look.map(|l| {
            l.draw(&self.doc, &look::Space::default(), &look::View::default())
                .theme
        });
        let (fill, ink) = theme.map_or((0xff5e5c64, 0xffffffff), |t| (t.strong, t.on_strong));
        Icon {
            fill,
            ink,
            glyph: self.glyph,
        }
    }
}

impl Icon {
    /// It as a picture: a tile with round corners.
    pub fn svg(&self) -> String {
        let colour = |c: look::Colour| format!("#{:06x}", c & 0xffffff);
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"128\" height=\"128\" viewBox=\"0 0 48 48\">\
             <rect width=\"48\" height=\"48\" rx=\"11\" fill=\"{}\"/><path transform=\"translate(9 9) scale(1.25)\" d=\"{}\" \
             fill=\"none\" stroke=\"{}\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>",
            colour(self.fill),
            self.glyph,
            colour(self.ink)
        )
    }
}

/// A space this program may see.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Place {
    pub id: Id,
    /// Its whole id, by which the person's own interface knows it; none for a
    /// program, which has only `id` for it.
    pub whole: Option<[u8; 32]>,
    pub name: String,
    /// The application it is of; none where nothing here says what it holds.
    pub app: Option<Arc<App>>,
    /// Then, whether there is something in it all the same. Otherwise it is
    /// on its way here.
    pub strange: bool,
    pub change: bool,
    /// Whether this program may give it another name for this person.
    pub rename: bool,
    pub ended: Option<String>,
    /// Who else is in it, by the names this person sees them by: none for one
    /// whose name is not known here.
    pub with: Vec<Option<String>>,
    /// Those, by the service's names for them.
    pub who: Vec<Id>,
    /// What it was called before by this program, the nearest first: the spaces
    /// it came in place of.
    pub was: Vec<Id>,
    /// When it was last opened here, or changed by anyone as far as was noticed
    /// here, in milliseconds since 1970; 0 where that is not known.
    pub at: u64,
    /// Its application neither comes with this nor was made to be shown by
    /// this: none of its spaces here brings a look. Another program keeps it,
    /// and what is in it can only be shown plainly (D386).
    pub bare: bool,
}

impl Place {
    /// What is said over all of it while it is open.
    pub fn says(&self) -> String {
        match self.ended {
            Some(_) => format!("“{}” ended. You can still read it.", self.name),
            None => String::new(),
        }
    }

    /// What stands in the place of a picture that could not be had. It comes to a
    /// device when it is first looked at, so until then another has it, which may
    /// be off or far away.
    pub fn not_had(&self, why: &str) -> String {
        let said = ["not available", "in touch", "could not be fetched"];
        let away = said.iter().any(|w| why.contains(w));
        if !away {
            return format!("This picture could not be shown: {why}");
        }
        let whose = match self.with.is_empty() {
            true => "another of your devices",
            false => "another device",
        };
        format!("This picture is on {whose}, which can't be reached now.")
    }

    /// What stands under its name where the spaces are listed: what it is,
    /// unless it is called that, and who else is in it, or that it has ended.
    pub fn under(&self) -> String {
        let kind = self.app.as_ref().map_or("", |a| &a.doc.name);
        if self.ended.is_some() {
            let kind = if kind.is_empty() { &self.name } else { kind };
            return format!("{kind}, ended: kept to read");
        }
        let is = (!kind.is_empty() && !self.name.trim().eq_ignore_ascii_case(kind))
            .then(|| kind.to_owned());
        match (is, self.others()) {
            (Some(is), Some(with)) => format!("{is}, with {with}"),
            (None, Some(with)) => format!("With {with}"),
            (is, None) => is.unwrap_or_default(),
        }
    }

    /// What stands under its name below the application it is of: who else is
    /// in it, or that it has ended. Of one that is of none known here, why.
    pub fn whose(&self) -> String {
        match (self.others(), &self.app) {
            _ if self.ended.is_some() => "Ended: kept to read".into(),
            (_, None) if self.strange => "Cardinal cannot show it".into(),
            (_, None) => "On its way".into(),
            (Some(with), _) => format!("With {with}"),
            (None, _) => "Only you".into(),
        }
    }

    /// Who else is in it.
    fn others(&self) -> Option<String> {
        let mut names: Vec<String> = self.with.iter().flatten().cloned().collect();
        if names.len() > 3 {
            names.truncate(2);
        }
        match self.with.len() - names.len() {
            0 => {}
            1 => names.push("1 other".into()),
            n => names.push(format!("{n} others")),
        }
        let last = names.pop()?;
        Some(match names.is_empty() {
            true => last,
            false => format!("{} and {last}", names.join(", ")),
        })
    }
}

/// What this service can be asked for that an older one does not know.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Can {
    pub leave: bool,
    pub send: bool,
}

#[derive(Debug)]
pub enum News {
    /// The spaces this program may see, and for each application, whether the
    /// person has let it in: then a new space of it asks nothing.
    Spaces {
        all: Vec<Place>,
        yes: Vec<bool>,
        can: Can,
    },
    /// What this person calls a space now.
    Named {
        space: Id,
        name: String,
    },
    /// One that is no longer theirs to see, and the one in its place, where
    /// there is one: this has the same things in it, and is open instead if
    /// the other was. The spaces are told after this.
    Gone {
        space: Id,
        now: Option<Id>,
    },
    Members(Vec<Member>),
    /// What was written here a while ago and has reached no device of
    /// someone's, in the open space, in words to show beside it: empty once
    /// it has.
    Waits(String),
    /// The look the open space has for everyone, where it has one that can be
    /// used, and whether that is this person's to give.
    Look {
        look: Option<String>,
        mine: bool,
    },
    /// How this person has the lists of the open space stand for themselves,
    /// after so many changes of theirs here ([`look::Sort::number`]). Told where
    /// the service keeps it, and else never.
    Sort {
        by: By,
        own: Own,
        number: u64,
    },
    Things {
        whole: bool,
        now: Vec<Thing>,
        gone: Vec<Id>,
        done: Option<u64>,
        /// What is known of the files in those.
        files: Vec<(Id, About)>,
    },
    Refused {
        write: u64,
        why: String,
    },
    /// A picture, as it is in the space.
    Picture {
        file: Id,
        bytes: Vec<u8>,
    },
    /// A file is at the path it was asked for at, to be opened; or it is not,
    /// and why is told as well.
    File {
        file: Id,
        path: Option<PathBuf>,
    },
    /// A picture could not be had now, and why, as the service says it:
    /// [`Place::not_had`] has the words for the person.
    NoPicture {
        file: Id,
        why: String,
    },
    /// A picture or file the person chose is in the space, for the field it was chosen
    /// for; or it is not, and why is told as well.
    Put {
        ticket: u64,
        file: Option<Id>,
    },
    /// What came of a question the person answered in Cardinal: what to say,
    /// and the space to open.
    Answered {
        said: Option<String>,
        space: Option<Id>,
    },
    /// A copy of the space `of` is there, and what is to be said if not all of
    /// it could be had; the spaces are told after this.
    Copied {
        of: Id,
        space: Id,
        name: String,
        short: Option<String>,
    },
    /// So much of what is brought in is there, of so much.
    Bringing(usize, usize),
    /// All of it is there: the space, and the things at its top.
    Brought {
        space: Id,
        top: Vec<Id>,
    },
    /// It could not be brought in, and none of it is there.
    NotBrought(String),
    /// To tell the person.
    Said(String),
    Lost(String),
}

pub enum Do {
    Spaces,
    Open {
        space: Id,
        app: Arc<App>,
    },
    Changed {
        space: Id,
        name: Option<String>,
        /// The service's number for how far it is now, where it said it.
        seq: Option<u64>,
    },
    Gone {
        space: Id,
        now: Option<Id>,
    },
    /// To be asked when what was done before it is written.
    Ask(Question),
    Rename {
        space: Id,
        name: String,
    },
    Write(u64, Vec<Op>),
    /// The open space is given this look for everyone.
    Wear(String),
    /// The person has its lists stand another way for themselves. An order of
    /// their own is written a moment after the last of these ([`SETTLES`]).
    Sort(look::Sort),
    /// What waits to be written so is written now, and then this is told.
    Settle(mpsc::Sender<()>),
    /// A picture the person chose is put in the open space with nothing in it
    /// that a camera wrote beside it ([`photo::bare`]). Of one that this cannot
    /// take, the window makes one it can; what lies in [`Way::dir`] is gone after.
    ///
    /// Any other file is put there as it is, `called` what it is: a picture
    /// goes without, since what a camera calls it tells nobody anything, and
    /// often says when it was taken.
    Put {
        ticket: u64,
        path: PathBuf,
        called: Option<Called>,
    },
    /// The service has gone.
    Stop(String),
}

/// What a file that is no picture is called there, and its media type where
/// the device knows it.
pub struct Called {
    pub name: String,
    pub media: Option<String>,
}

/// What the person is asked in Cardinal's own window.
pub enum Question {
    /// Whether this program may keep these things in Cardinal: asked once, for
    /// all its applications.
    Let,
    /// A new space of an application, one of this program's or one a space
    /// brought, which asks that first where it was not answered yes.
    New { app: Arc<App>, name: String },
    /// Whom to share a space with; or, as they choose there, to send a copy of
    /// it, which `holds` this much: "24 recipes".
    Share { space: Id, holds: Option<String> },
    /// Whom to send a copy of it, or of one thing in it that is called so.
    Send {
        space: Id,
        thing: Option<(Id, String)>,
        holds: Option<String>,
    },
    /// Whether to leave a space, which deletes it where nobody else is in it.
    Leave { space: Id },
    /// Another space with what is in this one now and nobody but this person,
    /// drawn by the look given. The person is asked nothing where a new one asks nothing.
    Copy { of: Place, look: String },
}

/// A question whether Lists may come in that is answered sooner than this was
/// answered by nobody: the person said no before, or turned this program off.
pub const SOON: Duration = Duration::from_millis(400);

/// How this program is connected to the service, and tells its window what it heard.
#[derive(Clone)]
pub struct Way {
    /// What this goes by where the person is asked about it.
    pub name: &'static str,
    /// Those it starts new spaces of.
    pub apps: Vec<Arc<App>>,
    /// A new connection to the application interface.
    pub dial: Arc<dyn Fn() -> Res<Socket> + Send + Sync>,
    /// Called on any thread, and not to wait.
    pub tell: Arc<dyn Fn(News) + Send + Sync>,
    /// Where files are for a moment on their way from the service.
    pub dir: PathBuf,
    /// Where the looks picked on this device are kept, a file for each space
    /// with the look's name in it.
    pub kept: PathBuf,
}

/// Among the looks picked on this device, those the program for lists had.
pub const HANDED: &str = "from-lists";

impl Way {
    /// The look that was picked for a space on this device, if it is one this
    /// version has. One picked for a space this came in place of goes with it.
    pub fn picked(&self, p: &Place) -> Option<&'static str> {
        let own = self.kept.join(&p.id);
        if !own.exists() {
            let before = p
                .was
                .iter()
                .map(|id| self.kept.join(id))
                .find(|f| f.exists());
            let _ = before.map(|f| std::fs::rename(f, &own));
        }
        let looks = p.app.as_ref()?.looks;
        let Ok(name) = std::fs::read_to_string(own) else {
            return self.handed(p, looks);
        };
        looks.iter().find(|l| l.0 == name).map(|l| l.1)
    }

    /// The look the program for lists had for a space of this name, from
    /// before Cardinal opened them itself: it left them in the file [`HANDED`],
    /// a line for each, the look's name, a tab and the space's. Each is taken
    /// once, by the first space opened that it fits, and kept as any pick.
    fn handed(&self, p: &Place, looks: &[(&str, &'static str)]) -> Option<&'static str> {
        let file = self.kept.join(HANDED);
        let all = std::fs::read_to_string(&file).ok()?;
        let fits = |line: &&str| {
            let (look, name) = line.split_once('\t')?;
            let which = looks.iter().position(|l| l.0 == look)?;
            (name == p.name).then_some(which)
        };
        let line = all.lines().find(|l| fits(l).is_some())?;
        let (look, kept) = self.pick(p, fits(&line)?)?;
        if kept.is_ok() {
            let rest = all.lines().filter(|l| !std::ptr::eq(*l, line));
            let rest: String = rest.map(|l| format!("{l}\n")).collect();
            let _ = std::fs::write(file, rest);
        }
        Some(look)
    }

    /// Keeps a pick, by its place among the application's looks, and answers the look.
    pub fn pick(&self, p: &Place, which: usize) -> Option<(&'static str, Res<()>)> {
        let (name, look) = p.app.as_ref()?.looks.get(which)?;
        let kept = std::fs::create_dir_all(&self.kept)
            .and_then(|_| std::fs::write(self.kept.join(&p.id), name));
        Some((
            look,
            kept.map_err(|why| format!("The look is not kept for next time: {why}")),
        ))
    }
}

impl Way {
    fn folds(&self, id: &str) -> PathBuf {
        self.kept.join(format!("{id}.open"))
    }

    /// What the person has opened of what is folded in a space, on this device.
    pub fn unfolded(&self, p: &Place) -> BTreeSet<String> {
        let ids = std::iter::once(&p.id).chain(&p.was);
        let text = ids
            .filter_map(|id| std::fs::read_to_string(self.folds(id)).ok())
            .next();
        let lines = text.iter().flat_map(|t| t.lines());
        lines.map(str::to_owned).collect()
    }

    /// Keeps that for next time. It is no loss where it cannot be.
    pub fn keep_unfolded(&self, p: &Place, all: &BTreeSet<String>) {
        // the names of folds are a look's own words, and those have no lines
        let lines: Vec<&str> = (all.iter())
            .map(String::as_str)
            .filter(|f| !f.contains('\n'))
            .take(200)
            .collect();
        let _ = std::fs::create_dir_all(&self.kept);
        let _ = std::fs::write(self.folds(&p.id), lines.join("\n"));
    }

    /// The applications whose spaces the person folded away on this device, on
    /// a page of applications, by the names [`Page`] has for them.
    fn folded(&self) -> BTreeSet<String> {
        let text = std::fs::read_to_string(self.kept.join("folded"));
        let lines = text.iter().flat_map(|t| t.lines());
        lines.map(str::to_owned).collect()
    }

    /// Keeps that for next time. It is no loss where it cannot be.
    fn keep_folded(&self, all: &BTreeSet<String>) {
        let lines: String = all.iter().map(|f| format!("{f}\n")).collect();
        let _ = std::fs::create_dir_all(&self.kept);
        let _ = std::fs::write(self.kept.join("folded"), lines);
    }
}

pub struct Service {
    way: Way,
    ask: mpsc::Sender<Do>,
    pictures: mpsc::Sender<(Id, Id, Option<PathBuf>)>,
}

pub type Res<T> = Result<T, String>;

fn e(x: impl std::fmt::Display) -> String {
    x.to_string()
}

fn bytes(id: &str) -> Vec<u8> {
    if id.is_empty() {
        return vec![0; 16];
    }
    (0..id.len() / 2)
        .filter_map(|i| u8::from_str_radix(id.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}

fn hex(b: &[u8]) -> Id {
    if b.iter().all(|b| *b == 0) {
        return Id::new();
    }
    b.iter().map(|b| format!("{b:02x}")).collect()
}

struct Line {
    socket: Socket,
    /// The service's names for the applications.
    names: Vec<Vec<u8>>,
    /// For each of them, whether the person has let this program in.
    allowed: Vec<bool>,
    /// The platform keeps this program's files from the service.
    isolated: bool,
    /// The requests the service takes; one from before it says so says none.
    takes: Option<Vec<u64>>,
}

impl Line {
    /// A connection on which `hello` has been said.
    fn open(way: &Way) -> Res<Line> {
        Line::with(way, None)
    }

    /// The same for an application of another program as well.
    fn with(way: &Way, more: Option<&App>) -> Res<Line> {
        let socket = (way.dial)()?;
        let _ = socket.set_send_buffer_size(512 * 1024);
        let mut line = Line {
            socket,
            names: Vec::new(),
            allowed: Vec::new(),
            isolated: false,
            takes: None,
        };
        line.hello(way, more)?;
        Ok(line)
    }

    fn hello(&mut self, way: &Way, more: Option<&App>) -> Res<()> {
        let docs = way
            .apps
            .iter()
            .map(|a| &**a)
            .chain(more)
            .map(|a| Wire::from(a.encoded.clone()));
        let r = self.ask(
            &Record::new()
                .with(0, 1u64)
                .with(1, way.name)
                .with(2, Wire::list(docs)),
        )?;
        let named = |v: &Wire| v.as_bytes().map(<[u8]>::to_vec);
        self.names = r.list(4).map_err(e)?.iter().filter_map(named).collect();
        let yes: Vec<_> = r
            .opt_list(8)
            .map_err(e)?
            .unwrap_or(&[])
            .iter()
            .filter_map(named)
            .collect();
        self.allowed = self.names.iter().map(|n| yes.contains(n)).collect();
        self.isolated = r.opt_bool(6).map_err(e)? == Some(true);
        self.takes = r
            .opt_list(9)
            .map_err(e)?
            .map(|all| all.iter().filter_map(Wire::as_uint).collect());
        Ok(())
    }

    /// Whether this program may have an application, which the person is asked
    /// the first time, for all of them at once.
    fn let_in(&mut self, app: usize) -> Res<bool> {
        if self.allowed[app] {
            return Ok(true);
        }
        let r = self.ask(
            &Record::new()
                .with(0, 3u64)
                .with(2, true)
                .with(3, self.names[app].clone()),
        )?;
        Ok(r.opt_bool(3).map_err(e)? == Some(true))
    }

    /// Which of the applications of this connection one is: it is another
    /// connection from then on where the program does not have it itself.
    fn place_of(&mut self, way: &Way, app: &App) -> Res<usize> {
        if let Some(at) = way.apps.iter().position(|a| a.encoded == app.encoded) {
            return Ok(at);
        }
        *self = Line::with(way, Some(app))?;
        Ok(way.apps.len())
    }

    /// The look a space of an application brings, as it travels: the first of
    /// them that brings one.
    fn look_of(&mut self, app: usize) -> Res<Option<Vec<u8>>> {
        if !self.takes.as_ref().is_some_and(|t| t.contains(&20)) {
            return Ok(None);
        }
        for r in self.all(&Record::new().with(0, 5u64), 1, 3)? {
            if r.opt_bytes(3).map_err(e)? != Some(&*self.names[app]) {
                continue;
            }
            let look = self
                .appears(&r)
                .and_then(|r| r.bytes(3).ok().map(<[u8]>::to_vec));
            if look.is_some() {
                return Ok(look);
            }
        }
        Ok(None)
    }

    /// What a space is and how it appears, by what is in it.
    fn appears(&mut self, space: &Record) -> Option<Record> {
        let id = space.bytes(1).ok()?.to_vec();
        self.ask(&Record::new().with(0, 20u64).with(1, id)).ok()
    }

    /// Whether a space brings a look, be it one that is not used here.
    fn looks(&mut self, space: &Record) -> bool {
        let brings = |r: Record| r.get(3).or(r.get(4)).is_some();
        self.appears(space).is_some_and(brings)
    }

    fn send(&mut self, r: &Record) -> Res<()> {
        self.socket.send(&r.encode()).map(|_| ()).map_err(e)
    }

    fn recv(&mut self) -> Res<Record> {
        let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 256 * 1024 + 1];
        let n = self.socket.recv(&mut buf).map_err(e)?;
        if n == 0 {
            return Err("Cardinal has stopped.".into());
        }
        // SAFETY: `recv` wrote the first `n` bytes.
        let got: Vec<u8> = buf[..n]
            .iter()
            .map(|b| unsafe { b.assume_init() })
            .collect();
        Record::decode(&got).map_err(e)
    }

    fn ask(&mut self, r: &Record) -> Res<Record> {
        self.send(r)?;
        self.answer()
    }

    /// Whether this service knows a request. One that does not say is sent it
    /// without what it needs: nothing comes of it, and nobody is asked.
    fn knows(&mut self, request: u64) -> Res<bool> {
        if let Some(all) = &self.takes {
            return Ok(all.contains(&request));
        }
        self.send(&Record::new().with(0, request))?;
        Ok(self.recv()?.uint(0).map_err(e)? != 3)
    }

    /// Asks with a file: by its path in field `key`, or where the service
    /// could not open that, by the file itself, opened here.
    fn ask_with(
        &mut self,
        r: Record,
        key: u64,
        path: &Path,
        open: impl Fn(&Path) -> std::io::Result<File>,
    ) -> Res<Record> {
        if !self.isolated {
            return self.ask(&r.with(key, path.to_string_lossy().as_ref()));
        }
        let file = open(path).map_err(e)?;
        beside(&self.socket, &r.encode(), &file).map_err(e)?;
        self.answer()
    }

    fn answer(&mut self) -> Res<Record> {
        let got = self.recv()?;
        match got.uint(0).map_err(e)? {
            0 => Ok(got),
            _ => Err(got
                .opt_text(1)
                .map_err(e)?
                .unwrap_or("Cardinal refused, and did not say why.")
                .to_owned()),
        }
    }

    /// Writes in a space, and answers the ids of what was made.
    fn write(&mut self, space: &[u8], ops: Vec<Record>) -> Res<Vec<Vec<u8>>> {
        let r = self.ask(
            &Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Wire::list(ops.into_iter().map(Wire::Record))),
        )?;
        let made = r.opt_list(2).map_err(e)?.unwrap_or(&[]);
        let id = |v: &Wire| v.as_bytes().map(<[u8]>::to_vec);
        Ok(made.iter().filter_map(id).collect())
    }

    /// Every item of field 2 of a reply that comes in pages.
    fn all(&mut self, r: &Record, after: u64, more: u64) -> Res<Vec<Record>> {
        self.pages(r, after, more).map(|(all, _)| all)
    }

    /// The same, and field 3 of the first page and of the last.
    fn pages(
        &mut self,
        r: &Record,
        after: u64,
        more: u64,
    ) -> Res<(Vec<Record>, [Option<Wire>; 2])> {
        let (mut out, mut at, mut first) = (Vec::new(), 0u64, None);
        loop {
            let got = self.ask(&r.clone().with(after, at).with(after + 1, 200u64))?;
            let items = got.opt_list(2).map_err(e)?.unwrap_or(&[]);
            out.extend(items.iter().filter_map(|v| v.as_record().cloned()));
            let third = got.get(3).cloned();
            let first = first.get_or_insert_with(|| third.clone());
            if got.opt_bool(more).map_err(e)? != Some(true) {
                return Ok((out, [first.take(), third]));
            }
            at = got.uint(more + 1).map_err(e)?;
        }
    }

    /// The things of a space, those changed since `since` if it is given, how
    /// far that is read, and whether the space changed between two pages of it.
    ///
    /// What changed on a page already read is in none of the later ones, so it
    /// is read as far as the first page says: the rest comes once more.
    fn things(&mut self, space: &Id, since: Option<u64>) -> Res<(Vec<Record>, Option<u64>, bool)> {
        let r = Record::new()
            .with(0, 7u64)
            .with(1, bytes(space))
            .with_opt(4, since);
        let (all, [first, last]) = self.pages(&r, 5, 4)?;
        Ok((all, first.as_ref().and_then(Wire::as_uint), first != last))
    }
}

/// A connection to the service of this computer.
pub fn here() -> Res<Socket> {
    let path = match std::env::var_os("CARDINAL2_APP_SOCKET") {
        Some(path) => PathBuf::from(path),
        None => socket_in(run(), home()),
    };
    to(&path)
}

fn to(path: &Path) -> Res<Socket> {
    let s = Socket::new(Domain::UNIX, Sort::SEQPACKET, None).map_err(e)?;
    s.connect(&SockAddr::unix(path).map_err(e)?)
        .map_err(|_| "Cardinal is not running on this computer.".to_owned())?;
    Ok(s)
}

/// A connection for the person's own window, which needs no approval, by the
/// socket of their own interface (`app-window`, D372): for a window that is
/// Cardinal's.
pub fn own(path: &Path) -> Res<Socket> {
    let s = to(path)?;
    s.set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(e)?;
    s.send(&Record::new().with(0, 246u64).encode()).map_err(e)?;
    let mut said = [0u8; 4096];
    let n = std::io::Read::read(&mut &s, &mut said).map_err(e)?;
    match Record::decode(&said[..n]).map_err(e)?.uint(0) {
        Ok(0) => s.set_read_timeout(None).map(|()| s).map_err(e),
        _ => Err("Cardinal on this computer is older than this window.".into()),
    }
}

/// This person's own folder for what lasts no longer than they are logged in.
/// Without one, a folder in their own home, and never one such as `/tmp`,
/// which everyone with a login on this computer writes in.
pub fn room() -> PathBuf {
    let dir = room_in(run(), home());
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn run() -> Option<PathBuf> {
    let run = std::env::var_os("XDG_RUNTIME_DIR");
    run.filter(|d| !d.is_empty()).map(PathBuf::from)
}

fn home() -> PathBuf {
    std::env::var_os("HOME").unwrap_or_default().into()
}

fn room_in(run: Option<PathBuf>, home: PathBuf) -> PathBuf {
    run.unwrap_or_else(|| home.join(".cache/cardinal2"))
}

/// Where the service listens to programs: without a runtime folder, in the
/// person's own data. Someone else with a login here could put a socket of
/// theirs in `/tmp`, and be given what is meant for Cardinal.
fn socket_in(run: Option<PathBuf>, home: PathBuf) -> PathBuf {
    match run {
        Some(run) => run.join("cardinal2-apps.sock"),
        None => home.join(".local/share/cardinal2/control-apps.sock"),
    }
}

/// Sends a message with an open file beside it.
fn beside(s: &Socket, message: &[u8], file: &File) -> std::io::Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    use std::os::fd::AsRawFd;
    let all = [std::io::IoSlice::new(message)];
    sendmsg::<()>(
        s.as_raw_fd(),
        &all,
        &[ControlMessage::ScmRights(&[file.as_raw_fd()])],
        MsgFlags::empty(),
        None,
    )?;
    Ok(())
}

impl Service {
    /// Starts talking. What comes of it is told, the first of it being the
    /// spaces this program may see, or that there is no service.
    pub fn start(way: Way) -> Service {
        let (ask, asked) = mpsc::channel();
        let (pictures, wanted) = mpsc::channel::<(Id, Id, Option<PathBuf>)>();
        let s = Service {
            way: way.clone(),
            ask: ask.clone(),
            pictures,
        };
        let (w, again) = (way.clone(), ask.clone());
        std::thread::spawn(move || {
            let r = Line::open(&w).and_then(|line| {
                Worker {
                    line,
                    way: w.clone(),
                    ask: again,
                    can: Can::default(),
                    again: true,
                    open: None,
                    known: HashMap::new(),
                    recent: Recent::open(&w.kept),
                }
                .run(&asked)
            });
            if let Err(why) = r {
                // what it had not come to is not done
                for what in asked.try_iter() {
                    not_done(&w, what, &why);
                }
                (w.tell)(News::Lost(why));
            }
        });
        let w = way.clone();
        std::thread::spawn(move || {
            let watch = || -> Res<()> {
                let mut line = Line::open(&w)?;
                line.ask(&Record::new().with(0, 2u64).with(1, true))?;
                loop {
                    let ev = line.recv()?;
                    let (what, Ok(space)) = (ev.uint(0).map_err(e)?, ev.bytes(1).map(hex)) else {
                        continue;
                    };
                    let did = match what {
                        1 => Do::Changed {
                            space,
                            name: ev.opt_text(3).map_err(e)?.map(str::to_owned),
                            seq: ev.opt_uint(2).map_err(e)?,
                        },
                        // that it ended is among what is read of it
                        3 => Do::Spaces,
                        4 => Do::Gone {
                            space,
                            now: ev.opt_bytes(2).map_err(e)?.map(hex),
                        },
                        _ => continue,
                    };
                    ask.send(did).map_err(e)?;
                }
            };
            if let Err(why) = watch() {
                let _ = ask.send(Do::Stop(why));
            }
        });
        std::thread::spawn(move || -> Res<()> {
            let mut line = Line::open(&way)?;
            while let Ok((space, file, path)) = wanted.recv() {
                // a picture is read, and then gone from the disk again
                let to = path.clone().unwrap_or_else(|| {
                    let name = format!("look-{}-{file}", std::process::id());
                    way.dir.join(name)
                });
                let r = Record::new()
                    .with(0, 10u64)
                    .with(1, bytes(&space))
                    .with(2, bytes(&file));
                let got = line.ask_with(r, 3, &to, |p| File::create(p));
                if let Some(path) = path {
                    if let Err(why) = &got {
                        let _ = std::fs::remove_file(&path);
                        let why = format!("The file could not be opened: {why}");
                        (way.tell)(News::Said(why));
                    }
                    let path = got.is_ok().then_some(path);
                    (way.tell)(News::File { file, path });
                    continue;
                }
                let got = got.and_then(|_| std::fs::read(&to).map_err(e));
                let _ = std::fs::remove_file(&to);
                (way.tell)(match got {
                    Ok(bytes) => News::Picture { file, bytes },
                    Err(why) => News::NoPicture { file, why },
                });
            }
            Ok(())
        });
        s
    }

    pub fn ask(&self, what: Do) {
        if let Err(mpsc::SendError(what)) = self.ask.send(what) {
            not_done(&self.way, what, "Cardinal is not running.");
        }
    }

    /// Before the window goes: what the person did last is kept. It is not
    /// waited for long.
    pub fn settle(&self) {
        let (done, wait) = mpsc::channel();
        if self.ask.send(Do::Settle(done)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_secs(1));
        }
    }

    pub fn picture(&self, space: &str, file: &str) {
        let _ = self.pictures.send((space.into(), file.into(), None));
    }

    /// Has a file written to `path`, which is in a folder of its own and is the
    /// window's to take away again.
    pub fn file(&self, space: &str, file: &str, path: PathBuf) {
        let _ = self.pictures.send((space.into(), file.into(), Some(path)));
    }
}

/// Tells people of one name apart, as two files of one name are: "Anna" and
/// "Anna (2)". The first is the person themself, then one they named so.
fn apart(members: &mut [Member], you: Option<&str>) {
    let mut order: Vec<usize> = (0..members.len()).collect();
    order.sort_by_key(|i| {
        let m = &members[*i];
        (you != Some(&*m.id), m.own.is_empty() || m.own == m.name)
    });
    let same = |name: &str| name.trim().to_lowercase();
    let mut taken: HashSet<String> = members.iter().map(|m| same(&m.name)).collect();
    let mut met = HashSet::new();
    for i in order {
        let name = &mut members[i].name;
        if met.insert(same(name)) {
            continue;
        }
        let other = (2..).map(|n| format!("{name} ({n})"));
        let other = other.into_iter().find(|o| taken.insert(same(o)));
        *name = other.unwrap_or_default();
    }
}

/// Says of something that was still to be done that it is not.
fn not_done(way: &Way, what: Do, why: &str) {
    match what {
        Do::Write(write, _) => (way.tell)(News::Refused {
            write,
            why: why.to_owned(),
        }),
        Do::Ask(_) => (way.tell)(News::Answered {
            said: Some(why.to_owned()),
            space: None,
        }),
        _ => {}
    }
}

/// Asks the person, in Cardinal's window; all else goes on meanwhile.
fn question(way: Way, ask: mpsc::Sender<Do>, q: Question) {
    std::thread::spawn(move || {
        let began = Instant::now();
        // a no that nobody gave now is said, with what to do; one just given is not repeated
        let no = |why: &str| match began.elapsed() < SOON {
            true => Err(why.to_owned()),
            false => Ok((None, None)),
        };
        let out = format!(
            "Cardinal does not let {} in. You can allow it there, in its settings.",
            way.name
        );
        let run = || -> Res<(Option<String>, Option<Id>)> {
            let mut line = Line::open(&way)?;
            let mut space = None;
            match q {
                Question::Copy { of, look } => {
                    let app = of
                        .app
                        .clone()
                        .ok_or("There is nothing here that can be copied.")?;
                    let at = line.place_of(&way, &app)?;
                    if !line.let_in(at)? {
                        return no(&out);
                    }
                    copy(&mut line, &way, &of, (&app, at), &look)?;
                }
                Question::Let => {
                    let app = line.allowed.iter().position(|yes| !yes).unwrap_or(0);
                    if !line.let_in(app)? {
                        return no(&out);
                    }
                    // the only one there is opens, and of more the person picks
                    let all = line.all(&Record::new().with(0, 5u64), 1, 3)?;
                    if let [one] = &all[..] {
                        space = Some(hex(one.bytes(1).map_err(e)?));
                    }
                }
                Question::New { app, name } => {
                    let at = line.place_of(&way, &app)?;
                    if !line.let_in(at)? {
                        return no(&out);
                    }
                    // it looks as those there are do, where that is not known here
                    let look = match at < way.apps.len() {
                        true => None,
                        false => line.look_of(at)?,
                    };
                    let r = line.ask(
                        &Record::new()
                            .with(0, 4u64)
                            .with(1, line.names[at].clone())
                            .with(2, name),
                    )?;
                    let new = r.bytes(2).map_err(e)?.to_vec();
                    if let Some(look) = look {
                        // without it, it is shown plainly
                        let r = Record::new().with(0, 21u64).with(1, new.clone());
                        let _ = line.ask(&r.with(2, look));
                    }
                    space = Some(hex(&new));
                }
                Question::Share { space, holds } => {
                    line.ask(
                        &Record::new()
                            .with(0, 11u64)
                            .with(1, bytes(&space))
                            .with_opt(2, holds),
                    )?;
                    let _ = ask.send(Do::Changed {
                        space,
                        name: None,
                        seq: None,
                    });
                }
                Question::Send {
                    space,
                    thing,
                    holds,
                } => {
                    let r = Record::new().with(0, 18u64).with(1, bytes(&space));
                    let r = match thing {
                        Some((id, called)) => r.with(2, bytes(&id)).with(3, called),
                        None => r,
                    };
                    let r = line.ask(&r.with_opt(4, holds))?;
                    let said = match (is(&r, 2), is(&r, 3)) {
                        (true, _) => Some("The copy is sent."),
                        (_, true) => Some(
                            "There is nobody to send it to yet. Add someone in Cardinal first.",
                        ),
                        _ => None,
                    };
                    return Ok((said.map(str::to_owned), None));
                }
                Question::Leave { space } => {
                    // that it is gone is heard as it is where it was left on another device
                    line.ask(&Record::new().with(0, 17u64).with(1, bytes(&space)))?;
                }
            }
            Ok((None, space))
        };
        let r = run();
        let _ = ask.send(Do::Spaces);
        let (said, space) = r.unwrap_or_else(|why| (Some(sentence(&why)), None));
        (way.tell)(News::Answered { said, space });
    });
}

/// To make a thing.
fn make(kind: u64, within: &[u8], fields: Record) -> Record {
    Record::new()
        .with(0, 32u64)
        .with(1, kind)
        .with(2, within.to_vec())
        .with(3, "")
        .with(4, fields)
}

/// What the first thing in a copy is called until all of it is there: so one
/// that was broken off says so, on every device, and is not taken for whole.
const PART: &str = "This copy is not whole. Make it again.";

/// Makes the copy. Pictures that cannot be had now are left out, and that is said.
fn copy(line: &mut Line, way: &Way, of: &Place, (app, at): (&App, usize), look: &str) -> Res<()> {
    // Between two pages a thing may be moved from the second to the first, and
    // be on neither: a copy is of one moment.
    let mut tries = 0;
    let all = loop {
        match line.things(&of.id, None)? {
            (all, _, false) => break all,
            _ if tries == 9 => return Err("It was being changed all the while. Try again.".into()),
            _ => tries += 1,
        }
    };
    let things = all
        .iter()
        .map(|n| thing(&app.doc, n))
        .collect::<Res<Vec<_>>>()?;
    let things: Vec<Thing> = things.into_iter().filter_map(|t| t.1).collect();
    let looks: Vec<look::Look> = app
        .looks
        .iter()
        .map(|l| l.1)
        .chain([look])
        .filter_map(|l| look::Look::read(l, &app.doc).ok())
        .collect();
    let mut parts = look::copy::parts(&app.doc, &looks, &things);
    let about: HashMap<Id, About> = all.iter().flat_map(self::files).collect();
    let mut files: HashMap<Id, Option<Id>> = HashMap::new();
    for (_, v) in parts.iter().flatten().flat_map(|t| &t.fields) {
        if let Value::File(f) = v {
            files.insert(f.clone(), None);
        }
    }

    let there = line.all(&Record::new().with(0, 5u64), 1, 3)?;
    let taken: Vec<&str> = there
        .iter()
        .filter_map(|r| r.opt_text(2).ok().flatten())
        .collect();
    let name = look::copy::name(&of.name, &taken);
    let r = line.ask(
        &Record::new()
            .with(0, 4u64)
            .with(1, line.names[at].clone())
            .with(2, name.as_str()),
    )?;
    let space = r.bytes(2).map_err(e)?.to_vec();
    let going = Going::new(way, files.len());
    let write = |line: &mut Line, ops: Vec<Record>| line.write(&space, ops);
    let root = [0; 16];

    let kind = app
        .doc
        .named("look")
        .and_then(|k| Some((k.kind, k.field("look")?.key)))
        .filter(|_| look != app.look);
    let mut first: Vec<Record> = kind
        .map(|(k, key)| make(k, &root, Record::new().with(key, look)))
        .into_iter()
        .collect();
    let mut mark = None;
    if parts.len() > 1 || !files.is_empty() {
        let top = app
            .doc
            .kinds
            .iter()
            .filter(|k| k.within.contains(&0) && k.name != "look")
            .find_map(|k| Some((k, k.title()?)));
        let (k, title) = top.ok_or("There is nothing here that can be copied.")?;
        // above all others
        let fields = Record::new().with(title.key, PART);
        first.push(make(
            k.kind,
            &root,
            k.order()
                .map_or(fields.clone(), |o| fields.with(o.key, "0")),
        ));
        mark = write(line, std::mem::take(&mut first))?.pop();
    }

    let to = way.dir.join(format!("look-copy-{}", hex(&space)));
    for (file, new) in &mut files {
        let r = Record::new()
            .with(0, 10u64)
            .with(1, bytes(&of.id))
            .with(2, bytes(file));
        // read from the old one, put in the new one, and gone from the disk again
        if line.ask_with(r, 3, &to, |p| File::create(p)).is_ok() {
            let about = about.get(file).cloned().unwrap_or_default();
            let r = Record::new().with(0, 9u64).with(1, space.clone());
            let r = r.with_opt(3, about.name).with_opt(4, about.media);
            *new = line
                .ask_with(r, 2, &to, |p| File::open(p))
                .and_then(|r| r.bytes(2).map(hex).map_err(e))
                .ok();
        }
        let _ = std::fs::remove_file(&to);
        going.done.fetch_add(1, Relaxed);
    }

    if parts.is_empty() {
        parts.push(Vec::new());
    }
    let last = parts.len() - 1;
    let mut ids: HashMap<Id, Vec<u8>> = HashMap::from([(Id::new(), root.to_vec())]);
    for (i, all) in parts.into_iter().enumerate() {
        let mut ops = std::mem::take(&mut first);
        let before = ops.len();
        for t in &all {
            let fields = t.fields.iter().fold(Record::new(), |r, (k, v)| match v {
                Value::File(f) => r.with_opt(
                    *k,
                    files
                        .get(f)
                        .cloned()
                        .flatten()
                        .map(|f| wire(&Value::File(f))),
                ),
                v => r.with(*k, wire(v)),
            });
            ops.push(make(t.kind, &ids[&t.within], fields));
        }
        if let Some(m) = mark.take_if(|_| i == last) {
            ops.push(Record::new().with(0, 35u64).with(1, m));
        }
        if ops.is_empty() {
            break;
        }
        let made = write(line, ops)?;
        ids.extend(
            all.into_iter()
                .map(|t| t.id)
                .zip(made.into_iter().skip(before)),
        );
        // the next are to be later than these
        std::thread::sleep(Duration::from_millis(2));
    }
    let short = match files.values().filter(|f| f.is_none()).count() {
        0 => None,
        1 => Some("One picture or file could not be had now, and is not in the copy.".into()),
        n => Some(format!(
            "{n} pictures and files could not be had now, and are not in the copy."
        )),
    };
    (way.tell)(News::Copied {
        of: of.id.clone(),
        space: hex(&space),
        name,
        short,
    });
    Ok(())
}

/// What the service gives as its reason, as a sentence of its own.
fn sentence(why: &str) -> String {
    let mut all = why.trim().chars();
    let first = all.next().into_iter().flat_map(char::to_uppercase);
    let said: String = first.chain(all).collect();
    let ends = said.ends_with(char::is_alphanumeric);
    if ends {
        said + "."
    } else {
        said
    }
}

/// Says now and then that a copy is still being made, for as long as it is held.
struct Going {
    done: Arc<AtomicUsize>,
    _over: mpsc::Sender<()>,
}

impl Going {
    fn new(way: &Way, many: usize) -> Going {
        let (_over, wait) = mpsc::channel();
        let done: Arc<AtomicUsize> = Default::default();
        let (tell, so_far) = (way.tell.clone(), done.clone());
        std::thread::spawn(move || {
            let mut next = Duration::from_secs(1);
            let mut words = "Making the copy. It opens when all of it is there.".to_owned();
            while wait.recv_timeout(next) == Err(mpsc::RecvTimeoutError::Timeout) {
                tell(News::Said(words));
                next = Duration::from_secs(15);
                words = format!(
                    "Still copying: {} of {many} pictures.",
                    so_far.load(Relaxed)
                );
            }
        });
        Going { done, _over }
    }
}

struct Worker {
    line: Line,
    way: Way,
    ask: mpsc::Sender<Do>,
    can: Can,
    /// The spaces are to be listed again, once for all that is heard meanwhile.
    again: bool,
    open: Option<Open>,
    /// The applications of other programs' spaces, by the service's names.
    known: HashMap<Vec<u8>, Arc<App>>,
    recent: Recent,
}

/// How long the first list of the spaces waits to hear which of them changed
/// while no window looked: it says which stand on the page of applications.
const FIRST: Duration = Duration::from_secs(1);

/// The space that is open, and how far it has been read.
struct Open {
    space: Id,
    app: Arc<App>,
    seq: Option<u64>,
    /// Its look for everyone, in its encoding, and whether it is this person's
    /// to give, as they were told last.
    look: Option<(Option<Vec<u8>>, bool)>,
    /// The service's ids of things this window made, and this window's own,
    /// by which it goes on calling them.
    ours: HashMap<Id, Id>,
    theirs: HashMap<Id, Id>,
    /// Whom something written here has not reached, by name, the person
    /// themself by none, and when the first of it was written.
    waits: Vec<(Option<String>, SystemTime)>,
    /// What was told of that last.
    said: Option<String>,
    /// How its lists stand for this person, as they were told last; what of
    /// that is to be written yet, and when; and the last that is.
    stand: Option<(By, Own)>,
    keep: Option<(look::Sort, Instant)>,
    kept: u64,
}

impl Open {
    fn new(space: Id, app: Arc<App>) -> Open {
        Open {
            space,
            app,
            seq: None,
            look: None,
            ours: HashMap::new(),
            theirs: HashMap::new(),
            waits: Vec::new(),
            said: None,
            stand: None,
            keep: None,
            // whatever this window did before this was opened, or opened again,
            // is written or never will be
            kept: u64::MAX,
        }
    }
}

/// How long after the person last moved something in an order of their own it
/// is written: it is written whole, and the journal it is in only grows.
const SETTLES: Duration = Duration::from_secs(2);

/// How long what is written may be on its way before the person is told that
/// it waits. The service makes sure within some three seconds where the other
/// is in touch.
const WAITS: Duration = Duration::from_secs(10);

/// Of those waited for, who they are in words.
fn waiting_for(who: &[Option<String>]) -> String {
    let devices = who.iter().any(Option::is_none);
    let mut all: Vec<&str> = who.iter().flatten().map(String::as_str).collect();
    let more = (all.len() + usize::from(devices)).saturating_sub(3) + 1;
    let others = format!("{more} others");
    if more > 1 {
        all.truncate(all.len() - more);
        all.push(&others);
    }
    if devices {
        all.push("your other devices");
    }
    match all.split_last() {
        None => String::new(),
        Some((one, [])) => format!("Waiting to reach {one}"),
        Some((last, rest)) => format!("Waiting to reach {} and {last}", rest.join(", ")),
    }
}

impl Worker {
    fn tell(&self, n: News) -> Res<()> {
        (self.way.tell)(n);
        Ok(())
    }

    fn run(mut self, asked: &mpsc::Receiver<Do>) -> Res<()> {
        self.can = Can {
            leave: self.line.knows(17)?,
            send: self.line.knows(18)?,
        };
        let mut next: Option<Do> = None;
        let first = Instant::now() + FIRST;
        loop {
            let due = |o: &Open| Some(o.keep.as_ref()?.1);
            let due = (self.open.as_ref().and_then(due))
                .map(|at| at.saturating_duration_since(Instant::now()));
            if due.is_some_and(|d| d.is_zero()) {
                self.keep()?;
                continue;
            }
            let left = self.waits()?.into_iter().chain(due).min();
            let got = match (next.take(), left) {
                (Some(n), _) => Some(n),
                _ if self.again => asked.try_recv().ok(),
                (_, None) => asked.recv().ok(),
                (_, Some(left)) => match asked.recv_timeout(left) {
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    got => got.ok(),
                },
            };
            let Some(what) = got else {
                if !self.again {
                    self.recent.keep();
                    return self.keep();
                }
                let mut all = self.spaces()?;
                let mut heard = false;
                while !self.recent.told(&all) {
                    match asked.recv_timeout(first.saturating_duration_since(Instant::now())) {
                        Ok(Do::Changed {
                            space,
                            seq: Some(seq),
                            ..
                        }) if self.open.as_ref().is_none_or(|o| o.space != space) => {
                            self.recent.heard(&space, seq, recent::now());
                            heard = true;
                        }
                        Ok(other) => {
                            next = Some(other);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                if next.is_some() {
                    continue;
                }
                if heard {
                    // it may be another since, or have come since
                    all = self.spaces()?;
                }
                self.recent.say(&mut all, recent::now());
                self.recent.keep();
                let open = self.open.as_ref().map(|o| o.space.clone());
                if let Some(space) = open.filter(|o| !all.iter().any(|p| p.id == *o)) {
                    // listed before it was heard of
                    if let Some(p) = all.iter().find(|p| p.was.contains(&space)) {
                        next = Some(Do::Gone {
                            space,
                            now: Some(p.id.clone()),
                        });
                        continue;
                    }
                    self.open = None;
                }
                self.again = false;
                self.tell(News::Spaces {
                    all,
                    yes: self.line.allowed.clone(),
                    can: self.can,
                })?;
                continue;
            };
            match what {
                Do::Stop(why) => return Err(why),
                Do::Spaces => self.again = true,
                Do::Open { space, app } => {
                    self.keep()?;
                    self.recent.opened(&space, recent::now());
                    self.recent.keep();
                    self.open = Some(Open::new(space, app));
                    self.members()?;
                    self.sorts()?;
                    self.read(None)?;
                }
                Do::Changed { space, name, seq } => {
                    if let Some(seq) = seq {
                        self.recent.heard(&space, seq, recent::now());
                    }
                    if self.open.as_ref().is_some_and(|o| o.space == space) {
                        if let Some(name) = name {
                            self.tell(News::Named { space, name })?;
                        }
                        self.members()?;
                        self.sorts()?;
                        self.read(None)?;
                    } else {
                        self.again = true;
                    }
                }
                Do::Gone { space, now } => {
                    self.again = true;
                    let open = self.open.as_ref().is_some_and(|o| o.space == space);
                    self.tell(News::Gone {
                        space,
                        now: now.clone(),
                    })?;
                    match (now, &mut self.open) {
                        (Some(now), Some(o)) if open => {
                            (o.space, o.seq) = (now, None);
                            self.members()?;
                            self.sorts()?;
                            self.read(None)?;
                        }
                        (None, _) if open => self.open = None,
                        _ => {}
                    }
                }
                Do::Ask(mut q) => {
                    // a thing that was made here goes by the service's name for it
                    if let (
                        Question::Send {
                            thing: Some((id, _)),
                            ..
                        },
                        Some(o),
                    ) = (&mut q, &self.open)
                    {
                        if let Some(theirs) = o.theirs.get(id) {
                            id.clone_from(theirs);
                        }
                    }
                    question(self.way.clone(), self.ask.clone(), q);
                }
                Do::Rename { space, name } => {
                    match self
                        .line
                        .ask(
                            &Record::new()
                                .with(0, 19u64)
                                .with(1, bytes(&space))
                                .with(2, name),
                        )
                        .and_then(|r| r.text(2).map(str::to_owned).map_err(e))
                    {
                        Ok(name) => self.tell(News::Named { space, name })?,
                        Err(why) => {
                            self.tell(News::Said(format!("It could not be renamed: {why}")))?
                        }
                    }
                }
                Do::Write(n, ops) => self.write(n, ops)?,
                Do::Sort(new) => {
                    let Some(o) = &mut self.open else { continue };
                    let was = o.keep.take().map(|k| k.0).unwrap_or_default();
                    let now = new.by.is_some();
                    let all = look::Sort {
                        number: new.number,
                        by: new.by.or(was.by),
                        own: new.own.or(was.own),
                    };
                    o.keep = Some((all, Instant::now() + SETTLES));
                    // before anything else is said of the first of them
                    if now {
                        self.keep()?;
                    }
                }
                Do::Settle(done) => {
                    self.recent.keep();
                    self.keep()?;
                    let _ = done.send(());
                }
                Do::Wear(look) => {
                    let Some(o) = &self.open else { continue };
                    let r = Record::new().with(0, 21u64).with(1, bytes(&o.space));
                    let given = look::carry::encode(&look, &o.app.doc)
                        .map_err(e)
                        .and_then(|look| self.line.ask(&r.with(2, look)));
                    if let Err(why) = given {
                        self.tell(News::Said(format!(
                            "The others keep the look it had: {why}"
                        )))?;
                    }
                }
                Do::Put {
                    ticket,
                    path,
                    called,
                } => {
                    let Some(o) = &self.open else { continue };
                    let r = Record::new().with(0, 9u64).with(1, bytes(&o.space));
                    if let Some(c) = called {
                        let r = r.with(3, c.name).with_opt(4, c.media);
                        let put = self.line.ask_with(r, 2, &path, |p| File::open(p));
                        let put = put.and_then(|r| r.bytes(2).map(hex).map_err(e));
                        if let Err(why) = &put {
                            let why = format!("The file could not be added: {why}");
                            self.tell(News::Said(why))?;
                        }
                        let file = put.ok();
                        self.tell(News::Put { ticket, file })?;
                        continue;
                    }
                    let (to, line) = (
                        self.way
                            .dir
                            .join(format!("look-put-{}-{ticket}", std::process::id())),
                        &mut self.line,
                    );
                    let put = std::fs::read(&path)
                        .map_err(e)
                        .and_then(|b| photo::bare(&b).map_err(|why| format!("{why}.")))
                        .and_then(|b| std::fs::write(&to, b).map_err(e))
                        .and_then(|()| line.ask_with(r, 2, &to, |p| File::open(p)))
                        .and_then(|r| r.bytes(2).map(hex).map_err(e));
                    let _ = std::fs::remove_file(&to);
                    // one the window made of it, and has no more use for
                    if path.parent() == Some(&*self.way.dir) {
                        let _ = std::fs::remove_file(&path);
                    }
                    if let Err(why) = &put {
                        let why = format!("The picture could not be added: {why}");
                        self.tell(News::Said(why))?;
                    }
                    let file = put.ok();
                    self.tell(News::Put { ticket, file })?;
                }
            }
        }
    }

    fn spaces(&mut self) -> Res<Vec<Place>> {
        // what the person lets it have may have changed
        self.line.hello(&self.way, None)?;
        let all = self.line.all(&Record::new().with(0, 5u64), 1, 3)?;
        // a program is given those of its own applications alone, and one
        // from before D372 cannot ask what another is
        let asks = self.line.takes.as_ref().is_some_and(|t| t.contains(&20));
        let mut strange = Vec::new();
        for r in all.iter().filter(|_| asks) {
            let (Ok(id), Some(name)) = (r.bytes(1), r.opt_bytes(3).map_err(e)?) else {
                continue;
            };
            if self.line.names.iter().any(|n| n == name) || self.known.contains_key(name) {
                continue;
            }
            let said = self
                .line
                .ask(&Record::new().with(0, 20u64).with(1, id.to_vec()))
                .ok();
            let doc = said.as_ref().and_then(|r| r.opt_bytes(2).ok().flatten());
            match doc.and_then(|d| Some((d, look::open(d, None)?))) {
                Some((encoded, o)) => {
                    let app = App {
                        doc: o.doc,
                        encoded: encoded.to_vec(),
                        sentence: Document::said(encoded).map_or_else(String::new, |s| s.0),
                        glyph: look::GLYPH,
                        look: o.own,
                        looks: o.looks,
                    };
                    self.known.insert(name.to_vec(), Arc::new(app));
                }
                None => {
                    let any = self.line.ask(
                        &Record::new()
                            .with(0, 7u64)
                            .with(1, id.to_vec())
                            .with(5, 0u64)
                            .with(6, 1u64),
                    );
                    if doc.is_some()
                        || any.is_ok_and(|r| {
                            r.opt_list(2).ok().flatten().is_some_and(|l| !l.is_empty())
                        })
                    {
                        strange.push(hex(id));
                    }
                }
            }
        }
        // whose spaces are all without a look, so that another program shows them
        let mut bare: Vec<Vec<u8>> = Vec::new();
        for (name, app) in &self.known {
            if app.doc.named("look").is_some() {
                continue;
            }
            let of = |r: &&Record| r.opt_bytes(3).ok().flatten() == Some(&name[..]);
            if !all.iter().filter(of).any(|r| self.line.looks(r)) {
                bare.push(name.clone());
            }
        }
        let place = |r: &Record| {
            let name = r.opt_bytes(3).ok().flatten()?;
            let own = self
                .line
                .names
                .iter()
                .position(|n| n == name)
                .and_then(|i| self.way.apps.get(i));
            let id = hex(r.bytes(1).ok()?);
            Some(Place {
                strange: strange.contains(&id),
                whole: r
                    .opt_bytes(10)
                    .ok()
                    .flatten()
                    .and_then(|b| b.try_into().ok()),
                id,
                name: r.opt_text(2).ok().flatten().unwrap_or("").to_owned(),
                app: own.or(self.known.get(name)).cloned(),
                change: is(r, 5),
                rename: is(r, 7),
                ended: r.opt_text(6).ok().flatten().map(str::to_owned),
                with: Vec::new(),
                who: Vec::new(),
                was: r
                    .opt_list(8)
                    .ok()
                    .flatten()
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|v| v.as_bytes().map(hex))
                    .collect(),
                at: 0,
                bare: bare.iter().any(|b| b == name),
            })
        };
        let mut all: Vec<Place> = all.iter().filter_map(place).collect();
        for p in &mut all {
            let who = self
                .line
                .all(&Record::new().with(0, 6u64).with(1, bytes(&p.id)), 2, 3)
                .unwrap_or_default();
            let there = who.iter().filter(|r| !is(r, 4) && !is(r, 5));
            for r in there {
                p.with.push(named(r, 2).or(named(r, 6)));
                p.who.extend(r.bytes(1).map(hex));
            }
        }
        all.sort_by_cached_key(|p| (p.name.to_lowercase(), p.id.clone()));
        Ok(all)
    }

    /// Tells whom what was written a while ago has not reached, where that is
    /// another answer than before, and gives how long until it may be.
    fn waits(&mut self) -> Res<Option<Duration>> {
        let Some(o) = &mut self.open else {
            return Ok(None);
        };
        let age = |at: &SystemTime| at.elapsed().unwrap_or_default();
        let (long, short): (Vec<_>, Vec<_>) = o.waits.iter().partition(|w| age(&w.1) >= WAITS);
        let left = short.iter().map(|w| WAITS.saturating_sub(age(&w.1))).min();
        let long: Vec<_> = long.into_iter().map(|w| w.0.clone()).collect();
        let said = waiting_for(&long);
        if o.said.as_ref() != Some(&said) {
            o.said = Some(said.clone());
            self.tell(News::Waits(said))?;
        }
        Ok(left)
    }

    fn members(&mut self) -> Res<()> {
        let Some(o) = &self.open else { return Ok(()) };
        let Ok(all) = self
            .line
            .all(&Record::new().with(0, 6u64).with(1, bytes(&o.space)), 2, 3)
        else {
            // the space is not to be seen any more, which the list of them will tell
            self.again = true;
            return Ok(());
        };
        let member = |r: &Record| {
            let named = |k| named(r, k);
            let you = is(r, 4);
            Some(Member {
                id: hex(r.bytes(1).ok()?),
                // this person's own name is one everybody is given
                own: named(6).or(named(2).filter(|_| you)).unwrap_or_default(),
                name: named(2)
                    .or(named(6))
                    .unwrap_or_else(|| if you { "You" } else { "Someone" }.into()),
                left: is(r, 5),
            })
        };
        let you = all.iter().filter(|r| is(r, 4)).find_map(member);
        let mut members: Vec<Member> = all.iter().filter_map(member).collect();
        apart(&mut members, you.map(|m| m.id).as_deref());
        let waits = |r: &Record| {
            let at = r.opt_uint(7).ok()??;
            let is_it = |m: &&Member| !is(r, 4) && r.bytes(1).is_ok_and(|id| hex(id) == m.id);
            let who = members.iter().find(is_it).map(|m| m.name.clone());
            Some((who, SystemTime::UNIX_EPOCH + Duration::from_millis(at)))
        };
        let waits = all.iter().filter_map(waits).collect();
        self.tell(News::Members(members))?;
        if let Some(o) = &mut self.open {
            o.waits = waits;
        }
        Ok(())
    }

    /// The look the open space has for everyone, told of when it is another.
    fn look(&mut self) -> Res<()> {
        let Some(o) = &mut self.open else {
            return Ok(());
        };
        let Ok(r) = self
            .line
            .ask(&Record::new().with(0, 20u64).with(1, bytes(&o.space)))
        else {
            self.again = true;
            return Ok(());
        };
        let now = (r.opt_bytes(3).map_err(e)?.map(<[u8]>::to_vec), is(&r, 5));
        if o.look.as_ref() == Some(&now) {
            return Ok(());
        }
        let (look, mine) = o.look.insert(now).clone();
        let look = look.and_then(|l| look::written(&o.app.doc, o.app.looks, &l).ok());
        self.tell(News::Look { look, mine })?;
        // one it cannot be drawn by is said, once
        match r.opt_text(4).map_err(e)? {
            Some(why) => self.tell(News::Said(format!(
                "This space's look cannot be used, and it is shown plainly. {}",
                sentence(why)
            ))),
            None => Ok(()),
        }
    }

    /// Reads what changed since last time, and says that write `done` is in it.
    fn read(&mut self, done: Option<u64>) -> Res<()> {
        self.look()?;
        let Some(o) = &self.open else { return Ok(()) };
        let Ok((all, seq, moved)) = self.line.things(&o.space, o.seq) else {
            self.again = true;
            return Ok(());
        };
        let doc = &o.app.doc;
        let (mut now, mut gone) = (Vec::new(), Vec::new());
        for n in &all {
            let ours = |id: Id| o.ours.get(&id).cloned().unwrap_or(id);
            match thing(doc, n)? {
                (id, None) if is(n, 7) => gone.push(ours(id)),
                (_, None) => {}
                (_, Some(t)) => now.push(Thing {
                    id: ours(t.id),
                    within: ours(t.within),
                    ..t
                }),
            }
        }
        // a number the service did not give, as when it was started again, is answered whole
        let whole = o.seq.is_none() || seq < o.seq;
        if let Some(o) = &mut self.open {
            // What was deleted meanwhile moves others from a page to the one before
            // it, and they were on neither. Then all of it is read once more,
            // when what changed is heard of.
            o.seq = seq.filter(|_| !(whole && moved));
        }
        let files = all.iter().flat_map(files).collect();
        self.tell(News::Things {
            whole,
            now,
            gone,
            done,
            files,
        })
    }

    /// How the person has the lists of the open space stand, told of when it
    /// is another, or once what they did here is in it.
    fn sorts(&mut self) -> Res<()> {
        if !self.line.takes.as_ref().is_some_and(|t| t.contains(&22)) {
            return Ok(());
        }
        // while something waits to be written, the service has what was before
        let Some(o) = self.open.as_mut().filter(|o| o.keep.is_none()) else {
            return Ok(());
        };
        let ask = Record::new().with(0, 22u64).with(1, bytes(&o.space));
        let Ok(r) = self.line.ask(&ask) else {
            self.again = true;
            return Ok(());
        };
        let own = r.opt_record(3).map_err(e)?.and_then(Own::read);
        let ours = |id: Id| o.ours.get(&id).cloned().unwrap_or(id);
        let own = own.unwrap_or_default().named(ours);
        let by = By::from_number(r.opt_uint(2).map_err(e)?.unwrap_or(0));
        let now = (by, own);
        if o.stand.as_ref() == Some(&now) {
            return Ok(());
        }
        let ((by, own), number) = (o.stand.insert(now).clone(), o.kept);
        self.tell(News::Sort { by, own, number })
    }

    /// Writes how they have them stand, where that waits.
    fn keep(&mut self) -> Res<()> {
        let Some(o) = &mut self.open else {
            return Ok(());
        };
        let Some((s, _)) = o.keep.take() else {
            return Ok(());
        };
        let theirs = |id: Id| o.theirs.get(&id).cloned().unwrap_or(id);
        let own = s.own.map(|own| own.named(theirs).write());
        let r = Record::new()
            .with(0, 23u64)
            .with(1, bytes(&o.space))
            .with_opt(2, s.by.map(By::number))
            .with_opt(3, own.map(Wire::Record));
        (o.kept, o.stand) = (s.number, None);
        if let Err(why) = self.line.ask(&r) {
            let why = sentence(&why);
            self.tell(News::Said(format!(
                "How you sorted this is not kept: {why}"
            )))?;
        }
        self.sorts()
    }

    fn write(&mut self, n: u64, ops: Vec<Op>) -> Res<()> {
        let Some(o) = &self.open else { return Ok(()) };
        let theirs = |id: &Id| bytes(o.theirs.get(id).unwrap_or(id));
        let mut made = Vec::new();
        let mut out = Vec::new();
        for op in &ops {
            out.push(match op {
                Op::Make(t) => {
                    made.push(t.id.clone());
                    let fields = t
                        .fields
                        .iter()
                        .fold(Record::new(), |r, (k, v)| r.with(*k, wire(v)));
                    Record::new()
                        .with(0, 32u64)
                        .with(1, t.kind)
                        .with(2, theirs(&t.within))
                        .with(3, "")
                        .with(4, fields)
                }
                Op::Set { thing, key, value } => Record::new()
                    .with(0, 33u64)
                    .with(1, theirs(thing))
                    .with(2, *key)
                    .with_opt(3, value.as_ref().map(wire)),
                Op::Delete { was } => Record::new().with(0, 35u64).with(1, theirs(&was[0].id)),
                Op::Restore { was } => Record::new().with(0, 36u64).with(1, theirs(&was[0].id)),
            });
        }
        let r = Record::new()
            .with(0, 8u64)
            .with(1, bytes(&o.space))
            .with(2, Wire::list(out.into_iter().map(Wire::Record)));
        match self.line.ask(&r) {
            Ok(r) => {
                let o = self.open.as_mut().expect("open");
                for (ours, id) in made
                    .into_iter()
                    .zip(r.opt_list(2).map_err(e)?.unwrap_or(&[]))
                {
                    let id = hex(id.as_bytes().unwrap_or(&[]));
                    o.ours.insert(id.clone(), ours.clone());
                    o.theirs.insert(ours, id);
                }
                self.read(Some(n))
            }
            Err(why) => {
                // it may be that the person has left the space meanwhile
                self.again = true;
                self.tell(News::Refused { write: n, why })
            }
        }
    }
}

/// A node's id, and what it is, unless it is deleted or of no kind known here.
fn thing(doc: &Document, n: &Record) -> Res<(Id, Option<Thing>)> {
    let id = hex(n.bytes(1).map_err(e)?);
    let kind = n
        .get(2)
        .and_then(Wire::as_uint)
        .and_then(|k| doc.kind(k))
        .filter(|_| !is(n, 7));
    let Some(k) = kind else { return Ok((id, None)) };
    let t = Thing {
        id: id.clone(),
        kind: k.kind,
        within: hex(n.bytes(3).map_err(e)?),
        by: n.opt_bytes(8).map_err(e)?.map(hex).unwrap_or_default(),
        time: n.opt_uint(9).map_err(e)?.unwrap_or(0) as i64,
        fields: n
            .opt_list(5)
            .map_err(e)?
            .unwrap_or(&[])
            .iter()
            .filter_map(|f| field(k, f.as_record()?))
            .collect(),
    };
    Ok((id, Some(t)))
}

/// What the service says of the files in a node.
fn files(n: &Record) -> Vec<(Id, About)> {
    let all = n.opt_list(10).ok().flatten().unwrap_or(&[]);
    let one = |f: &Wire| {
        let f = f.as_record()?;
        let about = About {
            name: named(f, 2),
            media: named(f, 3),
            picture: None,
        };
        Some((hex(f.bytes(1).ok()?), about))
    };
    all.iter().filter_map(one).collect()
}

fn is(r: &Record, key: u64) -> bool {
    r.opt_bool(key).ok().flatten() == Some(true)
}

fn named(r: &Record, key: u64) -> Option<String> {
    r.opt_text(key)
        .ok()
        .flatten()
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
}

/// A field as the service gives it. One two people or devices set apart comes
/// with both values, which are made one here.
fn field(k: &Kind, r: &Record) -> Option<(u64, Value)> {
    let key = r.uint(1).ok()?;
    let f = k.fields.iter().find(|f| f.key == key && !f.list)?;
    if let Some(v) = r.get(2) {
        return value(f, v).map(|v| (key, v));
    }
    let all: Vec<Value> = r
        .opt_list(3)
        .ok()??
        .iter()
        .filter_map(|v| value(f, v.as_record()?.get(1)?))
        .collect();
    let both = look::apart(k, f, &all)?;
    Some((key, both))
}

fn value(f: &Field, v: &Wire) -> Option<Value> {
    Some(match f.ty {
        Type::Text => Value::Text(v.as_text()?.to_owned()),
        Type::Integer | Type::Day | Type::Time => Value::Number(v.as_int()?),
        Type::Boolean => Value::Yes(v.as_bool()?),
        Type::Member => Value::Member(hex(v.as_bytes()?)),
        Type::File => Value::File(hex(v.as_bytes()?)),
        _ => return None,
    })
}

fn wire(v: &Value) -> Wire {
    match v {
        Value::Text(t) => Wire::from(t.as_str()),
        Value::Number(n) => Wire::from(*n),
        Value::Yes(b) => Wire::from(*b),
        Value::Member(m) => Wire::from(bytes(m)),
        Value::File(f) => Wire::from(bytes(f)),
    }
}

impl App {
    /// An application by its document, and the look to have where a space
    /// brings none: a guessed one, if it is not given.
    pub fn read(text: &str, look: Option<String>) -> Res<App> {
        let (doc, encoded) = Document::written(text)?;
        let look = look.unwrap_or_else(|| look::guess(&doc));
        Ok(App {
            doc,
            encoded,
            sentence: String::new(),
            glyph: look::GLYPH,
            look,
            looks: &[],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_runtime_folder_it_keeps_to_the_persons_own_home() {
        let (run, home) = (PathBuf::from("/run/user/1000"), PathBuf::from("/home/ana"));
        let both = |run: Option<PathBuf>| {
            (
                socket_in(run.clone(), home.clone()),
                room_in(run, home.clone()),
            )
        };
        assert_eq!(
            both(Some(run.clone())),
            (run.join("cardinal2-apps.sock"), run)
        );
        let own = (
            home.join(".local/share/cardinal2/control-apps.sock"),
            home.join(".cache/cardinal2"),
        );
        assert_eq!(both(None), own);
    }

    fn place(name: &str, with: &[&str]) -> Place {
        let with = with
            .iter()
            .map(|n| (!n.is_empty()).then(|| n.to_string()))
            .collect();
        Place {
            id: "0a".into(),
            name: name.into(),
            app: Some(apps().swap_remove(2)),
            strange: false,
            whole: None,
            change: true,
            rename: true,
            ended: None,
            with,
            who: vec![],
            was: vec![],
            at: 0,
            bare: false,
        }
    }

    #[test]
    fn a_reason_is_said_as_a_sentence() {
        assert_eq!(
            sentence("that space has ended: it cannot be left"),
            "That space has ended: it cannot be left."
        );
        assert_eq!(
            ["", "It is so.", "élan?"].map(sentence),
            ["", "It is so.", "Élan?"]
        );
    }

    #[test]
    fn a_space_says_what_it_is_and_who_is_in_it() {
        let says = |name, with: &[&str]| place(name, with).under();
        assert_eq!(says("Recipes", &[]), "");
        assert_eq!(says("Family", &[]), "Recipes");
        assert_eq!(says("Recipes", &["Ben"]), "With Ben");
        assert_eq!(
            says("Family", &["Ben", "Lucy"]),
            "Recipes, with Ben and Lucy"
        );
        assert_eq!(
            says("Recipes", &["Ben", "Lucy", "Kate"]),
            "With Ben, Lucy and Kate"
        );
        assert_eq!(
            says("Recipes", &["Ben", "Lucy", "Kate", "Sam"]),
            "With Ben, Lucy and 2 others"
        );
        assert_eq!(says("Recipes", &["Ben", ""]), "With Ben and 1 other");
        assert_eq!(says("Recipes", &[""]), "With 1 other");
        let ended = Place {
            ended: Some("you were left out".into()),
            ..place("Family", &["Ben"])
        };
        assert_eq!(ended.under(), "Recipes, ended: kept to read");
        // below its application, that is not said again
        assert_eq!(ended.whose(), "Ended: kept to read");
        assert_eq!(place("Family", &["Ben"]).whose(), "With Ben");
        assert_eq!(place("Family", &[]).whose(), "Only you");
        let none = |strange| Place {
            app: None,
            strange,
            ..place("Family", &["Ben"])
        };
        assert_eq!(none(false).whose(), "On its way");
        assert_eq!(none(true).whose(), "Cardinal cannot show it");
        assert!(ended.says().ends_with("ended. You can still read it."));
    }

    #[test]
    fn whom_a_change_waits_for() {
        let says = |who: &[&str]| {
            let who = who.iter().map(|w| (*w != "me").then(|| w.to_string()));
            waiting_for(&who.collect::<Vec<_>>())
        };
        assert_eq!(says(&[]), "");
        assert_eq!(says(&["Ben"]), "Waiting to reach Ben");
        assert_eq!(says(&["me"]), "Waiting to reach your other devices");
        assert_eq!(
            says(&["me", "Ben"]),
            "Waiting to reach Ben and your other devices"
        );
        assert_eq!(
            says(&["Ben", "Cy", "Dee"]),
            "Waiting to reach Ben, Cy and Dee"
        );
        assert_eq!(
            says(&["Ben", "Cy", "Dee", "me", "Eve"]),
            "Waiting to reach Ben, 3 others and your other devices"
        );
    }

    /// A thing as a service of a test has it: its id, when it was made, by
    /// which it is told from what it was before, the number of its last
    /// change, and whether it is there.
    type Had = (u8, u64, u64, bool);

    /// Answers `nodes` two to a page, and after the first page that has
    /// another after it does what is `between` them.
    fn serves(socket: Socket, mut has: Vec<Had>, mut between: Vec<Had>) {
        let mut line = Line {
            socket,
            names: vec![],
            allowed: vec![],
            isolated: false,
            takes: None,
        };
        while let Ok(r) = line.recv() {
            let ok = Record::new().with(0, 0u64);
            if r.uint(0) != Ok(7) {
                line.send(&ok).unwrap();
                continue;
            }
            let seq = has.iter().map(|h| h.2).max().unwrap();
            let since = r.opt_uint(4).unwrap();
            let all = has.iter().filter(|h| since.map_or(h.3, |s| h.2 > s));
            let all: Vec<_> = all
                .map(|h| {
                    let r = Record::new().with(1, vec![h.0; 16]).with(2, 1u64);
                    let r = r.with(3, vec![0u8; 16]).with(9, h.1);
                    Wire::Record(r.with_opt(7, (!h.3).then_some(true)))
                })
                .collect();
            let at = r.uint(5).unwrap() as usize;
            let to = all.len().min(at + 2);
            let more = to < all.len();
            let r = ok.with(2, Wire::list(all[at..to].to_vec())).with(3, seq);
            let r = r.with_opt(4, more.then_some(true));
            line.send(&r.with_opt(5, more.then_some(to as u64)))
                .unwrap();
            if more {
                for new in between.drain(..) {
                    *has.iter_mut().find(|h| h.0 == new.0).unwrap() = new;
                }
            }
        }
    }

    /// One with a space open, at a service that takes these requests.
    fn worker(
        socket: Socket,
        takes: Option<Vec<u64>>,
        tell: impl Fn(News) + Send + Sync + 'static,
    ) -> Worker {
        let app = apps().remove(0);
        assert!(app.doc.kind(1).is_some());
        Worker {
            line: Line {
                socket,
                names: vec![],
                allowed: vec![],
                isolated: false,
                takes,
            },
            way: Way {
                name: "Lists",
                apps: vec![],
                dial: Arc::new(|| Err(String::new())),
                tell: Arc::new(tell),
                dir: PathBuf::new(),
                kept: PathBuf::new(),
            },
            ask: mpsc::channel().0,
            can: Can::default(),
            again: false,
            open: Some(Open::new("0a".into(), app)),
            known: HashMap::new(),
            recent: Recent::open(Path::new("")),
        }
    }

    /// What a window has of `has` after it read it, from `seq` on, with
    /// `between` done while it did, and read again when it heard of that.
    fn read_twice(has: &[Had], seq: Option<u64>, between: &[Had]) -> Vec<(Id, i64)> {
        let (ours, theirs) = Socket::pair(Domain::UNIX, Sort::SEQPACKET, None).unwrap();
        let (h, b) = (has.to_vec(), between.to_vec());
        let service = std::thread::spawn(move || serves(theirs, h, b));
        let had = has.iter().filter(|h| seq.is_some_and(|s| h.2 <= s));
        let shown: HashMap<Id, i64> = had.map(|h| (hex(&[h.0; 16]), h.1 as i64)).collect();
        let shown = Arc::new(std::sync::Mutex::new(shown));
        let window = shown.clone();
        let tell = move |n| {
            if let News::Things {
                whole, now, gone, ..
            } = n
            {
                let mut shown = window.lock().unwrap();
                if whole {
                    shown.clear();
                }
                shown.extend(now.into_iter().map(|t| (t.id, t.time)));
                shown.retain(|id, _| !gone.contains(id));
            }
        };
        let mut w = worker(ours, None, tell);
        w.open.as_mut().unwrap().seq = seq;
        w.read(None).unwrap();
        w.read(None).unwrap();
        drop(w);
        service.join().unwrap();
        let mut all: Vec<_> = shown.lock().unwrap().clone().into_iter().collect();
        all.sort();
        all
    }

    /// Sorted so and moved about in at once, and then closed: the way is written
    /// at once, and the order once, as it was last.
    #[test]
    fn an_order_of_ones_own_is_written_once_for_a_rearranging() {
        let (ours, socket) = Socket::pair(Domain::UNIX, Sort::SEQPACKET, None).unwrap();
        let service = std::thread::spawn(move || {
            let mut line = Line {
                socket,
                names: vec![],
                allowed: vec![],
                isolated: false,
                takes: None,
            };
            let (mut by, mut own, mut wrote) = (None, None, Vec::new());
            while let Ok(r) = line.recv() {
                let ok = Record::new().with(0, 0u64);
                if r.uint(0) != Ok(23) {
                    let own: Option<Record> = own.clone();
                    let r = ok.with_opt(2, by).with_opt(3, own.map(Wire::Record));
                    line.send(&r).unwrap();
                    continue;
                }
                let new = (r.opt_uint(2).unwrap(), r.opt_record(3).unwrap().cloned());
                (by, own) = (new.0.or(by), new.1.clone().or(own));
                wrote.push(new);
                line.send(&ok).unwrap();
            }
            wrote
        });
        let told = Arc::new(std::sync::Mutex::new(Vec::new()));
        let window = told.clone();
        let w = worker(ours, Some(vec![22, 23]), move |n| {
            if let News::Sort { by, own, number } = n {
                window.lock().unwrap().push((by, own, number));
            }
        });
        let order = |first: u8| {
            let things = [first, 9].map(|n| Wire::from(vec![n; 16]));
            let kind = Record::new().with(1, 1u64).with(2, Wire::list(things));
            let all = Wire::list([Wire::Record(kind)]);
            Own::read(&Record::new().with(1, all)).unwrap()
        };
        let (ask, asked) = mpsc::channel();
        let sort = |number, by, own| ask.send(Do::Sort(look::Sort { number, by, own })).unwrap();
        sort(1, Some(By::Own), None);
        for n in 2..=6 {
            sort(n, None, Some(order(n as u8)));
        }
        drop(ask);
        w.run(&asked).unwrap();
        let wrote = service.join().unwrap();
        let once = [(Some(2), None), (None, Some(order(6).write()))];
        assert_eq!(wrote, once);
        // each is told back with the number of the last that is in it
        let told = told.lock().unwrap().clone();
        assert_eq!(told, [(By::Own, Own::default(), 1), (By::Own, order(6), 6)]);
    }

    /// As a window begins it hears of every space, and one that came since they
    /// were listed is told of like any other.
    #[test]
    fn what_comes_while_the_first_list_waits_is_in_it() {
        let (ours, socket) = Socket::pair(Domain::UNIX, Sort::SEQPACKET, None).unwrap();
        let service = std::thread::spawn(move || {
            let mut line = Line {
                socket,
                names: vec![],
                allowed: vec![],
                isolated: false,
                takes: None,
            };
            let mut there = 0;
            while let Ok(r) = line.recv() {
                let ok = Record::new().with(0, 0u64);
                let r = match r.uint(0).unwrap() {
                    1 => ok
                        .with(4, Wire::list([Wire::from(vec![1u8])]))
                        .with(9, Wire::list([22u64, 23].map(Wire::from))),
                    5 => {
                        there += 1;
                        let space = |n| {
                            let r = Record::new().with(1, vec![n; 16]).with(2, "Food");
                            Wire::Record(r.with(3, vec![1u8]))
                        };
                        ok.with(2, Wire::list((1..=there.min(2)).map(space)))
                    }
                    _ => ok,
                };
                line.send(&r).unwrap();
            }
        });
        let told = Arc::new(std::sync::Mutex::new(Vec::new()));
        let window = told.clone();
        let mut w = worker(ours, Some(vec![22, 23]), move |n| {
            if let News::Spaces { all, .. } = n {
                let all: Vec<Id> = all.into_iter().map(|p| p.id).collect();
                window.lock().unwrap().push(all);
            }
        });
        (w.again, w.open) = (true, None);
        let (ask, asked) = mpsc::channel();
        std::thread::spawn(move || {
            // once it has asked for the list the first time
            std::thread::sleep(Duration::from_millis(100));
            for n in [2u8, 1] {
                let (space, name, seq) = (hex(&[n; 16]), Some("Food".into()), Some(1));
                ask.send(Do::Changed { space, name, seq }).unwrap();
            }
            std::thread::sleep(Duration::from_millis(100));
        });
        w.run(&asked).unwrap();
        service.join().unwrap();
        let both = [1u8, 2].map(|n| hex(&[n; 16])).to_vec();
        assert_eq!(*told.lock().unwrap(), [both]);
    }

    #[test]
    fn what_changes_while_it_is_read_in_pages_is_not_missed() {
        let has = [1u8, 2, 3, 4].map(|n| (n, 10, u64::from(n), true));
        let shows = |all: &[(u8, i64)]| {
            all.iter()
                .map(|(n, t)| (hex(&[*n; 16]), *t))
                .collect::<Vec<_>>()
        };
        // one on the first page is changed before the second is read
        let new = shows(&[(1, 10), (2, 99), (3, 10), (4, 10)]);
        assert_eq!(read_twice(&has, None, &[(2, 99, 5, true)]), new);
        assert_eq!(read_twice(&has, Some(1), &[(2, 99, 5, true)]), new);
        // one on the first page is deleted, and the third is on neither
        let less = shows(&[(2, 10), (3, 10), (4, 10)]);
        assert_eq!(read_twice(&has, None, &[(1, 10, 5, false)]), less);
    }

    #[test]
    fn a_pick_is_kept_and_one_no_longer_known_is_none() {
        let kept = std::env::temp_dir().join(format!("look-picks-{}", std::process::id()));
        let way = Way {
            name: "Lists",
            apps: apps(),
            dial: Arc::new(|| Err(String::new())),
            tell: Arc::new(|_| {}),
            dir: PathBuf::new(),
            kept: kept.join("looks"),
        };
        let p = Place {
            app: Some(way.apps[0].clone()),
            ..place("Shopping", &[])
        };
        assert_eq!(way.picked(&p), None);
        let (look, why) = way.pick(&p, 2).unwrap();
        assert!(why.is_ok() && way.picked(&p) == Some(look) && look == way.apps[0].looks[2].1);
        std::fs::write(way.kept.join(&p.id), "Of a later version").unwrap();
        assert_eq!(way.picked(&p), None);
        // it came in place of two, and the look goes on from the nearer
        let after = Place {
            id: "0d".into(),
            was: vec!["0c".into(), "0b".into()],
            ..p.clone()
        };
        for (id, look) in [("0b", 1), ("0c", 2)] {
            way.pick(
                &Place {
                    id: id.into(),
                    ..p.clone()
                },
                look,
            )
            .unwrap()
            .1
            .unwrap();
        }
        assert_eq!(way.picked(&after), Some(way.apps[0].looks[2].1));
        assert_eq!(
            way.picked(&Place {
                was: vec![],
                ..after
            }),
            Some(way.apps[0].looks[2].1)
        );
        // and what the program for lists had goes with the name, once each
        let left = way.kept.join(HANDED);
        let looks = way.apps[0].looks;
        std::fs::write(
            &left,
            format!(
                "{}\tParty\n{}\tParty\nNone\tParty\n",
                looks[1].0, looks[2].0
            ),
        )
        .unwrap();
        for (id, at) in [
            ("1a", Some(1)),
            ("1b", Some(2)),
            ("1c", None),
            ("1a", Some(1)),
        ] {
            let party = Place {
                id: id.into(),
                app: p.app.clone(),
                ..place("Party", &[])
            };
            assert_eq!(way.picked(&party), at.map(|i: usize| looks[i].1), "{id}");
        }
        assert_eq!(std::fs::read_to_string(left).unwrap(), "None\tParty\n");
        std::fs::remove_dir_all(kept).unwrap();
    }

    /// Two people of one name are two: the one who looks has theirs as it is,
    /// and so has one they named themselves.
    #[test]
    fn people_of_one_name_are_told_apart() {
        let m = |id: &str, name: &str, own: &str| Member {
            id: id.into(),
            name: name.into(),
            own: own.into(),
            left: false,
        };
        let mut all = vec![
            m("1", "Anna", "Anna"),
            m("2", "anna", "Annie"),
            m("3", "Bo", "Bo"),
            m("4", "Anna", "Anna"),
            m("5", "Anna (2)", "Anna (2)"),
        ];
        apart(&mut all, Some("4"));
        let names: Vec<&str> = all.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["Anna (4)", "anna (3)", "Bo", "Anna", "Anna (2)"]);
        let own: Vec<&str> = all.iter().map(|m| m.own.as_str()).collect();
        assert_eq!(own, ["Anna", "Annie", "Bo", "Anna", "Anna (2)"]);
    }

    #[test]
    fn a_picture_that_is_away_says_where_it_is() {
        // as the service has it of what no device in reach holds
        let missing = cardinal_blob::BlobError::Missing([7; 32]).to_string();
        let own = place("Knitting", &[]).not_had(&missing);
        assert_eq!(
            own,
            "This picture is on another of your devices, which can't be reached now."
        );
        let shared = place("Knitting", &["Ben"]).not_had(&missing);
        assert!(shared.contains("on another device,"), "{shared}");
        let full = place("Knitting", &[]).not_had("No space left on device");
        assert!(full.ends_with("No space left on device"), "{full}");
    }
}
