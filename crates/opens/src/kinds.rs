//! The page of applications (D384): each once, and below it the spaces of it,
//! or the few of them used last where there are many (D386). All of them are on
//! the application's own page. What is shared with somebody has a page like it.

use crate::{App, Id, Place, Way};
use look::Document;
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

/// So many spaces of an application stand below it among the others.
pub const FEW: usize = 5;

/// What the spaces of other programs are folded by, in place of an
/// application's key.
pub const PROGRAMS: &str = "programs";

/// With more than so many, its own page has a field to look for one.
const SEEK: usize = 10;

/// An application on that page.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// None for the spaces of which nothing here says what they hold.
    pub app: Option<Arc<App>>,
    pub name: String,
    /// What it is for: where there is no space of it yet, or another
    /// application has the same name.
    pub says: String,
    /// The spaces of it, in the order they were given.
    pub places: Vec<Place>,
    /// Another program keeps them ([`Place::bare`]).
    pub bare: bool,
}

impl Entry {
    /// What it is known by from one time to the next: by its document, as
    /// everywhere, for its name may be another's too.
    pub fn key(&self) -> String {
        self.app.as_ref().map_or_else(String::new, |a| {
            // always the same for the same document
            let mut h = std::hash::DefaultHasher::new();
            a.encoded.hash(&mut h);
            format!("{:016x}", h.finish())
        })
    }

    /// What a new one is begun of: nothing where only another program knows how.
    pub fn starts(&self) -> Option<&Arc<App>> {
        self.app.as_ref().filter(|_| !self.bare)
    }

    /// Said on its own page where another program keeps it.
    pub fn kept(&self) -> Option<&'static str> {
        (self.bare).then_some("Another program keeps this. Cardinal can only show what is in it.")
    }

    /// How many there are, to somebody who does not see where the number stands.
    pub fn counted(&self) -> String {
        format!("{}, {}", self.name, self.places.len())
    }

    /// What its button says to somebody who does not see where it stands.
    pub fn new_one(&self) -> String {
        format!("New: {}", self.name)
    }

    /// Whether there are so many that one is looked for by a word.
    pub fn seeks(&self) -> bool {
        self.places.len() > SEEK
    }

    /// Those with these words in their name, or in the name of someone who is
    /// in them; all of them for no word.
    pub fn having(&self, words: &str) -> Vec<Place> {
        let words = words.to_lowercase();
        let has = |p: &&Place| {
            let all = std::iter::once(&p.name).chain(p.with.iter().flatten());
            let all: Vec<String> = all.map(|n| n.to_lowercase()).collect();
            (words.split_whitespace()).all(|w| all.iter().any(|n| n.contains(w)))
        };
        self.places.iter().filter(has).cloned().collect()
    }
}

/// The spaces somebody is in, by the start of their identity.
pub fn with(places: &[Place], who: &str) -> Vec<Place> {
    let is_in = |p: &&Place| p.who.iter().any(|w| w.starts_with(who));
    places.iter().filter(is_in).cloned().collect()
}

/// An application on a page of them, and what of it stands there.
#[derive(Clone, Debug, PartialEq)]
pub struct Listed {
    pub entry: Entry,
    /// All its spaces, or as many as [`FEW`], those opened or changed last
    /// first. Those that are folded away are among them.
    pub few: Vec<Place>,
    /// What leads to all of them, where these are not all.
    pub rest: Option<String>,
    pub folded: bool,
}

/// What stands on a page of applications.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Shown {
    pub lines: Vec<Listed>,
    /// At its foot, under one heading: the applications other programs keep,
    /// each with how many there are and none of them by name, for such a
    /// program may make one for every circle of people that write to each
    /// other. Last are those that are nobody else's, the private side of
    /// another as a rule.
    pub programs: Vec<Entry>,
    /// They are folded away, as they are until the person has them out.
    pub folded: bool,
}

impl Shown {
    pub const HEADING: &str = "From other programs";
    pub const SAYS: &str = "Other programs keep these. Cardinal can only show what is in them.";
}

/// A page of applications for as long as somebody looks at it: which few of
/// many spaces stand there is settled as it comes on the screen, so that none
/// moves away under a finger.
#[derive(Default)]
pub struct Page {
    /// Whose spaces alone are there, by the start of their identity.
    pub who: Option<String>,
    stood: HashMap<String, Vec<Id>>,
    folded: BTreeSet<String>,
}

impl Page {
    /// It comes on the screen.
    pub fn begin(way: &Way, who: Option<String>) -> Page {
        Page {
            folded: way.folded(),
            ..Page::of(who)
        }
    }

    /// One that only leads on, to those of somebody or to all.
    pub fn of(who: Option<String>) -> Page {
        Page {
            who,
            ..Page::default()
        }
    }

    /// What is folded away here is not so on the pages of people, where it
    /// would hide what the person came to see.
    fn name(&self, key: &str) -> String {
        let whose = if self.who.is_some() { "with" } else { "all" };
        format!("{whose} {key}")
    }

    /// The applications on it: all, or with somebody those that something is
    /// shared with them of.
    fn entries(&self, way: &Way, places: &[Place]) -> Vec<Entry> {
        let Some(who) = &self.who else {
            return kinds(&way.apps, places);
        };
        let mut all = kinds(&way.apps, &with(places, who));
        all.retain(|x| !x.places.is_empty());
        all
    }

    /// One of them, with all its spaces, for a page of its own.
    pub fn one(&self, way: &Way, places: &[Place], key: &str) -> Option<Entry> {
        let mut entry = self
            .entries(way, places)
            .into_iter()
            .find(|e| e.key() == key)?;
        untimed(&mut entry.places);
        if let Some(app) = &entry.app {
            entry.says.clone_from(&app.sentence);
        }
        Some(entry)
    }

    pub fn show(&mut self, way: &Way, places: &[Place]) -> Shown {
        let (mut programs, all): (Vec<Entry>, Vec<Entry>) =
            (self.entries(way, places).into_iter()).partition(|x| x.bare);
        let alone = |x: &Entry| (x.app.as_ref()).is_some_and(|a| Document::alone(&a.encoded));
        programs.sort_by_cached_key(alone);
        (programs.iter_mut()).for_each(|x| untimed(&mut x.places));
        Shown {
            lines: all.into_iter().map(|x| self.line(x)).collect(),
            programs,
            folded: !self.folded.contains(&self.name(PROGRAMS)),
        }
    }

    fn line(&mut self, entry: Entry) -> Listed {
        let key = entry.key();
        let mut line = Listed {
            folded: !entry.places.is_empty() && self.folded.contains(&self.name(&key)),
            few: entry.places.clone(),
            rest: None,
            entry,
        };
        untimed(&mut line.entry.places);
        let many = line.few.len();
        if many <= FEW {
            untimed(&mut line.few);
            return line;
        }
        // those that stand there stay, and the latest are beside them
        let stood = self.stood.entry(key).or_default();
        let place = |p: &Place| stood.iter().position(|id| *id == p.id).unwrap_or(FEW);
        (line.few).sort_by_cached_key(|p| (place(p), std::cmp::Reverse(p.at)));
        line.few.truncate(FEW);
        untimed(&mut line.few);
        *stood = line.few.iter().map(|p| p.id.clone()).collect();
        line.rest = Some(format!("All {many}"));
        line
    }

    /// Folds the spaces of an application away here, or has them back.
    pub fn fold(&mut self, way: &Way, key: &str, away: bool) {
        // another page may have been folded meanwhile
        self.folded = way.folded();
        let name = self.name(key);
        // kept is what is not as it is at first
        match away != (key == PROGRAMS) {
            true => self.folded.insert(name),
            false => self.folded.remove(&name),
        };
        way.keep_folded(&self.folded);
    }
}

/// When it was is no part of what is shown: a page is the same as it was where
/// nothing but that is another.
fn untimed(places: &mut [Place]) {
    places.iter_mut().for_each(|p| p.at = 0);
}

/// Those that come with this and those that came with a space, each once.
/// First are the ones there is a space of, and the order is otherwise always
/// the same, whichever was used last: those that come with this as they are
/// given, then the others by name.
pub fn kinds(apps: &[Arc<App>], places: &[Place]) -> Vec<Entry> {
    let entry = |app: &Arc<App>| Entry {
        app: Some(app.clone()),
        name: app.doc.name.clone(),
        says: app.sentence.clone(),
        places: Vec::new(),
        bare: false,
    };
    let mut own: Vec<Entry> = apps.iter().map(entry).collect();
    let mut came: Vec<Entry> = Vec::new();
    let mut none: Vec<Place> = Vec::new();
    for p in places {
        let Some(app) = &p.app else {
            none.push(p.clone());
            continue;
        };
        let is = |x: &&mut Entry| x.app.as_ref().is_some_and(|a| a.encoded == app.encoded);
        match own.iter_mut().chain(&mut came).find(is) {
            Some(x) => x.places.push(p.clone()),
            None => came.push(Entry {
                places: vec![p.clone()],
                bare: p.bare,
                ..entry(app)
            }),
        }
    }
    came.sort_by_cached_key(|x| (x.name.to_lowercase(), x.key()));
    own.extend(came);
    let names: Vec<String> = own.iter().map(|x| x.name.trim().to_lowercase()).collect();
    for (i, x) in own.iter_mut().enumerate() {
        let alike = names.iter().filter(|n| **n == names[i]).count() > 1;
        if !x.places.is_empty() && !alike {
            x.says.clear();
        }
    }
    let (mut all, rest): (Vec<Entry>, Vec<Entry>) =
        own.into_iter().partition(|x| !x.places.is_empty());
    if !none.is_empty() {
        all.push(Entry {
            app: None,
            name: "Others".into(),
            says: String::new(),
            places: none,
            bare: false,
        });
    }
    all.extend(rest);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str, app: Option<&Arc<App>>) -> Place {
        Place {
            id: name.into(),
            name: name.into(),
            app: app.cloned(),
            strange: false,
            whole: None,
            change: true,
            rename: true,
            ended: None,
            with: vec![],
            who: vec![],
            was: vec![],
            at: 0,
            bare: false,
        }
    }

    /// One somebody else made, called so.
    fn other(name: &str, says: &str) -> Arc<App> {
        let own = &crate::apps()[0];
        let mut app = App::clone(own);
        app.doc.name = name.into();
        app.encoded = format!("{name} {says}").into_bytes();
        app.sentence = says.into();
        Arc::new(app)
    }

    fn seen(all: &[Entry]) -> Vec<(&str, bool, Vec<&str>)> {
        all.iter()
            .map(|x| {
                let places = x.places.iter().map(|p| p.name.as_str()).collect();
                (x.name.as_str(), !x.says.is_empty(), places)
            })
            .collect()
    }

    #[test]
    fn each_application_stands_there_once_with_its_spaces_below_it() {
        let own = crate::apps();
        let names: Vec<&str> = own.iter().map(|a| a.doc.name.as_str()).collect();
        // nothing yet: all there are, with what each is for
        let none = kinds(&own, &[]);
        assert_eq!(
            seen(&none),
            names.iter().map(|n| (*n, true, vec![])).collect::<Vec<_>>()
        );
        // those with a space first, and in the same order however the spaces come
        let mut all = vec![
            place("Attic", Some(&own[2])),
            place("Food", Some(&own[0])),
            place("Suppers", Some(&own[2])),
        ];
        let is = kinds(&own, &all);
        assert_eq!(
            seen(&is),
            [
                (names[0], false, vec!["Food"]),
                (names[2], false, vec!["Attic", "Suppers"]),
                (names[1], true, vec![]),
                (names[3], true, vec![]),
            ]
        );
        all.swap(0, 1);
        assert_eq!(kinds(&own, &all), is);
    }

    #[test]
    fn one_a_friend_brought_is_one_of_them_and_two_of_a_name_are_two() {
        let own = crate::apps();
        let books = other("Books", "What we have read.");
        let theirs = other(&own[2].doc.name, "Theirs, for a crowd.");
        let all = [
            place("Family", Some(&own[2])),
            place("On its way", None),
            place("Read", Some(&books)),
            place("The club's", Some(&theirs)),
        ];
        let is = kinds(&own, &all);
        let recipes = own[2].doc.name.as_str();
        assert_eq!(
            seen(&is)[..4],
            [
                // told apart by what they are for
                (recipes, true, vec!["Family"]),
                ("Books", false, vec!["Read"]),
                (recipes, true, vec!["The club's"]),
                ("Others", false, vec!["On its way"]),
            ]
        );
        assert_eq!(is.len(), own.len() + 3);
        assert_ne!(is[0].key(), is[2].key());
        assert_eq!(is[0].key(), kinds(&own, &[])[2].key());
        assert_eq!((is[3].key(), is[3].app.is_none()), (String::new(), true));
        assert_eq!(is[1].new_one(), "New: Books");
    }

    fn way(name: &str) -> Way {
        Way {
            name: "Cardinal",
            apps: crate::apps(),
            dial: Arc::new(|| Err(String::new())),
            tell: Arc::new(|_| {}),
            dir: Default::default(),
            kept: std::env::temp_dir().join(format!("opens-{name}-{}", std::process::id())),
        }
    }

    /// The first application's line, by its spaces.
    fn first(lines: &[Listed]) -> (Vec<&str>, Option<&str>, bool) {
        let l = &lines[0];
        let few = l.few.iter().map(|p| p.name.as_str()).collect();
        (few, l.rest.as_deref(), l.folded)
    }

    #[test]
    fn of_many_the_latest_few_stand_there_and_stay_while_they_are_looked_at() {
        let way = way("few");
        let some = |all: &[(&str, u64)]| -> Vec<Place> {
            let one = |(name, at): &(&str, u64)| Place {
                at: *at,
                ..place(name, Some(&way.apps[0]))
            };
            all.iter().map(one).collect()
        };
        // five: all of them, by name and not by time
        let mut all = some(&[("a", 1), ("b", 5), ("c", 3), ("d", 2), ("e", 9)]);
        let mut page = Page::begin(&way, None);
        let five = page.show(&way, &all).lines;
        let names = vec!["a", "b", "c", "d", "e"];
        assert_eq!(first(&five), (names, None, false));
        // a sixth, and the oldest is not among them any more
        all.extend(some(&[("f", 4)]));
        let six = page.show(&way, &all).lines;
        let latest = (vec!["e", "b", "f", "c", "d"], Some("All 6"), false);
        assert_eq!(first(&six), latest);
        // what changes now moves nothing while it is on the screen
        all[0].at = 20;
        all.extend(some(&[("g", 21)]));
        assert_eq!(first(&page.show(&way, &all).lines).0, latest.0);
        // one that goes makes room for the latest
        all.remove(1);
        let now = page.show(&way, &all).lines;
        assert_eq!(
            first(&now),
            (vec!["e", "f", "c", "d", "g"], Some("All 6"), false)
        );
        // and the next time it is the latest again
        let next = Page::begin(&way, None).show(&way, &all).lines;
        assert_eq!(first(&next).0, ["g", "a", "e", "f", "c"]);
        // those of which nothing is known stand by name
        let old = some(&[("a", 0), ("b", 0), ("c", 0), ("d", 0), ("e", 0), ("f", 0)]);
        let old = Page::begin(&way, None).show(&way, &old).lines;
        assert_eq!(first(&old).0, ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn what_is_folded_away_stays_so_until_it_is_unfolded() {
        let way = way("fold");
        let all = [Place {
            who: vec!["beef01".into()],
            ..place("Groceries", Some(&way.apps[0]))
        }];
        let key = kinds(&way.apps, &all)[0].key();
        let folded = |who: Option<&str>| {
            let mut page = Page::begin(&way, who.map(str::to_owned));
            page.show(&way, &all).lines[0].folded
        };
        Page::begin(&way, None).fold(&way, &key, true);
        assert!(folded(None));
        // a page of somebody's is another
        assert!(!folded(Some("beef")));
        Page::begin(&way, Some("beef".into())).fold(&way, &key, true);
        Page::begin(&way, None).fold(&way, &key, false);
        assert_eq!((folded(None), folded(Some("beef"))), (false, true));
        // nothing is folded away of what holds nothing
        let none = Page::begin(&way, None).show(&way, &[]).lines;
        assert!(none.iter().all(|l| !l.folded));
        std::fs::remove_dir_all(&way.kept).unwrap();
    }

    #[test]
    fn with_somebody_there_is_only_what_they_are_in() {
        let way = way("with");
        let own = &way.apps;
        let in_it = |name: &str, app: &Arc<App>, who: &[&str]| Place {
            who: who.iter().map(|w| w.to_string()).collect(),
            with: who.iter().map(|w| Some(format!("Mr {w}"))).collect(),
            ..place(name, Some(app))
        };
        let all = [
            in_it("Mine", &own[0], &[]),
            in_it("Groceries", &own[0], &["beef01", "cafe02"]),
            in_it("Family", &own[2], &["cafe02"]),
        ];
        let seen = |who: &str| -> Vec<String> {
            let lines = Page::begin(&way, Some(who.into())).show(&way, &all).lines;
            let few = lines.into_iter().flat_map(|l| l.few);
            few.map(|p| p.name).collect()
        };
        assert_eq!(seen("beef01"), ["Groceries"]);
        assert_eq!(seen("cafe"), ["Groceries", "Family"]);
        assert!(seen("0123").is_empty());
    }

    #[test]
    fn one_of_many_is_found_by_its_name_or_by_who_is_in_it() {
        let own = crate::apps();
        let mut all: Vec<Place> = (0..11)
            .map(|n| place(&format!("List {n}"), Some(&own[0])))
            .collect();
        all[3].with = vec![Some("Lucy".into()), None];
        let entry = kinds(&own, &all).remove(0);
        assert!(entry.seeks() && !kinds(&own, &all[..10])[0].seeks());
        let found = |words: &str| -> Vec<String> {
            entry.having(words).into_iter().map(|p| p.name).collect()
        };
        assert_eq!(found("lIST 1"), ["List 1", "List 10"]);
        assert_eq!(found("lucy"), ["List 3"]);
        assert_eq!(found(" "), found(""));
        assert_eq!((found("").len(), found("nothing").len()), (11, 0));
    }

    #[test]
    fn what_other_programs_keep_is_folded_away_at_the_foot_however_many() {
        let way = way("programs");
        let _ = std::fs::remove_dir_all(&way.kept);
        // as a program says of its application that nobody else is ever in one
        let made = |name: &str, shared: bool| {
            use cardinal_encoding::{Record, Value};
            let sharing = Record::new().with(1, shared).with(2, 0u64);
            let doc = Record::new()
                .with(0, 14u64)
                .with(1, name)
                .with(2, "What it is for.")
                .with(4, Value::Record(sharing))
                .with(6, "");
            let mut app = App::clone(&other(name, "What it is for."));
            app.encoded = doc.encode();
            Arc::new(app)
        };
        let (mail, side) = (made("Mail", true), made("A side of Mail", false));
        let bare = |name: &str, app| Place {
            bare: true,
            who: vec!["beef01".into()],
            ..place(name, Some(app))
        };
        let mut all: Vec<Place> = (0..30)
            .map(|n| bare(&format!("Circle {n}"), &mail))
            .collect();
        all.push(bare("Mail: yours alone", &side));
        all.push(place("Groceries", Some(&way.apps[0])));
        all.push(place("Read", Some(&other("Books", "What we have read."))));
        all.push(place("On its way", None));

        let mut page = Page::begin(&way, None);
        let is = page.show(&way, &all);
        let ordinary: Vec<&str> = is.lines.iter().map(|l| l.entry.name.as_str()).collect();
        assert_eq!(ordinary[..3], [&way.apps[0].doc.name, "Books", "Others"]);
        assert_eq!(ordinary.len(), way.apps.len() + 2);
        let many: Vec<String> = is.programs.iter().map(Entry::counted).collect();
        assert_eq!(many, ["Mail, 30", "A side of Mail, 1"]);
        assert!(
            is.folded && is.programs[0].starts().is_none() && is.lines[1].entry.starts().is_some()
        );
        // its own page has them all, and says what it is for
        let own = page.one(&way, &all, &is.programs[0].key()).unwrap();
        assert_eq!((own.places.len(), &own.says[..]), (30, "What it is for."));
        assert!(is.programs[0].seeks() && is.programs[0].kept().is_some());
        // had out here, they are so the next time, and not with somebody
        page.fold(&way, PROGRAMS, false);
        assert!(!page.show(&way, &all).folded && !Page::begin(&way, None).show(&way, &all).folded);
        let mut theirs = Page::begin(&way, Some("beef".into()));
        let with = theirs.show(&way, &all);
        assert!(with.folded && with.lines.is_empty() && with.programs.len() == 2);
        page.fold(&way, PROGRAMS, true);
        assert!(Page::begin(&way, None).show(&way, &all).folded);
        std::fs::remove_dir_all(&way.kept).unwrap();
    }
}
