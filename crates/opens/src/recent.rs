//! When each space was last opened on this device, or changed by anyone as far
//! as this device noticed: which of many stand on the page of applications
//! (D386). It is kept beside the looks picked here, and is told to nobody.
//!
//! The service says of no space when it changed. It gives each a number that
//! grows with every change, and other ones each time it starts. So what changed
//! while no window looked is known as long as the service was not started again.

use crate::{Id, Place};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Milliseconds since 1970.
pub fn now() -> u64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    now.map_or(0, |d| d.as_millis() as u64)
}

#[derive(Clone, Copy, Default)]
struct One {
    /// The service's number for it, where one was heard.
    seq: u64,
    /// When it was opened or changed last; 0, not known.
    at: u64,
}

pub(crate) struct Recent {
    file: PathBuf,
    all: HashMap<Id, One>,
    /// The numbers the service gave as this began to listen, until they are
    /// compared with those there were.
    first: Option<HashMap<Id, u64>>,
    /// There was nothing kept: all there is now is as old as the rest.
    new: bool,
    dirty: bool,
}

impl Recent {
    pub fn open(kept: &Path) -> Recent {
        let file = kept.join("recent");
        let text = std::fs::read_to_string(&file);
        let one = |line: &str| {
            let mut words = line.split(' ');
            let (id, seq, at) = (words.next()?, words.next()?, words.next()?);
            let one = One {
                seq: seq.parse().ok()?,
                at: at.parse().ok()?,
            };
            Some((id.to_owned(), one))
        };
        Recent {
            new: text.is_err(),
            all: text.unwrap_or_default().lines().filter_map(one).collect(),
            file,
            first: Some(HashMap::new()),
            dirty: false,
        }
    }

    /// The service says how far a space is, at the start of all and whenever
    /// something in it is another.
    pub fn heard(&mut self, space: &str, seq: u64, now: u64) {
        if let Some(first) = &mut self.first {
            first.insert(space.to_owned(), seq);
            return;
        }
        let one = self.all.entry(space.to_owned()).or_default();
        if one.seq != seq {
            *one = One { seq, at: now };
            self.dirty = true;
        }
    }

    /// Whether the service has said it of each of these since this listens.
    pub fn told(&self, places: &[Place]) -> bool {
        self.first.as_ref().is_none_or(|first| {
            let goes_on = |p: &&Place| p.ended.is_none();
            (places.iter().filter(goes_on)).all(|p| first.contains_key(&p.id))
        })
    }

    pub fn opened(&mut self, space: &str, now: u64) {
        self.all.entry(space.to_owned()).or_default().at = now;
        self.dirty = true;
    }

    /// Says of each when that was, one that came in place of others by the
    /// latest of them, and forgets what is not among them.
    pub fn say(&mut self, places: &mut [Place], now: u64) {
        if let Some(first) = self.first.take() {
            let had = |id: &Id| self.all.get(id).map_or(0, |o| o.seq);
            // one it has the same number for says that it is the same service still
            let same = first.iter().any(|(id, seq)| had(id) == *seq);
            for (id, seq) in first {
                let known = self.all.contains_key(&id);
                let one = self.all.entry(id).or_default();
                if !self.new && (!known || same && one.seq != seq) {
                    one.at = now;
                }
                self.dirty |= !known || one.seq != seq;
                one.seq = seq;
            }
            self.new = false;
        }
        for p in places.iter_mut() {
            let ids = std::iter::once(&p.id).chain(&p.was);
            p.at = (ids.filter_map(|id| self.all.get(id)).map(|o| o.at))
                .max()
                .unwrap_or(0);
            if p.at > 0 {
                self.all.entry(p.id.clone()).or_default().at = p.at;
            }
        }
        let many = self.all.len();
        self.all.retain(|id, _| places.iter().any(|p| p.id == *id));
        self.dirty |= self.all.len() != many;
    }

    /// Keeps it for next time. It is no loss where it cannot be.
    pub fn keep(&mut self) {
        if !std::mem::take(&mut self.dirty) || self.file.as_os_str() == "recent" {
            return;
        }
        let line = |(id, o): (&Id, &One)| format!("{id} {} {}\n", o.seq, o.at);
        let text: String = self.all.iter().map(line).collect();
        let _ = self.file.parent().map(std::fs::create_dir_all);
        let new = self.file.with_extension("new");
        let _ = std::fs::write(&new, text).and_then(|()| std::fs::rename(new, &self.file));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(ids: &[&str]) -> Vec<Place> {
        let place = |id: &&str| Place {
            id: (*id).into(),
            ..Place::default()
        };
        ids.iter().map(place).collect()
    }

    fn says(r: &mut Recent, ids: &[&str], now: u64) -> Vec<u64> {
        let mut all = places(ids);
        assert!(r.told(&all));
        r.say(&mut all, now);
        all.iter().map(|p| p.at).collect()
    }

    #[test]
    fn what_was_opened_or_changed_last_is_known_as_far_as_it_was_noticed() {
        let kept = std::env::temp_dir().join(format!("opens-recent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&kept);
        // nothing is known at first, and nothing is made up
        let mut r = Recent::open(&kept);
        assert!(!r.told(&places(&["a", "b", "c"])));
        for id in ["a", "b", "c"] {
            r.heard(id, 100, 10);
        }
        assert_eq!(says(&mut r, &["a", "b", "c"], 10), [0, 0, 0]);
        // one is opened, one changes, and one is told of again for its name alone
        r.opened("a", 20);
        r.heard("b", 101, 30);
        r.heard("c", 100, 40);
        // and one is new
        r.heard("d", 7, 50);
        assert_eq!(says(&mut r, &["a", "b", "c", "d"], 60), [20, 30, 0, 50]);
        r.keep();

        // another window, of the same service: one changed meanwhile, one came
        let mut r = Recent::open(&kept);
        for (id, seq) in [("a", 100), ("b", 101), ("c", 105), ("d", 7), ("e", 1)] {
            r.heard(id, seq, 70);
        }
        let all = ["a", "b", "c", "d", "e"];
        assert_eq!(says(&mut r, &all, 80), [20, 30, 80, 50, 80]);
        r.keep();

        // the service started again gives other numbers to all: that is no change
        let mut r = Recent::open(&kept);
        for id in all {
            r.heard(id, 9000, 90);
        }
        assert_eq!(says(&mut r, &all, 95), [20, 30, 80, 50, 80]);
        r.heard("a", 9001, 99);
        assert_eq!(says(&mut r, &all, 99), [99, 30, 80, 50, 80]);

        // one that came in place of another is as new as that, which is forgotten
        let mut after = places(&["f"]);
        after[0].was = vec!["a".into(), "c".into()];
        r.say(&mut after, 100);
        assert_eq!(after[0].at, 99);
        r.keep();
        let mut r = Recent::open(&kept);
        r.heard("a", 1, 200);
        r.heard("f", 0, 200);
        // forgotten, "a" would be new; "f" is still what it was
        assert_eq!(says(&mut r, &["f", "a"], 200), [99, 200]);
        std::fs::remove_dir_all(kept).unwrap();
    }

    #[test]
    fn one_that_ended_is_not_waited_for() {
        let mut r = Recent::open(Path::new(""));
        let mut all = places(&["a", "b"]);
        r.heard("a", 1, 5);
        assert!(!r.told(&all));
        all[1].ended = Some("over".into());
        assert!(r.told(&all));
        r.say(&mut all, 5);
        // kept nowhere, by one that has no folder
        r.keep();
        assert!(!Path::new("recent").exists());
    }
}
