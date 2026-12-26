//! Things brought into a space all at once, with their pictures: an import
//! (`basics/import.md`), or one more of a thing that is there. Unlike the
//! rest here this waits, and is for a thread of its own.

use crate::{bytes, e, hex, is, make, sentence, wire, App, Line, Res, Way};
use cardinal_encoding::Record;
use look::{Id, Look, Thing, Value};
use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// What a thing is called until all that is in it is there: so one that was
/// broken off says so on every device, and is not taken for whole.
pub(crate) const PART: &str = "This is not whole. Delete it, and import it again.";

/// The most that is written at once, in bytes. An entry holds 256 KiB, and the
/// service adds to each thing what it needs.
const MOST: usize = 160 * 1024;

type Began = Box<dyn FnMut(&[Vec<u8>])>;

/// A connection to bring things in by.
pub struct Bring {
    pub(crate) line: Line,
    app: Arc<App>,
    at: usize,
    /// Hears the ids of what is at the top as soon as they are there, and
    /// before the rest is.
    pub(crate) began: Option<Began>,
}

impl Bring {
    /// For spaces of this application, of this program or of another.
    pub fn open(way: &Way, app: Arc<App>) -> Res<Bring> {
        let at = way.apps.iter().position(|a| a.encoded == app.encoded);
        let line = Line::with(way, at.is_none().then_some(&*app))?;
        let at = at.unwrap_or(way.apps.len());
        Ok(Bring {
            line,
            app,
            at,
            began: None,
        })
    }

    /// Its spaces that this person can write in, by name.
    pub fn spaces(&mut self) -> Res<Vec<(Id, String)>> {
        let all = self.line.all(&Record::new().with(0, 5u64), 1, 3)?;
        let own = &self.line.names[self.at];
        let ours = |r: &&Record| r.opt_bytes(3).ok().flatten() == Some(own) && is(r, 5);
        let one = |r: &Record| {
            let name = r.opt_text(2).ok().flatten().unwrap_or_default();
            Some((hex(r.bytes(1).ok()?), name.to_owned()))
        };
        let mut all: Vec<_> = all.iter().filter(ours).filter_map(one).collect();
        all.sort_by_cached_key(|s| (s.1.to_lowercase(), s.0.clone()));
        Ok(all)
    }

    /// A new one.
    pub fn start(&mut self, name: &str) -> Res<Id> {
        if !self.line.let_in(self.at)? {
            return Err("Cardinal does not let this program in.".into());
        }
        let r = self.line.ask(
            &Record::new()
                .with(0, 4u64)
                .with(1, self.line.names[self.at].clone())
                .with(2, name),
        )?;
        r.bytes(2).map(hex).map_err(e)
    }

    /// Puts things in it, each after the one it is in, by ids of their own;
    /// what is in none of them goes at the top. A file is one of `files`, or
    /// one the space has. `told` hears how much is done, of how much. If it
    /// cannot be finished, what there is of it is taken out again.
    pub fn put(
        &mut self,
        space: &str,
        things: &[Thing],
        files: &HashMap<Id, PathBuf>,
        mut told: impl FnMut(usize, usize),
    ) -> Res<Vec<Id>> {
        let doc = &self.app.doc;
        let looks = self.app.looks.iter().map(|l| l.1);
        let looks: Vec<Look> = looks
            .chain([self.app.look.as_str()])
            .filter_map(|l| Look::read(l, doc).ok())
            .collect();
        let parts = small(look::copy::parts(doc, &looks, things));
        let used = |v: &Value| match v {
            Value::File(f) => files.get_key_value(f),
            _ => None,
        };
        let used: HashMap<&Id, &PathBuf> = (things.iter())
            .flat_map(|t| &t.fields)
            .filter_map(|(_, v)| used(v))
            .collect();
        let (many, mut done) = (used.len() + parts.len(), 0);
        let mut step = || {
            done += 1;
            told(done, many);
        };
        let space = bytes(space);
        let mut there: HashMap<&Id, Id> = HashMap::new();
        for (id, path) in used {
            let r = Record::new().with(0, 9u64).with(1, space.clone());
            let r = self.line.ask_with(r, 2, path, |p| File::open(p));
            let r =
                r.map_err(|why| format!("A picture could not be put in: {}", sentence(&why)))?;
            there.insert(id, r.bytes(2).map(hex).map_err(e)?);
            step();
        }

        let mut top: Vec<Vec<u8>> = Vec::new();
        let all = self.write(&space, parts, &there, &mut top, step);
        if let Err(why) = all {
            let gone = |id: Vec<u8>| Record::new().with(0, 35u64).with(1, id);
            if !top.is_empty() {
                let _ = self.line.write(&space, top.into_iter().map(gone).collect());
            }
            return Err(sentence(&why));
        }
        Ok(top.iter().map(|id| hex(id)).collect())
    }

    fn write(
        &mut self,
        space: &[u8],
        parts: Vec<Vec<Thing>>,
        files: &HashMap<&Id, Id>,
        top: &mut Vec<Vec<u8>>,
        mut step: impl FnMut(),
    ) -> Res<()> {
        let last = parts.len().saturating_sub(1);
        let mut ids: HashMap<Id, Vec<u8>> = HashMap::new();
        // what the ones at the top are called, for when all is there
        let mut called: Vec<(Id, u64, Value)> = Vec::new();
        for (i, all) in parts.into_iter().enumerate() {
            let mut ops = Vec::new();
            for t in &all {
                let is_top = !ids.contains_key(&t.within);
                let title = self.app.doc.kind(t.kind).and_then(|k| k.title());
                let title = title.filter(|_| is_top && i < last).map(|f| f.key);
                let mut fields = Record::new();
                for (key, v) in &t.fields {
                    fields = match v {
                        v if title == Some(*key) => {
                            called.push((t.id.clone(), *key, v.clone()));
                            fields.with(*key, PART)
                        }
                        Value::File(f) => {
                            fields.with(*key, wire(&Value::File(files.get(f).unwrap_or(f).clone())))
                        }
                        v => fields.with(*key, wire(v)),
                    };
                }
                let within = ids
                    .get(&t.within)
                    .cloned()
                    .unwrap_or_else(|| bytes(&t.within));
                ops.push(make(t.kind, &within, fields));
            }
            if i == last {
                for (id, key, v) in &called {
                    let id = ids.get(id).ok_or("It could not be put in.")?;
                    let set = Record::new().with(0, 33u64).with(1, id.clone());
                    ops.push(set.with(2, *key).with(3, wire(v)));
                }
            }
            let made = self.line.write(space, ops)?;
            for (t, id) in all.into_iter().zip(made) {
                if !ids.contains_key(&t.within) {
                    top.push(id.clone());
                }
                ids.insert(t.id, id);
            }
            if let Some(began) = self.began.as_mut().filter(|_| i == 0) {
                began(top);
            }
            step();
            // the next are to be later than these
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }
}

/// The same lists, none of them larger than may be written at once.
fn small(parts: Vec<Vec<Thing>>) -> Vec<Vec<Thing>> {
    let size = |t: &Thing| {
        let field = |(_, v): &(u64, Value)| match v {
            Value::Text(t) => t.len() + 12,
            _ => 100,
        };
        80 + t.fields.iter().map(field).sum::<usize>()
    };
    let mut out = Vec::new();
    for all in parts {
        let (mut now, mut much) = (Vec::new(), 0);
        for t in all {
            if much + size(&t) > MOST && !now.is_empty() {
                out.push(std::mem::take(&mut now));
                much = 0;
            }
            much += size(&t);
            now.push(t);
        }
        out.push(now);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_list_is_too_large_and_nothing_is_lost() {
        let thing = |i: usize| Thing {
            id: format!("{i}"),
            kind: 2,
            within: String::new(),
            by: String::new(),
            time: 0,
            fields: vec![(1, Value::Text("k".repeat(4000)))],
        };
        let all: Vec<Thing> = (0..100).map(thing).collect();
        let got = small(vec![all.clone(), vec![thing(100)]]);
        assert_eq!(got.len(), 4);
        assert!(got.iter().all(|p| !p.is_empty() && p.len() <= 40));
        assert_eq!(got[..3].concat(), all);
    }
}
