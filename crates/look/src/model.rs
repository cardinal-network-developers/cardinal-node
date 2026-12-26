//! What a window holds of a space, and every change it makes to it. A
//! change shows at once, laid over what the service said last, and is taken
//! off again when the service has it (or refuses it). Each can be undone.

use crate::{Id, Thing, Value};
use std::collections::HashMap;

/// A change for the service: its number, by which it is answered, and what it does.
pub type Writes = (u64, Vec<Op>);

#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    /// A new thing, by an id of this window's own until the service names it.
    Make(Thing),
    Set {
        thing: Id,
        key: u64,
        value: Option<Value>,
    },
    /// With all that was in it, so that it can be shown again.
    Delete {
        was: Vec<Thing>,
    },
    Restore {
        was: Vec<Thing>,
    },
}

#[derive(Default)]
pub struct Model {
    base: HashMap<Id, Thing>,
    /// In which order they were made, which the service tells them in: those
    /// written at once have one time.
    made: HashMap<Id, usize>,
    waiting: Vec<(u64, Vec<Op>)>,
    /// What takes each change back, by the change's number.
    undo: Vec<(u64, Vec<Op>)>,
    next: u64,
    /// Everything as it now is, those changes included, in the order it was made.
    things: Vec<Thing>,
}

fn apply(ops: &[Op], all: &mut HashMap<Id, Thing>) {
    for op in ops {
        match op {
            Op::Make(t) => {
                all.insert(t.id.clone(), t.clone());
            }
            Op::Set { thing, key, value } => {
                if let Some(t) = all.get_mut(thing) {
                    t.set(*key, value.clone());
                }
            }
            Op::Delete { was } => was.iter().for_each(|t| {
                all.remove(&t.id);
            }),
            Op::Restore { was } => all.extend(was.iter().map(|t| (t.id.clone(), t.clone()))),
        }
    }
}

impl Model {
    /// Everything in the space, this window's own changes included.
    pub fn things(&self) -> &[Thing] {
        &self.things
    }

    fn lay_over(&mut self) {
        let mut all = self.base.clone();
        self.waiting
            .iter()
            .for_each(|(_, ops)| apply(ops, &mut all));
        self.things = all.into_values().collect();
        let made = |t: &Thing| self.made.get(&t.id).copied().unwrap_or(usize::MAX);
        self.things
            .sort_by(|a, b| (a.time, made(a), &a.id).cmp(&(b.time, made(b), &b.id)));
    }

    fn comes(&mut self, id: &Id) {
        let next = self.made.len();
        self.made.entry(id.clone()).or_insert(next);
    }

    /// What the service says changed: things as they are now, and those gone.
    pub fn told(&mut self, whole: bool, now: Vec<Thing>, gone: Vec<Id>, done: Option<u64>) {
        if whole {
            self.base.clear();
            self.made.clear();
        }
        now.iter().for_each(|t| self.comes(&t.id));
        self.base.extend(now.into_iter().map(|t| (t.id.clone(), t)));
        gone.iter().for_each(|id| {
            self.base.remove(id);
        });
        self.waiting.retain(|(n, _)| Some(*n) != done);
        self.lay_over();
    }

    /// Makes a change, which shows from now on; its number and itself are for the service.
    pub fn make(&mut self, ops: Vec<Op>) -> Writes {
        let mut all: HashMap<Id, Thing> = self
            .things
            .iter()
            .map(|t| (t.id.clone(), t.clone()))
            .collect();
        let mut back = Vec::new();
        for op in &ops {
            back.push(match op {
                Op::Make(t) => Op::Delete {
                    was: vec![t.clone()],
                },
                Op::Set { thing, key, .. } => Op::Set {
                    thing: thing.clone(),
                    key: *key,
                    value: all.get(thing).and_then(|t| t.get(*key).cloned()),
                },
                Op::Delete { was } => Op::Restore { was: was.clone() },
                Op::Restore { was } => Op::Delete { was: was.clone() },
            });
            apply(std::slice::from_ref(op), &mut all);
        }
        back.reverse();
        let made = self.waits(ops);
        self.undo.push((made.0, back));
        made
    }

    /// Makes a change that is not one of those undone.
    pub fn waits(&mut self, ops: Vec<Op>) -> Writes {
        self.next += 1;
        for op in &ops {
            if let Op::Make(t) = op {
                self.comes(&t.id);
            }
        }
        self.waiting.push((self.next, ops.clone()));
        self.lay_over();
        (self.next, ops)
    }

    /// Takes back the last change of this window's.
    pub fn undo(&mut self) -> Option<Writes> {
        let (_, ops) = self.undo.pop()?;
        Some(self.waits(ops))
    }

    /// The number of the last change made, and of the last that can be undone.
    pub fn last(&self) -> (u64, Option<u64>) {
        (self.next, self.undo.last().map(|u| u.0))
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    /// The service would not have it: it shows no longer, and cannot be undone.
    pub fn refused(&mut self, n: u64) {
        self.waiting.retain(|(w, _)| *w != n);
        self.undo.retain(|(w, _)| *w != n);
        self.lay_over();
    }

    /// A thing and all that is in it, itself first.
    pub fn with_all_in_it(&self, id: &str) -> Vec<Thing> {
        let all = &self.things;
        let mut out: Vec<Thing> = all.iter().filter(|t| t.id == id).cloned().collect();
        let mut at = 0;
        while at < out.len() {
            let within = out[at].id.clone();
            // each once, even if a space had things standing in each other
            let more: Vec<Thing> = all
                .iter()
                .filter(|t| t.within == within && !out.iter().any(|o| o.id == t.id))
                .cloned()
                .collect();
            out.extend(more);
            at += 1;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thing(id: &str, what: &str) -> Thing {
        Thing {
            id: id.into(),
            kind: 1,
            within: String::new(),
            by: String::new(),
            time: 1,
            fields: vec![(1, Value::Text(what.into()))],
        }
    }

    #[test]
    fn a_change_shows_at_once_and_stays_when_the_service_has_it() {
        let mut m = Model::default();
        m.told(true, vec![thing("a", "Milk")], vec![], None);
        let (n, _) = m.make(vec![Op::Set {
            thing: "a".into(),
            key: 4,
            value: Some(Value::Yes(true)),
        }]);
        assert!(m.things()[0].has(4));
        // word of something else comes first, and takes nothing back
        m.told(
            false,
            vec![thing("a", "Milk"), thing("b", "Bread")],
            vec![],
            None,
        );
        assert!(m.things()[0].has(4));
        let mut now = thing("a", "Milk");
        now.set(4, Some(Value::Yes(true)));
        m.told(false, vec![now], vec![], Some(n));
        assert!(m.things()[0].has(4) && m.waiting.is_empty());
        m.undo().unwrap();
        assert!(!m.things()[0].has(4));
        assert!(m.undo().is_none());
    }

    #[test]
    fn a_refused_change_is_gone() {
        let mut m = Model::default();
        m.told(true, vec![thing("a", "Milk")], vec![], None);
        let (n, _) = m.make(vec![Op::Delete {
            was: m.with_all_in_it("a"),
        }]);
        assert!(m.things().is_empty());
        m.refused(n);
        assert_eq!(m.things().len(), 1);
        assert!(!m.can_undo());
    }

    #[test]
    fn a_deleted_thing_comes_back_with_what_was_in_it() {
        let mut m = Model::default();
        let mut inner = thing("b", "Flour");
        inner.within = "a".into();
        m.told(true, vec![thing("a", "Bread"), inner], vec![], None);
        m.make(vec![Op::Delete {
            was: m.with_all_in_it("a"),
        }]);
        assert!(m.things().is_empty());
        m.undo().unwrap();
        assert_eq!(m.things().len(), 2);
    }
}
