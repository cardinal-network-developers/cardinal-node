//! Showing only some of a list. A look names the fields a list may be narrowed
//! by, and no more: which choices there are is told from what is in the list,
//! and which of them is taken is this person's, on this device, until they
//! close the space.

use crate::colour::{readable, WORDS};
use crate::draw::{keyed, Cx, Draw, Ground};
use crate::read::{Each, Of, Role, Say, Unit};
use crate::screen::*;
use crate::{Kind, Narrow, Thing, Type, Value, BY};
use std::collections::HashMap;

/// A list shorter than this is seen at once, and is not offered to be narrowed.
const FEW: usize = 6;
/// The most choices in one field.
const MOST: usize = 12;

impl Narrow {
    pub(crate) fn lets(&self, t: &Thing) -> bool {
        match (&self.to, t.get(self.field)) {
            (Value::Member(m), _) if self.field == BY => t.by == *m,
            (Value::Number(most), Some(Value::Number(n))) => n <= most,
            (Value::Yes(_), _) => t.has(self.field),
            (to, is) => is == Some(to),
        }
    }
}

fn key(of: Of) -> u64 {
    match of {
        Of::Field(f) => f,
        _ => BY,
    }
}

impl<'a> Draw<'a> {
    /// What this list is narrowed to in a field.
    pub(crate) fn narrow(&self, k: &Kind, of: Of) -> Option<&'a Narrow> {
        self.view
            .narrowed
            .iter()
            .find(|n| (n.kind, n.field) == (k.kind, key(of)))
    }

    pub(crate) fn lets(&self, k: &Kind, of: Of, t: &Thing) -> bool {
        self.narrow(k, of).is_none_or(|n| n.lets(t))
    }

    /// The choices there are in a field of these: what repeats, whose they are,
    /// or for a number, up to how much. None where they would tell nothing apart.
    fn choices(&self, k: &Kind, of: Of, minutes: bool, all: &[&'a Thing]) -> Vec<Value> {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut found: Vec<(Value, usize)> = Vec::new();
        let mut numbers = Vec::new();
        for t in all {
            match self.value(t, of) {
                Some(Value::Number(n)) => numbers.push(n),
                Some(v) => {
                    let i = *seen.entry(format!("{v:?}")).or_insert(found.len());
                    match found.get_mut(i) {
                        Some((_, many)) => *many += 1,
                        None => found.push((v, 1)),
                    }
                }
                None => {}
            }
        }
        if !numbers.is_empty() {
            let steps: Vec<i64> = match minutes {
                true => vec![15, 30, 60, 120, 240],
                false => (0..9)
                    .flat_map(|p| [1, 2, 5].map(|n| n * 10_i64.pow(p)))
                    .collect(),
            };
            let mut was = 0;
            let more = |s: &i64| {
                let many = numbers.iter().filter(|n| *n <= s).count();
                many < numbers.len() && std::mem::replace(&mut was, many) < many
            };
            return steps
                .into_iter()
                .filter(more)
                .take(5)
                .map(Value::Number)
                .collect();
        }
        if matches!(found.first(), Some((Value::Yes(_), many)) if *many < all.len()) {
            return vec![Value::Yes(true)];
        }
        // what may only be one of so many: those there are, in that order
        let (_, offered) = self.holds(k, of);
        if !offered.is_empty() && found.len() > 1 {
            found.sort_by_key(|(v, _)| {
                let is = |c: &String| matches!(v, Value::Text(t) if t == c);
                offered.iter().position(is).unwrap_or(offered.len())
            });
            return found.into_iter().map(|(v, _)| v).collect();
        }
        if found.len() < 2 || found.iter().all(|(_, many)| *many == 1) {
            return Vec::new();
        }
        // of very many, those with the most in them, still in the order they came
        let mut many: Vec<usize> = found.iter().map(|(_, n)| *n).collect();
        many.sort_by(|a, b| b.cmp(a));
        let least = many.get(MOST - 1).copied().unwrap_or(1);
        found
            .into_iter()
            .filter(|(_, n)| *n >= least)
            .take(MOST)
            .map(|(v, _)| v)
            .collect()
    }

    /// The row a list is narrowed by: where the look names one field, its
    /// choices; where it names more, a word for each, which opens its choices.
    pub(crate) fn narrows(
        &self,
        e: &Each,
        k: &Kind,
        all: &[&'a Thing],
        cx: &Cx<'a>,
    ) -> Option<Node> {
        let taken = e.filter.iter().any(|(of, _)| self.narrow(k, *of).is_some());
        if e.filter.is_empty() || (all.len() < FEW && !taken) {
            return None;
        }
        let (mut row, mut open) = (Vec::new(), Vec::new());
        for (of, minutes) in &e.filter {
            let field = key(*of);
            let name = k
                .fields
                .iter()
                .find(|f| f.key == field && field != BY)
                .map_or("added by", |f| f.name.as_str());
            let mut name: String = name.to_owned();
            if let Some(c) = name.get_mut(0..1) {
                c.make_ascii_uppercase();
            }
            let now = self.narrow(k, *of).map(|n| &n.to);
            // those the other fields leave, so that no choice comes to nothing
            let rest: Vec<&Thing> = all
                .iter()
                .copied()
                .filter(|t| e.filter.iter().all(|(o, _)| o == of || self.lets(k, *o, t)))
                .collect();
            let choices = self.choices(k, *of, *minutes, &rest);
            let pill = |to: &Value, on: bool| {
                let words = match to {
                    Value::Number(_) => format!(
                        "Up to {}",
                        self.said(to, minutes.then_some(Unit::Minutes), Type::Integer)
                    ),
                    Value::Yes(_) => name.clone(),
                    v => self.said(v, None, Type::Text),
                };
                let tap = Tap::Narrow {
                    kind: k.kind,
                    field,
                    to: (!on).then(|| to.clone()),
                };
                keyed(
                    self.choice(words, Some(to), on, None, tap, cx),
                    format!("{field} {to:?}"),
                )
            };
            let alone = e.filter.len() == 1;
            match (now, choices.as_slice()) {
                (Some(to), _) if !alone || !choices.contains(to) => row.push(pill(to, true)),
                (None, []) => {}
                (None, [yes @ Value::Yes(_)]) => row.push(pill(yes, false)),
                _ if alone => row.extend(choices.iter().map(|to| pill(to, now == Some(to)))),
                _ => {
                    let is = self.view.choosing == Some((k.kind, field));
                    row.push(keyed(
                        self.choice(
                            name.clone(),
                            None,
                            false,
                            Some(is),
                            Tap::Choose {
                                kind: k.kind,
                                field,
                            },
                            cx,
                        ),
                        field.to_string(),
                    ));
                    if is {
                        open.extend(choices.iter().map(|to| pill(to, false)));
                    }
                }
            }
        }
        let lines = |boxes| {
            Node::new(Is::Box(Boxes {
                wrap: true,
                ..Boxes::row(boxes, 8.0)
            }))
        };
        let mut parts = vec![keyed(lines(row), "fields")];
        if parts[0].boxes().is_empty() {
            return None;
        }
        if !open.is_empty() {
            parts.push(keyed(lines(open), "choices"));
        }
        Some(keyed(
            Node::new(Is::Box(Boxes {
                gap: 10.0,
                ..Boxes::column(parts)
            })),
            "narrow",
        ))
    }

    /// One of them: filled where it is taken, with a cross to be rid of it;
    /// with an arrow where it opens choices.
    fn choice(
        &self,
        words: String,
        to: Option<&Value>,
        on: bool,
        opens: Option<bool>,
        tap: Tap,
        cx: &Cx<'a>,
    ) -> Node {
        let mut inner = *cx;
        let accent = cx.on.accent;
        if on {
            inner.on = Ground::new(accent, readable(cx.on.bg, accent, WORDS), accent, accent);
        } else if opens.is_some() {
            inner.on = Ground::new(cx.on.tint, cx.on.ink, cx.on.accent, cx.on.tint);
        }
        let say = Say {
            role: Role::Small,
            ink: None,
            italic: false,
            strong: true,
        };
        let mut parts = Vec::new();
        if let Some(Value::Member(m)) = to {
            let size = 22.0 * self.view.text.clamp(0.5, 4.0);
            let face = self.face(self.who(m), &words, cx);
            parts.push(keyed(
                Node::new(Is::Faces {
                    faces: vec![face],
                    size,
                    step: size,
                    ring: inner.on.bg.opaque(),
                }),
                "face",
            ));
        }
        let mut w = self.words(words.clone(), say, &inner);
        if let Is::Words(w) = &mut w.is {
            w.lines = 1;
        }
        parts.push(keyed(w, "words"));
        if on {
            parts.push(keyed(self.words("×".into(), say, &inner), "cross"));
        }
        if let Some(open) = opens {
            let size = 12.0 * self.view.text.clamp(0.5, 4.0);
            parts.push(keyed(
                Node::new(Is::Arrow {
                    open,
                    size,
                    colour: inner.on.soft.opaque(),
                }),
                "arrow",
            ));
        }
        let mut n = Node::new(Is::Box(Boxes::row(parts, 6.0)));
        n.pad = [10.0, 14.0, 10.0, 14.0];
        n.corner = 99.0;
        match (on, opens) {
            (true, _) => n.fill = Some(accent.opaque()),
            (_, Some(_)) => n.fill = Some(cx.on.tint.opaque()),
            _ => {
                n.line = Some(Line {
                    side: Side::Around,
                    width: 1.0,
                    colour: cx.on.hair,
                })
            }
        }
        n.says = words;
        n.tap = Some(tap);
        n
    }
}
