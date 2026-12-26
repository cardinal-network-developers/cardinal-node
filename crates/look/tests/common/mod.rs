//! The spaces and looks of this repository, for the tests.
#![allow(dead_code)]

use look::*;
use serde_json::Value as J;
use std::path::PathBuf;

pub fn at(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

pub fn read(path: &str) -> String {
    std::fs::read_to_string(at(path)).unwrap()
}

pub fn document(app: &str) -> Document {
    serde_json::from_str(&read(&format!("apps/{app}.json"))).unwrap()
}

/// `data/<app>.json` as a space, its things made a second apart.
pub fn space(app: &str) -> (Document, Space) {
    let doc = document(app);
    let data: J = serde_json::from_str(&read(&format!("data/{app}.json"))).unwrap();
    let members: Vec<Member> = data["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| Member {
            id: m.as_str().unwrap().into(),
            name: m.as_str().unwrap().into(),
            own: m.as_str().unwrap().into(),
            left: false,
        })
        .collect();
    let mut things = Vec::new();
    add(&doc, &data["nodes"], "", &mut things);
    (
        doc,
        Space {
            name: data["name"].as_str().unwrap().into(),
            members,
            things,
            change: true,
            ..Space::default()
        },
    )
}

fn add(doc: &Document, nodes: &J, within: &str, out: &mut Vec<Thing>) {
    for n in nodes.as_array().into_iter().flatten() {
        let k = doc.named(n["kind"].as_str().unwrap()).unwrap();
        let id = format!("t{}", out.len());
        let fields = k.fields.iter().filter_map(|f| {
            let v = &n[&f.name];
            Some((
                f.key,
                match f.ty {
                    Type::Text => Value::Text(v.as_str()?.into()),
                    Type::Integer | Type::Day | Type::Time => Value::Number(v.as_i64()?),
                    Type::Boolean => Value::Yes(v.as_i64()? == 1),
                    Type::Member => Value::Member(v.as_str()?.into()),
                    _ => Value::File(v.as_str()?.into()),
                },
            ))
        });
        out.push(Thing {
            id: id.clone(),
            kind: k.kind,
            within: within.into(),
            by: n["by"].as_str().unwrap_or("Ana").into(),
            time: 1_766_000_000_000 + out.len() as i64 * 1000,
            fields: fields.collect(),
        });
        add(doc, &n["in"], &id, out);
    }
}

pub fn wide() -> View {
    View {
        width: 1180.0,
        ..View::default()
    }
}

/// Every word on a screen, in the order it is read.
pub fn words(n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    fn go(n: &Node, out: &mut Vec<String>) {
        if let Is::Words(w) = &n.is {
            if !w.text.is_empty() {
                out.push(w.text.clone());
            }
        }
        n.boxes().iter().for_each(|b| go(b, out));
    }
    go(n, &mut out);
    out
}

pub fn draw(look: &str, doc: &Document, space: &Space, view: &View) -> Screen {
    Look::read(look, doc)
        .unwrap_or_else(|e| panic!("{e}\n{look}"))
        .draw(
            doc,
            &Space {
                things: shown(doc, &space.things),
                ..space.clone()
            },
            view,
        )
}

/// Words of a made-up font: every letter a little more than half as wide as
/// the words are large, and lines broken where they are full.
pub fn letters(all: &[(&Words, Option<i32>)]) -> Vec<Size> {
    let size = |(w, wide): &(&Words, Option<i32>)| {
        let of = |t: &str| (t.chars().count() as f32 * w.font.size * 0.55).ceil() as i32;
        let word = w.text.split_whitespace().map(of).max().unwrap_or(0);
        let lines = wide.map_or(1, |r| (of(&w.text).max(1) - 1) / r.max(1) + 1);
        Size {
            width: of(&w.text).min(wide.unwrap_or(i32::MAX)),
            word,
            height: w.font.line as i32 * lines,
            base: w.font.size as i32,
        }
    };
    all.iter().map(size).collect()
}

/// A space's first screen, or one thing's, with everything in its place in a
/// window so many units wide.
pub fn placed(look: &str, doc: &Document, space: &Space, view: &View, width: i32) -> Screen {
    let mut s = Session::new(doc.clone(), look.into(), None);
    (s.name, s.members) = (space.name.clone(), space.members.clone());
    (s.change, s.files) = (space.change, space.files.clone());
    s.view = view.clone();
    s.told(true, space.things.clone(), Vec::new(), None);
    let room = Room {
        width,
        height: 800,
        bar: 46,
    };
    assert_eq!(s.draw(room, &mut letters), None);
    s.screen.take().unwrap()
}
