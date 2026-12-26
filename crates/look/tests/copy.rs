//! A copy looks as the space it is of does, whatever ids its things are given.

mod common;
use common::*;
use look::*;
use std::collections::HashMap;

/// Everything on it by what is written there, and no ids.
fn shown(look: &str, doc: &Document, space: &Space, opened: Option<Id>) -> Vec<String> {
    words(&draw(look, doc, space, &View { opened, ..wide() }).root)
}

#[test]
fn a_copy_is_drawn_as_what_it_is_of() {
    for app in ["shopping", "chores", "recipes", "patterns"] {
        let (doc, mut space) = space(app);
        let text: Vec<String> = (1..=3)
            .map(|n| read(&format!("looks/{app}-{n}.json")))
            .collect();
        let looks: Vec<Look> = text.iter().map(|t| Look::read(t, &doc).unwrap()).collect();
        // moved by hand, and two made in one instant
        let order = doc.kinds[0].order().unwrap().key;
        space.things[2].set(order, Some(Value::Text("1".into())));
        space.things[1].time = space.things[0].time;
        let parts = copy::parts(&doc, &looks, &space.things);
        // as a service does it: what is written at once has one time, and ids come in no order
        let mut ids: HashMap<Id, Id> = HashMap::from([(Id::new(), Id::new())]);
        let mut things = Vec::new();
        for (time, part) in parts.into_iter().enumerate() {
            let mut now = Vec::new();
            for t in part {
                let id = format!("{:04x}", (things.len() + now.len()) * 40503 % 65536);
                now.push(Thing {
                    id: id.clone(),
                    within: ids[&t.within].clone(),
                    time: time as i64 + 1,
                    by: "Ana".into(),
                    ..t.clone()
                });
                ids.insert(t.id, id);
            }
            things.extend(now);
        }
        assert_eq!(things.len(), space.things.len());
        assert!(!things
            .iter()
            .any(|t| t.fields.iter().any(|(_, v)| matches!(v, Value::Member(_)))));
        for t in &mut space.things {
            t.by = "Ana".into();
            t.fields.retain(|(_, v)| !matches!(v, Value::Member(_)));
        }
        let copy = Space {
            things,
            ..space.clone()
        };
        for text in &text {
            assert_eq!(
                shown(text, &doc, &space, None),
                shown(text, &doc, &copy, None),
                "{app}"
            );
            if app == "recipes" {
                assert_eq!(
                    shown(text, &doc, &space, Some("t0".into())),
                    shown(text, &doc, &copy, Some(ids["t0"].clone()))
                );
            }
        }
    }
}

#[test]
fn another_one_of_a_thing_is_as_new_and_all_there() {
    let (doc, space) = space("patterns");
    let row = doc.named("row").unwrap();
    let key = |name: &str| row.field(name).unwrap().key;
    let throw = space
        .things
        .iter()
        .find(|t| t.text(1) == "Boathouse Throw")
        .unwrap();
    let again = copy::another(&doc, &space.things, &throw.id, &|_| true);
    let rows: Vec<&Thing> = again.iter().filter(|t| t.kind == row.kind).collect();
    assert_eq!((again[0].id.as_str(), rows.len()), (throw.id.as_str(), 44));
    assert_eq!(again.iter().filter(|t| t.kind == 6).count(), 24 * 11);
    assert!(!again
        .iter()
        .any(|t| t.fields.iter().any(|(_, v)| matches!(v, Value::Yes(_)))));
    assert!(rows.iter().all(|t| t.number(key("lap")).is_none()));
    // what she wrote for herself, and how often it is expected, stay
    assert!(again.iter().any(|t| t.kind == 6 && t.has(9)));
    assert!(rows.iter().any(|t| t.number(key("laps")) == Some(15)));
    // each comes after the one it is in, and nothing of another is there
    let at = |id: &str| again.iter().position(|t| t.id == id);
    assert!(again
        .iter()
        .enumerate()
        .skip(1)
        .all(|(i, t)| at(&t.within).is_some_and(|p| p < i)));
    assert!(copy::another(&doc, &space.things, "none", &|_| true).is_empty());
}

/// Things of one instant, as those of a copy, of an import or of another one
/// made here are: `n` items in the shop's groups, and ids that say nothing.
fn at_once(n: usize) -> (Document, Space) {
    let (doc, mut space) = space("shopping");
    let aisles = ["Tins", "Bread", "Dairy", "Baking", "Fruit"];
    space.things = (0..n)
        .map(|i| Thing {
            id: format!("{:04x}", (i + 1) * 40503 % 65536),
            kind: 1,
            within: Id::new(),
            by: "Ana".into(),
            time: 5,
            fields: vec![
                (1, Value::Text(format!("Item {i}"))),
                (3, Value::Text(aisles[i % 5].into())),
                // the last of them stands first
                (6, Value::Text(format!("{:03x}8", n - i))),
            ],
        })
        .collect();
    (doc, space)
}

/// The groups as they stand, and all things in them.
fn seen(doc: &Document, space: &Space) -> Vec<String> {
    let mut s = Session::new(doc.clone(), BY_AISLE.into(), None);
    s.view = wide();
    s.told(true, space.things.clone(), Vec::new(), None);
    let shown = Space {
        things: s.things().to_vec(),
        ..space.clone()
    };
    let all = words(&draw(BY_AISLE, doc, &shown, &wide()).root);
    all.into_iter().filter(|w| w != "none").collect()
}

const BY_AISLE: &str = r#"{"home": {"each": "item", "show": {"text": "what"}, "group": "aisle",
    "head": {"group": true}}}"#;

#[test]
fn groups_stand_as_they_were_made_though_all_is_of_one_instant() {
    let (doc, space) = at_once(20);
    let key = |name: &str| doc.kinds[0].field(name).unwrap().key;
    assert_eq!((key("what"), key("aisle"), key("order")), (1, 3, 6));
    let all = seen(&doc, &space);
    let heads: Vec<&String> = all.iter().filter(|w| !w.starts_with("Item")).collect();
    assert_eq!(heads, ["Tins", "Bread", "Dairy", "Baking", "Fruit"]);
    // and in each as its people have it
    assert_eq!(all[..5], ["Tins", "Item 15", "Item 10", "Item 5", "Item 0"]);

    // a copy of one's own is the same, and one of that
    let looks = [Look::read(BY_AISLE, &doc).unwrap()];
    let mut of = space.clone();
    for _ in 0..2 {
        let parts = copy::parts(&doc, &looks, &of.things);
        let mut n = 0;
        let mut things = Vec::new();
        for (time, part) in parts.into_iter().enumerate() {
            things.extend(part.into_iter().map(|t| {
                n += 1;
                Thing {
                    id: format!("{:04x}", n * 25173 % 65536),
                    time: time as i64 + 1,
                    ..t
                }
            }));
        }
        of.things = things;
        assert_eq!(seen(&doc, &of), all);
    }
}

#[test]
fn what_is_in_another_one_stands_as_it_did() {
    let (doc, mut space) = space("recipes");
    let kind = |name: &str| doc.named(name).unwrap().clone();
    let (step, title) = (kind("step"), kind("recipe").title().unwrap().key);
    let (order, words) = (step.order().unwrap().key, step.title().map(|f| f.key));
    let words = words.unwrap_or(1);
    space.things = vec![Thing {
        id: "r".into(),
        kind: kind("recipe").kind,
        within: Id::new(),
        by: "Ana".into(),
        time: 1,
        fields: vec![(title, Value::Text("Pie".into()))],
    }];
    space.things.extend((0..20).map(|i| Thing {
        id: format!("s{i}"),
        kind: step.kind,
        within: "r".into(),
        by: "Ana".into(),
        time: 100 + i,
        fields: vec![(words, Value::Text(format!("Step {i}")))],
    }));
    // one moved up, and one down
    space.things[18].set(order, Some(Value::Text("0000000000658".into())));
    space.things[3].set(order, Some(Value::Text("ff".into())));
    let stand = |things: &[Thing]| -> Vec<String> {
        let mut all: Vec<&Thing> = things.iter().filter(|t| t.kind == step.kind).collect();
        look::order::sort(&step, &mut all);
        all.iter().map(|t| t.text(words).to_owned()).collect()
    };
    let was = stand(&space.things);
    assert_eq!(was[2], "Step 17");
    let mut again = copy::another(&doc, &space.things, "r", &|_| true);
    // all of one instant, by ids of their own
    for (i, t) in again.iter_mut().enumerate().skip(1) {
        t.time = 9_000_000;
        t.id = format!("{:04x}", i * 40503 % 65536);
    }
    assert_eq!(stand(&again), was);
}
