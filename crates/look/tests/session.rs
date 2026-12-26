//! A space that is open: everything in its place, and what a person does to it.

mod common;
use common::*;
use look::*;

/// Fonts in which every letter is half as wide as it is high.
fn fonts(all: &[(&Words, Option<i32>)]) -> Vec<Size> {
    let size = |(w, wide): &(&Words, Option<i32>)| {
        let long = |s: &str| (s.chars().count() as f32 * w.font.size / 2.0).ceil() as i32;
        let (width, line) = (long(&w.text), w.font.line as i32);
        let lines = wide
            .map_or(1, |wide| (width + wide - 1) / wide.max(1))
            .max(1);
        let lines = if w.lines > 0 {
            lines.min(w.lines as i32)
        } else {
            lines
        };
        Size {
            width,
            word: w.text.split(' ').map(long).max().unwrap_or(0),
            height: lines * line,
            base: line * 3 / 4,
        }
    };
    all.iter().map(size).collect()
}

fn session(app: &str, look: u8) -> Session {
    let (doc, space) = space(app);
    let mut s = Session::new(doc, read(&format!("looks/{app}-{look}.json")), None);
    (s.name, s.members, s.change) = (space.name, space.members, true);
    s.told(true, space.things, Vec::new(), None);
    s
}

fn draw(s: &mut Session, width: i32) {
    assert_eq!(
        s.draw(
            Room {
                width,
                height: 800,
                bar: 46
            },
            &mut fonts
        ),
        None
    );
}

/// The names of the items on the screen, from the top.
fn names(s: &Session) -> Vec<String> {
    let root = &s.screen.as_ref().unwrap().root;
    let all = root.all().into_iter().filter_map(|n| n.thing.clone());
    all.map(|id| s.thing(&id).unwrap().text(1).to_owned())
        .collect()
}

fn id(s: &Session, name: &str) -> Id {
    s.things()
        .iter()
        .find(|t| t.text(1) == name)
        .unwrap()
        .id
        .clone()
}

#[test]
fn everything_stands_in_what_it_is_in_and_on_nothing_else() {
    fn check(n: &Node, what: &str) {
        let all = n.boxes();
        for k in all {
            let a = k.at;
            assert!(
                a.x >= 0 && a.y >= 0 && a.x + a.w <= n.at.w && a.y + a.h <= n.at.h,
                "{what}: {} {a:?} in {:?}",
                k.key,
                n.at
            );
            check(k, what);
        }
        for (a, b) in all
            .iter()
            .zip(all.iter().skip(1))
            .map(|(a, b)| (a.at, b.at))
        {
            assert!(
                a.x + a.w <= b.x || a.y + a.h <= b.y || a.h == 0 || b.h == 0,
                "{what}: {a:?} {b:?}"
            );
        }
    }
    for app in ["shopping", "chores", "recipes", "patterns"] {
        for look in 1..=3 {
            for (width, text) in [(390, 1.0), (420, 1.0), (1180, 1.0), (1180, 1.5)] {
                for opened in [None, Some("t0".to_owned())] {
                    let mut s = session(app, look);
                    (s.view.text, s.view.opened) = (text, opened);
                    draw(&mut s, width);
                    check(
                        &s.screen.as_ref().unwrap().root,
                        &format!("{app}-{look} {width} {text}"),
                    );
                }
            }
        }
    }
}

#[test]
fn only_what_is_near_need_be_made() {
    let mut s = session("shopping", 1);
    let many = (0..1000).map(|i| Thing {
        id: format!("n{i:04}"),
        kind: 1,
        within: String::new(),
        by: String::new(),
        time: i,
        fields: vec![(1, Value::Text(format!("Thing {i}")))],
    });
    s.told(true, many.collect(), Vec::new(), None);
    draw(&mut s, 400);
    let root = &s.screen.as_ref().unwrap().root;
    let things = |n: &Node| n.all().iter().filter(|n| n.thing.is_some()).count();
    assert_eq!(things(root), 1000);
    let near = root.near(9_000, 10_000, &["n0999".into()]);
    assert_eq!(near.at, root.at);
    assert!((10..60).contains(&things(&near)), "{}", things(&near));
    assert!(near
        .all()
        .iter()
        .any(|n| n.thing.as_deref() == Some("n0999")));
}

#[test]
fn one_that_is_moved_stands_there_before_and_after_it_is_let_go() {
    let mut s = session("shopping", 1);
    draw(&mut s, 400);
    let was = names(&s);
    let (first, second) = (id(&s, &was[0]), id(&s, &was[1]));
    let under = s
        .screen
        .as_ref()
        .unwrap()
        .root
        .all()
        .into_iter()
        .find(|n| n.thing.as_ref() == Some(&second))
        .unwrap()
        .at;
    s.lift(&first);
    assert!(!s.over(0, 0));
    assert!(s.over(under.x + under.w / 2, under.y + under.h / 2));
    draw(&mut s, 400);
    let held = names(&s);
    assert_eq!((&held[0], &held[1]), (&was[1], &was[0]));
    assert!(s.drop().writes.is_some());
    draw(&mut s, 400);
    assert_eq!(names(&s), held);
    // back by the keyboard, and no further than the end of its list
    assert!(s.step(&first, -1).writes.is_some());
    draw(&mut s, 400);
    assert_eq!(names(&s), was);
    assert!(s.step(&first, -1).writes.is_none());
    // taken up and put back is no change
    s.lift(&first);
    assert!(s.drop().writes.is_none());
}

#[test]
fn the_name_of_something_finished_is_that_one_again() {
    let mut s = session("shopping", 1);
    let item = s.doc.named("item").unwrap().clone();
    let got = item.field("got").unwrap().key;
    let done = s.things().iter().find(|t| t.has(got)).unwrap().clone();
    let (name, many) = (done.text(1).to_owned(), s.things().len());
    assert_eq!(s.again(&item, "", &name[..2])[0].title, name);
    assert!(s.again(&item, "", "").is_empty());
    let did = s.add(&item, "", &name.to_uppercase(), Vec::new(), 5);
    assert_eq!(did.said, Some(format!("{name} is back")));
    assert!(!s.thing(&done.id).unwrap().has(got) && s.things().len() == many);
    let did = s.add(&item, "", " Figs ", vec![(3, None)], 5);
    assert_eq!(did.said.as_deref(), Some("Added Figs"));
    assert_eq!(s.things().len(), many + 1);
    s.undo();
    s.undo();
    assert!(s.thing(&done.id).unwrap().has(got) && s.things().len() == many);
}

#[test]
fn what_stands_on_the_sheet_is_what_is_in_it() {
    let mut s = session("shopping", 1);
    let bananas = id(&s, "Bananas");
    // only what is another is written
    let same = s
        .thing(&bananas)
        .unwrap()
        .fields
        .iter()
        .map(|(k, v)| (*k, Some(v.clone())))
        .collect();
    assert!(s.save(&bananas, same).writes.is_none());
    let (_, ops) = s
        .save(
            &bananas,
            vec![
                (1, Some(Value::Text("Bananas".into()))),
                (2, None),
                (3, Some(Value::Text("Fruit".into()))),
            ],
        )
        .writes
        .unwrap();
    assert_eq!(ops.len(), 2);
    let now = s.thing(&bananas).unwrap();
    assert_eq!(
        (now.text(1), now.get(2), now.text(3)),
        ("Bananas", None, "Fruit")
    );
    s.undo();
    assert_eq!(s.thing(&bananas).unwrap().text(2), "6");
}

#[test]
fn a_look_is_picked_for_this_device_and_nobody_else() {
    let mut s = session("shopping", 1);
    let looks = [1, 2, 3].map(|n| read(&format!("looks/shopping-{n}.json")));
    let [plain, shop, calm] = &looks;
    s.mine = true;
    draw(&mut s, 390);
    assert!(s.members.len() > 1 && !s.for_everyone());
    assert!(!s.wear(calm) && !s.can_undo());
    draw(&mut s, 390);
    assert_eq!(s.wears(), calm);
    // that everyone has it too is asked for by itself, by whose space it is
    assert!(s.for_everyone());
    s.mine = false;
    assert!(!s.for_everyone());
    // and it stays, whatever look the space is given; elsewhere that is what is seen
    let mut other = session("shopping", 1);
    for s in [&mut s, &mut other] {
        s.brings(Some(shop.clone()));
        draw(s, 390);
    }
    assert_eq!((s.wears(), other.wears()), (&calm[..], &shop[..]));
    // one who may only see it picks too
    other.change = false;
    assert!(!other.wear(plain));
    draw(&mut other, 390);
    assert_eq!(other.wears(), plain);
}

#[test]
fn a_look_picked_while_alone_is_there_for_those_who_come() {
    let mut s = session("shopping", 1);
    let all = std::mem::take(&mut s.members);
    let calm = read("looks/shopping-3.json");
    s.mine = true;
    // who is in it is not known yet
    assert!(!s.wear(&calm));
    s.members = all.clone();
    s.members.iter_mut().skip(1).for_each(|m| m.left = true);
    assert!(s.wear(&calm));
    // what it has already is not given again
    s.brings(Some(calm.clone()));
    assert!(!s.wear(&calm) && s.wear(&read("looks/shopping-2.json")));
    // nor is one by somebody whose look would not count
    s.mine = false;
    assert!(!s.wear(&read("looks/shopping-1.json")));
    s.mine = true;
    s.members = all;
    assert!(!s.wear(&read("looks/shopping-1.json")));
}

#[test]
fn a_list_is_narrowed_and_what_is_added_is_seen() {
    let mut s = session("chores", 1);
    draw(&mut s, 390);
    let all = names(&s).len();
    let to = |s: &Session, says: &str| {
        s.screen
            .as_ref()
            .unwrap()
            .root
            .all()
            .iter()
            .find(|n| n.says == says && n.tap.is_some())
            .and_then(|n| n.tap.clone())
            .unwrap()
    };
    let saturday = to(&s, "Saturday");
    s.tap(&saturday);
    draw(&mut s, 390);
    assert_eq!(names(&s).len(), 4);
    // the same again shows them all
    let again = to(&s, "Saturday");
    s.tap(&again);
    draw(&mut s, 390);
    assert_eq!(names(&s).len(), all);
    s.tap(&saturday);
    let k = s.doc.kinds[0].clone();
    s.add(&k, "", "Feed the cat", vec![], 2_000_000_000_000);
    draw(&mut s, 390);
    assert_eq!(names(&s).len(), all + 1);
}

#[test]
fn a_copy_says_what_it_holds_and_what_one_thing_is_called() {
    let mut s = session("recipes", 1);
    assert!(!s.alone());
    let many = s
        .things()
        .iter()
        .filter(|t| t.within.is_empty() && t.kind == 1)
        .count();
    assert_eq!(s.holds(""), Some(format!("{many} recipes")));
    // what stands in another thing is not sent without it
    let (step, roast) = s
        .things()
        .iter()
        .find(|t| t.kind == 3)
        .map(|t| (t.id.clone(), t.within.clone()))
        .unwrap();
    let says = s.holds(&roast).unwrap();
    assert!(
        says.contains(" ingredients, ") && says.ends_with(" steps"),
        "{says}"
    );
    assert_eq!(
        s.called(&roast).as_deref(),
        Some(s.thing(&roast).unwrap().text(1))
    );
    assert_eq!((s.called(&step), s.holds(&step)), (None, None));
    // one line, and not a long one
    let mut long = s.thing(&roast).unwrap().clone();
    long.set(
        1,
        Some(Value::Text(format!("A\nroast {}", "é".repeat(200)))),
    );
    s.told(false, vec![long], vec![], None);
    let called = s.called(&roast).unwrap();
    assert!(
        called.starts_with("A roast é") && called.ends_with('…') && called.chars().count() == 120,
        "{called}"
    );
    s.told(true, vec![], vec![], None);
    assert_eq!(s.holds(""), None);
}

// ---- Sorted for oneself ----

/// As a client has one: the service said that it keeps how the lists stand.
fn kept(app: &str, look: u8) -> Session {
    let mut s = session(app, look);
    s.sorts(By::List, Own::default(), 0);
    draw(&mut s, 400);
    s
}

/// The groups on the screen that can be moved, from the top.
fn groups(s: &Session) -> Vec<Id> {
    let root = &s.screen.as_ref().unwrap().root;
    root.all().iter().filter_map(|n| n.group.clone()).collect()
}

#[test]
fn a_list_stands_by_name_and_nothing_can_be_moved_in_it() {
    let mut s = kept("shopping", 1);
    assert_eq!(
        s.ways(),
        [(By::List, true), (By::Name, false), (By::Own, false)]
    );
    let was = names(&s);
    let did = s.stand(By::Name);
    let sort = did.sort.unwrap();
    assert_eq!((sort.number, sort.by, sort.own), (1, Some(By::Name), None));
    assert!(did.writes.is_none() && did.said.is_none());
    draw(&mut s, 400);
    // ticked ones too, and no headings
    let mut all: Vec<String> = s.things().iter().map(|t| t.text(1).to_owned()).collect();
    all.sort_by_key(|n| n.to_lowercase());
    assert_eq!(names(&s), all);
    assert!(groups(&s).is_empty());
    let root = &s.screen.as_ref().unwrap().root;
    assert!(!root.all().iter().any(|n| n.moves));
    assert!(s.step(&id(&s, "Bananas"), 1).writes.is_none());
    // what the service said before it had that is passed over
    s.sorts(By::List, Own::default(), 0);
    assert_eq!(s.view.by, By::Name);
    s.sorts(By::Name, Own::default(), 1);
    s.stand(By::List);
    draw(&mut s, 400);
    assert_eq!(names(&s), was);
}

#[test]
fn a_heading_is_spoken_of_only_where_one_can_be_moved() {
    for (app, n, heading) in [
        ("shopping", 1, true),
        ("shopping", 3, true),
        ("chores", 2, true),
        ("recipes", 1, false),
    ] {
        // from any way they stood before, as by name there are none on the screen
        for was in [By::List, By::Name] {
            let mut s = kept(app, n);
            s.stand(was);
            draw(&mut s, 400);
            let said = s.stand(By::Own).said.unwrap();
            assert_eq!(said.contains("heading"), heading, "{app}-{n}");
        }
    }
}

#[test]
fn an_order_of_ones_own_is_written_nowhere_in_the_space() {
    // one who may only read has it as well
    let mut s = kept("shopping", 1);
    s.change = false;
    let was = names(&s);
    let before = s.written().to_vec();
    let did = s.stand(By::Own);
    let said = did.said.unwrap();
    assert!(said.starts_with("Only you see this order") && said.contains("a heading"));
    assert!(!s.arranged());
    draw(&mut s, 400);
    assert_eq!(names(&s), was, "it begins as the list order");
    let first = id(&s, &was[0]);
    let did = s.step(&first, 1);
    let own = did.sort.and_then(|s| s.own).expect("an order of their own");
    assert!(did.writes.is_none());
    draw(&mut s, 400);
    let now = names(&s);
    assert_eq!((&now[0], &now[1], &now[2..]), (&was[1], &was[0], &was[2..]));
    assert_eq!(s.written(), before);
    // everyone's stands as it did, and theirs is there when they go back to it
    s.stand(By::List);
    draw(&mut s, 400);
    assert_eq!(names(&s), was);
    assert!(!s.arranged());
    assert!(s.stand(By::Own).said.is_none(), "said once");
    draw(&mut s, 400);
    assert_eq!(names(&s), now);
    assert!(s.arranged() && s.can_undo());
    // begun again, and that undone
    assert!(s.as_listed().undo);
    draw(&mut s, 400);
    assert_eq!(names(&s), was);
    assert_eq!(s.undo().sort.and_then(|s| s.own), Some(own));
    draw(&mut s, 400);
    assert_eq!(names(&s), now);
    s.undo();
    draw(&mut s, 400);
    assert_eq!(names(&s), was);
    assert!(!s.can_undo());
}

#[test]
fn a_group_is_moved_with_all_that_is_in_it() {
    let mut s = kept("shopping", 1);
    assert!(groups(&s).is_empty(), "not in the order everyone has");
    s.stand(By::Own);
    draw(&mut s, 400);
    let (was, all) = (groups(&s), names(&s));
    assert!(was.len() > 2, "{was:?}");
    let last = was.last().unwrap().clone();
    let did = s.step(&last, 1 - was.len() as i32);
    assert!(did.writes.is_none() && did.sort.unwrap().own.is_some());
    draw(&mut s, 400);
    let now = groups(&s);
    assert_eq!(now[0], last);
    assert_eq!(now[1..], was[..was.len() - 1]);
    // the things in each stand as they did
    let of = |s: &Session, all: &[String], g: &str| -> Vec<String> {
        let is = |n: &&String| s.thing(&id(s, n)).unwrap().text(3) == g;
        all.iter().filter(is).cloned().collect()
    };
    for g in &was {
        let g = g.rsplit('/').next().unwrap();
        assert_eq!(of(&s, &names(&s), g), of(&s, &all, g));
    }
    // by hand: held a little lower than halfway over the next, it takes its place
    let boxes: Vec<Rect> = {
        s.lift(&last);
        now.iter().map(|g| at(&s, g)).collect()
    };
    let middle = |r: &Rect| r.y + r.h / 2;
    assert!(!s.over(0, middle(&boxes[0]) + 3));
    let onto = middle(&boxes[1]) + 2 - boxes[0].h / 2;
    assert!(s.over(0, onto));
    draw(&mut s, 400);
    assert_eq!(groups(&s)[..2], [now[1].clone(), last.clone()]);
    assert!(s.drop().sort.is_some());
    draw(&mut s, 400);
    assert_eq!(groups(&s)[..2], [now[1].clone(), last.clone()]);
}

/// Where a group stands among the others.
fn at(s: &Session, group: &str) -> Rect {
    let root = &s.screen.as_ref().unwrap().root;
    let all = root.all();
    all.iter()
        .find(|n| n.group.as_deref() == Some(group))
        .unwrap()
        .at
}

#[test]
fn what_is_new_lands_in_its_group() {
    let mut s = kept("shopping", 1);
    s.stand(By::Own);
    draw(&mut s, 400);
    let was = groups(&s);
    s.step(was.last().unwrap(), -1);
    let first = names(&s)[0].clone();
    s.step(&id(&s, &first), 1);
    let item = s.doc.named("item").unwrap().clone();
    let aisle = s.thing(&id(&s, &first)).unwrap().text(3).to_owned();
    let new = |s: &mut Session, name: &str, aisle: &str| {
        let fields = vec![(3, Some(Value::Text(aisle.into())))];
        s.add(&item, "", name, fields, i64::MAX / 2);
    };
    new(&mut s, "Figs", &aisle);
    new(&mut s, "Ribbon", "Nowhere yet");
    draw(&mut s, 400);
    let of: Vec<String> = names(&s)
        .into_iter()
        .filter(|n| s.thing(&id(&s, n)).unwrap().text(3) == aisle)
        .collect();
    assert_eq!(of.last().unwrap(), "Figs");
    assert!(groups(&s).last().unwrap().ends_with("/Nowhere yet"));
    // undone in the order they were done
    s.undo();
    s.undo();
    draw(&mut s, 400);
    assert_ne!(names(&s)[0], first);
    s.undo();
    s.undo();
    draw(&mut s, 400);
    assert_eq!((groups(&s), &names(&s)[0]), (was, &first));
}

#[test]
fn sorting_is_offered_where_it_says_something() {
    // no service that keeps it
    let mut s = session("shopping", 1);
    draw(&mut s, 400);
    assert!(s.ways().is_empty());
    // a thing on its own screen
    let mut s = kept("recipes", 1);
    assert!(!s.ways().is_empty());
    s.view.opened = Some(s.things()[0].id.clone());
    draw(&mut s, 400);
    assert!(s.ways().is_empty());
    // nothing in it yet
    let mut s = kept("shopping", 1);
    s.told(true, Vec::new(), Vec::new(), None);
    draw(&mut s, 400);
    assert!(s.ways().is_empty());
}

#[test]
fn every_look_there_is_can_be_drawn_each_way() {
    for app in ["shopping", "chores", "recipes", "patterns"] {
        for look in 1..=3 {
            let mut s = kept(app, look);
            let was = names(&s);
            for (by, _) in s.ways() {
                s.stand(by);
                draw(&mut s, 400);
                let (mut now, mut all) = (names(&s), was.clone());
                if by == By::Own {
                    assert_eq!(now, all, "{app}-{look}");
                    let moves = groups(&s);
                    for g in moves {
                        s.step(&g, 1);
                        draw(&mut s, 400);
                    }
                    now = names(&s);
                }
                if by != By::Name {
                    now.sort();
                    all.sort();
                    assert_eq!(now, all, "{app}-{look} {by:?}");
                }
            }
            println!("{app}-{look}: {:?}", s.ways());
        }
    }
}
