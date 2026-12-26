//! The nine looks, and that what `LOOK.md` says of each word is so.

mod common;
use common::*;
use look::*;

const SHOP: &str = r#"{"each": "item", "show": {"text": "what"}"#;

fn shop(rest: &str) -> String {
    format!(r#"{{"home": {SHOP}{rest}}}}}"#)
}

fn shown(rest: &str, view: &View) -> Vec<String> {
    let (doc, space) = space("shopping");
    words(&draw(&shop(rest), &doc, &space, view).root)
}

#[test]
fn every_look_here_is_read_and_drawn_both_ways() {
    for app in ["shopping", "chores", "recipes", "patterns"] {
        let (doc, space) = space(app);
        for n in 1..=3 {
            let text = read(&format!("looks/{app}-{n}.json"));
            let look = Look::read(&text, &doc).unwrap_or_else(|e| panic!("{app}-{n}: {e}"));
            for mut view in [View::default(), wide()] {
                let home = look.draw(&doc, &space, &view);
                assert!(home.root.all().len() > 12, "{app}-{n}");
                assert_eq!(home.cut, 0);
                if app == "recipes" {
                    view.opened = Some("t0".into());
                    let all = words(&look.draw(&doc, &space, &view).root).join("\n");
                    assert!(
                        all.contains("Lumps are good")
                            && all.contains("2 cups")
                            && !all.contains("Rye bread"),
                        "{all}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_space_without_a_look_gets_one() {
    for app in ["shopping", "chores", "recipes"] {
        let (doc, space) = space(app);
        let s = draw(&guess(&doc), &doc, &space, &wide());
        assert!(words(&s.root).len() > 8, "{app}");
    }
    // one nobody here has seen: what a thing is stands with what it is called
    let (books, _) = Document::written(BOOKS).unwrap();
    let mut b = Thing {
        id: "b".into(),
        kind: 1,
        within: "".into(),
        by: "ana".into(),
        time: 1,
        fields: vec![],
    };
    b.set(1, Some(Value::Text("Emma".into())));
    b.set(3, Some(Value::Number(474)));
    let mut s = Space {
        things: vec![b],
        change: true,
        ..Space::default()
    };
    s.name = "Our shelf".into();
    let look = guess(&books);
    let all = words(&draw(&look, &books, &s, &wide()).root).join("\n");
    assert!(
        all.contains("Our shelf") && all.contains("Emma") && all.contains("Pages 474"),
        "{all}"
    );
    let view = View {
        opened: Some("b".into()),
        ..wide()
    };
    let one = words(&draw(&look, &books, &s, &view).root).join("\n");
    assert!(
        one.contains("Pages\n474") && !one.contains("Lent to"),
        "{one}"
    );

    let bare = Document {
        name: "Odd".into(),
        kinds: vec![],
    };
    draw(&guess(&bare), &bare, &Space::default(), &wide());
}

#[test]
fn order_is_as_added_or_by_a_field_or_the_persons_own() {
    let v = View::default();
    assert_eq!(shown("", &v)[..3], ["Bananas", "Carrots", "Spinach"]);
    assert_eq!(
        shown(r#", "sort": "what""#, &v)[..3],
        ["Bananas", "Birthday candles", "Butter"]
    );
    let (doc, mut space) = space("shopping");
    let list: Vec<&Thing> = space.things.iter().collect();
    // Eggs, before Carrots: one thing is written
    let put = order::put(&list, "t4", Some("t1"), 6);
    assert_eq!(put.len(), 1);
    space.things[4].set(6, Some(Value::Text(put[0].1.clone())));
    let all = words(
        &draw(
            &shop(r#", "done": "got", "then": "stay""#),
            &doc,
            &space,
            &v,
        )
        .root,
    );
    assert_eq!(all[..4], ["Bananas", "Eggs", "Carrots", "Spinach"]);
}

#[test]
fn things_made_at_once_can_still_be_put_in_order() {
    let (_, mut space) = space("shopping");
    space.things.iter_mut().for_each(|t| t.time = 5);
    for (moved, next) in [
        ("t9", Some("t0")),
        ("t0", None),
        ("t3", Some("t7")),
        ("t5", Some("t5")),
    ] {
        let mut now: Vec<Thing> = space.things.clone();
        let mut want: Vec<String> = now
            .iter()
            .map(|t| t.id.clone())
            .filter(|t| t != moved)
            .collect();
        let at = next
            .and_then(|n| want.iter().position(|t| t == n))
            .unwrap_or(want.len());
        want.insert(at, moved.into());
        for (id, place) in order::put(&space.things.iter().collect::<Vec<_>>(), moved, next, 6) {
            now.iter_mut()
                .find(|t| t.id == id)
                .unwrap()
                .set(6, Some(Value::Text(place)));
        }
        let doc = document("shopping");
        let mut list: Vec<&Thing> = now.iter().collect();
        order::sort(doc.kind(1).unwrap(), &mut list);
        assert_eq!(
            list.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            want,
            "{moved} before {next:?}"
        );
    }
}

#[test]
fn which_ones() {
    let v = View::default();
    assert_eq!(
        shown(r#", "only": {"aisle": "Dairy"}"#, &v),
        ["Buttermilk", "Eggs", "Butter"]
    );
    assert_eq!(shown(r#", "only": {"got": true}"#, &v), ["Spinach", "Eggs"]);
    assert_eq!(shown(r#", "not": {"got": false}"#, &v), ["Spinach", "Eggs"]);
    assert_eq!(
        shown(r#", "skip": 1, "take": 2"#, &v),
        ["Carrots", "Spinach"]
    );
}

#[test]
fn what_becomes_of_finished_ones() {
    let mut v = View::default();
    assert_eq!(
        shown(r#", "done": "got", "then": "stay""#, &v)[2],
        "Spinach"
    );
    assert_eq!(shown(r#", "done": "got""#, &v)[8..], ["Spinach", "Eggs"]);
    let away = r#", "group": "aisle", "head": {"group": true}, "done": "got", "then": "away""#;
    let all = shown(away, &v);
    assert_eq!(all[all.len() - 1], "2 done");
    assert!(!all.contains(&"Eggs".into()));
    let fold = away.replace("away", "fold");
    let all = shown(&fold, &v);
    assert_eq!(
        all[..4],
        ["Fruit and vegetables", "Bananas", "Carrots", "1 done"]
    );
    v.unfolded.insert("item".into());
    let all = shown(away, &v);
    assert_eq!(
        all[all.len() - 4..],
        ["Light bulbs", "2 done", "Spinach", "Eggs"]
    );
    v.unfolded.insert("item/Dairy".into());
    assert!(shown(&fold, &v).join(",").contains("1 done,Eggs"));
}

#[test]
fn finished_ones_are_cleared_only_where_they_stay_in_view() {
    let (doc, shopping) = space("shopping");
    for (then, some) in [
        ("stay", true),
        ("last", true),
        ("fold", false),
        ("away", false),
    ] {
        let look = shop(&format!(r#", "done": "got", "then": "{then}""#));
        assert_eq!(
            draw(&look, &doc, &shopping, &View::default())
                .finished
                .len(),
            if some { 2 } else { 0 },
            "{then}"
        );
    }
    for n in 1..=3 {
        assert!(
            draw(
                &read(&format!("looks/shopping-{n}.json")),
                &doc,
                &shopping,
                &View::default()
            )
            .finished
            .is_empty(),
            "shopping-{n}"
        );
        let (doc, chores) = space("chores");
        assert_eq!(
            draw(
                &read(&format!("looks/chores-{n}.json")),
                &doc,
                &chores,
                &View::default()
            )
            .finished
            .len(),
            3,
            "chores-{n}"
        );
    }
}

#[test]
fn a_group_all_done_goes_when_its_things_are_put_away() {
    let (doc, mut space) = space("shopping");
    space
        .things
        .iter_mut()
        .filter(|t| t.text(3) == "Dairy")
        .for_each(|t| t.set(4, Some(Value::Yes(true))));
    let all = words(
        &draw(
            &read("looks/shopping-2.json"),
            &doc,
            &space,
            &View::default(),
        )
        .root,
    );
    assert!(!all.contains(&"Dairy".into()), "{all:?}");
    assert!(all.contains(&"6 left".into()) && all.contains(&"4 done".into()));
}

#[test]
fn what_is_said_of_all_of_it_stands_over_the_first_screen() {
    let (doc, space) = space("recipes");
    let says = "“Family recipes” ended. You can still read it.";
    let v = View {
        says: says.into(),
        ..View::default()
    };
    for n in 1..=3 {
        let look = read(&format!("looks/recipes-{n}.json"));
        assert_eq!(words(&draw(&look, &doc, &space, &v).root)[0], says);
        let opened = View {
            opened: Some(space.things[0].id.clone()),
            ..v.clone()
        };
        let all = words(&draw(&look, &doc, &space, &opened).root);
        assert!(!all.iter().any(|w| w == says));
    }
}

#[test]
fn one_group_alone_and_back() {
    let mut v = View::default();
    v.picked.insert("item".into(), "Baking".into());
    let all = shown(r#", "group": "aisle", "head": {"group": true}"#, &v);
    assert_eq!(all, ["Baking", "Rye flour", "Birthday candles", "Show all"]);
    // one that is no more hides nothing
    v.picked.insert("item".into(), "Gone".into());
    assert_eq!(
        shown(r#", "group": "aisle", "head": {"group": true}"#, &v).len(),
        14
    );
}

#[test]
fn things_in_no_group_come_last_and_have_no_head() {
    let (doc, mut space) = space("shopping");
    space.things[0].set(3, None);
    let all = words(
        &draw(
            &shop(r#", "group": "aisle", "head": {"row": [{"group": true}], "fill": "strong"}"#),
            &doc,
            &space,
            &View::default(),
        )
        .root,
    );
    assert_eq!(all[0], "Fruit and vegetables");
    assert_eq!(all[all.len() - 2..], ["Light bulbs", "Bananas"]);
}

#[test]
fn looking_for_a_word_finds_what_is_put_away_and_what_is_inside() {
    let v = View {
        find: "eGG".into(),
        ..View::default()
    };
    assert_eq!(
        shown(r#", "done": "got", "then": "away", "skip": 6"#, &v),
        ["Eggs"]
    );
    let (doc, space) = space("recipes");
    let v = View {
        find: "maple".into(),
        ..View::default()
    };
    let all = words(&draw(&read("looks/recipes-1.json"), &doc, &space, &v).root).join(",");
    assert!(
        all.contains("Buttermilk pancakes") && !all.contains("Lasagne"),
        "{all}"
    );
}

#[test]
fn counts_are_of_the_space_or_of_the_group() {
    let (doc, space) = space("chores");
    let all = words(&draw(&read("looks/chores-2.json"), &doc, &space, &View::default()).root);
    assert_eq!(all[..2], ["Lucy", "2 left"]);
    assert_eq!(
        all[all.len() - 6..]
            .iter()
            .filter(|w| *w == "1 left")
            .count(),
        1,
        "{all:?}"
    );
}

#[test]
fn a_tap_says_what_it_stands_for() {
    let (doc, space) = space("shopping");
    let s = draw(
        &read("looks/shopping-1.json"),
        &doc,
        &space,
        &View::default(),
    );
    let taps: Vec<&Tap> = s.root.all().iter().filter_map(|n| n.tap.as_ref()).collect();
    assert!(taps.contains(&&Tap::Tick {
        thing: "t0".into(),
        field: 4,
        on: true
    }));
    assert!(taps.contains(&&Tap::Change { thing: "t0".into() }));
    assert!(taps.contains(&&Tap::Pick {
        kind: "item".into(),
        group: Some("Dairy".into())
    }));
    assert!(taps.contains(&&Tap::Fold {
        fold: "item".into()
    }));
    assert_eq!(s.add.unwrap().kinds, [1]);
    // one who may only read has nothing to change
    let read_only = Space {
        change: false,
        ..space
    };
    let s = draw(
        &read("looks/shopping-1.json"),
        &doc,
        &read_only,
        &View::default(),
    );
    assert!(s
        .root
        .all()
        .iter()
        .all(|n| !matches!(n.tap, Some(Tap::Tick { .. } | Tap::Change { .. })) && !n.moves));
    assert!(s.add.is_none());
}

#[test]
fn a_thing_with_a_screen_of_its_own_opens_and_is_changed_there() {
    let (doc, space) = space("recipes");
    let look = Look::read(&read("looks/recipes-3.json"), &doc).unwrap();
    let mut view = View::default();
    let home = look.draw(&doc, &space, &view);
    let taps: Vec<Tap> = home
        .root
        .all()
        .iter()
        .filter_map(|n| n.tap.clone())
        .collect();
    assert_eq!(taps.len(), 8);
    assert!(taps.iter().all(|t| matches!(t, Tap::Open { .. })));
    view.opened = Some("t0".into());
    let page = look.draw(&doc, &space, &view);
    // what is said of it leads to its own sheet, and one in it to that one's
    let change = |id: &str| {
        page.root
            .all()
            .iter()
            .filter(|n| n.tap == Some(Tap::Change { thing: id.into() }))
            .count()
    };
    assert!(change("t0") > 1 && change("t1") == 1);
    let add = page.add.unwrap();
    assert_eq!((add.kinds, add.within), (vec![2, 3], "t0".into()));
    // one that was deleted meanwhile is the first screen again
    view.opened = Some("gone".into());
    assert_eq!(look.draw(&doc, &space, &view).add.unwrap().within, "");
}

#[test]
fn a_look_has_the_same_answer_for_the_same_space() {
    let (doc, space) = space("chores");
    let text = read("looks/chores-2.json");
    let a = draw(&text, &doc, &space, &wide());
    assert_eq!(a, draw(&text, &doc, &space, &wide()));
    // and it crosses to another language whole
    let there: Screen = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
    assert_eq!(a, there);
}

#[test]
fn larger_words_are_larger_and_make_a_screen_narrow_sooner() {
    let (doc, space) = space("shopping");
    let text = read("looks/shopping-1.json");
    let size = |v: &View| {
        let s = draw(&text, &doc, &space, v);
        let w = s.root.all().into_iter().find_map(|n| match &n.is {
            Is::Words(w) if w.text == "Bananas" => Some(w.font.size),
            _ => None,
        });
        w.unwrap()
    };
    assert_eq!(
        size(&View {
            text: 1.5,
            ..View::default()
        }),
        24.0
    );
    assert_eq!(
        size(&View {
            text: 1.5,
            width: 1000.0,
            ..View::default()
        }),
        24.0
    );
    assert_eq!(
        size(&View {
            width: 1000.0,
            ..View::default()
        }),
        16.5
    );
}

#[test]
fn a_date_is_said() {
    let doc: Document = serde_json::from_str(
        r#"{"name": "Loans", "kinds": [{"kind": 1, "name": "loan", "within": [0], "fields": [{"key": 1, "name": "since", "type": "time"}]}]}"#,
    )
    .unwrap();
    let mut space = Space::default();
    for (i, t) in [
        0,
        951_782_399_000,
        951_782_400_000,
        1_798_243_200_000,
        -1000,
    ]
    .into_iter()
    .enumerate()
    {
        space.things.push(Thing {
            id: i.to_string(),
            kind: 1,
            within: String::new(),
            by: String::new(),
            time: i as i64,
            fields: vec![(1, Value::Number(t))],
        });
    }
    let look = r#"{"home": {"each": "loan", "show": {"text": "since"}}}"#;
    // the first day there is counts like any other
    assert_eq!(
        words(&draw(look, &doc, &space, &View::default()).root),
        [
            "1 January 1970",
            "28 February 2000",
            "29 February 2000",
            "26 December 2026",
            "31 December 1969"
        ]
    );
    let west = View {
        zone: Zone::fixed(-360),
        ..View::default()
    };
    assert_eq!(
        words(&draw(look, &doc, &space, &west).root)[3],
        "25 December 2026"
    );
}

#[test]
fn a_box_may_wait_until_there_are_any_of_a_kind() {
    let (doc, mut space) = space("recipes");
    let look = r#"{"home": {"when": "recipe", "show": {"say": "some"}, "else": {"say": "none"}},
        "open": {"recipe": {"when": "step", "show": {"say": "What to do"}}}}"#;
    let opened = View {
        opened: Some("t0".into()),
        ..View::default()
    };
    assert_eq!(
        words(&draw(look, &doc, &space, &View::default()).root),
        ["some"]
    );
    assert_eq!(
        words(&draw(look, &doc, &space, &opened).root),
        ["What to do"]
    );
    space.things.retain(|t| t.within.is_empty());
    assert_eq!(
        words(&draw(look, &doc, &space, &opened).root),
        ["Add each ingredient and step with the + button."]
    );
    space.change = false;
    assert!(words(&draw(look, &doc, &space, &opened).root).is_empty());
    space.things.clear();
    assert_eq!(
        words(&draw(look, &doc, &space, &View::default()).root),
        ["none"]
    );
    // a step is in a recipe, and never in the space itself
    assert!(Look::read(r#"{"home": {"when": "step", "show": {"say": "x"}}}"#, &doc).is_err());
}

#[test]
fn groups_stay_where_they_are_when_things_are_moved_in_them() {
    let (doc, mut space) = space("shopping");
    let heads = |space: &Space| {
        let look = format!(r#"{{"home": {SHOP}, "group": "aisle", "head": {{"group": true}}}}}}"#);
        words(&draw(&look, &doc, space, &View::default()).root)
            .into_iter()
            .filter(|w| w == "Dairy" || w == "Baking" || w.starts_with("Fruit"))
            .collect::<Vec<_>>()
    };
    let was = heads(&space);
    assert_eq!(was.len(), 3);
    let last = space
        .things
        .iter_mut()
        .find(|t| t.text(1) == "Rye flour")
        .unwrap();
    last.set(6, Some(Value::Text("01".into())));
    assert_eq!(heads(&space), was);
}

#[test]
fn a_person_has_one_colour_whoever_else_there_is() {
    let (doc, mut space) = space("chores");
    let look = read("looks/chores-2.json");
    let card = |space: &Space, who: &str| {
        let s = draw(&look, &doc, space, &wide());
        let fill = s
            .root
            .all()
            .into_iter()
            .find(|n| n.key == format!("group {who}"))
            .unwrap()
            .fill;
        fill.unwrap()
    };
    let was = card(&space, "Lucy");
    space.members.insert(
        0,
        Member {
            id: "x".into(),
            name: "Aaron".into(),
            own: "Aaron".into(),
            left: false,
        },
    );
    space
        .members
        .iter_mut()
        .find(|m| m.id == "Sam")
        .unwrap()
        .left = true;
    assert_eq!(card(&space, "Lucy"), was);
    // called something else by the one who looks
    space
        .members
        .iter_mut()
        .find(|m| m.id == "Lucy")
        .unwrap()
        .name = "Lulu".into();
    assert_eq!(card(&space, "Lucy"), was);
}

/// Two people may have one name, and what is one's is not the other's.
#[test]
fn two_people_of_one_name_are_two_groups() {
    let (doc, mut space) = space("chores");
    let look = read("looks/chores-2.json");
    for m in &mut space.members {
        if m.id == "Sam" {
            (m.name, m.own) = ("Lucy".into(), "Lucy".into());
        }
    }
    let groups = |view: &View| {
        let s = draw(&look, &doc, &space, view);
        let key = |n: &&Node| n.key.starts_with("group ");
        let group = |n: &Node| (n.key[6..].to_owned(), words(n));
        let all = s.root.all().into_iter().filter(key).map(group);
        all.collect::<Vec<_>>()
    };
    let all = groups(&wide());
    let of = |who: &str| &all.iter().find(|g| g.0 == who).unwrap().1;
    let (lucy, sam) = (of("Lucy"), of("Sam"));
    assert!(lucy.contains(&"Lucy".into()) && sam.contains(&"Lucy".into()));
    assert_ne!(lucy, sam);
    // one of them picked is that one alone
    let mut view = wide();
    let heads = draw(&look, &doc, &space, &view);
    let pick = heads.root.all().into_iter().find_map(|n| match &n.tap {
        Some(Tap::Pick { kind, group }) if group.as_deref() == Some("Sam") => Some(kind.clone()),
        _ => None,
    });
    view.picked.insert(pick.unwrap(), "Sam".into());
    assert_eq!(groups(&view), [("Sam".to_owned(), sam.clone())]);
}

#[test]
fn a_list_with_nothing_in_it_says_how_it_begins_once() {
    for app in ["shopping", "chores", "recipes"] {
        let (doc, mut space) = space(app);
        let begins = |space: &Space, n: usize| {
            let look = read(&format!("looks/{app}-{n}.json"));
            words(&draw(&look, &doc, space, &wide()).root)
                .iter()
                .filter(|w| w.starts_with("Nothing here yet"))
                .count()
        };
        for n in 1..=3 {
            assert_eq!(begins(&space, n), 0, "{app}-{n}");
        }
        space.things.clear();
        for n in 1..=3 {
            assert_eq!(begins(&space, n), 1, "{app}-{n}");
        }
    }
}

const SOME: &str = r#""filter": ["course", {"text": "minutes", "unit": "minutes"}, "from"]"#;

fn dishes(view: &View) -> (Screen, Vec<String>) {
    let (doc, space) = space("recipes");
    let s = draw(
        &format!(r#"{{"home": {{"each": "recipe", "show": {{"text": "name"}}, {SOME}}}}}"#),
        &doc,
        &space,
        view,
    );
    let names = s
        .root
        .all()
        .iter()
        .filter(|n| n.thing.is_some())
        .map(|n| n.says.clone())
        .collect();
    (s, names)
}

#[test]
fn a_list_is_narrowed_by_the_fields_its_look_names() {
    let mut v = View::default();
    let (s, all) = dishes(&v);
    assert_eq!(
        (words(&s.root)[..3].to_vec(), all.len()),
        (vec!["Course".into(), "Minutes".into(), "From".into()], 8)
    );
    // one is opened, and its choices are what is there, in the order it came
    v.choosing = Some((1, 6));
    assert_eq!(
        words(&dishes(&v).0.root)[3..6],
        ["Breakfast", "Supper", "Baking"]
    );
    v.choosing = Some((1, 4));
    assert_eq!(
        words(&dishes(&v).0.root)[3..8],
        [
            "Up to 15 min",
            "Up to 30 min",
            "Up to 1 h",
            "Up to 2 h",
            "Up to 4 h"
        ]
    );
    // two together, of which the second offers only what the first leaves
    v.narrowed.push(Narrow {
        kind: 1,
        field: 6,
        to: Value::Text("Supper".into()),
    });
    assert_eq!(
        words(&dishes(&v).0.root)[..7],
        [
            "Supper",
            "×",
            "Minutes",
            "From",
            "Up to 15 min",
            "Up to 30 min",
            "Up to 2 h"
        ]
    );
    v.narrowed.push(Narrow {
        kind: 1,
        field: 4,
        to: Value::Number(30),
    });
    assert_eq!(dishes(&v).1.len(), 2);
    // looking for a word looks through all of them
    v.find = "maple".into();
    let (s, all) = dishes(&v);
    assert_eq!((all.len(), words(&s.root).len()), (1, 1));
    // what is no more there says so, and can be got rid of
    let v = View {
        narrowed: vec![Narrow {
            kind: 1,
            field: 6,
            to: Value::Text("Gone".into()),
        }],
        ..View::default()
    };
    let (s, all) = dishes(&v);
    assert!(all.is_empty() && words(&s.root).contains(&"There is none of these now.".into()));
    assert!(s.root.all().iter().any(|n| n.tap
        == Some(Tap::Narrow {
            kind: 1,
            field: 6,
            to: None
        })));
}

#[test]
fn one_field_shows_its_choices_and_a_few_things_are_not_narrowed() {
    let (doc, mut chores) = space("chores");
    let look = read("looks/chores-1.json");
    let taps = |space: &Space, v: &View| -> Vec<Tap> {
        draw(&look, &doc, space, v)
            .root
            .all()
            .iter()
            .filter_map(|n| n.tap.clone())
            .filter(|t| matches!(t, Tap::Narrow { .. }))
            .collect()
    };
    let to = |d: &str| Tap::Narrow {
        kind: 1,
        field: 3,
        to: Some(Value::Text(d.into())),
    };
    assert_eq!(
        taps(&chores, &View::default()),
        [to("Today"), to("Saturday")]
    );
    let v = View {
        narrowed: vec![Narrow {
            kind: 1,
            field: 3,
            to: Value::Text("Today".into()),
        }],
        ..View::default()
    };
    assert_eq!(
        taps(&chores, &v),
        [
            Tap::Narrow {
                kind: 1,
                field: 3,
                to: None
            },
            to("Saturday")
        ]
    );
    // only the finished ones in view are cleared: all three are today's
    assert_eq!(draw(&look, &doc, &chores, &v).finished.len(), 3);
    let v = View {
        narrowed: vec![Narrow {
            kind: 1,
            field: 3,
            to: Value::Text("Saturday".into()),
        }],
        ..View::default()
    };
    assert!(draw(&look, &doc, &chores, &v).finished.is_empty());
    // what does not repeat tells nothing apart, and five are seen at once
    let all = |rest: &str| {
        words(
            &draw(
                &shop(rest),
                &space("shopping").0,
                &space("shopping").1,
                &View::default(),
            )
            .root,
        )
    };
    assert_eq!(all(r#", "filter": ["for"]"#).len(), 10);
    assert_eq!(all(r#", "filter": ["got"]"#)[0], "Got");
    chores.things.truncate(5);
    assert!(taps(&chores, &View::default()).is_empty());
}

#[test]
fn a_line_leads_to_its_sheet_in_every_look_and_only_the_tick_ticks() {
    for app in ["shopping", "chores", "recipes"] {
        for n in 1..=3 {
            let (doc, space) = space(app);
            let look = Look::read(&read(&format!("looks/{app}-{n}.json")), &doc).unwrap();
            for opened in [None, Some("t0".to_owned())] {
                let s = look.draw(
                    &doc,
                    &space,
                    &View {
                        opened,
                        ..View::default()
                    },
                );
                let lines: Vec<&Node> = s
                    .root
                    .all()
                    .into_iter()
                    .filter(|n| n.thing.is_some())
                    .collect();
                assert!(!lines.is_empty());
                for l in lines {
                    let thing = l.thing.clone().unwrap();
                    assert!(
                        matches!(&l.tap, Some(Tap::Change { thing: t } | Tap::Open { thing: t }) if *t == thing),
                        "{app}-{n}: {:?}",
                        l.tap
                    );
                    let within: Vec<&Node> = l
                        .all()
                        .into_iter()
                        .skip(1)
                        .filter(|n| n.tap.is_some())
                        .collect();
                    assert!(
                        within.iter().all(|n| matches!(
                            (&n.is, &n.tap),
                            (Is::Tick { .. }, Some(Tap::Tick { .. }))
                        )),
                        "{app}-{n}"
                    );
                }
            }
        }
    }
}

/// An application that does not come with this.
const BOOKS: &str = r#"{"name": "Books", "sentence": "What we have read.", "words": "", "kinds": [
    {"kind": 1, "name": "book", "within": [0], "fields": [
        {"key": 1, "name": "title", "type": "text"}, {"key": 2, "name": "author", "type": "text"},
        {"key": 3, "name": "pages", "type": "integer"}, {"key": 4, "name": "lent to", "type": "member"}]}]}"#;

#[test]
fn light_paper_is_dark_where_the_device_is_and_a_full_colour_stays() {
    let (doc, space) = space("shopping");
    let paper = |mood: &str, dark| {
        let look = shop("").replacen(
            '{',
            &format!(r##"{{"mood": {{"colour": "#1d6b40", "paper": "{mood}"}}, "##),
            1,
        );
        let s = draw(&look, &doc, &space, &View { dark, ..wide() });
        (s.theme.dark, s.paper)
    };
    for light in ["white", "cream", "mist", "tint"] {
        assert!(!paper(light, false).0 && paper(light, true).0, "{light}");
    }
    assert_eq!(paper("strong", false), paper("strong", true));
}
