//! A pattern that is worked through, row by row, for weeks: the next row on
//! top, one tap a row, and everything a wrong tap needs.

mod common;
use common::*;
use look::*;
use std::time::{Duration, Instant};

const DONE: u64 = 11;

fn fonts(all: &[(&Words, Option<i32>)]) -> Vec<Size> {
    let size = |(w, _): &(&Words, Option<i32>)| Size {
        width: w.text.chars().count() as i32 * 8,
        word: 20,
        height: w.font.line as i32,
        base: 12,
    };
    all.iter().map(size).collect()
}

fn open(look: u8, name: &str) -> Session {
    let (doc, space) = space("patterns");
    let mut s = Session::new(doc, read(&format!("looks/patterns-{look}.json")), None);
    (s.name, s.members, s.change) = (space.name, space.members, true);
    s.told(true, space.things, Vec::new(), None);
    s.view.opened = s
        .things()
        .iter()
        .find(|t| t.text(1) == name)
        .map(|t| t.id.clone());
    assert!(s.view.opened.is_some());
    s
}

fn screen(s: &mut Session) -> &Screen {
    let room = Room {
        width: 390,
        height: 800,
        bar: 46,
    };
    assert_eq!(s.draw(room, &mut fonts), None);
    s.screen.as_ref().unwrap()
}

fn said(s: &mut Session) -> Vec<String> {
    words(&screen(s).root)
}

/// Everything that can be tapped, from the top down.
fn taps(s: &mut Session) -> Vec<Tap> {
    let root = screen(s).root.clone();
    in_order(&root)
        .into_iter()
        .filter_map(|n| n.tap.clone())
        .collect()
}

/// What the first box that ticks does: the band across the top.
fn first(s: &mut Session) -> Tap {
    taps(s)
        .into_iter()
        .find(|t| matches!(t, Tap::Tick { .. }))
        .unwrap()
}

/// What the first box does that does this.
fn doing(s: &mut Session, what: Does) -> Tap {
    let is = |t: &Tap| matches!(t, Tap::Do { does, .. } if *does == what);
    taps(s).into_iter().find(is).unwrap()
}

/// The things of a kind in one, in order: a row's name, which time round it
/// is, and whether it is done.
fn rows(s: &Session) -> Vec<(String, Option<i64>, bool)> {
    let id = s.view.opened.clone().unwrap();
    let k = s.doc.kind(2).unwrap();
    let mut all: Vec<&Thing> = s
        .things()
        .iter()
        .filter(|t| t.within == id && t.kind == 2)
        .collect();
    order::sort(k, &mut all);
    all.iter()
        .map(|t| (t.text(2).to_owned(), t.number(13), t.has(DONE)))
        .collect()
}

/// The first row that is not done, and its time round.
fn at(s: &Session) -> (String, Option<i64>) {
    let (name, lap, _) = rows(s).into_iter().find(|r| !r.2).unwrap();
    (name, lap)
}

fn row(s: &Session, name: &str, looped: bool) -> Id {
    let id = s.view.opened.clone().unwrap();
    let is = |t: &&Thing| t.within == id && t.text(2) == name && t.number(9).is_some() == looped;
    s.things().iter().find(is).unwrap().id.clone()
}

fn in_order(n: &Node) -> Vec<&Node> {
    let mut out = vec![n];
    n.boxes().iter().for_each(|b| out.extend(in_order(b)));
    out
}

fn ticked(s: &Session) -> usize {
    s.ticked(s.view.opened.as_ref().unwrap())
}

#[test]
fn the_next_row_is_on_top_and_a_tap_anywhere_on_its_band_does_it() {
    for look in [1, 2] {
        let mut s = open(look, "Tram Stop Mittens");
        assert_eq!(ticked(&s), 25);
        let all = said(&mut s);
        let at = |w: &str| {
            all.iter()
                .position(|x| x == w)
                .unwrap_or_else(|| panic!("{w}: {all:?}"))
        };
        assert!(
            at("Rnd 9") < at("One back") && at("One back") < at("Rnd 10"),
            "{all:?}"
        );
        let tap = first(&mut s);
        assert!(
            matches!(
                &tap,
                Tap::Tick {
                    field: DONE,
                    on: true,
                    ..
                }
            ),
            "{tap:?}"
        );
        s.tap(&tap);
        assert_eq!(ticked(&s), 26);
        // a second tap does the next one, and never the same one back
        assert_ne!(first(&mut s), tap);
        assert!(!said(&mut s).contains(&"Rnd 9".into()));
        assert!(said(&mut s).contains(&"Rnd 10".into()));
        // a wrong tap is taken back by the button, and by undo
        let back = doing(&mut s, Does::Back);
        s.tap(&back);
        assert_eq!((ticked(&s), first(&mut s)), (25, tap.clone()));
        s.undo();
        assert_eq!(ticked(&s), 26);
        s.undo();
        assert_eq!((ticked(&s), first(&mut s)), (25, tap));
    }
}

#[test]
fn a_box_that_ticks_says_what_it_ticks_and_the_rest_of_the_row_opens_it() {
    let mut s = open(1, "Tram Stop Mittens");
    let Tap::Tick { thing, .. } = first(&mut s) else {
        panic!()
    };
    let root = screen(&mut s).root.clone();
    let all = in_order(&root);
    let band = all
        .iter()
        .find(|n| matches!(&n.tap, Some(Tap::Tick { thing: t, .. }) if *t == thing))
        .unwrap();
    assert!(
        band.says.starts_with("Knit.") && band.says.contains("Rnd 9"),
        "{}",
        band.says
    );
    assert!(all.iter().any(|n| n.tap
        == Some(Tap::Open {
            thing: thing.clone()
        })));
    // one who may only look has nothing to tap it with
    s.change = false;
    assert!(!in_order(&screen(&mut s).root)
        .iter()
        .any(|n| matches!(n.tap, Some(Tap::Tick { .. }))));
}

#[test]
fn a_body_goes_round_until_the_person_says_that_it_is_long_enough() {
    let mut s = open(1, "Harbour Scarf");
    // cast on, and two of the four rows, for the third time
    assert_eq!(at(&s), ("Row 3".into(), Some(3)));
    assert!(said(&mut s).contains(&"Time 3".into()));
    let was = rows(&s);
    for _ in 0..2 {
        let tap = first(&mut s);
        s.tap(&tap);
    }
    // the last of them ticked, it begins again
    assert_eq!(at(&s), ("Row 1".into(), Some(4)));
    assert_eq!(rows(&s).iter().filter(|r| r.2).count(), 1);
    // and that tap is undone whole
    s.undo();
    assert_eq!(at(&s), ("Row 4".into(), Some(3)));
    s.undo();
    assert_eq!(rows(&s), was);

    // enough: on to what comes after, and what was expected is what it was
    let enough = doing(&mut s, Does::Past);
    s.tap(&enough);
    assert_eq!(at(&s).0, "Next row");
    let id = row(&s, "Row 1", true);
    assert_eq!(s.laps(&id), Some((3, Some(3))));
    s.undo();
    assert_eq!(rows(&s), was);
}

#[test]
fn a_round_that_was_only_begun_is_no_time_more() {
    let mut s = open(1, "Harbour Scarf");
    for _ in 0..2 {
        let tap = first(&mut s);
        s.tap(&tap);
    }
    // she ticks the last row, and then measures
    assert_eq!(at(&s), ("Row 1".into(), Some(4)));
    let enough = doing(&mut s, Does::Past);
    s.tap(&enough);
    let id = row(&s, "Row 4", true);
    assert_eq!(s.laps(&id), Some((3, Some(3))));
}

#[test]
fn one_back_goes_back_over_where_a_round_began() {
    let mut s = open(1, "Harbour Scarf");
    let mut seen = vec![at(&s)];
    for _ in 0..7 {
        let tap = first(&mut s);
        s.tap(&tap);
        seen.push(at(&s));
    }
    assert_eq!(at(&s), ("Row 2".into(), Some(5)));
    for was in seen.into_iter().rev().skip(1) {
        let back = doing(&mut s, Does::Back);
        s.tap(&back);
        assert_eq!(at(&s), was);
    }
    // out of the round at its first time, to casting on
    let row1 = row(&s, "Row 1", true);
    s.here(&row1, DONE, Some(1));
    let back = doing(&mut s, Does::Back);
    s.tap(&back);
    assert_eq!((at(&s), ticked(&s)), ((String::new(), None), 0));
    // and before the first there is nothing
    let back = doing(&mut s, Does::Back);
    let did = s.tap(&back);
    assert!(did.writes.is_none());
}

#[test]
fn a_row_is_done_with_its_last_section_and_opens_with_it() {
    let mut s = open(1, "Boathouse Throw");
    assert_eq!(at(&s), ("Row 13".into(), Some(7)));
    let all = said(&mut s);
    let here = |w: &str| {
        all.iter()
            .position(|x| x == w)
            .unwrap_or_else(|| panic!("{w}: {all:?}"))
    };
    // the section she is at, its own row, and then the others
    assert!(here("Row 13") < here("Leaf Panel") && here("Leaf Panel") < here("Rope Ladder"));
    assert!(all.contains(&"3 of 11".into()) && all.contains(&"Row 5".into()));
    for _ in 0..7 {
        let tap = first(&mut s);
        assert!(matches!(tap, Tap::Tick { field: 6, .. }));
        s.tap(&tap);
    }
    assert_eq!(at(&s).0, "Row 13");
    let tap = first(&mut s);
    s.tap(&tap);
    assert_eq!(at(&s).0, "Row 14");
    // back from its first section is to the last one of the row before
    let back = doing(&mut s, Does::Back);
    s.tap(&back);
    assert_eq!(at(&s).0, "Row 13");
    assert!(said(&mut s).contains(&"10 of 11".into()));
    // or all of a row in one tap
    let whole = |s: &mut Session| {
        let id = row(s, &at(s).0, true);
        let tap = Tap::Tick {
            thing: id,
            field: DONE,
            on: true,
        };
        assert!(taps(s).contains(&tap));
        s.tap(&tap);
    };
    whole(&mut s);
    assert_eq!(at(&s).0, "Row 14");
    for _ in 14..=24 {
        whole(&mut s);
    }
    assert_eq!(at(&s), ("Row 1".into(), Some(8)));
    assert!(said(&mut s).contains(&"0 of 11".into()));
    s.undo();
    assert_eq!(at(&s), ("Row 24".into(), Some(7)));
}

#[test]
fn the_last_section_of_the_last_row_begins_the_round_again() {
    let mut s = open(1, "Boathouse Throw");
    let last = row(&s, "Row 24", true);
    s.here(&last, DONE, None);
    for _ in 0..11 {
        assert_eq!(at(&s), ("Row 24".into(), Some(7)));
        let tap = first(&mut s);
        s.tap(&tap);
    }
    assert_eq!(at(&s), ("Row 1".into(), Some(8)));
    // casting on and the first edge, and nothing in the body
    assert_eq!(rows(&s).iter().filter(|r| r.2).count(), 9);
    s.undo();
    assert_eq!(at(&s), ("Row 24".into(), Some(7)));
    assert!(said(&mut s).contains(&"10 of 11".into()));
}

#[test]
fn whoever_comes_with_a_piece_half_done_says_where_they_are() {
    let mut s = open(1, "Boathouse Throw");
    let id = s.view.opened.clone().unwrap();
    s.start_again(&id);
    assert_eq!((s.ticked(&id), at(&s)), (0, ("".into(), None)));
    let before = rows(&s);
    // the row's own screen says it
    let row17 = row(&s, "Row 17", true);
    s.view.opened = Some(row17.clone());
    let Tap::Do { thing, field, .. } = doing(&mut s, Does::Here) else {
        panic!()
    };
    assert_eq!((&thing, field), (&row17, DONE));
    // and the window asks which time it is, and is told what was expected
    assert_eq!(s.laps(&thing), Some((1, Some(15))));
    let did = s.here(&thing, field, Some(11));
    assert!(did.undo);
    // back at the pattern from the row's own screen, and still there from the pattern's
    assert_eq!(s.after(&thing).as_ref(), Some(&id));
    assert_eq!(s.after(&id).as_ref(), Some(&row17));
    s.view.opened = Some(id.clone());
    assert_eq!(s.after(&thing).as_ref(), Some(&id));
    s.view.opened = Some(id);
    assert_eq!(at(&s), ("Row 17".into(), Some(11)));
    let all = rows(&s);
    assert_eq!(all.iter().filter(|r| r.2).count(), 9 + 16);
    assert!(all
        .iter()
        .filter(|r| r.1.is_some())
        .all(|r| r.1 == Some(11)));
    s.undo();
    assert_eq!(rows(&s), before);
    // a time there is none of changes nothing
    s.here(&row17, DONE, Some(-4));
    assert_eq!(at(&s), ("Row 17".into(), Some(1)));
}

#[test]
fn how_far_it_is_counts_every_time_round() {
    let mut s = open(1, "Boathouse Throw");
    // 1 and 8, six times 24, and 12: of 1 and 8, fifteen times 24, 8 and 3
    assert!(said(&mut s).contains(&"165 of 380".into()));
}

#[test]
fn a_row_leads_back_to_its_pattern_and_a_pattern_to_the_space() {
    let mut s = open(1, "Tram Stop Mittens");
    let pattern = s.view.opened.clone();
    screen(&mut s);
    assert_eq!(s.up(), None);
    let row = s.things().iter().find(|t| t.kind == 2).unwrap().id.clone();
    s.tap(&Tap::Open { thing: row });
    let root = &screen(&mut s).root;
    assert!(root
        .all()
        .iter()
        .any(|n| matches!(&n.is, Is::Picture { file, .. } if file == "mittens/page:1")));
    assert_eq!(s.up(), pattern);
}

#[test]
fn started_again_nothing_is_ticked_and_that_is_undone_whole() {
    let mut s = open(1, "Pebble the Whale");
    let many = ticked(&s);
    assert!(many > 60);
    let id = s.view.opened.clone().unwrap();
    let others = s.things().iter().filter(|t| t.has(DONE)).count();
    let did = s.start_again(&id);
    assert!(did.undo && did.writes.is_some());
    assert_eq!(ticked(&s), 0);
    assert_eq!(
        s.things().iter().filter(|t| t.has(DONE)).count(),
        others - (many - 1)
    );
    assert!(!s.start_again(&id).undo, "there is nothing more to undo");
}

#[test]
fn a_fold_is_shut_until_it_is_opened_and_then_stays_so() {
    let mut s = open(1, "Tram Stop Mittens");
    assert!(!said(&mut s).contains(&"waste yarn".into()));
    let fold = Tap::Fold {
        fold: "~What you need".into(),
    };
    assert!(screen(&mut s)
        .root
        .all()
        .iter()
        .any(|n| n.tap.as_ref() == Some(&fold)));
    s.tap(&fold);
    assert!(said(&mut s).contains(&"waste yarn".into()));
    let tap = first(&mut s);
    s.tap(&tap);
    assert!(said(&mut s).contains(&"waste yarn".into()));
}

/// A session on another device that has all this one has now.
fn other(s: &Session, name: &str) -> Session {
    let mut o = open(1, name);
    o.told(true, written(s), Vec::new(), None);
    o
}

/// What is written in the space: taken back from what the session was told and did.
fn written(s: &Session) -> Vec<Thing> {
    s.written().to_vec()
}

/// What two devices wrote apart from each other, put together as a service
/// does: what only one set is as it set it, and what both set is both.
fn together(was: &[Thing], a: &Session, b: &Session) -> Vec<Thing> {
    let (a, b) = (written(a), written(b));
    let doc = &open(1, "Harbour Scarf").doc;
    let find = |all: &[Thing], id: &str| all.iter().find(|t| t.id == id).unwrap().clone();
    let one = |t: &Thing| {
        let (x, y) = (find(&a, &t.id), find(&b, &t.id));
        let k = doc.kind(t.kind).unwrap();
        let mut out = t.clone();
        for f in &k.fields {
            let (v, x, y) = (t.get(f.key), x.get(f.key), y.get(f.key));
            let now = match (x != v, y != v) {
                (true, true) => apart(k, f, &[x.unwrap().clone(), y.unwrap().clone()]),
                (true, false) => x.cloned(),
                _ => y.cloned(),
            };
            out.set(f.key, now);
        }
        out
    };
    was.iter().map(one).collect()
}

fn go(s: &mut Session, mut many: usize) {
    while many > 0 {
        let tap = first(s);
        s.tap(&tap);
        many -= 1;
    }
}

/// The tablet on the table and the phone in the bag: both went on from one
/// place without a word of each other.
#[test]
fn two_devices_apart_come_to_the_place_of_the_one_that_went_further() {
    for (name, most) in [
        ("Harbour Scarf", 14),
        ("Boathouse Throw", 60),
        ("Tram Stop Mittens", 9),
    ] {
        let was = open(1, name);
        for (a, b) in [
            (1, 1),
            (2, 1),
            (1, 3),
            (2, 2),
            (3, 5),
            (most, 2),
            (4, most),
            (most, most - 1),
        ] {
            let (mut x, mut y, mut only) =
                (other(&was, name), other(&was, name), other(&was, name));
            go(&mut x, a);
            go(&mut y, b);
            go(&mut only, a.max(b));
            for all in [
                together(&written(&was), &x, &y),
                together(&written(&was), &y, &x),
            ] {
                let mut now = other(&was, name);
                now.told(true, all, Vec::new(), None);
                assert_eq!(rows(&now), rows(&only), "{name}: {a} and {b}");
                assert_eq!(said(&mut now), said(&mut only), "{name}: {a} and {b}");
            }
        }
    }
}

#[test]
fn a_round_ended_on_two_devices_is_ended_once_and_a_wrong_tap_harms_nothing() {
    let was = open(1, "Harbour Scarf");
    let (mut x, mut y) = (other(&was, "Harbour Scarf"), other(&was, "Harbour Scarf"));
    // both end the third time, and one begins the fourth
    go(&mut x, 2);
    go(&mut y, 3);
    let mut now = other(&was, "Harbour Scarf");
    now.told(true, together(&written(&was), &x, &y), Vec::new(), None);
    assert_eq!(at(&now), ("Row 2".into(), Some(4)));
    // one says it is long enough, while the other still ticks
    let was = other(&now, "Harbour Scarf");
    let (mut x, mut y) = (other(&was, "Harbour Scarf"), other(&was, "Harbour Scarf"));
    let past = doing(&mut x, Does::Past);
    x.tap(&past);
    go(&mut x, 1);
    go(&mut y, 6);
    now.told(true, together(&written(&was), &x, &y), Vec::new(), None);
    assert_eq!(at(&now).0, "", "{:?}", rows(&now));
    assert!(said(&mut now).iter().any(|w| w.starts_with("Cast off")));
    // the one that was behind goes one back, and the other had gone on
    let was = open(1, "Harbour Scarf");
    let (mut x, mut y) = (other(&was, "Harbour Scarf"), other(&was, "Harbour Scarf"));
    go(&mut x, 7);
    let back = doing(&mut y, Does::Back);
    y.tap(&back);
    now.told(true, together(&written(&was), &x, &y), Vec::new(), None);
    assert_eq!(at(&now), at(&x));
}

#[test]
fn a_tap_writes_one_thing_also_where_a_round_ends() {
    for name in ["Harbour Scarf", "Boathouse Throw"] {
        let mut s = open(1, name);
        for _ in 0..200 {
            let tap = first(&mut s);
            let did = s.tap(&tap);
            assert_eq!(did.writes.unwrap().1.len(), 1);
        }
        for _ in 0..200 {
            let back = doing(&mut s, Does::Back);
            let did = s.tap(&back);
            assert_eq!(did.writes.unwrap().1.len(), 1, "{:?}", at(&s));
        }
        assert_eq!(rows(&s), rows(&open(1, name)));
    }
}

#[test]
fn whoever_ticks_whole_rows_has_the_sections_only_to_read() {
    for look in [1, 2] {
        let mut s = open(look, "Boathouse Throw");
        let id = s.view.opened.clone().unwrap();
        let whole = Tap::Tick {
            thing: id.clone(),
            field: 11,
            on: true,
        };
        assert!(taps(&mut s).contains(&whole));
        s.tap(&whole);
        assert!(matches!(first(&mut s), Tap::Tick { field: DONE, .. }));
        let all = said(&mut s);
        // all of the row's sections, also those ticked before
        assert_eq!(
            all.iter().filter(|w| *w == "Rope Ladder").count(),
            4,
            "{all:?}"
        );
        for n in 13..24 {
            assert_eq!(at(&s).0, format!("Row {n}"));
            go(&mut s, 1);
        }
        go(&mut s, 1);
        assert_eq!(at(&s), ("Row 1".into(), Some(8)));
        // it is how she ticks, and stays so when she starts again
        s.start_again(&id);
        assert!(s.thing(&id).unwrap().has(11));
        // a pattern without sections has nothing to say of it
        let mut s = open(look, "Tram Stop Mittens");
        let id = s.view.opened.clone().unwrap();
        assert!(!taps(&mut s).iter().any(
            |t| matches!(t, Tap::Tick { thing, .. } if *thing == id && t != &whole)
                && !matches!(t, Tap::Tick { field: 9, .. })
        ));
    }
}

#[test]
fn numbers_a_stranger_wrote_are_no_trouble() {
    for n in [i64::MIN, -1, 0, i64::MAX] {
        let mut s = open(1, "Harbour Scarf");
        let mut all = written(&s);
        for t in all.iter_mut().filter(|t| t.number(9).is_some()) {
            t.set(13, Some(Value::Number(n)));
            t.set(14, Some(Value::Number(n)));
        }
        s.told(true, all, Vec::new(), None);
        for does in [Does::Back, Does::Past, Does::Back] {
            said(&mut s);
            go(&mut s, 1);
            let tap = doing(&mut s, does);
            s.tap(&tap);
        }
    }
}

/// Six hundred rows on a slow tablet: what is drawn after each tap has to do
/// with what is seen, and not with how long the pattern is.
#[test]
fn a_long_pattern_is_as_quick_as_a_short_one() {
    let mut s = open(1, "Tram Stop Mittens");
    let short = screen(&mut s).root.all().len();
    let id = s.view.opened.clone().unwrap();
    let mut all = s.things().to_vec();
    let row = all.iter().find(|t| t.kind == 2).unwrap().clone();
    all.retain(|t| t.within != id || t.kind != 2);
    all.extend((0..600).map(|i| {
        let mut r = row.clone();
        r.id = format!("r{i:03}");
        r.set(2, Some(Value::Text(format!("Row {i}"))));
        r.set(12, Some(Value::Text(format!("{i:04}"))));
        r.set(DONE, (i < 300).then_some(Value::Yes(true)));
        r
    }));
    s.told(true, all, Vec::new(), None);
    let long = screen(&mut s).root.all().len();
    assert!(
        long < short + 20,
        "{long} boxes, and {short} for a short one"
    );
    assert!(said(&mut s).contains(&"Row 300".into()));
    let from = Instant::now();
    for _ in 0..20 {
        let tap = first(&mut s);
        s.tap(&tap);
    }
    let took = from.elapsed() / 40;
    println!("one drawing of 600 rows: {took:?}, {long} boxes");
    assert!(took < Duration::from_millis(400));
    // with all of it open, it is all there
    s.view.unfolded.insert("~The whole pattern".into());
    assert_eq!(screen(&mut s).cut, 0);
}
