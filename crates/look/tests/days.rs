//! Days, hours, choices, counts and files, which documents and looks have
//! since D382.

mod common;
use cardinal_encoding::Record;
use common::*;
use look::*;

/// A baby's day, and more than anybody would write down of one.
fn diary() -> Document {
    serde_json::from_str(
        r#"{"name": "Diary", "kinds": [
        {"kind": 1, "name": "entry", "within": [0], "fields": [
            {"key": 1, "name": "what", "type": "text", "choices": ["Milk", "Sleep", "Nappy"]},
            {"key": 2, "name": "at", "type": "time"},
            {"key": 3, "name": "due", "type": "day"},
            {"key": 4, "name": "much", "type": "integer"},
            {"key": 5, "name": "asleep", "type": "boolean"},
            {"key": 6, "name": "note", "type": "text"},
            {"key": 7, "name": "paper", "type": "file"},
            {"key": 8, "name": "done", "type": "boolean"}]},
        {"kind": 2, "name": "weighing", "within": [0], "fields": [
            {"key": 1, "name": "on", "type": "day"},
            {"key": 2, "name": "grams", "type": "integer"}]}]}"#,
    )
    .unwrap()
}

/// 24 December 2026, five to eleven in the evening in Lisbon's winter.
const NOW: i64 = 1_798_152_900_000;
const HOUR: i64 = 3_600_000;
const TODAY: i64 = NOW / (24 * HOUR);

fn day(n: i64) -> Option<Value> {
    Some(Value::Number(n))
}

fn text(t: &str) -> Option<Value> {
    Some(Value::Text(t.into()))
}

type Fields = Vec<(u64, Option<Value>)>;

fn a_space(all: Vec<Fields>) -> Space {
    let thing = |(i, fields): (usize, Fields)| Thing {
        id: format!("t{i}"),
        kind: 1,
        within: String::new(),
        by: String::new(),
        time: i as i64,
        fields: fields
            .into_iter()
            .filter_map(|(k, v)| Some((k, v?)))
            .collect(),
    };
    Space {
        things: all.into_iter().enumerate().map(thing).collect(),
        change: true,
        ..Space::default()
    }
}

fn at(now: i64) -> View {
    View {
        now,
        ..View::default()
    }
}

fn says(look: &str, space: &Space, view: &View) -> Vec<String> {
    let doc = diary();
    // and it is the same once it has travelled
    let there = carry::decode(&carry::encode(look, &doc).unwrap(), &doc).unwrap();
    let all = words(&draw(look, &doc, space, view).root);
    assert_eq!(words(&draw(&there, &doc, space, view).root), all);
    all
}

/// A list of entries, each shown by its note.
fn list(rest: &str) -> String {
    format!(r#"{{"home": {{"each": "entry", {rest}, "show": {{"text": "note"}}}}}}"#)
}

#[test]
fn the_new_words_have_their_numbers() {
    let doc = diary();
    let of = |look: &str| {
        let bytes = carry::encode(look, &doc).unwrap();
        let home = Record::decode(&bytes).unwrap().get(2).cloned().unwrap();
        home.as_record().unwrap().clone()
    };
    let down = of(&list(r#""sort": "at", "down": true"#));
    assert_eq!(down.uint(87).unwrap(), 1);
    let count = of(r#"{"home": {"count": "entry", "not": {"due": "past"}, "after": " left"}}"#);
    assert_eq!(count.text(88).unwrap(), "entry");
}

#[test]
fn what_has_nothing_in_it_is_last_either_way_round() {
    let one = |note: &str, much: Option<i64>, due: Option<i64>, what: &str| {
        vec![
            (6, text(note)),
            (4, much.and_then(day)),
            (3, due.and_then(day)),
            (1, text(what).filter(|_| !what.is_empty())),
        ]
    };
    let space = a_space(vec![
        one("a", None, Some(20), "Sleep"),
        one("b", Some(3), None, "Tea"),
        one("c", Some(1), Some(10), ""),
        one("d", Some(3), Some(-10), "Milk"),
        one("e", Some(-2), Some(0), "Nappy"),
    ]);
    let order = |rest: &str| says(&list(rest), &space, &at(NOW)).concat();
    assert_eq!(order(r#""sort": "much""#), "ecbda");
    assert_eq!(order(r#""sort": "much", "down": true"#), "bdcea");
    assert_eq!(order(r#""down": true"#), "edcba");
    // 1 January 1970 is a day, between the day before it and the day after
    assert_eq!(order(r#""sort": "due""#), "decab");
    assert_eq!(order(r#""sort": "due", "down": true"#), "acedb");
    // by the choices as they stand; then what is none of them; then nothing
    assert_eq!(order(r#""sort": "what""#), "daebc");
    assert_eq!(order(r#""sort": "what", "down": true"#), "eadbc");
    // those left out are the first as they now stand
    assert_eq!(order(r#""sort": "due", "down": true, "skip": 1"#), "cedb");
    assert_eq!(order(r#""down": true, "skip": 1, "take": 2"#), "dc");
}

#[test]
fn a_day_is_past_today_or_ahead_and_a_time_by_the_day_it_is_here() {
    let one = |note: &str, due: Option<i64>, at: Option<i64>| {
        vec![
            (6, text(note)),
            (3, due.and_then(day)),
            (2, at.and_then(day)),
        ]
    };
    let space = a_space(vec![
        one("a", Some(TODAY - 1), Some(NOW)),
        one("b", Some(TODAY), Some(NOW + 2 * HOUR)),
        one("c", Some(TODAY + 1), Some(NOW - 23 * HOUR)),
        one("d", None, None),
    ]);
    let is = |rest: &str, v: &View| says(&list(rest), &space, v).concat();
    let here = at(NOW);
    assert_eq!(is(r#""only": {"due": "past"}"#, &here), "a");
    assert_eq!(is(r#""only": {"due": "today"}"#, &here), "b");
    assert_eq!(is(r#""only": {"due": "ahead"}"#, &here), "c");
    // what has no day is none of them
    assert_eq!(is(r#""not": {"due": "past"}"#, &here), "bcd");
    assert_eq!(is(r#""only": {"at": "today"}"#, &here), "a");
    assert_eq!(is(r#""only": {"at": "ahead"}"#, &here), "b");
    // two hours further east it is the day after already
    let east = View {
        zone: Zone::fixed(120),
        ..here.clone()
    };
    assert_eq!(is(r#""only": {"at": "today"}"#, &east), "ab");
    assert_eq!(is(r#""only": {"due": "today"}"#, &east), "c");
    // and a window that is open past midnight draws it anew
    let later = at(here.zone.midnight(NOW));
    assert_eq!(is(r#""only": {"due": "today"}"#, &later), "c");
    assert_eq!(is(r#""only": {"due": "today"}"#, &at(later.now - 1)), "b");
}

#[test]
fn a_time_is_said_with_its_hour_as_it_was_there_then() {
    let july = 1_784_998_800_000; // 25 July 2026, 17:00 in London
    let space = a_space(vec![vec![(2, day(july))], vec![(2, day(NOW))]]);
    let look =
        r#"{"home": {"each": "entry", "show": {"text": "at", "unit": "both", "before": "at "}}}"#;
    let summer = 1_774_746_000_000; // 29 March 2026
    let winter = 1_792_890_000_000; // 25 October 2026
    let london = View {
        zone: Zone::of(NOW, |ms| {
            if (summer..winter).contains(&ms) {
                60
            } else {
                0
            }
        }),
        ..at(NOW)
    };
    // July is read in December
    assert_eq!(
        says(look, &space, &london),
        ["at 25 July 2026, 18:00", "at 24 December 2026, 22:55"]
    );
    let twelve = View {
        twelve: true,
        ..london
    };
    let clock = look.replace("both", "clock");
    assert_eq!(says(&clock, &space, &twelve), ["at 6:00 pm", "at 10:55 pm"]);
    // an hour is of a time, and not of a day or a number
    for wrong in [
        r#"{"text": "due", "unit": "clock"}"#,
        r#"{"text": "much", "unit": "both"}"#,
        r#"{"text": "at", "unit": "minutes"}"#,
        r#"{"text": "at", "unit": "hours"}"#,
    ] {
        let look = format!(r#"{{"home": {{"each": "entry", "show": {wrong}}}}}"#);
        assert!(Look::read(&look, &diary()).is_err(), "{wrong}");
    }
}

#[test]
fn groups_are_of_a_day_and_say_how_many_there_are() {
    let one = |note: &str, at: Option<i64>, what: &str| {
        vec![(6, text(note)), (2, at.and_then(day)), (1, text(what))]
    };
    let space = a_space(vec![
        one("a", Some(NOW), "Sleep"),
        one("b", None, "Milk"),
        one("c", Some(NOW - 24 * HOUR), "Milk"),
        one("d", Some(NOW - 2 * HOUR), "Milk"),
        one("e", Some(NOW - 25 * HOUR), "Tea"),
    ]);
    let head = r#""head": {"row": [{"group": true}, {"count": "entry", "only": {"what": "Milk"}, "after": " milk"}]}"#;
    assert_eq!(
        says(
            &list(&format!(r#""group": "at", {head}"#)),
            &space,
            &at(NOW)
        ),
        [
            "23 December 2026",
            "1 milk",
            "c",
            "e",
            "24 December 2026",
            "1 milk",
            "a",
            "d",
            "b"
        ]
    );
    assert_eq!(
        says(
            &list(&format!(
                r#""group": "at", "sort": "at", "down": true, {head}"#
            )),
            &space,
            &at(NOW)
        ),
        [
            "24 December 2026",
            "1 milk",
            "a",
            "d",
            "23 December 2026",
            "1 milk",
            "c",
            "e",
            "b"
        ]
    );
    // groups of choices stand as those do, and what is none of them after them
    assert_eq!(
        says(
            &list(r#""group": "what", "head": {"group": true}"#),
            &space,
            &at(NOW)
        ),
        ["Milk", "b", "c", "d", "Sleep", "a", "Tea", "e"]
    );
    // a head is of a day, and has no hour
    let hour = list(r#""group": "at", "head": {"text": "group", "unit": "clock"}"#);
    assert!(Look::read(&hour, &diary()).is_err());
    // and of the whole space, none is said too
    let look = r#"{"home": {"column": [
        {"count": "entry", "before": "All ", "as": "display"},
        {"count": "entry", "not": {"asleep": 0}},
        {"count": "weighing", "after": " weighed"}]}}"#;
    assert_eq!(says(look, &space, &at(NOW)), ["All 5", "0", "0 weighed"]);
}

#[test]
fn what_can_be_tapped_in_words_is_told_where_one_thing_is_open() {
    let space = a_space(vec![vec![(
        6,
        text("Ring +351 21 000 0000 or see https://example.org/a."),
    )]]);
    let look = r#"{"home": {"each": "entry", "show": {"text": "note"}}, "open": {"entry": {"text": "note"}}}"#;
    let doc = diary();
    let links = |v: &View| {
        let s = draw(look, &doc, &space, v);
        let all = s.root.all().into_iter().filter_map(|n| match &n.is {
            Is::Words(w) => Some(w.links.iter().map(|l| l.opens.clone()).collect::<Vec<_>>()),
            _ => None,
        });
        all.flatten().collect::<Vec<_>>()
    };
    assert!(links(&at(NOW)).is_empty());
    let open = View {
        opened: Some("t0".into()),
        ..at(NOW)
    };
    assert_eq!(links(&open), ["tel:+351210000000", "https://example.org/a"]);
}

#[test]
fn a_file_that_is_no_picture_has_its_name_and_is_opened() {
    let doc = diary();
    let mut space = a_space(vec![vec![
        (6, text("a")),
        (7, Some(Value::File("f1".into()))),
    ]]);
    let look = r#"{"home": {"each": "entry", "show": {"picture": "paper", "shape": "square"}},
        "open": {"entry": {"picture": "paper", "shape": "wide"}}}"#;
    let open = View {
        opened: Some("t0".into()),
        ..at(NOW)
    };
    let taps = |space: &Space, v: &View| {
        let s = draw(look, &doc, space, v);
        let taps = s.root.all().into_iter().filter_map(|n| n.tap.clone());
        let taps = taps.filter(|t| !matches!(t, Tap::Change { .. }));
        (words(&s.root), taps.collect::<Vec<_>>())
    };
    // nothing is known of it: it is a picture, as it always was
    assert_eq!(taps(&space, &open), (vec![], vec![]));
    let about = |name: Option<&str>, media: &str, picture| About {
        name: name.map(Into::into),
        media: Some(media.into()),
        picture,
    };
    space.files = [(
        "f1".to_owned(),
        about(Some("invoice.pdf"), "application/pdf", None),
    )]
    .into();
    let file = Tap::File { file: "f1".into() };
    assert_eq!(
        taps(&space, &open),
        (vec!["invoice.pdf".into()], vec![file.clone()])
    );
    let (said, tap) = taps(&space, &at(NOW));
    assert_eq!(said, ["invoice.pdf"]);
    assert_eq!(tap, [Tap::Open { thing: "t0".into() }]);
    // the bytes say more than whoever put it there did
    space.files = [("f1".to_owned(), about(None, "application/pdf", Some(true)))].into();
    assert_eq!(taps(&space, &open), (vec![], vec![]));
    space.files = [("f1".to_owned(), about(None, "image/png", Some(false)))].into();
    assert_eq!(taps(&space, &open), (vec!["A file".into()], vec![file]));
}

#[test]
fn a_picture_is_told_by_its_type_and_else_by_its_name() {
    let is = |name: Option<&str>, media: Option<&str>| {
        About {
            name: name.map(Into::into),
            media: media.map(Into::into),
            picture: None,
        }
        .is_picture()
    };
    assert!(is(None, None));
    assert!(is(Some("beach.JPG"), None));
    assert!(!is(Some("pattern.pdf"), None));
    assert!(!is(Some("pattern"), None));
    assert!(is(Some("beach"), Some("image/png")));
    assert!(!is(Some("a.jpg"), Some("application/pdf")));
}

// ---- What the person does ----

fn fonts(all: &[(&Words, Option<i32>)]) -> Vec<Size> {
    let size = |_: &(&Words, Option<i32>)| Size {
        width: 40,
        word: 20,
        height: 20,
        base: 15,
    };
    all.iter().map(size).collect()
}

fn session(look: &str, space: Space) -> Session {
    let mut s = Session::new(diary(), look.into(), None);
    (s.change, s.view.now) = (true, NOW);
    s.told(true, space.things, Vec::new(), None);
    let room = Room {
        width: 390,
        height: 800,
        bar: 46,
    };
    assert_eq!(s.draw(room, &mut fonts), None);
    s
}

#[test]
fn a_boolean_that_is_no_tick_is_a_setting() {
    let thing = vec![
        (6, text("a")),
        (5, Some(Value::Yes(true))),
        (8, Some(Value::Yes(true))),
    ];
    let mut s = session(
        r#"{"home": {"each": "entry", "done": "done", "show": {"row": [{"tick": "done"}, {"text": "note"}]}}}"#,
        a_space(vec![thing]),
    );
    let k = s.doc.kinds[0].clone();
    // it has a line of its own, and what is ticked has none
    let lines: Vec<String> = s.lines(&k).into_iter().map(|f| f.name).collect();
    assert_eq!(lines, ["at", "due", "much", "asleep", "note", "paper"]);
    // and starting again leaves it as the person has it
    assert_eq!(s.ticked("t0"), 1);
    s.start_again("t0");
    let t = s.thing("t0").unwrap();
    assert!(t.has(5) && !t.has(8));
    // by a look that ticks neither, both are settings
    let s = session(
        &list(r#""take": 9"#),
        a_space(vec![vec![(8, Some(Value::Yes(true)))]]),
    );
    assert_eq!(s.lines(&k).len(), 7);
    assert_eq!(s.ticked("t0"), 0);
}

#[test]
fn a_thing_without_words_is_added_too() {
    let mut s = session(&list(r#""take": 9"#), Space::default());
    let add = s.screen.as_ref().unwrap().add.clone();
    assert!(add.unwrap().kinds.contains(&2));
    let (entry, weighing) = (s.doc.kinds[0].clone(), s.doc.kinds[1].clone());
    assert_eq!(s.lines(&weighing).len(), 2);
    // of a kind that has words, one with nothing at all in it is none
    let nothing = vec![(4, None), (5, Some(Value::Yes(false)))];
    assert!(s.add(&entry, "", " ", nothing, 5).writes.is_none());
    let did = s.add(&entry, "", "", vec![(2, day(NOW))], 5);
    assert_eq!(did.said.as_deref(), Some("Added one entry"));
    let did = s.add(&weighing, "", "", vec![(1, day(TODAY)), (2, day(4100))], 6);
    assert_eq!(did.said.as_deref(), Some("Added one weighing"));
    assert_eq!(s.holds("").as_deref(), Some("1 entry, 1 weighing"));
    let id = s.things()[1].id.clone();
    assert_eq!(s.called(&id).as_deref(), Some("One weighing"));
    assert_eq!(s.delete(&id).said.as_deref(), Some("Deleted one weighing"));
}

#[test]
fn a_space_with_days_and_no_look_shows_them() {
    let doc = diary();
    let look = guess(&doc);
    let mut space = a_space(vec![vec![(1, text("Milk")), (2, day(NOW))]]);
    let mut weighed = space.things[0].clone();
    (weighed.id, weighed.kind) = ("w".into(), 2);
    weighed.fields = vec![(1, Value::Number(TODAY)), (2, Value::Number(4100))];
    space.things.push(weighed);
    let all = words(&draw(&look, &doc, &space, &at(NOW)).root).join("|");
    for want in [
        "Milk",
        "At 24 December 2026, 22:55",
        "Weighings",
        "On 24 December 2026",
        "Grams 4100",
    ] {
        assert!(all.contains(want), "{want}: {all}");
    }
}

#[test]
fn of_choices_that_two_people_made_the_last_counts() {
    let doc = diary();
    let k = &doc.kinds[0];
    let all = [Value::Text("Milk".into()), Value::Text("Sleep".into())];
    assert_eq!(apart(k, &k.fields[0], &all), text("Sleep"));
    assert_eq!(apart(k, &k.fields[5], &all), text("Milk / Sleep"));
}

/// In a gallery, whether a look names it or Cardinal arranges the space, a
/// thing whose file is no picture has its title once, under the file's name.
#[test]
fn a_ready_arrangement_says_a_title_once_whatever_the_file_is() {
    let (doc, mut space) = space("recipes");
    let photo = |t: &Thing| match t.get(2) {
        Some(Value::File(f)) => Some(f.clone()),
        _ => None,
    };
    let with = space.things.iter().find(|t| photo(t).is_some()).unwrap();
    let (name, file) = (with.text(1).to_owned(), photo(with).unwrap());
    let without = space
        .things
        .iter()
        .find(|t| t.kind == 1 && photo(t).is_none());
    let bare = without.unwrap().text(1).to_owned();
    let gallery =
        r#"{"home": {"arrange": "gallery", "of": "recipe", "picture": "photo", "title": "name"}}"#;
    for look in [gallery.to_owned(), guess(&doc)] {
        for known in [false, true] {
            if known {
                let pdf = About {
                    name: Some("scan.pdf".into()),
                    media: Some("application/pdf".into()),
                    picture: None,
                };
                space.files = [(file.clone(), pdf)].into();
            }
            let all = words(&draw(&look, &doc, &space, &wide()).root);
            let times = |w: &str| all.iter().filter(|a| *a == w).count();
            assert_eq!((times(&name), times(&bare)), (1, 1), "{all:?}");
            assert_eq!(times("scan.pdf"), known as usize, "{all:?}");
        }
        space.files = Default::default();
    }
}
