//! Looks and documents as they travel, and as somebody who means harm sends them.

mod common;
use cardinal_encoding::{Record, Value as Wire};
use common::*;
use look::*;
use proptest::prelude::*;

const READY: [(&str, usize); 12] = [
    ("shopping", 1),
    ("shopping", 2),
    ("shopping", 3),
    ("chores", 1),
    ("chores", 2),
    ("chores", 3),
    ("recipes", 1),
    ("recipes", 2),
    ("recipes", 3),
    ("patterns", 1),
    ("patterns", 2),
    ("patterns", 3),
];

/// Draws all there is of a space by this look, narrow and wide, and each thing opened.
fn drawn(look: &str, doc: &Document, space: &Space) -> Vec<Screen> {
    let l = Look::read(look, doc).unwrap_or_else(|e| panic!("{e}\n{look}"));
    let opened = [None]
        .into_iter()
        .chain(space.things.iter().map(|t| Some(t.id.clone())));
    let views = opened.flat_map(|opened| {
        [View::default(), wide()].map(|v| View {
            opened: opened.clone(),
            ..v
        })
    });
    views.map(|v| l.draw(doc, space, &v)).collect()
}

#[test]
fn a_look_that_travelled_draws_the_same() {
    for (app, n) in READY {
        let (doc, space) = space(app);
        let look = read(&format!("looks/{app}-{n}.json"));
        let bytes = carry::encode(&look, &doc).unwrap();
        let back = carry::decode(&bytes, &doc).unwrap();
        assert_eq!(
            drawn(&back, &doc, &space),
            drawn(&look, &doc, &space),
            "{app}-{n}"
        );
        assert_eq!(
            carry::encode(&back, &doc).unwrap(),
            bytes,
            "{app}-{n}: one look, one encoding"
        );
        assert!(
            bytes.len() < look.len(),
            "{app}-{n}: {} of {}",
            bytes.len(),
            look.len()
        );
    }
}

#[test]
fn a_boolean_asked_for_travels() {
    let doc = document("shopping");
    let look = r#"{"home": {"each": "item", "only": {"got": true}, "not": {"what": "1"}, "show": {"text": "what", "grow": true}}}"#;
    let back = carry::decode(&carry::encode(look, &doc).unwrap(), &doc).unwrap();
    assert!(back.contains(r#""not":{"what":"1"}"#), "{back}");
    let (_, space) = space("shopping");
    assert_eq!(drawn(&back, &doc, &space), drawn(look, &doc, &space));
}

/// How long a look may be is of the bytes it travels in, and it is longer as
/// JSON: one that may be sent is read by whoever gets it.
#[test]
fn a_look_as_long_as_may_be_is_read() {
    let doc = document("shopping");
    let look = |many: usize, long: usize| {
        let say = |i| format!(r#"{{"say": "{}{i}"}}"#, "x".repeat(long));
        let all: Vec<String> = (0..many).map(say).collect();
        format!(r#"{{"home": {{"column": [{}]}}}}"#, all.join(","))
    };
    let text = look(400, 75);
    assert!(text.len() > MOST_BYTES);
    let bytes = carry::encode(&text, &doc).unwrap();
    assert_eq!(bytes.len(), 32_696);
    let back = carry::decode(&bytes, &doc).unwrap();
    assert!(Look::read(&back, &doc).is_ok());
    assert_eq!(carry::encode(&back, &doc).unwrap(), bytes);
    let why = carry::encode(&look(300, 105), &doc).unwrap_err().why;
    assert!(why.contains("33496 bytes long"), "{why}");
}

/// The numbers are in `basics/looks.md`, and what is out there has them.
#[test]
fn the_numbers_stay() {
    let doc = document("shopping");
    let bytes = carry::encode(
        r##"{"mood": {"colour": "#2f7a4f"}, "home": {"text": "what"}, "add": "bar"}"##,
        &doc,
    );
    assert!(bytes.is_err(), "a field in the space itself");
    let look = r##"{"mood": {"colour": "#2f7a4f"}, "open": {"item": {"text": "what"}}, "home": {"each": "item", "groupGap": 2, "group": "aisle", "show": {"text": "what", "strong": true}}, "add": "bar"}"##;
    let r = Record::decode(&carry::encode(look, &doc).unwrap()).unwrap();
    let what = || Record::new().with(32, "what");
    let open = Record::new().with(1, "item").with(2, what());
    let each = Record::new()
        .with(41, "item")
        .with(42, "aisle")
        .with(59, what().with(55, 1u64))
        .with(73, 2u64);
    let want = Record::new()
        .with(1, Record::new().with(5, "#2f7a4f"))
        .with(2, each)
        .with(3, Wire::list([Wire::Record(open)]))
        .with(4, "bar");
    assert_eq!(r, want);
}

#[test]
fn what_is_not_a_look_says_so() {
    let doc = document("shopping");
    let home = || Record::new().with(2, Record::new().with(38, "name"));
    let why = |r: Record| carry::decode(&r.encode(), &doc).unwrap_err().to_string();
    assert!(carry::decode(&home().encode(), &doc).is_ok());
    assert!(why(home().with(900, 1u64)).contains("does not know (900)"));
    assert!(why(home().with(1, vec![1u8, 2])).contains("bytes"));
    assert!(why(home().with(3, Record::new().with(1, "item"))).contains("list of names"));
    assert!(why(home().with(4, "top")).contains("“add”"));
    let item = || {
        Wire::Record(
            Record::new()
                .with(1, "item")
                .with(2, Record::new().with(32, "what")),
        )
    };
    assert!(why(home().with(3, Wire::list([item(), item()]))).contains("twice"));
    assert!(why(home().with(33, "x".repeat(MOST_BYTES))).contains("bytes long"));
    assert!(carry::decode(b"{\"home\": {\"space\": \"name\"}}", &doc)
        .unwrap_err()
        .why
        .contains("form"));
    let deep = format!(
        r#"{{"home": {}{{"say": "x"}}{}}}"#,
        r#"{"column": ["#.repeat(15),
        "]}".repeat(15)
    );
    let deeper = deep.replacen(r#"{"say": "x"}"#, r#"{"say": "x", "pad": [1, 2]}"#, 1);
    assert!(carry::encode(&deep, &doc).is_ok());
    assert!(carry::encode(&deeper, &doc)
        .unwrap_err()
        .why
        .contains("too deep"));
}

/// The three that come along are what Lists has, byte for byte: each is named
/// by its hash, and with another the lists people have would not open.
#[test]
fn what_comes_along_is_what_was() {
    let names: Vec<_> = library()
        .iter()
        .map(|a| {
            (
                a.doc.name.clone(),
                blake3::hash(&a.encoded).to_string(),
                a.looks.len(),
            )
        })
        .collect();
    let want = [
        (
            "Shopping list",
            "fc3d8bd50c8c502df7695d3d12fe29550c67798ff945df94c9dffd50d7619ee3",
        ),
        (
            "Chores",
            "92faf8948caaa257b1e271a23a12b7cfcd203133b42f938d7bf5ca6212e7ab06",
        ),
        (
            "Recipes",
            "77a35f9a023b3f443f2bf97b97278b804442d93ed947ebe3059df0559ee58d49",
        ),
        (
            "Patterns",
            "bb2f853e7cf74946ec503d7bf4f44a33b5e56c6d263a26a77f134c6b1bfe3758",
        ),
    ];
    assert_eq!(
        names,
        want.map(|(name, hash)| (name.into(), hash.into(), 3))
    );
    for a in library() {
        assert_eq!(Document::decode(&a.encoded).as_ref(), Some(&a.doc));
        a.looks
            .iter()
            .for_each(|(_, l)| drop(Look::read(l, &a.doc).unwrap()));
    }
}

/// The look a space brings, or the one that comes along, or a ready one; and
/// in the three from before, only what is in the space counts.
#[test]
fn a_space_opens_by_what_it_brings() {
    let shopping = &library()[0];
    let calm = carry::encode(shopping.looks[2].1, &shopping.doc).unwrap();
    let o = open(&shopping.encoded, Some(&calm)).unwrap();
    assert_eq!((o.own.as_str(), o.looks.len()), (shopping.looks[0].1, 3));
    // known again, so that a menu can mark it
    assert_eq!(o.brings.as_deref(), Some(shopping.looks[2].1));

    let (doc, encoded) = Document::written(r#"{"name": "Books", "sentence": "What you read.", "words": "A book has a name.\n", "kinds": [{"kind": 1, "name": "book", "within": [0], "fields": [{"key": 1, "name": "name", "type": "text"}]}]}"#).unwrap();
    let look = r#"{"home":{"each":"book","show":{"as":"title","text":"name"}}}"#;
    let brings = carry::encode(look, &doc).unwrap();
    let o = open(&encoded, Some(&brings)).unwrap();
    assert_eq!(o.brings, carry::decode(&brings, &doc).ok());
    assert!(o.looks.is_empty() && o.brings.is_some());
    for none in [None, Some(&brings[1..]), Some(&b""[..])] {
        let o = open(&encoded, none).unwrap();
        assert_eq!((o.brings, o.own), (None, guess(&doc)));
    }
    assert!(open(&encoded[1..], Some(&brings)).is_none());
}

// ---- Garbage ----

/// The most a number is in the base encoding.
const MOST: i64 = (1 << 60) - 1;

fn wire() -> impl Strategy<Value = Wire> {
    let words = prop::sample::select(vec![
        "item", "what", "got", "aisle", "name", "card", "gallery", "row", "body", "face",
        "#2f7a4f", "",
    ]);
    let leaf = prop_oneof![
        4 => words.prop_map(Wire::from),
        2 => (0u64..14).prop_map(Wire::from),
        1 => (-MOST..=MOST).prop_map(Wire::from),
        1 => (0..=MOST as u64).prop_map(Wire::from),
        1 => "\\PC{0,8}".prop_map(|s| Wire::from(s.as_str())),
        1 => prop::collection::vec(any::<u8>(), 0..9).prop_map(Wire::from),
    ];
    leaf.prop_recursive(6, 80, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Wire::list),
            prop::collection::vec((1u64..91, inner), 0..5).prop_map(|all| Wire::Record(
                all.into_iter()
                    .fold(Record::new(), |r, (k, v)| r.with(k, v))
            )),
        ]
    })
}

/// Changes one value somewhere in it.
fn change(v: &mut Wire, at: &mut usize, to: &Wire) {
    if *at == 0 {
        *v = to.clone();
    }
    *at = at.wrapping_sub(1);
    match v {
        _ if *at == usize::MAX => {}
        Wire::List(all) => all.iter_mut().for_each(|v| change(v, at, to)),
        Wire::Record(r) => {
            for k in r.keys().collect::<Vec<_>>() {
                change(r.get_mut(k).unwrap(), at, to);
            }
        }
        _ => {}
    }
}

fn a_type() -> impl Strategy<Value = Type> {
    use Type::*;
    prop::sample::select(vec![
        Text, Integer, Boolean, Bytes, Time, Node, Member, File, Record, Day,
    ])
}

fn a_name() -> impl Strategy<Value = String> {
    let known = prop::sample::select(vec![
        "what",
        "by",
        "order",
        "look",
        "group",
        "name",
        "“",
        "a\nb",
        "\u{202e}abc",
        "item",
    ]);
    prop_oneof![3 => known.prop_map(str::to_owned), 2 => "\\PC{1,12}", 1 => Just("long ".repeat(9000))]
}

/// Any document a service takes: the names are anybody's.
fn a_document() -> impl Strategy<Value = Document> {
    let field = (a_name(), a_type(), any::<bool>());
    let kind = (
        a_name(),
        prop::collection::vec(0u64..4, 1..3),
        prop::collection::vec(field, 0..7),
    );
    (a_name(), prop::collection::vec(kind, 1..4)).prop_map(|(name, kinds)| Document {
        name,
        kinds: (1..)
            .zip(kinds)
            .map(|(kind, (name, within, fields))| Kind {
                kind,
                name,
                within,
                fields: (1..)
                    .zip(fields)
                    .map(|(key, (name, ty, list))| Field {
                        key,
                        name,
                        ty,
                        list,
                        choices: vec!["a".into(), "word".into()][..key as usize % 3].into(),
                    })
                    .collect(),
            })
            .collect(),
    })
}

/// A space with things in it that need not fit the document.
fn a_space(doc: &Document, seed: u64) -> Space {
    let mut n = seed;
    let mut next = |most: u64| {
        n = n
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (n >> 33) % most
    };
    let mut things: Vec<Thing> = Vec::new();
    for i in 0..12u64 {
        let kind = next(5);
        // in the space, in another, in itself, in one that is not there
        let within = [
            String::new(),
            format!("t{}", next(12)),
            format!("t{i}"),
            "gone".into(),
        ][next(4) as usize]
            .clone();
        let keys = doc.kind(kind).map_or(3, |k| k.fields.len() as u64) + 1;
        let fields: Vec<_> = (1..=keys)
            .map(|k| {
                let v = match next(6) {
                    0 => Value::Number(i64::MIN + next(3) as i64),
                    1 => Value::Number(i64::MAX),
                    2 => Value::Yes(next(2) == 1),
                    3 => Value::Member(format!("m{}", next(3))),
                    4 => Value::File("f".into()),
                    _ => Value::Text(
                        ["", "a", "\u{202e}\u{0}\n", "word ".repeat(400).as_str()]
                            [next(4) as usize]
                            .into(),
                    ),
                };
                (k, v)
            })
            .collect();
        things.push(Thing {
            id: format!("t{i}"),
            kind,
            within,
            by: "m1".into(),
            time: i64::MAX - next(2) as i64,
            fields,
        });
    }
    let member = |i: usize| Member {
        id: format!("m{i}"),
        name: ["", "Ana", "\u{202e}"][i].into(),
        own: String::new(),
        left: i == 2,
    };
    Space {
        name: "\u{202e}x".into(),
        members: (0..3).map(member).collect(),
        things,
        change: true,
        files: [(
            "f".into(),
            About {
                name: Some("\u{202e}".into()),
                media: Some("x".into()),
                picture: None,
            },
        )]
        .into(),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_bytes_are_no_look(b in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = carry::decode(&b, &document("shopping"));
        let _ = Document::decode(&b);
    }

    #[test]
    fn any_record_is_refused_or_drawn(v in wire(), home in wire()) {
        let (doc, space) = space("shopping");
        let r = v.as_record().cloned().unwrap_or_default().with(2, home);
        let _ = Document::decode(&r.encode());
        if let Ok(look) = carry::decode(&r.encode(), &doc) {
            drawn(&look, &doc, &space);
        }
    }

    #[test]
    fn a_look_with_one_thing_changed_is_refused_or_drawn((app, n) in prop::sample::select(READY.to_vec()), at in 0usize..400, to in wire()) {
        let (doc, space) = space(app);
        let bytes = carry::encode(&read(&format!("looks/{app}-{n}.json")), &doc).unwrap();
        let mut v = Wire::Record(Record::decode(&bytes).unwrap());
        change(&mut v, &mut { at }, &to);
        let Wire::Record(r) = v else { return Ok(()) };
        if let Ok(look) = carry::decode(&r.encode(), &doc) {
            drawn(&look, &doc, &space);
        }
    }

    #[test]
    fn a_look_with_a_byte_changed_is_refused_or_drawn((app, n) in prop::sample::select(READY.to_vec()), at in any::<usize>(), to in any::<u8>()) {
        let (doc, space) = space(app);
        let mut bytes = carry::encode(&read(&format!("looks/{app}-{n}.json")), &doc).unwrap();
        let at = at % bytes.len();
        bytes[at] = to;
        if let Ok(look) = carry::decode(&bytes, &doc) {
            drawn(&look, &doc, &space);
        }
    }

    /// A space that comes with no look is drawn, whatever its document says and
    /// whatever is in it.
    #[test]
    fn any_document_has_a_ready_arrangement(doc in a_document(), seed in any::<u64>()) {
        let began = std::time::Instant::now();
        let look = guess(&doc);
        let space = a_space(&doc, seed);
        for s in drawn(&look, &doc, &space) {
            prop_assert!(!words(&s.root).is_empty() || s.root.boxes().is_empty());
        }
        let mut open = Session::new(doc.clone(), look, None);
        (open.name, open.members, open.change) = (space.name.clone(), space.members.clone(), true);
        open.told(true, space.things.clone(), Vec::new(), None);
        for t in &space.things {
            open.called(&t.id);
            open.view.find = "zz".into();
            open.draw(Room { width: 390, height: 800, bar: 46 }, &mut |all: &[(&Words, Option<i32>)]| all.iter().map(|_| Size { width: 40, word: 20, height: 20, base: 15 }).collect());
            open.delete(&t.id);
            open.undo();
        }
        open.holds("");
        prop_assert!(began.elapsed().as_secs() < 2, "{:?}", began.elapsed());
    }
}
