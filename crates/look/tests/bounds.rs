//! That any look at all, over any space, is refused or drawn: never a panic,
//! never past the bound, and always with words that can be read.

mod common;
use common::*;
use look::colour::{contrast, Rgb, BLACK, WHITE};
use look::*;
use proptest::prelude::*;

/// Every word on a screen against what it stands on: 4.5 to 1 or more.
fn readable(s: &Screen, what: &str) {
    fn over(c: Rgb, veil: f32) -> Rgb {
        let f = |v: u8| (v as f32 * (1.0 - veil)).round() as u8;
        Rgb(f(c.0), f(c.1), f(c.2))
    }
    fn go(n: &Node, on: &[Rgb], what: &str) {
        let mut on = on.to_vec();
        if let Some(f) = n.fill {
            on = vec![Rgb::of(f)];
        }
        let check = |ink: Colour, name: &str| {
            for bg in &on {
                let c = contrast(Rgb::of(ink), *bg);
                assert!(c >= 4.5, "{what}: “{name}” has {c:.2} on {bg:?}");
            }
        };
        match &n.is {
            Is::Words(w) => {
                assert_eq!(n.fade, 1.0);
                check(w.colour, &w.text)
            }
            Is::Faces { faces, .. } => {
                for f in faces {
                    assert!(
                        contrast(Rgb::of(f.ink), Rgb::of(f.fill)) >= 4.5,
                        "{what}: a face"
                    );
                }
            }
            Is::Tick { edge, .. } => on
                .iter()
                .for_each(|bg| assert!(contrast(Rgb::of(*edge), *bg) >= 3.0, "{what}: a tick")),
            Is::Box(b) => {
                if let Some(p) = &b.behind {
                    on = vec![over(WHITE, p.veil), over(BLACK, p.veil)];
                }
                b.boxes.iter().for_each(|n| go(n, &on, what));
            }
            _ => {}
        }
    }
    go(&s.root, &[Rgb::of(s.paper)], what);
    let (t, paper) = (&s.theme, Rgb::of(s.paper));
    for (ink, on) in [
        (t.ink, paper),
        (t.soft, paper),
        (t.accent, paper),
        (t.on_strong, Rgb::of(t.strong)),
    ] {
        assert!(
            contrast(Rgb::of(ink), on) >= 4.5,
            "{what}: the window's own words"
        );
    }
}

const PAPERS: [&str; 8] = [
    "white", "cream", "mist", "tint", "deep", "night", "strong", "second",
];

/// A look with every fill in every fill, in one mood.
fn swatches(colour: &str, second: &str, paper: &str) -> String {
    let words = r#"{"text": "what"}, {"text": "what", "ink": "soft"}, {"text": "what", "ink": "colour"}, {"pill": "day"}, {"tick": "done"}, {"person": "who"}, {"progress": "done", "of": "x"}"#
        .replace(r#", {"progress": "done", "of": "x"}"#, "");
    let fills = ["card", "tint", "strong", "second", "ink", "person", "none"];
    let inner: Vec<String> = fills
        .iter()
        .map(|f| format!(r#"{{"column": [{words}], "fill": "{f}", "dim": "done"}}"#))
        .collect();
    let outer: Vec<String> = fills
        .iter()
        .map(|f| {
            format!(
                r#"{{"column": [{words}, {}], "fill": "{f}"}}"#,
                inner.join(",")
            )
        })
        .collect();
    format!(
        r#"{{"mood": {{"colour": "{colour}", "second": "{second}", "paper": "{paper}"}}, "home": {{"each": "chore", "show": {{"column": [{}]}}}}}}"#,
        outer.join(",")
    )
}

#[test]
fn words_can_be_read_in_many_colours() {
    let (doc, mut space) = space("chores");
    space.things.truncate(2);
    let steps = [0u8, 40, 80, 110, 128, 150, 190, 225, 255];
    let mut n = 0;
    for r in steps {
        for g in steps {
            for b in steps {
                let hex = |a, b, c| format!("#{a:02x}{b:02x}{c:02x}");
                let paper = PAPERS[n % 8];
                let look = swatches(&hex(r, g, b), &hex(g, b, 255 - r), paper);
                readable(
                    &draw(&look, &doc, &space, &View::default()),
                    &format!("{r} {g} {b} on {paper}"),
                );
                n += 1;
            }
        }
    }
}

#[test]
fn words_can_be_read_in_every_look_here() {
    for app in ["shopping", "chores", "recipes", "patterns"] {
        let (doc, space) = space(app);
        for n in 1..=3 {
            for paper in PAPERS {
                let mut look: serde_json::Value =
                    serde_json::from_str(&read(&format!("looks/{app}-{n}.json"))).unwrap();
                look["mood"]["paper"] = paper.into();
                for mut view in [View::default(), wide()] {
                    view.unfolded.insert("item".into());
                    readable(
                        &draw(&look.to_string(), &doc, &space, &view),
                        &format!("{app}-{n} on {paper}"),
                    );
                    view.opened = Some("t0".into());
                    let folds = [
                        "About",
                        "What you need",
                        "Stitches",
                        "The whole pattern",
                        "The pages",
                    ];
                    view.unfolded.extend(folds.map(|f| format!("~{f}")));
                    readable(
                        &draw(&look.to_string(), &doc, &space, &view),
                        &format!("{app}-{n} opened on {paper}"),
                    );
                }
            }
        }
    }
}

/// A thousand things in the heaviest look there may be, and a hundred
/// thousand: it stops at its bound, says how many it left out, and does so in
/// a time that has to do with the bound and not with the space.
#[test]
fn a_look_costs_no_more_than_its_bound() {
    let (doc, _) = space("shopping");
    let things = |n: usize| Space {
        name: "Many".into(),
        members: vec![],
        change: true,
        things: (0..n)
            .map(|i| Thing {
                id: format!("{i:06}"),
                kind: 1,
                within: String::new(),
                by: String::new(),
                time: i as i64,
                fields: vec![
                    (1, Value::Text(format!("Thing {i}"))),
                    (3, Value::Text(format!("Aisle {}", i % 40))),
                ],
            })
            .collect(),
        ..Space::default()
    };
    let heavy = format!(
        r#"{{"home": {{"each": "item", "group": "aisle", "head": {{"group": true}}, "show": {{"column": [{}]}}}}}}"#,
        vec![r#"{"text": "what"}"#; 490].join(",")
    );
    let look = Look::read(&heavy, &doc).unwrap();
    for n in [1_000, 100_000] {
        let s = look.draw(&doc, &things(n), &View::default());
        // one thing may be begun with one box left, and is then finished
        assert!(s.root.all().len() < 64_000, "{}", s.root.all().len());
        assert!(s.cut > 0);
        let shown = s.root.all().iter().filter(|n| n.thing.is_some()).count();
        assert_eq!(shown + s.cut, n);
        assert!(words(&s.root)
            .iter()
            .any(|w| w.ends_with("more are not shown")));
    }
    // and what people have is drawn whole
    let s = draw(
        &read("looks/shopping-1.json"),
        &doc,
        &things(5_000),
        &View::default(),
    );
    assert_eq!(s.cut, 0);
}

// ---- Looks nobody would write ----

fn field() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "what", "amount", "aisle", "got", "for", "order", "by", "name", "photo", "minutes",
        "words", "group", "nothing",
    ])
}

fn setting() -> impl Strategy<Value = (String, serde_json::Value)> {
    use serde_json::json;
    let word = prop::sample::select(vec![
        "card", "tint", "strong", "second", "ink", "person", "none", "below", "left", "wide",
        "square", "narrow", "broad", "centre", "apart", "words", "display", "tiny", "soft",
        "colour", "bar", "ring", "face", "away", "fold", "clock", "both", "today",
    ]);
    let name = prop::sample::select(vec![
        "pad", "gap", "grow", "fill", "corners", "line", "lift", "wrap", "most", "align", "spread",
        "width", "shape", "tall", "on", "as", "ink", "size", "lines", "columns", "numbers", "skip",
        "take", "done", "then", "sort", "down", "side", "dim", "unit", "only", "not",
    ]);
    (
        name,
        prop_oneof![
            word.prop_map(|w| json!(w)),
            (0..14i64).prop_map(|n| json!(n)),
            any::<bool>().prop_map(|b| json!(b)),
            field().prop_map(|f| json!(f))
        ],
    )
        .prop_map(|(k, v)| (k.to_owned(), v))
}

/// Boxes that are mostly right, so that many are read and drawn.
fn boxes() -> impl Strategy<Value = serde_json::Value> {
    use serde_json::json;
    let leaf = prop_oneof![
        field().prop_map(|f| json!({"text": f})),
        field().prop_map(|f| json!({"pill": f})),
        field().prop_map(|f| json!({"tick": f})),
        field().prop_map(|f| json!({"picture": f, "shape": "square"})),
        Just(json!({"person": "by"})),
        Just(json!({"people": true})),
        Just(json!({"count": "item", "after": " left", "not": {"got": true}})),
        Just(json!({"space": "name", "as": "huge"})),
        "\\PC{0,12}".prop_map(|s| json!({"say": s})),
    ];
    let more = |(mut b, set): (serde_json::Value, Vec<(String, serde_json::Value)>)| {
        for (k, v) in set {
            b.as_object_mut().unwrap().entry(k).or_insert(v);
        }
        b
    };
    leaf.prop_recursive(5, 60, 5, move |inner| {
        let many = prop::collection::vec(inner.clone(), 0..5);
        prop_oneof![
            many.clone().prop_map(|b| json!({"column": b})),
            many.clone().prop_map(|b| json!({"row": b})),
            (many.clone(), many).prop_map(|(a, b)| json!({"row": a, "wide": {"column": b, "gap": 3}})),
            (field(), inner.clone(), inner.clone()).prop_map(|(f, a, b)| json!({"when": f, "show": a, "else": b})),
            inner.clone().prop_map(|b| json!({"each": "item", "show": b, "done": "got", "then": "away"})),
            inner.clone().prop_map(|b| json!({"each": "item", "show": b, "group": "aisle", "head": {"group": true, "as": "title"}, "card": {"fill": "person", "pad": 2}})),
            inner.clone().prop_map(|b| json!({"each": "item", "show": b, "filter": ["aisle", "got", "by"]})),
            inner.clone().prop_map(|b| json!({"fold": "More", "show": b})),
            inner.clone().prop_map(|b| json!({"column": [b], "tap": "got"})),
            inner.clone().prop_map(|b| json!({"column": [b], "tap": "got", "does": "back"})),
            inner.clone().prop_map(|b| json!({"each": "item", "show": b, "take": 2})),
            inner.prop_map(|b| json!({"first": "item", "show": b})),
        ]
    })
    .prop_flat_map(move |b| (Just(b), prop::collection::vec(setting(), 0..2)).prop_map(more))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]

    #[test]
    fn a_random_look_is_refused_or_drawn_readably(b in boxes(), colour in 0u32..0x1000000, paper in 0..8usize, width in 0f32..2000.0, text in 0.5f32..3.0) {
        let (doc, space) = space("shopping");
        let look = serde_json::json!({"mood": {"colour": format!("#{colour:06x}"), "paper": PAPERS[paper]}, "home": b, "open": {"item": {"text": "what"}}});
        match Look::read(&look.to_string(), &doc) {
            Ok(l) => {
                let narrowed = vec![Narrow { kind: 1, field: 3, to: Value::Text("Dairy".into()) }];
                readable(&l.draw(&doc, &space, &View { width, text, narrowed, choosing: Some((1, BY)), ..View::default() }), "random")
            }
            Err(e) => prop_assert!(e.why.ends_with('.')),
        }
    }

    #[test]
    fn a_look_with_a_letter_changed_is_refused_or_drawn(n in 1..=3usize, at in 0..10_000usize, with in "\\PC") {
        let (doc, space) = space("shopping");
        let look = read(&format!("looks/shopping-{n}.json"));
        let mut all: Vec<char> = look.chars().collect();
        let at = at % all.len();
        all[at] = with.chars().next().unwrap();
        if let Ok(l) = Look::read(&all.into_iter().collect::<String>(), &doc) {
            l.draw(&doc, &space, &View::default());
        }
    }

    #[test]
    fn any_text_at_all(s in "\\PC{0,200}") {
        let _ = Look::read(&s, &document("shopping"));
    }
}

/// How often the random looks above are ones that can be read: enough to mean something.
#[test]
fn random_looks_are_often_whole() {
    use proptest::strategy::ValueTree;
    let mut run = proptest::test_runner::TestRunner::deterministic();
    let doc = document("shopping");
    let good = (0..500)
        .filter(|_| {
            Look::read(
                &serde_json::json!({"home": boxes().new_tree(&mut run).unwrap().current()})
                    .to_string(),
                &doc,
            )
            .is_ok()
        })
        .count();
    assert!(good > 50, "{good} of 500");
}
