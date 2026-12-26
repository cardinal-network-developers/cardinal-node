//! What comes back from a model, right, wrong and hostile.

use import::*;
use look::{Thing, Value};
use proptest::prelude::*;

const NOW: i64 = 1_798_000_000_000;

fn form(app: &str) -> Form {
    let all = look::library();
    let app = all.iter().find(|a| a.doc.name == app).unwrap();
    Form::of(&app.encoded).unwrap()
}

fn pages(many: u32) -> Pages {
    Pages {
        many,
        named: vec![],
    }
}

fn trial(name: &str) -> String {
    let at = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("trial")
        .join(name);
    std::fs::read_to_string(at).unwrap()
}

/// A pattern with these lines in it, whole.
fn rows(lines: &str) -> String {
    format!("[cardinal: Patterns]\n[pattern]\nname: Sock\n{lines}\n[end]")
}

fn patterns(text: &str) -> Answer {
    form("Patterns")
        .read(&[text])
        .unwrap_or_else(|e| panic!("{e}\n{text}"))
}

fn why(text: &str) -> String {
    let e = form("Patterns").read(&[text]).unwrap_err();
    assert!(e.mend.contains(&e.why));
    e.why
}

/// `name|words|repeat` of every row.
fn said(a: &Answer) -> Vec<String> {
    let all = a.things(&pages(9), NOW).things;
    let row = |t: &Thing| format!("{}|{}|{}", t.text(2), t.text(1), t.text(7));
    all.iter().filter(|t| t.kind == 2).map(row).collect()
}

#[test]
fn what_a_model_gave_in_the_trial_makes_what_is_on_the_pages() {
    for (name, many, repeats) in [
        ("scarf", 9, 1),
        ("hat", 38, 1),
        ("mittens", 153, 4),
        ("lace", 91, 2),
        ("whale", 64, 2),
        ("throw", 44, 3),
    ] {
        let a = patterns(&trial(&format!("{name}.answer.txt")));
        assert_eq!(said(&a).len(), many, "{name}");
        assert_eq!(a.repeats().len(), repeats, "{name}: {:?}", a.repeats());
        assert_eq!(
            (&a.go_on, a.odd.len(), a.passed_over.len()),
            (&None, 0, 0),
            "{name}: {:?}",
            a.odd
        );
        // and every row knows its page
        let all = a.things(&pages(3), NOW).things;
        assert!(
            all.iter().filter(|t| t.kind == 2).all(|t| t.has(10)),
            "{name}"
        );
        assert_eq!(all.iter().filter(|t| t.kind == 5).count(), 3, "{name}");
        // what was typed by hand from the page, without numbers left out
        assert!(
            patterns(&trial(&format!("{name}.truth.txt")))
                .odd
                .is_empty(),
            "{name}"
        );
    }
    for (n, recipes, things) in [(1, 1, 18), (2, 1, 13), (3, 2, 18)] {
        let a = form("Recipes")
            .read(&[&trial(&format!("card-{n}.answer.txt"))])
            .unwrap();
        let all = a.things(&pages(1), NOW).things;
        assert_eq!(all.iter().filter(|t| t.within.is_empty()).count(), recipes);
        assert_eq!(all.len(), things, "card {n}");
        // a recipe has no place for its card but as its picture
        assert_eq!(all[0].get(2), Some(&Value::File("page:1".into())));
    }
}

#[test]
fn repeats_are_laid_out_and_say_which_they_are() {
    let a = patterns(&rows(
        "[part: Leg]\n[row]\nname: Row 1\nwords: knit\n[repeat 3 times]\n[repeat twice]\n[row]\nname: Row 2\nwords: purl\n[end repeat]\n[row]\nname: Row 4\nwords: yo\n[end repeat]",
    ));
    let all = said(&a);
    assert_eq!(all.len(), 1 + 3 * (2 + 1));
    assert_eq!(all[0], "Row 1|knit|");
    assert_eq!(all[1], "Row 2|purl|Repeat 1 of 2, in repeat 1 of 3");
    assert_eq!(all[3], "Row 4|yo|Repeat 1 of 3, rows 2 to 4");
    assert_eq!(all[8], "Row 2|purl|Repeat 2 of 2, in repeat 3 of 3");
    assert_eq!(a.repeats(), ["Rows 2 to 4: 3 times", "Row 2: 2 times"]);
}

#[test]
fn several_in_one_line_are_several() {
    let a = patterns(&rows("[row]\nname: Rnds 8–10\nwords: k\n[row]\nname: Row 5\nwords: p\n[row]\nname: Edge\nwords: q"));
    assert_eq!(
        said(&a),
        ["Rnd 8|k|", "Rnd 9|k|", "Rnd 10|k|", "Row 5|p|", "Edge|q|"]
    );
}

/// The rows of an answer, and the parts a row has.
fn made(a: &Answer, kind: u64) -> Vec<Thing> {
    let all = a.things(&pages(9), NOW).things;
    all.into_iter().filter(|t| t.kind == kind).collect()
}

#[test]
fn until_goes_round_and_about_how_often_is_told_by_the_gauge() {
    let lines = "[part: Leg]\n[row]\nwords: Cast on 40\n[row]\nname: Row 1\nwords: k\n[repeat until it measures 30 cm]\n[row]\nname: Row 2\nwords: k\n[row]\nname: Row 3\nwords: p\n[end repeat]\n[row]\nwords: Cast off";
    let of = |t: &Thing| {
        (
            t.text(8).to_owned(),
            t.number(9),
            t.number(13),
            t.number(14),
        )
    };
    let none = (String::new(), None, None, None);
    let round = |laps| ("it measures 30 cm".to_owned(), Some(1), None, laps);
    let rows = made(&patterns(&rows(lines)), 2);
    let got: Vec<_> = rows.iter().map(of).collect();
    assert_eq!(
        got,
        [
            none.clone(),
            none.clone(),
            round(None),
            round(None),
            none.clone()
        ]
    );
    // 30 rows to 10 cm are 90 to 30 cm, one of them before it: 44 or 45 times 2
    let text = format!("[cardinal: Patterns]\n[pattern]\nname: Sock\ngauge: 20 sts and 30 rows = 10 cm\n{lines}\n[end]");
    assert_eq!(of(&made(&patterns(&text), 2)[2]), round(Some(45)));
    // two such bodies go round each by itself
    let two = "[repeat until it fits]\n[row]\nwords: k\n[end repeat]\n".repeat(2);
    let loops: Vec<_> = made(&patterns(&self::rows(&two)), 2)
        .iter()
        .map(|t| t.number(9))
        .collect();
    assert_eq!(loops, [Some(1), Some(2)]);
}

/// Two stitch patterns of 2 and 3 rows beside each other, given by reference.
const SIDE: &str = "[stitch pattern: Rib]\nrepeats: 2 rows\n[row]\nname: Row 1 (RS)\nwords: K1, p1, k1.\n[row]\nname: Row 2\nwords: P1, k1, p1.\n[end stitch pattern]\n\
[stitch pattern: Eyelet]\nrepeats: 4 rows\n[row]\nname: Row 1\nwords: K1, [yo, k2tog] 2 (3) times, k1.\n[row]\nname: Row 2 and all WS rows\nwords: Purl.\n[row]\nname: Row 3\nwords: Rep Row 1.\n[end stitch pattern]\n";

fn across(lines: &str) -> String {
    rows(&format!(
        "{SIDE}[part: Body]\n[row]\nwords: Cast on 17 sts.\n[across]\n{lines}\n[end across]"
    ))
}

const ACROSS: &str = "use: Rib, 3 stitches\nuse: Eyelet, 6 stitches, first number\nuse: Eyelet, 8 stitches, second number, called Wide eyelet";

#[test]
fn sections_side_by_side_are_joined_here() {
    let a = patterns(&across(&format!(
        "{ACROSS}\nuntil: it measures 20 cm\nending: Row 4 of Eyelet"
    )));
    assert!(a.odd.is_empty(), "{:?}", a.odd);
    let rows = made(&a, 2);
    let names: Vec<_> = rows
        .iter()
        .map(|t| format!("{}|{}|{}|{}", t.text(2), t.text(1), t.text(4), t.text(5)))
        .collect();
    assert_eq!(
        names,
        [
            "|Cast on 17 sts.||",
            "Row 1|Rib 1, Eyelet 1, Wide eyelet 1|right side|17 stitches",
            // and back the other way
            "Row 2|Wide eyelet 2, Eyelet 2, Rib 2|wrong side|17 stitches",
            "Row 3|Rib 1, Eyelet 3, Wide eyelet 3|right side|17 stitches",
            "Row 4|Wide eyelet 4, Eyelet 4, Rib 2|wrong side|17 stitches",
        ]
    );
    assert_eq!(
        rows[1].text(8),
        "it measures 20 cm, ending with Row 4 of Eyelet (here Row 4)"
    );
    let all = made(&a, 6);
    let parts = |row: usize| -> Vec<String> {
        let mine = all.iter().filter(|t| t.within == rows[row].id);
        mine.map(|t| format!("{}|{}|{}|{}", t.text(2), t.text(8), t.text(1), t.text(3)))
            .collect()
    };
    // which of its own rows each is on, its own number of the two, and "Rep Row 1" in full
    assert_eq!(
        parts(3),
        [
            "Rib|Row 1|K1, p1, k1.|3 stitches",
            "Eyelet|Row 3|K1, [yo, k2tog] 2 times, k1.|6 stitches",
            "Wide eyelet|Row 3|K1, [yo, k2tog] 3 times, k1.|8 stitches",
        ]
    );
    assert_eq!(parts(4)[0], "Wide eyelet|Row 4|Purl.|8 stitches");
}

#[test]
fn in_the_round_no_row_goes_back() {
    let a = patterns(&across(&format!("{ACROSS}\nrows: 6\nworked: in the round")));
    let rows = made(&a, 2);
    assert_eq!((rows.len(), rows[6].text(2)), (7, "Round 6"));
    assert_eq!(
        (rows[2].text(1), rows[2].text(4)),
        ("Rib 2, Eyelet 2, Wide eyelet 2", "")
    );
    assert!(!rows[1].has(9));
}

#[test]
fn rows_of_one_stitch_pattern_are_rows() {
    let a = patterns(&across("use: Rib, 17 stitches\nrows: 3"));
    let rows = made(&a, 2);
    let got: Vec<_> = rows[1..].iter().map(|t| (t.text(2), t.text(1))).collect();
    assert_eq!(
        got,
        [
            ("Row 1", "K1, p1, k1."),
            ("Row 2", "P1, k1, p1."),
            ("Row 3", "K1, p1, k1.")
        ]
    );
    assert!(made(&a, 6).is_empty());
}

#[test]
fn words_that_only_point_at_a_stitch_pattern_are_its_rows() {
    for lines in [
        "[part: Edge]\n[repeat 3 times]\n[row]\nwords: Work in Rib.\n[end repeat]",
        "[part: Edge]\n[row]\nwords: Work 3 rows in rib",
    ] {
        let rows = made(&patterns(&rows(&format!("{SIDE}{lines}"))), 2);
        let got: Vec<_> = rows
            .iter()
            .map(|t| (t.text(2), t.text(1), t.text(3)))
            .collect();
        assert_eq!(
            got,
            [
                ("Row 1", "K1, p1, k1.", "Edge"),
                ("Row 2", "P1, k1, p1.", "Edge"),
                ("Row 3", "K1, p1, k1.", "Edge")
            ]
        );
    }
    // what says more, or points at nothing that was given, stays as it is
    for more in [
        "words: Work 3 rows in Rib\nnote: with blue",
        "words: Work 3 rows in moss stitch",
    ] {
        assert_eq!(
            made(&patterns(&rows(&format!("{SIDE}[row]\n{more}"))), 2).len(),
            1
        );
    }
}

#[test]
fn what_does_not_add_up_is_told_and_keeps_nobody_out() {
    let odd = |text: &str| patterns(text).odd;
    let wide = odd(&across(&format!("{ACROSS}\nuse: Rib, 3 stitches\nrows: 4")));
    assert_eq!(wide, ["The sections beside each other are 20 stitches together, and there are 17 on the needle."]);
    let which = across("use: Rib, 3 stitches\nuse: Eyelet, 14 stitches\nrows: 4");
    assert_eq!(odd(&which).len(), 1, "{:?}", odd(&which));
    // a row with one stitch wrong
    let typo = across(&format!("{ACROSS}\nrows: 4")).replace("K1, p1, k1.", "K1, p1, k2.");
    assert_eq!(
        odd(&typo),
        ["Row 1 of Rib is over 4 stitches by its words, and its section has 3."]
    );
    // and words nobody here knows are let be
    let strange = across(&format!("{ACROSS}\nrows: 4"))
        .replace("K1, p1, k1.", "Wrap the bobble (see page 4).");
    assert!(odd(&strange).is_empty());
    let gone =
        across(&format!("{ACROSS}\nrows: 4")).replace("name: Row 2 and all WS rows", "name: Row 2");
    let a = patterns(&gone);
    assert_eq!(a.odd, ["Eyelet has no words for its row 4."]);
    assert!(made(&a, 6)
        .iter()
        .any(|t| t.text(1) == "Eyelet 4: look at the page"));
    // which is what the model is asked to look at again
    let again = a.look_again().unwrap();
    assert!(again.contains("- Eyelet has no words for its row 4.\n"));
    let late = "[part: Edge]\n[row]\nname: Row 1\nwords: k\n[row]\nwords: Cast on 9 sts\n";
    assert_eq!(
        odd(&rows(late)),
        ["9 stitches are cast on only after a row of the same part."]
    );
    assert_eq!(patterns(&rows("[row]\nwords: k")).look_again(), None);
}

#[test]
fn sections_that_cannot_be_joined_say_why() {
    let no = |l: &str| why(&across(l));
    assert!(no("use: Cable, 3 stitches\nrows: 2").contains("there is none of"));
    assert!(no("rows: 2").contains("no “use:” line"));
    assert!(no("use: Rib, 3 stitches").contains("needs “rows:” or “until:”"));
    assert!(no("use: Rib\nrows: 90000").contains("more than 5000 rows"));
    assert!(no(&("use: Rib\n".repeat(61) + "rows: 1")).contains("more than 60 sections"));
    // 997 and 991 rows begin together again after a million
    let long = |n: u32| {
        format!("[stitch pattern: S{n}]\nrepeats: {n} rows\n[row]\nname: Row 1\nwords: k\n[end stitch pattern]\n")
    };
    let text = rows(&format!(
        "{}{}[across]\nuse: S997\nuse: S991\nuntil: it fits\n[end across]",
        long(997),
        long(991)
    ));
    assert!(why(&text).contains("after more than 5000 rows"));
    let many = "use: Rib\n".repeat(60) + "rows: 2000";
    assert!(no(&many).ends_with("things, and 5000 is the most."));
}

#[test]
fn what_is_made_twice_is_two_parts() {
    let a = patterns(&rows("[repeat 2 times]\n[part: Fin]\n[row]\nwords: k\n[repeat 2 times]\n[row]\nwords: p\n[end repeat]\n[end repeat]"));
    let all = a.things(&pages(0), NOW).things;
    let got: Vec<_> = all
        .iter()
        .filter(|t| t.kind == 2)
        .map(|t| format!("{}|{}", t.text(3), t.text(7)))
        .collect();
    assert_eq!(
        got,
        [
            "Fin, 1 of 2|",
            "Fin, 1 of 2|Repeat 1 of 2",
            "Fin, 1 of 2|Repeat 2 of 2",
            "Fin, 2 of 2|",
            "Fin, 2 of 2|Repeat 1 of 2",
            "Fin, 2 of 2|Repeat 2 of 2"
        ]
    );
}

#[test]
fn what_stands_around_the_form_does_no_harm() {
    let bare = rows("[row]\nwords: *k2, p2; rep from * to end\nnote: 9½\" long");
    let want = said(&patterns(&bare));
    for text in [
        format!("Of course! Here is your pattern:\n\n```\n{bare}\n```\nI hope that helps. [Let me know]!"),
        format!("```text\n{bare}\n```"),
        format!("```\n{bare}"),
        bare.replace('\n', "\r\n"),
        bare.replace('\n', "\n\n"),
        bare.replace('[', "\\[").replace(']', "\\]"),
        format!("\u{feff}  {}", bare.replace(": ", ":\u{a0}")),
        bare.replace("[row]", "**[row]**").replace("words:", "**words:**"),
        format!("Here is an example of the form:\n```\n[example]\n```\nand the answer:\n```\n{bare}\n```"),
        bare.replace("; rep from", ";\nrep from"),
    ] {
        assert_eq!(said(&patterns(&text)), want, "{text}");
    }
    let inch = patterns(&bare).things(&pages(0), NOW).things;
    assert_eq!(inch[1].text(6), "9½\" long");
    let curly = patterns(&rows("[row]\nwords: “k2”, isn’t it"));
    assert_eq!(said(&curly), ["|“k2”, isn’t it|"]);
}

#[test]
fn one_that_was_cut_off_goes_on() {
    let whole = trial("mittens.answer.txt");
    let want = said(&patterns(&whole));
    let f = form("Patterns");
    let lines: Vec<&str> = whole.lines().collect();
    for at in [20, 61, 140] {
        // in the middle of a line, and the rest from the line before
        let half = &lines[at][..lines[at].len() / 2];
        let first = format!("{}\n{half}", lines[..at].join("\n"));
        let a = f.read(&[&first]).unwrap();
        let go_on = a.go_on.expect("it was cut off");
        assert!(go_on.contains(lines[at - 1]), "{go_on}\n{}", lines[at - 1]);
        for from in [at, at - 1, at - 3] {
            let rest = format!("Here is the rest:\n```\n{}", lines[from..].join("\n"));
            let a = f.read(&[&first, &rest]).unwrap();
            assert_eq!(a.go_on, None);
            assert_eq!(said(&a), want, "cut at {at}, on from {from}");
            // copied out of a chat window, which leaves the fences behind
            let rest = format!("Here is the rest:\n\n{}", lines[from..].join("\n"));
            let a = f.read(&[&first, &rest]).unwrap();
            assert_eq!(said(&a), want, "cut at {at}, on from {from}, no fence");
        }
        // it began again, for all that it was told
        assert_eq!(said(&f.read(&[&first, &whole]).unwrap()), want);
    }
}

#[test]
fn the_text_for_the_ai_is_not_its_answer() {
    let whole = trial("mittens.answer.txt");
    let f = form("Patterns");
    let q = f.question("size M");
    let e = f.read(&[&q]).unwrap_err();
    assert!(e.why.contains("not its answer") && e.mend.is_empty());
    // all of a conversation, with both in it
    let all = format!("You said:\n{q}\nIt said:\n```\n{whole}\n```\n");
    let want = said(&patterns(&whole));
    assert_eq!(said(&f.read(&[&all]).unwrap()), want);
}

#[test]
fn what_is_not_taken_in_is_told() {
    let a = patterns(&rows("[row]\nwords: k\ncolour: blue\n[unsure: Row 3, the number is blurred]\nnote: x\n[yarn]\nwhat: wool\n[row]\nname: Row 9"));
    assert_eq!(a.unsure, ["Row 3, the number is blurred"]);
    assert_eq!(a.passed_over.len(), 4, "{:?}", a.passed_over);
    assert_eq!(said(&a), ["|k|"]);
    let laid = patterns(&rows("[page: 7]\n[row]\nwords: k")).things(&pages(2), NOW);
    assert_eq!(laid.missing, ["There is no page 7."]);
}

#[test]
fn a_row_left_out_and_a_repeat_too_short_are_seen() {
    let odd = |l: &str| patterns(&rows(l)).odd;
    let row = |n: &str| format!("[row]\nname: {n}\nwords: k\n");
    let gap = odd(&(row("Row 1") + &row("Row 2") + &row("Row 5")));
    assert_eq!(
        gap,
        ["Rows 3 to 4 may be missing: after Row 2 comes Row 5."]
    );
    // "repeat rows 5 to 10 three more times" taken for three times
    let short = odd(&format!(
        "[repeat 3 times]\n{}[end repeat]\n{}",
        row("Rows 5 to 10"),
        row("Row 29")
    ));
    assert_eq!(
        short,
        ["After rows 5 to 10, 3 times, comes Row 29. With 4 times it would fit."]
    );
    let right = odd(&format!(
        "[repeat 4 times]\n{}[end repeat]\n{}",
        row("Rows 5 to 10"),
        row("Row 29")
    ));
    assert!(
        right.is_empty()
            && odd(&(row("Row 6 and all even rows to 16") + &row("Row 17"))).is_empty()
    );
}

#[test]
fn what_cannot_be_taken_in_says_why() {
    let row = "[row]\nwords: k\n";
    assert_eq!(
        why("I cannot read that PDF, sorry."),
        "There is nothing in it that is in the form for Patterns."
    );
    assert_eq!(
        why("[cardinal: Recipes]\n[recipe]\nname: Pie\n[end]"),
        "This is for Recipes, and not for Patterns."
    );
    assert_eq!(
        why("[cardinal: Patterns]\n[row]\nwords: k\n[end]"),
        "A [row] stands before any [pattern] it could belong to."
    );
    assert_eq!(
        why(&rows(&format!("[repeat 1000000 times]\n{row}[end repeat]"))),
        "A repeat is from 1 to 1000 times."
    );
    assert_eq!(
        why(&rows(&format!("[repeat 0 times]\n{row}[end repeat]"))),
        "A repeat is from 1 to 1000 times."
    );
    assert_eq!(
        why(&rows(&format!("[repeat 2 times]\n{row}"))),
        "A [repeat] has no [end repeat]."
    );
    let deep = |n: usize, times: u32| {
        rows(&format!(
            "{}{row}{}",
            format!("[repeat {times} times]\n").repeat(n),
            "[end repeat]\n".repeat(n)
        ))
    };
    assert_eq!(
        why(&deep(9, 1)),
        "Repeats may stand 8 deep in each other, and no more."
    );
    assert!(why(&deep(8, 1000)).ends_with("things, and 5000 is the most."));
    assert!(why(&rows(
        &"[repeat 5 times]\n[row]\nname: Rows 1 to 999\nwords: k\n[end repeat]\n".repeat(2)
    ))
    .contains("things"));
    let until = "[repeat until it fits]\n";
    assert!(why(&rows(&format!(
        "{until}{until}{row}[end repeat]\n[end repeat]"
    )))
    .starts_with("One repeat until"));
    assert!(why(&rows(
        "[repeat 2 times]\n[material]\nwhat: wool\n[end repeat]"
    ))
    .starts_with("A [material] stands in a repeat"));
    assert!(
        why(&rows(&format!("[row]\nwords: {}", "k ".repeat(3000)))).contains("longer than 4000")
    );
    let long = "é".repeat(3900);
    let long = format!("[row]\nwords: {long}\nnote: {long}\nside: {long}\n");
    let much = rows(&format!("[repeat 1000 times]\n{long}[end repeat]"));
    assert!(why(&much).contains("more text than a book"));
    assert!(why(&"x\n".repeat(600_000)).contains("megabyte"));
}

/// An application nobody has thought of yet: no hint in it, and it is asked
/// for and read like any other.
#[test]
fn any_application_can_be_asked_for() {
    let doc = r#"{"name": "Books", "sentence": "What we have read.", "words": "Book, title: what it is called.", "kinds": [
        {"kind": 1, "name": "book", "within": [0], "fields": [
            {"key": 1, "name": "title", "type": "text"}, {"key": 2, "name": "pages", "type": "integer"},
            {"key": 3, "name": "read on", "type": "time"}, {"key": 4, "name": "cover", "type": "file"},
            {"key": 5, "name": "lent to", "type": "member"}]}]}"#;
    let (_, encoded) = look::Document::written(doc).unwrap();
    let f = Form::of(&encoded).unwrap();
    let q = f.question("");
    assert!(
        q.contains("[book]\n  title: text, always given\n  pages: a whole number"),
        "{q}"
    );
    assert!(!q.contains("lent to") && !q.contains("REPEATS"), "{q}");
    let a = f.read(&["[cardinal: Books]\n[book]\ntitle: Emma\npages: about 400\nread on: 2026-12-24\ncover: emma.jpg\n[book]\ntitle: Persuasion\npages: 249\n[end]"]).unwrap();
    assert_eq!(a.passed_over, ["Pages: “about 400” is not a whole number."]);
    let laid = a.things(
        &Pages {
            many: 0,
            named: vec!["emma.jpg".into()],
        },
        NOW,
    );
    assert_eq!(laid.things.len(), 2);
    assert_eq!(
        laid.things[0].get(4),
        Some(&Value::File("file:emma.jpg".into()))
    );
    assert_eq!(laid.things[1].get(2), Some(&Value::Number(249)));
    assert!(a.things(&pages(0), NOW).missing[0].contains("emma.jpg"));
    // the lists and chores that come along too
    for a in look::library() {
        assert!(
            Form::of(&a.encoded).is_some_and(|f| f.question("").len() < 9000),
            "{}",
            a.doc.name
        );
    }
}

#[test]
fn a_choice_is_one_of_them_and_a_day_a_day() {
    let doc = r#"{"name": "Meals", "sentence": "What there is to eat.", "words": "Meal: one of a day.", "kinds": [
        {"kind": 1, "name": "meal", "within": [0], "fields": [
            {"key": 1, "name": "which", "type": "text", "choices": ["Lunch", "Dinner"]}, {"key": 2, "name": "day", "type": "day"},
            {"key": 3, "name": "from", "type": "text", "choices": ["Home", "A friend"]}, {"key": 4, "name": "dish", "type": "text"}]}]}"#;
    let (_, encoded) = look::Document::written(doc).unwrap();
    let f = Form::of(&encoded).unwrap();
    let q = f.question("");
    for line in [
        "  which: one of these, as it stands here: Lunch | Dinner. Always given\n",
        "  day: a day, as 2026-12-24\n",
        "  from: one of these, as it stands here: Home | A friend\n",
    ] {
        assert!(q.contains(line), "{line}: {q}");
    }
    let a = f.read(&["[cardinal: Meals]\n[meal]\nwhich: dinner\nday: 1969-12-31\nfrom: **A friend**\nof ours\ndish: Soup\nand bread\n[meal]\nwhich: Lunch\nday: Friday\nfrom: Uncle\n[meal]\nwhich: Supper\n[end]"]).unwrap();
    let laid = a.things(&pages(0), NOW);
    let text = |t: &str| Some(Value::Text(t.into()));
    let of = |n: usize, key| laid.things[n].get(key).cloned();
    assert_eq!(laid.things.len(), 2);
    assert_eq!(
        (of(0, 1), of(0, 2)),
        (text("Dinner"), Some(Value::Number(-1)))
    );
    assert_eq!(
        (of(0, 3), of(0, 4)),
        (text("A friend"), text("Soup and bread"))
    );
    assert_eq!((of(1, 1), of(1, 2), of(1, 3)), (text("Lunch"), None, None));
    assert_eq!(
        a.passed_over,
        [
            "“of ours”: a meal has no such field.",
            "Day: “Friday” is not a day, such as 2026-12-24.",
            "From: “Uncle” is none of Home, A friend.",
            "Which: “Supper” is none of Lunch, Dinner.",
            "One thing has nothing in it that says what it is.",
        ]
    );
}

#[test]
fn the_text_holds_nothing_but_what_was_given_and_the_document() {
    let f = form("Patterns");
    let (without, with) = (f.question(""), f.question("Size M\nplease"));
    assert!(without.contains("ask me and wait") && !with.contains("ask me and wait"));
    assert!(with.contains("- I want: Size M please\n"));
    assert!(!without.contains("http") && !without.contains("done:"));
    assert_eq!(without, f.question("  "));
    // what is ours to write is not asked for
    for ours in [
        "\n  repeat:",
        "\n  until:",
        "\n  loop:",
        "\n  lap:",
        "\n  laps:",
        "\n  mine:",
        "\n  page:",
        "\n  order:",
        "\n  finished:",
    ] {
        assert!(!without.contains(ours), "{ours}");
    }
}

// ---- A package ----

/// A zip of these, stored or packed.
fn zip(all: &[(&str, &[u8])], packed: bool) -> Vec<u8> {
    let (mut out, mut list) = (Vec::new(), Vec::new());
    let le = |n: usize, w: usize| (0..w).map(|i| (n >> (8 * i)) as u8).collect::<Vec<u8>>();
    for (name, b) in all {
        let data = if packed {
            miniz_oxide::deflate::compress_to_vec(b, 6)
        } else {
            b.to_vec()
        };
        let how = if packed { 8 } else { 0 };
        let same = [
            le(20, 2),
            le(0, 2),
            le(how, 2),
            le(0, 4),
            le(0, 4),
            le(data.len(), 4),
            le(b.len(), 4),
            le(name.len(), 2),
            le(0, 2),
        ]
        .concat();
        list.extend(
            [
                b"PK\x01\x02".to_vec(),
                le(20, 2),
                same.clone(),
                le(0, 2),
                le(0, 2),
                le(0, 2),
                le(0, 4),
                le(out.len(), 4),
                name.as_bytes().to_vec(),
            ]
            .concat(),
        );
        out.extend([b"PK\x03\x04".to_vec(), same, name.as_bytes().to_vec(), data].concat());
    }
    let at = out.len();
    let end = [
        b"PK\x05\x06".to_vec(),
        le(0, 4),
        le(all.len(), 2),
        le(all.len(), 2),
        le(list.len(), 4),
        le(at, 4),
        le(0, 2),
    ]
    .concat();
    out.extend([list, end].concat());
    out
}

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nand more";

#[test]
fn a_package_is_an_answer_and_its_pictures() {
    for packed in [false, true] {
        let z = zip(
            &[
                ("out/", b""),
                ("out/answer.txt", "[end] é".as_bytes()),
                ("../../sock.png", PNG),
                ("notes.txt", b"no"),
                ("run.sh", b"#!"),
            ],
            packed,
        );
        assert!(package::is_zip(&z));
        let p = package::open(&z).unwrap();
        assert_eq!(p.answer, "[end] é");
        assert_eq!(p.pictures, [("sock.png".to_owned(), PNG.to_vec())]);
    }
    let no = |b: &[u8]| package::open(b).unwrap_err();
    assert_eq!(
        no(&zip(&[("a.png", PNG)], true)),
        "There is no answer.txt in that zip."
    );
    assert!(no(&zip(
        &[("a.png", PNG), ("b/a.png", PNG), ("answer.txt", b"x")],
        true
    ))
    .starts_with("There are two pictures"));
    // one that is far larger than it says, and one that says so
    let bomb = vec![0u8; 70 * 1024 * 1024];
    let mut z = zip(&[("answer.txt", &bomb)], true);
    assert!(no(&z).contains("larger than 64 MB"));
    let at = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    z[at + 24..at + 28].copy_from_slice(&[10, 0, 0, 0]);
    assert_eq!(no(&z), "That zip file is broken.");
    let many: Vec<(String, &[u8])> = (0..301).map(|i| (format!("{i}.png"), PNG)).collect();
    let many: Vec<(&str, &[u8])> = many.iter().map(|(n, b)| (n.as_str(), *b)).collect();
    assert!(no(&zip(&many, false)).starts_with("There are 301 files"));
}

// ---- By machine ----

fn line() -> impl Strategy<Value = String> {
    let some = |all: &'static [&'static str]| prop::sample::select(all).prop_map(str::to_owned);
    prop_oneof![
        6 => some(&["[row]", "[pattern]", "[material]", "[stitch]", "[end repeat]", "[repeat 3 times]", "[repeat until it fits]", "[stitch pattern: Rib]", "[end stitch pattern]", "[across]", "[end across]", "[end]", "[cardinal: Patterns]", "```"]),
        2 => some(&["[repeat 1000 times]", "[repeat -1 times]", "[repeat]", "[page: 2]", "[page: 99999999999]", "[page]", "[part: X]", "[part:]", "[unsure]", "[", "]", "[]", "\\[row\\]", ":", "…", "[repeat until ]"]),
        6 => some(&["use: Rib", "use: Rib, 3 stitches, second number", "rows: 4", "until: it fits", "repeats: 8 rows", "ending: Row 2 of Rib", "words: Rep Row 3", "name: Row 2 and all WS rows", "words: K1 (2), p2", "name: Row 3", "name: Rows 1 to 900", "words: k2", "what: wool", "short: k", "name: Sock", "photo: 1", "photo: x.png", "count: 3"]),
        1 => "(name|words|photo): \\PC{0,30}",
        1 => "\\PC{0,30}",
        1 => "\\[\\PC{0,20}\\]",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, ..ProptestConfig::default() })]

    #[test]
    fn any_lines_are_read_or_refused_and_stay_within_bounds(lines in prop::collection::vec(line(), 0..60), cut in 0usize..60) {
        let f = form("Patterns");
        let mut all = vec!["[cardinal: Patterns]".to_owned(), "[pattern]".into(), "name: Sock".into()];
        all.extend(lines);
        let (a, b) = all.split_at(cut.min(all.len()));
        for parts in [vec![all.join("\n")], vec![a.join("\n"), b.join("\n")]] {
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            match f.read(&parts) {
                Ok(a) => {
                    let laid = a.things(&pages(3), NOW);
                    prop_assert!(laid.things.len() as u64 <= MOST_THINGS + 3 * 60);
                    // each stands in one before it, of a kind it may stand in
                    let kinds: std::collections::HashMap<&str, u64> = laid.things.iter().map(|t| (t.id.as_str(), t.kind)).collect();
                    prop_assert_eq!(kinds.len(), laid.things.len());
                    for t in &laid.things {
                        let k = f.doc.kind(t.kind).unwrap();
                        let within = if t.within.is_empty() { 0 } else { kinds[t.within.as_str()] };
                        prop_assert!(k.within.contains(&within));
                        prop_assert!(t.fields.iter().all(|(key, _)| k.fields.iter().any(|f| f.key == *key)));
                        prop_assert!(t.fields.iter().all(|(_, v)| !matches!(v, Value::Yes(_) | Value::Member(_))));
                    }
                    a.summary(&laid);
                    a.repeats();
                }
                Err(e) => prop_assert!(e.why.ends_with('.')),
            }
        }
    }

    #[test]
    fn any_text_at_all(s in "\\PC{0,400}") {
        for app in ["Patterns", "Recipes"] {
            let _ = form(app).read(&[&s]);
        }
    }

    #[test]
    fn a_good_answer_with_a_letter_changed(at in any::<usize>(), to in any::<char>(), n in 0usize..6) {
        let text = trial(&format!("{}.answer.txt", ["scarf", "hat", "mittens", "lace", "whale", "throw"][n]));
        let mut all: Vec<char> = text.chars().collect();
        let at = at % all.len();
        all[at] = to;
        if let Ok(a) = form("Patterns").read(&[&all.into_iter().collect::<String>()]) {
            a.things(&pages(2), NOW);
        }
    }

    #[test]
    fn a_broken_package_never_panics(at in any::<usize>(), to in any::<u8>(), cut in any::<usize>()) {
        let mut z = zip(&[("answer.txt", b"[end]"), ("a.png", PNG)], true);
        let at = at % z.len();
        z[at] = to;
        let _ = package::open(&z);
        let _ = package::open(&z[..cut % z.len()]);
    }

    #[test]
    fn any_bytes_as_a_package(b in prop::collection::vec(any::<u8>(), 0..300)) {
        let _ = package::open(&b);
        let _ = package::open(&[&b[..], b"PK\x05\x06", &b[..]].concat());
    }
}
