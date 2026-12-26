//! The steps of a folder (`basics/import.md`, "A folder at once"): what an agent
//! gave in trials, right and wrong, on made-up patterns.

use import::held::Pages as Held;
use import::steps::{About, Fault, Piece};
use import::Form;

fn form() -> Form {
    let all = look::library();
    let app = all.iter().find(|a| a.doc.name == "Patterns").unwrap();
    Form::of(&app.encoded).unwrap()
}

fn piece(pages: &[u32]) -> Piece {
    Piece {
        line: 1,
        form: 0,
        name: "Sock".into(),
        pages: pages.to_vec(),
        shared: Vec::new(),
    }
}

fn held(pages: &[&str]) -> Held {
    let mut h = Held::default();
    for (n, t) in (1..).zip(pages) {
        h.add(0, n, t);
    }
    h
}

fn about(pages: &[&str], text: &str) -> (About, Vec<Fault>) {
    let its: Vec<u32> = (1..).take(pages.len()).collect();
    form().about(&piece(&its), text, &mut held(pages))
}

const ONE: &str = "[pattern]\nname: Sock\nsize: 4 years\ncolumn: 2\n[part: Whole]\npages: 1\n[end]";

/// What is wrong with the rows of a pattern of one part.
fn rows(page: &str, text: &str) -> Vec<String> {
    let f = form();
    let title = format!("Sock. Size: 4 years.\n{page}");
    let (a, wrong) = about(&[&title], ONE);
    assert!(wrong.is_empty(), "{wrong:?}");
    let text = format!("{text}\n[end]");
    let (_, wrong) = f.rows(
        &piece(&[1]),
        &a,
        &a.parts[0],
        &text,
        &[],
        &mut held(&[&title]),
    );
    wrong.into_iter().map(|f| f.what).collect()
}

/// What is wrong with all of it, for the agent, and for the person.
fn whole(page: &str, text: &str) -> (Vec<String>, Vec<String>) {
    let f = form();
    let title = format!("Sock. Size: 4 years.\n{page}");
    let (a, _) = about(&[&title], ONE);
    let mut h = held(&[&title]);
    let text = format!("{text}\n[end]");
    let (r, _) = f.rows(&piece(&[1]), &a, &a.parts[0], &text, &[], &mut h);
    let j = f.join(&[1], &a, &[Some(r)]);
    let answer = f.read(&[&j.text]).unwrap();
    let all = f.whole(&answer, &mut held(&[&title]), None, &[]);
    let (person, agent): (Vec<Fault>, _) = all.into_iter().partition(|f| f.person);
    let what = |v: Vec<Fault>| v.into_iter().map(|f| f.what).collect();
    (what(agent), what(person))
}

fn none(wrong: &[String]) {
    assert!(wrong.is_empty(), "{wrong:?}");
}

const SIZED: &str = "Cast on 74 (82, 90) sts.\nNext row: Cast off 4 sts, k to end. 70 (78, 86) sts.\n\
    Work 28 (32, 36) rows in garter stitch.\nNext row: K16 (19, 22), cast off the middle 26 (28, 30) \
    sts, k to end.";

#[test]
fn the_numbers_of_one_size_are_right_and_of_another_are_told() {
    let right = "Cast on 82 sts.\nNext row: Cast off 4 sts, k to end. (78 sts)\n\
                 [repeat 32 times]\nWork in garter stitch.\n[end repeat]\n\
                 Next row: K19, cast off the middle 28 sts, k to end.";
    none(&rows(SIZED, right));
    let wrong = rows(SIZED, &right.replace("(78 sts)", "(70 sts)"));
    assert_eq!(wrong.len(), 1, "{wrong:?}");
    assert!(
        wrong[0].contains("70 (78, 86)") && wrong[0].contains("it is 78"),
        "{wrong:?}"
    );
    let all = rows(SIZED, &right.replace("on 82 sts", "on 74 (82, 90) sts"));
    assert!(
        all[0].contains("all sizes") && all[0].contains("it is 82"),
        "{all:?}"
    );
}

#[test]
fn which_of_the_numbers_a_size_has_is_asked_for() {
    let (a, wrong) = about(&[SIZED], &ONE.replace("column: 2\n", ""));
    assert!(
        a.column.is_none() && wrong.iter().any(|f| f.what.contains("for 3 sizes")),
        "{wrong:?}"
    );
    let (a, wrong) = about(&[SIZED], &ONE.replace("column: 2", "column: 4"));
    assert!(a.column.is_none() && !wrong.is_empty());
    let (a, wrong) = about(
        &["Sock, 4 years.\nCast on 80 sts."],
        &ONE.replace("column: 2\n", ""),
    );
    assert!(a.column.is_none() && wrong.is_empty(), "{wrong:?}");
    assert!(form()
        .ask_rows(&piece(&[1]), &about(&[SIZED], ONE).0, &a.parts[0], "", None)
        .contains("Always the second"));
}

/// Both came to the person unmarked in a trial.
#[test]
fn what_a_repeat_goes_on_to_and_even_rows_are_looked_at() {
    let page = "Cast on 42 (46, 50) sts.\nRow 1 (RS): Knit.\nRow 2: K2, m1, k to end.\nRep rows 1 \
                and 2 until there are 56 (62, 68) sts.\nCast off 10 (12, 14) sts.";
    let right = "Cast on 46 sts.\n[repeat until there are 62 sts]\nRow 1 (RS): Knit.\nRow 2: K2, \
                 m1, k to end.\n[end repeat]\nCast off 12 sts.";
    none(&rows(page, right));
    let wrong = rows(page, &right.replace("62", "68"));
    assert!(
        wrong.len() == 1 && wrong[0].contains("it is 62"),
        "{wrong:?}"
    );
    let wrong = rows(page, &right.replace("62", "64"));
    assert!(
        wrong.len() == 1 && wrong[0].contains("does not stand on the page"),
        "{wrong:?}"
    );

    let page =
        "Cast on 35 sts.\nRows 1–4: K12, work the 11 sts of the chart, k12. On even rows K3, \
                p to last 3 sts, k3.\nCast off.";
    let row = "K12, work the 11 sts of the chart, k12.";
    let wrong = rows(
        page,
        &format!(
            "Cast on 35 sts.\nRows 1–4: {row}\nOn even rows K3, p to last 3 sts, k3.\nCast off."
        ),
    );
    assert!(
        wrong.iter().any(|w| w.contains("no step of its own")),
        "{wrong:?}"
    );
}

const TOP: &str = "Cast on 40 sts.\nRnd 33: *K1, ssk, k14, k2tog, k1; rep from * once more. 36 sts.\n\
    Rnd 34: Knit.\nRep these 2 rnds 3 more times, with 2 sts fewer between ssk and k2tog each time.";

#[test]
fn rows_that_were_worked_out_are_no_mistake() {
    let right =
        "Cast on 40 sts.\nRnd 33: *K1, ssk, k14, k2tog, k1; rep from * once more. (36 sts)\n\
                 Rnd 34: Knit.\nRnd 35: *K1, ssk, k12, k2tog, k1; rep from * once more. (32 sts)\n\
                 Rnd 36: Knit.\nRnd 37: *K1, ssk, k10, k2tog, k1; rep from * once more. (28 sts)";
    none(&rows(TOP, right));
    assert_eq!(whole(TOP, right), (vec![], vec![]));
    // a number that is wrong does not come out even
    let wrong = rows(TOP, &right.replace("k10", "k11"));
    assert!(
        wrong.iter().any(|w| w.contains("stitches before it")),
        "{wrong:?}"
    );
    // one that is only miscopied has none before it that is like it
    let wrong = rows(TOP, &right.replace("k14", "k16"));
    assert!(
        wrong
            .iter()
            .any(|w| w.contains("does not stand so on the page")),
        "{wrong:?}"
    );
    // and where nothing says that it does, a person is to look
    let bare = right
        .replace(" (32 sts)", "")
        .replace(" (28 sts)", "")
        .replace(" (36 sts)", "");
    let (agent, person) = whole(TOP, &bare);
    assert!(
        agent.is_empty() && person.len() == 1,
        "{agent:?} {person:?}"
    );
    assert!(
        person[0].contains("worked out from “Rep these 2 rnds"),
        "{person:?}"
    );
}

const RIB: &str = "Cast on 82 sts.\nRow 1 (RS): *K2, p2; rep from * to last 2 sts, k2.\n\
    Row 2: *P2, k2; rep from * to last 2 sts, p2.\nRep rows 1 and 2 five more times.\n\
    Yoke row 1 (RS): K2, k2tog, k to last 4 sts, ssk, k2. 80 sts.\nYoke row 2: Knit.\n\
    Rep yoke rows 1 and 2 three more times, with 2 sts fewer each time.";

#[test]
fn a_repeat_counts_the_first_time_and_has_a_form_of_its_own() {
    let two = "Row 1 (RS): *K2, p2; rep from * to last 2 sts, k2.\n\
               Row 2: *P2, k2; rep from * to last 2 sts, p2.\n";
    let right = format!("Cast on 82 sts.\n[repeat 6 times]\n{two}[end repeat]");
    none(&rows(RIB, &right));
    let twice = format!("Cast on 82 sts.\n{two}[repeat 6 times]\n{two}[end repeat]");
    let wrong = rows(RIB, &twice);
    assert!(
        wrong.iter().any(|w| w.contains("7 times in all")),
        "{wrong:?}"
    );
    let words = format!("Cast on 82 sts.\n{two}Rep rows 1 and 2 five more times.");
    let wrong = rows(RIB, &words);
    assert!(
        wrong.len() == 1 && wrong[0].contains("is a repeat"),
        "{wrong:?}"
    );
    let count = "Cast on 82 sts.\n[repeat 4 times]\n\
                 Yoke row 1 (RS): K2, k2tog, k to last 4 sts, ssk, k2. (80 sts)\nYoke row 2: Knit.\n[end repeat]";
    let wrong = rows(RIB, count);
    assert!(
        wrong.iter().any(|w| w.contains("same number each time")),
        "{wrong:?}"
    );
}

#[test]
fn a_row_of_a_chart_is_copied_as_it_stands() {
    let page = "Cast on 35 sts.\nRows 75–84: K12, work the 11 sts of the chart, k12. Work all 10 rows of the \
                chart once, reading odd rows\nfrom right to left.\nRows 85–88: Knit.";
    let right = "Cast on 35 sts.\nRows 75–84: K12, work the 11 sts of the chart, k12. Work all 10 rows of the \
                 chart once, reading odd rows from right to left.\nRows 85–88: Knit.";
    none(&whole(page, right).0);
    let (agent, _) = whole(page, "Cast on 35 sts.\nRows 85–88: Knit.");
    assert_eq!(agent.len(), 1, "{agent:?}");
    let every = rows(
        "Row 5: Knit.\nRow 6 and all WS rows to row 16: Purl.",
        "Row 5: Knit.\nRow 6 and all WS rows to row 16: Purl.",
    );
    assert!(
        every.iter().any(|w| w.contains("is more than one")),
        "{every:?}"
    );
}

#[test]
fn a_pattern_that_is_called_a_recipe_is_told() {
    let all: Vec<Form> = ["Recipes", "Patterns"]
        .iter()
        .map(|n| {
            let lib = look::library();
            Form::of(&lib.iter().find(|a| a.doc.name == *n).unwrap().encoded).unwrap()
        })
        .collect();
    let told = |kind: &str, page: &str| {
        let text = format!("[{kind}]\nname: Sock\npages: 1\n[end]");
        let (c, wrong) = import::steps::contents(&all, &[1], &text);
        assert!(wrong.is_empty(), "{wrong:?}");
        import::steps::misnamed(&all, &c, |_| held(&[page]))
    };
    let wrong = told("recipe", RIB);
    assert!(
        wrong.len() == 1 && wrong[0].what.contains("Is it a [pattern]?"),
        "{wrong:?}"
    );
    assert!(told("pattern", RIB).is_empty());
    let cake = "Sock Cake\n200 g flour\nBake for 20 minutes. Turn the tin round 2 times.";
    assert!(told("recipe", cake).is_empty());
    // and where nobody asked about that step, the result says so
    let r = all[0]
        .read(&["[cardinal: Recipes]\n[page: 1]\n[recipe]\nname: Sock\n[step]\nwords: Yoke row 2: Knit.\n[end]"])
        .unwrap();
    let wrong = all[0].whole(&r, &mut held(&[RIB]), None, &[]);
    assert!(
        wrong.iter().any(|f| f.what.contains("rows to work")),
        "{wrong:?}"
    );
}

#[test]
fn what_an_agent_did_right_is_not_held_against_it() {
    // a strong agent was told each of these, and left them, rightly
    let page = "Cast on 35 sts.\nRows 75–78: K12, work the 11 sts of the chart, k12. Work all rows of the \
                chart.\nRow 79: Knit.";
    let each =
        "Cast on 35 sts.\nRow 75: Work row 1 of the chart.\nRow 76: Work row 2 of the chart.\n\
                Row 77: Work row 3 of the chart.\nRow 78: Work row 4 of the chart.\nRow 79: Knit.";
    none(&whole(page, each).0);
    let gone = each.replace("Row 77: Work row 3 of the chart.\n", "");
    assert!(!whole(page, &gone).0.is_empty());

    // 70 stands on the page for another size, and is what these stitches come to
    let sized = "Cast on 74 (82, 90) sts.\nNext row: Cast off 4 sts, k to end. 70 (78, 86) sts.\n\
                 Row 1: K2, k2tog, k to last 4 sts, ssk, k2. 64 (76, 80) sts.\nRow 2: Knit.\n\
                 Rep rows 1 and 2 three more times, with 2 sts fewer each time.";
    let row =
        |n: u32| format!("Row 1: K2, k2tog, k to last 4 sts, ssk, k2. ({n} sts)\nRow 2: Knit.\n");
    let right = format!(
        "Cast on 82 sts.\nNext row: Cast off 4 sts, k to end. (78 sts)\n{}{}{}{}",
        row(76),
        row(74),
        row(72),
        row(70)
    );
    let wrong = rows(sized, &right);
    assert!(
        !wrong.iter().any(|w| w.contains("another size")),
        "{wrong:?}"
    );

    // written out from "the second side as the first": told, and that it may stay
    let page = "Row 1: K2tog, k to end.\n\
                Work the second side as the first, with the shapings at the other end.";
    let wrong = rows(
        page,
        "Row 1: K2tog, k to end.\nRow 1: K to last 2 sts, k2tog.",
    );
    assert!(
        wrong
            .iter()
            .any(|w| w.contains("the first, with the shapings")),
        "{wrong:?}"
    );
    // and a person is shown where, but not if the words of the page stand there
    let (_, person) = whole(
        page,
        "Row 1: K2tog, k to end.\nRow 1: K to last 2 sts, k2tog.",
    );
    assert!(
        person.iter().any(|w| w.contains("written out here")),
        "{person:?}"
    );
    none(&whole(page, page).1);
}

#[test]
fn a_choice_and_a_day_are_asked_for_and_not_looked_for_on_the_page() {
    let doc = r#"{"name": "Meals", "sentence": "What there is to eat.", "words": "Meal: one of a day.", "kinds": [
        {"kind": 1, "name": "meal", "within": [0], "fields": [{"key": 1, "name": "dish", "type": "text"}]},
        {"kind": 2, "name": "course", "within": [1], "fields": [
            {"key": 1, "name": "words", "type": "text"}, {"key": 2, "name": "when", "type": "text", "choices": ["First", "Last"]},
            {"key": 3, "name": "day", "type": "day"}]}]}"#;
    let (_, encoded) = look::Document::written(doc).unwrap();
    let f = Form::of(&encoded).unwrap();
    let q = f.ask_about(&piece(&[1]), "");
    for line in [
        "  when: one of these, as it stands here: First | Last\n",
        "  day: a day, as 2026-12-24\n",
        "\nwhen: First\nday: 2026-12-24\n",
    ] {
        assert!(q.contains(line), "{line}: {q}");
    }
    let said = |words: &str| {
        let text = format!(
            "[cardinal: Meals]\n[page: 1]\n[meal]\ndish: Soup\n[course]\nwords: {words}\nwhen: Last\nday: 2026-12-24\n[end]"
        );
        let a = f.read(&[&text]).unwrap();
        f.beside(&a, &mut held(&["Soup\nServe it hot with bread."]))
            .0
    };
    assert_eq!(said("Serve it hot with bread."), []);
    assert_eq!(said("Leave it to stand overnight.").len(), 1);
}
