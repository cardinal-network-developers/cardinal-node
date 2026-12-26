//! Columns are as many as fit, and nothing runs off the right edge.

mod common;
use common::*;
use look::*;

/// Four columns of people, as "Our house" has them, with what each is to do.
const HOUSE: &str = r#"{"home": {"column": [
    {"row": [{"space": "name", "as": "display", "grow": true}, {"people": true}], "align": "centre", "gap": 3},
    {"each": "chore", "gap": 4, "wide": {"columns": 4}, "show": {"column": [
        {"row": [{"column": [{"text": "what", "as": "large"}, {"text": "note", "as": "small"}], "grow": true},
            {"tick": "done", "size": 3}], "gap": 3, "align": "centre"}],
        "fill": "card", "corners": true, "pad": 4, "gap": 3}}],
    "gap": 5, "pad": 4, "wide": {"pad": 6, "gap": 6}}}"#;

/// Everything on a screen with where it stands from the window's left edge.
fn across(n: &Node, from: i32, out: &mut Vec<(i32, i32, Node)>) {
    let left = from + n.at.x;
    out.push((left, left + n.at.w, n.clone()));
    n.boxes().iter().for_each(|b| across(b, left, out));
}

/// The chores in rooms so wide, and how many stand on the first line.
fn house(what: &[&str], width: i32) -> usize {
    let (doc, mut space) = space("chores");
    space.things.truncate(what.len());
    for (t, w) in space.things.iter_mut().zip(what) {
        t.set(1, Some(Value::Text((*w).into())));
    }
    let s = placed(HOUSE, &doc, &space, &View::default(), width);
    let mut all = Vec::new();
    across(&s.root, 0, &mut all);
    for (left, right, n) in &all {
        assert!(
            *left >= 0 && *right <= width,
            "{left} to {right} of {width}: {n:?}"
        );
    }
    assert!(all.iter().any(|(_, _, n)| matches!(n.is, Is::Faces { .. })));
    let cards: Vec<&Node> = all
        .iter()
        .map(|(_, _, n)| n)
        .filter(|n| n.thing.is_some())
        .collect();
    assert_eq!(cards.len(), what.len(), "none is left out");
    cards.iter().filter(|n| n.at.y == cards[0].at.y).count()
}

#[test]
fn there_are_as_many_columns_as_fit_and_the_rest_go_below() {
    let short = ["Bins", "Beds", "Hens", "Dog"];
    assert_eq!(house(&short, 877), 4);
    let long = ["Bins", "Dishwashers", "Hens", "Dog"];
    assert_eq!(house(&long, 1180), 4);
    assert_eq!(house(&long, 877), 3);
    // a word no column holds is broken, and that is all
    let endless = "m".repeat(300);
    assert_eq!(house(&["Bins", &endless, "Hens", "Dog"], 877), 3);
}

#[test]
fn a_picture_is_never_squeezed_away_by_a_column_more() {
    let look = r#"{"home": {"each": "recipe", "columns": 4, "gap": 4, "show": {"row": [
        {"picture": "photo", "shape": "square", "width": 3},
        {"text": "name", "as": "large", "grow": true}], "gap": 3}}}"#;
    let (doc, space) = space("recipes");
    for width in (300..1400).step_by(20) {
        let s = placed(look, &doc, &space, &View::default(), width);
        let mut all = Vec::new();
        across(&s.root, 0, &mut all);
        let pictures = all
            .iter()
            .filter(|(_, _, n)| matches!(n.is, Is::Picture { .. }));
        for (left, right, _) in pictures {
            assert!(
                right - left >= 28 && *right <= width,
                "{left} to {right} of {width}"
            );
        }
    }
}
