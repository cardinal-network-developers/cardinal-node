//! What is refused, and that it is said where.

mod common;
use common::*;
use look::*;

fn refused(app: &str, look: &str) -> String {
    match Look::read(look, &document(app)) {
        Ok(_) => panic!("read: {look}"),
        Err(e) => e.to_string(),
    }
}

/// A box in the first screen of a shopping list, drawn for each item.
fn item(b: &str) -> String {
    refused(
        "shopping",
        &format!(
            r#"{{"home": {{"column": [{{"space": "name"}}, {{"each": "item", "show": {b}}}]}}}}"#
        ),
    )
}

#[test]
fn it_says_where_and_what_would_do() {
    assert_eq!(
        item(r#"{"row": [{"text": "wat"}]}"#),
        "In home, column 2, show, row 1: An item has no field “wat”. It has what, amount, aisle, got, for, order and by."
    );
    assert_eq!(
        item(r#"{"text": "what", "size": 3}"#)
            .split(". It may")
            .next()
            .unwrap(),
        "In home, column 2, show: “text” has no “size”"
    );
    assert_eq!(
        item(r#"{"tick": "what"}"#),
        "In home, column 2, show: “tick” needs a field that is boolean, and “what” is text."
    );
}

#[test]
fn an_unknown_word_a_wrong_type_or_place() {
    for b in [
        r#"{"txt": "what"}"#,
        r#"{"text": "what", "as": "enormous"}"#,
        r#"{"text": "what", "pad": 7}"#,
        r#"{"text": "what", "pad": 1.5}"#,
        r#"{"text": "what", "pad": [1, 2, 3]}"#,
        r#"{"text": "what", "grow": "yes"}"#,
        r#"{"text": "what", "strong": 1}"#,
        r#"{"text": "what", "width": 13}"#,
        r#"{"text": 3}"#,
        r#"{"text": "what", "pill": "what"}"#,
        r#"{"text": "what", "wide": {"wide": {}}}"#,
        r#"{"text": "what", "wide": {"as": "vast"}}"#,
        r#"{"text": "what", "unit": "minutes"}"#,
        r#"{"text": "got"}"#,
        r#"{"picture": "what"}"#,
        r#"{"person": "what"}"#,
        r#"{"space": "id"}"#,
        r#"{"group": true}"#,
        r#"{"people": false}"#,
        r#"{"when": "what", "is": "Bananas"}"#,
        r#"{"each": "item", "show": {"text": "what"}}"#,
        r#"{"first": "item"}"#,
        r#"{"row": {"text": "what"}}"#,
        r#"{"row": ["what"]}"#,
        r#"{"arrange": "calendar"}"#,
        r#"{"arrange": "gallery", "of": "item"}"#,
        r#"{"over": {"picture": "what"}, "in": []}"#,
        r#"{"fold": "More"}"#,
        r#"{"fold": " ", "show": {"text": "what"}}"#,
        r#"{"text": "what", "tap": "what"}"#,
        r#"{"text": "what", "does": "past"}"#,
        r#"{"text": "what", "tap": "got", "does": "dance"}"#,
        "3",
        "null",
        "{}",
    ] {
        assert!(
            item(b).starts_with("In home, column 2, show"),
            "{b}: {}",
            item(b)
        );
    }
}

#[test]
fn lists_are_checked() {
    for rest in [
        r#""then": "away""#,
        r#""head": {"group": true}"#,
        r#""done": "what""#,
        r#""group": "got""#,
        r#""sort": "nothing""#,
        r#""only": {"what": "a", "aisle": "b"}"#,
        r#""only": {"got": "yes"}"#,
        r#""only": "got""#,
        r#""columns": 0"#,
        r#""group": "aisle", "head": {"text": "what"}"#,
        r#""group": "aisle", "head": {"person": "group"}"#,
        r#""group": "aisle", "head": {"each": "item", "show": {"text": "what"}}"#,
        r#""group": "aisle", "card": {"gap": 2}"#,
        r#""filter": "aisle""#,
        r#""filter": []"#,
        r#""filter": ["nothing"]"#,
        r#""filter": ["aisle", "aisle"]"#,
        r#""filter": [{"text": "aisle", "unit": "minutes"}]"#,
        r#""filter": [{"text": "aisle", "is": "Dairy"}]"#,
    ] {
        let e = refused(
            "shopping",
            &format!(r#"{{"home": {{"each": "item", "show": {{"text": "what"}}, {rest}}}}}"#),
        );
        assert!(e.starts_with("In home"), "{rest}: {e}");
    }
    // ingredients are in a recipe, not in the space
    let e = refused(
        "recipes",
        r#"{"home": {"each": "ingredient", "show": {"text": "what"}}}"#,
    );
    assert_eq!(
        e,
        "In home: An ingredient is not found in the space itself."
    );
}

#[test]
fn the_whole_look_is_checked() {
    let home = r#""home": {"space": "name"}"#;
    for look in [
        "".to_owned(),
        "[]".into(),
        "{}".into(),
        format!("{{{home}, {home}}}"),
        format!(r#"{{{home}, "script": "x"}}"#),
        format!(r#"{{{home}, "add": "top"}}"#),
        format!(r#"{{{home}, "open": {{"thing": {{"space": "name"}}}}}}"#),
        format!(r#"{{{home}, "open": []}}"#),
        format!(r#"{{{home}, "mood": {{"color": "red"}}}}"#),
        format!(r#"{{{home}, "mood": {{"colour": "red"}}}}"#),
        format!(r##"{{{home}, "mood": {{"colour": "#12345"}}}}"##),
        format!(r##"{{{home}, "mood": {{"colour": "#1234é"}}}}"##),
        format!(r#"{{{home}}} trailing"#),
    ] {
        refused("shopping", &look);
    }
}

/// What stands only on the other width of screen is checked too.
#[test]
fn both_widths_are_checked() {
    for b in [
        r#"{"text": "wat", "on": "wide"}"#,
        r#"{"text": "wat", "on": "narrow"}"#,
        r#"{"column": [], "wide": {"row": [{"text": "wat"}]}}"#,
    ] {
        assert!(item(b).contains("no field “wat”"));
    }
}

#[test]
fn too_long_too_deep_too_many() {
    let long = format!(r#"{{"home": {{"say": "{}"}}}}"#, "a".repeat(MOST_BYTES));
    assert!(refused("shopping", &long).contains("bytes long"));
    let deep = |n: usize| {
        format!(
            r#"{{"home": {}{{"say": "x"}}{}}}"#,
            r#"{"column": ["#.repeat(n - 1),
            "]}".repeat(n - 1)
        )
    };
    assert!(Look::read(&deep(MOST_DEEP), &document("shopping")).is_ok());
    assert!(refused("shopping", &deep(MOST_DEEP + 1)).contains("deep"));
    assert!(refused("shopping", &deep(2000)).contains("JSON"));
    let many = |n: usize| {
        format!(
            r#"{{"home": {{"column": [{}]}}}}"#,
            vec![r#"{"say": "x"}"#; n - 1].join(",")
        )
    };
    assert!(Look::read(&many(MOST_BOXES), &document("shopping")).is_ok());
    assert!(refused("shopping", &many(MOST_BOXES + 1)).contains("500 boxes"));
    // `wide` in `wide` in ... is read once for each width, not once for each way through
    let mut b = r#"{"say": "x"}"#.to_owned();
    for _ in 0..14 {
        b = format!(r#"{{"column": [{b}], "wide": {{"row": [{b}]}}}}"#);
        if b.len() > MOST_BYTES / 2 {
            break;
        }
    }
    Look::read(&format!(r#"{{"home": {b}}}"#), &document("shopping")).unwrap();
}

#[test]
fn a_look_may_not_name_what_a_list_holds_yet() {
    let mut doc = document("shopping");
    doc.kinds[0].fields[0].list = true;
    let e = Look::read(
        r#"{"home": {"each": "item", "show": {"text": "what"}}}"#,
        &doc,
    )
    .unwrap_err();
    assert!(e.why.contains("a list"));
}
