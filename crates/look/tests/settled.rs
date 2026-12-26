//! What is out there stays as it is: the applications that come with this
//! are drawn as they were before documents and looks were settled (D382).

mod common;
use common::*;
use look::*;

/// A hash of every screen of an application's space by one of its looks: on a
/// phone, on a wall, in the dark, with large words, with each thing opened and
/// with a list narrowed to a word.
fn screens(app: &str, look: &str) -> String {
    let (doc, space) = space(app);
    let mut h = blake3::Hasher::new();
    let views = [
        View::default(),
        wide(),
        View {
            dark: true,
            text: 1.5,
            ..View::default()
        },
        View {
            find: "a".into(),
            ..wide()
        },
    ];
    let opened = std::iter::once(None).chain(space.things.iter().map(|t| Some(t.id.clone())));
    for opened in opened {
        for v in &views {
            let v = View {
                opened: opened.clone(),
                ..v.clone()
            };
            let mut s = draw(look, &doc, &space, &v);
            s.sorts = Default::default();
            h.update(serde_json::to_string(&s).unwrap().as_bytes());
        }
    }
    h.finalize().to_hex()[..16].to_owned()
}

#[test]
fn what_comes_with_this_looks_as_it_did() {
    let was = [
        "729ebcaad65af6cc",
        "50be3c0909b4b0d5",
        "0452ed6dc8365b7d",
        "f6acc8281f7baf07",
        "32ed837ec8000efd",
        "245b6ed925ded7f3",
        "5af4f3f469f9963a",
        "ed30bda88aa15026",
        "6d153ca312b1a11a",
        "2cc76a74875ab45c",
        "630bb83dc02238a9",
        "ad7fa2006fa54f7f",
    ];
    let mut now = Vec::new();
    for app in ["shopping", "chores", "recipes", "patterns"] {
        for n in 1..=3 {
            now.push(screens(app, &read(&format!("looks/{app}-{n}.json"))));
        }
    }
    assert_eq!(now, was);
}

/// And where everything stands, in windows from a small phone to a wall.
#[test]
fn what_comes_with_this_stands_where_it_did() {
    let mut now = Vec::new();
    for app in ["shopping", "chores", "recipes", "patterns"] {
        let (doc, space) = space(app);
        for n in 1..=3 {
            let look = read(&format!("looks/{app}-{n}.json"));
            let mut h = blake3::Hasher::new();
            let first = space.things[0].id.clone();
            for opened in [None, Some(first)] {
                for width in [360, 390, 600, 760, 877, 1180, 1600] {
                    let v = View {
                        opened: opened.clone(),
                        ..View::default()
                    };
                    let mut s = placed(&look, &doc, &space, &v, width);
                    s.sorts = Default::default();
                    h.update(serde_json::to_string(&s).unwrap().as_bytes());
                }
            }
            now.push(h.finalize().to_hex()[..16].to_owned());
        }
    }
    let was = [
        "6e91da036e3263bd",
        "f50a2de89d70afa8",
        "9ddbfff39f01676b",
        "6db259772341ab84",
        "d215e0ecef8ab6ae",
        "f37535d0a8d86da6",
        "97468afdcd791a54",
        "963a42c8f6858a39",
        "d20b473a821ad88f",
        "ddbbd8a3f301aa74",
        "bc0fd51a677850fc",
        "86ef63003e88b42d",
    ];
    assert_eq!(now, was);
}
