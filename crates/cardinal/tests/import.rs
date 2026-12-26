//! Pages into a space with the help of an AI (D373), from the answer it gave
//! to what everybody in the space sees, by the command line alone.
#![cfg(unix)]

mod common;

use cardinal_encoding::Record;
use common::*;
use look::{Document, Value};
use socket2::Socket;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn trial(name: &str) -> String {
    let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("../import/trial");
    at.join(name).to_string_lossy().into_owned()
}

fn person(root: &Path) -> Dev {
    let mut d = Dev::new(root, "ana", free_port());
    d.start_with(&["--no-mount"]);
    d.cli(&["init", "--yes", "--name", "Ana"]);
    d
}

fn app(name: &str) -> look::App {
    look::library()
        .into_iter()
        .find(|a| a.doc.name == name)
        .unwrap()
}

fn way(d: &Dev) -> opens::Way {
    let socket = d.socket();
    opens::Way {
        name: "Cardinal",
        apps: opens::apps(),
        dial: Arc::new(move || opens::own(&socket)),
        tell: Arc::new(|_| {}),
        dir: PathBuf::new(),
        kept: PathBuf::new(),
    }
}

fn ask(s: &Socket, r: Record) -> Record {
    use std::io::Read;
    s.send(&r.encode()).unwrap();
    let mut b = vec![0; 300 * 1024];
    let n = (&*s).read(&mut b).unwrap();
    let r = Record::decode(&b[..n]).unwrap();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r
}

fn id(hexed: &str) -> Vec<u8> {
    hex::decode(hexed).unwrap()
}

/// The person's own window.
fn said_hello(d: &Dev) -> Socket {
    let s = opens::own(&d.socket()).unwrap();
    let docs = opens::apps()
        .into_iter()
        .map(|a| cardinal_encoding::Value::from(a.encoded.clone()));
    let docs = cardinal_encoding::Value::list(docs);
    ask(
        &s,
        Record::new().with(0, 1u64).with(1, "Test").with(2, docs),
    );
    s
}

/// Everything in a space: kind, id, what it is in, and its fields.
fn nodes(d: &Dev, space: &str) -> Vec<Record> {
    nodes_by(&said_hello(d), space)
}

fn nodes_by(s: &Socket, space: &str) -> Vec<Record> {
    let (mut out, mut at) = (Vec::new(), 0u64);
    loop {
        let r = Record::new().with(0, 7u64).with(1, id(space));
        let r = ask(s, r.with(5, at).with(6, 200u64));
        let all = r.opt_list(2).unwrap().unwrap_or(&[]);
        let there = |n: &Record| n.opt_bool(7).unwrap() != Some(true);
        out.extend(
            all.iter()
                .filter_map(|v| v.as_record().cloned())
                .filter(there),
        );
        if r.opt_bool(4).unwrap() != Some(true) {
            return out;
        }
        at = r.uint(5).unwrap();
    }
}

fn spaces(d: &Dev, name: &str) -> Vec<(String, String)> {
    let app = opens::apps()
        .into_iter()
        .find(|a| a.doc.name == name)
        .unwrap();
    opens::Bring::open(&way(d), app).unwrap().spaces().unwrap()
}

fn many(all: &[Record], doc: &Document, kind: &str) -> usize {
    let kind = doc.named(kind).unwrap().kind;
    all.iter().filter(|n| n.uint(2).unwrap() == kind).count()
}

#[test]
fn a_pattern_from_its_pdf_is_in_the_space_row_by_row() {
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let text = d.cli(&["import", "text", "patterns", "--say", "size M"]);
    assert!(text.contains("[cardinal: Patterns]") && text.contains("- I want: size M"));

    let (answer, pdf) = (trial("throw.answer.txt"), trial("throw.pdf"));
    let looked = d.cli(&["import", "check", &answer, "--pages", &pdf]);
    assert!(looked.contains("Boathouse Throw: 44 rows"), "{looked}");
    assert!(spaces(&d, "Patterns").is_empty());
    // no is no
    let said = d.cli_input(&["import", "add", &answer, "--pages", &pdf], "n\n");
    assert!(String::from_utf8_lossy(&said.stdout).contains("Nothing is kept."));
    assert!(spaces(&d, "Patterns").is_empty());

    let said = d.cli(&[
        "import", "add", &answer, "--pages", &pdf, "--new", "Knitting", "--yes",
    ]);
    assert!(said.contains("It is in Knitting."), "{said}");
    // the only one there is takes the next, and is not asked for
    d.cli(&["import", "add", &trial("scarf.answer.txt"), "--yes"]);
    let there = spaces(&d, "Patterns");
    assert_eq!(there.len(), 1);
    assert_eq!(there[0].1, "Knitting");
    let doc = app("Patterns").doc;
    let s = said_hello(&d);
    let all = nodes_by(&s, &there[0].0);
    let got = ["pattern", "row", "section", "page"].map(|k| many(&all, &doc, k));
    assert_eq!(got, [2, 44 + 9, 24 * 11, 2]);
    let shown = all.iter().map(|n| n.to_string()).collect::<String>();
    assert!(
        !shown.contains("not whole"),
        "it says what it is called once it is there"
    );

    // the page is a picture everybody in the space can have
    let kind = doc.named("page").unwrap();
    let page = all
        .iter()
        .find(|n| n.uint(2).unwrap() == kind.kind)
        .unwrap();
    let field = |v: &cardinal_encoding::Value| {
        let f = v.as_record().unwrap().clone();
        (f.uint(1).unwrap() == 2).then(|| f.get(2).unwrap().as_bytes().unwrap().to_vec())
    };
    let file = page.list(5).unwrap().iter().find_map(field).unwrap();
    let to = root.path().join("page.jpg");
    let get = Record::new()
        .with(0, 10u64)
        .with(1, id(&there[0].0))
        .with(2, file);
    ask(&s, get.with(3, to.to_str().unwrap()));
    let picture = std::fs::read(to).unwrap();
    assert!(picture.starts_with(&[0xff, 0xd8, 0xff]) && picture.len() > 20_000);
}

#[test]
fn a_recipe_card_is_a_recipe_with_its_card_as_the_picture() {
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let (answer, card) = (trial("card-3.answer.txt"), trial("card-3.png"));
    let said = d.cli(&["import", "add", &answer, "--pages", &card, "--yes"]);
    assert!(said.contains("It is in Recipes."), "{said}");
    let there = spaces(&d, "Recipes");
    let doc = app("Recipes").doc;
    let all = nodes(&d, &there[0].0);
    assert_eq!(many(&all, &doc, "recipe"), 2);

    // what is not in the form is refused, with what to tell the AI
    let sorry = root.path().join("sorry.txt");
    std::fs::write(&sorry, "[cardinal: Recipes]\nI could not read it, sorry.").unwrap();
    let o = d.try_cli(&["import", "add", sorry.to_str().unwrap(), "--yes"]);
    let why = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        !o.status.success() && why.contains("Tell the AI this"),
        "{why}"
    );
    // one that stops in the middle is not kept
    let half = std::fs::read_to_string(&answer).unwrap();
    std::fs::write(&sorry, &half[..half.len() / 2]).unwrap();
    let o = d.try_cli(&["import", "add", sorry.to_str().unwrap(), "--yes"]);
    assert!(!o.status.success());
    assert_eq!(nodes(&d, &there[0].0).len(), all.len());
}

/// A photo chosen for a recipe, as a window puts it there: everybody in the
/// space has the picture, and nobody where and when it was taken.
#[test]
fn a_photo_chosen_for_a_recipe_does_not_say_where_it_was_taken() {
    use opens::{Do, News};
    use std::time::Duration;
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let recipes = opens::apps()
        .into_iter()
        .find(|a| a.doc.name == "Recipes")
        .unwrap();
    let (heard, news) = std::sync::mpsc::channel();
    let heard = std::sync::Mutex::new(heard);
    let dir = root.path().join("moment");
    std::fs::create_dir(&dir).unwrap();
    let way = opens::Way {
        tell: Arc::new(move |n| {
            let _ = heard.lock().unwrap().send(n);
        }),
        dir: dir.clone(),
        ..way(&d)
    };
    let mut b = opens::Bring::open(&way, recipes.clone()).unwrap();
    let space = b.start("Ours").unwrap();
    let s = opens::Service::start(way);
    s.ask(Do::Open {
        space: space.clone(),
        app: recipes.clone(),
    });
    let next = || news.recv_timeout(Duration::from_secs(60)).unwrap();
    let files = Path::new(env!("CARGO_MANIFEST_DIR")).join("../photo/tests/files");
    let kind = recipes.doc.named("recipe").unwrap();
    let field = |name: &str| kind.field(name).unwrap().key;
    for (ticket, name) in ["photo.jpg", "photo.png", "photo.webp"].iter().enumerate() {
        let (ticket, path) = (ticket as u64, files.join(name));
        s.ask(Do::Put {
            ticket,
            path: path.clone(),
            called: None,
        });
        let file = loop {
            match next() {
                News::Put { ticket: t, file } if t == ticket => break file.unwrap(),
                News::Said(why) => panic!("{name}: {why}"),
                _ => {}
            }
        };
        let recipe = look::Thing {
            id: format!("new {name}"),
            kind: kind.kind,
            within: String::new(),
            by: String::new(),
            time: 0,
            fields: vec![
                (field("name"), Value::Text(name.to_string())),
                (field("photo"), Value::File(file.clone())),
            ],
        };
        s.ask(Do::Write(ticket + 1, vec![look::Op::Make(recipe)]));
        s.picture(&space, &file);
        let there = loop {
            match next() {
                News::Picture { file: f, bytes } if f == file => break bytes,
                News::Refused { why, .. } => panic!("{name}: {why}"),
                _ => {}
            }
        };
        let was = std::fs::read(&path).unwrap();
        assert!(
            there == photo::bare(&was).unwrap() && there != was,
            "{name}"
        );
        assert!(!there.windows(4).any(|w| w == b"home" || w == b"2026"));
    }
    s.ask(Do::Put {
        ticket: 9,
        path: files.join("photo.heic"),
        called: None,
    });
    let why = loop {
        match next() {
            News::Said(why) => break why,
            News::Put { .. } => panic!("why comes first"),
            _ => {}
        }
    };
    // and it is not put there
    while !matches!(
        next(),
        News::Put {
            ticket: 9,
            file: None
        }
    ) {}
    assert!(why.contains("not a JPEG, PNG, WebP or GIF"), "{why}");
    let left = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(left, 0, "nothing stays on the way");
}

/// A file that is no picture is there as it is, with its name; it is had back
/// to be opened, and a copy of the space has it by the same name.
#[test]
fn a_paper_keeps_its_name_and_a_day_its_day() {
    use opens::{Do, News, Question};
    use std::time::Duration;
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let text = r#"{"name": "Papers", "sentence": "What must be kept.", "words": "A paper has a name, the day it is needed until, and the file.\n", "kinds": [
        {"kind": 1, "name": "paper", "within": [0], "fields": [
            {"key": 1, "name": "name", "type": "text"}, {"key": 2, "name": "until", "type": "day"},
            {"key": 3, "name": "sort", "type": "text", "choices": ["Bill", "Receipt"]},
            {"key": 4, "name": "file", "type": "file"}]}]}"#;
    let papers = Arc::new(opens::App::read(text, None).unwrap());
    let (heard, news) = std::sync::mpsc::channel();
    let heard = std::sync::Mutex::new(heard);
    let dir = root.path().join("moment");
    std::fs::create_dir(&dir).unwrap();
    let mut way = way(&d);
    way.apps = vec![papers.clone()];
    way.dir = dir.clone();
    way.tell = Arc::new(move |n| {
        let _ = heard.lock().unwrap().send(n);
    });
    let mut b = opens::Bring::open(&way, papers.clone()).unwrap();
    let space = b.start("Ours").unwrap();
    let s = opens::Service::start(way);
    let open = |space: &str| {
        s.ask(Do::Open {
            space: space.to_owned(),
            app: papers.clone(),
        })
    };
    open(&space);
    let next = || news.recv_timeout(Duration::from_secs(60)).unwrap();
    let paper = root.path().join("on the disk");
    std::fs::write(&paper, "Two chairs, 80\n").unwrap();
    let put = |ticket, name: &str| {
        s.ask(Do::Put {
            ticket,
            path: paper.clone(),
            called: Some(opens::Called {
                name: name.into(),
                media: Some("text/plain".into()),
            }),
        });
        let mut said = None;
        loop {
            match next() {
                News::Put { ticket: t, file } if t == ticket => break (file, said),
                News::Said(why) => said = Some(why),
                _ => {}
            }
        }
    };
    // a name that is none is refused, in words
    let (none, why) = put(1, "../chairs.txt");
    assert!(none.is_none());
    assert!(
        why.as_ref()
            .unwrap()
            .starts_with("The file could not be added"),
        "{why:?}"
    );
    let (file, _) = put(2, "chairs.txt");
    let file = file.unwrap();
    let there = |space: &str| loop {
        match next() {
            News::Things { now, files, .. } if !now.is_empty() => break (now[0].clone(), files),
            News::Refused { why, .. } => panic!("{space}: {why}"),
            _ => {}
        }
    };
    let thing = look::Thing {
        id: "new".into(),
        kind: 1,
        within: String::new(),
        by: String::new(),
        time: 0,
        fields: vec![
            (1, Value::Text("Chairs".into())),
            (2, Value::Number(-400)),
            (3, Value::Text("Bill".into())),
            (4, Value::File(file.clone())),
        ],
    };
    s.ask(Do::Write(1, vec![look::Op::Make(thing.clone())]));
    let known = |name: &str| look::About {
        name: Some(name.into()),
        media: Some("text/plain".into()),
        picture: None,
    };
    let (it, files) = there("ours");
    assert_eq!(it.fields, thing.fields);
    assert_eq!(files, [(file.clone(), known("chairs.txt"))]);
    // what is none of the choices is refused
    let wrong = look::Op::Set {
        thing: "new".into(),
        key: 3,
        value: Some(Value::Text("Letter".into())),
    };
    s.ask(Do::Write(2, vec![wrong]));
    loop {
        match next() {
            News::Refused { write: 2, .. } => break,
            News::Things { done: Some(2), .. } => panic!("it was taken"),
            _ => {}
        }
    }
    let to = dir.join("chairs.txt");
    s.file(&space, &file, to.clone());
    while !matches!(next(), News::File { path: Some(p), .. } if p == to) {}
    assert_eq!(std::fs::read(&to).unwrap(), std::fs::read(&paper).unwrap());
    // and a copy
    s.ask(Do::Spaces);
    let place = loop {
        if let News::Spaces { all, .. } = next() {
            break all.into_iter().find(|p| p.id == space).unwrap();
        }
    };
    s.ask(Do::Ask(Question::Copy {
        of: place,
        look: papers.look.clone(),
    }));
    let copy = loop {
        match next() {
            News::Copied { space, short, .. } => {
                assert_eq!(short, None);
                break space;
            }
            News::Answered {
                said: Some(why), ..
            } => panic!("{why}"),
            _ => {}
        }
    };
    open(&copy);
    let (it, files) = there("the copy");
    assert_eq!(it.fields[..3], thing.fields[..3]);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].1, known("chairs.txt"));
}

/// Of an application that only came with a space, another one is begun as of
/// those that come with this (D384), and it looks as the first does.
#[test]
fn a_new_one_of_what_somebody_else_made() {
    use opens::{Do, News, Question};
    use std::time::Duration;
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let text = r#"{"name": "Books", "sentence": "What we have read.", "words": "A book has a name.\n", "kinds": [
        {"kind": 1, "name": "book", "within": [0], "fields": [{"key": 1, "name": "name", "type": "text"}]}]}"#;
    let books = Arc::new(opens::App::read(text, None).unwrap());
    let (heard, news) = std::sync::mpsc::channel();
    let heard = std::sync::Mutex::new(heard);
    let mut way = way(&d);
    way.tell = Arc::new(move |n| {
        let _ = heard.lock().unwrap().send(n);
    });
    assert!(!way.apps.iter().any(|a| a.encoded == books.encoded));
    let mut b = opens::Bring::open(&way, books.clone()).unwrap();
    let first = b.start("Read").unwrap();
    let s = opens::Service::start(way);
    let next = || news.recv_timeout(Duration::from_secs(60)).unwrap();
    // its owner gives it a look that is not the plain one
    let mut other: serde_json::Value = serde_json::from_str(&books.look).unwrap();
    other["mood"] = serde_json::json!({"colour": "#2a6f4e"});
    let other = other.to_string();
    s.ask(Do::Open {
        space: first.clone(),
        app: books.clone(),
    });
    s.ask(Do::Wear(other));
    let worn = |space: &str| loop {
        match next() {
            News::Look {
                look: Some(l),
                mine,
            } => break (l, mine),
            News::Said(why) => panic!("{space}: {why}"),
            _ => {}
        }
    };
    let (was, _) = worn("the first");
    s.ask(Do::Spaces);
    let app = loop {
        if let News::Spaces { all, .. } = next() {
            break all[0].app.clone().unwrap();
        }
    };
    assert_eq!(app.sentence, "What we have read.");
    s.ask(Do::Ask(Question::New {
        app: app.clone(),
        name: "To read".into(),
    }));
    let second = loop {
        if let News::Answered { said, space } = next() {
            assert_eq!(said, None);
            break space.unwrap();
        }
    };
    s.ask(Do::Spaces);
    let all = loop {
        match next() {
            News::Spaces { all, .. } if all.len() == 2 => break all,
            _ => {}
        }
    };
    let own = opens::apps();
    let kinds = opens::kinds(&own, &all);
    assert_eq!(
        (kinds[0].name.as_str(), kinds[0].places.len()),
        ("Books", 2)
    );
    assert_eq!(kinds.len(), own.len() + 1);
    s.ask(Do::Open { space: second, app });
    assert_eq!(worn("the second"), (was, true));
}

#[test]
fn one_that_cannot_be_finished_leaves_nothing() {
    let root = tempfile::tempdir().unwrap();
    let d = person(root.path());
    let patterns = opens::apps()
        .into_iter()
        .find(|a| a.doc.name == "Patterns")
        .unwrap();
    let form = import::Form::of(&patterns.encoded).unwrap();
    let text = std::fs::read_to_string(trial("mittens.answer.txt")).unwrap();
    let pages = import::Pages {
        many: 2,
        named: vec![],
    };
    let laid = form
        .read(&[&text])
        .unwrap()
        .things(&pages, 1_798_000_000_000);
    let mut b = opens::Bring::open(&way(&d), patterns).unwrap();
    let space = b.start("Knitting").unwrap();
    // a picture that is not there
    let files = HashMap::from([("page:1".to_owned(), root.path().join("none.jpg"))]);
    let why = b.put(&space, &laid.things, &files, |_, _| {}).unwrap_err();
    assert!(why.starts_with("A picture could not be put in"), "{why}");
    assert!(nodes(&d, &space).is_empty());
    // a thing no space of this application takes, among the last to be written
    let mut wrong = laid.things.clone();
    for t in &mut wrong {
        t.fields.retain(|(_, v)| !matches!(v, Value::File(_)));
    }
    let last = wrong.iter_mut().rev().find(|t| t.kind == 2).unwrap();
    last.set(2, Some(Value::Yes(true)));
    b.put(&space, &wrong, &HashMap::new(), |_, _| {})
        .unwrap_err();
    let left = nodes(&d, &space);
    assert!(left.is_empty(), "{} are left", left.len());
    // and as it should be, it is all there, and told as it goes
    let mut good = wrong;
    good.iter_mut().for_each(|t| {
        t.fields
            .retain(|(k, v)| !(*k == 2 && *v == Value::Yes(true)))
    });
    let mut heard = Vec::new();
    let top = b
        .put(&space, &good, &HashMap::new(), |n, of| heard.push((n, of)))
        .unwrap();
    assert_eq!(top.len(), 1);
    assert_eq!(heard.last(), Some(&(heard.len(), heard.len())));
}
