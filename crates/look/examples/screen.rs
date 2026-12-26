//! One screen of a space, as a window would have it, in JSON. It is asked for on
//! standard input and is without a window to measure words, so it asks there:
//!
//! 1. in: `{"app", "look", "name", "members", "things", "width", "height",
//!    "bar", "dark", "open", "unfolded"}` on one line
//! 2. out: `[[words, width or null], ...]`; in: `[size, ...]`, as often as needed
//! 3. out: the screen, an object
//!
//! `draw.py` beside this answers it and makes a picture of what comes.

use look::*;
use serde::Deserialize;
use std::io::{stdin, stdout, BufRead, Write};

#[derive(Deserialize)]
struct Ask {
    app: String,
    look: usize,
    name: String,
    members: Vec<Member>,
    things: Vec<Thing>,
    width: i32,
    height: i32,
    bar: i32,
    dark: bool,
    open: Option<String>,
    #[serde(default)]
    unfolded: Vec<String>,
}

fn line<T: serde::de::DeserializeOwned>() -> T {
    let mut s = String::new();
    stdin().lock().read_line(&mut s).expect("a line");
    serde_json::from_str(&s).expect("what was asked for")
}

fn main() {
    let a: Ask = line();
    let app = library()
        .into_iter()
        .find(|x| x.doc.name == a.app)
        .expect("an application");
    let look = app.looks[a.look].1.to_string();
    if let Err(e) = Look::read(&look, &app.doc) {
        panic!("{e}");
    }
    let mut s = Session::new(app.doc, look, None);
    (s.name, s.members, s.change) = (a.name, a.members, true);
    s.told(true, a.things, vec![], None);
    (s.view.dark, s.view.opened) = (a.dark, a.open);
    s.view.unfolded = a.unfolded.into_iter().collect();
    let mut by = |words: &[(&Words, Option<i32>)]| -> Vec<Size> {
        println!("{}", serde_json::to_string(words).unwrap());
        stdout().flush().unwrap();
        let all: Vec<(i32, i32, i32, i32)> = line();
        let size = |(width, word, height, base)| Size {
            width,
            word,
            height,
            base,
        };
        all.into_iter().map(size).collect()
    };
    let room = Room {
        width: a.width,
        height: a.height,
        bar: a.bar,
    };
    if let Some(e) = s.draw(room, &mut by) {
        panic!("{e}");
    }
    println!("{}", serde_json::to_string(&s.screen).unwrap());
}
