//! Keeps all of a folder an agent has read, as the window's one press does with
//! what is ready, and says how long each took: `keep_all <folder> <state dir>`.
//! It is the window's part of the service at `CARDINAL2_SOCKET`, and
//! `scripts/forty.py` runs it.

use opens::shelf::{How, Shelf, Told};
use opens::{News, Service, Way};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::time::Instant;

fn main() {
    let at: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let dir = at[1].clone();
    std::fs::create_dir_all(&dir).unwrap();
    let socket = PathBuf::from(std::env::var_os("CARDINAL2_SOCKET").unwrap());
    let (news, heard) = mpsc::channel();
    let way = Way {
        name: "Cardinal",
        apps: opens::apps(),
        dial: Arc::new(move || opens::own(&socket)),
        tell: Arc::new(move |n| {
            if let News::Spaces { all, .. } = n {
                let _ = news.send(all);
            }
        }),
        dir: dir.clone(),
        kept: dir.join("looks"),
    };
    let _service = Service::start(way.clone());
    let places = heard.recv().unwrap();
    let begun = Instant::now();
    let mut shelf = Shelf::open(&dir, &at[0], 0).unwrap();
    println!("read in {:.1} s", begun.elapsed().as_secs_f64());
    let (to, told) = mpsc::channel();
    let tell: opens::shelf::Tell = Arc::new(move |t| drop(to.send(t)));
    shelf.ask(&way, &places, tell.clone());
    while !shelf.known() {
        shelf.heard(&told.recv().unwrap());
    }
    let here = |o: &&opens::shelf::One| matches!(o.how, How::Ready | How::Look(_));
    let keys: Vec<String> = (shelf.all.iter().filter(here))
        .map(|o| o.entry.key.clone())
        .collect();
    let goals: BTreeMap<_, _> = (shelf.apps().iter())
        .map(|a| (a.doc.name.clone(), shelf.goal(a, &places, None)))
        .collect();
    println!("{} can be kept, of {}", keys.len(), shelf.all.len());
    let (all, mut last) = (Instant::now(), Instant::now());
    shelf.keep(&way, &keys, goals, Arc::new(|b| Ok(b.to_vec())), tell);
    let mut each = Vec::new();
    for t in told {
        shelf.heard(&t);
        match t {
            Told::Kept(key, came) => {
                came.unwrap_or_else(|why| panic!("{key}: {why}"));
                each.push(last.elapsed().as_secs_f64());
                last = Instant::now();
            }
            Told::Over => break,
            _ => {}
        }
    }
    let most = each.iter().copied().fold(0.0, f64::max);
    println!(
        "kept {} in {:.1} s, the longest {most:.2} s",
        each.len(),
        all.elapsed().as_secs_f64()
    );
}
