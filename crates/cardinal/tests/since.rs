//! When a chat came to be here (`interface.md`, *conversation* and *group*
//! `since`): what orders one with nothing said in it. A contact's is when
//! they connected, a group's when this person joined it. Both are read from
//! what was written then, so a restart, an update, a succession and a
//! recovery leave them as they are, and never make an old chat new.
//!
//! The recovery is skipped (with a message) when `/dev/fuse` or
//! `fusermount3` is missing.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use serde_json::{json, Value};

fn do_it(d: &Dev, req: Value) -> Value {
    ask(d, &req)
}

fn now() -> u64 {
    let at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    at.as_millis() as u64
}

/// Long enough that two times cannot be the same one.
fn later() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start_with(&["--no-mount"]);
    d.cli(&["init", "--yes", "--name", name]);
    d
}

/// `from` and `to` connect, each calling the other by their device's name.
fn meet(from: &Dev, to: &Dev) {
    let at = format!("127.0.0.1:{}", from.port);
    let code = from.cli(&["invite", "--address", &at, "--name", from.name]);
    to.cli(&["accept", code.trim(), "--name", from.name]);
    wait("they know each other", 30, || {
        from.cli(&["contacts"]).contains(to.name)
    });
}

/// The conversation with `who`, as `d` lists it.
fn with(d: &Dev, who: &str) -> Option<Value> {
    let r = do_it(d, json!({"cmd": "conversations"}));
    let all = r["conversations"].as_array().cloned().unwrap_or_default();
    all.into_iter().find(|c| c["name"] == who)
}

fn since_of(d: &Dev, who: &str) -> u64 {
    let c = with(d, who).unwrap_or_else(|| panic!("{} lists no {who}", d.name));
    c["since"].as_u64().unwrap_or_else(|| panic!("{c}"))
}

fn groups(d: &Dev) -> Vec<Value> {
    let r = do_it(d, json!({"cmd": "groups"}));
    r["groups"].as_array().cloned().unwrap_or_default()
}

fn group(d: &Dev, id: &str) -> Option<Value> {
    groups(d).into_iter().find(|g| g["group"] == id)
}

fn since_in(d: &Dev, id: &str) -> u64 {
    let g = group(d, id).unwrap_or_else(|| panic!("{} is not in it", d.name));
    g["since"].as_u64().unwrap_or_else(|| panic!("{g}"))
}

fn make(d: &Dev, name: &str, people: &[&str]) -> String {
    let req = json!({"cmd": "group-create", "name": name, "people": people});
    do_it(d, req)["group"].as_str().unwrap().to_owned()
}

fn join(d: &Dev, id: &str) {
    wait("the offer arrives", 30, || {
        let r = do_it(d, json!({"cmd": "groups"}));
        let offers = r["offers"].as_array().cloned().unwrap_or_default();
        offers.iter().any(|o| o["group"] == id)
    });
    do_it(d, json!({"cmd": "group-join", "group": id}));
}

/// The notes kept with space `id`.
fn notes(d: &Dev, id: &str) -> std::path::PathBuf {
    d.home.join("spaces").join(id).join("succession.json")
}

#[test]
fn a_chat_keeps_when_it_came_to_be_here() {
    let root = tempfile::tempdir().unwrap();
    let start = now();
    let mut ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo);
    let bo_met = since_of(&ana, "bo");
    let ana_met = since_of(&bo, "ana");
    for at in [bo_met, ana_met] {
        assert!((start..=now()).contains(&at), "{at}");
    }
    later();
    meet(&ana, &cy);
    assert!(since_of(&ana, "cy") > bo_met);
    assert_eq!(since_of(&ana, "bo"), bo_met);

    // A group is as old as this person's own joining, not as its making.
    later();
    let g = make(&ana, "Family", &["bo", "cy"]);
    let ana_in = since_in(&ana, &g);
    assert!(ana_in > since_of(&ana, "cy"));
    later();
    let asked = now();
    join(&bo, &g);
    join(&cy, &g);
    let bo_in = since_in(&bo, &g);
    assert!((asked..=now()).contains(&bo_in), "{bo_in}, asked {asked}");
    assert_eq!(since_in(&ana, &g), ana_in);

    // One just made comes before one with an older message, and a new
    // message brings that one up again.
    do_it(&ana, json!({"cmd": "say", "group": g, "text": "hello"}));
    later();
    let quiet = make(&ana, "Quiet", &["bo"]);
    let first = |d: &Dev| groups(d)[0]["group"].as_str().unwrap().to_owned();
    assert_eq!(first(&ana), quiet);
    later();
    do_it(&ana, json!({"cmd": "say", "group": g, "text": "again"}));
    assert_eq!(first(&ana), g);

    // Taking Cy out puts another group in its place, which is no newer.
    wait("ana sees that both joined", 30, || {
        let m = do_it(&ana, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.len() == 3 && all.iter().all(|m| m["joined"] != false)
    });
    let out = do_it(
        &ana,
        json!({"cmd": "group-remove", "group": g, "who": "cy"}),
    );
    let g2 = out["group"].as_str().unwrap().to_owned();
    wait("bo follows", 30, || group(&bo, &g2).is_some());
    assert_eq!(since_in(&ana, &g2), ana_in);
    assert_eq!(since_in(&bo, &g2), bo_in);

    // Restarted, both say the same.
    let noted = |d: &Dev, id: &str| -> Option<u64> {
        let all: Value = serde_json::from_slice(&std::fs::read(notes(d, id)).ok()?).ok()?;
        all["since_ms"].as_u64()
    };
    wait("bo's device notes it", 30, || {
        noted(&bo, &g2) == Some(bo_in)
    });
    ana.stop();
    bo.stop();
    ana.start_with(&["--no-mount"]);
    bo.start_with(&["--no-mount"]);
    assert_eq!(since_of(&ana, "bo"), bo_met);
    assert_eq!(since_of(&bo, "ana"), ana_met);
    assert_eq!(since_in(&ana, &g2), ana_in);
    assert_eq!(since_in(&bo, &g2), bo_in);

    // Updated from a version that noted nothing: the same, and noted now.
    bo.stop();
    let mut old: Value = serde_json::from_slice(&std::fs::read(notes(&bo, &g2)).unwrap()).unwrap();
    assert!(old.as_object_mut().unwrap().remove("since_ms").is_some());
    std::fs::write(notes(&bo, &g2), serde_json::to_vec(&old).unwrap()).unwrap();
    bo.start_with(&["--no-mount"]);
    assert_eq!(since_in(&bo, &g2), bo_in);
    wait("it is noted", 30, || noted(&bo, &g2) == Some(bo_in));

    // With the old group no longer here, the note tells it.
    ana.stop();
    bo.stop();
    std::fs::remove_dir_all(bo.home.join("spaces").join(&g)).unwrap();
    bo.start_with(&["--no-mount"]);
    assert_eq!(since_in(&bo, &g2), bo_in);
}

/// Someone who left and is taken back in has it anew: it came to be here
/// again when they joined again. For the others it is as old as it was.
#[test]
fn a_group_joined_again_is_new_again() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    meet(&ana, &bo);
    let g = make(&ana, "Family", &["bo"]);
    join(&bo, &g);
    let first = since_in(&bo, &g);
    let made = since_in(&ana, &g);
    do_it(&bo, json!({"cmd": "group-leave", "group": g}));
    wait("ana sees bo left", 30, || {
        let m = do_it(&ana, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.iter().any(|m| m["left"] == true)
    });
    later();
    let back = now();
    do_it(
        &ana,
        json!({"cmd": "group-add", "group": g, "people": ["bo"]}),
    );
    join(&bo, &g);
    let again = since_in(&bo, &g);
    assert!(again > first && (back..=now()).contains(&again), "{again}");
    assert_eq!(since_in(&ana, &g), made);
}

/// The 24 words `cardinal2 init` printed, in order.
fn words_from(init: &str) -> String {
    let mut words = vec![String::new(); 24];
    let tokens: Vec<&str> = init.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let n = pair[0].strip_suffix('.').and_then(|n| n.parse().ok());
        if let Some(n @ 1..=24) = n {
            let n: usize = n;
            words[n - 1] = pair[1].to_owned();
        }
    }
    assert!(words.iter().all(|w| !w.is_empty()), "{init}");
    words.join(" ")
}

#[test]
fn a_recovery_makes_no_chat_new() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start_with(&["--no-mount"]);
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    let mut nuc = Dev::new(root.path(), "nuc", free_port());
    nuc.start();
    pair(&ana, &nuc);
    let at = format!("127.0.0.1:{}", nuc.port);
    let shown = nuc.cli(&["host", "--address", &at]);
    let key = shown.lines().find_map(|l| l.trim().strip_prefix("Key:"));
    let key = key.unwrap_or_else(|| panic!("{shown}")).trim().to_owned();
    wait("ana knows of the host", 30, || {
        ana.cli(&["recovery", "sheet"]).contains(&key)
    });
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo);
    meet(&ana, &cy);
    let g = make(&ana, "Family", &["bo", "cy"]);
    join(&bo, &g);
    let met = since_of(&ana, "bo");
    let made = since_in(&ana, &g);
    wait("her other device says the same", 60, || {
        with(&nuc, "bo").is_some_and(|c| c["since"] == met)
            && group(&nuc, &g).is_some_and(|x| x["since"] == made)
    });
    let out = do_it(
        &ana,
        json!({"cmd": "group-remove", "group": g, "who": "cy"}),
    );
    let g2 = out["group"].as_str().unwrap().to_owned();
    wait("the host follows", 60, || {
        group(&nuc, &g2).is_some_and(|x| x["since"] == made)
    });
    ana.stop();
    drop(ana);

    later();
    let lost = now();
    let mut new = Dev::new(root.path(), "new", free_port());
    new.start_with(&["--no-mount"]);
    let args = ["recovery", "restore", "--host", &at, "--key", &key];
    let done = new.cli_input(&args, &words);
    assert!(done.status.success(), "{done:?}");
    // from the first time each is listed, and once everything is back
    wait("the chats are back", 60, || {
        let (c, x) = (with(&new, "bo"), group(&new, &g2));
        for at in [&c, &x].into_iter().flatten() {
            let at = at["since"].as_u64();
            assert!(at.is_none_or(|at| at < lost), "{at:?}, lost at {lost}");
        }
        c.is_some_and(|c| c["since"] == met) && x.is_some_and(|x| x["since"] == made)
    });
}
