//! Files in conflict, on two devices: what deleting one version does to
//! the others, what a save by an application does to them, and copies
//! named after a device whose name no file can have (review of 2026-12-21,
//! findings 6, 7 and 18).

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use common::*;
use serde_json::json;

/// Alpha and beta, both one person's, both with `doc.txt`.
fn two(root: &Path) -> (Dev, Dev) {
    let mut a = Dev::new(root, "alpha", free_port());
    let mut b = Dev::new(root, "beta", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    std::fs::write(a.p("doc.txt"), "first").unwrap();
    wait("beta has it", 30, || {
        shown(&b) == files(&[("doc.txt", "first")])
    });
    (a, b)
}

/// What the folder shows, by name. A folder that cannot be listed fails.
fn shown(d: &Dev) -> BTreeMap<String, String> {
    let list = std::fs::read_dir(&d.mount).expect("the folder is listed");
    let names = list.map(|e| e.expect("a name").file_name().into_string().unwrap());
    names
        .filter_map(|n| read(&d.p(&n)).map(|text| (n, text)))
        .collect()
}

fn files(of: &[(&str, &str)]) -> BTreeMap<String, String> {
    let own = |(n, text): &(&str, &str)| (n.to_string(), text.to_string());
    of.iter().map(own).collect()
}

/// Does `at_a` and `at_b`, each while the other device is off, and then
/// has both on.
fn apart(a: &mut Dev, b: &mut Dev, at_a: impl FnOnce(&Dev), at_b: impl FnOnce(&Dev)) {
    b.stop();
    at_a(a);
    a.cli(&["flush"]);
    a.stop();
    b.start();
    b.wait_mounted();
    at_b(b);
    b.cli(&["flush"]);
    a.start();
    a.wait_mounted();
}

fn edit(text: &'static str) -> impl Fn(&Dev) {
    move |d| std::fs::write(d.p("doc.txt"), text).unwrap()
}

/// `doc.txt` edited on both at once: what both then show, the main version
/// first.
fn in_conflict(a: &mut Dev, b: &mut Dev) -> (String, (String, String)) {
    in_conflict_over(a, b, ["alpha's edit", "beta's edit"])
}

fn in_conflict_over(
    a: &mut Dev,
    b: &mut Dev,
    texts: [&'static str; 2],
) -> (String, (String, String)) {
    apart(a, b, edit(texts[0]), edit(texts[1]));
    // (there may be other files)
    let docs = |d: &Dev| {
        let mut s = shown(d);
        s.retain(|name, _| name.starts_with("doc"));
        s
    };
    let both = BTreeSet::from(texts.map(String::from));
    wait("both show both versions", 60, || {
        let s = docs(a);
        s.len() == 2 && s.values().cloned().collect::<BTreeSet<_>>() == both && s == docs(b)
    });
    let mut s = docs(a);
    let main = s.remove("doc.txt").expect("the main version");
    (main, s.pop_first().expect("the copy"))
}

#[test]
fn deleting_the_main_file_of_a_conflict_keeps_the_other_version() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());

    // After they met.
    let (_, (_, other)) = in_conflict(&mut a, &mut b);
    std::fs::remove_file(a.p("doc.txt")).unwrap();
    let left = files(&[("doc.txt", &other)]);
    // (under its own name until the delete is saved)
    let texts: Vec<String> = shown(&a).into_values().collect();
    assert_eq!(texts, [other], "at once, where it was deleted");
    wait("both show the version left, by the file's name", 30, || {
        shown(&a) == left && shown(&b) == left
    });
    assert!(!a.cli(&["conflicts"]).contains("doc.txt"));

    // As they meet: deleted on one while the other, which does not know,
    // goes on with it. The delete takes only the version it was of.
    let (_, (_, other)) = in_conflict_over(&mut a, &mut b, ["alpha again", "beta again"]);
    apart(
        &mut a,
        &mut b,
        |a| std::fs::remove_file(a.p("doc.txt")).unwrap(),
        edit("beta goes on"),
    );
    let mut left = vec!["beta goes on".to_owned(), other];
    left.sort();
    wait("both show what was not deleted", 60, || {
        [&a, &b].into_iter().all(|d| {
            let s = shown(d);
            let mut texts: Vec<String> = s.values().cloned().collect();
            texts.sort();
            s.contains_key("doc.txt") && texts == left
        })
    });

    // The last version goes with the file.
    let copy = shown(&a).into_keys().find(|n| n != "doc.txt").unwrap();
    std::fs::remove_file(a.p(&copy)).unwrap();
    std::fs::remove_file(a.p("doc.txt")).unwrap();
    wait("the file is gone", 30, || {
        shown(&a).is_empty() && shown(&b).is_empty()
    });
}

#[test]
fn an_applications_save_replaces_only_the_version_it_worked_on() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    let (_, (copy, other)) = in_conflict(&mut a, &mut b);
    let saved = root.path().join("saved");
    std::fs::write(&saved, "from the application").unwrap();
    ask(
        &a,
        &json!({"cmd": "write", "from": saved, "path": "doc.txt"}),
    );
    wait("the save is shown, and the other version", 30, || {
        [&a, &b].into_iter().all(|d| {
            let s = shown(d);
            s.len() == 2
                && s["doc.txt"] == "from the application"
                && s.values().any(|text| *text == other)
        })
    });
    // Deleted through the interface, too, a version goes alone.
    ask(&a, &json!({"cmd": "remove", "path": "doc.txt"}));
    let left = files(&[("doc.txt", &other)]);
    wait("the other version is left", 30, || {
        shown(&a) == left && shown(&b) == left
    });
    assert!(copy.starts_with("doc (conflict, "), "{copy}");
}

#[test]
fn a_device_named_with_a_slash_leaves_folders_readable() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    for (d, name) in [("alpha", "Study: 1/2"), ("beta", "Kitchen/Laptop")] {
        a.cli(&["rename-device", d, name]);
    }
    wait("beta knows the names", 30, || {
        let devices = b.cli(&["devices"]);
        devices.contains("Kitchen/Laptop") && devices.contains("Study: 1/2")
    });
    let (main, (copy, _)) = in_conflict(&mut a, &mut b);
    let want = match main.as_str() {
        "alpha's edit" => "doc (conflict, Kitchen-Laptop).txt",
        _ => "doc (conflict, Study- 1-2).txt",
    };
    assert_eq!(copy, want);
    // called something else, it gives the copy its new name, though
    // nothing in the folder changed
    for (d, name) in [("Study: 1/2", "Attic"), ("Kitchen/Laptop", "Hall")] {
        a.cli(&["rename-device", d, name]);
    }
    let want = match main.as_str() {
        "alpha's edit" => "doc (conflict, Hall).txt",
        _ => "doc (conflict, Attic).txt",
    };
    wait("the copy has the device's new name", 30, || {
        let named = |d: &Dev| shown(d).contains_key(want);
        named(&a) && named(&b)
    });
}

/// What `d` shows but `doc.txt`: the copies, by name.
fn copies(d: &Dev) -> BTreeMap<String, String> {
    let mut s = shown(d);
    s.remove("doc.txt");
    s
}

/// The ways programs save a file.
const WAYS: [&str; 5] = [
    "in place",
    "renamed over, as KeePassXC and most editors do",
    "in place, not cut to nothing first",
    "the old one moved aside, a new one written, the old one deleted",
    "deleted and written anew",
];

fn save(d: &Dev, name: &str, text: &str, way: usize) {
    let at = d.p(name);
    match way {
        0 => std::fs::write(&at, text).unwrap(),
        1 => {
            let new = d.p("doc.txt.new");
            std::fs::write(&new, text).unwrap();
            std::fs::File::open(&new).unwrap().sync_all().unwrap();
            std::fs::rename(&new, &at).unwrap();
        }
        2 => {
            use std::io::Write;
            let mut f = std::fs::File::options().write(true).open(&at).unwrap();
            f.write_all(text.as_bytes()).unwrap();
            f.set_len(text.len() as u64).unwrap();
            f.sync_all().unwrap();
        }
        3 => {
            let old = d.p("doc.txt~");
            std::fs::rename(&at, &old).unwrap();
            std::fs::write(&at, text).unwrap();
            std::fs::remove_file(&old).unwrap();
        }
        _ => {
            std::fs::remove_file(&at).unwrap();
            std::fs::write(&at, text).unwrap();
        }
    }
}

/// D383: a save of the main file, whichever way a program makes it and on
/// whichever device, leaves the copy, and the copy its name.
#[test]
fn a_save_leaves_the_copy_until_somebody_deletes_it() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    let (_, (copy, other)) = in_conflict(&mut a, &mut b);
    for (way, how) in WAYS.iter().enumerate() {
        for (d, who) in [(&a, "alpha"), (&b, "beta")] {
            let text = format!("{who} saved it {how}");
            save(d, "doc.txt", &text, way);
            let want = files(&[("doc.txt", &text), (&copy, &other)]);
            assert_eq!(shown(d), want, "at once, on {who}: {how}");
            wait(&format!("both show it, {who}: {how}"), 30, || {
                shown(&a) == want && shown(&b) == want
            });
        }
    }
    let said = a.cli(&["conflicts"]);
    assert!(said.contains(&copy), "{said}");
    // the history has what was saved, each once
    let history = ask(&a, &json!({"cmd": "history", "path": "doc.txt"}));
    let versions = history["versions"].as_array().unwrap();
    assert_eq!(versions.len(), 3 + 2 * WAYS.len(), "{history}");
    let now = versions.iter().filter(|v| v["current"] == json!(true));
    assert_eq!(now.count(), 2, "{history}");
    // an old version brought back is a save too
    ask(
        &b,
        &json!({"cmd": "restore", "path": "doc.txt", "version": 1}),
    );
    let want = files(&[("doc.txt", "first"), (&copy, &other)]);
    wait("the first version is back, beside the copy", 30, || {
        shown(&a) == want && shown(&b) == want
    });
    std::fs::remove_file(b.p(&copy)).unwrap();
    let want = files(&[("doc.txt", "first")]);
    wait("the copy is deleted", 30, || {
        shown(&a) == want && shown(&b) == want
    });
    assert!(!a.cli(&["conflicts"]).contains("doc.txt"));
}

/// A copy is a file like any: it is written to, saved over, renamed and
/// moved, and the main file stays what it is.
#[test]
fn a_copy_is_a_file_like_any_other() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    let (main, (copy, other)) = in_conflict(&mut a, &mut b);
    let both = |want: &BTreeMap<String, String>, what: &str| {
        wait(what, 30, || shown(&a) == *want && shown(&b) == *want);
    };
    for (way, how) in WAYS.iter().enumerate().take(3) {
        for (d, who) in [(&a, "alpha"), (&b, "beta")] {
            let text = format!("the copy, by {who} {way}");
            save(d, &copy, &text, way);
            let want = files(&[("doc.txt", &main), (&copy, &text)]);
            assert_eq!(shown(d), want, "at once, on {who}: {how}");
            both(&want, &format!("the copy saved, {who}: {how}"));
        }
    }
    // by an application
    let saved = root.path().join("saved");
    std::fs::write(&saved, &other).unwrap();
    ask(&b, &json!({"cmd": "write", "from": saved, "path": copy}));
    both(&files(&[("doc.txt", &main), (&copy, &other)]), "written");
    // renamed and moved: a file of its own
    std::fs::rename(a.p(&copy), a.p("other.txt")).unwrap();
    both(
        &files(&[("doc.txt", &main), ("other.txt", &other)]),
        "the copy is a file of its own",
    );
    assert!(!b.cli(&["conflicts"]).contains("doc.txt"));

    // under the file's own name it is the file
    let (main, (copy, other)) = in_conflict_over(&mut a, &mut b, ["alpha 2", "beta 2"]);
    assert_ne!(main, other);
    std::fs::rename(b.p(&copy), b.p("doc.txt")).unwrap();
    assert_eq!(read(&b.p("doc.txt")).as_deref(), Some(other.as_str()));
    let want = files(&[
        ("doc.txt", &other),
        ("other.txt", &read(&a.p("other.txt")).unwrap()),
    ]);
    wait("the copy took the file's place", 30, || {
        shown(&a) == want && shown(&b) == want
    });

    // the same through the interface
    std::fs::remove_file(a.p("other.txt")).unwrap();
    wait("beta has heard", 30, || shown(&b).len() == 1);
    let (main, (copy, other)) = in_conflict_over(&mut a, &mut b, ["alpha 3", "beta 3"]);
    ask(&a, &json!({"cmd": "mkdir", "path": "kept"}));
    ask(
        &a,
        &json!({"cmd": "move", "from": copy, "to": "kept/mine.txt"}),
    );
    wait("moved", 30, || {
        [&a, &b].into_iter().all(|d| {
            shown(d) == files(&[("doc.txt", &main)])
                && read(&d.p("kept/mine.txt")).as_deref() == Some(other.as_str())
        })
    });
}

/// Both go on apart after they had met, saving many times: one version
/// more of each stretch apart, and no heap; and a third device that comes
/// later shows the same.
#[test]
fn many_saves_apart_leave_no_heap_and_a_third_device_shows_the_same() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    let (_, (copy, other)) = in_conflict(&mut a, &mut b);
    let many = |who: &'static str| {
        move |d: &Dev| {
            for k in 0..5 {
                save(d, "doc.txt", &format!("{who} {k}"), k % 2);
                d.cli(&["flush"]);
            }
        }
    };
    apart(&mut a, &mut b, many("alpha"), many("beta"));
    let texts = |d: &Dev| -> Vec<String> {
        let mut t: Vec<String> = shown(d).into_values().collect();
        t.sort();
        t
    };
    let mut want = vec!["alpha 4".to_owned(), "beta 4".to_owned(), other.clone()];
    want.sort();
    wait("both show the three", 60, || {
        texts(&a) == want && shown(&a) == shown(&b)
    });
    assert_eq!(shown(&a)[&copy], other, "the copy has its name");
    let mut c = Dev::new(root.path(), "gamma", free_port());
    c.start();
    pair(&a, &c);
    c.wait_mounted();
    wait("gamma shows the same", 60, || shown(&c) == shown(&a));
    // a copy deleted here does not come back with a save made there
    let copies_were = copies(&a);
    assert_eq!(copies_were.len(), 2);
    b.stop();
    c.stop();
    std::fs::remove_file(a.p(&copy)).unwrap();
    a.cli(&["flush"]);
    a.stop();
    c.start();
    c.wait_mounted();
    save(&c, "doc.txt", "gamma's", 1);
    c.cli(&["flush"]);
    a.start();
    a.wait_mounted();
    b.start();
    b.wait_mounted();
    wait(
        "the copy is gone for all, and the save is there",
        60,
        || {
            let s = shown(&a);
            s.len() == 2
                && s["doc.txt"] == "gamma's"
                && !s.values().any(|t| *t == other)
                && shown(&b) == s
                && shown(&c) == s
        },
    );
}

/// The same change made on both is one file.
#[test]
fn the_same_content_saved_apart_is_no_conflict() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two(root.path());
    let long = "the same on both, and too long to be in the entry itself. ".repeat(100);
    let write = |d: &Dev| std::fs::write(d.p("doc.txt"), &long).unwrap();
    apart(&mut a, &mut b, write, write);
    std::fs::write(a.p("after.txt"), "later").unwrap();
    std::fs::write(b.p("too.txt"), "later").unwrap();
    let want = files(&[
        ("after.txt", "later"),
        ("doc.txt", &long),
        ("too.txt", "later"),
    ]);
    wait("both show one file", 60, || {
        shown(&a) == want && shown(&b) == want
    });
    assert!(!a.cli(&["conflicts"]).contains("doc.txt"));
}

/// Two people and the folder they share: a save by either leaves the
/// other's version until one of them deletes it.
#[test]
fn a_folder_two_people_share_keeps_the_copy_too() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "ana", free_port());
    let mut b = Dev::new(root.path(), "bo", free_port());
    for (d, name) in [(&mut a, "ana"), (&mut b, "bo")] {
        d.start();
        d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
    }
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", "Ana"]);
    b.cli(&["accept", code.trim(), "--name", "Ana"]);
    let folder = |d: &Dev| -> Option<std::path::PathBuf> {
        let mut list = std::fs::read_dir(d.p("People")).ok()?;
        Some(list.next()?.ok()?.path())
    };
    wait("each has the other's folder", 30, || {
        folder(&a).is_some() && folder(&b).is_some()
    });
    let doc = |d: &Dev| folder(d).unwrap().join("doc.txt");
    let see = |d: &Dev| -> BTreeMap<String, String> {
        let list = std::fs::read_dir(folder(d).unwrap()).expect("listed");
        list.filter_map(|e| {
            let e = e.unwrap();
            Some((e.file_name().into_string().unwrap(), read(&e.path())?))
        })
        .collect()
    };
    std::fs::write(doc(&a), "first").unwrap();
    wait("Bo has it", 30, || {
        see(&b) == files(&[("doc.txt", "first")])
    });
    apart(
        &mut a,
        &mut b,
        |a| std::fs::write(doc(a), "Ana's").unwrap(),
        |b| std::fs::write(doc(b), "Bo's").unwrap(),
    );
    wait("both have both", 60, || {
        let s = see(&a);
        s.len() == 2 && see(&b).values().eq(s.values()) || {
            let (x, y) = (see(&a), see(&b));
            x.len() == 2 && y.len() == 2 && x["doc.txt"] == y["doc.txt"]
        }
    });
    let other = |d: &Dev| {
        let mut s = see(d);
        s.remove("doc.txt");
        s.pop_first().unwrap()
    };
    let (was_a, was_b) = (other(&a), other(&b));
    assert_eq!(was_a.1, was_b.1);
    for (d, text) in [(&a, "Ana saves"), (&b, "Bo saves"), (&a, "Ana again")] {
        std::fs::write(doc(d), text).unwrap();
        wait(text, 30, || {
            [(&a, &was_a), (&b, &was_b)]
                .into_iter()
                .all(|(d, was)| see(d) == files(&[("doc.txt", text), (&was.0, &was.1)]))
        });
    }
    std::fs::remove_file(folder(&b).unwrap().join(&was_b.0)).unwrap();
    wait("deleted for both", 30, || {
        see(&a).len() == 1 && see(&b) == see(&a)
    });
}
