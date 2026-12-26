//! A file changed before its content is on this device is downloaded
//! first, and nothing else waits for that: not the rest of the folder, not
//! the service (review of 2026-12-21, findings 2 and 12). The device that has the
//! content is stopped in the middle, so that the download takes as long as
//! the test likes.

mod common;

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use common::*;
use serde_json::json;

const SIZE: usize = 24 << 20;

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.extend_from_slice(&x.to_le_bytes());
    }
    v.truncate(n);
    v
}

fn on_demand(root: &std::path::Path, name: &'static str) -> Dev {
    let d = Dev::new(root, name, free_port());
    std::fs::write(
        d.home.join("config.toml"),
        "[daemon]\nretention = \"on-demand\"\n",
    )
    .unwrap();
    d
}

fn signal(d: &Dev, what: &str) {
    let pid = d.child.as_ref().unwrap().id().to_string();
    let mut kill = std::process::Command::new("kill");
    assert!(kill.args([what, &pid]).status().unwrap().success());
}

/// What `f` gives, on a thread of its own, since what hangs in the folder
/// cannot be called back: `None` if it takes longer than `secs`.
fn within<T: Send + 'static>(secs: u64, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(secs)).ok()
}

/// Appends a byte to `film`, which `there` has and `here` does not, while
/// `there` is stopped; `beside` is a folder of the same space at `here`.
fn append_while_nobody_answers(here: &mut Dev, there: &Dev, film: PathBuf, beside: PathBuf) {
    signal(there, "-STOP");
    let (tx, appended) = mpsc::channel();
    let path = film.clone();
    std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.seek(SeekFrom::End(0)).unwrap();
        tx.send(f.write_all(b"x")).unwrap();
    });
    let mut stuck = Vec::new();
    for n in 0..3 {
        assert!(
            appended.recv_timeout(Duration::from_millis(300)).is_err(),
            "the content came from a device that is stopped"
        );
        // Another file is written, read and saved, which has the service
        // show the folder what changed; and it answers.
        let other = beside.join(format!("n{n}.txt"));
        let wrote = within(5, move || {
            std::fs::write(&other, "hello").unwrap();
            std::fs::read(&other).unwrap()
        });
        if wrote.as_deref() != Some(b"hello") {
            stuck.push(format!("the folder, round {n}"));
        }
        let mut asked = here.cmd();
        let ok = within(5, move || asked.args(["status"]).output().unwrap().status);
        if !ok.is_some_and(|s| s.success()) {
            stuck.push(format!("status, round {n}"));
        }
        if !stuck.is_empty() {
            break;
        }
    }
    signal(there, "-CONT");
    if !stuck.is_empty() {
        // nothing asks a service that hangs to stop
        let mut c = here.child.take().unwrap();
        c.kill().unwrap();
        c.wait().unwrap();
        panic!("hung while a file was downloaded: {stuck:?}");
    }
    let wrote = appended.recv_timeout(Duration::from_secs(60));
    wrote.expect("the append ends").expect("and is taken");
    let mut want = noise(SIZE, 7);
    want.push(b'x');
    assert!(std::fs::read(&film).unwrap() == want, "content and append");
    here.cli(&["flush"]);
    wait("it is saved", 30, || {
        here.status()["pending_changes"] == false
    });
}

#[test]
fn changing_a_file_not_here_yet_holds_nothing_else_up() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = on_demand(root.path(), "beta");
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    std::fs::write(a.p("film.bin"), noise(SIZE, 7)).unwrap();
    a.cli(&["flush"]);
    let film = b.p("film.bin");
    wait("beta sees it", 60, || {
        std::fs::metadata(&film).is_ok_and(|m| m.len() == SIZE as u64)
    });
    let beside = b.mount.clone();
    append_while_nobody_answers(&mut b, &a, film, beside);
    let path = a.p("film.bin");
    wait("alpha has the change", 60, || {
        std::fs::metadata(&path).is_ok_and(|m| m.len() == SIZE as u64 + 1)
    });
    // Cut to a size, and moved to a name that stays on this device: both
    // take the content first.
    std::fs::write(b.p(".cardinalignore"), "*.mine\n").unwrap();
    for name in ["cut.bin", "moved.bin"] {
        std::fs::write(a.p(name), noise(300_000, 9)).unwrap();
    }
    wait("beta sees both", 60, || {
        let len = |n: &str| std::fs::metadata(b.p(n)).map(|m| m.len()).unwrap_or(0);
        len("cut.bin") == 300_000 && len("moved.bin") == 300_000
    });
    let cut = std::fs::OpenOptions::new().write(true).open(b.p("cut.bin"));
    cut.unwrap().set_len(1000).unwrap();
    std::fs::rename(b.p("moved.bin"), b.p("moved.mine")).unwrap();
    assert!(std::fs::read(b.p("cut.bin")).unwrap() == noise(300_000, 9)[..1000]);
    assert!(std::fs::read(b.p("moved.mine")).unwrap() == noise(300_000, 9));
    wait("alpha has both changes", 60, || {
        std::fs::read(a.p("cut.bin")).is_ok_and(|b| b == noise(300_000, 9)[..1000])
            && !a.p("moved.bin").exists()
    });
}

/// Two people, ana and bo, in one group, whose files come to each only when
/// they are opened.
fn in_a_group(root: &std::path::Path) -> (Dev, Dev) {
    let person = |name| {
        let mut d = on_demand(root, name);
        d.start();
        d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
        d
    };
    let (a, b) = (person("ana"), person("bo"));
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", "Ana"]);
    b.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("they have each other", 30, || {
        a.cli(&["contacts"]).to_lowercase().contains("bo")
    });
    ask(&a, &json!({"cmd": "contact", "who": "bo", "name": "Bo"}));
    let made = ask(
        &a,
        &json!({"cmd": "group-create", "name": "Family", "people": ["Bo"]}),
    );
    let g = made["group"].clone();
    wait("the offer", 30, || {
        let offers = ask(&b, &json!({"cmd": "groups"}))["offers"].clone();
        offers.as_array().is_some_and(|o| !o.is_empty())
    });
    ask(&b, &json!({"cmd": "group-join", "group": g}));
    wait("the folder", 30, || {
        [&a, &b].iter().all(|d| d.p("Groups/Family").is_dir())
    });
    (a, b)
}

#[test]
fn changing_a_groups_file_not_here_yet_holds_nothing_else_up() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, mut b) = in_a_group(root.path());
    let (hers, his) = (a.p("Groups/Family"), b.p("Groups/Family"));
    std::fs::write(hers.join("film.bin"), noise(SIZE, 7)).unwrap();
    a.cli(&["flush"]);
    let film = his.join("film.bin");
    wait("bo sees it", 60, || {
        std::fs::metadata(&film).is_ok_and(|m| m.len() == SIZE as u64)
    });
    append_while_nobody_answers(&mut b, &a, film, his);
}

/// A folder moved to another space is copied and then deleted, and the copy
/// takes as long as the download does (finding 12).
#[test]
fn what_is_added_to_a_folder_while_it_is_moved_is_not_deleted_with_it() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b) = in_a_group(root.path());
    let (hers, his) = (a.p("Groups/Family/Trip"), b.p("Groups/Family/Trip"));
    std::fs::create_dir(&hers).unwrap();
    std::fs::write(hers.join("film.bin"), noise(SIZE, 7)).unwrap();
    std::fs::write(hers.join("plan.txt"), "by train").unwrap();
    a.cli(&["flush"]);
    wait("bo sees it", 60, || {
        std::fs::metadata(his.join("film.bin")).is_ok_and(|m| m.len() == SIZE as u64)
            && read(&his.join("plan.txt")).as_deref() == Some("by train")
    });
    signal(&a, "-STOP");
    let socket = b.socket();
    let moving = |to: &'static str| {
        let from = "Groups/Family/Trip";
        let (tx, answer) = mpsc::channel();
        let (socket, req) = (
            socket.clone(),
            json!({"cmd": "move", "from": from, "to": to}),
        );
        std::thread::spawn(move || tx.send(reply_at(&socket, &req)));
        answer
    };
    let answer = moving("Trip");
    assert!(
        answer.recv_timeout(Duration::from_millis(500)).is_err(),
        "the content came from a device that is stopped"
    );
    std::fs::write(his.join("new.txt"), "added meanwhile").unwrap();
    std::fs::write(his.join("plan.txt"), "by boat").unwrap();
    b.cli(&["flush"]);
    signal(&a, "-CONT");
    let said = answer.recv_timeout(Duration::from_secs(60)).unwrap();
    assert_eq!(
        read(&his.join("new.txt")).as_deref(),
        Some("added meanwhile")
    );
    assert_eq!(read(&his.join("plan.txt")).as_deref(), Some("by boat"));
    assert!(his.join("film.bin").exists());
    let said = said.to_string();
    assert!(said.contains("while it was being moved"), "{said}");
    // Left alone, it moves whole.
    let answer = moving("Trip again");
    answer.recv_timeout(Duration::from_secs(60)).unwrap();
    wait("it is there and gone from here", 30, || {
        read(&b.p("Trip again/new.txt")).as_deref() == Some("added meanwhile") && !his.exists()
    });
    assert_eq!(
        read(&b.p("Trip again/plan.txt")).as_deref(),
        Some("by boat")
    );
    assert!(std::fs::read(b.p("Trip again/film.bin")).unwrap() == noise(SIZE, 7));
}
