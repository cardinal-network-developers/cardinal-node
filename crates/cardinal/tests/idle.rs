//! What a service does while nobody uses it: the threads that save changes
//! sleep until there is one, and a change still reaches the other device
//! at once.

mod common;

use std::time::{Duration, Instant};

use common::*;

/// How often the threads of this name have been woken, all together, and
/// how many there are.
fn woken(d: &Dev, name: &str) -> (u64, usize) {
    let pid = d.child.as_ref().unwrap().id();
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
    let mut each = Vec::new();
    for t in threads.flatten() {
        if read(&t.path().join("comm")).is_some_and(|c| c.trim() == name) {
            let status = read(&t.path().join("status")).unwrap_or_default();
            let count = status
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"));
            each.push(count.unwrap().trim().parse::<u64>().unwrap());
        }
    }
    (each.iter().sum(), each.len())
}

#[test]
fn nothing_wakes_to_look_for_changes() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = Dev::new(root.path(), "beta", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    std::fs::write(a.p("a.txt"), "0").unwrap();
    wait("it arrives", 30, || read(&b.p("a.txt")).is_some());
    wait("nothing waits to be saved", 30, || {
        a.status()["pending_changes"] == false
    });

    // Three seconds with nothing to do: 150 times each, once.
    let committer = "cardinal-commit";
    let (before, threads) = woken(&a, committer);
    assert!(threads > 0, "the thread is found by its name");
    let start = Instant::now();
    wait("three seconds", 10, || {
        start.elapsed() > Duration::from_secs(3)
    });
    let times = woken(&a, committer).0 - before;
    println!("woken {times} times in 3 s, {threads} threads");

    // And a save goes out as soon as the quiet period is over.
    let mut took = Vec::new();
    for n in 1..=5 {
        let text = n.to_string();
        let start = Instant::now();
        std::fs::write(a.p("a.txt"), &text).unwrap();
        wait("it arrives", 30, || {
            read(&b.p("a.txt")) == Some(text.clone())
        });
        took.push(start.elapsed());
    }
    took.sort();
    println!("from the save to the other device: {took:?}");
    assert!(times <= 5, "woken {times} times with nothing to do");
    assert!(took[2] < Duration::from_secs(2), "{took:?}");
}
