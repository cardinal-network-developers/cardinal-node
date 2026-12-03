//! Two devices that meet again after one wrote while the other was away
//! (`sync.md#push`, D113): the one that found the difference pushes the
//! stripe the opener named and lists the rest; a device that does not help
//! others now (on battery, or a metered network) pushes nothing, and what it
//! holds is fetched with `want` all the same.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;
use serde_json::json;

/// What the device's log says it pushed when it answered exchanges: the
/// `pushed` counts of its "exchange ... from ..." lines.
fn pushed(d: &Dev) -> Vec<u64> {
    d.log()
        .lines()
        .filter(|l| l.contains("exchange ") && l.contains(" lacked here, "))
        .filter_map(|l| {
            let before = l.split(" pushed,").next()?;
            before.rsplit(' ').next()?.parse().ok()
        })
        .collect()
}

fn meet_again(helps: bool) -> (Dev, Dev, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = Dev::new(root.path(), "beta", free_port());
    a.start();
    b.start();
    let out = a.cli(&["init", "--yes", "--name", "alpha"]);
    assert!(out.contains("Set up"), "{out}");
    a.wait_mounted();
    reply(
        &a,
        &json!({"cmd": "conditions", "plugged_in": helps, "metered": !helps}),
    );
    for i in 0..10 {
        std::fs::write(a.p(&format!("a{i:02}.txt")), format!("alpha {i}\n")).unwrap();
    }
    a.cli(&["flush"]);
    pair(&a, &b);
    b.wait_mounted();
    wait("beta has alpha's files", 60, || {
        (0..10).all(|i| {
            read(&b.p(&format!("a{i:02}.txt"))).as_deref() == Some(&format!("alpha {i}\n"))
        })
    });

    // Alpha writes with beta away, in many commits; they meet again.
    b.stop();
    for i in 0..20 {
        std::fs::write(a.p(&format!("later{i:02}.txt")), format!("later {i}\n")).unwrap();
        a.cli(&["flush"]);
    }
    b.start();
    b.wait_mounted();
    std::fs::write(b.p("from-beta.txt"), "beta\n").unwrap();
    wait("beta has what alpha wrote while it was away", 90, || {
        (0..20).all(|i| {
            read(&b.p(&format!("later{i:02}.txt"))).as_deref() == Some(&format!("later {i}\n"))
        })
    });
    wait("alpha has beta's file", 60, || {
        read(&a.p("from-beta.txt")).as_deref() == Some("beta\n")
    });
    for d in [&a, &b] {
        let log = d.log();
        assert!(!log.contains("malformed exchange"), "{}: {log}", d.name);
    }
    (a, b, root)
}

#[test]
fn what_one_device_lacks_is_pushed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let (a, _b, _root) = meet_again(true);
    let p = pushed(&a);
    assert!(
        p.iter().any(|n| *n > 0),
        "alpha answered exchanges but pushed nothing: {p:?}\n{}",
        a.log()
    );
}

#[test]
fn a_device_that_does_not_help_pushes_nothing() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let (a, _b, _root) = meet_again(false);
    let p = pushed(&a);
    assert!(!p.is_empty(), "alpha answered no exchange\n{}", a.log());
    assert!(p.iter().all(|n| *n == 0), "alpha pushed: {p:?}");
}
