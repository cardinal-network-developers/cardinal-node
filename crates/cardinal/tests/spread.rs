//! Copies of a person's files over their own devices, none of which keeps
//! everything (`blobs.md#taking-up-copies`, D329, D330): what is written on
//! one is taken up by another, a damaged copy is found and made again,
//! nothing is dropped on the word of a device that cannot prove it, taking
//! up and dropping come to rest, and the person says how many copies they
//! want.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15 ^ seed;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A device that keeps files on demand, up to `budget` bytes, and looks
/// after copies several times a second.
fn small(root: &Path, name: &'static str, budget: u64) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    std::fs::write(
        d.home.join("config.toml"),
        format!("[daemon]\nretention = \"on-demand\"\non_demand_budget = {budget}\n"),
    )
    .unwrap();
    for (k, v) in [
        ("CARDINAL2_TEST_SPREAD_INTERVAL_MS", "400"),
        ("CARDINAL2_TEST_SPREAD_AGAIN_MS", "1500"),
        ("CARDINAL2_TEST_CHECK_INTERVAL_MS", "1000"),
        ("CARDINAL2_TEST_CHECK_MIN_AGE_MS", "1"),
        ("CARDINAL2_TEST_FREE_MIN_AGE_MS", "0"),
    ] {
        d.env.push((k.into(), v.into()));
    }
    d
}

fn tally(d: &Dev) -> Value {
    d.status()["copies"]["tally"].clone()
}

fn kept_by(d: &Dev, name: &str) -> u64 {
    let s = d.status();
    let all = s["copies"]["partly"].as_array().cloned();
    let one = all.unwrap_or_default().into_iter();
    let one = one
        .filter(|k| k["name"] == name)
        .map(|k| k["files"].as_u64());
    one.flatten().sum()
}

fn blobs(d: &Dev) -> u64 {
    dir_size(&d.home.join("blobs"))
}

fn write(d: &Dev, name: &str, data: &[u8]) {
    std::fs::write(d.p(name), data).unwrap();
    d.cli(&["flush"]);
    wait("written", 30, || {
        d.status()["pending_changes"].as_bool() == Some(false)
    });
}

/// Overwrites every stored piece with as many bytes of nothing.
fn damage(d: &Dev) -> usize {
    fn all(p: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(p).unwrap().flatten() {
            match e.file_type().unwrap().is_dir() {
                true => all(&e.path(), out),
                false => out.push(e.path()),
            }
        }
    }
    let mut files = Vec::new();
    all(&d.home.join("blobs"), &mut files);
    for f in &files {
        let len = std::fs::metadata(f).unwrap().len() as usize;
        std::fs::write(f, vec![0; len]).unwrap();
    }
    files.len()
}

#[test]
fn small_devices_keep_a_file_between_them() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = small(root.path(), "alpha", 1 << 30);
    let mut b = small(root.path(), "beta", 1 << 30);
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    let data = content(2 << 20, 1);
    write(&a, "photo.bin", &data);

    // Alone, it has one copy, and says so.
    wait("alpha says there is one copy", 20, || {
        let t = tally(&a);
        t["files"] == 1 && t["one"] == 1 && t["fewer"] == 1 && t["none"] == 0
    });
    let st = a.cli(&["status"]);
    assert!(
        st.contains("1 file has only one copy, and is to have 2"),
        "{st}"
    );

    // Beta takes it up, unasked and unopened.
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    wait("beta takes up a copy", 40, || blobs(&b) > 2 << 20);
    wait("alpha counts beta's copy", 20, || {
        tally(&a)["fewer"] == 0 && kept_by(&a, "beta") == 1
    });
    wait("beta counts both", 20, || {
        tally(&b)["fewer"] == 0 && kept_by(&b, "alpha") == 1
    });

    // How many copies is the person's to say, on any device.
    assert!(a.cli(&["copies"]).contains("2 copies"));
    a.cli(&["copies", "3"]);
    wait("three are wanted on beta too", 20, || {
        b.cli(&["copies"]).contains("3 copies") && tally(&b)["fewer"] == 1
    });
    assert!(!a.try_cli(&["copies", "0"]).status.success());
    a.cli(&["copies", "--unset"]);
    wait("two are enough again", 20, || tally(&b)["fewer"] == 0);

    // Beta's disk goes bad. What it holds is no copy any more: it finds
    // that by itself, and fetches it again.
    assert!(damage(&b) > 10);
    wait("beta mends its copy", 60, || {
        let mut good = 0;
        for e in walk(&b.home.join("blobs")) {
            let bytes = std::fs::read(&e).unwrap_or_default();
            if bytes.iter().any(|x| *x != 0) {
                good += bytes.len();
            }
        }
        good > 2 << 20 && tally(&a)["fewer"] == 0 && tally(&b)["fewer"] == 0
    });

    // With both copies there and two wanted, neither may be dropped below
    // that for nothing; wanting room, alpha lets its go and reads it still.
    let held = blobs(&a);
    a.stop();
    let config = a.home.join("config.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("1073741824", "1000")).unwrap();
    a.start();
    a.wait_mounted();
    wait("alpha makes room", 60, || {
        a.try_cli(&["free-space", "--yes"]);
        blobs(&a) + (1 << 20) < held
    });
    assert_eq!(std::fs::read(a.p("photo.bin")).unwrap(), data);
}

fn walk(p: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
        match e.file_type().is_ok_and(|t| t.is_dir()) {
            true => out.extend(walk(&e.path())),
            false => out.push(e.path()),
        }
    }
    out
}

/// A device that keeps files on demand stays within its budget however many
/// films are watched on it, and finds again what the pieces it holds belong
/// to once their index is gone, as earlier builds left them (review of
/// 2026-12-21, finding 10).
#[test]
fn films_watched_stay_within_the_budget() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let budget = 4 << 20;
    let mut a = small(root.path(), "alpha", 1 << 30);
    let mut b = small(root.path(), "beta", budget);
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    // one copy is enough, so that beta only views
    a.cli(&["copies", "1"]);
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    for i in 0..4 {
        let film = content(3 << 20, 200 + i);
        let name = format!("film-{i}.bin");
        write(&a, &name, &film);
        wait("beta watches it", 40, || {
            std::fs::read(b.p(&name)).is_ok_and(|got| got == film)
        });
        wait("beta is within its budget", 30, || {
            b.cli(&["free-space", "--yes"]);
            blobs(&b) <= budget
        });
    }
    // the index of the last is lost: its pieces are found again, by it
    b.stop();
    let mut held = walk(&b.home.join("blobs"));
    held.retain(|p| std::fs::metadata(p).is_ok_and(|m| m.len() > 0));
    let size = |p: &std::path::PathBuf| std::fs::metadata(p).unwrap().len();
    let pieces = held.len();
    for p in held.iter().filter(|p| size(p) < 8192) {
        std::fs::remove_file(p).unwrap();
    }
    assert!(walk(&b.home.join("blobs")).len() < pieces, "no index found");
    b.start();
    wait("beta finds what its pieces belong to", 40, || {
        b.log().contains("found again what")
    });
    wait("beta is within its budget again", 30, || {
        b.cli(&["free-space", "--yes"]);
        blobs(&b) <= budget
    });
}

/// The only other copy is damaged on its disk: a device that wants room
/// keeps its own.
#[test]
fn a_damaged_copy_lets_nothing_be_dropped() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = small(root.path(), "alpha", 1 << 30);
    let mut b = small(root.path(), "beta", 1 << 30);
    // beta neither reads through its disk nor takes up again on its own
    // once it has a copy: alpha's asking is what finds the damage
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    let data = content(2 << 20, 2);
    write(&a, "video.bin", &data);
    b.start();
    pair(&a, &b);
    wait("beta takes up a copy", 40, || kept_by(&a, "beta") == 1);
    b.stop();
    for (k, v) in &mut b.env {
        if k == "CARDINAL2_TEST_SPREAD_INTERVAL_MS" {
            *v = "600000".into();
        }
    }
    damage(&b);
    a.stop();
    std::fs::write(
        a.home.join("config.toml"),
        "[daemon]\nretention = \"on-demand\"\non_demand_budget = 1000\n",
    )
    .unwrap();
    a.start();
    b.start();
    a.wait_mounted();
    wait("they are in touch", 30, || {
        a.status()["devices"]
            .as_array()
            .is_some_and(|d| d.iter().any(|d| d["name"] == "beta" && d["online"] == true))
    });
    for _ in 0..3 {
        a.cli(&["free-space", "--yes"]);
    }
    assert!(blobs(&a) > 2 << 20, "dropped with no other whole copy");
    assert_eq!(std::fs::read(a.p("video.bin")).unwrap(), data);
}

/// Three devices, each too small for all of it: what they take up and what
/// they drop come to rest, every file is still whole somewhere, and nothing
/// moves any more.
#[test]
fn taking_up_and_dropping_come_to_rest() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    const FILES: u64 = 12;
    const SIZE: usize = 512 << 10;
    // 6 MiB of files, twice over, in three times 4 MiB, of which copies may
    // take 3: not all can have two
    let mut a = small(root.path(), "alpha", 4 << 20);
    let mut b = small(root.path(), "beta", 4 << 20);
    let mut c = small(root.path(), "gamma", 4 << 20);
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    c.start();
    pair(&a, &c);
    for d in [&b, &c] {
        d.wait_mounted();
    }
    for i in 0..FILES {
        write(&a, &format!("{i}.bin"), &content(SIZE, 100 + i));
    }
    // each makes room now and then, as the daily pass would, until nothing
    // has moved for a while
    let all = [&a, &b, &c];
    let mut last = [0; 3];
    let mut since = Instant::now();
    wait("they come to rest", 120, || {
        for d in all {
            d.try_cli(&["free-space", "--yes"]);
        }
        let now = all.map(blobs);
        if now != last {
            (last, since) = (now, Instant::now());
        }
        since.elapsed() > Duration::from_secs(8)
            && now.iter().all(|n| *n <= (4 << 20) + (256 << 10))
    });
    eprintln!("at rest: {last:?}");
    let took: usize = all
        .iter()
        .map(|d| d.log().matches("took up copies").count())
        .sum();
    assert!(last[1] > 0 && last[2] > 0, "nobody took up anything");
    assert!(took < 60, "took up {took} times: chasing its own tail");
    for d in all {
        // counted again every second or two
        wait("every file has a copy somewhere", 20, || {
            tally(d)["none"] == 0
        });
    }
    for i in 0..FILES {
        let got = std::fs::read(c.p(&format!("{i}.bin"))).unwrap();
        assert!(got == content(SIZE, 100 + i), "{i} is not whole");
    }
}
