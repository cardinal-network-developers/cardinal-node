//! A daemon killed in the middle of things, as a crash would (`kill -9`),
//! keeps what an application flushed, and commits it when it starts again
//! (`profiles.md#mapping-to-a-disk-guidance`, core D54).

mod common;

use std::io::Write;

use common::*;

fn kill(d: &mut Dev) {
    if let Some(mut c) = d.child.take() {
        c.kill().unwrap(); // SIGKILL
        c.wait().unwrap();
    }
    let _ = std::process::Command::new("fusermount3")
        .args(["-u", "-z"])
        .arg(&d.mount)
        .status();
}

#[test]
fn what_an_application_flushed_survives_a_kill() {
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "ana", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "ana"]);
    a.wait_mounted();
    std::fs::create_dir(a.p("drafts")).unwrap();
    // flushed, and killed well inside the 200 ms the folder waits to commit
    let mut f = std::fs::File::create(a.p("drafts/letter.txt")).unwrap();
    f.write_all(b"flushed before the crash").unwrap();
    f.sync_all().unwrap();
    kill(&mut a);
    drop(f);
    a.start();
    a.wait_mounted();
    wait("the flushed file is back", 30, || {
        read(&a.p("drafts/letter.txt")).as_deref() == Some("flushed before the crash")
    });
    assert!(a.log().contains("taking up 1 files"), "{}", a.log());
    // and it is committed, not only staged again
    wait("it is committed", 30, || {
        a.status()["pending_changes"] == false
    });
    a.stop();
    a.start();
    a.wait_mounted();
    assert_eq!(
        read(&a.p("drafts/letter.txt")).as_deref(),
        Some("flushed before the crash")
    );
}

/// Review of 2026-12-21, finding 3: what was written and never flushed was
/// deleted at the start after a kill, though it was whole on the disk.
#[test]
fn what_nobody_flushed_is_not_deleted_after_a_kill() {
    use std::os::unix::fs::PermissionsExt;
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "ana", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "ana"]);
    a.wait_mounted();
    std::fs::write(a.p("letter.txt"), "Dear Bo, all of it").unwrap();
    a.cli(&["flush"]);
    // Killed well inside the 200 ms the folder waits to commit: a new file
    // is where it was, as on any disk; an edit, which may be cut short, is
    // beside the file it was to change.
    std::fs::write(a.p("new.txt"), "written").unwrap();
    std::fs::write(a.p("letter.txt"), "Dear B").unwrap();
    let mut gone = std::fs::File::create(a.p("gone.txt")).unwrap();
    gone.write_all(b"deleted while it was open").unwrap();
    std::fs::remove_file(a.p("gone.txt")).unwrap();
    kill(&mut a);
    drop(gone);
    a.start();
    a.wait_mounted();
    let shows = |a: &Dev| {
        let mut names: Vec<String> = std::fs::read_dir(&a.mount)
            .map(|rd| rd.flatten())
            .map(|rd| rd.map(|e| e.file_name().to_string_lossy().into_owned()))
            .map(|names| names.collect())
            .unwrap_or_default();
        names.sort();
        names
    };
    let want = ["letter (recovered).txt", "letter.txt", "new.txt"];
    wait("all of it is there", 30, || shows(&a) == want);
    assert_eq!(read(&a.p("new.txt")).as_deref(), Some("written"));
    assert_eq!(
        read(&a.p("letter.txt")).as_deref(),
        Some("Dear Bo, all of it")
    );
    assert_eq!(
        read(&a.p("letter (recovered).txt")).as_deref(),
        Some("Dear B")
    );
    let v = a.status();
    assert_eq!(v["recovered_files"], 1, "the person is told");
    assert!(a.cli(&["status"]).contains("(recovered)"));
    wait("it is saved", 30, || a.status()["pending_changes"] == false);

    // Saving fails for a while, as on a full disk; what is written
    // meanwhile waits, and outlives a kill, as whole as it was.
    let tmp = a.home.join("blobs").join("tmp");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::write(a.p("thesis.odt"), vec![b'x'; 100_000]).unwrap();
    std::fs::write(a.p("new.txt"), vec![b'y'; 100_000]).unwrap();
    wait("a commit fails", 20, || {
        a.log().contains("cannot save changes")
    });
    let flushed = |a: &Dev| {
        let rd = std::fs::read_dir(a.home.join("staging")).unwrap().flatten();
        rd.filter_map(|e| read(&e.path()))
            .filter(|place| place.contains("\"flushed\":true"))
            .count()
    };
    wait("both are flushed while they wait", 20, || flushed(&a) == 2);
    kill(&mut a);
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    a.start();
    a.wait_mounted();
    for (name, byte) in [("thesis.odt", b'x'), ("new.txt", b'y')] {
        wait("it is there", 30, || {
            std::fs::read(a.p(name)).is_ok_and(|b| b == vec![byte; 100_000])
        });
    }
    assert_eq!(a.status()["recovered_files"], 0);
    wait("it is saved", 30, || a.status()["pending_changes"] == false);
    wait("nothing is left waiting", 30, || {
        std::fs::read_dir(a.home.join("staging")).is_ok_and(|rd| rd.count() == 0)
    });
}

#[test]
fn a_stop_while_saving_fails_keeps_what_was_written() {
    use std::os::unix::fs::PermissionsExt;
    if !fuse_available() {
        eprintln!("no FUSE here; skipped");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "ana", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "ana"]);
    a.wait_mounted();
    // saving fails, as on a full disk
    let tmp = a.home.join("blobs").join("tmp");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o555)).unwrap();
    let mut f = std::fs::File::create(a.p("kept.txt")).unwrap();
    f.write_all(&vec![b'x'; 100_000]).unwrap();
    f.sync_all().unwrap();
    drop(f);
    wait("a commit fails", 20, || {
        a.log().contains("cannot save changes")
    });
    a.stop();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
    a.start();
    a.wait_mounted();
    wait("the file is back", 30, || {
        std::fs::read(a.p("kept.txt")).is_ok_and(|b| b.len() == 100_000)
    });
    wait("it is committed", 30, || {
        a.status()["pending_changes"] == false
    });
}

#[test]
fn an_edit_taken_up_after_a_crash_keeps_one_made_elsewhere_meanwhile() {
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
    std::fs::write(a.p("doc.txt"), b"first").unwrap();
    a.cli(&["flush"]);
    wait("beta has it", 30, || {
        read(&b.p("doc.txt")).as_deref() == Some("first")
    });
    // beta edits and flushes, and dies before it commits
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(b.p("doc.txt"))
        .unwrap();
    f.write_all(b"beta's edit").unwrap();
    f.sync_all().unwrap();
    kill(&mut b);
    drop(f);
    // alpha edits it meanwhile
    std::fs::write(a.p("doc.txt"), b"alpha's edit").unwrap();
    a.cli(&["flush"]);
    wait("alpha committed", 30, || {
        a.status()["pending_changes"] == false
    });
    // beta hears of alpha's edit before it takes its own up again, at mount
    b.start_with(&["--no-mount"]);
    let history = |d: &Dev| d.cli(&["history", "doc.txt"]);
    wait("beta has alpha's edit", 30, || history(&b) == history(&a));
    b.cli(&["mount", b.mount.to_str().unwrap()]);
    b.wait_mounted();
    let versions = |d: &Dev| -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&d.mount)
            .map(|rd| {
                rd.flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("doc"))
                    .filter_map(|e| read(&e.path()))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    };
    wait("both edits are kept, on both devices", 60, || {
        let want = vec!["alpha's edit".to_owned(), "beta's edit".to_owned()];
        versions(&a) == want && versions(&b) == want
    });
}

/// The logs of a device's spaces, with their lengths.
fn logs(d: &Dev) -> Vec<(std::path::PathBuf, u64)> {
    let spaces = std::fs::read_dir(d.home.join("spaces")).unwrap().flatten();
    let logs = spaces.map(|s| s.path().join("entries.log"));
    logs.filter_map(|p| Some((p.clone(), std::fs::metadata(&p).ok()?.len())))
        .collect()
}

/// Review of 2026-12-21, finding 18: a wrong length in the middle of a
/// space's log cut off every entry after it, and with them files that no
/// other device had yet.
#[test]
fn damage_in_a_log_costs_no_other_entry() {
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
    let both_have = |a: &Dev, b: &Dev, name: &str| {
        wait(&format!("both have {name}"), 60, || {
            [a, b].iter().all(|d| read(&d.p(name)).is_some())
        });
    };
    std::fs::write(a.p("before.txt"), "before").unwrap();
    both_have(&a, &b, "before.txt");
    let before = logs(&a);
    std::fs::write(a.p("both.txt"), "both").unwrap();
    both_have(&a, &b, "both.txt");
    b.stop();
    for n in 0..3 {
        std::fs::write(a.p(&format!("here{n}.txt")), "only here").unwrap();
        a.cli(&["flush"]);
    }
    a.stop();
    // the entry of both.txt, which beta has
    let mut damaged = 0;
    for (path, now) in logs(&a) {
        let Some((_, was)) = before.iter().find(|(p, was)| *p == path && *was < now) else {
            continue;
        };
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[*was as usize + 3] ^= 0x40;
        std::fs::write(&path, &bytes).unwrap();
        damaged += 1;
        println!("{} damaged at {was} of {now}", path.display());
    }
    assert!(damaged > 0);
    a.start();
    b.start();
    a.wait_mounted();
    b.wait_mounted();
    for name in ["both.txt", "here0.txt", "here1.txt", "here2.txt"] {
        both_have(&a, &b, name);
    }
    assert!(a.log().contains("is damaged"), "{}", a.log());
}
