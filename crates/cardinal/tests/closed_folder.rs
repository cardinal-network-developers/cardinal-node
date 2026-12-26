//! The folder the files are shown in is read-only while they are not: a
//! program that saves there while Cardinal is stopped says so at once,
//! where its file reached no other device and kept the folder from being
//! mounted again (`fs/bare.rs`).

mod common;

use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::*;

fn kill(d: &mut Dev) {
    if let Some(mut c) = d.child.take() {
        c.kill().unwrap(); // SIGKILL
        c.wait().unwrap();
    }
}

fn clear_dead_mount(d: &Dev) {
    let mut c = std::process::Command::new("fusermount3");
    let _ = c.args(["-u", "-z"]).arg(&d.mount).status();
}

/// Whether its owner may write in it.
fn writable(p: &Path) -> bool {
    p.metadata().unwrap().permissions().mode() & 0o200 != 0
}

/// `name`, set up, its files shown, with a letter among them.
fn ready(root: &Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    std::fs::write(d.p("letter.txt"), "Dear Bo").unwrap();
    d.cli(&["flush"]);
    d
}

/// Saves as programs do: over a file, by a new one renamed over it, and in
/// a new folder. None of it works, and nothing is left there.
fn cannot_save(d: &Dev) {
    let denied = |r: std::io::Result<()>| {
        assert_eq!(r.unwrap_err().kind(), ErrorKind::PermissionDenied);
    };
    denied(std::fs::write(d.p("letter.txt"), "Dear Cy"));
    denied(std::fs::write(d.p("letter.txt.tmp"), "Dear Cy"));
    denied(std::fs::create_dir(d.p("drafts")));
    assert_eq!(std::fs::read_dir(&d.mount).unwrap().count(), 0);
}

fn shows_the_letter(d: &Dev) {
    d.wait_mounted();
    assert_eq!(read(&d.p("letter.txt")).as_deref(), Some("Dear Bo"));
    std::fs::write(d.p("saved.txt"), "as ever").unwrap();
    std::fs::remove_file(d.p("saved.txt")).unwrap();
}

#[test]
fn a_program_cannot_save_there_while_cardinal_is_stopped() {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = ready(root.path(), "ana");
    let bo = ready(root.path(), "bo");
    ana.stop();
    cannot_save(&ana);
    // another person's on the same computer is its own
    shows_the_letter(&bo);
    ana.start();
    shows_the_letter(&ana);

    kill(&mut ana);
    assert!(std::fs::write(ana.p("letter.txt"), "Dear Cy").is_err());
    clear_dead_mount(&ana);
    cannot_save(&ana);
    ana.start();
    shows_the_letter(&ana);
    // killed, and the next start clears what it left
    kill(&mut ana);
    ana.start();
    shows_the_letter(&ana);
}

/// `unmount` leaves it so, or the same would happen there; showing the
/// files somewhere else gives it back.
#[test]
fn it_is_writable_again_once_the_files_are_shown_elsewhere() {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = ready(root.path(), "ana");
    ana.cli(&["unmount"]);
    cannot_save(&ana);
    ana.stop();
    cannot_save(&ana);
    let first = ana.mount.clone();
    ana.mount = root.path().join("Ana's files");
    ana.start();
    shows_the_letter(&ana);
    assert!(writable(&first));
    std::fs::write(first.join("mine.txt"), "not in Cardinal").unwrap();

    // a folder with things of hers in it is refused, and left as it is
    let e = ana.try_cli(&["mount", first.to_str().unwrap()]);
    let said = String::from_utf8_lossy(&e.stderr).into_owned();
    assert!(
        !e.status.success() && said.contains("\"mine.txt\""),
        "{said}"
    );
    assert!(writable(&first));
    let said = ana.cli(&["status"]);
    assert!(
        said.contains("holds something that is not in Cardinal: \"mine.txt\""),
        "{said}"
    );
    std::fs::remove_file(first.join("mine.txt")).unwrap();
    ana.cli(&["mount"]);
    ana.mount = first;
    shows_the_letter(&ana);
    assert!(writable(&root.path().join("Ana's files")));
    assert!(ana.status()["mount_unavailable"].is_null());
}

/// Where the folder cannot be made read-only, the files are shown all the
/// same, and the log says so. Here the note of it cannot be written; a file
/// system without permissions is in `fs/bare.rs`.
#[test]
fn a_folder_that_cannot_be_read_only_is_mounted_all_the_same() {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("ana/closed-folder/in the way")).unwrap();
    let mut ana = ready(root.path(), "ana");
    shows_the_letter(&ana);
    let log = ana.log();
    assert!(log.contains("cannot be made read-only"), "{log}");
    ana.stop();
    assert!(writable(&ana.mount));
    ana.start();
    shows_the_letter(&ana);
}

/// From a version that knows nothing of it, and back: `CARDINAL2_OLD_BIN`
/// is the release before.
#[test]
fn the_release_before_leaves_it_and_can_be_put_back() {
    let Some(old) = std::env::var_os("CARDINAL2_OLD_BIN") else {
        return skipping("CARDINAL2_OLD_BIN is not set");
    };
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let new = std::mem::replace(&mut ana.bin, old.clone().into());
    ana.mount = root.path().join("Ana's files");
    ana.start();
    ana.cli(&["init", "--yes", "--name", "ana"]);
    ana.wait_mounted();
    std::fs::write(ana.p("letter.txt"), "Dear Bo").unwrap();
    ana.cli(&["flush"]);
    ana.stop();
    assert!(writable(&ana.mount));
    ana.bin = new;
    ana.start();
    shows_the_letter(&ana);
    ana.stop();
    cannot_save(&ana);

    // as `go-back.sh` does
    let note = ana.home.join("closed-folder");
    let line = "[ ! -f \"$0\" ] || chmod u+w -- \"$(cat \"$0\")\"";
    let mut sh = std::process::Command::new("sh");
    assert!(sh.args(["-c", line]).arg(&note).status().unwrap().success());
    ana.bin = old.into();
    ana.start();
    shows_the_letter(&ana);
}
