//! A person updates one device at a time, so a release has to work beside
//! the one before it. `CARDINAL2_OLD_BIN` names that release's binary, and
//! `CARDINAL2_BIN_0_1_27` that of 0.1.27, for the one test that needs a
//! release from before groups made for a call.
//!
//! Skipped (with a message) without it, or when `/dev/fuse` or `fusermount3`
//! is missing.
//!
//! 0.1.19 does not work beside 0.1.18: pairing, the sync turns and the
//! link's reset frame all changed, so against 0.1.18 only
//! `data_written_by_the_old_version_opens` and the two that check the
//! person is told (`an_old_device_that_cannot_be_read_is_named`,
//! `an_old_contact_that_cannot_be_read_is_named`) pass. The rest hold
//! again against 0.1.19 and later.
//!
//! D113 changed reconciliation on the wire: 0.1.29 and this release
//! reconcile nothing with each other. What a notice carries still travels
//! (`updating_one_device_leaves_both_syncing` holds), and a store 0.1.29
//! wrote runs here; but a device cannot join across them, nor be offered a
//! group, so the four tests that pair or offer across them are ignored.
//!
//! The fresh start (D116 to D128, branch `fresh-start`): this build does
//! not read what 0.1.31 and earlier wrote, and they do not verify what it
//! writes. Its proofs of possession sign another text (D126), its store is
//! format 3, and its guardian kinds and invitations changed. Against such
//! a release, the tests whose names say `fresh_start` check that every
//! mixing fails plainly: a store is refused in words and left as it was,
//! pairing fails saying why, and an invitation makes nothing on either
//! side. The tests of working beside the release before were ignored until
//! the release before was one made after the fresh start.
//!
//! The 2 line's first release (0.2.0) has no release before of its own:
//! `CARDINAL2_OLD_BIN` is 0.1.31 for it, and
//! `the_2_line_installs_and_runs_beside_0_1_without_touching_it` checks
//! that the two are installed and run on one machine apart in every path,
//! and that 0.1.x's `cardinal update` offers nothing of this line. A 0.1.x
//! binary is run with 0.1.x's names for its settings (`CARDINAL_HOME`, ...)
//! as well, and a home of its own (`common::Dev::cmd`).
//!
//! From 0.2.0 on, the release before is of this line. The tests of the
//! fresh start, and of this line beside 0.1.x, are about 0.1.x: given a
//! release of this line they say so and pass. The tests of working beside
//! the release before run against one of this line, and given 0.1.x say so
//! and pass: a store it wrote opens, one device of two updated, pairing
//! either way, an old device beside contacts, a new device with an old
//! host, an old device or contact read (nothing to say), and a new device
//! that gets a contact's log from the release before, and back. Three stay
//! ignored, being of 0.1.x alone (their reasons say which). A release is
//! checked with both: `CARDINAL2_OLD_BIN` the release before, then the
//! real 0.1.31.
//!
//! D336 changed the handshake: 0.2.4 and this release drop each other's
//! first packet in silence, so neither can tell the other from a device
//! that is off. The seven tests in which the two connect are ignored until
//! the release before is one with the new handshake; a store 0.2.4 wrote
//! still opens (`data_written_by_the_old_version_opens`).

mod common;

use std::path::{Path, PathBuf};

use common::*;

fn old_bin() -> Option<PathBuf> {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return None;
    }
    let old = std::env::var_os("CARDINAL2_OLD_BIN").map(PathBuf::from);
    if old.is_none() {
        skipping("CARDINAL2_OLD_BIN is not set");
    }
    old
}

/// The last release before groups made for a call (D92), named apart from
/// the release before: a later one knows them, so it is no stand-in.
fn bin_before_call_groups() -> Option<PathBuf> {
    old_bin()?;
    let old = std::env::var_os("CARDINAL2_BIN_0_1_27").map(PathBuf::from);
    if old.is_none() {
        skipping("CARDINAL2_BIN_0_1_27 is not set");
    }
    old
}

/// Whether `old` is of 0.1.x, from before the fresh start, as the tests
/// of the fresh start and of this line beside 0.1.x need. One of this
/// line is told, and the test passes: it has nothing to check.
fn of_0_1(old: &Path, what: &str) -> bool {
    let says = std::process::Command::new(old)
        .arg("version")
        .output()
        .unwrap();
    let says = String::from_utf8_lossy(&says.stdout).into_owned();
    let of = says.starts_with("cardinal 0.1.");
    if !of {
        eprintln!(
            "the release before is of this line ({}): {what} is checked against 0.1.31",
            says.lines().next().unwrap_or_default()
        );
    }
    of
}

/// Whether `old` is of this line, as the tests of working beside the
/// release before need. One of 0.1.x is told, and the test passes: across
/// the fresh start nothing pairs (`pairing_across_the_fresh_start_fails_plainly`).
fn of_this_line(old: &Path, what: &str) -> bool {
    let says = std::process::Command::new(old)
        .arg("version")
        .output()
        .unwrap();
    let says = String::from_utf8_lossy(&says.stdout).into_owned();
    let of = says.starts_with("cardinal2 0.");
    if !of {
        eprintln!(
            "the release before is {}, across the fresh start: {what} needs one of this line",
            says.lines().next().unwrap_or_default()
        );
    }
    of
}

fn old_device(root: &Path, name: &'static str, old: &Path) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.bin = old.to_owned();
    // Up to 0.1.28 a code shown is advertised even with discovery off: on
    // loopback, then.
    d.env
        .push(("CARDINAL2_TEST_MDNS_INTERFACE".into(), "127.0.0.1".into()));
    // Another build: a release, or the one before, while the version is
    // not yet raised.
    let version = d.cli(&["version"]);
    let this = std::process::Command::new(BIN)
        .arg("version")
        .output()
        .unwrap();
    let this = String::from_utf8_lossy(&this.stdout).into_owned();
    assert_ne!(version, this, "the old binary is this one");
    d
}

fn first(d: &mut Dev) {
    d.start();
    d.cli(&["init", "--yes", "--name", d.name]);
    d.wait_mounted();
}

fn write(d: &Dev, name: &str, text: &str) {
    std::fs::write(d.p(name), text).unwrap();
    d.cli(&["flush"]);
}

fn arrives(d: &Dev, name: &str, text: &str) {
    wait(&format!("{name} on {}", d.name), 60, || {
        read(&d.p(name)).as_deref() == Some(text)
    });
}

fn both_ways(a: &Dev, b: &Dev, round: &str) {
    let name = format!("from-{}-{round}.txt", a.name);
    write(a, &name, round);
    arrives(b, &name, round);
    let name = format!("from-{}-{round}.txt", b.name);
    write(b, &name, round);
    arrives(a, &name, round);
}

fn update(d: &mut Dev) {
    d.stop();
    d.bin = BIN.into();
    d.start();
    d.wait_mounted();
}

fn no_panic(d: &Dev) {
    let log = d.log();
    assert!(!log.contains("panicked"), "{log}");
    let lines = log.lines();
    for l in lines.filter(|l| l.contains("WARN") || l.contains("ERROR")) {
        eprintln!("{}: {l}", d.name);
    }
}

/// One device, updated on its own: what the old version wrote opens, and
/// the new one goes on writing beside it.
#[test]
fn data_written_by_the_old_version_opens() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "a store the release before wrote") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    first(&mut a);
    write(&a, "old.txt", "written by the old version");
    update(&mut a);
    assert_eq!(read(&a.p("old.txt")).unwrap(), "written by the old version");
    write(&a, "new.txt", "written by the new one");
    a.stop();
    a.start();
    a.wait_mounted();
    assert_eq!(read(&a.p("old.txt")).unwrap(), "written by the old version");
    assert_eq!(read(&a.p("new.txt")).unwrap(), "written by the new one");
    no_panic(&a);
}

#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn updating_one_device_leaves_both_syncing() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "updating one device of two") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    let mut b = old_device(root.path(), "beta", &old);
    first(&mut a);
    b.start();
    pair(&a, &b);
    both_ways(&a, &b, "before");

    update(&mut b);
    assert_eq!(read(&b.p("from-alpha-before.txt")).unwrap(), "before");
    both_ways(&a, &b, "after");

    // Each in turn has to find the other again.
    a.stop();
    a.start();
    a.wait_mounted();
    both_ways(&a, &b, "old-restarted");
    b.stop();
    b.start();
    b.wait_mounted();
    both_ways(&a, &b, "new-restarted");

    update(&mut a);
    both_ways(&a, &b, "both-updated");
    no_panic(&a);
    no_panic(&b);
}

#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn pairing_works_across_versions() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "pairing across versions") {
        return;
    }
    let root = tempfile::tempdir().unwrap();

    let mut new = Dev::new(root.path(), "new", free_port());
    let mut joins = old_device(root.path(), "joins-old", &old);
    first(&mut new);
    joins.start();
    pair(&new, &joins);
    both_ways(&new, &joins, "old-joined");

    let mut older = old_device(root.path(), "older", &old);
    let mut joins = Dev::new(root.path(), "joins-new", free_port());
    first(&mut older);
    joins.start();
    pair(&older, &joins);
    both_ways(&older, &joins, "new-joined");
}

#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn an_old_device_lives_beside_contacts() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "an old device beside contacts") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let mut phone = old_device(root.path(), "phone", &old);
    let mut bo = Dev::new(root.path(), "bo", free_port());
    first(&mut ana);
    phone.start();
    pair(&ana, &phone);
    first(&mut bo);

    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let done = bo.cli(&["accept", code.trim()]);
    assert!(done.contains("Connected to Ana"), "{done}");
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    ana.cli(&["say", "bo", "hello bo"]);
    wait("bo reads it", 30, || {
        bo.cli(&["messages", "Ana"]).contains("hello bo")
    });

    // The phone has been sent records and a space it knows nothing about.
    both_ways(&ana, &phone, "with-a-contact");
    phone.stop();
    phone.start();
    phone.wait_mounted();
    both_ways(&ana, &phone, "phone-restarted");
    no_panic(&phone);

    update(&mut phone);
    both_ways(&ana, &phone, "phone-updated");
    wait("the phone lists bo", 30, || {
        phone.cli(&["contacts"]).contains("bo")
    });
    wait("the phone reads the conversation", 30, || {
        phone.cli(&["messages", "bo"]).contains("hello bo")
    });
}

#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn a_new_device_with_an_old_host() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "a new device with an old host") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let mut host = old_device(root.path(), "host", &old);
    let mut bo = Dev::new(root.path(), "bo", free_port());
    first(&mut ana);
    host.start();
    pair(&ana, &host);
    let at = format!("127.0.0.1:{}", host.port);
    let made = host.cli(&["host", "--address", &at]);
    eprintln!("host says: {made}");
    both_ways(&ana, &host, "host-named");
    first(&mut bo);

    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana", "--hosts-only"]);
    let done = bo.cli(&["accept", code.trim(), "--hosts-only"]);
    assert!(done.contains("Connected to Ana"), "{done}");
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    let said = ana.cli(&["say", "bo", "through hosts"]);
    eprintln!("say: {said}");
    both_ways(&ana, &host, "after-a-hosts-only-contact");
    no_panic(&host);
    no_panic(&ana);
}

/// Two people and three devices on the release before, with what people have
/// after a while: messages, a group, shared files, an earlier version, and
/// things deleted and brought back. All are updated together, as D336 asks.
/// Nothing is lost, everyone reaches everyone, and what comes next works on
/// what is there: a new device, and one taken off.
#[test]
fn a_household_updates_together() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "a household on the release before") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = old_device(root.path(), "ana", &old);
    let mut phone = old_device(root.path(), "phone", &old);
    let mut bo = old_device(root.path(), "bo", &old);
    first(&mut ana);
    first(&mut bo);
    phone.start();
    pair(&ana, &phone);
    phone.wait_mounted();
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    let says = |d: &Dev, args: &[&str], what: &str| {
        wait(&format!("{} has {what:?}", d.name), 60, || {
            let o = d.try_cli(args);
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains(what)
        });
    };
    says(&ana, &["contacts"], "bo");

    ana.cli(&["say", "bo", "before one"]);
    says(&bo, &["messages", "Ana"], "before one");
    bo.cli(&["say", "Ana", "before two"]);
    says(&phone, &["messages", "bo"], "before two");
    ana.cli(&["group", "create", "Family", "bo"]);
    says(&bo, &["groups"], "Family");
    bo.cli(&["group", "join", "Family"]);
    says(&ana, &["group", "members", "Family"], "bo");
    bo.cli(&["group", "say", "Family", "group before"]);
    says(&phone, &["group", "messages", "Family"], "group before");

    write(&ana, "notes.txt", "first");
    arrives(&phone, "notes.txt", "first");
    write(&phone, "notes.txt", "second");
    arrives(&ana, "notes.txt", "second");
    std::fs::create_dir(ana.p("Trip")).unwrap();
    write(&ana, "Trip/tickets.txt", "two seats");
    write(&ana, "Trip/draft.txt", "never mind");
    write(&ana, "gone.txt", "not needed");
    arrives(&phone, "gone.txt", "not needed");
    // a file taken out, then its folder, and the folder brought back
    std::fs::remove_file(ana.p("Trip/draft.txt")).unwrap();
    std::fs::remove_file(ana.p("gone.txt")).unwrap();
    ana.cli(&["flush"]);
    std::fs::remove_file(ana.p("Trip/tickets.txt")).unwrap();
    std::fs::remove_dir(ana.p("Trip")).unwrap();
    ana.cli(&["flush"]);
    ana.cli(&["undelete", "Trip"]);
    if !ana.p("Trip/tickets.txt").exists() {
        ana.cli(&["undelete", "Trip/tickets.txt"]);
    }
    arrives(&phone, "Trip/tickets.txt", "two seats");
    wait("the phone let go of what was deleted", 60, || {
        !phone.p("gone.txt").exists() && !phone.p("Trip/draft.txt").exists()
    });
    write(&ana, "People/bo/list.txt", "for bo");
    arrives(&bo, "People/Ana/list.txt", "for bo");
    write(&bo, "Groups/Family/plan.txt", "from bo");
    arrives(&phone, "Groups/Family/plan.txt", "from bo");
    let sheet = ana.cli(&["recovery", "sheet"]);
    let listing = |d: &Dev, dir: &str| {
        let all = std::fs::read_dir(d.p(dir)).unwrap();
        let mut all: Vec<_> = all.map(|e| e.unwrap().file_name()).collect();
        all.sort();
        all
    };
    let dirs = ["", "Trip", "People/bo", "Groups/Family"];
    let before = dirs.map(|dir| listing(&ana, dir));

    for d in [&mut ana, &mut phone, &mut bo] {
        d.stop();
    }
    for d in [&mut ana, &mut phone, &mut bo] {
        update(d);
    }

    for d in [&ana, &phone] {
        wait(&format!("{} shows what it did", d.name), 30, || {
            dirs.iter().all(|dir| d.p(dir).is_dir()) && dirs.map(|dir| listing(d, dir)) == before
        });
        arrives(d, "notes.txt", "second");
        arrives(d, "Trip/tickets.txt", "two seats");
        arrives(d, "People/bo/list.txt", "for bo");
        arrives(d, "Groups/Family/plan.txt", "from bo");
        let text = d.cli(&["messages", "bo"]);
        assert!(
            text.contains("before one") && text.contains("before two"),
            "{text}"
        );
        says(d, &["group", "messages", "Family"], "group before");
        assert!(d.cli(&["deleted"]).contains("gone.txt"));
    }
    arrives(&bo, "People/Ana/list.txt", "for bo");
    assert_eq!(
        ana.cli(&["recovery", "sheet"]).lines().count(),
        sheet.lines().count()
    );

    // They reach each other, and go on.
    both_ways(&ana, &phone, "after");
    phone.cli(&["say", "bo", "after one"]);
    says(&bo, &["messages", "Ana"], "after one");
    bo.cli(&["group", "say", "Family", "group after"]);
    says(&ana, &["group", "messages", "Family"], "group after");
    write(&bo, "People/Ana/list.txt", "for bo, and back");
    arrives(&phone, "People/bo/list.txt", "for bo, and back");
    ana.cli(&["restore", "notes.txt", "--version", "1"]);
    arrives(&phone, "notes.txt", "first");
    phone.cli(&["undelete", "gone.txt"]);
    arrives(&ana, "gone.txt", "not needed");

    // A new device gets it all, and the phone goes, with its key.
    let mut tablet = Dev::new(root.path(), "tablet", free_port());
    tablet.start();
    pair(&ana, &tablet);
    tablet.wait_mounted();
    arrives(&tablet, "Trip/tickets.txt", "two seats");
    arrives(&tablet, "Groups/Family/plan.txt", "from bo");
    says(&tablet, &["messages", "bo"], "before one");
    ana.cli(&["remove-device", "phone"]);
    write(&ana, "People/bo/later.txt", "without the phone");
    arrives(&bo, "People/Ana/later.txt", "without the phone");
    bo.cli(&["group", "say", "Family", "still here"]);
    says(&tablet, &["group", "messages", "Family"], "still here");
    both_ways(&ana, &tablet, "at the end");
    for d in [&ana, &phone, &bo, &tablet] {
        no_panic(d);
    }
}

/// Whether `devices` on `d` says its device `name` runs software from
/// before D113 (`old_software`).
fn says_old(d: &Dev, name: &str) -> bool {
    let all = control(d, serde_json::json!({"cmd": "devices"}));
    all["devices"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|x| x["name"] == name && x["old_software"] == true)
}

/// A device on the release before D113 that pairs with this one cannot
/// join (it reconciles nothing with it), and `devices` on this one says
/// so: `old_software` (`interface.md`, `status`), from the pairing on,
/// and across a restart of this one.
#[test]
#[ignore = "of a release from before D113, which no release of this line is: across the fresh start nothing pairs (pairing_across_the_fresh_start_fails_plainly)"]
fn an_old_device_that_pairs_is_said_to_run_older_software() {
    let Some(old) = old_bin() else { return };
    let root = tempfile::tempdir().unwrap();
    let mut new = Dev::new(root.path(), "new", free_port());
    let mut joins = old_device(root.path(), "joins-old", &old);
    first(&mut new);
    joins.start();
    let mut shower = joins
        .cmd()
        .args(["pair"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(shower.stdout.take().unwrap());
    let (mut code, mut at) = (None, None);
    let mut line = String::new();
    while code.is_none() || at.is_none() {
        line.clear();
        let n = std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        assert!(n > 0, "pair ended early");
        let l = line.trim();
        // this line's command, or 0.1.x's
        let shown = l.strip_prefix("cardinal2 pair ");
        if let Some(c) = shown.or_else(|| l.strip_prefix("cardinal pair ")) {
            code = Some(c.to_owned());
        }
        if let Some(i) = l.find("--at ") {
            let shown = l[i + 5..].trim_end_matches(|c: char| !c.is_ascii_digit());
            let port = shown.rsplit(':').next().unwrap();
            at = Some(format!("127.0.0.1:{port}"));
        }
    }
    let typed = new.cli(&["pair", &code.unwrap(), "--at", &at.unwrap()]);
    assert!(typed.contains("Added"), "{typed}");
    wait("new says joins-old runs older software", 60, || {
        says_old(&new, "joins-old")
    });
    // and after a restart, before they meet again
    joins.stop();
    let _ = shower.kill();
    let _ = shower.wait();
    new.stop();
    new.start();
    new.wait_mounted();
    assert!(says_old(&new, "joins-old"), "{}", new.log());
    no_panic(&new);
}

/// What `contacts` on `d` lists for the one contact it has, as JSON.
fn only_contact(d: &Dev) -> serde_json::Value {
    let v = control(d, serde_json::json!({"cmd": "contacts"}));
    v["contacts"][0].clone()
}

fn control(d: &Dev, req: serde_json::Value) -> serde_json::Value {
    common::ask(d, &req)
}

/// What `status` on `d` says of its device `name` that it cannot read, if
/// anything.
fn unreadable_device(d: &Dev, name: &str) -> Option<serde_json::Value> {
    let st = d.status();
    let devices = st["devices"].as_array().cloned().unwrap_or_default();
    let dv = devices.into_iter().find(|x| x["name"] == name)?;
    dv["unreadable"]
        .is_object()
        .then(|| dv["unreadable"].clone())
}

fn count(log: &str, all: &[&str]) -> usize {
    log.lines()
        .filter(|l| all.iter().all(|w| l.contains(w)))
        .count()
}

/// A release this one cannot read (0.1.18 beside 0.1.19): two of a
/// person's devices, one updated, do not sync, and the updated one says so
/// in `status`, at WARN once, and dials the other less often. Against a
/// release it reads, they sync and nothing is said.
#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn an_old_device_that_cannot_be_read_is_named() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "an old device read or named") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    let mut b = old_device(root.path(), "beta", &old);
    first(&mut a);
    b.start();
    pair(&a, &b);
    both_ways(&a, &b, "before");
    update(&mut b);

    write(&a, "after.txt", "after");
    let mut said = None;
    wait("beta syncs with alpha, or says why not", 90, || {
        if read(&b.p("after.txt")).as_deref() == Some("after") {
            return true;
        }
        said = unreadable_device(&b, "alpha");
        said.is_some()
    });
    let Some(said) = said else {
        assert!(unreadable_device(&b, "alpha").is_none());
        eprintln!("the old version is read: nothing to say");
        return;
    };
    let says = said["says"].as_str().unwrap().to_owned();
    eprintln!("beta says: {says} ({})", said["reason"]);
    assert!(says.starts_with("alpha "), "{says}");
    assert!(says.contains("Update"), "{says}");
    assert!(b.cli(&["status"]).contains(&says));

    // Sessions keep closing, alpha dialling as it always did; beta says it
    // once and dials alpha twice at most in the first 45 s.
    let dialled = count(&b.log(), &["connected to alpha", "outgoing"]);
    std::thread::sleep(std::time::Duration::from_secs(45));
    let log = b.log();
    let more = count(&log, &["connected to alpha", "outgoing"]) - dialled;
    assert!(more <= 2, "beta dialled alpha {more} times in 45 s");
    assert_eq!(count(&log, &["WARN", &says]), 1, "{log}");
    assert!(unreadable_device(&b, "alpha").is_some());

    // Updated, alpha syncs, and nothing is said any more.
    update(&mut a);
    both_ways(&a, &b, "both-updated");
    wait("beta reads alpha again", 60, || {
        unreadable_device(&b, "alpha").is_none()
    });
    no_panic(&a);
    no_panic(&b);
}

/// The same with a contact: their device, on the release this one cannot
/// read, is named in `contacts` and `contacts <name>`.
#[test]
fn an_old_contact_that_cannot_be_read_is_named() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "an old contact read or named") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = old_device(root.path(), "ana", &old);
    let mut bo = old_device(root.path(), "bo", &old);
    first(&mut ana);
    first(&mut bo);
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let done = bo.cli(&["accept", code.trim()]);
    assert!(done.contains("Connected to Ana"), "{done}");
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    ana.cli(&["say", "bo", "before"]);
    wait("bo reads it", 30, || {
        bo.cli(&["messages", "Ana"]).contains("before")
    });

    update(&mut bo);
    bo.cli(&["say", "Ana", "after"]);
    ana.cli(&["say", "bo", "after"]);
    // Messages may still come through a mailbox; the sessions cannot.
    let mut said = None;
    for _ in 0..90 {
        said = only_contact(&bo)["unreadable"].as_str().map(str::to_owned);
        if said.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let Some(says) = said else {
        eprintln!("the old version is read: nothing to say");
        assert!(bo.cli(&["messages", "Ana"]).contains("after"));
        return;
    };
    eprintln!("bo says: {says}");
    assert!(says.starts_with("One of Ana's devices "), "{says}");
    assert!(bo.cli(&["contacts"]).contains(&says));
    let status = control(
        &bo,
        serde_json::json!({"cmd": "contact-status", "who": "Ana"}),
    );
    let devices = status["devices"].as_array().cloned().unwrap_or_default();
    assert!(
        devices
            .iter()
            .any(|d| d["unreadable"]["says"] == says.as_str()),
        "{status}"
    );
    assert!(bo.cli(&["contacts", "Ana"]).contains(&says));
    no_panic(&bo);
}

/// D92, D93: a device on the release before groups made for a call sees
/// one as an ordinary group. Offered it and rung there, it drops the ring
/// and shows the offer; joined, it syncs both ways, and goes on syncing
/// after the mark is set false ("Keep this group").
#[test]
#[ignore = "of 0.1.27, from before groups made for a call, which nothing of this line pairs or meets (a_contact_across_the_fresh_start_makes_nothing)"]
fn an_old_device_in_a_call_group_sees_an_ordinary_group() {
    let Some(old) = bin_before_call_groups() else {
        return;
    };
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start_with(&["--no-mount"]);
    ana.cli(&["init", "--yes", "--name", "ana"]);
    let mut bo = old_device(root.path(), "bo", &old);
    bo.start_with(&["--no-mount"]);
    bo.cli(&["init", "--yes", "--name", "bo"]);
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("they meet", 30, || ana.cli(&["contacts"]).contains("bo"));
    common::ask(&ana, &json!({"cmd": "contact", "who": "bo", "name": "Bo"}));
    let made = common::ask(
        &ana,
        &json!({"cmd": "group-create", "name": "Call", "people": ["Bo"], "for_call": true}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    let offered = |d: &Dev| {
        let v = common::ask(d, &json!({"cmd": "groups"}));
        v["offers"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|o| o["group"] == g.as_str())
    };
    wait("bo is offered it", 30, || offered(&bo));
    // rung there, only offered: the old device drops the ring
    common::ask(
        &ana,
        &json!({"cmd": "call-start", "group": g, "ring": ["Bo"]}),
    );
    for _ in 0..8 {
        let c = common::ask(&bo, &json!({"cmd": "call"}));
        assert!(c["call"].is_null(), "{c}");
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    common::ask(&ana, &json!({"cmd": "call-end"}));
    assert!(offered(&bo));
    common::ask(&bo, &json!({"cmd": "group-join", "group": g}));
    let says = |d: &Dev, text: &str| {
        common::ask(d, &json!({"cmd": "say", "group": g, "text": text}));
    };
    let reads = |d: &Dev, text: &str| {
        wait(&format!("{} reads {text}", d.name), 30, || {
            common::ask(d, &json!({"cmd": "messages", "group": g}))
                .to_string()
                .contains(text)
        });
    };
    says(&ana, "from ana");
    reads(&bo, "from ana");
    says(&bo, "from bo");
    reads(&ana, "from bo");
    let listed = common::ask(&bo, &json!({"cmd": "groups"}));
    let mine = listed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["group"] == g.as_str())
        .cloned()
        .unwrap();
    assert!(
        mine.get("for_call").is_none(),
        "an old device knows no mark: {mine}"
    );
    common::ask(
        &ana,
        &json!({"cmd": "group-set", "group": g, "for_call": false}),
    );
    says(&ana, "kept");
    reads(&bo, "kept");
    says(&bo, "still here");
    reads(&ana, "still here");
    no_panic(&bo);
    no_panic(&ana);
}

/// The calendar program of this build, beside the binary under test.
fn calendar_at(d: &Dev) -> std::process::Command {
    let bin = std::path::PathBuf::from(BIN).with_file_name("cardinal-calendar");
    assert!(bin.exists(), "{} is not built", bin.display());
    let mut c = std::process::Command::new(bin);
    c.env("CARDINAL2_APP_SOCKET", d.home.join("control-apps.sock"));
    c
}

/// The simplified specification (D102 to D112) against a store the release
/// before wrote: a grant this device made to itself as a host (D107), a
/// group succeeded with the old space's keys in its genesis (`start` field
/// 7, D106), an approval for every space of an application (D105), and a
/// group made not to share its history (`start` field 2, D111), which Bo
/// joined. Updated, the device opens all of it, says it is still a host,
/// writes its device node in place of the grant once, lists the approval
/// as covering nothing, writes in both groups, and keeps going without a
/// panic; and Bo, updated too, reads what it wrote in the second.
#[test]
#[ignore = "of a 0.1.x store (groups made with --no-history, grants of D107), which this build refuses (a_store_from_before_the_fresh_start_is_refused_plainly)"]
fn a_store_the_old_version_wrote_runs_here() {
    let Some(old) = old_bin() else { return };
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut ana = old_device(root.path(), "ana", &old);
    ana.start_with(&["--no-mount"]);
    ana.cli(&["init", "--yes", "--name", "ana"]);
    let mut bo = old_device(root.path(), "bo", &old);
    bo.start_with(&["--no-mount"]);
    bo.cli(&["init", "--yes", "--name", "bo"]);
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("they meet", 30, || ana.cli(&["contacts"]).contains("bo"));
    common::ask(&ana, &json!({"cmd": "contact", "who": "bo", "name": "Bo"}));
    // a host by the person's act: 0.1.29 grants itself
    common::ask(&ana, &json!({"cmd": "host", "addresses": [at]}));
    let status = |d: &Dev| common::ask(d, &json!({"cmd": "status"}));
    assert_eq!(status(&ana)["hosts"], 1, "{}", status(&ana));
    // a group, and Bo taken out of it: its successor's genesis carries
    // the old space's keys (`start` field 7)
    let made = common::ask(
        &ana,
        &json!({"cmd": "group-create", "name": "Family", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    common::ask(&ana, &json!({"cmd": "say", "group": g, "text": "before"}));
    let moved = common::ask(
        &ana,
        &json!({"cmd": "group-remove", "group": g, "who": "Bo"}),
    );
    let g2 = moved["group"].as_str().unwrap_or(&g).to_owned();
    // a group that does not share its history with those added later,
    // which Bo joins: its genesis has a policy (`start` field 2). The old
    // command line makes it: `history` is no number this build sends.
    let made = ana.cli(&["group", "create", "Quiet", "Bo", "--no-history"]);
    let quiet = made.trim().rsplit(": ").next().unwrap().to_owned();
    assert_eq!(quiet.len(), 64, "{made}");
    common::ask(
        &ana,
        &json!({"cmd": "say", "group": quiet, "text": "quiet before"}),
    );
    let offered = |d: &Dev| {
        let v = common::ask(d, &json!({"cmd": "groups"}));
        v["offers"]
            .as_array()
            .is_some_and(|o| o.iter().any(|o| o["group"] == quiet))
    };
    wait("bo is offered quiet", 60, || offered(&bo));
    common::ask(&bo, &json!({"cmd": "group-join", "group": quiet}));
    let said = |d: &Dev, text: &str| {
        let m = common::ask(d, &json!({"cmd": "messages", "group": quiet}));
        m.to_string().contains(text)
    };
    wait("bo reads quiet", 60, || said(&bo, "quiet before"));
    // an approval for every calendar: the old service records the family
    let mut started = calendar_at(&ana)
        .args(["new", "Ana's calendar"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut asked = serde_json::Value::Null;
    wait("ana is asked", 30, || {
        asked = common::ask(&ana, &json!({"cmd": "app-questions"}))["questions"][0].clone();
        !asked.is_null()
    });
    let id = asked["id"].as_u64().unwrap().to_string();
    ana.cli(&["approve", &id]);
    assert!(started.wait().unwrap().success());
    let approvals = common::ask(&ana, &json!({"cmd": "approvals"}));
    assert_eq!(
        approvals["approvals"].as_array().unwrap().len(),
        1,
        "{approvals}"
    );
    bo.stop();

    // updated
    ana.stop();
    ana.bin = BIN.into();
    ana.start_with(&["--no-mount"]);
    wait("still a host", 30, || status(&ana)["hosts"] == 1);
    // the grant to itself became its device node, once
    let inspect_token = common::ask(&ana, &json!({"cmd": "inspect-on"}))["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let hosts_in_account = |d: &Dev| {
        let shown = common::ask(d, &json!({"cmd": "inspect", "token": inspect_token}));
        let spaces = shown["spaces"].as_array().cloned().unwrap_or_default();
        let account = spaces
            .iter()
            .find(|s| s["profile"] == 1)
            .expect("the account")["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let nodes = common::ask(
            d,
            &json!({"cmd": "inspect-nodes", "token": inspect_token, "space": account, "kind": 3}),
        );
        let all = nodes["nodes"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|n| n["deleted"] != true).count()
    };
    wait("the grant to itself is gone", 30, || {
        hosts_in_account(&ana) == 0
    });
    assert_eq!(status(&ana)["hosts"], 1);
    // the group, succeeded, opens and is written in
    let groups = common::ask(&ana, &json!({"cmd": "groups"}));
    assert!(groups.to_string().contains("Family"), "{groups}");
    common::ask(&ana, &json!({"cmd": "say", "group": g2, "text": "after"}));
    let shown = common::ask(&ana, &json!({"cmd": "messages", "group": g2}));
    assert!(shown.to_string().contains("after"), "{shown}");
    // the group made not to share its history opens and is written in
    // (D111: its policy is read as an unknown field)
    common::ask(
        &ana,
        &json!({"cmd": "say", "group": quiet, "text": "quiet after"}),
    );
    assert!(said(&ana, "quiet before") && said(&ana, "quiet after"));
    // the approval for every calendar covers nothing now (D105)
    let approvals = common::ask(&ana, &json!({"cmd": "approvals"}));
    let a = &approvals["approvals"][0];
    assert!(a["covers"].as_str().unwrap().starts_with("nothing"), "{a}");
    let listed = calendar_at(&ana).arg("list").output().unwrap();
    assert!(listed.status.success());
    assert!(String::from_utf8_lossy(&listed.stdout).trim().is_empty());
    // Bo, updated, reads it there, and writes back
    bo.bin = BIN.into();
    bo.start_with(&["--no-mount"]);
    wait("bo reads quiet after", 90, || said(&bo, "quiet after"));
    common::ask(
        &bo,
        &json!({"cmd": "say", "group": quiet, "text": "bo after"}),
    );
    wait("ana reads bo", 90, || said(&ana, "bo after"));
    // and once more, from what it wrote itself
    ana.stop();
    ana.start_with(&["--no-mount"]);
    wait("a host after a restart", 30, || status(&ana)["hosts"] == 1);
    assert!(said(&ana, "bo after"));
    no_panic(&ana);
    no_panic(&bo);
}

/// Runs the service of `d` and returns what it said, where it stops on its
/// own within 30 s; one still running is stopped, and the test fails.
fn refused_start(d: &Dev) -> String {
    let at = format!("127.0.0.1:{}", d.port);
    let mut child = d
        .cmd()
        .args([
            "daemon",
            "--no-discovery",
            "--name",
            d.name,
            "--listen",
            &at,
        ])
        .arg("--mount")
        .arg(&d.mount)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            let o = child.wait_with_output().unwrap();
            assert!(!status.success(), "it started");
            return format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        if start.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{} started on a store it should refuse", d.name);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Shows a pairing code on `d`: the running `pair`, the code and where to
/// type it.
fn show_code(d: &Dev) -> (std::process::Child, String, String) {
    let mut shower = d
        .cmd()
        .args(["pair"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(shower.stdout.take().unwrap());
    let (mut code, mut at) = (None, None);
    let mut line = String::new();
    while code.is_none() || at.is_none() {
        line.clear();
        let n = std::io::BufRead::read_line(&mut out, &mut line).unwrap();
        assert!(n > 0, "pair ended early");
        let l = line.trim();
        // this line's command, or 0.1.x's
        let shown = l.strip_prefix("cardinal2 pair ");
        if let Some(c) = shown.or_else(|| l.strip_prefix("cardinal pair ")) {
            code = Some(c.to_owned());
        }
        if let Some(i) = l.find("--at ") {
            let shown = l[i + 5..].trim_end_matches(|c: char| !c.is_ascii_digit());
            let port = shown.rsplit(':').next().unwrap();
            at = Some(format!("127.0.0.1:{port}"));
        }
    }
    (shower, code.unwrap(), at.unwrap())
}

/// What this line tells a person who meets Cardinal 0.1: the author's
/// words, exactly (2026-12-18; D132).
const FROM_0_1: &str = "That is from Cardinal 0.1. Both devices need Cardinal Contact.";

fn said(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn contacts_of(d: &Dev) -> Vec<serde_json::Value> {
    let v = control(d, serde_json::json!({"cmd": "contacts"}));
    v["contacts"].as_array().cloned().unwrap_or_default()
}

/// The fresh start (D116): a store the release before wrote is refused by
/// this build before anything in it is read, in words that say it was
/// written by an earlier version, and is left as it was: the release
/// before still opens it.
#[test]
fn a_store_from_before_the_fresh_start_is_refused_plainly() {
    let Some(old) = old_bin() else { return };
    if !of_0_1(&old, "a store from before the fresh start") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    first(&mut a);
    write(&a, "old.txt", "written by the old version");
    a.stop();
    let marker = std::fs::read(a.home.join("format")).unwrap();
    a.bin = BIN.into();
    let said = refused_start(&a);
    eprintln!("alpha says: {said}");
    assert!(said.contains("written by an earlier version"), "{said}");
    assert!(said.contains("Nothing was changed"), "{said}");
    assert_eq!(std::fs::read(a.home.join("format")).unwrap(), marker);
    // the release before opens it as it was
    a.bin = old.clone();
    a.start();
    a.wait_mounted();
    assert_eq!(read(&a.p("old.txt")).unwrap(), "written by the old version");
    no_panic(&a);
}

/// The fresh start (D116, D126): pairing across it fails plainly, each way,
/// and adds nobody. A code the release before shows, typed here, is told
/// in the author's words (2026-12-18): "That is from Cardinal 0.1. Both
/// devices need Cardinal Contact." Typed there, the release before
/// refuses this build, and this device joins nothing.
#[test]
fn pairing_across_the_fresh_start_fails_plainly() {
    let Some(old) = old_bin() else { return };
    if !of_0_1(&old, "pairing across the fresh start") {
        return;
    }
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();

    // this build types, the release before shows
    let mut new = Dev::new(root.path(), "new", free_port());
    let mut joins = old_device(root.path(), "joins-old", &old);
    first(&mut new);
    joins.start();
    let (mut shower, code, at) = show_code(&joins);
    let o = new.try_cli(&["pair", &code, "--at", &at]);
    let typed = said(&o);
    eprintln!("new says: {typed}");
    assert!(!o.status.success(), "{typed}");
    assert!(typed.contains(FROM_0_1), "{typed}");
    let _ = shower.kill();
    let _ = shower.wait();
    let devices = control(&new, json!({"cmd": "devices"}));
    let devices = devices["devices"].as_array().cloned().unwrap_or_default();
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert!(joins.status()["identity"].is_null(), "{}", joins.status());
    no_panic(&new);

    // the release before types, this build shows
    let mut older = old_device(root.path(), "older", &old);
    let mut fresh = Dev::new(root.path(), "joins-new", free_port());
    first(&mut older);
    fresh.start();
    let (mut shower, code, at) = show_code(&fresh);
    let o = older.try_cli(&["pair", &code, "--at", &at]);
    eprintln!("older says: {}", said(&o));
    assert!(!o.status.success(), "{}", said(&o));
    let _ = shower.kill();
    let _ = shower.wait();
    assert!(fresh.status()["identity"].is_null(), "{}", fresh.status());
    no_panic(&fresh);
}

/// The fresh start (D116, D126): an invitation across it makes nothing on
/// either side. Taken up by the release before, it is not used up here and
/// nobody is a contact: each line is silent to the other's handshake
/// (`link.md#silence`), so the release before says it could not reach
/// them. One of the release before, taken up here, is told in the
/// author's words (2026-12-18).
#[test]
fn a_contact_across_the_fresh_start_makes_nothing() {
    let Some(old) = old_bin() else { return };
    if !of_0_1(&old, "a contact across the fresh start") {
        return;
    }
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let mut bo = old_device(root.path(), "bo", &old);
    ana.start_with(&["--no-mount"]);
    ana.cli(&["init", "--yes", "--name", "ana"]);
    bo.start_with(&["--no-mount"]);
    bo.cli(&["init", "--yes", "--name", "bo"]);

    // this build invites, the release before takes it up
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let o = bo.try_cli(&["accept", code.trim(), "--name", "Ana"]);
    eprintln!("bo says: {}", said(&o));
    assert!(!o.status.success(), "{}", said(&o));
    assert!(contacts_of(&ana).is_empty());
    assert!(contacts_of(&bo).is_empty());
    let made = control(&ana, json!({"cmd": "invitations"}));
    assert_eq!(made["invitations"][0]["outstanding"], true, "{made}");
    assert_eq!(made["invitations"][0]["used"], 0, "{made}");

    // the release before invites, this build takes it up
    let at = format!("127.0.0.1:{}", bo.port);
    let code = bo.cli(&["invite", "--address", &at, "--name", "Bo"]);
    let o = ana.try_cli(&["accept", code.trim(), "--name", "Bo"]);
    let took = said(&o);
    eprintln!("ana says: {took}");
    assert!(!o.status.success(), "{took}");
    assert!(took.contains(FROM_0_1), "{took}");
    assert!(contacts_of(&ana).is_empty());
    assert!(contacts_of(&bo).is_empty());
    no_panic(&ana);
    no_panic(&bo);
}

/// One person's machine, for the test of the 2 line beside 0.1.x: a home
/// of its own, and every program run as its user would run it, from the
/// default paths, with nothing of this test's own environment. Systemd is
/// a stub that writes down what it is asked.
struct Machine {
    name: &'static str,
    home: PathBuf,
    run: PathBuf,
    stub: PathBuf,
    daemons: Vec<(String, std::process::Child)>,
}

impl Machine {
    fn new(root: &Path, name: &'static str) -> Machine {
        use std::os::unix::fs::PermissionsExt;
        let home = root.join(name);
        let run = root.join(format!("{name}-run"));
        let stub = root.join(format!("{name}-stub"));
        for d in [&home, &run, &stub] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let systemctl = "#!/bin/sh\n\
             echo \"$*\" >> \"$XDG_RUNTIME_DIR/systemctl.log\"\n\
             [ \"$1\" = --user ] || exit 1\n\
             [ \"$2\" = is-active ] && echo active\n\
             exit 0\n";
        for (f, text) in [
            ("systemctl", systemctl),
            ("loginctl", "#!/bin/sh\necho no\n"),
        ] {
            std::fs::write(stub.join(f), text).unwrap();
            std::fs::set_permissions(stub.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Machine {
            name,
            home,
            run,
            stub,
            daemons: Vec::new(),
        }
    }

    /// `bin` run as this machine's user: its home, its session's runtime
    /// directory, its systemd. Secrets as files and no power supplies,
    /// under both lines' names; nothing else of either line is set.
    fn cmd(&self, bin: &Path) -> std::process::Command {
        let mut c = std::process::Command::new(bin);
        c.env_clear()
            .env("HOME", &self.home)
            .env("XDG_RUNTIME_DIR", &self.run)
            .env(
                "PATH",
                format!("{}:/usr/local/bin:/usr/bin:/bin", self.stub.display()),
            )
            // No service looks for releases on the internet.
            .env("ALL_PROXY", "http://127.0.0.1:9");
        for (k, v) in [
            ("CARDINAL2_SECRETS", "files"),
            ("CARDINAL2_TEST_POWER_SUPPLIES", "/nothing/here"),
            ("CARDINAL2_HEALTH_TIMEOUT", "3"),
            ("CARDINAL2_LOG", "info"),
        ] {
            c.env(k, v).env(common::name_of_0_1(k).unwrap(), v);
        }
        c
    }

    /// The installed command of `line` (`cardinal` or `cardinal2`).
    fn bin(&self, line: &str) -> PathBuf {
        self.home.join(".local/bin").join(line)
    }

    fn try_cli(&self, line: &str, args: &[&str]) -> std::process::Output {
        self.cmd(&self.bin(line)).args(args).output().unwrap()
    }

    fn cli(&self, line: &str, args: &[&str]) -> String {
        let o = self.try_cli(line, args);
        assert!(
            o.status.success(),
            "{} {line} {args:?}: {}",
            self.name,
            said(&o)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn status(&self, line: &str) -> serde_json::Value {
        serde_json::from_str(&self.cli(line, &["status", "--json"])).unwrap()
    }

    /// Installs `exe` as its own `install` does, and returns what this
    /// machine's systemd was asked meanwhile.
    fn install(&self, exe: &Path) -> String {
        let log = self.run.join("systemctl.log");
        let _ = std::fs::remove_file(&log);
        let o = self.cmd(exe).arg("install").output().unwrap();
        assert!(
            o.status.success(),
            "{} installs {exe:?}: {}",
            self.name,
            said(&o)
        );
        std::fs::read_to_string(&log).unwrap_or_default()
    }

    /// Starts the installed service of `line` from its defaults, at `port`
    /// on loopback, and makes it a device of a new identity; where its
    /// folder is mounted.
    fn first(&mut self, line: &str, port: u16) -> PathBuf {
        self.start(line, port);
        self.cli(line, &["init", "--yes", "--name", self.name]);
        self.mounted(line)
    }

    fn start(&mut self, line: &str, port: u16) {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.run.join(format!("{line}.log")))
            .unwrap();
        let at = format!("127.0.0.1:{port}");
        let child = self
            .cmd(&self.bin(line))
            .args(["daemon", "--no-discovery", "--listen", &at])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.daemons.push((line.to_owned(), child));
        wait(&format!("{} {line} up", self.name), 30, || {
            self.try_cli(line, &["status"]).status.success()
        });
    }

    fn mounted(&self, line: &str) -> PathBuf {
        let mut at = None;
        wait(&format!("{} {line} mounted", self.name), 60, || {
            at = self.status(line)["mounted"].as_str().map(PathBuf::from);
            at.is_some()
        });
        at.unwrap()
    }

    fn stop(&mut self, line: &str) {
        let _ = self.try_cli(line, &["stop"]);
        let i = self.daemons.iter().position(|(l, _)| l == line).unwrap();
        let (_, mut child) = self.daemons.remove(i);
        let start = std::time::Instant::now();
        while child.try_wait().unwrap().is_none() {
            if start.elapsed() > std::time::Duration::from_secs(30) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{} {line} did not stop", self.name);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn log(&self, line: &str) -> String {
        std::fs::read_to_string(self.run.join(format!("{line}.log"))).unwrap_or_default()
    }

    /// Every file and folder under the paths of `line` given, by its path,
    /// with its contents' hash: what another line must leave as it was.
    fn snapshot(&self, paths: &[PathBuf]) -> std::collections::BTreeMap<PathBuf, String> {
        fn walk(p: &Path, out: &mut std::collections::BTreeMap<PathBuf, String>) {
            let Ok(m) = std::fs::symlink_metadata(p) else {
                return;
            };
            if m.is_dir() {
                out.insert(p.to_owned(), "folder".into());
                let mut entries: Vec<_> = std::fs::read_dir(p)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .collect();
                entries.sort();
                for e in entries {
                    walk(&e, out);
                }
            } else {
                let bytes = std::fs::read(p).unwrap_or_default();
                out.insert(p.to_owned(), blake3::hash(&bytes).to_hex().to_string());
            }
        }
        let mut out = std::collections::BTreeMap::new();
        for p in paths {
            walk(p, &mut out);
        }
        out
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        for (line, mut child) in self.daemons.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
            if std::thread::panicking() {
                let log = std::fs::read_to_string(self.run.join(format!("{line}.log")));
                eprintln!(
                    "---- {} {line} log ----\n{}",
                    self.name,
                    log.unwrap_or_default()
                );
            }
        }
        for folder in ["Cardinal", "Cardinal Dev"] {
            let _ = std::process::Command::new("fusermount3")
                .args(["-u", "-z"])
                .arg(self.home.join(folder))
                .status();
        }
    }
}

/// A release of this line, as `scripts/release.sh` makes one: this binary
/// for each Linux target, a manifest, and its signature, under a
/// throwaway key of its own (never 0.1.x's, which nobody here holds).
fn a_release_of_this_line(dir: &Path) {
    use cardinal_update::manifest::{self, Artifact, Manifest};
    std::fs::create_dir_all(dir).unwrap();
    let bytes = std::fs::read(BIN).unwrap();
    let version = cardinal_update::VERSION.to_owned();
    let mut artifacts = Vec::new();
    for target in ["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"] {
        let file = format!("cardinal2-{version}-{target}");
        std::fs::write(dir.join(&file), &bytes).unwrap();
        artifacts.push(Artifact {
            target: target.into(),
            file,
            size: bytes.len() as u64,
            blake3: *blake3::hash(&bytes).as_bytes(),
            sha256: None,
        });
    }
    let text = Manifest {
        version,
        commit: None,
        date: None,
        artifacts,
    }
    .render();
    let key = cardinal_crypto::SigningKey::generate();
    std::fs::write(dir.join("manifest"), &text).unwrap();
    std::fs::write(
        dir.join("manifest.sig"),
        manifest::sign(&key, text.as_bytes()),
    )
    .unwrap();
}

/// The 2 line's first release has no release before of its own: the one
/// before it is 0.1.x's last (0.1.31), and it lives beside that one
/// instead (D183: "it can live next to 0.1.19 and 'cardinal update'
/// doesn't move to it"). Two people's machines, each with both installed
/// from their own binaries, as `install` puts them: each line has its own
/// command, service unit, data and settings folders, control socket and
/// mounted folder; installing and running the 2 line leaves every file of
/// 0.1.x as it was; all four services run at once, each reached by its own
/// command line, and each line's pair become contacts and talk while the
/// other line's run beside them; and 0.1.x's `cardinal update --check`,
/// given a release of this line, offers nothing and changes nothing.
#[test]
fn the_2_line_installs_and_runs_beside_0_1_without_touching_it() {
    let Some(old) = old_bin() else { return };
    if !of_0_1(&old, "this line beside 0.1.x") {
        return;
    }
    let says = std::process::Command::new(&old)
        .arg("version")
        .output()
        .unwrap();
    let says = said(&says);
    assert!(
        says.starts_with("cardinal 0.1."),
        "for the 2 line's first release, the release before is 0.1.31: {says}"
    );
    let root = tempfile::tempdir().unwrap();
    let release = root.path().join("release");
    a_release_of_this_line(&release);
    let mut machines = [
        Machine::new(root.path(), "ana"),
        Machine::new(root.path(), "bo"),
    ];
    let mut folders = Vec::new();
    for m in machines.iter_mut() {
        // 0.1.x, installed and used
        let asked = m.install(&old);
        assert!(asked.contains("enable cardinal.service"), "{asked}");
        assert!(says.starts_with(&m.cli("cardinal", &["version"])[..13]));
        let old_folder = m.first("cardinal", free_port());
        std::fs::write(old_folder.join("line.txt"), "0.1").unwrap();
        m.cli("cardinal", &["flush"]);
        m.stop("cardinal");
        let of_0_1 = [
            m.bin("cardinal"),
            m.home.join(".config/systemd/user/cardinal.service"),
            m.home.join(".local/share/cardinal"),
            m.home.join(".config/cardinal"),
            old_folder.clone(),
        ];
        let before = m.snapshot(&of_0_1);
        assert!(before.contains_key(&m.home.join(".local/share/cardinal")));

        // the 2 line, installed and used beside it
        let asked = m.install(Path::new(BIN));
        assert!(asked.contains("enable cardinal2.service"), "{asked}");
        for l in asked.lines() {
            assert!(!l.contains("cardinal.service"), "the 2 line asked: {l}");
        }
        assert!(m.cli("cardinal2", &["version"]).starts_with("cardinal2 "));
        for (path, of_2) in [
            (m.bin("cardinal"), m.bin("cardinal2")),
            (
                m.home.join(".config/systemd/user/cardinal.service"),
                m.home.join(".config/systemd/user/cardinal2.service"),
            ),
            (
                m.home.join(".local/share/cardinal"),
                m.home.join(".local/share/cardinal2"),
            ),
            (
                m.home.join(".config/cardinal"),
                m.home.join(".config/cardinal2"),
            ),
        ] {
            assert!(path.exists() && of_2.exists(), "{path:?} {of_2:?}");
        }
        let new_folder = m.first("cardinal2", free_port());
        assert_ne!(new_folder, old_folder, "both lines mount one folder");
        std::fs::write(new_folder.join("line.txt"), "2").unwrap();
        m.cli("cardinal2", &["flush"]);
        m.stop("cardinal2");
        assert_eq!(
            m.snapshot(&of_0_1),
            before,
            "the 2 line changed 0.1.x's files"
        );
        folders.push((old_folder, new_folder));
    }

    // all four at once, each line's pair contacts of each other
    let ports: Vec<_> = (0..4).map(|_| free_port()).collect();
    for (i, m) in machines.iter_mut().enumerate() {
        m.start("cardinal", ports[2 * i]);
        m.start("cardinal2", ports[2 * i + 1]);
    }
    for (m, (old_folder, new_folder)) in machines.iter().zip(&folders) {
        assert_eq!(&m.mounted("cardinal"), old_folder);
        assert_eq!(&m.mounted("cardinal2"), new_folder);
        assert_eq!(read(&old_folder.join("line.txt")).as_deref(), Some("0.1"));
        assert_eq!(read(&new_folder.join("line.txt")).as_deref(), Some("2"));
        assert!(m.run.join("cardinal.sock").exists() && m.run.join("cardinal2.sock").exists());
    }
    let [ana, bo] = &machines;
    for (line, port) in [("cardinal", ports[0]), ("cardinal2", ports[1])] {
        let at = format!("127.0.0.1:{port}");
        let code = ana.cli(line, &["invite", "--address", &at, "--name", "ana"]);
        bo.cli(line, &["accept", code.trim(), "--name", "ana"]);
        wait(&format!("{line}: ana lists bo"), 60, || {
            ana.cli(line, &["contacts"]).contains("bo")
        });
        let text = format!("hello on {line}");
        bo.cli(line, &["say", "ana", &text]);
        wait(&format!("{line}: ana reads bo"), 60, || {
            ana.cli(line, &["messages", "bo"]).contains(&text)
        });
    }
    // each knows only its own line's contact
    assert!(!ana
        .cli("cardinal", &["messages", "bo"])
        .contains("on cardinal2"));
    assert!(!ana
        .cli("cardinal2", &["messages", "bo"])
        .contains("hello on cardinal\n"));

    // 0.1.x's update, shown a release of this line, offers nothing
    for m in &machines {
        let installed = m.snapshot(&[m.bin("cardinal")]);
        let from = release.to_str().unwrap();
        let o = m.try_cli("cardinal", &["update", "--check", "--from", from]);
        let told = said(&o);
        eprintln!("{} cardinal update --check: {told}", m.name);
        assert!(!o.status.success(), "{told}");
        assert!(!told.contains("Update available"), "{told}");
        let o = m.try_cli("cardinal", &["update", "--from", from]);
        assert!(!o.status.success(), "{}", said(&o));
        assert_eq!(m.snapshot(&[m.bin("cardinal")]), installed);
        assert!(m.cli("cardinal", &["version"]).starts_with(&says[..13]));
        for line in ["cardinal", "cardinal2"] {
            assert!(!m.log(line).contains("panicked"), "{}", m.log(line));
        }
    }
}

/// Ana's device and a second one of hers just paired, one of this build
/// and one of the release before, while Bo, her contact, is away: the new
/// device gets Bo's identity log from the device it paired with
/// (`sync.md#sets`, `identity.md#distribution`), and opens the
/// conversation it holds with him. What either pushes of the log is as it
/// was (round 1219a changed how a log not known yet is read, not what is
/// sent). This build, paired by the release before, reads what it pushes
/// with no malformed exchange. The release before, paired by this build,
/// reads it as it always did, and gets the log, at the latest from the
/// next exchange that names it, every 180 s.
#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn a_new_device_gets_a_contacts_log_from_the_release_before() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "a new device beside the release before") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    for (ana_old, waits) in [(true, 60), (false, 240)] {
        let here = root
            .path()
            .join(if ana_old { "old-ana" } else { "new-ana" });
        std::fs::create_dir_all(&here).unwrap();
        let device = |name: &'static str, is_old: bool| match is_old {
            true => old_device(&here, name, &old),
            false => Dev::new(&here, name, free_port()),
        };
        let mut ana = device("ana", ana_old);
        let mut laptop = device("laptop", !ana_old);
        let mut bo = Dev::new(&here, "bo", free_port());
        first(&mut ana);
        first(&mut bo);
        let at = format!("127.0.0.1:{}", ana.port);
        let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
        bo.cli(&["accept", code.trim()]);
        wait("ana sees bo", 30, || ana.cli(&["contacts"]).contains("bo"));
        bo.cli(&["say", "Ana", "first"]);
        wait("ana reads it", 30, || {
            ana.cli(&["messages", "bo"]).contains("first")
        });
        bo.stop();

        laptop.start();
        pair(&ana, &laptop);
        let took = wait("the laptop reads the conversation", waits, || {
            laptop
                .try_cli(&["messages", "bo"])
                .stdout
                .windows(5)
                .any(|w| w == b"first")
        });
        let malformed: Vec<String> = laptop
            .log()
            .lines()
            .filter(|l| l.contains("malformed exchange"))
            .map(str::to_owned)
            .collect();
        eprintln!(
            "ana {}, laptop {}: the conversation opened after {took:?}; malformed: {malformed:?}",
            if ana_old { "old" } else { "new" },
            if ana_old { "new" } else { "old" },
        );
        if ana_old {
            assert!(malformed.is_empty(), "{}", laptop.log());
        }
        assert!(!ana.log().contains("malformed exchange"), "{}", ana.log());
        no_panic(&ana);
        no_panic(&laptop);
    }
}

fn small(d: &Dev) {
    std::fs::write(
        d.home.join("config.toml"),
        "[daemon]\nretention = \"on-demand\"\non_demand_budget = 1000\n",
    )
    .unwrap();
}

fn quick_copies(d: &mut Dev) {
    for (k, v) in [
        ("CARDINAL2_TEST_FREE_MIN_AGE_MS", "0"),
        ("CARDINAL2_TEST_SPREAD_INTERVAL_MS", "400"),
        ("CARDINAL2_TEST_CHECK_INTERVAL_MS", "1000"),
        ("CARDINAL2_TEST_CHECK_MIN_AGE_MS", "1"),
    ] {
        d.env.push((k.into(), v.into()));
    }
}

fn noise(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..len).map(|_| next()).collect()
}

/// A device from before `held` and `prove` answers neither. One that keeps
/// everything is still a keeper: a device that wants room fetches each piece
/// back from it, and drops its own only where that came whole (D330).
#[test]
#[ignore = "D336: the handshake changed, and the release before cannot connect to this one"]
fn room_is_made_on_the_word_of_a_full_device_from_before_proofs() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "making room beside the release before") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    let mut b = old_device(root.path(), "beta", &old);
    quick_copies(&mut b);
    first(&mut a);
    small(&b);
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    // written by beta while it was old, and by nobody's mark its own
    let data = noise(2 << 20);
    std::fs::write(b.p("video.bin"), &data).unwrap();
    b.cli(&["flush"]);
    wait("alpha has it", 60, || {
        std::fs::read(a.p("video.bin")).is_ok_and(|got| got == data)
    });
    a.stop();
    update(&mut b);
    let blobs = b.home.join("blobs");
    b.cli(&["free-space", "--yes"]);
    assert!(
        dir_size(&blobs) > 2 << 20,
        "dropped with nobody to prove it"
    );
    a.start();
    a.wait_mounted();
    wait("beta counts alpha's copy", 60, || {
        b.status()["copies"]["tally"]["none"] == 0
            && b.status()["copies"]["holders"][0]["counted"] == true
    });
    wait("beta makes room", 60, || {
        b.cli(&["free-space", "--yes"]);
        dir_size(&blobs) < 1 << 20
    });
    assert_eq!(std::fs::read(b.p("video.bin")).unwrap(), data);
    no_panic(&a);
    no_panic(&b);
}

/// Two small devices that both hold a file from before either knew what it
/// keeps, one that wrote it and one that opened it: updated, and both
/// wanting room, they never both let it go.
#[test]
fn small_devices_updated_together_keep_what_they_held() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "keeping what an old device held") {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    let mut b = old_device(root.path(), "beta", &old);
    for d in [&mut a, &mut b] {
        quick_copies(d);
        std::fs::write(
            d.home.join("config.toml"),
            "[daemon]\nretention = \"on-demand\"\n",
        )
        .unwrap();
    }
    first(&mut a);
    b.start();
    pair(&a, &b);
    b.wait_mounted();
    let data = noise(2 << 20);
    std::fs::write(a.p("video.bin"), &data).unwrap();
    a.cli(&["flush"]);
    wait("beta opens it", 60, || {
        std::fs::read(b.p("video.bin")).is_ok_and(|got| got == data)
    });
    for d in [&mut a, &mut b] {
        d.stop();
        small(d);
        d.bin = BIN.into();
        d.start();
        d.wait_mounted();
    }
    wait("beta sees alpha", 60, || {
        b.status()["devices"].as_array().is_some_and(|d| {
            d.iter()
                .any(|d| d["name"] == "alpha" && d["online"] == true)
        })
    });
    for _ in 0..5 {
        std::thread::scope(|s| {
            for d in [&a, &b] {
                s.spawn(|| d.cli(&["free-space", "--yes"]));
            }
        });
    }
    let held = [&a, &b].map(|d| dir_size(&d.home.join("blobs")));
    // each piece is on one of them at least, not all on the same one
    assert!(
        held.iter().sum::<u64>() > 2 << 20,
        "both let it go: {held:?}"
    );
    assert_eq!(std::fs::read(a.p("video.bin")).unwrap(), data);
    assert_eq!(std::fs::read(b.p("video.bin")).unwrap(), data);
}

/// D383. From here on a save leaves the copies of a conflict, and before
/// it settled the conflict. A device with the release before, in the same
/// space, takes what this one writes, and shows every version there is;
/// what it saves itself settles the conflict for both, as it always did.
#[test]
#[ignore = "of the release before D383 (0.2.5-trial.4), run by hand"]
fn a_release_that_settles_conflicts_beside_one_that_keeps_copies() {
    let Some(old) = old_bin() else { return };
    if !of_this_line(&old, "a conflict across the two") {
        return;
    }
    let shown = |d: &Dev| {
        let list = std::fs::read_dir(&d.mount).unwrap();
        let names = list.map(|e| e.unwrap().file_name().into_string().unwrap());
        let with = names.filter_map(|n| read(&d.p(&n)).map(|t| (n, t)));
        with.collect::<std::collections::BTreeMap<String, String>>()
    };
    let texts = |d: &Dev| {
        let mut all: Vec<String> = shown(d).into_values().collect();
        all.sort();
        all
    };
    let root = tempfile::tempdir().unwrap();
    let mut a = old_device(root.path(), "alpha", &old);
    let mut b = Dev::new(root.path(), "beta", free_port());
    first(&mut a);
    b.start();
    pair(&a, &b);
    write(&a, "doc.txt", "first");
    arrives(&b, "doc.txt", "first");

    let say = |a: &Dev, b: &Dev, when: &str| {
        eprintln!("{when}\n  before: {:?}\n  now:    {:?}", shown(a), shown(b));
    };
    let apart = |a: &mut Dev, b: &mut Dev, at_a: &str, at_b: &str| {
        b.stop();
        write(a, "doc.txt", at_a);
        a.stop();
        b.start();
        b.wait_mounted();
        write(b, "doc.txt", at_b);
        a.start();
        a.wait_mounted();
    };
    apart(&mut a, &mut b, "alpha 1", "beta 1");
    wait("both show both", 60, || {
        [&a, &b].iter().all(|d| texts(d) == ["alpha 1", "beta 1"])
    });
    say(&a, &b, "changed apart");

    // Saved here, the copy stays on both.
    let main = shown(&b)["doc.txt"].clone();
    let other = ["alpha 1", "beta 1"].into_iter().find(|t| **t != main);
    let other = other.unwrap().to_owned();
    let copy = |d: &Dev| shown(d).into_keys().find(|n| n != "doc.txt").unwrap();
    let kept = copy(&b);
    for text in ["beta 2", "beta 3"] {
        write(&b, "doc.txt", text);
        let mut want = vec![other.clone(), text.to_owned()];
        want.sort();
        wait("the save and the copy on both", 60, || {
            texts(&a) == want && texts(&b) == want
        });
        say(&a, &b, &format!("{text} saved with this release"));
        assert_eq!(shown(&b)["doc.txt"], text);
        assert_eq!(shown(&a)["doc.txt"], text);
        assert_eq!(copy(&b), kept);
    }

    // The copy changed here is changed there.
    write(&b, &kept, "the copy, on");
    wait("the copy's save on both", 60, || {
        texts(&a) == ["beta 3", "the copy, on"] && texts(&b) == texts(&a)
    });
    say(&a, &b, "the copy saved with this release");

    // Deleted there, the copy is gone here.
    let at_old = shown(&a).into_iter().find(|(_, t)| t == "the copy, on");
    std::fs::remove_file(a.p(&at_old.unwrap().0)).unwrap();
    a.cli(&["flush"]);
    wait("the copy is gone on both", 60, || {
        texts(&a) == ["beta 3"] && texts(&b) == ["beta 3"]
    });
    say(&a, &b, "the copy deleted with the release before");

    // A save there settles it, for both.
    apart(&mut a, &mut b, "alpha 4", "beta 4");
    wait("both show both again", 60, || {
        [&a, &b].iter().all(|d| texts(d) == ["alpha 4", "beta 4"])
    });
    say(&a, &b, "changed apart again");
    write(&a, "doc.txt", "alpha 5");
    wait("one version on both", 60, || {
        texts(&a) == ["alpha 5"] && texts(&b) == ["alpha 5"]
    });
    say(&a, &b, "saved with the release before");
    no_panic(&a);
    no_panic(&b);
}
