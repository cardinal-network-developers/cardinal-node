//! A person updates one device at a time, so a release has to work beside
//! the one before it. `CARDINAL_OLD_BIN` names that release's binary,
//! `CARDINAL_BIN_0_1_27` that of 0.1.27, for the one test that needs a
//! release from before groups made for a call, and `CARDINAL_BIN_0_1_29`
//! that of 0.1.29, for the two that need the release before D113.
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
//! D113 changed reconciliation on the wire in 0.1.30: no release before it
//! reconciles anything with one after it. Against 0.1.30 and later, every
//! test here runs but the one that needs 0.1.27, which is before D113 and
//! is ignored. Two tests are about 0.1.29 itself, and `CARDINAL_BIN_0_1_29`
//! names it: a store it wrote runs here, and a device on it that pairs is
//! said to run older software.

mod common;

use std::path::{Path, PathBuf};

use common::*;

fn old_bin() -> Option<PathBuf> {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return None;
    }
    let old = std::env::var_os("CARDINAL_OLD_BIN").map(PathBuf::from);
    if old.is_none() {
        skipping("CARDINAL_OLD_BIN is not set");
    }
    old
}

/// 0.1.29, the last release before D113, named apart from the release
/// before: what its store holds, and how a device on it is told apart, are
/// its own.
fn bin_0_1_29() -> Option<PathBuf> {
    old_bin()?;
    let old = std::env::var_os("CARDINAL_BIN_0_1_29").map(PathBuf::from);
    if old.is_none() {
        skipping("CARDINAL_BIN_0_1_29 is not set");
    }
    old
}

/// The last release before groups made for a call (D92), named apart from
/// the release before: a later one knows them, so it is no stand-in.
fn bin_before_call_groups() -> Option<PathBuf> {
    old_bin()?;
    let old = std::env::var_os("CARDINAL_BIN_0_1_27").map(PathBuf::from);
    if old.is_none() {
        skipping("CARDINAL_BIN_0_1_27 is not set");
    }
    old
}

fn old_device(root: &Path, name: &'static str, old: &Path) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.bin = old.to_owned();
    // Up to 0.1.28 a code shown is advertised even with discovery off: on
    // loopback, then.
    d.env
        .push(("CARDINAL_TEST_MDNS_INTERFACE".into(), "127.0.0.1".into()));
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
fn updating_one_device_leaves_both_syncing() {
    let Some(old) = old_bin() else { return };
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
fn pairing_works_across_versions() {
    let Some(old) = old_bin() else { return };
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
fn an_old_device_lives_beside_contacts() {
    let Some(old) = old_bin() else { return };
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
fn a_new_device_with_an_old_host() {
    let Some(old) = old_bin() else { return };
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
fn an_old_device_that_pairs_is_said_to_run_older_software() {
    let Some(old) = bin_0_1_29() else { return };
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
        if let Some(c) = l.strip_prefix("cardinal pair ") {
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
fn an_old_device_that_cannot_be_read_is_named() {
    let Some(old) = old_bin() else { return };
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
#[ignore = "D113: 0.1.27, the release before call groups, reconciles nothing with this one, so it cannot be offered a group"]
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
    c.env("CARDINAL_APP_SOCKET", d.home.join("control-apps.sock"));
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
fn a_store_the_old_version_wrote_runs_here() {
    let Some(old) = bin_0_1_29() else { return };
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
