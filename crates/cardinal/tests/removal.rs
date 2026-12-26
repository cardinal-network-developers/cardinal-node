//! Removing a device (`spaces.md#when-to-rotate`, `spaces.md#authors`):
//! every remaining device moves to keys it never held at once, and what is
//! written after that reaches them all. A device that was retired keeps its
//! work and one that was lost does not. The news spreads from device to
//! device, and a device that has not heard it goes on trusting the one
//! removed until it meets one that has.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;
use serde_json::{json, Value};

fn request(d: &Dev, req: Value) -> Value {
    common::reply(d, &req)
}

/// The current epoch of the files space.
fn epoch(d: &Dev) -> String {
    let t = request(d, json!({"cmd": "debug-tree"}));
    t["epoch"].as_str().unwrap_or_default().to_owned()
}

#[test]
fn a_removal_moves_the_other_devices_to_new_keys_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = Dev::new(root.path(), "beta", free_port());
    let mut c = Dev::new(root.path(), "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    c.start();
    pair(&a, &c);
    b.wait_mounted();
    c.wait_mounted();
    std::fs::write(a.p("before.txt"), "before\n").unwrap();
    a.cli(&["flush"]);
    wait("gamma has the file", 30, || {
        std::fs::read(c.p("before.txt")).is_ok_and(|x| x == b"before\n")
    });
    let old = epoch(&a);
    assert!(!old.is_empty());
    assert_eq!(epoch(&c), old);

    a.cli(&["remove-device", "gamma"]);

    // Nobody has written anything.
    assert_ne!(epoch(&a), old, "the device that removed it");
    wait("beta is on the new keys", 20, || epoch(&b) == epoch(&a));
    assert_ne!(epoch(&b), old);

    // Beta is not an admin device, and what it writes reaches alpha.
    std::fs::write(b.p("after.txt"), "after\n").unwrap();
    b.cli(&["flush"]);
    wait("alpha has beta's file", 20, || {
        std::fs::read(a.p("after.txt")).is_ok_and(|x| x == b"after\n")
    });

    // Gamma hears that it is gone, and of nothing after that.
    assert_eq!(c.status()["removed"], true);
    assert_eq!(epoch(&c), old);
    assert!(!c.p("after.txt").exists());

    // It says so, and offers to pair again (D268), which is the person's
    // to say: told no, it changes nothing.
    assert!(c.cli(&["status"]).contains("pairs it again"));
    let o = c.cli_input(&["pair"], "no\n");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{said}");
    assert!(said.contains("This device was removed"), "{said}");
    assert!(said.contains("Pair it again?"), "{said}");
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(c.status()["removed"], true);
}

/// Three devices with a file in common. Beta also knows how to reach gamma
/// by itself.
fn three(root: &std::path::Path) -> (Dev, Dev, Dev) {
    let mut a = Dev::new(root, "alpha", free_port());
    let mut b = Dev::new(root, "beta", free_port());
    let mut c = Dev::new(root, "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    c.start();
    pair(&a, &c);
    b.wait_mounted();
    c.wait_mounted();
    std::fs::write(a.p("base.txt"), "base\n").unwrap();
    a.cli(&["flush"]);
    wait("all have the file", 30, || {
        has(&b, "base.txt") && has(&c, "base.txt")
    });
    b.cli(&["peer", "add", &format!("127.0.0.1:{}", c.port)]);
    wait("beta reaches gamma itself", 30, || online(&b, "gamma"));
    (a, b, c)
}

fn has(d: &Dev, file: &str) -> bool {
    d.p(file).exists()
}

fn listed(d: &Dev, name: &str) -> bool {
    let v = d.status();
    let all = v["devices"].as_array().unwrap();
    all.iter().any(|x| x["name"] == name)
}

fn online(d: &Dev, name: &str) -> bool {
    let v = d.status();
    let all = v["devices"].as_array().unwrap();
    all.iter().any(|x| x["name"] == name && x["online"] == true)
}

#[test]
fn a_retired_device_keeps_what_it_wrote_last() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, c) = three(root.path());
    std::fs::write(c.p("last.txt"), "last\n").unwrap();
    c.cli(&["flush"]);
    wait("everyone has it", 30, || {
        has(&a, "last.txt") && has(&b, "last.txt")
    });

    a.cli(&["remove-device", "gamma"]);
    wait("beta knows", 20, || !listed(&b, "gamma"));
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(has(&a, "last.txt") && has(&b, "last.txt"));
}

/// Written a moment before the removal: only the device itself has it, and
/// the removal fetches it.
#[test]
fn a_retired_device_gives_up_what_nobody_has_yet() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, _b, mut c) = three(root.path());
    std::fs::write(c.p("note.txt"), "just now\n").unwrap();
    c.cli(&["flush"]);
    a.cli(&["remove-device", "gamma"]);
    c.stop();
    wait("alpha has it", 20, || has(&a, "note.txt"));
    assert_eq!(std::fs::read(a.p("note.txt")).unwrap(), b"just now\n");
}

/// "Now" takes a file a program still has open: its close reaches the folder
/// a moment after the program goes on, so a file just written looks the same.
#[test]
fn a_flush_takes_a_file_that_is_still_open() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    use std::io::Write;
    let root = tempfile::tempdir().unwrap();
    let (a, _b, mut c) = three(root.path());
    let mut open = std::fs::File::create(c.p("open.txt")).unwrap();
    open.write_all(b"so far\n").unwrap();
    // at once, not when the file has been quiet for a while
    let said = common::reply(&c, &serde_json::json!({"cmd": "flush"}));
    assert_eq!(said["entries"], 1, "{said}");
    wait("alpha has it", 20, || has(&a, "open.txt"));
    assert_eq!(std::fs::read(a.p("open.txt")).unwrap(), b"so far\n");
    drop(open);
    c.stop();
}

#[test]
fn a_lost_device_keeps_nothing_nobody_built_on() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, c) = three(root.path());
    std::fs::write(c.p("thief.txt"), "theirs\n").unwrap();
    c.cli(&["flush"]);
    wait("everyone has it", 30, || {
        has(&a, "thief.txt") && has(&b, "thief.txt")
    });

    let told = a.cli(&["remove-device", "gamma", "--lost"]);
    assert!(told.contains("is set aside, here and for"), "{told}");
    wait("alpha drops it", 20, || !has(&a, "thief.txt"));
    wait("beta drops it", 20, || !has(&b, "thief.txt"));
    assert!(has(&a, "base.txt") && has(&b, "base.txt"));
}

#[test]
fn a_device_back_from_offline_hears_as_soon_as_it_meets_one_that_knows() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, mut b, mut c) = three(root.path());
    b.stop();
    a.cli(&["remove-device", "gamma"]);
    c.stop();
    b.start();
    wait("beta heard", 30, || !listed(&b, "gamma"));
    wait("beta is on the new keys", 20, || epoch(&b) == epoch(&a));
}

/// Gamma was told, so it is a way for the news to travel: alpha is gone by
/// the time beta comes back.
#[test]
fn the_removed_device_itself_can_carry_the_news() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b, c) = three(root.path());
    b.stop();
    a.cli(&["remove-device", "gamma"]);
    wait("gamma was told", 10, || c.status()["removed"] == true);
    a.stop();
    b.start();
    wait("beta heard from gamma", 30, || !listed(&b, "gamma"));

    // And it gets nothing for it.
    std::fs::write(b.p("after.txt"), "after\n").unwrap();
    b.cli(&["flush"]);
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(!has(&c, "after.txt"));
}

/// What cannot be helped: beta can reach only gamma, neither knows, so they
/// go on as before. What beta built on stays, because beta still trusted
/// gamma; the rest goes when beta hears.
#[test]
fn a_device_that_has_not_heard_goes_on_trusting_the_one_removed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut c) = three(root.path());
    b.stop();
    c.stop();
    a.cli(&["remove-device", "gamma"]);
    a.stop();
    b.start();
    c.start();
    b.wait_mounted();
    c.wait_mounted();

    std::fs::write(c.p("built-on.txt"), "1\n").unwrap();
    c.cli(&["flush"]);
    wait("beta has it", 40, || has(&b, "built-on.txt"));
    std::fs::write(b.p("by-beta.txt"), "2\n").unwrap();
    b.cli(&["flush"]);
    wait("gamma has beta's", 30, || has(&c, "by-beta.txt"));
    std::fs::write(c.p("not-built-on.txt"), "3\n").unwrap();
    c.cli(&["flush"]);
    wait("beta has that too", 30, || has(&b, "not-built-on.txt"));
    assert!(listed(&b, "gamma"));

    a.start();
    wait("beta heard", 60, || !listed(&b, "gamma"));
    wait("what nothing built on goes", 20, || {
        !has(&a, "not-built-on.txt") && !has(&b, "not-built-on.txt")
    });
    wait("the rest stays", 20, || {
        has(&a, "built-on.txt") && has(&a, "by-beta.txt") && has(&b, "built-on.txt")
    });

    // Gamma is cut off from here on.
    std::fs::write(b.p("later.txt"), "4\n").unwrap();
    b.cli(&["flush"]);
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(!has(&c, "later.txt"));
}

/// What `d`'s conversation with `who` shows of the message `text`: its
/// id, and whether it is marked `unconfirmed` and `not_theirs`.
fn shown(d: &Dev, who: &str, text: &str) -> Option<(String, bool, bool)> {
    let r = request(d, json!({"cmd": "messages", "who": who}));
    let all = r["messages"].as_array().cloned().unwrap_or_default();
    let m = all.into_iter().find(|m| m["text"] == text)?;
    Some((
        m["id"].as_str().unwrap_or_default().to_owned(),
        m["unconfirmed"] == true,
        m["not_theirs"] == true,
    ))
}

/// D212, end to end (`spaces.md#authors`,
/// `spaces.md#after-a-loss-the-person-reviews-each-space`): what a lost
/// device said to a contact is shown to them marked as not confirmed yet,
/// never hidden, and nothing is kept until the person says so. Their
/// review keeps what was theirs, and leaves out, from the first message
/// they mark "not me", what the lost device wrote after: the contact sees
/// it marked as not theirs.
#[test]
fn a_lost_devices_messages_are_marked_until_the_person_reviews_them() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "alpha", free_port());
    laptop.start();
    laptop.cli(&["init", "--yes", "--name", "ana"]);
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "beta", free_port());
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let at = format!("127.0.0.1:{}", laptop.port);
    let code = laptop.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim()]);
    wait("they know each other", 30, || {
        laptop.cli(&["contacts"]).contains("bo")
    });
    wait("the phone can talk to bo", 60, || {
        phone
            .try_cli(&["say", "bo", "hello from the phone"])
            .status
            .success()
    });
    // bo holds what the phone said, so his copy of Ana's log lists it; and
    // the phone what bo said, so it holds his
    bo.cli(&["say", "Ana", "hello from bo"]);
    wait("each knows the other's device", 60, || {
        shown(&bo, "Ana", "hello from the phone").is_some()
            && shown(&phone, "bo", "hello from bo").is_some()
    });
    // the laptop is away while the phone, soon lost, writes (started again,
    // it knows bo's device from the log it holds)
    laptop.stop();
    phone.stop();
    phone.start();
    phone.wait_mounted();
    phone.cli(&["say", "bo", "mine"]);
    phone.cli(&["say", "bo", "not mine"]);
    let bo_at = format!("127.0.0.1:{}", bo.port);
    wait("bo has both", 120, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        shown(&bo, "Ana", "mine").is_some() && shown(&bo, "Ana", "not mine").is_some()
    });
    // the laptop removes it before it hears of what the phone wrote: else
    // its next write would witness it, as the person's devices do with what
    // they have seen of each other's (`spaces.md#authors`)
    phone.stop();
    bo.stop();
    laptop.start();
    laptop.wait_mounted();
    let told = laptop.cli(&["remove-device", "beta", "--lost"]);
    assert!(told.contains("Removed \"beta\""), "{told}");
    bo.start();
    bo.wait_mounted();
    // set aside, shown marked, for bo once Ana's log tells him
    wait("bo sees them unconfirmed", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        ["mine", "not mine"]
            .iter()
            .all(|t| shown(&bo, "Ana", t).is_some_and(|(_, unconfirmed, not)| unconfirmed && !not))
    });
    // shown in place, where they were written, never gathered at the end:
    // a reply of bo's that counts comes after them (D230)
    bo.cli(&["say", "Ana", "a reply after"]);
    let texts = |d: &Dev, who: &str| -> Vec<String> {
        let r = request(d, json!({"cmd": "messages", "who": who}));
        let all = r["messages"].as_array().cloned().unwrap_or_default();
        all.iter()
            .filter_map(|m| m["text"].as_str().map(str::to_owned))
            .collect()
    };
    let all = texts(&bo, "Ana");
    assert_eq!(all.len(), 5, "{all:?}");
    assert_eq!(all[2..], ["mine", "not mine", "a reply after"], "{all:?}");
    // nothing is kept by asking: the review lists the relationship
    let mut space = String::new();
    let mut who = serde_json::Value::Null;
    wait("the review lists the conversation with bo", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        let r = request(&laptop, json!({"cmd": "review"}));
        let found = r["spaces"].as_array().cloned().unwrap_or_default();
        let rel = found
            .into_iter()
            .find(|s| s["name"] == "bo" && s["held"] == true);
        if let Some(s) = rel {
            let latest = s["latest"].as_array().cloned().unwrap_or_default();
            if latest.iter().any(|m| m["text"] == "not mine") {
                space = s["space"].as_str().unwrap_or_default().to_owned();
                who = s["who"].clone();
                return true;
            }
        }
        false
    });
    // it names whose conversation it is, as `contacts` gives them, so that
    // a window opens it by id (gtk2-9, node 3)
    let listed = request(&laptop, json!({"cmd": "contacts"}));
    let bo_is = listed["contacts"]
        .as_array()
        .and_then(|v| v.iter().find(|c| c["name"] == "bo"))
        .map(|c| c["identity"].clone())
        .unwrap_or_default();
    assert!(bo_is.is_string(), "{listed}");
    assert_eq!(who, bo_is);
    assert!(shown(&bo, "Ana", "mine").unwrap().1, "still unconfirmed");
    // the device that removed it shows how many spaces wait (D243): as
    // many as the review lists held
    let held_listed = |d: &Dev| -> usize {
        let r = request(d, json!({"cmd": "review"}));
        let all = r["spaces"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|s| s["held"] == true).count()
    };
    let waiting = laptop.status()["reviews_waiting"].as_u64();
    assert!(waiting.unwrap_or(0) >= 1, "{waiting:?}");
    assert_eq!(waiting, Some(held_listed(&laptop) as u64));
    let (not_mine, _, _) = shown(&laptop, "bo", "not mine").expect("shown to the person too");
    let kept = request(
        &laptop,
        json!({"cmd": "review-keep", "space": space, "not_me": [not_mine]}),
    );
    assert_eq!(kept["ok"], true, "{kept}");
    assert!(kept["kept"].as_u64().unwrap() >= 1, "{kept}");
    let r = request(&laptop, json!({"cmd": "review"}));
    assert!(
        !r["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["space"] == space.as_str()),
        "reviewed once: {r}"
    );
    assert_eq!(
        laptop.status()["reviews_waiting"].as_u64(),
        Some(held_listed(&laptop) as u64),
        "one fewer"
    );
    review_all(&laptop);
    assert_eq!(laptop.status()["reviews_waiting"], 0, "none waits now");
    wait("bo sees the review", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        shown(&bo, "Ana", "mine").is_some_and(|(_, u, n)| !u && !n)
            && shown(&bo, "Ana", "not mine").is_some_and(|(_, u, n)| !u && n)
    });
}

/// A phone that is retired rather than lost, which nobody else could have
/// used: what it wrote to Bo while the laptop was away is fetched from him
/// before the removal (`spaces.md#authors`), so nothing of it is asked about
/// afterwards. The phone is off, and no other device of hers has it. While
/// Bo answers nobody, the removal waits for him a few seconds and no longer.
#[test]
fn what_a_retired_phone_wrote_to_a_contact_is_fetched_from_him_first() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    for answers in [true, false] {
        let GardenClub {
            _root,
            mut laptop,
            mut phone,
            mut bo,
            cy: _cy,
            g: _,
        } = garden_club();
        let bo_at = format!("127.0.0.1:{}", bo.port);
        wait("the phone can talk to bo", 60, || {
            let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
            phone.try_cli(&["say", "bo", "first"]).status.success()
                && shown(&bo, "Ana", "first").is_some()
        });
        laptop.stop();
        phone.cli(&["say", "bo", "the last from the phone"]);
        wait("bo has it", 60, || {
            let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
            shown(&bo, "Ana", "the last from the phone").is_some()
        });
        phone.stop();
        bo.pause();
        laptop.start();
        laptop.wait_mounted();
        assert!(shown(&laptop, "bo", "the last from the phone").is_none());
        if answers {
            bo.go_on();
        }
        let began = std::time::Instant::now();
        laptop.cli(&["remove-device", "beta"]);
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(9), "{took:?}");
        bo.go_on();
        wait("the laptop has it too", 90, || {
            let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
            shown(&laptop, "bo", "the last from the phone").is_some()
        });
        let (_, unconfirmed, _) = shown(&laptop, "bo", "the last from the phone").unwrap();
        // from someone who could not be asked it comes after, and is
        assert_eq!(unconfirmed, !answers, "{took:?}");
        if answers {
            assert_eq!(laptop.status()["reviews_waiting"], 0);
        }
        bo.stop();
    }
}

/// Ana's laptop (alpha), her phone (beta) and her computer at home (gamma),
/// and Bo, whom the phone tells something nobody of hers has built on. The
/// phone is off. The computer keeps to what `own-log` in the folder says of
/// her own log, from now on (`locked_out.rs`).
struct LogLate {
    laptop: Dev,
    computer: Dev,
    bo: Dev,
    // last: a failure shows the devices' logs, which are in it
    root: tempfile::TempDir,
}

const BY_THE_PHONE: &str = "by whoever has the phone";

fn log_late(says: &str) -> LogLate {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("own-log");
    let mut laptop = Dev::new(root.path(), "alpha", free_port());
    laptop.start();
    laptop.cli(&["init", "--yes", "--name", "ana"]);
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "beta", free_port());
    let mut computer = Dev::new(root.path(), "gamma", free_port());
    let set = file.display().to_string();
    computer.env.push(("CARDINAL2_TEST_OWN_LOG".into(), set));
    for d in [&mut phone, &mut computer] {
        d.start();
        pair(&laptop, d);
        d.wait_mounted();
    }
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let at = format!("127.0.0.1:{}", laptop.port);
    let code = laptop.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim()]);
    let bo_at = format!("127.0.0.1:{}", bo.port);
    // what the laptop says last vouches for all before it
    wait("the phone and bo hear the laptop", 60, || {
        laptop.try_cli(&["say", "bo", "hello"]).status.success()
            && shown(&bo, "Ana", "hello").is_some()
            && shown(&phone, "bo", "hello").is_some()
    });
    quiet(&laptop, &computer);
    wait("the phone can talk to bo", 60, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        phone.try_cli(&["say", "bo", BY_THE_PHONE]).status.success()
    });
    wait("all have it", 60, || {
        [&laptop, &computer]
            .iter()
            .all(|d| shown(d, "bo", BY_THE_PHONE).is_some())
            && shown(&bo, "Ana", BY_THE_PHONE).is_some()
    });
    phone.stop();
    std::fs::write(&file, says).unwrap();
    LogLate {
        laptop,
        computer,
        bo,
        root,
    }
}

/// The spaces `d` cannot open an epoch of, as it says itself.
fn locked_out_of(d: &Dev) -> usize {
    let s = d.status();
    let all = s["spaces"].as_array().cloned().unwrap_or_default();
    all.iter().filter(|x| x["locked_out"].is_string()).count()
}

/// The entries `d` can read, of every space it holds: when each was made,
/// and a line that says which space, who signed it, and what it says.
fn entries_read(d: &Dev) -> Vec<(u64, String)> {
    let token = request(d, json!({"cmd": "inspect-on"}))["token"].clone();
    let all = request(d, json!({"cmd": "inspect", "token": token}));
    let short = |v: &Value| {
        let s = v.as_str().unwrap_or_default();
        s.chars().take(8).collect::<String>()
    };
    let mut out = Vec::new();
    for s in all["spaces"].as_array().unwrap() {
        let ask = json!({"cmd": "inspect-entries", "token": token, "space": s["id"],
            "limit": 1000});
        let r = request(d, ask);
        assert_eq!(r["more"], false, "{}", s["label"]);
        for e in r["entries"].as_array().unwrap() {
            let ask = json!({"cmd": "inspect-entry", "token": token, "space": s["id"],
                "entry": e["entry"]});
            let ops: String = request(d, ask)["ops"]
                .to_string()
                .chars()
                .take(260)
                .collect();
            let on: Vec<_> = e["parents"].as_array().unwrap().iter().map(short).collect();
            let line = format!(
                "{:04} {} of {}: {} by {}, key {}, at {}, on {on:?}, waits {}, rotates {}: {ops}",
                e["position"].as_u64().unwrap_or_default(),
                s["label"],
                short(&s["id"]),
                short(&e["entry"]),
                short(&e["author"]),
                short(&e["signer"]),
                e["time"],
                e["unwitnessed"],
                e["starts_epoch"],
            );
            out.push((e["time"].as_u64().unwrap_or_default(), line));
        }
    }
    assert!(!out.is_empty());
    out
}

/// Those of the space where the phone said its last, in their order.
fn entries_with_bo(d: &Dev) -> String {
    let mut all: Vec<_> = entries_read(d).into_iter().map(|e| e.1).collect();
    let space = |l: &String| l.split(" of ").nth(1).map(|r| r[..8].to_owned());
    let there = all
        .iter()
        .find(|l| l.contains(BY_THE_PHONE))
        .and_then(space);
    all.retain(|l| space(l) == there);
    all.sort();
    all.join("\n")
}

fn ms_now() -> u64 {
    let now = std::time::SystemTime::now();
    let since = now.duration_since(std::time::UNIX_EPOCH).unwrap();
    since.as_millis() as u64
}

/// Waits until neither has read anything new for four seconds. Her devices
/// write a little by themselves once they meet someone (the secret they are
/// found by, a note of whom they met), which vouches for what stands then as
/// anything they write does (`spaces.md#authors`, "Witnessing is ordinary").
/// That is before the phone speaks here, so that only what they write after
/// the removal is looked at.
///
/// What this leaves out: a routine write of one of her devices that comes
/// after the thief's words and before she reports the loss vouches for them,
/// by D20, and she is not asked. Seen here once in 200 runs without this
/// wait, by a presence secret. What to show her of that is D378's matter.
fn quiet(a: &Dev, b: &Dev) {
    let count = || (entries_read(a).len(), entries_read(b).len());
    let (mut last, mut since) = (count(), std::time::Instant::now());
    wait("her devices are quiet", 60, || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let now = count();
        if now != last {
            (last, since) = (now, std::time::Instant::now());
        }
        since.elapsed() > std::time::Duration::from_secs(4)
    });
}

/// The laptop removes the lost phone, and what that writes in the spaces
/// reaches the computer before the news in her log. The computer cannot open
/// it, and must not take itself to be locked out and say so: what it writes
/// while it still trusts the phone vouches for all the phone wrote, which
/// then stands without her being asked (`spaces.md#authors`). It asks for the
/// log first, which has the key.
#[test]
fn a_computer_that_has_not_heard_of_the_loss_does_not_vouch_for_the_thief() {
    if !fuse_available() {
        skipping("no FUSE");
        return;
    }
    let mut t = log_late("asked");
    let removed = ms_now();
    t.laptop.cli(&["remove-device", "beta", "--lost"]);
    let waits = |text: &str| {
        let r = request(&t.laptop, json!({"cmd": "review"}));
        let all = r["spaces"].as_array().cloned().unwrap_or_default();
        all.iter()
            .any(|s| s["latest"].to_string().contains(text) && s["held"] == true)
    };
    // it has judged: it says it is locked out, or has the key from the log
    wait("the computer has made up its mind", 60, || {
        locked_out_of(&t.computer) > 0 || !listed(&t.computer, "beta")
    });
    t.laptop.cli(&["say", "bo", "after the loss"]);
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(
        waits(BY_THE_PHONE),
        "nobody asks her what the phone wrote; removed at {removed}:\n{}",
        entries_with_bo(&t.laptop)
    );
    for d in [&t.laptop, &t.computer] {
        let (_, unconfirmed, _) = shown(d, "bo", BY_THE_PHONE).unwrap();
        assert!(unconfirmed, "nothing vouched for it at {}", d.name);
    }
    assert!(!listed(&t.computer, "beta"), "it knows of the removal");
    wait("and reads what is written since", 60, || {
        shown(&t.computer, "bo", "after the loss").is_some()
    });
    assert_eq!(locked_out_of(&t.computer), 0);
    let log = t.computer.log();
    assert!(log.contains("daemon started"), "its log is read");
    assert!(!log.contains("cannot open epoch"), "{log}");
    for d in [&mut t.laptop, &mut t.computer, &mut t.bo] {
        d.stop();
    }
}

/// The same, and the news of the key never comes: the computer still tells
/// its person that it cannot open what is written now, though later, and is
/// well again once the log does come.
#[test]
fn a_computer_whose_key_never_comes_says_it_is_locked_out_all_the_same() {
    if !fuse_available() {
        skipping("no FUSE");
        return;
    }
    let mut t = log_late("never");
    let began = std::time::Instant::now();
    let removed = ms_now();
    t.laptop.cli(&["remove-device", "beta", "--lost"]);
    std::thread::sleep(std::time::Duration::from_secs(6));
    // Nothing the laptop writes from now on opens on the computer. So what
    // was made since and opens there, it wrote by itself, and that would
    // vouch for the phone as the notice does. (What was made before and
    // comes late is nothing of the kind.)
    let mut own = entries_read(&t.computer);
    own.retain(|(made, _)| *made >= removed);
    assert!(own.is_empty(), "{own:#?}");
    assert_eq!(locked_out_of(&t.computer), 0, "it is still asking");
    wait("the computer says it is locked out", 60, || {
        locked_out_of(&t.computer) > 0
    });
    let took = began.elapsed().as_secs_f32();
    assert!((9.0..40.0).contains(&took), "{took} s");
    std::fs::remove_file(t.root.path().join("own-log")).unwrap();
    t.computer.stop();
    t.computer.start();
    t.computer.wait_mounted();
    wait("it opens everything again", 90, || {
        locked_out_of(&t.computer) == 0 && !listed(&t.computer, "beta")
    });
    for d in [&mut t.laptop, &mut t.computer, &mut t.bo] {
        d.stop();
    }
}

/// Ana's laptop (alpha) and phone (beta), Bo and Cy, and their group
/// "Garden club", which all of them hold.
struct GardenClub {
    _root: tempfile::TempDir,
    laptop: Dev,
    phone: Dev,
    bo: Dev,
    cy: Dev,
    g: String,
}

fn garden_club() -> GardenClub {
    garden_club_with(&[])
}

/// [`garden_club`], with these in the environment of every device.
fn garden_club_with(env: &[(&str, &str)]) -> GardenClub {
    let root = tempfile::tempdir().unwrap();
    let device = |name: &'static str| {
        let mut d = Dev::new(root.path(), name, free_port());
        let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string()));
        d.env.extend(env);
        d
    };
    let mut laptop = device("alpha");
    laptop.start();
    laptop.cli(&["init", "--yes", "--name", "ana"]);
    laptop.wait_mounted();
    let mut phone = device("beta");
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let person = |name: &'static str| {
        let mut d = device(name);
        d.start();
        d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
        let at = format!("127.0.0.1:{}", laptop.port);
        let code = laptop.cli(&["invite", "--address", &at, "--name", "Ana"]);
        d.cli(&["accept", code.trim()]);
        wait("they know each other", 30, || {
            laptop.cli(&["contacts"]).contains(name)
        });
        d
    };
    let (bo, cy) = (person("bo"), person("cy"));
    let made = request(
        &laptop,
        json!({"cmd": "group-create", "name": "Garden club", "people": ["bo", "cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 60, || {
            let r = request(d, json!({"cmd": "groups"}));
            r["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x["name"] == "Garden club"))
        });
        request(d, json!({"cmd": "group-join", "group": g}));
    }
    wait("the phone holds the group with all three", 90, || {
        members_in(&phone, &g).len() == 3
    });
    GardenClub {
        _root: root,
        laptop,
        phone,
        bo,
        cy,
        g,
    }
}

/// Who is in the group `g` as `d` sees it, by name.
fn members_in(d: &Dev, g: &str) -> Vec<String> {
    let r = reply(d, &json!({"cmd": "group-members", "group": g}));
    let all = r["members"].as_array().cloned().unwrap_or_default();
    let here = all.iter().filter(|m| m["role"] != "taken out");
    here.map(|m| m["name"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// The group `g` as `d` lists it.
fn group_in(d: &Dev, g: &str) -> Option<Value> {
    let r = request(d, json!({"cmd": "groups"}));
    let all = r["groups"].as_array().cloned().unwrap_or_default();
    all.into_iter().find(|x| x["group"] == g)
}

/// Whether `d` lists `g` as a group that has not ended.
fn stands_in(d: &Dev, g: &str) -> bool {
    group_in(d, g).is_some_and(|x| x["ended"].is_null())
}

/// Whether `d` shows the message `text` in the group `g`, counted.
fn said_in(d: &Dev, g: &str, text: &str) -> bool {
    let r = reply(d, &json!({"cmd": "messages", "group": g}));
    let all = r["messages"].as_array().cloned().unwrap_or_default();
    all.iter()
        .any(|m| m["text"] == text && m["unconfirmed"] != true && m["not_theirs"] != true)
}

/// `d` takes `who` out of `g`: the group it moves to. The device checks
/// first that the group is still open with someone else who holds it
/// (D175): until it is in touch with bo it says so, and is asked again, as
/// its person would.
fn takes_out(d: &Dev, bo_at: &str, g: &str, who: &str) -> String {
    let mut removed = Value::Null;
    wait("the phone takes them out", 60, || {
        removed = request(d, json!({"cmd": "group-remove", "group": g, "who": who}));
        let why = removed["error"].as_str().unwrap_or_default();
        assert!(
            removed["ok"] == true || why.contains("is in touch"),
            "group-remove: {removed}"
        );
        if removed["ok"] != true {
            let _ = d.try_cli(&["contacts", "bo", "--look", "--at", bo_at]);
        }
        removed["ok"] == true
    });
    removed["group"].as_str().unwrap().to_owned()
}

/// D334 (`spaces.md#a-succession-by-a-device-that-is-later-removed`): a
/// group change survives the device that made it. Ana's phone takes Cy out
/// of a group, her laptop follows, Bo writes on, and the phone is lost.
/// The group, who is in it and what they wrote since all stand, for Ana and
/// for Bo, and nobody was asked anything. What the phone did is listed for
/// her to undo, and undoing it adds Cy back.
#[test]
fn a_group_change_survives_the_lost_phone_that_made_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        laptop,
        mut phone,
        bo,
        cy,
        g,
    } = garden_club();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let g2 = takes_out(&phone, &bo_at, &g, "cy");
    wait("bo has the move", 90, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        stands_in(&bo, &g2)
    });
    wait("the laptop follows the phone's move", 60, || {
        stands_in(&laptop, &g2)
    });
    let here = group_in(&laptop, &g2).unwrap();
    assert_eq!(here["to_confirm"], json!([]), "nobody is asked: {here}");
    request(
        &bo,
        json!({"cmd": "say", "group": g2, "text": "since the change"}),
    );
    wait("the laptop reads bo", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        said_in(&laptop, &g2, "since the change")
    });
    phone.stop();
    // shown before anything is removed, and in the answer
    let seen = request(
        &laptop,
        json!({"cmd": "remove-device", "who": "beta", "lost": true, "preview": true}),
    );
    assert_eq!(seen["kept_changes"][0]["to"], g2.as_str(), "{seen}");
    assert!(seen["waiting_changes"].is_null(), "{seen}");
    let none = reply(&laptop, &json!({"cmd": "recover-undo", "to": g2}));
    assert_eq!(none["ok"], false, "nothing was lost yet: {none}");
    let said = laptop.cli(&["remove-device", "beta", "--lost"]);
    assert!(
        said.contains("\"beta\" removed cy from Garden club, and that stands"),
        "{said}"
    );
    // Bo hears of the loss, and nothing changes for him
    wait("bo hears the phone is gone", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        request(
            &laptop,
            json!({"cmd": "say", "group": g2, "text": "after the loss"}),
        );
        said_in(&bo, &g2, "after the loss")
    });
    for d in [&laptop, &bo] {
        assert!(stands_in(d, &g2), "{}", d.name);
        assert!(!stands_in(d, &g), "{}", d.name);
        assert!(said_in(d, &g2, "since the change"), "{}", d.name);
        assert_eq!(members_in(d, &g2).len(), 2, "{}", d.name);
    }
    assert!(!stands_in(&cy, &g2));
    let here = group_in(&laptop, &g2).unwrap();
    assert_eq!(here["did_not_stand"], json!([]), "{here}");
    // listed to undo, by what it did and which device did it
    let r = request(&laptop, json!({"cmd": "recover"}));
    let kept = &r["kept_changes"][0];
    assert_eq!(kept["to"], g2.as_str(), "{r}");
    assert_eq!(kept["device"], "beta", "{r}");
    assert_eq!(kept["taken_out"], json!(["cy"]), "{r}");
    assert_eq!(kept["can_undo"], true, "{r}");
    let undone = request(&laptop, json!({"cmd": "recover-undo", "to": g2}));
    let g3 = undone["group"].as_str().expect("undone").to_owned();
    let cy_at = format!("127.0.0.1:{}", cy.port);
    wait("cy is offered it again", 90, || {
        let _ = laptop.try_cli(&["contacts", "cy", "--look", "--at", &cy_at]);
        let r = request(&cy, json!({"cmd": "groups"}));
        let offers = r["offers"].as_array().cloned().unwrap_or_default();
        offers.iter().any(|o| o["group"] == g3.as_str())
    });
    // dismissed, it is listed no more
    let r = request(&laptop, json!({"cmd": "recover-kept-seen", "to": [g2]}));
    assert_eq!(r["kept_changes"], json!([]), "{r}");
}

/// D338 (`spaces.md#after-a-loss-the-person-reviews-each-space`, "The
/// genesis and the members first"): Ana's phone starts a group with Bo and
/// adds Cy to it, and is lost before her laptop wrote a word there. The
/// group goes on for the three of them, nobody asked. Whom the phone added
/// is listed, until she has seen it.
#[test]
fn a_group_goes_on_when_the_phone_that_started_it_is_lost() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        laptop,
        mut phone,
        bo,
        cy,
        ..
    } = garden_club();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let made = request(
        &phone,
        json!({"cmd": "group-create", "name": "Allotment", "people": ["bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    let joins = |d: &Dev| {
        wait("the offer arrives", 90, || {
            let _ = phone.try_cli(&["contacts", d.name, "--look"]);
            let r = request(d, json!({"cmd": "groups"}));
            let offers = r["offers"].as_array().cloned().unwrap_or_default();
            offers.iter().any(|o| o["group"] == g.as_str())
        });
        request(d, json!({"cmd": "group-join", "group": g}));
    };
    joins(&bo);
    request(
        &phone,
        json!({"cmd": "group-add", "group": g, "people": ["cy"]}),
    );
    joins(&cy);
    request(
        &phone,
        json!({"cmd": "say", "group": g, "text": "from the phone"}),
    );
    for d in [&laptop, &bo, &cy] {
        wait("each has it, with all three", 90, || {
            members_in(d, &g).len() == 3 && said_in(d, &g, "from the phone")
        });
    }
    phone.stop();
    let r = request(
        &laptop,
        json!({"cmd": "remove-device", "who": "beta", "lost": true}),
    );
    let who = |r: &Value| -> Vec<String> {
        let all = r["kept_members"].as_array().cloned().unwrap_or_default();
        let ours = all.iter().filter(|m| m["space"] == g.as_str());
        let mut names: Vec<String> = ours
            .map(|m| {
                assert_eq!(m["name"], "Allotment", "{r}");
                assert_eq!(m["role"], "member", "{r}");
                assert_eq!(m["mine"], true, "{r}");
                assert!(m["owner"].is_null(), "{r}");
                assert_eq!(m["device"], "beta", "{r}");
                m["member"].as_str().unwrap_or_default().to_owned()
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(who(&r), ["bo", "cy"], "{r}");
    assert_eq!(members_in(&laptop, &g).len(), 3);
    assert!(stands_in(&laptop, &g), "still among her groups");
    request(
        &bo,
        json!({"cmd": "say", "group": g, "text": "after the loss"}),
    );
    wait("the laptop reads bo", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        said_in(&laptop, &g, "after the loss")
    });
    request(
        &laptop,
        json!({"cmd": "say", "group": g, "text": "so have i"}),
    );
    for d in [&bo, &cy] {
        wait("they read the laptop", 60, || said_in(d, &g, "so have i"));
        assert_eq!(members_in(d, &g).len(), 3, "{}", d.name);
    }
    // listed until she has seen each
    let r = request(&laptop, json!({"cmd": "recover"}));
    assert_eq!(who(&r), ["bo", "cy"], "{r}");
    let said = laptop.cli(&["recover"]);
    let line = "\"beta\" added cy to Allotment, as a member. Take them out, if this wasn't you.";
    assert!(said.contains(line), "{said}");
    let of = |name: &str| {
        let all = r["kept_members"].as_array().unwrap();
        let m = all
            .iter()
            .find(|m| m["space"] == g.as_str() && m["member"] == name);
        json!({"space": g, "who": m.unwrap()["who"]})
    };
    let seen = request(
        &laptop,
        json!({"cmd": "recover-kept-seen", "to": [], "members": [of("bo")]}),
    );
    assert_eq!(who(&seen), ["cy"], "{seen}");
    // one she does not know is taken out the way anyone is, and is listed
    // no more
    takes_out(&laptop, &bo_at, &g, "cy");
    let r = request(&laptop, json!({"cmd": "recover"}));
    assert!(r["kept_members"].is_null(), "{r}");
}

/// D334, "What nothing vouched for waits for the review": the phone makes
/// the change while the laptop is away, and is lost before the laptop hears
/// of it from Bo. The members are back in the old group, and the person is
/// told what waits; "Keep all" keeps the change, and what Bo wrote since
/// counts again for everyone.
#[test]
fn a_group_change_nothing_vouched_for_waits_for_the_review() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        mut laptop,
        mut phone,
        mut bo,
        mut cy,
        g,
    } = garden_club();
    laptop.stop();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let g2 = takes_out(&phone, &bo_at, &g, "cy");
    wait("bo has the move", 90, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        stands_in(&bo, &g2)
    });
    request(
        &bo,
        json!({"cmd": "say", "group": g2, "text": "since the change"}),
    );
    phone.stop();
    bo.stop();
    cy.stop();
    // the laptop hears of the loss before it hears of the change
    laptop.start();
    laptop.wait_mounted();
    let said = laptop.cli(&["remove-device", "beta", "--lost"]);
    assert!(!said.contains("removed cy"), "it has not heard: {said}");
    bo.start();
    bo.wait_mounted();
    let mut here = Value::Null;
    wait("the laptop tells what waits", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        here = group_in(&laptop, &g).unwrap_or_default();
        here["did_not_stand"] == json!([g2])
    });
    assert!(here["ended"].is_null(), "the old group stands: {here}");
    let change = &here["did_not_stand_changes"][0];
    assert_eq!(change["taken_out"], json!(["cy"]), "{here}");
    assert_eq!(change["device"], "beta", "{here}");
    // removed as lost, said so (D282), and the person's to answer
    assert_eq!(change["lost"], true, "{here}");
    assert_eq!(change["waits"], true, "{here}");
    wait("bo is back in the old group", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        stands_in(&bo, &g) && !stands_in(&bo, &g2)
    });
    let r = request(&laptop, json!({"cmd": "review"}));
    let first = &r["spaces"][0];
    assert_eq!(first["space"], g.as_str(), "first: {r}");
    assert_eq!(first["changes"][0]["to"], g2.as_str(), "{r}");
    assert_eq!(first["changes"][0]["id"], change["id"], "{r}");
    review_all(&laptop);
    wait("the change stands for both", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        review_all(&laptop);
        stands_in(&laptop, &g2) && stands_in(&bo, &g2)
    });
    wait("and what bo wrote since", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        said_in(&laptop, &g2, "since the change") && said_in(&bo, &g2, "since the change")
    });
    for d in [&laptop, &bo] {
        assert_eq!(members_in(d, &g2).len(), 2, "{}", d.name);
    }
    let here = group_in(&laptop, &g2).unwrap();
    assert_eq!(here["did_not_stand"], json!([]), "{here}");
    let r = request(&laptop, json!({"cmd": "recover"}));
    assert_eq!(r["kept_changes"][0]["to"], g2.as_str(), "{r}");
}

/// Ana's phone takes Cy out of a group and is lost, and none of her other
/// devices had heard of the change, which waits for her. Cy is in the group
/// meanwhile and reads all of it, and nobody is told otherwise. The set of
/// the group keeps the first entry of the one the phone made, which he
/// rightly cannot open, and which is no newer key of this one. `answer` is
/// what she says of the change.
fn nobody_is_said_to_be_locked_out(answer: Moved) {
    if !fuse_available() {
        skipping("no FUSE");
        return;
    }
    let GardenClub {
        _root,
        mut laptop,
        mut phone,
        mut bo,
        mut cy,
        g,
    } = garden_club();
    laptop.stop();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let g2 = takes_out(&phone, &bo_at, &g, "cy");
    wait("bo has the move", 90, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        stands_in(&bo, &g2)
    });
    phone.stop();
    bo.stop();
    cy.stop();
    laptop.start();
    laptop.wait_mounted();
    laptop.cli(&["remove-device", "beta", "--lost"]);
    let meet = |laptop: &Dev, bo: &Dev, cy: &Dev| {
        for (name, d) in [("bo", bo), ("cy", cy)] {
            let at = format!("127.0.0.1:{}", d.port);
            let _ = laptop.try_cli(&["contacts", name, "--look", "--at", &at]);
        }
    };
    for d in [&mut bo, &mut cy] {
        d.start();
        d.wait_mounted();
    }
    let waits = |d: &Dev| {
        let here = group_in(d, &g).unwrap_or_default();
        here["did_not_stand"] == json!([g2])
    };
    wait("the laptop tells what waits", 90, || {
        meet(&laptop, &bo, &cy);
        waits(&laptop)
    });
    let quiet = |when: &str, laptop: &Dev, bo: &Dev, cy: &Dev| {
        for d in [laptop, bo, cy] {
            assert_eq!(locked_out_of(d), 0, "{when}: {}", d.name);
            let told = &d.status()["locked_out_notices"];
            assert_eq!(told, &json!(0), "{when}: {} is told", d.name);
        }
        let log = cy.log();
        assert!(!log.contains("cannot open epoch"), "{when}: {log}");
    };
    // Cy judges once a reconciliation of the group has ended, which what he
    // says next comes after
    request(&cy, json!({"cmd": "say", "group": g, "text": "still here"}));
    wait("the others read cy", 60, || {
        said_in(&laptop, &g, "still here") && said_in(&bo, &g, "still here")
    });
    std::thread::sleep(std::time::Duration::from_secs(5));
    quiet("while it waits", &laptop, &bo, &cy);
    review_as(&laptop, answer);
    let now = if answer == Moved::Keep { &g2 } else { &g };
    wait("her answer reaches bo and cy", 90, || {
        meet(&laptop, &bo, &cy);
        let his = group_in(&cy, &g).unwrap_or_default();
        stands_in(&bo, now) && his["ended"].is_null() == (answer == Moved::NotMe)
    });
    request(
        &laptop,
        json!({"cmd": "say", "group": now, "text": "and on"}),
    );
    wait("bo reads on", 60, || said_in(&bo, now, "and on"));
    if answer == Moved::NotMe {
        wait("and so does cy", 60, || said_in(&cy, &g, "and on"));
    }
    // each starts again, and looks at everything it holds anew
    for d in [&mut laptop, &mut bo, &mut cy] {
        d.stop();
        d.start();
        d.wait_mounted();
    }
    meet(&laptop, &bo, &cy);
    std::thread::sleep(std::time::Duration::from_secs(5));
    quiet("answered", &laptop, &bo, &cy);
    for d in [&mut laptop, &mut bo, &mut cy] {
        d.stop();
    }
}

#[test]
fn a_removal_said_not_to_be_hers_leaves_no_word_of_a_missing_key() {
    nobody_is_said_to_be_locked_out(Moved::NotMe);
}

#[test]
fn a_removal_kept_later_leaves_no_word_of_a_missing_key() {
    nobody_is_said_to_be_locked_out(Moved::Keep);
}

/// When Bo sends again what he wrote in the group that fell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sends {
    /// While Ana has not answered yet.
    WhileItWaits,
    /// Once she has.
    After,
}

/// What Bo wrote in a group that does not stand, or not yet, is his to send
/// again (`spaces.md#what-the-successor-does-not-carry`, and "Until the
/// review"). Ana's phone takes Cy out, Bo goes along and writes: a message,
/// one he puts right, one he deletes, a picture, a file, and a change to
/// something he had said before. The phone is lost before anyone else of
/// Ana's hears of it, and he is back in the old group with Cy. He is told
/// how much of his was not carried, and once he says so it is all there,
/// once, for everyone, as he left it, with the picture and the file. Where Ana then says that it was
/// her, the group moves on again, and nothing stands in it twice.
fn what_bo_wrote_is_sent_again(sends: Sends, answer: Moved) {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        mut laptop,
        mut phone,
        mut bo,
        mut cy,
        g,
    } = garden_club_with(&[
        ("CARDINAL2_TEST_FREE_INTERVAL_MS", "1000"),
        ("CARDINAL2_TEST_FREE_MIN_AGE_MS", "0"),
    ]);
    let bytes =
        |seed: u32| -> Vec<u8> { (0..700_000u32).map(|n| (n * seed % 251) as u8).collect() };
    let (photo, list) = (bytes(31), bytes(37));
    let (photo_at, list_at) = (
        _root.path().join("roses.jpg"),
        _root.path().join("seeds.csv"),
    );
    std::fs::write(&photo_at, &photo).unwrap();
    std::fs::write(&list_at, &list).unwrap();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let one = |d: &Dev, g: &str, text: &str| -> Value {
        let r = request(d, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().cloned().unwrap_or_default();
        all.into_iter()
            .find(|m| m["text"] == text)
            .unwrap_or(Value::Null)
    };
    let times = |d: &Dev, g: &str, text: &str| -> usize {
        let r = request(d, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|m| m["text"] == text).count()
    };
    request(
        &bo,
        json!({"cmd": "say", "group": g, "text": "meet at five"}),
    );
    wait("everyone has what he said before", 60, || {
        [&laptop, &phone, &cy]
            .iter()
            .all(|d| said_in(d, &g, "meet at five"))
    });

    laptop.stop();
    let g2 = takes_out(&phone, &bo_at, &g, "cy");
    wait("bo goes along", 90, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        stands_in(&bo, &g2)
    });
    for (text, attach) in [
        ("hello without cy", json!([])),
        ("the roses", json!([photo_at])),
        ("the seeds", json!([list_at])),
        ("meet at tree", json!([])),
        ("cy talks too much", json!([])),
    ] {
        let req = json!({"cmd": "say", "group": g2, "text": text, "attach": attach});
        assert_eq!(request(&bo, req)["ok"], true, "{text}");
    }
    for (was, now) in [
        ("meet at tree", "meet at three"),
        ("meet at five", "meet at six"),
    ] {
        let id = one(&bo, &g2, was)["id"].clone();
        let req = json!({"cmd": "edit-message", "group": g2, "id": id, "text": now});
        assert_eq!(request(&bo, req)["ok"], true, "{was}");
    }
    let id = one(&bo, &g2, "cy talks too much")["id"].clone();
    let gone = request(&bo, json!({"cmd": "delete-message", "group": g2, "id": id}));
    assert_eq!(gone["ok"], true, "{gone}");
    wait("the phone has it", 60, || {
        said_in(&phone, &g2, "meet at three")
    });
    phone.stop();
    for d in [&mut bo, &mut cy] {
        d.stop();
    }

    laptop.start();
    laptop.wait_mounted();
    laptop.cli(&["remove-device", "beta", "--lost"]);
    for d in [&mut bo, &mut cy] {
        d.start();
        d.wait_mounted();
    }
    let meet = |laptop: &Dev, bo: &Dev, cy: &Dev| {
        for (name, port) in [("bo", bo.port), ("cy", cy.port)] {
            let at = format!("127.0.0.1:{port}");
            let _ = laptop.try_cli(&["contacts", name, "--look", "--at", &at]);
        }
    };
    let not_carried = |d: &Dev| -> (Value, Value) {
        let x = group_in(d, &g).unwrap_or_default();
        (x["held_back"].clone(), x["not_posted"].clone())
    };
    // the message, the two with a file, the one put right, and the change
    // to what he had said before; nothing of the one he deleted
    wait("bo is told what was not carried", 90, || {
        meet(&laptop, &bo, &cy);
        not_carried(&bo) == (json!(5), json!(0))
    });
    for d in [&laptop, &cy] {
        assert_eq!(not_carried(d), (json!(0), json!(0)), "{}", d.name);
    }
    if sends == Sends::After {
        assert!(review_as(&laptop, answer) > 0);
        wait("bo and cy hear her answer", 90, || {
            meet(&laptop, &bo, &cy);
            let news = group_in(&bo, &g).unwrap_or_default();
            news["did_not_stand_changes"][0]["waits"] != true && stands_in(&cy, &g)
        });
        // also once his device has started again
        std::thread::sleep(std::time::Duration::from_secs(4));
        bo.stop();
        bo.start();
        bo.wait_mounted();
        std::thread::sleep(std::time::Duration::from_secs(4));
        assert_eq!(not_carried(&bo), (json!(5), json!(0)));
        assert_eq!(times(&bo, &g, "hello without cy"), 0, "sent by nobody");
    }
    let sent = request(&bo, json!({"cmd": "group-post-again", "group": g}));
    assert_eq!(sent["posted"], 5, "{sent}");
    assert_eq!(not_carried(&bo), (json!(0), json!(0)));

    let all_of_it = [
        "hello without cy",
        "the roses",
        "the seeds",
        "meet at three",
        "meet at six",
    ];
    let once = |d: &Dev, g: &str| {
        for text in all_of_it {
            assert_eq!(times(d, g, text), 1, "{text:?} at {}", d.name);
        }
        for text in ["cy talks too much", "meet at tree", "meet at five"] {
            assert_eq!(times(d, g, text), 0, "{text:?} at {}", d.name);
        }
    };
    let saves = |d: &Dev, g: &str, text: &str, what: &[u8]| {
        let to = _root.path().join(format!("{}-{text}", d.name));
        let _ = std::fs::remove_file(&to);
        let id = one(d, g, text)["id"].clone();
        let req = json!({"cmd": "save-attachment", "group": g, "id": id, "index": 0, "to": to});
        let r = request(d, req);
        assert_eq!(r["ok"], true, "{text:?} at {}: {r}", d.name);
        assert_eq!(std::fs::read(&to).unwrap(), what, "{text:?} at {}", d.name);
    };
    for d in [&laptop, &cy] {
        wait("it is there for the others", 90, || {
            meet(&laptop, &bo, &cy);
            all_of_it.iter().all(|text| said_in(d, &g, text))
        });
        once(d, &g);
        saves(d, &g, "the roses", &photo);
        saves(d, &g, "the seeds", &list);
    }
    once(&bo, &g);
    let mut stands = g.clone();
    if sends == Sends::WhileItWaits {
        assert!(review_as(&laptop, answer) > 0);
        if answer == Moved::Keep {
            stands = g2.clone();
        }
        wait("bo hears her answer", 90, || {
            meet(&laptop, &bo, &cy);
            let news = group_in(&bo, &g).unwrap_or_default();
            stands_in(&bo, &stands) && news["did_not_stand_changes"][0]["waits"] != true
        });
        wait("and the laptop has all of it", 90, || {
            meet(&laptop, &bo, &cy);
            all_of_it.iter().all(|text| said_in(&laptop, &stands, text))
        });
    }
    // started again, and counted anew
    bo.stop();
    bo.start();
    bo.wait_mounted();
    std::thread::sleep(std::time::Duration::from_secs(5));
    for d in [&laptop, &bo] {
        once(d, &stands);
        saves(d, &stands, "the roses", &photo);
        saves(d, &stands, "the seeds", &list);
        let x = group_in(d, &stands).unwrap_or_default();
        for count in ["held_back", "not_posted"] {
            assert!(x[count].is_null() || x[count] == 0, "{}: {x}", d.name);
        }
    }
    for d in [&mut laptop, &mut bo, &mut cy] {
        d.stop();
    }
}

#[test]
fn what_was_written_in_a_group_she_did_not_make_is_sent_again() {
    what_bo_wrote_is_sent_again(Sends::After, Moved::NotMe);
}

#[test]
fn what_was_written_in_a_group_that_waits_is_sent_again() {
    what_bo_wrote_is_sent_again(Sends::WhileItWaits, Moved::NotMe);
}

#[test]
fn what_was_sent_again_and_then_kept_is_there_once() {
    what_bo_wrote_is_sent_again(Sends::WhileItWaits, Moved::Keep);
}

/// D334, "A hand-on is confirmed on purpose": Ana's phone hands the group
/// on to Bo, and is lost before she says on her laptop that it was her. The
/// hand-on falls: the group is hers again, and the laptop tells her so, by
/// itself and not in the review. She says it was her, and it is Bo's.
#[test]
fn a_hand_on_by_a_lost_phone_falls_and_is_confirmed_after() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        laptop,
        mut phone,
        bo,
        cy,
        g,
    } = garden_club();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
    request(
        &phone,
        json!({"cmd": "group-hand-on", "group": g, "who": "bo"}),
    );
    wait("bo is asked to take it on", 60, || {
        let _ = phone.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        group_in(&bo, &g).is_some_and(|x| !x["take_on"].is_null())
    });
    request(
        &bo,
        json!({"cmd": "group-take-on", "group": g, "yes": true}),
    );
    // she stays in it, as an admin; the laptop is told what the phone did,
    // and asks
    let mut offer = Value::Null;
    wait("she is offered bo's group", 90, || {
        let r = request(&phone, json!({"cmd": "groups"}));
        offer = r["offers"][0].clone();
        offer["was"] == g.as_str()
    });
    let g2 = offer["group"].as_str().unwrap().to_owned();
    request(&phone, json!({"cmd": "group-join", "group": g2}));
    let mut here = Value::Null;
    wait("the laptop asks whether it was her", 90, || {
        here = group_in(&laptop, &g2).unwrap_or_default();
        here["to_confirm"][0]["handed_to"] == "bo"
    });
    assert_eq!(here["to_confirm"][0]["group"], g.as_str(), "{here}");
    assert_eq!(here["to_confirm"][0]["to"], g2.as_str(), "{here}");
    phone.stop();
    let r = request(
        &laptop,
        json!({"cmd": "remove-device", "who": "beta", "lost": true}),
    );
    let gone = &r["waiting_changes"][0];
    assert_eq!(gone["handed_to"], "bo", "{r}");
    assert_eq!(gone["name"], here["name"], "it says which group: {r}");
    assert_eq!(gone["waits"], false, "not the review's: {r}");
    wait("the group is hers again", 60, || {
        here = group_in(&laptop, &g).unwrap_or_default();
        here["ended"].is_null() && here["did_not_stand"] == json!([g2])
    });
    let fell = &here["did_not_stand_changes"][0];
    assert_eq!(fell["handed_to"], "bo", "{here}");
    assert_eq!(
        (&fell["lost"], &fell["waits"]),
        (&json!(true), &json!(false))
    );
    // never with Keep all
    review_all(&laptop);
    assert!(stands_in(&laptop, &g));
    let o = request(
        &laptop,
        json!({"cmd": "group-confirm-move", "group": g, "moves": [g], "to": [g2]}),
    );
    assert_eq!(o["kept"], 1, "{o}");
    wait("it is bo's again", 60, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        !stands_in(&laptop, &g) && stands_in(&bo, &g2)
    });
    // only the lost phone took up her place in it: she has it, or is asked
    // to stay in it, and is never left with neither
    wait("she has bo's group, or is asked to stay in it", 15, || {
        stands_in(&laptop, &g2) || offered_in(&laptop, &g2)
    });
    // she has just said it was her: nothing asks her to look at it again
    let after = request(&laptop, json!({"cmd": "recover"}));
    assert_eq!(after["kept_changes"], json!([]), "{after}");
    drop(cy);
}

/// Whether `d` is asked to join `g`, or to stay in it.
fn offered_in(d: &Dev, g: &str) -> bool {
    let r = request(d, json!({"cmd": "groups"}));
    let all = r["offers"].as_array().cloned().unwrap_or_default();
    all.iter().any(|x| x["group"] == g)
}

/// As [`a_hand_on_by_a_lost_phone_falls_and_is_confirmed_after`], where the
/// laptop is off while the phone hands the group on and takes up her place
/// in Bo's: nothing of hers vouches for that place. Once she says that the
/// hand-on was hers she has the group, or is asked to stay in it, and is
/// never left with neither.
#[test]
fn a_hand_on_confirmed_leaves_nobody_without_the_group() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        mut laptop,
        mut phone,
        bo,
        cy,
        g,
    } = garden_club();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let look = |d: &Dev| {
        let _ = d.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
    };
    laptop.stop();
    look(&phone);
    request(
        &phone,
        json!({"cmd": "group-hand-on", "group": g, "who": "bo"}),
    );
    wait("bo is asked to take it on", 60, || {
        look(&phone);
        group_in(&bo, &g).is_some_and(|x| !x["take_on"].is_null())
    });
    request(
        &bo,
        json!({"cmd": "group-take-on", "group": g, "yes": true}),
    );
    let mut g2 = String::new();
    wait("she is offered bo's group", 90, || {
        look(&phone);
        let r = request(&phone, json!({"cmd": "groups"}));
        g2 = r["offers"][0]["group"].as_str().unwrap_or_default().into();
        r["offers"][0]["was"] == g.as_str()
    });
    request(&phone, json!({"cmd": "group-join", "group": g2}));
    wait("bo has her in it", 60, || members_in(&bo, &g2).len() == 3);
    phone.stop();
    laptop.start();
    laptop.wait_mounted();
    request(
        &laptop,
        json!({"cmd": "remove-device", "who": "beta", "lost": true}),
    );
    wait("the laptop hears of the hand-on, which fell", 90, || {
        look(&laptop);
        let here = group_in(&laptop, &g).unwrap_or_default();
        here["ended"].is_null() && here["did_not_stand"] == json!([g2])
    });
    let o = request(
        &laptop,
        json!({"cmd": "group-confirm-move", "group": g, "moves": [g], "to": [g2]}),
    );
    assert_eq!(o["kept"], 1, "{o}");
    let began = std::time::Instant::now();
    let mut without = 0;
    wait("it is bo's, and she has it or is asked to stay", 90, || {
        look(&laptop);
        let (old, new) = (stands_in(&laptop, &g), stands_in(&laptop, &g2));
        let asked = offered_in(&laptop, &g2);
        if !old && !new && !asked {
            without = began.elapsed().as_secs();
        }
        !old && (new || asked)
    });
    eprintln!("with neither until {without} s after her yes");
    assert!(without < 15, "without the group for {without} s");
    if !stands_in(&laptop, &g2) {
        request(&laptop, json!({"cmd": "group-join", "group": g2}));
    }
    wait("she is in it", 60, || {
        look(&laptop);
        stands_in(&laptop, &g2) && members_in(&laptop, &g2).len() == 3
    });
    drop(cy);
}

/// The devices `d` lists, by name, with their keys.
fn devices_named(d: &Dev, name: &str) -> Vec<String> {
    let v = d.status();
    let all = v["devices"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter(|x| x["name"] == name)
        .map(|x| x["key"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// D268 (`contact.md#pairing`, "Pairing a device again"): gamma wrote a
/// file alpha never saw, then alpha removed it as lost while it was off.
/// Gamma hears it was removed as it reaches alpha (D287), and is paired
/// again by its person's word: it
/// drops its keys and identity, starts again with new ones, and alpha adds
/// it as a new device: the same name, one device of it, though gamma's own
/// copy of the account still had its old node. Gamma keeps what it held,
/// alpha's file and its own, and
/// serves it: alpha gets gamma's file, which counts once the person keeps
/// it in the review, the old key's work being set aside until then.
#[test]
fn a_removed_device_pairs_again_keeping_what_it_holds() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut c = Dev::new(root.path(), "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    c.start();
    pair(&a, &c);
    c.wait_mounted();
    std::fs::write(a.p("base.txt"), "base\n").unwrap();
    a.cli(&["flush"]);
    wait("gamma has the file", 30, || has(&c, "base.txt"));
    let old = devices_named(&a, "gamma");
    assert_eq!(old.len(), 1, "{old:?}");
    // gamma writes what only it holds
    a.stop();
    std::fs::write(c.p("only.txt"), "gamma's\n").unwrap();
    c.cli(&["flush"]);
    c.stop();
    a.start();
    a.wait_mounted();
    let told = a.cli(&["remove-device", "gamma", "--lost"]);
    assert!(!told.is_empty());
    let waiting = || {
        let r = request(&a, json!({"cmd": "review"}));
        r["spaces"]
            .as_array()
            .is_some_and(|s| s.iter().any(|s| s["held"] == true))
    };
    // what alpha holds of gamma's is reviewed now, its file not among it
    review_all(&a);
    assert!(!waiting(), "{}", request(&a, json!({"cmd": "review"})));
    c.start();
    c.wait_mounted();
    // (it shows its own file only until it hears: then that work, which
    // nothing witnessed, is its removed key's, set aside, though held)
    // it reaches alpha, which tells it of its removal (D287): plain
    // `pair` offers to pair it again, and told no, changes nothing
    wait("gamma hears it was removed", 60, || {
        c.status()["removed"] == true
    });
    let o = c.cli_input(&["pair"], "no\n");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success(), "{said}");
    assert!(said.contains("Pair it again?"), "{said}");
    let typed = pair_with(&a, &c, false, None, &["--again"], &[]);
    assert!(typed.contains("Added \"gamma\""), "{typed}");
    // one gamma, with a new key, in place of the old
    wait("alpha lists the new gamma, alone", 30, || {
        let now = devices_named(&a, "gamma");
        now.len() == 1 && now != old
    });
    assert_ne!(devices_named(&c, "gamma"), old);
    assert!(c.status()["removed"] != true);
    assert_eq!(devices_named(&c, "gamma 2"), Vec::<String>::new());
    // gamma kept what it held
    wait("gamma shows alpha's file", 30, || has(&c, "base.txt"));
    // and serves it: alpha reviews the old key's work, and keeps it
    wait("alpha has gamma's old work to review", 60, waiting);
    assert!(!has(&a, "only.txt"), "counts only once kept");
    assert!(review_all(&a) > 0);
    wait("alpha has it, kept", 30, || has(&a, "only.txt"));
    wait("so does gamma", 30, || has(&c, "only.txt"));
    assert_eq!(std::fs::read(a.p("only.txt")).unwrap(), b"gamma's\n");
    // and syncs as any device of the person's does
    std::fs::write(a.p("after.txt"), "after\n").unwrap();
    a.cli(&["flush"]);
    wait("gamma has alpha's new file", 30, || has(&c, "after.txt"));
}

/// D287 (`link.md#identity-binding`): gamma is off when alpha removes it as
/// lost. Started again, it reaches alpha, which knows: alpha sends it the
/// entry that removed it before closing, and gamma learns it was removed,
/// and offers to pair again, where before nobody answered it again.
#[test]
fn a_device_removed_while_off_hears_it_from_its_own_device() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut c = Dev::new(root.path(), "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    c.start();
    pair(&a, &c);
    c.wait_mounted();
    c.stop();
    // alpha knows it is off: nothing tells it at the removal
    wait("alpha sees gamma off", 30, || !online(&a, "gamma"));
    let told = a.cli(&["remove-device", "gamma", "--lost"]);
    assert!(!told.is_empty());
    c.start();
    wait("gamma hears it was removed", 60, || {
        c.status()["removed"] == true
    });
    assert!(c.cli(&["status"]).contains("pairs it again"));
    wait("a told it", 20, || {
        a.log().contains("telling a removed device")
    });
}

/// D296: a removed device is sent the log as far as its removal, and
/// nothing written after it. Alpha removes gamma, lost, while gamma is
/// off, then adds delta; gamma comes back, reaches alpha, learns of its
/// removal, and never learns of delta.
#[test]
fn a_removed_device_is_sent_nothing_written_after_its_removal() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut c = Dev::new(root.path(), "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    c.start();
    pair(&a, &c);
    c.wait_mounted();
    c.stop();
    wait("alpha sees gamma off", 30, || !online(&a, "gamma"));
    a.cli(&["remove-device", "gamma", "--lost"]);
    // written after the removal: delta's addition
    let mut d = Dev::new(root.path(), "delta", free_port());
    d.start();
    pair(&a, &d);
    d.wait_mounted();
    // its key, as alpha lists it: gamma could not know its name
    let delta = d.status()["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .find(|x| x["this"] == true)
        .and_then(|x| x["key"].as_str().map(str::to_owned))
        .unwrap();
    d.stop();
    c.start();
    wait("gamma hears it was removed", 60, || {
        c.status()["removed"] == true
    });
    wait("a told it", 20, || {
        a.log().contains("the removed device took its removal")
    });
    let keys: Vec<String> = c.status()["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|x| x["key"].as_str().map(str::to_owned))
        .collect();
    assert!(
        !keys.contains(&delta),
        "gamma learned of delta, added after its removal: {keys:?}"
    );
}

/// D287 again, with only a contact who knows: alpha removes gamma, lost,
/// while gamma is off, and Bo, Ana's contact, hears of it. Alpha is off
/// when gamma comes back; gamma reaches Bo, who sends it the removal, as
/// his copy of Ana's log shows it, before closing.
#[test]
fn a_device_removed_while_off_hears_it_from_a_contact() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "ana"]);
    a.wait_mounted();
    let mut c = Dev::new(root.path(), "gamma", free_port());
    c.start();
    pair(&a, &c);
    c.wait_mounted();
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim()]);
    wait("they know each other", 30, || {
        a.cli(&["contacts"]).contains("bo")
    });
    // Ana's devices, as Bo's copy of her log shows them
    let anas = |bo: &Dev| -> usize {
        let r = request(bo, json!({"cmd": "contact-status", "who": "Ana"}));
        r["devices"].as_array().map_or(0, Vec::len)
    };
    wait("gamma can talk to bo", 60, || {
        c.try_cli(&["say", "bo", "hello from gamma"])
            .status
            .success()
    });
    wait("bo knows both of Ana's devices", 60, || anas(&bo) == 2);
    c.stop();
    a.cli(&["remove-device", "gamma", "--lost"]);
    a.cli(&["say", "bo", "gamma is gone"]);
    wait("bo hears of the removal", 60, || anas(&bo) == 1);
    a.stop();
    c.start();
    let bo_at = format!("127.0.0.1:{}", bo.port);
    wait("gamma hears it was removed, from bo", 60, || {
        let _ = request(
            &c,
            json!({"cmd": "contact-status", "who": "bo", "at": bo_at}),
        );
        c.status()["removed"] == true
    });
    wait("bo told it", 20, || {
        bo.log().contains("telling a removed device")
    });
}

/// D310: a preview of a removal signs nothing, so it needs no recovery
/// words on any device: not on one that is not an admin, and not of an
/// admin device, whose removal asks for them. The command line shows it
/// without asking, and the way by name answers it too.
#[test]
fn a_preview_of_a_removal_needs_no_words() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = Dev::new(root.path(), "beta", free_port());
    let mut c = Dev::new(root.path(), "gamma", free_port());
    a.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    a.wait_mounted();
    b.start();
    pair(&a, &b);
    c.start();
    let typed = pair_as(&a, &c, true, None);
    assert!(typed.contains("Added"), "{typed}");
    wait("beta knows gamma", 30, || listed(&b, "gamma"));
    // beta is not an admin device, and gamma is one: neither asks
    for (d, who) in [(&b, "gamma"), (&b, "alpha"), (&a, "gamma")] {
        let o = d.cli_input(&["remove-device", who, "--preview"], "");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(o.status.success(), "{} of {who}: {said}", d.name);
        assert!(said.contains("Nothing was removed"), "{said}");
        assert!(!said.contains("recovery words"), "{said}");
        let r = request(
            d,
            json!({"cmd": "remove-device", "who": who, "preview": true}),
        );
        assert_eq!(r["ok"], true, "{} of {who}: {r}", d.name);
        assert_eq!(r["name"], who, "{r}");
        assert_eq!(r["dropped"], 0, "{r}");
    }
    // the removal itself still asks
    let o = b.cli_input(&["remove-device", "gamma"], "");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("recovery words"));
    for d in [&a, &b] {
        assert!(listed(d, "gamma") && listed(d, "alpha"), "{}", d.name);
    }
}

/// D340 (`blobs.md#retention`): Ana's phone sends the group a photo and is
/// lost. While that waits for her review, Bo's device and her laptop free
/// all they need not keep, nothing being too new to go. She keeps it, and
/// Bo opens it with nobody else there to fetch it from.
#[test]
fn a_photo_that_waits_for_the_review_is_still_there_after_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let GardenClub {
        _root,
        mut laptop,
        mut phone,
        bo,
        mut cy,
        g,
    } = garden_club_with(&[
        ("CARDINAL2_TEST_FREE_INTERVAL_MS", "1000"),
        ("CARDINAL2_TEST_FREE_MIN_AGE_MS", "0"),
    ]);
    let photo: Vec<u8> = (0..700_000u32).map(|n| (n * 31 % 251) as u8).collect();
    let path = _root.path().join("photo.jpg");
    std::fs::write(&path, &photo).unwrap();
    let attach = json!([path.to_str().unwrap()]);
    request(
        &phone,
        json!({"cmd": "say", "group": g, "text": "the roses", "attach": attach}),
    );
    // saves the photo, which has the device fetch all of it
    let saves = |d: &Dev, to: &str| {
        let r = request(d, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().cloned().unwrap_or_default();
        let m = all.iter().find(|m| m["text"] == "the roses").expect("it");
        let to = _root.path().join(to);
        request(
            d,
            json!({"cmd": "save-attachment", "group": g, "id": m["id"], "index": 0, "to": to}),
        );
        assert_eq!(std::fs::read(&to).unwrap(), photo, "{}", d.name);
    };
    for d in [&laptop, &bo] {
        wait("it arrives", 60, || said_in(d, &g, "the roses"));
        saves(d, &format!("{}-before.jpg", d.name));
    }
    phone.stop();
    cy.stop();
    laptop.cli(&["remove-device", "beta", "--lost"]);
    let waits = |d: &Dev| {
        let r = request(d, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().cloned().unwrap_or_default();
        let m = all.iter().find(|m| m["text"] == "the roses");
        m.is_some_and(|m| m["unconfirmed"] == true)
    };
    let bo_at = format!("127.0.0.1:{}", bo.port);
    wait("it waits on both", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        waits(&laptop) && waits(&bo)
    });
    for d in [&laptop, &bo] {
        d.cli(&["free-space", "--yes"]);
    }
    request(&laptop, json!({"cmd": "review-keep", "space": g}));
    wait("bo hears that she keeps it", 90, || {
        let _ = laptop.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        !waits(&laptop) && !waits(&bo)
    });
    laptop.stop();
    saves(&bo, "bo-after.jpg");
}
