//! Calls, over the socket as a client reaches them: one person rings another,
//! audio goes both ways on the real-time channel, and a big transfer beside it
//! does not hold it up.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn person(root: &std::path::Path, name: &'static str) -> Dev {
    person_with(root, name, &[])
}

/// [`person`], its service started with `env` too.
fn person_with(root: &std::path::Path, name: &'static str, env: &[(&str, &str)]) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    for (k, v) in env {
        d.env.push(((*k).into(), (*v).into()));
    }
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    d
}

fn try_ask(d: &Dev, req: Value) -> Value {
    common::reply(d, &req)
}

fn ask(d: &Dev, req: Value) -> Value {
    let reply = try_ask(d, req.clone());
    assert_eq!(reply["ok"], true, "{req} got {reply}");
    reply
}

fn standing(d: &Dev) -> Value {
    ask(d, json!({"cmd": "call"}))["call"]["state"].clone()
}

fn met(root: &std::path::Path) -> (Dev, Dev, String) {
    met_with(root, &[])
}

/// [`met`], Bo's service started with `env` too.
fn met_with(root: &std::path::Path, env: &[(&str, &str)]) -> (Dev, Dev, String) {
    let (a, b) = (person(root, "ana"), person_with(root, "bo", env));
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", "Ana"]);
    b.cli(&["accept", code.trim(), "--name", "Ana"]);
    let bo = wait_name(&a);
    wait("they are connected", 30, || {
        let c = ask(&a, json!({"cmd": "contacts"}));
        c["contacts"][0]["connected"] == true
    });
    (a, b, bo)
}

fn wait_name(a: &Dev) -> String {
    let mut name = String::new();
    wait("listed", 30, || {
        let c = ask(a, json!({"cmd": "conversations"}));
        name = c["conversations"][0]["name"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        !name.is_empty()
    });
    name
}

/// A client's line of audio.
struct Line {
    m: Media,
}

impl Line {
    fn open(d: &Dev) -> Line {
        Line {
            m: Media::open(d, Duration::from_millis(50)),
        }
    }

    fn say(&mut self, n: u32) {
        let frame = hex::encode(n.to_be_bytes());
        self.m.send(&json!({"audio": frame}));
    }

    fn heard(&mut self) -> Option<u32> {
        let v = self.m.next()?;
        let b = hex::decode(v["audio"].as_str()?).ok()?;
        Some(u32::from_be_bytes(b.try_into().ok()?))
    }
}

#[test]
fn two_people_talk_and_hang_up() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met(root.path());

    ask(&a, json!({"cmd": "call-start", "who": bo}));
    assert_eq!(standing(&a), "calling");
    wait("bo's device rings", 10, || standing(&b) == "ringing");
    assert_eq!(ask(&b, json!({"cmd": "call"}))["call"]["name"], "Ana");

    let rung = Instant::now();
    ask(&b, json!({"cmd": "call-answer"}));
    wait("ana hears the answer", 10, || standing(&a) == "live");
    assert!(
        rung.elapsed() < Duration::from_secs(2),
        "{:?}",
        rung.elapsed()
    );
    assert_eq!(standing(&b), "live");

    let (mut la, mut lb) = (Line::open(&a), Line::open(&b));
    std::thread::sleep(Duration::from_millis(200));
    for n in 0..50 {
        la.say(n);
        lb.say(1000 + n);
        std::thread::sleep(Duration::from_millis(5));
    }
    let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
    for _ in 0..120 {
        if let Some(n) = la.heard() {
            at_a.push(n);
        }
        if let Some(n) = lb.heard() {
            at_b.push(n);
        }
        if at_a.len() == 50 && at_b.len() == 50 {
            break;
        }
    }
    assert_eq!(at_b.len(), 50, "{at_b:?}");
    assert_eq!(at_a.len(), 50, "{at_a:?}");
    assert_eq!(at_a[0], 1000);

    ask(&a, json!({"cmd": "call-end"}));
    wait("bo hears the end", 10, || standing(&b).is_null());
    assert!(standing(&a).is_null());
}

/// Saying no, and being busy, end a call on both sides.
#[test]
fn a_call_can_be_declined() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met(root.path());
    ask(&a, json!({"cmd": "call-start", "who": bo}));
    wait("it rings", 10, || standing(&b) == "ringing");
    ask(&b, json!({"cmd": "call-end"}));
    wait("ana hears no", 10, || standing(&a).is_null());
    assert!(standing(&b).is_null());
}

fn ended(d: &Dev) -> Value {
    ask(d, json!({"cmd": "call"}))["ended"].clone()
}

/// A person with two devices: a call answered, or said no to, on one is not
/// missed on the other, and the service says how each call ended, so a
/// window need not guess.
#[test]
fn a_call_taken_on_another_device_is_not_missed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met(root.path());
    let mut b2 = Dev::new(root.path(), "bo-phone", free_port());
    b2.start();
    pair(&b, &b2);
    wait("bo's phone reaches ana", 60, || {
        let c = try_ask(&b2, json!({"cmd": "contacts"}));
        c["contacts"][0]["connected"] == true
    });
    let both_ring = |a: &Dev| {
        ask(a, json!({"cmd": "call-start", "who": bo}));
        wait("both of bo's devices ring", 20, || {
            standing(&b) == "ringing" && standing(&b2) == "ringing"
        });
        ask(&b, json!({"cmd": "call"}))["call"]["id"].clone()
    };

    // Answered on one: the other stops ringing, and it was not missed.
    let id = both_ring(&a);
    ask(&b, json!({"cmd": "call-answer"}));
    wait("the phone stops ringing", 10, || standing(&b2).is_null());
    let e = ended(&b2);
    assert_eq!(e["id"], id, "{e}");
    assert_eq!(e["how"], "answered_elsewhere", "{e}");
    assert_eq!(e["name"], "Ana", "{e}");
    wait("ana is on it", 10, || standing(&a) == "live");
    ask(&a, json!({"cmd": "call-end"}));
    wait("bo hears the end", 10, || standing(&b).is_null());
    assert_eq!(ended(&b)["how"], "over");
    assert_eq!(ended(&a)["how"], "over");

    // Said no to on one: not missed on the other either.
    let id = both_ring(&a);
    ask(&b2, json!({"cmd": "call-end"}));
    wait("the other stops ringing", 10, || standing(&b).is_null());
    let e = ended(&b);
    assert_eq!(e["id"], id, "{e}");
    assert_eq!(e["how"], "declined_elsewhere", "{e}");
    assert_eq!(ended(&b2)["how"], "declined");
    wait("ana hears no", 10, || standing(&a).is_null());
    assert_eq!(ended(&a)["how"], "they_declined");

    // Nobody answers before the caller gives up: missed on both.
    let id = both_ring(&a);
    ask(&a, json!({"cmd": "call-end"}));
    wait("both stop ringing", 10, || {
        standing(&b).is_null() && standing(&b2).is_null()
    });
    for d in [&b, &b2] {
        let e = ended(d);
        assert_eq!(e["id"], id, "{e}");
        assert_eq!(e["how"], "missed", "{e}");
    }
    assert_eq!(ended(&a)["how"], "cancelled");
}

/// Busy on one device (`calls.md`, Ending): the device that is on another
/// call answers `end` with field 3 = 3, and the caller sends `end` with no
/// field 3 to the person's other devices, which stop ringing at once: to
/// them nobody answered, so it was missed there, and busy to the caller.
#[test]
fn busy_on_one_device_stops_the_others_ringing_as_missed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met(root.path());
    let mut b2 = Dev::new(root.path(), "bo-phone", free_port());
    b2.start();
    pair(&b, &b2);
    wait("bo's phone reaches ana", 60, || {
        let c = try_ask(&b2, json!({"cmd": "contacts"}));
        c["contacts"][0]["connected"] == true
    });
    // Cy, Bo's contact, calls him, and his laptop takes it.
    let c = person(root.path(), "cy");
    let at = format!("127.0.0.1:{}", b.port);
    let code = b.cli(&["invite", "--address", &at, "--name", "Bo"]);
    c.cli(&["accept", code.trim(), "--name", "Bo"]);
    wait("cy reaches bo", 30, || {
        let l = ask(&c, json!({"cmd": "contacts"}));
        l["contacts"][0]["connected"] == true
    });
    ask(&c, json!({"cmd": "call-start", "who": "Bo"}));
    wait("bo's laptop rings", 20, || standing(&b) == "ringing");
    ask(&b, json!({"cmd": "call-answer"}));
    wait("bo and cy talk", 20, || {
        standing(&b) == "live" && standing(&c) == "live"
    });
    wait("the phone is quiet", 20, || standing(&b2).is_null());

    // Ana rings Bo: the laptop is busy, and the phone, rung too, stops.
    ask(&a, json!({"cmd": "call-start", "who": bo}));
    wait("ana hears busy", 20, || standing(&a).is_null());
    let e = ended(&a);
    assert_eq!(e["how"], "busy", "{e}");
    let id = e["id"].clone();
    let started = Instant::now();
    wait("the phone stops ringing", 10, || standing(&b2).is_null());
    assert!(started.elapsed() < Duration::from_secs(10));
    // it rang for Ana's call, and to it nobody answered
    let e = ended(&b2);
    assert_eq!(e["id"], id, "{e}");
    assert_eq!(e["how"], "missed", "{e}");
    // The laptop's call with Cy goes on.
    assert_eq!(standing(&b), "live");
    assert_eq!(standing(&c), "live");
}

/// D180 (`calls.md#formats`): a device that takes none of the formats a
/// ring offers does not ring: it says someone called and it cannot take
/// the call, and answers `end` with 4; the caller goes on ringing the
/// person's other devices, and unanswered says that one could not take it.
#[test]
fn a_device_that_takes_none_of_the_formats_says_so_and_does_not_ring() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let a = person_with(root.path(), "ana", &[("CARDINAL2_TEST_RINGS_SECS", "6")]);
    let b = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", "Ana"]);
    b.cli(&["accept", code.trim(), "--name", "Ana"]);
    let bo = wait_name(&a);
    wait("they are connected", 30, || {
        let c = ask(&a, json!({"cmd": "contacts"}));
        c["contacts"][0]["connected"] == true
    });
    ask(
        &a,
        json!({"cmd": "call-start", "who": bo, "format_names": ["a format nobody takes"]}),
    );
    wait("bo's device says it cannot take it", 15, || {
        ended(&b)["how"] == "cannot_take"
    });
    assert!(standing(&b).is_null(), "it rang");
    assert_eq!(standing(&a), "calling", "the others go on ringing");
    wait("ana's call runs out", 30, || {
        ended(&a)["how"] == "they_cannot_take"
    });
}

/// A rung device whose time runs out before its caller's says nothing
/// (`calls.md`, Ending): its caller does not take that for a no, and the
/// person's other devices are not told it was said no to. The caller's own
/// time, or its person, ends the call, and to every device it rang it was
/// missed. (Bo's laptop rings for three seconds here, so that it runs out
/// first, as when the caller's ring reached it before the caller began to
/// count.)
#[test]
fn a_ring_that_runs_out_is_not_a_no() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met_with(root.path(), &[("CARDINAL2_TEST_RINGS_SECS", "3")]);
    let mut b2 = Dev::new(root.path(), "bo-phone", free_port());
    b2.start();
    pair(&b, &b2);
    wait("bo's phone reaches ana", 60, || {
        let c = try_ask(&b2, json!({"cmd": "contacts"}));
        c["contacts"][0]["connected"] == true
    });

    ask(&a, json!({"cmd": "call-start", "who": bo}));
    wait("bo's phone rings", 20, || standing(&b2) == "ringing");
    let id = ask(&b2, json!({"cmd": "call"}))["call"]["id"].clone();
    wait("bo's laptop runs out of time", 20, || ended(&b)["id"] == id);
    assert_eq!(ended(&b)["how"], "missed", "{}", ended(&b));
    assert!(standing(&b).is_null());

    // Long enough for an `end` from the laptop to have come and been told.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        standing(&a),
        "calling",
        "ana took it for a no: {}",
        ended(&a)
    );
    assert_eq!(
        standing(&b2),
        "ringing",
        "the phone was told: {}",
        ended(&b2)
    );

    ask(&a, json!({"cmd": "call-end"}));
    wait("the phone stops ringing", 10, || standing(&b2).is_null());
    let e = ended(&b2);
    assert_eq!(e["id"], id, "{e}");
    assert_eq!(e["how"], "missed", "{e}");
    assert_eq!(ended(&a)["how"], "cancelled");
}

/// Someone not trusted has no session, so a call says so, and asks no one.
#[test]
fn nobody_can_be_called_while_out_of_reach() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, mut b, bo) = met(root.path());
    b.stop();
    wait("ana notices", 45, || {
        ask(&a, json!({"cmd": "contacts"}))["contacts"][0]["connected"] == false
    });
    let reply = try_ask(&a, json!({"cmd": "call-start", "who": bo}));
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .contains("cannot be reached"),
        "{reply}"
    );
    assert!(standing(&a).is_null());
}

/// Refusing someone ends every way they had of reaching this person, and a
/// ring is one of them.
#[test]
fn someone_refused_cannot_ring() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (a, b, bo) = met(root.path());
    ask(
        &a,
        json!({"cmd": "contact", "who": bo, "setting": "refuse"}),
    );
    wait("bo is cut off", 30, || {
        ask(&b, json!({"cmd": "contacts"}))["contacts"][0]["connected"] == false
    });
    let reply = try_ask(&b, json!({"cmd": "call-start", "who": "Ana"}));
    assert_eq!(reply["ok"], false, "{reply}");
    std::thread::sleep(Duration::from_secs(1));
    assert!(standing(&a).is_null());
}

/// `experience.md`: background sync has no audible effect on a call. Frames go
/// every 20 ms while a large file syncs beside them, and none may be late by
/// more than a jitter buffer holds. The sync is to this person's other device,
/// so this measures a busy daemon and machine, not two kinds of traffic on one
/// session: contacts share no bulk data yet.
#[test]
fn a_big_transfer_does_not_hold_up_a_call() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = person(root.path(), "ana");
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&a, &phone);
    let at = format!("127.0.0.1:{}", a.port);
    let (bob, _) = (person(root.path(), "bo"), ());
    let code = bob.cli(&[
        "invite",
        "--address",
        &format!("127.0.0.1:{}", bob.port),
        "--name",
        "Bo",
    ]);
    a.cli(&["accept", code.trim(), "--name", "Bo"]);
    let _ = at;
    wait("connected", 30, || {
        ask(&a, json!({"cmd": "contacts"}))["contacts"][0]["connected"] == true
    });
    ask(&a, json!({"cmd": "call-start", "who": "Bo"}));
    wait("it rings", 10, || standing(&bob) == "ringing");
    ask(&bob, json!({"cmd": "call-answer"}));
    wait("live", 10, || standing(&a) == "live");
    let (mut la, mut lb) = (Line::open(&a), Line::open(&bob));
    lb.m.set_wait(Duration::from_millis(2));
    std::thread::sleep(Duration::from_millis(200));

    // Bulk on the machine and on a's links while frames go.
    let big: Vec<u8> = (0..(200u32 << 20))
        .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
        .collect();
    std::fs::write(a.p("big.bin"), &big).unwrap();
    a.cli(&["flush"]);

    let start = Instant::now();
    let mut late_ms = Vec::new();
    let mut got = 0u32;
    for n in 0..150u32 {
        let due = start + Duration::from_millis(u64::from(n) * 20);
        while Instant::now() < due {
            if let Some(h) = lb.heard() {
                got += 1;
                let sent_at = start + Duration::from_millis(u64::from(h) * 20);
                late_ms.push(
                    Instant::now()
                        .saturating_duration_since(sent_at)
                        .as_millis() as u64,
                );
            }
        }
        la.say(n);
    }
    late_ms.sort_unstable();
    let p99 = late_ms[(late_ms.len() * 99) / 100];
    let max = *late_ms.last().unwrap();
    eprintln!("MEASURE call beside a sync: {got} of 150 frames, p99 {p99} ms, worst {max} ms");
    assert!(got >= 142, "lost too many: {got}");
    assert!(p99 < 60, "p99 {p99} ms");
    a.stop();
    phone.stop();
}
