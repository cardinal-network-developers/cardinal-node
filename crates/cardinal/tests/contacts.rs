//! Two people, each with their own identity (`contact.md`): one invites the
//! other, and they can talk. What each has that they do not share stays
//! their own.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use common::*;

/// Someone with one device.
fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    d
}

fn invitation(from: &Dev, name: &str) -> String {
    let at = format!("127.0.0.1:{}", from.port);
    from.cli(&["invite", "--address", &at, "--name", name])
        .trim()
        .to_owned()
}

/// What `from` lists for the contact called `name`.
fn listing(from: &Dev, name: &str) -> String {
    let all = from.cli(&["contacts", "--all"]);
    let line = all.lines().find(|l| l.starts_with(name));
    line.unwrap_or_default().to_owned()
}

fn connected(from: &Dev, name: &str) -> bool {
    listing(from, name).contains("  connected")
}

/// Waits long enough that anything sent would have arrived.
fn settle() {
    std::thread::sleep(std::time::Duration::from_secs(3));
}

/// Whoever speaks first after an invitation is heard, on the session the
/// invitation left open.
#[test]
fn the_inviter_can_speak_first() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    ana.cli(&["say", "bo", "welcome"]);
    wait("bo reads it", 20, || {
        bo.cli(&["messages", "Ana"]).contains("Ana: welcome")
    });
}

#[test]
fn two_people_connect_and_talk() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");

    // Each has something private.
    std::fs::write(ana.p("private.txt"), "ana's\n").unwrap();
    ana.cli(&["flush"]);

    let code = invitation(&ana, "Ana");
    assert!(code.starts_with("cardinal:"), "{code}");
    let done = bo.cli(&["accept", &code]);
    assert!(done.contains("Connected to Ana"), "{done}");
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    assert!(bo.cli(&["contacts"]).contains("Ana"));

    // An invitation works once.
    let cy = person(root.path(), "cy");
    let again = cy.try_cli(&["accept", &code]);
    assert!(!again.status.success(), "{again:?}");
    assert!(cy.cli(&["contacts"]).trim().is_empty());

    bo.cli(&["say", "Ana", "hello"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("bo: hello")
    });
    ana.cli(&["say", "bo", "hello yourself"]);
    wait("bo reads it", 20, || {
        bo.cli(&["messages", "Ana"]).contains("Ana: hello yourself")
    });

    // In the same order on both.
    let (a, b) = (ana.cli(&["messages", "bo"]), bo.cli(&["messages", "Ana"]));
    assert_eq!(a.lines().count(), 2, "{a}");
    assert_eq!(b.lines().count(), 2, "{b}");
    assert!(a.find("hello\n") < a.find("hello yourself"), "{a}");
    assert!(b.find("hello\n") < b.find("hello yourself"), "{b}");

    // Nothing else crossed: bo holds no other space of ana's, and has none of
    // ana's files.
    assert!(!bo.p("private.txt").exists());
    std::fs::write(ana.p("later.txt"), "later\n").unwrap();
    ana.cli(&["flush"]);
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(!bo.p("later.txt").exists());
    let spaces = |d: &Dev| std::fs::read_dir(d.home.join("spaces")).unwrap().count();
    assert_eq!(spaces(&bo), 3, "bo's own two, and the one they share");

    // It survives a restart, and they find each other again.
    bo.stop();
    ana.cli(&["say", "bo", "while you were out"]);
    bo.start();
    bo.wait_mounted();
    wait("bo catches up", 20, || {
        bo.cli(&["messages", "Ana"]).contains("while you were out")
    });
    ana.stop();
    bo.cli(&["say", "Ana", "and you?"]);
    ana.start();
    ana.wait_mounted();
    wait("ana catches up", 20, || {
        ana.cli(&["messages", "bo"]).contains("and you?")
    });
}

/// A person's other devices are in the conversation too.
#[test]
fn a_conversation_reaches_all_of_a_persons_devices() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    bo.cli(&["say", "Ana", "first"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("first")
    });

    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    wait("the phone reads the conversation", 30, || {
        phone
            .try_cli(&["messages", "bo"])
            .stdout
            .windows(5)
            .any(|w| w == b"first")
    });
    phone.cli(&["say", "bo", "from my phone"]);
    wait("bo reads it", 20, || {
        bo.cli(&["messages", "Ana"]).contains("from my phone")
    });
}

/// Trust runs one way and is never sent, so being moved down looks like the
/// other device being off (`contact.md#who-a-person-knows`).
#[test]
fn someone_no_longer_trusted_gets_silence() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("they connect", 20, || {
        connected(&ana, "bo") && connected(&bo, "Ana")
    });

    ana.cli(&["contact", "bo", "hosts-only"]);
    assert!(listing(&ana, "bo").contains("through hosts only"));
    assert!(!connected(&ana, "bo"));

    // Bo is told nothing: a closed session would have shown at once.
    assert!(connected(&bo, "Ana"), "bo heard about it");
    wait("bo finds ana gone", 35, || !connected(&bo, "Ana"));

    // Nothing bo sends gets through, however it tries.
    bo.cli(&["say", "Ana", "anyone there?"]);
    settle();
    assert!(!connected(&bo, "Ana"));
    assert!(!ana.cli(&["messages", "bo"]).contains("anyone there?"));
    // Dropped at the handshake: a session that opened and was then closed
    // would have told bo that something is there.
    assert!(!ana.log().contains("unknown device"), "{}", ana.log());
    let kept = ana.cli(&["say", "bo", "not yet"]);
    assert!(kept.contains("Kept here"), "{kept}");

    ana.cli(&["contact", "bo", "trust"]);
    wait("they connect again", 30, || {
        connected(&ana, "bo") && connected(&bo, "Ana")
    });
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("anyone there?")
    });
    wait("bo reads it", 20, || {
        bo.cli(&["messages", "Ana"]).contains("not yet")
    });
}

/// A connection takes both, so either can keep the other to hosts.
#[test]
fn either_side_of_an_invitation_can_choose_hosts_only() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");

    // The one who invites.
    let at = format!("127.0.0.1:{}", ana.port);
    let args = ["invite", "--address", &at, "--name", "Ana", "--hosts-only"];
    let code = ana.cli(&args).trim().to_owned();
    bo.cli(&["accept", &code]);
    wait("ana lists bo", 20, || {
        listing(&ana, "bo").contains("hosts only")
    });
    assert!(listing(&bo, "Ana").contains("  trusted"));
    wait("their session ends", 35, || {
        !connected(&ana, "bo") && !connected(&bo, "Ana")
    });

    // The one who answers.
    let code = invitation(&ana, "Ana");
    cy.cli(&["accept", &code, "--hosts-only", "--no-introductions"]);
    wait("ana lists cy", 20, || {
        listing(&ana, "cy").contains("  trusted")
    });
    let theirs = listing(&cy, "Ana");
    assert!(theirs.contains("hosts only"), "{theirs}");
    assert!(theirs.contains("no introductions"), "{theirs}");
    wait("their session ends", 35, || {
        !connected(&ana, "cy") && !connected(&cy, "Ana")
    });

    // Each has the conversation, and nothing crosses.
    bo.cli(&["say", "Ana", "hello?"]);
    settle();
    assert!(!ana.cli(&["messages", "bo"]).contains("hello?"));
    assert!(!connected(&ana, "bo"));
}

/// Refusing someone ends everything with them, and a new invitation does not
/// bring them back.
#[test]
fn someone_refused_is_gone_until_the_refusal_is_taken_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("they connect", 20, || {
        connected(&ana, "bo") && connected(&bo, "Ana")
    });
    bo.cli(&["say", "Ana", "before"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("before")
    });

    ana.cli(&["contact", "bo", "refuse"]);
    assert!(!ana.cli(&["contacts"]).contains("bo"));
    assert!(listing(&ana, "bo").contains("refused"));
    assert!(!connected(&ana, "bo"));
    assert!(!ana.try_cli(&["say", "bo", "no"]).status.success());
    assert!(!ana.try_cli(&["messages", "bo"]).status.success());

    let code = invitation(&ana, "Ana");
    assert!(!bo.try_cli(&["accept", &code]).status.success());
    assert_eq!(ana.cli(&["contacts", "--all"]).lines().count(), 1);

    // As they were before.
    ana.cli(&["contact", "bo", "unrefuse"]);
    assert!(listing(&ana, "bo").contains("  trusted"));
    assert!(ana.cli(&["messages", "bo"]).contains("before"));
    wait("they connect again", 40, || {
        connected(&ana, "bo") && connected(&bo, "Ana")
    });
}

/// How a person regards someone holds on all of their devices.
#[test]
fn a_persons_other_devices_follow_how_they_regard_someone() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&ana, &phone);
    wait("the phone knows of bo", 30, || {
        listing(&phone, "bo").contains("trusted")
    });
    // Own devices share only each other's addresses, so the phone has none
    // for bo unless it is given one.
    phone.stop();
    std::fs::copy(ana.home.join("peers.json"), phone.home.join("peers.json")).unwrap();
    phone.start();
    phone.wait_mounted();
    wait("the phone reaches bo", 40, || connected(&phone, "bo"));

    ana.cli(&["contact", "bo", "hosts-only"]);
    wait("the phone lets go too", 20, || {
        listing(&phone, "bo").contains("hosts only") && !connected(&phone, "bo")
    });
}

/// Ana has a host. An invitation made on her laptop names the host, which
/// answers it while the laptop is off, and the laptop knows the contact when
/// it is back. The invitation is used once, and a restart does not lose one.
#[test]
fn an_invitation_made_anywhere_is_answered_by_the_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut host = person(root.path(), "host");
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    pair(&host, &laptop);
    laptop.wait_mounted();
    let shown = host.cli(&["host", "--address", &format!("127.0.0.1:{}", host.port)]);
    let key = shown
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key:"))
        .unwrap()
        .trim()
        .to_owned();
    wait("the laptop knows of the host", 20, || {
        laptop.cli(&["recovery", "sheet"]).contains(&key)
    });

    let code = laptop.cli(&["invite", "--name", "Ana"]).trim().to_owned();
    // The same entries in the account space on both.
    let account = |d: &Dev| {
        let st = d.status();
        let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
        let found = spaces.into_iter().find(|s| s["kind"] == "account");
        found.map(|s| s["entries"].clone())
    };
    let synced = |a: &Dev, b: &Dev| account(a).is_some() && account(a) == account(b);
    wait("the host has what the laptop wrote", 20, || {
        synced(&laptop, &host)
    });
    laptop.stop();
    let bo = person(root.path(), "bo");
    // The host may still be taking the entry in: until then it answers
    // nothing, and that uses nothing up.
    wait("bo gets in through the host", 30, || {
        bo.try_cli(&["accept", &code, "--name", "Ana"])
            .status
            .success()
    });
    wait("the host lists bo", 20, || !listing(&host, "bo").is_empty());

    laptop.start();
    wait("the laptop lists bo", 30, || {
        !listing(&laptop, "bo").is_empty()
    });

    // Used once, on any device.
    let cy = person(root.path(), "cy");
    let again = cy.try_cli(&["accept", &code, "--name", "Ana"]);
    assert!(!again.status.success(), "a used invitation let cy in");

    // One made before a restart of the device that answers.
    let code = laptop.cli(&["invite", "--name", "Ana"]).trim().to_owned();
    wait("the host has it", 20, || synced(&laptop, &host));
    host.stop();
    host.start();
    host.wait_mounted();
    wait("cy gets in through the host", 30, || {
        cy.try_cli(&["accept", &code, "--name", "Ana"])
            .status
            .success()
    });
    wait("the host lists cy", 20, || !listing(&host, "cy").is_empty());
}

/// An invitation can be listed and cancelled, and a cancelled one lets nobody
/// in. One that was used says so.
#[test]
fn a_cancelled_invitation_lets_nobody_in() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    let listed = ana.cli(&["invitations"]);
    assert!(listed.contains("Ana  can be used"), "{listed}");
    let id = listed.split_whitespace().next().unwrap().to_owned();
    ana.cli(&["invitations", "cancel", &id]);
    assert!(ana.cli(&["invitations"]).contains("cancelled"));
    let tried = bo.try_cli(&["accept", &code, "--name", "Ana"]);
    assert!(!tried.status.success(), "a cancelled invitation let bo in");

    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code, "--name", "Ana"]);
    wait("ana lists bo", 20, || !listing(&ana, "bo").is_empty());
    let listed = ana.cli(&["invitations"]);
    assert!(listed.contains("Ana  used"), "{listed}");
}

/// A watch on `d`'s service.
fn watching(d: &Dev) -> Client {
    let mut w = d.connect();
    w.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let r = w.ask(&serde_json::json!({"cmd": "watch"})).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    w
}

/// The `reached` event a watch hears within `secs`.
fn reached(w: &mut Client, d: &Dev, secs: u64) -> serde_json::Value {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    while std::time::Instant::now() < until {
        match w.event() {
            Ok(Some(e)) if e["event"] == "reached" => return e,
            Ok(Some(_)) | Err(_) => {}
            Ok(None) => panic!("the watch ended"),
        }
    }
    panic!("{} heard no reached event\n{}", d.name, d.log());
}

/// Two people who are already each other's contacts reach each other again
/// by a fresh invitation (D109): no second relationship, no name asked, and
/// each is told.
#[test]
fn contacts_reach_each_other_again_by_an_invitation() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("they connect", 20, || {
        connected(&ana, "bo") && connected(&bo, "Ana")
    });
    let spaces = |d: &Dev| std::fs::read_dir(d.home.join("spaces")).unwrap().count();
    let before = (spaces(&ana), spaces(&bo));

    let (mut ana_hears, mut bo_hears) = (watching(&ana), watching(&bo));
    let code = invitation(&ana, "Ana");
    let said = bo.cli(&["accept", &code, "--name", "Somebody"]);
    assert!(said.contains("Reached Ana again."), "{said}");
    let heard = reached(&mut ana_hears, &ana, 20);
    assert_eq!(heard["name"], "bo", "{heard}");
    let heard = reached(&mut bo_hears, &bo, 20);
    assert_eq!(heard["name"], "Ana", "{heard}");
    // named as the list names them, so a window can match the two
    let listed = ask(&bo, &serde_json::json!({"cmd": "contacts"}));
    let id = heard["identity"].as_str().unwrap_or_default();
    assert_eq!(id.len(), 16, "{heard}");
    assert_eq!(listed["contacts"][0]["identity"], id, "{heard} {listed}");

    // One contact each, as before, and no space made.
    assert_eq!(ana.cli(&["contacts", "--all"]).lines().count(), 1);
    assert_eq!(bo.cli(&["contacts", "--all"]).lines().count(), 1);
    assert!(!bo.cli(&["contacts"]).contains("Somebody"));
    assert_eq!((spaces(&ana), spaces(&bo)), before);
    // The use is counted as any use is.
    wait("ana counts the use", 20, || {
        ana.cli(&["invitations"])
            .lines()
            .filter(|l| l.ends_with("  used"))
            .count()
            == 2
    });
    // And they still talk.
    bo.cli(&["say", "Ana", "still here"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("still here")
    });
}

/// A `new contact` no window was watching for is kept on the device and
/// told to the next window that watches, after the reply, and only to it.
#[test]
fn a_new_contact_no_window_saw_is_told_to_the_next() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    // a watch that is no window: it hears it, and it is still kept
    let mut plain = watching(&ana);
    let said = bo.cli(&["accept", &code, "--name", "Ana"]);
    assert!(said.contains("Connected to Ana."), "{said}");
    wait("ana lists bo", 20, || !listing(&ana, "bo").is_empty());
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        assert!(std::time::Instant::now() < until, "{}", ana.log());
        match plain.event() {
            Ok(Some(e)) if e["event"] == "new contact" => break,
            Ok(None) => panic!("the watch ended"),
            _ => {}
        }
    }
    drop(plain);

    let window = |d: &Dev| {
        let mut w = d.connect();
        w.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let r = w
            .ask(&serde_json::json!({"cmd": "watch", "window": true}))
            .unwrap();
        assert_eq!(r["ok"], true, "{r}");
        w
    };
    let mut first = window(&ana);
    let e = first.event().unwrap().expect("an event");
    assert_eq!(e["event"], "new contact", "first after the reply: {e}");
    assert_eq!(e["name"], "bo", "{e}");
    // forgotten once told: the next window hears only of changes
    let mut second = window(&ana);
    for _ in 0..3 {
        match second.event() {
            Ok(Some(e)) => assert_eq!(e["event"], "changed", "{e}"),
            Ok(None) => panic!("the watch ended"),
            Err(_) => break,
        }
    }
}

/// An invitation meant for someone (D110): the inviter's device names them
/// by the name it was meant for, and tells the name they suggest beside it.
#[test]
fn an_invitation_meant_for_bob_names_thunder_bob() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    bo.cli(&["me", "Thunder"]);
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana
        .cli(&["invite", "--address", &at, "--name", "Ana", "--for", "Bob"])
        .trim()
        .to_owned();
    let listed = ana.cli(&["invitations"]);
    assert!(
        listed.contains("Ana  can be used  meant for Bob"),
        "{listed}"
    );

    let mut ana_hears = watching(&ana);
    let said = bo.cli(&["accept", &code]);
    assert!(said.contains("Connected to Ana."), "{said}");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let heard = loop {
        assert!(std::time::Instant::now() < until, "{}", ana.log());
        match ana_hears.event() {
            Ok(Some(e)) if e["event"] == "new contact" => break e,
            Ok(None) => panic!("the watch ended"),
            _ => {}
        }
    };
    assert_eq!(heard["name"], "Bob", "{heard}");
    assert_eq!(heard["meant_for"], "Bob", "{heard}");
    assert_eq!(heard["suggested"], "Thunder", "{heard}");

    // Listed as Bob, their own name beside it.
    let all = ask(&ana, &serde_json::json!({"cmd": "contacts"}));
    let list = all["contacts"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{all}");
    assert_eq!(list[0]["name"], "Bob", "{all}");
    assert_eq!(list[0]["suggested"], "Thunder", "{all}");
    assert_eq!(list[0]["own"], true, "{all}");
    // The event names them as the list does, so a window can match them.
    let id = heard["identity"].as_str().unwrap_or_default();
    assert_eq!(id.len(), 16, "{heard}");
    assert_eq!(list[0]["identity"], id, "{heard} {all}");
    assert!(ana.cli(&["contacts"]).contains("Bob"));
    // Nothing of it reached bo.
    assert!(!bo.log().contains("Bob"));
    let listed = ana.cli(&["invitations"]);
    assert!(listed.contains("Ana  used  meant for Bob"), "{listed}");
}
