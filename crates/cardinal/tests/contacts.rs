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
    assert_eq!(spaces(&bo), 4, "bo's own three, and the one they share");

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

/// A person's new device, paired while their contact is away, gets the
/// contact's identity log from the device it paired with, and opens the
/// conversation it holds with them: nothing else brings the log
/// (`sync.md#reconciliation`, `identity.md`). What the device it paired
/// with pushes of the log keeps the exchange's rules.
#[test]
fn a_new_device_opens_a_conversation_with_someone_away() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");
    let code = invitation(&ana, "Ana");
    bo.cli(&["accept", &code]);
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));
    bo.cli(&["say", "Ana", "first"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("first")
    });
    // Bo is away: whatever the laptop gets of him comes from Ana's device.
    bo.stop();

    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    pair(&ana, &laptop);
    wait("the laptop reads the conversation", 60, || {
        laptop
            .try_cli(&["messages", "bo"])
            .stdout
            .windows(5)
            .any(|w| w == b"first")
    });
    for d in [&ana, &laptop] {
        let log = d.log();
        assert!(!log.contains("malformed exchange"), "{}: {log}", d.name);
    }
}

/// Node round 1219g (android2-7): a device just added lists a contact as
/// soon as the account space has come in its catch-up, and the space of
/// their conversation may come a moment later. What it says to them at once
/// is written, and arrives, whichever comes first. Here the device it pairs
/// with sends the account space first and waits three seconds before the
/// rest (`CARDINAL2_TEST_ACCOUNT_FIRST_MS`), as one that came before this
/// round could, its account space's id sorting first; and then last, as
/// now. The laptop says it the moment it lists Bo, while it is being paired.
#[test]
fn a_device_just_added_writes_to_a_contact_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    // A write Ana's device makes in the relationship as it adds the laptop
    // (a new presence secret) is announced to the laptop at once, and may
    // bring the space before the account after all: the case is tried until
    // the laptop lists Bo before their conversation is here.
    let gap = (0..4).any(|n| says_at_once(true, n));
    assert!(gap, "the conversation always came first");
    says_at_once(false, 0);
}

/// One try of [`a_device_just_added_writes_to_a_contact_at_once`]: whether
/// the laptop listed Bo before their conversation was here.
fn says_at_once(account_first: bool, n: usize) -> bool {
    use serde_json::json;
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    if account_first {
        ana.env
            .push(("CARDINAL2_TEST_ACCOUNT_FIRST_MS".into(), "3000".into()));
    }
    ana.start();
    ana.cli(&["init", "--yes", "--name", "ana"]);
    ana.wait_mounted();
    let bo = person(root.path(), "bo");
    bo.cli(&["accept", &invitation(&ana, "Ana")]);
    wait("ana sees bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let socket = laptop.socket();
    let text = format!("at once, account first {account_first}, try {n}");
    let said = {
        let text = text.clone();
        std::thread::spawn(move || {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
            loop {
                assert!(std::time::Instant::now() < until, "bo never listed");
                let listed = reply_at(&socket, &json!({"cmd": "contacts"}));
                let listed = listed["contacts"].as_array().cloned().unwrap_or_default();
                if listed.iter().any(|c| c["name"] == "bo") {
                    let read = reply_at(&socket, &json!({"cmd": "messages", "who": "bo"}));
                    let said = reply_at(&socket, &json!({"cmd": "say", "who": "bo", "text": text}));
                    return (read, said);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })
    };
    pair(&ana, &laptop);
    let (read, said) = said.join().unwrap();
    assert_eq!(said["ok"], true, "{said}");
    wait("bo reads it", 30, || {
        bo.cli(&["messages", "Ana"]).contains(&text)
    });
    let gap = read["error"] == "that space is not open yet";
    assert!(gap || read["ok"] == true, "{read}");
    eprintln!("account first {account_first}, try {n}: listed before the conversation came: {gap}");
    gap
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
    // the name Bo had for her: none, so hers, marked as hers
    assert!(said.contains("Reached Ana (their name) again."), "{said}");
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

/// An invitation meant for someone (D110): the name it was meant for is a
/// petname Ana gave, and becomes Thunder's petname on her device; she is
/// told both names, and clearing the petname leaves nothing of it
/// (`contact.md#accepting`, step 6).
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
    assert!(said.contains("Connected to Ana (their name)."), "{said}");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let heard = loop {
        assert!(std::time::Instant::now() < until, "{}", ana.log());
        match ana_hears.event() {
            Ok(Some(e)) if e["event"] == "new contact" => break e,
            Ok(None) => panic!("the watch ended"),
            _ => {}
        }
    };
    // Whom it was meant for is the petname, told beside the name they
    // give themselves.
    assert_eq!(heard["name"], "Bob", "{heard}");
    assert_eq!(heard["own"], true, "{heard}");
    assert_eq!(heard["meant_for"], "Bob", "{heard}");
    assert_eq!(heard["suggested"], "Thunder", "{heard}");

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
    assert!(!ana.cli(&["contacts"]).contains("(their name)"));
    // Nothing of it reached bo.
    assert!(!bo.log().contains("Bob"));

    // Not whom she meant: she drops it, and they are shown by their own
    // name, with nothing keeping "Bob" for them.
    ana.cli(&["contact", "Bob", "name", ""]);
    let all = ask(&ana, &serde_json::json!({"cmd": "contacts"}));
    let list = all["contacts"].as_array().unwrap();
    assert_eq!(list[0]["name"], "Thunder", "{all}");
    assert_eq!(list[0]["own"], false, "{all}");
    assert!(!all.to_string().contains("Bob"), "{all}");
    assert!(ana.cli(&["contacts"]).contains("Thunder (their name)"));
    let listed = ana.cli(&["invitations"]);
    assert!(listed.contains("Ana  used  meant for Bob"), "{listed}");
}

/// The suite of the space `from` shares with the contact named `name`, as
/// `contacts` gives it (D206).
fn suite_with(from: &Dev, name: &str) -> Option<u64> {
    let all = ask(from, &serde_json::json!({"cmd": "contacts"}));
    let list = all["contacts"].as_array().cloned().unwrap_or_default();
    let c = list.into_iter().find(|c| c["name"] == name)?;
    c["suite"].as_u64()
}

/// D206, D208 (`contact.md#moving-a-relationship`): Ana's laptop moves her
/// relationship with Bo to suite 2. The invitation goes to Bo as a message
/// in the old relationship, and names Ana's host, another device of hers.
/// The laptop is off and the host restarted before Bo's device sees it:
/// the host answers it with the new space's genesis, which its invitation
/// node names (field 11), and Bo's device takes the move on its own.
#[test]
fn a_relationship_moves_through_another_device_after_a_restart() {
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
    let mut bo = person(root.path(), "bo");
    let code = invitation(&laptop, "Ana");
    bo.cli(&["accept", &code, "--name", "Ana"]);
    wait("the laptop lists bo", 20, || {
        !listing(&laptop, "bo").is_empty()
    });
    wait("the host lists bo", 30, || !listing(&host, "bo").is_empty());
    assert_eq!(suite_with(&laptop, "bo"), Some(1));
    assert_eq!(suite_with(&bo, "Ana"), Some(1));
    // where a move would go: suite 2, which both sides' devices list a
    // space key for (D290)
    let move_to = |from: &Dev, name: &str| {
        let all = ask(from, &serde_json::json!({"cmd": "contacts"}));
        let list = all["contacts"].as_array().cloned().unwrap_or_default();
        let c = list.into_iter().find(|c| c["name"] == name).unwrap();
        c["move_to"].as_u64()
    };
    wait("the laptop may move it to suite 2", 30, || {
        move_to(&laptop, "bo") == Some(2)
    });
    assert_eq!(move_to(&bo, "Ana"), Some(2));

    bo.stop();
    let moved = ask(
        &laptop,
        &serde_json::json!({"cmd": "contact-move", "who": "bo", "suite": 2}),
    );
    assert_eq!(moved["sent"], true, "{moved}");
    let space = moved["space"].as_str().unwrap().to_owned();
    // the host holds the new space and the account's invitation node
    let holds = |d: &Dev| {
        let st = d.status();
        let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
        spaces.iter().any(|s| {
            s["id"]
                .as_str()
                .is_some_and(|id| space.starts_with(id) || id == space)
        })
    };
    let account = |d: &Dev| {
        let st = d.status();
        let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
        let found = spaces.into_iter().find(|s| s["kind"] == "account");
        found.map(|s| s["entries"].clone())
    };
    wait("the host has the new space and the invitation", 30, || {
        holds(&host) && account(&host).is_some() && account(&host) == account(&laptop)
    });
    laptop.stop();
    host.stop();
    host.start();
    host.wait_mounted();

    bo.start();
    wait("bo's device takes the move", 60, || {
        suite_with(&bo, "Ana") == Some(2)
    });
    wait("the host's record names the new space", 30, || {
        suite_with(&host, "bo") == Some(2)
    });
    // moved: nothing further to move to
    assert_eq!(move_to(&bo, "Ana"), None);
    assert_eq!(move_to(&host, "bo"), None);
    // they talk in the new one
    bo.cli(&["say", "Ana", "in the new one"]);
    wait("the host reads it", 30, || {
        host.cli(&["messages", "bo"]).contains("in the new one")
    });
}

/// D217 (`profiles.md#account`, invitation field 12): Ana's laptop makes an
/// invitation in suite 2, which names her host. The laptop is off and the
/// host restarted before Bo uses it: the host reads the suite from the
/// invitation node, and the relationship it makes is in suite 2.
#[test]
fn an_invitations_suite_holds_on_another_device_after_a_restart() {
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
    let made = ask(
        &laptop,
        &serde_json::json!({"cmd": "invite", "name": "Ana", "suite": 2}),
    );
    assert_eq!(made["suite"], 2, "{made}");
    let code = made["code"].as_str().unwrap().to_owned();
    let account = |d: &Dev| {
        let st = d.status();
        let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
        let found = spaces.into_iter().find(|s| s["kind"] == "account");
        found.map(|s| s["entries"].clone())
    };
    wait("the host has the invitation", 30, || {
        account(&host).is_some() && account(&host) == account(&laptop)
    });
    laptop.stop();
    host.stop();
    host.start();
    host.wait_mounted();

    let bo = person(root.path(), "bo");
    bo.cli(&["accept", &code, "--name", "Ana"]);
    wait("the host lists bo", 30, || !listing(&host, "bo").is_empty());
    assert_eq!(suite_with(&host, "bo"), Some(2));
    assert_eq!(suite_with(&bo, "Ana"), Some(2));
}

/// Someone who gives and takes cards without the waits between.
fn quick(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.env.push(("CARDINAL2_TEST_CARD_MS".into(), "300".into()));
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    d
}

/// `a` and `b` become contacts, each by the name they give themselves.
fn become_contacts(a: &Dev, b: &Dev) {
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at]);
    b.cli(&["accept", code.trim()]);
    let name = b.cli(&["me"]);
    let name = name.lines().next().unwrap().to_owned();
    wait("both have the other", 20, || row(a, &name).is_some());
}

/// What `d`'s window is given of the contact it shows as `name`.
fn row(d: &Dev, name: &str) -> Option<serde_json::Value> {
    let all = ask(d, &serde_json::json!({"cmd": "contacts"}));
    let all = all["contacts"].as_array().unwrap().iter();
    all.into_iter().find(|c| c["name"] == name).cloned()
}

/// The picture `d` sees for the contact it shows as `name`: its bytes, and
/// whether it is `d`'s own for them.
fn sees(d: &Dev, name: &str) -> Option<(Vec<u8>, bool)> {
    let c = row(d, name)?;
    let bytes = std::fs::read(c["picture"].as_str()?).ok()?;
    let own = c["own_picture"].as_bool().unwrap();
    assert!(own || c["their_picture"] == true, "{c}");
    Some((bytes, own))
}

const PLAIN: &[u8] = include_bytes!("../../space/tests/pictures/plain.jpg");
const PROGRESSIVE: &[u8] = include_bytes!("../../space/tests/pictures/progressive.jpg");
const DRAWN: &[u8] = include_bytes!("../../space/tests/pictures/plain.png");

/// A photo as a phone writes it, with where and when it was taken.
fn photo() -> Vec<u8> {
    let notes = b"Exif\0\0MM\0*\0\0\0\x08\0\0 GPS 47.3769 N 8.5417 E 2026:12:23";
    let mut p = PLAIN[..2].to_vec();
    p.extend_from_slice(&[0xff, 0xe1, 0, notes.len() as u8 + 2]);
    p.extend_from_slice(notes);
    p.extend_from_slice(&PLAIN[2..]);
    p
}

/// What of a picture is sent, as the service cleans it.
fn cleaned(p: &[u8]) -> Vec<u8> {
    cardinal_space::picture::clean(p).unwrap().bytes
}

/// A person's name and picture, chosen once, reach everyone who is their
/// contact and nobody else, on any of their devices; without where the
/// photo was taken; and what they take away goes everywhere (D371).
#[test]
fn a_person_chooses_their_picture_once_for_all_their_contacts() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = quick(root.path(), "ana");
    let bo = quick(root.path(), "bo");
    let cy = quick(root.path(), "cy");
    become_contacts(&ana, &bo);
    become_contacts(&ana, &cy);
    // Bo and Cy meet in a group of Ana's, and are no contacts
    ana.cli(&["group", "create", "Garden", "bo", "cy"]);
    for d in [&bo, &cy] {
        wait("the group is offered", 30, || {
            d.try_cli(&["group", "join", "Garden"]).status.success()
        });
    }

    let file = root.path().join("me.jpg");
    std::fs::write(&file, photo()).unwrap();
    let said = ana.cli(&["me", "Anastasia", "--picture", file.to_str().unwrap()]);
    assert!(said.contains("Your contacts will see"), "{said}");
    assert!(ana.cli(&["me"]).contains("your picture: "));
    let theirs = Some((cleaned(PLAIN), false));
    for d in [&bo, &cy] {
        wait("they see it", 30, || sees(d, "Anastasia") == theirs);
        assert!(d.cli(&["contacts"]).contains("Anastasia (their name)"));
    }
    // no file of theirs holds where it was taken
    for d in [&bo, &cy] {
        for f in std::fs::read_dir(d.home.join("pictures/cards")).unwrap() {
            let f = std::fs::read(f.unwrap().path()).unwrap();
            assert!(!f.windows(4).any(|w| w == b"GPS "));
        }
    }

    // Bo sets one of his own for himself: Ana sees it, and Cy, who knows
    // him from the group alone, sees none
    let drawn = root.path().join("bo.png");
    std::fs::write(&drawn, DRAWN).unwrap();
    bo.cli(&["me", "--picture", drawn.to_str().unwrap()]);
    let bos = Some((cleaned(DRAWN), false));
    wait("ana sees bo's", 30, || sees(&ana, "bo") == bos);
    let members = |d: &Dev| {
        let all = ask(
            d,
            &serde_json::json!({"cmd": "group-members", "group": "Garden"}),
        );
        let all = all["members"].as_array().unwrap().clone();
        let of = |who: &str| {
            let m = all
                .iter()
                .find(|m| m["name"] == who || m["suggested"] == who);
            m.unwrap_or_else(|| panic!("{who}: {all:?}"))["picture"].clone()
        };
        of("bo")
    };
    assert!(members(&ana).is_string());
    assert!(members(&cy).is_null());

    // the picture Bo chooses for her is his to see, until he clears it
    let his = root.path().join("ana.jpg");
    std::fs::write(&his, PROGRESSIVE).unwrap();
    bo.cli(&["contact", "Anastasia", "picture", his.to_str().unwrap()]);
    assert_eq!(sees(&bo, "Anastasia"), Some((PROGRESSIVE.to_vec(), true)));
    ana.cli(&["me", "--picture", drawn.to_str().unwrap()]);
    wait("cy sees the next", 30, || sees(&cy, "Anastasia") == bos);
    assert_eq!(sees(&bo, "Anastasia"), Some((PROGRESSIVE.to_vec(), true)));
    // there is one of hers to go back to, and of Cy's none
    let theirs = |d: &Dev, name: &str| row(d, name).unwrap()["their_picture"].clone();
    assert_eq!(theirs(&bo, "Anastasia"), true);
    ana.cli(&["contact", "cy", "picture", his.to_str().unwrap()]);
    assert_eq!(sees(&ana, "cy"), Some((PROGRESSIVE.to_vec(), true)));
    assert_eq!(theirs(&ana, "cy"), false);
    bo.cli(&["contact", "Anastasia", "picture", ""]);
    wait("bo sees it too", 30, || sees(&bo, "Anastasia") == bos);

    // nobody was told of anything as if it were a message
    for d in [&ana, &bo, &cy] {
        let all = ask(d, &serde_json::json!({"cmd": "conversations"}));
        for c in all["conversations"].as_array().unwrap() {
            assert_eq!(c["unread"], 0, "{c}");
        }
    }

    // someone met later has it as well
    let dee = quick(root.path(), "dee");
    become_contacts(&ana, &dee);
    wait("dee sees it", 30, || sees(&dee, "Anastasia") == bos);

    // Cy is away when it is taken away, and Dee is refused by then
    let mut cy = cy;
    cy.stop();
    ana.cli(&["contact", "dee", "refuse"]);
    ana.cli(&["me", "--picture", ""]);
    let none = |d: &Dev| row(d, "Anastasia").is_some_and(|c| c["picture"].is_null());
    wait("bo sees none", 30, || none(&bo));
    assert_eq!(theirs(&bo, "Anastasia"), false);
    cy.start();
    cy.wait_mounted();
    wait("nor does cy", 60, || none(&cy));
    settle();
    assert_eq!(sees(&dee, "Anastasia"), bos, "she is told nothing");
}

/// A picture chosen on one device is given by another, where the first was
/// stopped before it had told anyone; and both show it as their person's.
#[test]
fn a_picture_chosen_on_a_device_since_stopped_is_given_by_the_other() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    // it would tell nobody for an hour
    laptop
        .env
        .push(("CARDINAL2_TEST_CARD_MS".into(), "3600000".into()));
    laptop.start();
    laptop.cli(&["init", "--yes", "--name", "ana"]);
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone
        .env
        .push(("CARDINAL2_TEST_CARD_MS".into(), "300".into()));
    phone
        .env
        .push(("CARDINAL2_TEST_CARD_LEFT_MS".into(), "8000".into()));
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let bo = quick(root.path(), "bo");
    become_contacts(&bo, &laptop);
    // and is in touch with him: it learns where he is through the laptop,
    // and neither has a host to be found at once that has stopped
    wait("the phone reaches bo", 60, || {
        row(&phone, "bo").is_some_and(|c| c["connected"] == true)
    });
    let name =
        |d: &Dev| ask(d, &serde_json::json!({"cmd": "contacts"}))["contacts"][0]["name"].clone();
    let hers = name(&bo);
    let hers = hers.as_str().unwrap();

    let file = root.path().join("me.jpg");
    std::fs::write(&file, photo()).unwrap();
    laptop.cli(&["me", "--picture", file.to_str().unwrap()]);
    let own = |d: &Dev| {
        let r = ask(d, &serde_json::json!({"cmd": "my-picture"}));
        std::fs::read(r["picture"].as_str()?).ok()
    };
    assert_eq!(own(&laptop), Some(cleaned(PLAIN)));
    wait("the phone has it", 30, || {
        own(&phone) == Some(cleaned(PLAIN))
    });
    assert_eq!(sees(&bo, hers), None);
    laptop.stop();
    wait("bo sees it", 90, || {
        sees(&bo, hers) == Some((cleaned(PLAIN), false))
    });
}
