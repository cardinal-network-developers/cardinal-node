//! The contact who helps someone come back is far away (D343,
//! `hosts.md#a-helper-who-is-far-away`): Grandma's new phone is behind one
//! router and Ben's phone behind another, neither can be punched through,
//! and the address in his code leads nowhere. A host of Ben's, or a
//! friend's that hosts him, passes her on to him.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::path::Path;

use common::nat::{behind, Kind, Nat};
use common::*;
use serde_json::{json, Value};

/// The 24 words `cardinal2 init` printed, in order ("  1. word   9. ...").
fn words_from(init: &str) -> String {
    let mut words = vec![String::new(); 24];
    let tokens: Vec<&str> = init.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let n = pair[0].strip_suffix('.').and_then(|n| n.parse().ok());
        if let Some(n @ 1..=24) = n {
            let n: usize = n;
            words[n - 1] = pair[1].to_owned();
        }
    }
    assert!(words.iter().all(|w| !w.is_empty()), "{init}");
    words.join(" ")
}

/// A person with one device, and their words.
fn person(root: &Path, dir: &'static str, name: &str) -> (Dev, String) {
    let mut d = Dev::new(root, dir, free_port());
    d.env.push(("CARDINAL2_TEST_PULL_SECS".into(), "2".into()));
    d.env
        .push(("CARDINAL2_TEST_FILL_GAP_MS".into(), "200".into()));
    d.env
        .push(("CARDINAL2_TEST_FILL_WHOLE_MS".into(), "1500".into()));
    d.start();
    let said = d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    (d, words_from(&said))
}

/// `a` invites `b`, by the name each has for the other.
fn meet(a: &Dev, name_a: &str, b: &Dev, name_b: &str) {
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--for", name_b]);
    b.cli(&["accept", code.trim(), "--name", name_a]);
    wait("each lists the other", 30, || {
        a.cli(&["contacts"]).contains(name_b) && b.cli(&["contacts"]).contains(name_a)
    });
}

fn restore(d: &Dev, code: &str, words: &str, more: &[&str]) -> Result<String, String> {
    let mut args = vec!["recovery", "restore", "--code", code];
    args.extend(more);
    let o = d.cli_input(&args, words);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    );
    match o.status.success() {
        true => Ok(out),
        false => Err(err),
    }
}

fn said_with(d: &Dev, who: &str) -> Vec<String> {
    let v = reply(d, &json!({"cmd": "messages", "who": who}));
    let all = v["messages"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter_map(|m| Some(m["text"].as_str()?.to_owned()))
        .collect()
}

/// The code `ben` shows to help Grandma, with an address nobody answers at,
/// and what else he is told.
fn help_from_afar(ben: &Dev) -> (String, String) {
    let nobody = format!("127.0.0.1:{}", free_port());
    let args = ["recovery", "help-back", "Grandma", "--address", &nobody];
    let said = ben.cli(&[&args[..], &["--leave-open"]].concat());
    let code = said.lines().find(|l| l.starts_with("cardinal:"));
    (code.unwrap_or_else(|| panic!("{said}")).to_owned(), said)
}

/// A new phone behind `nat`, with nobody's identity yet.
fn new_phone_behind(root: &Path, dir: &'static str, nat: &Nat) -> Dev {
    let mut d = Dev::new(root, dir, free_port());
    d.env.push(("CARDINAL2_TEST_PULL_SECS".into(), "2".into()));
    d.env
        .push(("CARDINAL2_TEST_UDP_GATEWAY".into(), nat.gateway.to_string()));
    d.start();
    d
}

/// Grandma comes back on `new` with Ben's `code`, reads what they said and
/// goes on talking. The code's token lasts while that session does and is
/// revoked at the host then; and they find each other again without it, as
/// contacts do.
fn comes_back(new: &mut Dev, ben: &Dev, code: &str, words: &str, who: &Value) {
    let args = ["--all-gone", "--name", "Grandma"];
    let said = restore(new, code, words, &args);
    let said = said.unwrap_or_else(|e| panic!("{e}\nben: {}", ben.log()));
    assert!(said.contains("You are back"), "{said}");
    assert!(said.contains("Ben is reached again"), "{said}");
    assert_eq!(&new.status()["identity"], who);
    new.wait_mounted();
    wait("their conversation is back", 60, || {
        said_with(new, "Ben").contains(&"I wrote the recipe down".to_owned())
    });
    new.cli(&["say", "Ben", "I am back"]);
    ben.cli(&["say", "Grandma", "welcome back"]);
    wait("they talk", 60, || {
        said_with(ben, "Grandma").contains(&"I am back".to_owned())
            && said_with(new, "Ben").contains(&"welcome back".to_owned())
    });
    let ended = "the token of a code that ended is revoked at its host";
    new.stop();
    wait("its token ends at the host", 60, || {
        ben.log().contains(ended)
    });
    new.start();
    new.wait_mounted();
    new.cli(&["say", "Ben", "still here"]);
    ben.cli(&["say", "Grandma", "so am I"]);
    wait("they talk without the code", 90, || {
        said_with(ben, "Grandma").contains(&"still here".to_owned())
            && said_with(new, "Ben").contains(&"so am I".to_owned())
    });
}

/// Ben has a host of his own at home; he is away with his phone.
#[test]
fn a_far_away_contact_helps_through_their_own_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (home, _) = person(root.path(), "home", "Ben");
    let at = format!("127.0.0.1:{}", home.port);
    home.cli(&["host", "--address", &at]);
    ask(
        &home,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let mut ben = Dev::new(root.path(), "ben", free_port());
    ben.env
        .push(("CARDINAL2_TEST_PULL_SECS".into(), "2".into()));
    ben.start();
    pair(&home, &ben);
    ben.wait_mounted();
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    meet(&home, "Ben", &grandma, "Grandma");
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    wait("ben's phone has it", 60, || {
        said_with(&ben, "Grandma").len() == 1
    });
    let who = grandma.status()["identity"].clone();
    grandma.stop();

    let (his, hers) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    behind(&mut ben, &his);
    let mut shown = (String::new(), String::new());
    wait("his phone is in touch with his host", 60, || {
        shown = help_from_afar(&ben);
        shown.1.contains("It works from anywhere")
    });
    let mut new = new_phone_behind(root.path(), "new-phone", &hers);
    comes_back(&mut new, &ben, &shown.0, &words, &who);

    let third = new_phone_behind(root.path(), "third", &hers);
    let told = restore(&third, &shown.0, &words, &["--all-gone"]).unwrap_err();
    assert!(told.contains("keep the code open"), "{told}");
}

/// Ben has a phone and nothing else, and Daniel hosts him. Daniel does not
/// know Grandma.
#[test]
fn a_far_away_contact_helps_through_a_friend_who_hosts_them() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (daniel, _) = person(root.path(), "daniel", "Daniel");
    let at = format!("127.0.0.1:{}", daniel.port);
    daniel.cli(&["host", "--address", &at]);
    ask(
        &daniel,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let (mut ben, _) = person(root.path(), "ben", "Ben");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    meet(&daniel, "Daniel", &ben, "Ben");
    meet(&ben, "Ben", &grandma, "Grandma");
    daniel.cli(&["hosting", "offer", "Ben"]);
    wait("ben hears of the offer", 30, || {
        let v = ask(&ben, &json!({"cmd": "hosting"}));
        v["hosting"].as_array().is_some_and(|h| !h.is_empty())
    });
    ben.cli(&["hosting", "accept", "Daniel"]);
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    wait("ben has it", 30, || said_with(&ben, "Grandma").len() == 1);
    let who = grandma.status()["identity"].clone();
    grandma.stop();

    let (his, hers) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    behind(&mut ben, &his);
    let mut shown = (String::new(), String::new());
    wait("his phone is in touch with daniel's host", 60, || {
        shown = help_from_afar(&ben);
        shown.1.contains("Daniel passes them on")
    });
    let mut new = new_phone_behind(root.path(), "new-phone", &hers);
    comes_back(&mut new, &ben, &shown.0, &words, &who);
    // Daniel passed someone on, and still knows nobody of that name.
    assert!(!daniel.cli(&["contacts"]).contains("Grandma"));
}

/// Daniel at home, plugged in and reachable, and Ana with a phone he hosts,
/// which is then taken behind `hers`.
fn hosted_and_away(root: &Path, hers: &Nat) -> (Dev, Dev) {
    let (daniel, _) = person(root, "daniel", "Daniel");
    let at = format!("127.0.0.1:{}", daniel.port);
    daniel.cli(&["host", "--address", &at]);
    ask(
        &daniel,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let (mut ana, _) = person(root, "ana", "Ana");
    meet(&daniel, "Daniel", &ana, "Ana");
    daniel.cli(&["hosting", "offer", "Ana"]);
    wait("ana hears of the offer", 30, || {
        let v = ask(&ana, &json!({"cmd": "hosting"}));
        v["hosting"].as_array().is_some_and(|h| !h.is_empty())
    });
    ana.cli(&["hosting", "accept", "Daniel"]);
    behind(&mut ana, hers);
    (daniel, ana)
}

/// What `cardinal2 invite` with `more` says: the code, and the rest. The
/// address in the code is one nobody answers at.
fn invitation(d: &Dev, more: &[&str]) -> (String, String) {
    let nobody = format!("127.0.0.1:{}", free_port());
    let o = d.cli_input(&[&["invite", "--address", &nobody], more].concat(), "");
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    assert!(o.status.success(), "{}", text(&o.stderr));
    (text(&o.stdout), text(&o.stderr))
}

/// An invitation of Ana's, whose phone Daniel hosts, that names his host.
fn from_afar(ana: &Dev) -> String {
    let mut code = String::new();
    wait("daniel's host can pass someone on to ana", 60, || {
        let (made, said) = invitation(ana, &["--from-afar", "--for", "Bo"]);
        code = made;
        said.contains("Daniel passes them on")
    });
    code
}

fn they_talk(a: &Dev, name_a: &str, b: &Dev, name_b: &str, what: &str) {
    a.cli(&["say", name_b, &format!("{what}, from {name_a}")]);
    b.cli(&["say", name_a, &format!("{what}, from {name_b}")]);
    wait("they talk", 90, || {
        said_with(b, name_a).contains(&format!("{what}, from {name_a}"))
            && said_with(a, name_b).contains(&format!("{what}, from {name_b}"))
    });
}

/// Ana invites Bo by text (D348). Both have a phone behind a router that
/// lets nobody in, and Daniel, who hosts Ana and does not know Bo, passes Bo
/// on. Ana's phone is off at first, and Bo's waits for it.
#[test]
fn an_invitation_works_from_far_away_through_a_friend_who_hosts() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (hers, his) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    let (daniel, mut ana) = hosted_and_away(root.path(), &hers);
    let (mut bo, _) = person(root.path(), "bo", "Bo");
    behind(&mut bo, &his);

    // asked by hand, each time: not without the word for it
    let mut said = String::new();
    wait("ana is told who could pass someone on", 60, || {
        said = invitation(&ana, &[]).1;
        said.contains("--from-afar")
    });
    assert!(said.contains("Daniel, whose device hosts you"), "{said}");
    assert!(!said.contains("Daniel passes them on"), "{said}");

    let code = from_afar(&ana);
    ana.stop();
    let asked = json!({"cmd": "accept", "code": code, "name": "Ana"});
    let v = reply(&bo, &asked);
    assert_eq!(v["ok"], false, "{v}");
    let why = v["error"].as_str().unwrap_or_default();
    assert!(why.contains("None of their devices is on"), "{v}");
    let went = std::thread::scope(|s| {
        let bo = &bo;
        let code = &code;
        let waiting = s.spawn(move || bo.cli_input(&["accept", code, "--name", "Ana"], ""));
        std::thread::sleep(std::time::Duration::from_secs(8));
        ana.start();
        waiting.join().unwrap()
    });
    let said = String::from_utf8_lossy(&went.stderr).into_owned();
    assert!(went.status.success(), "{said}\nana: {}", ana.log());
    assert!(said.contains("Waiting for one"), "{said}");
    wait("each lists the other", 30, || {
        ana.cli(&["contacts"]).contains("Bo") && bo.cli(&["contacts"]).contains("Ana")
    });
    they_talk(&ana, "Ana", &bo, "Bo", "hello");
    // Daniel passed someone on, and still knows nobody of that name
    assert!(!daniel.cli(&["contacts"]).contains("Bo"));
    // Ana says in their conversation which host reaches her: until Bo has
    // that, he has nothing but the invitation to find her by
    let names = "as a host of this person's";
    wait("ana names daniel's host to bo", 30, || {
        ana.log().matches(names).count() >= 2
    });
    they_talk(&ana, "Ana", &bo, "Bo", "a moment later");

    // the token lasts while that session does
    let ended = "is revoked at its host";
    assert!(!ana.log().contains(ended), "{}", ana.log());
    bo.stop();
    wait("its token ends at the host", 60, || {
        ana.log().contains(ended)
    });
    bo.start();
    bo.wait_mounted();
    they_talk(&ana, "Ana", &bo, "Bo", "without it");
}

/// Bo knows Daniel too, and is in touch with him already. An invitation
/// that Ana cancels leads nowhere, and its token ends.
#[test]
fn a_friend_of_both_passes_an_invitation_on() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (hers, his) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    let (daniel, ana) = hosted_and_away(root.path(), &hers);
    let (mut bo, _) = person(root.path(), "bo", "Bo");
    meet(&daniel, "Daniel", &bo, "Bo");
    behind(&mut bo, &his);
    they_talk(&daniel, "Daniel", &bo, "Bo", "good morning");

    let code = from_afar(&ana);
    let v = ask(&ana, &json!({"cmd": "invitations"}));
    let all = v["invitations"].as_array().cloned().unwrap_or_default();
    for i in &all {
        let id = i["id"].as_str().unwrap();
        ana.cli(&["invitations", "cancel", id]);
    }
    wait("their tokens end at the host", 60, || {
        ana.log().contains("is revoked at its host")
    });
    let v = reply(&bo, &json!({"cmd": "accept", "code": code}));
    assert_eq!(v["ok"], false, "{v}");

    let code = from_afar(&ana);
    bo.cli(&["accept", &code, "--name", "Ana"]);
    they_talk(&ana, "Ana", &bo, "Bo", "hello");
    they_talk(&daniel, "Daniel", &bo, "Bo", "good evening");
}
