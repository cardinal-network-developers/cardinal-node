//! Lost everything, and nobody stores for her (`hosts.md#with-a-contacts-help`,
//! D341): Grandma has her 24 words, and Ben has her as a contact. Ben says yes
//! on his phone, her new one reads his code, and she is Grandma again, with
//! what the two of them said; and nobody is without her words, or his yes.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::path::Path;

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

fn new_phone(root: &Path, dir: &'static str) -> Dev {
    let mut d = Dev::new(root, dir, free_port());
    d.env.push(("CARDINAL2_TEST_PULL_SECS".into(), "2".into()));
    d.env
        .push(("CARDINAL2_TEST_FILL_GAP_MS".into(), "200".into()));
    d.env
        .push(("CARDINAL2_TEST_FILL_WHOLE_MS".into(), "1500".into()));
    d.start();
    d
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

/// The code `d` shows to help `who` come back.
fn help(d: &Dev, who: &str) -> String {
    let at = format!("127.0.0.1:{}", d.port);
    let said = d.cli(&[
        "recovery",
        "help-back",
        who,
        "--address",
        &at,
        "--leave-open",
    ]);
    assert!(said.contains("only if you are sure it is"), "{said}");
    let code = said.lines().find(|l| l.starts_with("cardinal:"));
    code.unwrap_or_else(|| panic!("no code in {said}"))
        .to_owned()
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

fn groups(d: &Dev) -> Vec<Value> {
    let v = reply(d, &json!({"cmd": "groups"}));
    v["groups"].as_array().cloned().unwrap_or_default()
}

fn group_say(d: &Dev, name: &str, text: &str) {
    let g = group_named(d, name).unwrap()["group"].clone();
    ask(d, &json!({"cmd": "say", "group": g, "text": text}));
}

fn said_in(d: &Dev, name: &str, text: &str) -> bool {
    let Some(g) = group_named(d, name) else {
        return false;
    };
    let v = reply(d, &json!({"cmd": "messages", "group": g["group"]}));
    let all = v["messages"].as_array().cloned().unwrap_or_default();
    all.iter().any(|m| m["text"] == text)
}

fn group_join(d: &Dev, name: &str) {
    wait("the group is offered", 60, || offered(d, name).is_some());
    let g = offered(d, name).unwrap();
    ask(d, &json!({"cmd": "group-join", "group": g}));
    wait("and joined", 30, || group_named(d, name).is_some());
}

/// The id of the group `name` offered to `d`.
fn offered(d: &Dev, name: &str) -> Option<Value> {
    let v = reply(d, &json!({"cmd": "groups"}));
    let all = v["offers"].as_array().cloned().unwrap_or_default();
    let it = all.into_iter().find(|g| g["name"] == name)?;
    Some(it["group"].clone())
}

fn group_named(d: &Dev, name: &str) -> Option<Value> {
    groups(d).into_iter().find(|g| g["name"] == name)
}

fn identity(d: &Dev) -> Value {
    d.status()["identity"].clone()
}

#[test]
fn a_person_comes_back_with_their_words_and_a_contacts_help() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, _) = person(root.path(), "ben", "Ben");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    let (cy, cy_words) = person(root.path(), "cy", "Cy");
    // Grandma's phone made the relationship: nothing of it counts for Ben
    // once that phone is removed, until she keeps it
    meet(&grandma, "Grandma", &ben, "Ben");
    meet(&ben, "Ben", &cy, "Cy");
    let who = identity(&grandma);
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    ben.cli(&["say", "Grandma", "keep it safe"]);
    wait("each has both", 30, || {
        said_with(&grandma, "Ben").len() == 2 && said_with(&ben, "Grandma").len() == 2
    });
    // a group of hers, and one of his
    let make = |name, who| json!({"cmd": "group-create", "name": name, "people": [who]});
    ask(&grandma, &make("Garden club", "Ben"));
    ask(&ben, &make("Chess", "Grandma"));
    group_join(&ben, "Garden club");
    group_join(&grandma, "Chess");
    group_say(&ben, "Garden club", "tomatoes are up");
    wait("grandma reads it", 30, || {
        said_in(&grandma, "Garden club", "tomatoes are up")
    });
    grandma.stop();
    drop(grandma);

    let new = new_phone(root.path(), "new-phone");
    // An ordinary invitation is no help, and says what is.
    let at = format!("127.0.0.1:{}", ben.port);
    let ordinary = ben.cli(&["invite", "--address", &at]);
    let told = restore(&new, ordinary.trim(), &words, &["--all-gone"]).unwrap_err();
    assert!(told.contains("ordinary invitation"), "{told}");

    // Nor are someone else's words, though they are a contact's of Ben's.
    let code = help(&ben, "Grandma");
    let told = restore(&new, &code, &cy_words, &["--all-gone"]).unwrap_err();
    assert!(told.contains("not the words of the person"), "{told}");
    assert!(identity(&new).is_null());
    // And the code is no invitation: nobody becomes a contact by it.
    let o = cy.try_cli(&["accept", &code]);
    assert!(!o.status.success(), "{o:?}");
    // His list of invitations does not have it either.
    let listed = ask(&ben, &json!({"cmd": "invitations"}))["invitations"].clone();
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");

    // Her words: what is missing is said, and nothing is done before she
    // says that her other devices are gone.
    let said = restore(&new, &code, &words, &[]).unwrap();
    assert!(said.contains("Nothing was changed"), "{said}");
    assert!(
        said.contains("your own files or your list of people"),
        "{said}"
    );
    assert!(identity(&new).is_null(), "{}", new.status());

    let said = restore(&new, &code, &words, &["--all-gone", "--name", "Grandma"]).unwrap();
    assert!(said.contains("You are back"), "{said}");
    assert!(said.contains("Ben is reached again"), "{said}");
    assert_eq!(identity(&new), who);
    new.wait_mounted();
    let devices = ask(&new, &json!({"cmd": "devices"}))["devices"].clone();
    assert_eq!(devices.as_array().unwrap().len(), 1, "{devices}");

    // What they said is back, and they go on in the same conversation.
    wait("their conversation is back", 30, || {
        let said = said_with(&new, "Ben");
        said.contains(&"keep it safe".to_owned())
            && said.contains(&"I wrote the recipe down".to_owned())
    });
    new.cli(&["say", "Ben", "I am back"]);
    ben.cli(&["say", "Grandma", "welcome back"]);
    wait("they talk", 30, || {
        said_with(&ben, "Grandma").contains(&"I am back".to_owned())
            && said_with(&new, "Ben").contains(&"welcome back".to_owned())
    });
    let theirs = ask(&ben, &json!({"cmd": "contacts"}))["contacts"].clone();
    assert_eq!(theirs.as_array().unwrap().len(), 2, "{theirs}");

    // The groups both are in are offered her again: his, and her own, which
    // counts for nobody until she says yes, her old phone having made it.
    group_join(&new, "Chess");
    group_say(&new, "Chess", "e4");
    wait("she is heard in it", 30, || said_in(&ben, "Chess", "e4"));
    group_join(&new, "Garden club");
    wait("she reads what was said in hers", 30, || {
        said_in(&new, "Garden club", "tomatoes are up")
    });
    group_say(&new, "Garden club", "so are the beans");
    wait("and is heard there", 30, || {
        said_in(&ben, "Garden club", "so are the beans")
    });

    // The code was used.
    let third = new_phone(root.path(), "third");
    assert!(restore(&third, &code, &words, &["--all-gone"]).is_err());
    assert!(identity(&third).is_null());
}

/// Three wrong tries end the code, and closing its screen does.
#[test]
fn a_code_ends_after_three_wrong_words_and_when_it_is_closed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, ben_words) = person(root.path(), "ben", "Ben");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    meet(&ben, "Ben", &grandma, "Grandma");
    grandma.stop();
    let new = new_phone(root.path(), "new-phone");
    let code = help(&ben, "Grandma");
    for _ in 0..3 {
        let told = restore(&new, &code, &ben_words, &[]).unwrap_err();
        assert!(told.contains("not the words of the person"), "{told}");
    }
    let told = restore(&new, &code, &words, &["--all-gone"]).unwrap_err();
    assert!(told.contains("keep the code open"), "{told}");

    let at = format!("127.0.0.1:{}", ben.port);
    let shown = ask(
        &ben,
        &json!({"cmd": "help-back", "who": "Grandma", "at": at}),
    );
    let (code, id) = (shown["code"].as_str().unwrap(), &shown["id"]);
    ask(&ben, &json!({"cmd": "cancel-invitation", "id": id}));
    let told = restore(&new, code, &words, &["--all-gone"]).unwrap_err();
    assert!(told.contains("keep the code open"), "{told}");
    assert!(identity(&new).is_null());
}

/// What `d` shows for review, by name.
fn to_review(d: &Dev) -> Vec<(String, Value)> {
    let v = reply(d, &json!({"cmd": "review"}));
    let all = v["spaces"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter_map(|r| Some((r["name"].as_str()?.to_owned(), r["space"].clone())))
        .collect()
}

fn keep(d: &Dev, name: &str) {
    let all = to_review(d);
    let found = all.iter().find(|(n, _)| n == name);
    let (_, space) = found.unwrap_or_else(|| panic!("no {name} in {all:?}"));
    ask(d, &json!({"cmd": "review-keep", "space": space}));
}

fn names(d: &Dev) -> Vec<String> {
    let v = reply(d, &json!({"cmd": "contacts"}));
    let all = v["contacts"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter_map(|c| Some(c["petname"].as_str().or(c["name"].as_str())?.to_owned()))
        .collect()
}

/// Ann keeps Grandma's things, and it is Ann who helps: the code anyone
/// shows brings everything back from her, with no address or key to type
/// (D341), and nothing is started anew.
#[test]
fn a_friend_who_stores_brings_everything_back_with_the_same_code() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ann, _) = person(root.path(), "ann", "Ann");
    let (cy, _) = person(root.path(), "cy", "Cy");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    meet(&ann, "Ann", &grandma, "Grandma");
    meet(&cy, "Cy", &grandma, "Grandma");
    ask(
        &ann,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let photo: Vec<u8> = (0..300_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(grandma.p("photo.jpg"), &photo).unwrap();
    std::fs::write(grandma.p("soup.txt"), "leeks\n").unwrap();
    grandma.cli(&["flush"]);
    ann.cli(&["storing", "offer", "Grandma", "--room", "1 GB"]);
    let last = |d: &Dev| {
        let v = ask(d, &json!({"cmd": "storing"}));
        let all = v["storing"].as_array().cloned().unwrap_or_default();
        all.last().cloned().unwrap_or(Value::Null)
    };
    wait("grandma hears of the offer", 30, || {
        last(&grandma)["accepted"] == false
    });
    grandma.cli(&["storing", "accept", "Ann"]);
    wait("ann keeps her things", 40, || {
        let held = last(&grandma)["devices"][0]["held"].as_u64();
        held.unwrap_or(0) > 300_000
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    grandma.stop();
    drop(grandma);

    let new = new_phone(root.path(), "new-phone");
    let code = help(&ann, "Grandma");
    let said = restore(&new, &code, &words, &[]).unwrap();
    assert!(said.contains("Your files are coming back"), "{said}");
    new.wait_mounted();
    wait("her people are back", 40, || {
        let mut all = names(&new);
        all.sort();
        all == ["Ann", "Cy"]
    });
    wait("her files are back", 40, || {
        std::fs::read(new.p("photo.jpg")).is_ok_and(|b| b == photo)
            && std::fs::read(new.p("soup.txt")).is_ok_and(|b| b == b"leeks\n")
    });
}

/// Ann kept Grandma's things, and nobody could reach her on the day Ben
/// helped. Weeks later Ann is reached again, and Grandma's old list of people
/// and her old files turn up: shown to her, and what she keeps is added to
/// what she has now.
#[test]
fn an_old_account_turns_up_at_a_friend_who_stored_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, _) = person(root.path(), "ben", "Ben");
    let (mut ann, _) = person(root.path(), "ann", "Ann");
    let (cy, _) = person(root.path(), "cy", "Cy");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    meet(&ben, "Ben", &grandma, "Grandma");
    meet(&ann, "Ann", &grandma, "Grandma");
    meet(&cy, "Cy", &grandma, "Grandma");
    ask(
        &ann,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    cy.cli(&["say", "Grandma", "the ferry is at nine"]);
    wait("grandma has it", 30, || {
        said_with(&grandma, "Cy").len() == 1
    });
    let photo: Vec<u8> = (0..300_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::create_dir(grandma.p("recipes")).unwrap();
    std::fs::write(grandma.p("recipes/soup.txt"), "leeks\n").unwrap();
    std::fs::write(grandma.p("photo.jpg"), &photo).unwrap();
    grandma.cli(&["flush"]);
    ann.cli(&["storing", "offer", "Grandma", "--room", "1 GB"]);
    let storing = |d: &Dev| {
        let v = ask(d, &json!({"cmd": "storing"}));
        let all = v["storing"].as_array().cloned().unwrap_or_default();
        all.last().cloned().unwrap_or(Value::Null)
    };
    wait("grandma hears of the offer", 30, || {
        storing(&grandma)["accepted"] == false
    });
    grandma.cli(&["storing", "accept", "Ann"]);
    wait("ann keeps her things", 40, || {
        storing(&grandma)["devices"][0]["held"]
            .as_u64()
            .unwrap_or(0)
            > 300_000
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    ann.stop();
    grandma.stop();
    drop(grandma);

    let new = new_phone(root.path(), "new-phone");
    let code = help(&ben, "Grandma");
    let said = restore(&new, &code, &words, &["--all-gone", "--name", "Grandma"]).unwrap();
    assert!(said.contains("You are back"), "{said}");
    new.wait_mounted();
    assert_eq!(names(&new), ["Ben"]);
    std::fs::write(new.p("today.txt"), "new phone\n").unwrap();
    new.cli(&["flush"]);

    // Ann is reached again, by any invitation of hers.
    ann.start();
    ann.wait_mounted();
    let at = format!("127.0.0.1:{}", ann.port);
    let code = ann.cli(&["invite", "--address", &at]);
    new.cli(&["accept", code.trim(), "--name", "Ann"]);
    let (people, files) = ("Your old list of people and groups", "Your old files");
    wait("her old things turn up", 60, || {
        let all = to_review(&new);
        let has = |n: &str| all.iter().any(|(x, _)| x == n);
        has(people) && has(files)
    });
    // they are shown, and nothing of them is used, before she says so
    assert!(!names(&new).contains(&"Cy".to_owned()));
    assert!(!new.p("Old files").exists());
    assert_eq!(std::fs::read(new.p("today.txt")).unwrap(), b"new phone\n");

    keep(&new, people);
    wait("cy is among her people", 30, || {
        let mut all = names(&new);
        all.sort();
        all == ["Ann", "Ben", "Cy"]
    });
    keep(&new, files);
    wait("her old files are in a folder", 30, || {
        std::fs::read(new.p("Old files/recipes/soup.txt")).is_ok_and(|b| b == b"leeks\n")
            && std::fs::read(new.p("Old files/photo.jpg")).is_ok_and(|b| b == photo)
    });
    assert_eq!(std::fs::read(new.p("today.txt")).unwrap(), b"new phone\n");
    let left = to_review(&new);
    assert!(
        !left.iter().any(|(n, _)| n == people || n == files),
        "{left:?}"
    );

    keep(&new, "Your old journal");
    // Still so after a restart, and they do not come again from Ann's.
    let mut new = new;
    new.stop();
    new.start();
    new.wait_mounted();
    std::thread::sleep(std::time::Duration::from_secs(8));
    let left = to_review(&new);
    assert!(
        !left.iter().any(|(n, _)| n.starts_with("Your old")),
        "{left:?}"
    );
    assert_eq!(std::fs::read(new.p("Old files/photo.jpg")).unwrap(), photo);
    // Cy, whom only the old list named, is reached as anyone is reached
    // again: one contact still, and what the two said.
    let at = format!("127.0.0.1:{}", cy.port);
    let code = cy.cli(&["invite", "--address", &at]);
    new.cli(&["accept", code.trim(), "--name", "Cy"]);
    wait("what they said is back", 40, || {
        said_with(&new, "Cy").contains(&"the ferry is at nine".to_owned())
    });
    let mut all = names(&new);
    all.sort();
    assert_eq!(all, ["Ann", "Ben", "Cy"]);
    new.cli(&["say", "Cy", "it is me, on a new phone"]);
    wait("cy hears her", 40, || {
        said_with(&cy, "Grandma").contains(&"it is me, on a new phone".to_owned())
    });
}

/// Grandma said that her tablet was gone too, and it was behind the couch.
/// Paired again it is a device of hers as any new one, and what it held is
/// hers to go through.
#[test]
fn an_old_tablet_found_later_brings_the_old_account() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, _) = person(root.path(), "ben", "Ben");
    let (cy, _) = person(root.path(), "cy", "Cy");
    let (mut grandma, words) = person(root.path(), "grandma", "Grandma");
    let mut tablet = new_phone(root.path(), "tablet");
    pair(&grandma, &tablet);
    tablet.wait_mounted();
    meet(&ben, "Ben", &grandma, "Grandma");
    meet(&cy, "Cy", &grandma, "Grandma");
    std::fs::write(grandma.p("letter.txt"), "dear all\n").unwrap();
    grandma.cli(&["flush"]);
    wait("the tablet has everything", 40, || {
        std::fs::read(tablet.p("letter.txt")).is_ok_and(|b| b == b"dear all\n")
            && names(&tablet).len() == 2
    });
    tablet.stop();
    grandma.stop();
    drop(grandma);

    let new = new_phone(root.path(), "new-phone");
    let code = help(&ben, "Grandma");
    let said = restore(&new, &code, &words, &["--all-gone", "--name", "Grandma"]).unwrap();
    assert!(said.contains("You are back"), "{said}");
    new.wait_mounted();
    std::fs::write(new.p("letter.txt"), "a new one\n").unwrap();
    new.cli(&["flush"]);

    tablet.start();
    let typed = pair_with(&new, &tablet, false, None, &["--again"], &[]);
    assert!(typed.contains("Added"), "{typed}");
    let (people, files) = ("Your old list of people and groups", "Your old files");
    wait("what it held is there to go through", 60, || {
        let all = to_review(&new);
        let has = |n: &str| all.iter().any(|(x, _)| x == n);
        has(people) && has(files)
    });
    // the tablet took the account she has now
    wait("the tablet has the new account", 40, || {
        names(&tablet) == ["Ben"]
    });
    wait("and the new files", 40, || {
        std::fs::read(tablet.p("letter.txt")).is_ok_and(|b| b == b"a new one\n")
    });
    keep(&new, files);
    keep(&new, people);
    for d in [&new, &tablet] {
        wait("both have all of it, once", 40, || {
            let mut all = names(d);
            all.sort();
            let tops: Vec<_> = std::fs::read_dir(d.p("."))
                .map(|r| r.flatten().map(|e| e.file_name()).collect())
                .unwrap_or_default();
            let olds = tops
                .iter()
                .filter(|n| n.to_string_lossy().starts_with("Old"));
            all == ["Ben", "Cy"]
                && olds.count() == 1
                && std::fs::read(d.p("Old files/letter.txt")).is_ok_and(|b| b == b"dear all\n")
                && std::fs::read(d.p("letter.txt")).is_ok_and(|b| b == b"a new one\n")
        });
        let left = to_review(d);
        assert!(
            !left.iter().any(|(n, _)| n == people || n == files),
            "{left:?}"
        );
    }
}
