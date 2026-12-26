//! Introductions (`contact.md#introductions`): Carol, who knows Ana and Ben,
//! introduces them, and both say yes. And in a group Carol made, Ana asks
//! to meet Ben, and Carol's device introduces them unasked
//! (`profiles.md#group`). Each remembers how they met.

mod common;

use common::*;
use serde_json::{json, Value};

fn reply(d: &Dev, req: &Value) -> Value {
    common::reply(d, req)
}

fn ask(d: &Dev, req: Value) -> Value {
    let r = reply(d, &req);
    assert_eq!(r["ok"], true, "{req} got {r}");
    r
}

/// Someone whose device is `name`, and who calls themselves the same with a
/// capital: what an introduction says they are called (D71: a petname is
/// its person's own, and never passed on).
fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start_with(&["--no-mount"]);
    let mut called = name.to_owned();
    called[..1].make_ascii_uppercase();
    d.cli(&["init", "--yes", "--name", &called]);
    d
}

/// Carol invites `them`, who calls her Carol, and she calls them `called`.
fn meet(carol: &Dev, them: &Dev, called: &str) {
    let at = format!("127.0.0.1:{}", carol.port);
    let code = carol.cli(&["invite", "--address", &at, "--name", "Carol"]);
    them.cli(&["accept", code.trim(), "--name", "Carol"]);
    wait("carol lists them", 30, || {
        carol.cli(&["contacts"]).to_lowercase().contains(them.name)
    });
    ask(
        carol,
        json!({"cmd": "contact", "who": them.name, "name": called}),
    );
}

fn waiting(d: &Dev) -> Vec<Value> {
    ask(d, json!({"cmd": "introductions"}))["introductions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// The contact called `name`, as a device lists it.
fn contact(d: &Dev, name: &str) -> Option<Value> {
    let all = ask(d, json!({"cmd": "contacts"}))["contacts"].clone();
    all.as_array()?.iter().find(|c| c["name"] == name).cloned()
}

#[test]
fn an_introduction_makes_two_contacts_of_two_strangers() {
    let root = tempfile::tempdir().unwrap();
    let carol = person(root.path(), "carol");
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&carol, &ana, "Ana");
    meet(&carol, &ben, "Ben");

    ask(
        &carol,
        json!({"cmd": "introduce", "who": "Ana", "to": "Ben", "note": "you both garden"}),
    );
    wait("ben is asked", 30, || {
        waiting(&ben)
            .iter()
            .any(|i| i["kind"] == "meet" && i["self_given"] == "Ana" && i["from"] == "Carol")
    });
    let i = waiting(&ben)[0].clone();
    assert_eq!(i["note"], "you both garden");
    assert!(
        waiting(&ana).is_empty(),
        "ana was asked before ben said yes"
    );
    ask(&ben, json!({"cmd": "introduction-accept", "id": i["id"]}));
    // His own yes is not his to answer again.
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(waiting(&ben).is_empty(), "{:?}", waiting(&ben));

    wait("ana hears ben said yes", 30, || {
        waiting(&ana)
            .iter()
            .any(|i| i["kind"] == "introduced" && i["self_given"] == "Ben")
    });
    let i = waiting(&ana)[0].clone();
    ask(&ana, json!({"cmd": "introduction-accept", "id": i["id"]}));
    wait("ben lists ana", 30, || contact(&ben, "Ana").is_some());
    // Answered both ways, it is no reintroduction: neither lists it as one
    // of a contact, nor at all (gtk2-6, node 4).
    for _ in 0..30 {
        for d in [&ana, &ben] {
            let all = waiting(d);
            assert!(
                all.iter().all(|i| i["contact"] != true),
                "{} lists it as of a contact: {all:?}",
                d.name
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(waiting(&ana).is_empty(), "{:?}", waiting(&ana));
    assert!(waiting(&ben).is_empty(), "{:?}", waiting(&ben));
    let b = contact(&ana, "Ben").expect("ana lists ben");
    assert_eq!(b["met"]["how"], "introduced", "{b}");
    assert_eq!(b["met"]["by"], "Carol", "{b}");
    let a = contact(&ben, "Ana").unwrap();
    assert_eq!(a["met"]["how"], "introduced", "{a}");
    assert_eq!(a["met"]["by"], "Carol", "{a}");
    // Those met by invitation say so.
    assert_eq!(
        contact(&ana, "Carol").unwrap()["met"]["how"],
        "their invitation"
    );
    assert_eq!(
        contact(&carol, "Ana").unwrap()["met"]["how"],
        "your invitation"
    );

    ask(
        &ana,
        json!({"cmd": "say", "who": "Ben", "text": "hello from ana"}),
    );
    wait("ben reads it", 30, || {
        ben.cli(&["messages", "ana"]).contains("hello from ana")
    });
}

#[test]
fn a_group_introduces_its_members() {
    let root = tempfile::tempdir().unwrap();
    let carol = person(root.path(), "carol");
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&carol, &ana, "Ana");
    meet(&carol, &ben, "Ben");
    let made = ask(
        &carol,
        json!({"cmd": "group-create", "name": "Garden", "people": ["Ana", "Ben"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&ana, &ben] {
        wait("offered", 30, || {
            let v = ask(d, json!({"cmd": "groups"}));
            !v["offers"].as_array().unwrap().is_empty()
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }

    // Ana asks; Carol's device introduces her to Ben without Carol.
    wait("ana sees ben in it", 30, || {
        let m = reply(&ana, &json!({"cmd": "group-members", "group": g}));
        m["members"].as_array().is_some_and(|m| m.len() == 3)
    });
    ask(
        &ana,
        json!({"cmd": "group-connect", "group": g, "who": "Ben"}),
    );
    // Asking again while it is under way is the same ask.
    let again = ask(
        &ana,
        json!({"cmd": "group-connect", "group": g, "who": "Ben"}),
    );
    assert_eq!(again["asked"], true, "{again}");
    wait("ben is asked, through the group", 30, || {
        waiting(&ben)
            .iter()
            .any(|i| i["name"] == "Ana" && i["group"] == "Garden")
    });
    let i = waiting(&ben)[0].clone();
    ask(&ben, json!({"cmd": "introduction-accept", "id": i["id"]}));
    // Ana asked, so her device connects of itself.
    wait("they are contacts", 30, || {
        contact(&ana, "Ben").is_some() && contact(&ben, "Ana").is_some()
    });
    let b = contact(&ana, "Ben").unwrap();
    assert_eq!(b["met"]["group"], "Garden", "{b}");
    assert_eq!(b["met"]["by"], "Carol", "{b}");
}

#[test]
fn a_group_that_does_not_introduce_says_no() {
    let root = tempfile::tempdir().unwrap();
    let carol = person(root.path(), "carol");
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&carol, &ana, "Ana");
    meet(&carol, &ben, "Ben");
    let made = ask(
        &carol,
        json!({"cmd": "group-create", "name": "Clinic", "people": ["Ana", "Ben"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    // Ben is there under another name, and not to be introduced.
    ask(
        &carol,
        json!({"cmd": "group-member", "group": g, "who": "Ben", "shown": "A patient", "introduce": false}),
    );
    for d in [&ana, &ben] {
        wait("offered", 30, || {
            let v = ask(d, json!({"cmd": "groups"}));
            !v["offers"].as_array().unwrap().is_empty()
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    wait("ana sees the name carol chose", 30, || {
        let m = reply(&ana, &json!({"cmd": "group-members", "group": g}));
        m["members"]
            .as_array()
            .is_some_and(|m| m.iter().any(|x| x["name"] == "A patient"))
    });
    let no = reply(
        &ana,
        &json!({"cmd": "group-connect", "group": g, "who": "A patient"}),
    );
    assert_eq!(no["ok"], false, "{no}");
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(waiting(&ben).is_empty());
}

/// D143: an introduction carries each name with who claims it, and never
/// the introducer's petname. Carol calls Ana "Sis" and saves a public name
/// for her; Ben is shown Ana's own name as hers and Carol's as Carol's.
#[test]
fn an_introduction_carries_each_name_with_who_gives_it() {
    let root = tempfile::tempdir().unwrap();
    let carol = person(root.path(), "carol");
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&carol, &ana, "Sis");
    meet(&carol, &ben, "Ben");

    // no public name yet: only Ana's own name goes
    carol.cli(&["introduce", "Sis", "Ben"]);
    wait("ben is asked", 30, || !waiting(&ben).is_empty());
    let i = waiting(&ben)[0].clone();
    assert_eq!(
        (&i["name"], &i["self_given"]),
        (&json!(""), &json!("Ana")),
        "{i}"
    );
    let line = ben.cli(&["introductions"]);
    assert!(
        line.contains("Carol would like you to meet \"Ana\" (their name, as Carol heard it)"),
        "{line}"
    );

    // a public name, saved: listed, and given as Carol's
    let said = carol.cli(&["contact", "Sis", "public-name", "Ana from the choir"]);
    assert!(said.contains("call them \"Ana from the choir\""), "{said}");
    let c = contact(&carol, "Sis").unwrap();
    assert_eq!(c["public_name"], "Ana from the choir", "{c}");
    assert!(carol
        .cli(&["contacts"])
        .contains("introduced as \"Ana from the choir\""));
    // introduced again, by a name Carol gives as she does it
    carol.cli(&[
        "introduce",
        "Sis",
        "Ben",
        "--name",
        "Robert from accounting",
    ]);
    wait("ben is asked again", 30, || waiting(&ben).len() == 2);
    let all = waiting(&ben);
    let claimed = all
        .iter()
        .find(|i| i["name"] == "Robert from accounting")
        .unwrap_or_else(|| panic!("{all:?}"));
    assert_eq!(claimed["self_given"], "Ana", "{claimed}");
    let line = ben.cli(&["introductions"]);
    assert!(
        line.contains("\"Ana\" (their name; Carol calls them \"Robert from accounting\")"),
        "{line}"
    );
    let everything = format!("{all:?} {line}");
    assert!(
        !everything.contains("Sis"),
        "the petname crossed: {everything}"
    );

    // cleared
    let said = carol.cli(&["contact", "Sis", "public-name", ""]);
    assert!(said.contains("give no name of yours"), "{said}");
    assert!(contact(&carol, "Sis")
        .unwrap()
        .get("public_name")
        .is_none_or(|v| v.is_null()));
}
