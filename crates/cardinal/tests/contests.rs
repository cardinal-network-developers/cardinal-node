//! A real service brought to a contest, a freeze, and a member locked out
//! of an epoch, by the debug builds' test switches (DEVIATIONS.md):
//! `CARDINAL2_TEST_CONTEST`, with which `recovery check` and the person's
//! words write two replacements of their root, apart
//! (`identity.md#contested-identities`), and `CARDINAL2_TEST_LEAVE_OUT`,
//! with which `refresh` leaves a member's wrap out of the epoch it starts
//! (`spaces.md#a-member-who-cannot-open-an-epoch`). What the others' lists
//! then say of them is D276's: which untrusted, on a contact, a
//! conversation and a member, and how many notices `locked-out` would list.

mod common;

use common::*;
use serde_json::{json, Value};

fn ask(d: &Dev, req: Value) -> Value {
    let r = common::reply(d, &req);
    assert_eq!(r["ok"], true, "{req} got {r}");
    r
}

/// The 24 words `cardinal2 init` printed, in order ("  1. word   9. ...").
fn words_from(init: &str) -> String {
    let mut words = vec![String::new(); 24];
    for line in init.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.chunks(2) {
            if let [n, word] = pair {
                if let Some(n) = n.strip_suffix('.').and_then(|n| n.parse::<usize>().ok()) {
                    if (1..=24).contains(&n) {
                        words[n - 1] = (*word).to_owned();
                    }
                }
            }
        }
    }
    assert!(words.iter().all(|w| !w.is_empty()), "{init}");
    words.join(" ")
}

/// Someone whose device is `name`, calling themselves the same with a
/// capital, whose service runs with `env`; and their words.
fn person(root: &std::path::Path, name: &'static str, env: &[(&str, &str)]) -> (Dev, String) {
    let mut d = Dev::new(root, name, free_port());
    d.env
        .extend(env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
    d.start_with(&["--no-mount"]);
    let words = words_from(&d.cli(&["init", "--yes", "--name", &called(&d)]));
    (d, words)
}

/// `a` invites `b`; each calls the other by their device's name with a
/// capital.
fn meet(a: &Dev, b: &Dev) {
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", &called(a)]);
    b.cli(&["accept", code.trim(), "--name", &called(a)]);
    wait("a lists b", 30, || {
        a.cli(&["contacts"]).to_lowercase().contains(b.name)
    });
    ask(
        a,
        json!({"cmd": "contact", "who": b.name, "name": called(b)}),
    );
}

fn called(d: &Dev) -> String {
    let mut c = d.name.to_owned();
    c[..1].make_ascii_uppercase();
    c
}

/// Ana makes a group with `them`, who joins it; its id.
fn a_group(ana: &Dev, them: &Dev, called: &str) -> String {
    let made = ask(
        ana,
        json!({"cmd": "group-create", "name": "Family", "people": [called]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        let offers = ask(them, json!({"cmd": "groups"}))["offers"].clone();
        offers.as_array().is_some_and(|o| !o.is_empty())
    });
    ask(them, json!({"cmd": "group-join", "group": g}));
    wait("ana sees them joined", 30, || {
        let m = ask(ana, json!({"cmd": "group-members", "group": g}));
        m["members"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == called && m["left"] != true && m["reach"].is_string())
    });
    g
}

/// What `d` says of the one it calls `called`, as contact, conversation
/// and member of group `g`: (`untrusted`, `contested`, `frozen`) each.
fn said_of(d: &Dev, called: &str, g: &str) -> [(Value, Value, Value); 3] {
    let which = |v: &Value| {
        (
            v["untrusted"].clone(),
            v["contested"].clone(),
            v["frozen"].clone(),
        )
    };
    let find = |list: &Value, key: &str| -> Value {
        let list = list.as_array().cloned().unwrap_or_default();
        list.into_iter()
            .find(|x| x[key] == called)
            .unwrap_or_else(|| panic!("{called} not listed"))
    };
    let contacts = ask(d, json!({"cmd": "contacts"}))["contacts"].clone();
    let talks = ask(d, json!({"cmd": "conversations"}))["conversations"].clone();
    let members = ask(d, json!({"cmd": "group-members", "group": g}))["members"].clone();
    [
        which(&find(&contacts, "name")),
        which(&find(&talks, "name")),
        which(&find(&members, "name")),
    ]
}

/// Ana, with no guardians, and a service set to freeze, checks her words:
/// she is frozen, on her own device and, once her log reaches him, on
/// Bo's, whose contact, conversation and member list each say which.
#[test]
fn a_test_switch_freezes_a_real_service() {
    let root = tempfile::tempdir().unwrap();
    let (ana, words) = person(root.path(), "ana", &[("CARDINAL2_TEST_CONTEST", "frozen")]);
    let (bo, _) = person(root.path(), "bo", &[]);
    meet(&bo, &ana);
    let g = a_group(&bo, &ana, "Ana");
    for x in said_of(&bo, "Ana", &g) {
        assert_eq!(x, (Value::Null, Value::Null, Value::Null));
    }

    let o = ana.cli_input(&["recovery", "check"], &format!("{words}\n"));
    assert!(o.status.success(), "{o:?}");
    let told = ana.status()["writes_wait"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(
        told.starts_with("Your contacts can no longer trust what comes from you"),
        "{told}"
    );
    // the words check out no more: the root they make is one of two
    let again = ana.cli_input(&["recovery", "check"], &format!("{words}\n").repeat(3));
    assert!(!again.status.success());

    wait("bo learns of it", 30, || {
        said_of(&bo, "Ana", &g)[0].2 == true
    });
    let said = "Ana can no longer be trusted: what comes from their devices may not be from \
                them. The way on is for Ana to start again, recognized in person";
    for (i, x) in said_of(&bo, "Ana", &g).into_iter().enumerate() {
        assert_eq!(x, (json!(said), Value::Null, json!(true)), "{i}");
    }
}

/// Ana, with no guardians, and a service set to contest, checks her words:
/// two stand-in guardians are named first, so she is contested, and Bo's
/// lists say which.
#[test]
fn a_test_switch_contests_a_real_service() {
    let root = tempfile::tempdir().unwrap();
    let (ana, words) = person(
        root.path(),
        "ana",
        &[("CARDINAL2_TEST_CONTEST", "contested")],
    );
    let (bo, _) = person(root.path(), "bo", &[]);
    meet(&bo, &ana);
    let g = a_group(&bo, &ana, "Ana");

    let o = ana.cli_input(&["recovery", "check"], &format!("{words}\n"));
    assert!(o.status.success(), "{o:?}");
    let told = ana.status()["writes_wait"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(told.starts_with("You are contested: "), "{told}");

    wait("bo learns of it", 30, || {
        said_of(&bo, "Ana", &g)[0].1 == true
    });
    let said = "Ana is contested: two people hold their recovery words and each replaced \
                them; their guardians are to decide which is Ana";
    for (i, x) in said_of(&bo, "Ana", &g).into_iter().enumerate() {
        assert_eq!(x, (json!(said), json!(true), Value::Null), "{i}");
    }
}

/// A switch set to neither says so, and changes nothing.
#[test]
fn a_contest_switch_set_wrongly_says_so_and_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (ana, words) = person(root.path(), "ana", &[("CARDINAL2_TEST_CONTEST", "thawed")]);
    let o = ana.cli_input(&["recovery", "check"], &format!("{words}\n").repeat(3));
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("contested or frozen"),
        "{o:?}"
    );
    assert!(ana.status()["writes_wait"].is_null());
}

/// Ana's service leaves Bo out of the epoch her `refresh` starts. Bo's
/// device finds itself locked out and says so; Ana's `status` counts the
/// notice, which `locked-out` lists. A notice comes only in a space's
/// entries, whose arrival is a change to `watch`.
#[test]
fn a_test_switch_locks_a_member_out_and_status_counts_the_notice() {
    let root = tempfile::tempdir().unwrap();
    // Bo first, so that Ana's service starts knowing whom to leave out:
    // no restart, whose new sessions could race the refresh
    let (mut bo, _) = person(root.path(), "bo", &[]);
    let his = bo.status()["identity"].as_str().unwrap().to_owned();
    let (ana, _) = person(root.path(), "ana", &[("CARDINAL2_TEST_LEAVE_OUT", &his)]);
    meet(&ana, &bo);
    let g = a_group(&ana, &bo, "Bo");
    assert_eq!(ana.status()["locked_out_notices"], 0);
    ask(&ana, json!({"cmd": "refresh", "space": g}));
    ask(
        &ana,
        json!({"cmd": "say", "group": g, "text": "only me now"}),
    );
    // A device finds itself locked out once a reconciliation of the space
    // ends with it holding what its peer holds, not on a push: Bo's
    // service starts again, and its first sync with Ana's settles it.
    bo.stop();
    bo.start_with(&["--no-mount"]);

    wait("bo finds himself locked out", 60, || {
        let s = bo.status();
        s["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["locked_out"].is_string())
    });
    wait("ana counts his notice", 60, || {
        ana.status()["locked_out_notices"] == 1
    });
    let listed = ask(&ana, json!({"cmd": "locked-out"}));
    let notices = listed["notices"].as_array().unwrap();
    assert_eq!(notices.len(), 1, "{listed}");
    assert_eq!(notices[0]["name"], "Bo", "{listed}");
}
