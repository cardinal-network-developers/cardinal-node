//! A light holder end to end (`state.md#light-holders`): two devices of one
//! person, paired over loopback; the second is made light in the files
//! space, keeps less, goes on taking what the first writes, survives a
//! restart, and is made full again; then the first, made light, starts
//! from the second's checkpoint.

mod common;

use common::*;
use serde_json::json;

/// The files space as `status` gives it: its id, and how many entries.
fn files(d: &Dev) -> Option<(String, u64)> {
    let st = d.status();
    let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
    let s = spaces.into_iter().find(|s| s["kind"] == "files")?;
    Some((s["id"].as_str()?.to_owned(), s["entries"].as_u64()?))
}

fn mkdir(d: &Dev, path: &str) {
    ask(d, &json!({"cmd": "mkdir", "path": path}));
}

fn names(d: &Dev) -> Vec<String> {
    let top = ask(d, &json!({"cmd": "files"}));
    let all = top["files"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter_map(|f| f["name"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn a_device_made_light_keeps_less_and_can_be_made_full_again() {
    // pairing waits for the new device's mount
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alpha", free_port());
    let mut b = Dev::new(root.path(), "beta", free_port());
    a.start();
    b.start();
    a.cli(&["init", "--yes", "--name", "alpha"]);
    pair(&a, &b);
    for i in 0..60 {
        mkdir(&a, &format!("folder {i}"));
    }
    wait("beta has every folder", 60, || {
        files(&a).is_some() && files(&a) == files(&b)
    });
    let (space, _) = files(&b).unwrap();
    let before = ask(&b, &json!({"cmd": "light", "space": space}));
    assert_eq!(before["light"], false, "{before}");
    assert_eq!(before["started"], false, "{before}");
    assert_eq!(before["no_full_holder"], false, "{before}");

    // beta is made light: it writes a checkpoint and starts there
    let on = ask(&b, &json!({"cmd": "light", "space": space, "on": true}));
    assert_eq!(on["light"], true, "{on}");
    assert_eq!(on["started"], true, "{on}");
    assert!(on["checkpoint"].is_string(), "{on}");
    assert!(on["skeletons"].as_u64().unwrap() > 40, "{on}");
    assert!(
        on["bytes"].as_u64().unwrap() < before["bytes"].as_u64().unwrap(),
        "{before} {on}"
    );
    // alpha holds it whole
    let held = on["full_holders"].as_array().unwrap();
    assert_eq!(held.len(), 1, "{on}");
    assert!(names(&b).contains(&"folder 0".to_owned()));
    let out = b.cli(&["light", &space[..12]]);
    assert!(out.contains("light holder"), "{out}");
    assert!(out.contains("Held whole on: alpha"), "{out}");

    // it goes on taking what alpha writes, and what it writes reaches alpha
    mkdir(&a, "after the checkpoint");
    wait("beta has the folder made after", 30, || {
        names(&b).contains(&"after the checkpoint".to_owned())
    });
    mkdir(&b, "from beta");
    wait("alpha has beta's folder", 30, || {
        names(&a).contains(&"from beta".to_owned())
    });

    // a restart starts again where it was
    b.stop();
    b.start();
    let again = ask(&b, &json!({"cmd": "light", "space": space}));
    assert_eq!(again["started"], true, "{again}");
    assert_eq!(again["checkpoint"], on["checkpoint"], "{again}");
    assert_eq!(names(&a), names(&b));

    // beta made full again: it fetches what it held by id, and holds all
    let off = ask(&b, &json!({"cmd": "light", "space": space, "on": false}));
    assert_eq!(off["light"], false, "{off}");
    wait("both hold the whole history again", 60, || {
        let r = [&a, &b].map(|d| ask(d, &json!({"cmd": "light", "space": space})));
        r.iter()
            .all(|r| r["started"] == false && r["fetching"] == false)
    });
    assert_eq!(files(&a), files(&b));
    assert_eq!(names(&a), names(&b));
    let full = ask(&b, &json!({"cmd": "light", "space": space}));
    assert_eq!(full["by_id"], 0, "{full}");

    // alpha made light starts from beta's checkpoint, another device of the
    // person's: it fetches its state blob (field 3) from beta, checks it
    // against the state root, and writes no checkpoint of its own
    let entries = files(&a).unwrap().1;
    ask(&a, &json!({"cmd": "light", "space": space, "on": true}));
    wait("alpha starts from beta's checkpoint", 60, || {
        ask(&a, &json!({"cmd": "light", "space": space}))["started"] == true
    });
    let la = ask(&a, &json!({"cmd": "light", "space": space}));
    assert_eq!(la["checkpoint"], on["checkpoint"], "{la}");
    assert_eq!(files(&a).unwrap().1, entries, "{la}");
    assert!(a.log().contains("another of your devices' checkpoint"));
    assert_eq!(names(&a), names(&b));
    a.stop();
    b.stop();
}

#[test]
fn a_space_nobody_of_the_person_holds_whole_is_warned_of() {
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "alone", free_port());
    a.start_with(&["--no-mount"]);
    a.cli(&["init", "--yes", "--name", "alone"]);
    for i in 0..5 {
        mkdir(&a, &format!("folder {i}"));
    }
    let (space, _) = files(&a).unwrap();
    let on = ask(&a, &json!({"cmd": "light", "space": space, "on": true}));
    assert_eq!(on["started"], true, "{on}");
    assert_eq!(on["no_full_holder"], true, "{on}");
    let out = a.cli(&["light", &space[..12]]);
    assert!(
        out.contains("None of your devices holds this space whole"),
        "{out}"
    );
    assert!(a.log().contains("none of your devices holds it whole"));
    // what only this device wrote is kept whole: nothing else holds it
    assert_eq!(on["skeletons"], 0, "{on}");
    let off = ask(&a, &json!({"cmd": "light", "space": space, "on": false}));
    assert_eq!(off["light"], false, "{off}");
    wait("whole again", 20, || {
        ask(&a, &json!({"cmd": "light", "space": space}))["started"] == false
    });
    // a space the account has no node for yet, as most have: the account
    // space itself; the node and the placement are made
    let st = a.status();
    let spaces = st["spaces"].as_array().cloned().unwrap_or_default();
    let account = spaces.iter().find(|s| s["kind"] == "account").unwrap();
    let account = account["id"].as_str().unwrap().to_owned();
    let on = ask(&a, &json!({"cmd": "light", "space": account, "on": true}));
    assert_eq!(on["light"], true, "{on}");
    assert_eq!(on["started"], true, "{on}");
    let off = ask(&a, &json!({"cmd": "light", "space": account, "on": false}));
    assert_eq!(off["light"], false, "{off}");
    wait("the account whole again", 20, || {
        ask(&a, &json!({"cmd": "light", "space": account}))["started"] == false
    });
    a.stop();
}
