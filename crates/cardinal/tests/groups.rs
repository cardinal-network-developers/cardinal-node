//! Groups (`profiles.md#group`): Ana makes one with Bo and Cy, who know her
//! but not each other. Each is offered it through the relationship they have
//! with her, joins, and reads what the others write, Bo and Cy through Ana,
//! who passes it on. Nobody is taken out of it in place. Cy leaves, reads
//! nothing written after, and is back when added again. Ana takes Cy out:
//! the group is replaced by one without him, which the others' devices
//! follow, Bo's when he is back from being away.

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
/// capital: what a group is shown for them, unless whoever adds them says
/// otherwise (D71: a petname is its person's own).
fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start_with(&["--no-mount"]);
    let mut called = name.to_owned();
    called[..1].make_ascii_uppercase();
    d.cli(&["init", "--yes", "--name", &called]);
    d
}

/// Ana invites `them`, who calls her Ana, and she calls them `called`.
fn meet(ana: &Dev, them: &Dev, called: &str) {
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    them.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("ana lists them", 30, || {
        ana.cli(&["contacts"]).to_lowercase().contains(them.name)
    });
    ask(
        ana,
        json!({"cmd": "contact", "who": them.name, "name": called}),
    );
}

fn offers(d: &Dev) -> Vec<Value> {
    ask(d, json!({"cmd": "groups"}))["offers"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn groups(d: &Dev) -> Vec<Value> {
    ask(d, json!({"cmd": "groups"}))["groups"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// What a group's conversation holds here, as `from: text`, or nothing yet.
fn said(d: &Dev, group: &str) -> Vec<String> {
    let r = reply(d, &json!({"cmd": "messages", "group": group}));
    let all = r["messages"].as_array().cloned().unwrap_or_default();
    all.iter()
        .map(|m| {
            format!(
                "{}: {}",
                m["from"].as_str().unwrap_or(""),
                m["text"].as_str().unwrap_or("")
            )
        })
        .collect()
}

#[test]
fn a_group_is_offered_joined_and_read_by_all() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");

    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            offers(d)
                .iter()
                .any(|o| o["name"] == "Family" && o["from"] == "Ana")
        });
        assert!(groups(d).is_empty(), "listed before joining");
        ask(d, json!({"cmd": "group-join", "group": g}));
        wait("joined", 10, || {
            groups(d).iter().any(|x| x["name"] == "Family")
        });
    }

    ask(&ana, json!({"cmd": "say", "group": g, "text": "hello all"}));
    for d in [&bo, &cy] {
        wait("ana's message arrives", 30, || {
            said(d, &g).contains(&"Ana: hello all".to_owned())
        });
    }
    // Cy does not know Bo: Ana passes what he writes on, and Cy sees the name
    // Ana gave him.
    ask(&bo, json!({"cmd": "say", "group": g, "text": "hi from bo"}));
    wait("bo's message reaches cy through ana", 30, || {
        said(&cy, &g).contains(&"Bo: hi from bo".to_owned())
    });
    assert!(said(&ana, &g).contains(&"Bo: hi from bo".to_owned()));
    // A file Bo sends reaches Cy through Ana, who keeps it.
    let photo = root.path().join("photo.bin");
    std::fs::write(&photo, vec![7u8; 300_000]).unwrap();
    ask(
        &bo,
        json!({"cmd": "say", "group": g, "text": "a file", "attach": [photo]}),
    );
    wait("the file's message reaches cy", 30, || {
        said(&cy, &g).contains(&"Bo: a file".to_owned())
    });
    let file_id = {
        let r = ask(&cy, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().unwrap().clone();
        all.iter().find(|m| m["text"] == "a file").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let kept = root.path().join("kept.bin");
    wait("cy saves it", 30, || {
        let r = reply(
            &cy,
            &json!({"cmd": "save-attachment", "group": g, "id": file_id, "index": 0, "to": kept}),
        );
        r["ok"] == true
    });
    assert_eq!(std::fs::read(&kept).unwrap(), vec![7u8; 300_000]);
    let unread = groups(&cy)[0]["unread"].as_u64().unwrap();
    assert_eq!(unread, 3, "{:?}", groups(&cy));
    ask(&cy, json!({"cmd": "mark-read", "group": g}));
    assert_eq!(groups(&cy)[0]["unread"], 0);

    let members = ask(&cy, json!({"cmd": "group-members", "group": g}))["members"].clone();
    let mut names: Vec<&str> = members
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["Ana", "Bo", "You"], "{members}");

    // Nobody but the owner takes anyone out, and that is replacing the
    // group (`taking_someone_out_replaces_the_group_for_everyone_else`).
    let no = reply(
        &bo,
        &json!({"cmd": "group-remove", "group": g, "who": "Ana"}),
    );
    assert_eq!(no["ok"], false, "{no}");
    assert!(
        no["error"].as_str().unwrap().contains("only the owner"),
        "{no}"
    );
    let no = reply(
        &bo,
        &json!({"cmd": "group-role", "group": g, "who": "Cy", "role": "admin"}),
    );
    assert_eq!(no["ok"], false, "{no}");
    ask(
        &bo,
        json!({"cmd": "say", "group": g, "text": "still all of us"}),
    );
    for d in [&ana, &cy] {
        wait("everyone still reads it", 30, || {
            said(d, &g).contains(&"Bo: still all of us".to_owned())
        });
        let m = ask(d, json!({"cmd": "group-members", "group": g}));
        assert_eq!(m["members"].as_array().unwrap().len(), 3, "{m}");
    }

    // Cy leaves. The others see that, and Cy has no group any more.
    let left = |d: &Dev| -> Vec<String> {
        let m = ask(d, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().unwrap().clone();
        let gone = all.iter().filter(|m| m["left"] == true);
        gone.map(|m| m["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert!(left(&ana).is_empty());
    // and says no again before he goes: leaving takes his no with it
    ask(
        &cy,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(reach_in(&cy, &g)["said_no"], true);
    ask(&cy, json!({"cmd": "group-leave", "group": g}));
    for d in [&ana, &bo] {
        wait("the others see that cy left", 30, || left(d).len() == 1);
    }
    assert_eq!(left(&ana), ["Cy"]);
    // Whoever has left is no longer counted among those in the group.
    for d in [&ana, &bo] {
        assert_eq!(groups(d)[0]["members"], 2, "{:?}", groups(d));
    }
    assert!(groups(&cy).is_empty() && offers(&cy).is_empty());
    let no = reply(
        &cy,
        &json!({"cmd": "say", "group": g, "text": "still here?"}),
    );
    assert_eq!(no["ok"], false, "{no}");
    // What is written after is under a new key and is not sent to Cy.
    let held = |d: &Dev| {
        let log = d.home.join("spaces").join(&g).join("entries.log");
        std::fs::metadata(log).unwrap().len()
    };
    let before = held(&cy);
    ask(&bo, json!({"cmd": "say", "group": g, "text": "after cy"}));
    wait("ana reads it", 30, || {
        said(&ana, &g).contains(&"Bo: after cy".to_owned())
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(held(&cy), before, "cy was sent what came after");
    assert_eq!(left(&bo), ["Cy"]);

    // Added again, Cy is offered it again, and on joining reads what was
    // written meanwhile.
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g, "people": ["Cy"]}),
    );
    wait("cy is offered it again", 30, || {
        offers(&cy).iter().any(|o| o["name"] == "Family")
    });
    assert!(groups(&cy).is_empty(), "back without being asked");
    ask(&cy, json!({"cmd": "group-join", "group": g}));
    wait("cy reads what was written meanwhile", 30, || {
        said(&cy, &g).contains(&"Bo: after cy".to_owned())
    });
    for d in [&ana, &bo] {
        wait("nobody has left any more", 30, || left(d).is_empty());
    }
}

/// Ana takes Cy out of a group and adds him again: he is asked, as anyone
/// is who is added, though his device holds the group he was taken out of,
/// and once he says yes he has all of it. With `off`, his device hears of
/// both at once, when it is on again.
fn taken_out_and_added_again(off: bool) {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("they are offered it", 30, || !offers(d).is_empty());
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    ask(&ana, json!({"cmd": "say", "group": g, "text": "all of us"}));
    wait("cy reads it", 30, || {
        said(&cy, &g).contains(&"Ana: all of us".to_owned())
    });
    if off {
        cy.stop();
    }
    let out = ask(
        &ana,
        json!({"cmd": "group-remove", "group": g, "who": "Cy"}),
    );
    let g2 = out["group"].as_str().unwrap().to_owned();
    if !off {
        wait("cy is told that it ended for him", 30, || {
            groups(&cy).iter().any(|x| x["ended"].is_string())
        });
    }
    ask(
        &ana,
        json!({"cmd": "say", "group": g2, "text": "without cy"}),
    );
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g2, "people": ["Cy"]}),
    );
    if off {
        cy.start_with(&["--no-mount"]);
    }
    wait("cy is asked", 60, || {
        offers(&cy).iter().any(|o| o["group"] == g2.as_str())
    });
    // whatever follows of itself has had its time
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(offers(&cy).len(), 1, "{:?}", offers(&cy));
    assert!(offers(&cy)[0]["handed_on"].is_null(), "{:?}", offers(&cy));
    let has = |d: &Dev| groups(d).iter().any(|x| x["group"] == g2.as_str());
    assert!(!has(&cy), "in it without being asked");
    ask(&cy, json!({"cmd": "group-join", "group": g2}));
    for text in ["all of us", "without cy"] {
        wait("cy reads what was written before", 30, || {
            said(&cy, &g2).contains(&format!("Ana: {text}"))
        });
    }
    ask(
        &cy,
        json!({"cmd": "say", "group": g2, "text": "here again"}),
    );
    for d in [&ana, &bo] {
        wait("the others read cy", 30, || {
            said(d, &g2).contains(&"Cy: here again".to_owned())
        });
    }
    // and it stays his, the one group, with nothing to answer
    cy.stop();
    cy.start_with(&["--no-mount"]);
    wait("cy has it still", 30, || has(&cy));
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(groups(&cy).len(), 1, "{:?}", groups(&cy));
    assert!(groups(&cy)[0]["ended"].is_null(), "{:?}", groups(&cy));
    assert!(offers(&cy).is_empty(), "{:?}", offers(&cy));
}

#[test]
fn someone_taken_out_and_added_again_is_asked_and_has_it() {
    taken_out_and_added_again(false);
}

#[test]
fn someone_who_was_off_when_taken_out_and_added_again_is_asked_too() {
    taken_out_and_added_again(true);
}

#[test]
fn a_group_can_be_declined() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Trip", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || !offers(&bo).is_empty());
    ask(&bo, json!({"cmd": "group-decline", "group": g}));
    wait("and is gone", 10, || offers(&bo).is_empty());
    assert!(groups(&bo).is_empty());
    // Nothing of Bo's went into it.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let m = ask(&ana, json!({"cmd": "group-members", "group": g}));
    assert_eq!(m["members"].as_array().unwrap().len(), 2);
    let no = reply(&bo, &json!({"cmd": "say", "group": g, "text": "hi"}));
    assert_eq!(no["ok"], false, "{no}");
}

/// What a group or an offer says of this person's reach node there.
fn reach_in(d: &Dev, group: &str) -> Value {
    let all = ask(d, json!({"cmd": "groups"}));
    let both = ["groups", "offers"].map(|k| all[k].as_array().cloned().unwrap_or_default());
    let found = both.iter().flatten().find(|g| g["group"] == group);
    found.unwrap_or_else(|| panic!("no group {group} in {all}"))["reach"].clone()
}

/// D328: a yes by hand to naming hosts in a space names the devices of
/// contacts that keep the person's mail, too. Ana's only host is a device
/// of Dee's, her contact, which hosts her; Bo offers her a group. She is
/// asked before its members learn where Dee's device is, and told what
/// they would learn: its address. Before, only her own devices counted,
/// and she was never asked (window round gtk2-22, question 2).
#[test]
fn a_friends_device_that_keeps_the_mail_is_asked_about() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let dee = person(root.path(), "dee");
    let at = format!("127.0.0.1:{}", dee.port);
    dee.cli(&["host", "--address", &at]);
    meet(&ana, &dee, "Dee");
    meet(&ana, &bo, "Bo");
    dee.cli(&["hosting", "offer", "Ana"]);
    let hosting = |d: &Dev| -> Vec<Value> {
        let v = ask(d, json!({"cmd": "hosting"}));
        v["hosting"].as_array().cloned().unwrap_or_default()
    };
    wait("ana hears of the offer", 30, || {
        hosting(&ana).iter().any(|h| h["mine"] == false)
    });
    ana.cli(&["hosting", "accept", "Dee"]);
    wait("dee hosts ana", 30, || {
        hosting(&dee).iter().any(|h| h["accepted"] == true)
    });
    let made = ask(
        &bo,
        json!({"cmd": "group-create", "name": "Porch", "people": ["Ana"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        offers(&ana).iter().any(|o| o["name"] == "Porch")
    });
    let mut r = Value::Null;
    wait("ana is asked about dee's device", 30, || {
        r = reach_in(&ana, &g);
        r["ask"] == true
    });
    assert_eq!(r["what"], json!([at]), "{r}");
}

/// A reach node tells every member where its person's hosts are
/// (`hosts.md#telling-others-where-to-reach-you`). Ana makes a group of Bo
/// and Cy, who are not each other's contacts. Bo has no host, so there is
/// nothing to ask him. Cy has one: his software asks before it tells Bo
/// where it is, and does as he says; no answer is a no (D166).
#[test]
fn nobody_learns_where_a_host_is_unasked() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let at = format!("127.0.0.1:{}", cy.port);
    cy.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Club", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            offers(d).iter().any(|o| o["name"] == "Club")
        });
    }

    // Bo has nothing to tell: he joins, and his list is left unset (D75).
    let r = reach_in(&bo, &g);
    assert_eq!(r["ask"], false, "{r}");
    assert_eq!(r["who"], json!(["Cy"]), "{r}");
    assert_eq!(r["what"], json!([]), "{r}");
    // Joining with nothing to say writes an entry with no ops in the group
    // (D162), and leaves his list unset; it is kept in his account too
    // (D75).
    let held = |d: &Dev| {
        let at = d.home.join("spaces").join(&g).join("entries.log");
        std::fs::metadata(at).map_or(0, |m| m.len())
    };
    std::thread::sleep(std::time::Duration::from_secs(2));
    let before = held(&bo);
    ask(&bo, json!({"cmd": "group-join", "group": g}));
    wait("bo joined", 10, || {
        groups(&bo).iter().any(|x| x["name"] == "Club")
    });
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(held(&bo) > before, "joining wrote nothing in the group");
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["set"]),
        (&json!(false), &json!(false)),
        "{r}"
    );
    assert_eq!(r["said_no"], false, "{r}");

    // Cy is asked: who would learn, and what.
    let r = reach_in(&cy, &g);
    assert_eq!(r["ask"], true, "{r}");
    assert_eq!(r["who"], json!(["Bo"]), "{r}");
    assert_eq!(r["what"], json!([at]), "{r}");
    assert_eq!(r["shared"], false, "{r}");
    // He gives no answer and joins: no answer is a no (D166), written as
    // his. The others have no host of his from the group.
    ask(&cy, json!({"cmd": "group-join", "group": g}));
    wait("cy joined", 10, || {
        groups(&cy).iter().any(|x| x["name"] == "Club")
    });
    let r = reach_in(&cy, &g);
    assert_eq!(
        (&r["shared"], &r["ask"]),
        (&json!(false), &json!(false)),
        "{r}"
    );
    assert_eq!(
        (&r["set"], &r["said_no"]),
        (&json!(true), &json!(true)),
        "{r}"
    );
    // What his devices do unasked leaves it so.
    ask(&cy, json!({"cmd": "say", "group": g, "text": "hello"}));
    wait("cy's message reaches bo through ana", 30, || {
        said(&bo, &g).contains(&"Cy: hello".to_owned())
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(reach_in(&cy, &g)["shared"], false);

    // He changes his mind, and back.
    ask(
        &cy,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(reach_in(&cy, &g)["shared"], true);
    ask(
        &cy,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(reach_in(&cy, &g)["shared"], false);
    // Bo has no host to tell anyone of. There is nothing to share, and it
    // says so: nothing is kept for when he has one.
    let no = reply(
        &bo,
        &json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(no["ok"], false, "{no}");
    let why = no["error"].as_str().unwrap_or("");
    assert!(why.contains("nothing is kept for later"), "{no}");
    assert_eq!(reach_in(&bo, &g)["shared"], false);

    // He shares it, leaves, and is added again. The offer is a new one and
    // asks afresh: what he answered before does not stand for a group
    // that may have changed while he was out of it.
    ask(
        &cy,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    ask(&cy, json!({"cmd": "group-leave", "group": g}));
    wait("ana sees that cy left", 30, || {
        let m = ask(&ana, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.iter().any(|x| x["name"] == "Cy" && x["left"] == true)
    });
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g, "people": ["Cy"]}),
    );
    wait("cy is offered it again", 30, || {
        offers(&cy).iter().any(|o| o["name"] == "Club")
    });
    assert_eq!(reach_in(&cy, &g)["ask"], true);
    assert_eq!(
        reach_in(&cy, &g)["said_no"],
        false,
        "the no outlived leaving"
    );
    ask(&cy, json!({"cmd": "group-join", "group": g}));
    wait("cy joined again", 10, || {
        groups(&cy).iter().any(|x| x["name"] == "Club")
    });
    let r = reach_in(&cy, &g);
    assert_eq!(
        (&r["shared"], &r["ask"]),
        (&json!(false), &json!(false)),
        "{r}"
    );

    // Ana has no host: nothing is asked of her. She may say no all the
    // same.
    let r = reach_in(&ana, &g);
    assert_eq!((&r["ask"], &r["who"]), (&json!(false), &json!([])), "{r}");
    ask(
        &ana,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(reach_in(&ana, &g)["shared"], false);
    // Nothing is public, and `public`, no longer used, is no longer sent.
    for d in [&ana, &bo, &cy] {
        assert!(groups(d).iter().all(|x| x.get("public").is_none()));
    }
}

/// The answer about hosts is the person's, and the list is where it is
/// kept (`hosts.md#telling-others-where-to-reach-you`). Among contacts
/// too Bo is asked when he joins (D166). He says no, and
/// nothing fills it in again. And when Cy, whom Bo does not know, is added
/// to a group where Bo's host is named, Bo is told, and offered to stop.
/// When he refuses Ana, who is there already, he is asked then, and not
/// again.
#[test]
fn an_answer_about_hosts_is_kept_and_a_later_arrival_is_told_of() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        offers(&bo).iter().any(|o| o["name"] == "Choir")
    });
    // Everyone there is Bo's contact, and he is asked all the same
    // (D166). He says no, and the empty list a join sets is the answer:
    // nothing names his host there afterwards, whatever his devices do
    // unasked.
    let offer = offers(&bo)[0].clone();
    assert_eq!(offer["reach"]["ask"], true, "{offer}");
    assert!(offer.get("public").is_none(), "{offer}");
    assert!(offer["reach"].get("public").is_none(), "{offer}");
    ask(
        &bo,
        json!({"cmd": "group-join", "group": g, "reach": false}),
    );
    wait("bo joined", 10, || {
        groups(&bo).iter().any(|x| x["name"] == "Choir")
    });
    ask(&bo, json!({"cmd": "say", "group": g, "text": "here"}));
    wait("bo's message reaches ana", 30, || {
        said(&ana, &g).contains(&"Bo: here".to_owned())
    });
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert_eq!(reach_in(&bo, &g)["shared"], false);

    // Leaving leaves no answer behind. Added again, he is asked afresh,
    // and says yes.
    ask(&bo, json!({"cmd": "group-leave", "group": g}));
    wait("ana sees that bo left", 30, || {
        let m = ask(&ana, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.iter().any(|x| x["name"] == "Bo" && x["left"] == true)
    });
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g, "people": ["Bo"]}),
    );
    wait("bo is offered it again", 30, || {
        offers(&bo).iter().any(|o| o["name"] == "Choir")
    });
    ask(&bo, json!({"cmd": "group-join", "group": g, "reach": true}));
    wait("bo's host is named", 10, || {
        groups(&bo).iter().any(|x| x["name"] == "Choir") && reach_in(&bo, &g)["shared"] == true
    });
    assert_eq!(reach_in(&bo, &g)["added"], json!([]));

    // He says no, among contacts. It stays so, whatever his devices do
    // unasked: the empty list is the answer.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(reach_in(&bo, &g)["shared"], false);
    ask(&bo, json!({"cmd": "say", "group": g, "text": "hello"}));
    wait("bo's message reaches ana", 30, || {
        said(&ana, &g).contains(&"Bo: hello".to_owned())
    });
    std::thread::sleep(std::time::Duration::from_secs(4));
    assert_eq!(reach_in(&bo, &g)["shared"], false);
    // And yes again.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(reach_in(&bo, &g)["shared"], true);

    // Ana adds Cy, who is not Bo's contact, and who now reads where Bo's
    // host is. Bo is told who, and what they can see.
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g, "people": ["Cy"]}),
    );
    wait("bo is told that cy was added", 30, || {
        reach_in(&bo, &g)["added"] == json!(["Cy"])
    });
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["ask"]),
        (&json!(true), &json!(false)),
        "{r}"
    );
    assert_eq!(r["what"], json!([at]), "{r}");
    let listed = bo.cli(&["groups"]);
    assert!(
        listed.contains("Cy was added to Choir and is not a contact of yours"),
        "{listed}"
    );
    assert!(listed.contains(&at), "{listed}");
    // Nothing waits for him meanwhile, and nothing answers for him.
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(reach_in(&bo, &g)["added"], json!(["Cy"]));
    // He keeps it: told once, and not again.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["added"]),
        (&json!(true), &json!([])),
        "{r}"
    );
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert_eq!(reach_in(&bo, &g)["added"], json!([]));
    // Or he empties it, as he was offered.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["added"]),
        (&json!(false), &json!([])),
        "{r}"
    );

    // He names it again, and then refuses Ana, who is there and reads it.
    // He is asked as part of refusing, with the group and what she sees.
    // Nothing tracks it afterwards: she did not come, so she is not
    // listed as someone added.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["added"]),
        (&json!(true), &json!([])),
        "{r}"
    );
    let told = bo.cli(&["contact", "Ana", "refuse"]);
    assert!(
        told.contains("Ana is in Choir and can still see your host's address there"),
        "{told}"
    );
    assert!(told.contains(&at), "{told}");
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["added"]),
        (&json!(true), &json!([])),
        "{r}"
    );
    assert_eq!(r["who"].as_array().map(Vec::len), Some(2), "{r}");
    assert!(!bo.cli(&["groups"]).contains("not a contact of yours"));
    // Refusing her again asks again, as the service tells a client: the
    // group, its name, and what is seen there.
    ask(
        &bo,
        json!({"cmd": "contact", "who": "Ana", "setting": "unrefuse"}),
    );
    let again = ask(
        &bo,
        json!({"cmd": "contact", "who": "Ana", "setting": "refuse"}),
    );
    assert_eq!(
        again["reach"],
        json!([{"group": g, "name": "Choir", "what": [at]}]),
        "{again}"
    );
    // He stops sharing it there, as he was offered. Refusing her now has
    // nothing to ask about.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(reach_in(&bo, &g)["shared"], false);
    ask(
        &bo,
        json!({"cmd": "contact", "who": "Ana", "setting": "unrefuse"}),
    );
    let again = ask(
        &bo,
        json!({"cmd": "contact", "who": "Ana", "setting": "refuse"}),
    );
    assert_eq!(again["reach"], json!([]), "{again}");
}

/// `hosts.md`, "An act that cannot be finished is finished later, by the
/// same device". Bo's phone joins a group among contacts while his host is
/// off. Naming the host takes a token registered with it, so the list is
/// set empty and the phone keeps his yes to itself, through a restart, and
/// names the host once it is back.
#[test]
fn a_yes_given_while_the_host_is_away_is_finished_when_it_is_back() {
    // pairing waits for the new device's files to be mounted
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Bo");
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&bo, &phone);
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait(
        "the offer reaches the phone, with what it would share",
        60,
        || {
            let all = reply(&phone, &json!({"cmd": "groups"}));
            let offers = all["offers"].as_array().cloned().unwrap_or_default();
            let offer = offers.iter().find(|o| o["name"] == "Choir");
            offer.is_some_and(|o| {
                o["reach"]["what"] == json!([at]) && o["reach"]["who"] == json!([])
            })
        },
    );
    bo.stop();
    std::thread::sleep(std::time::Duration::from_secs(2));

    // He says yes as he joins (D166). The host is away: nothing is
    // named yet, and the yes waits here.
    let joined = ask(
        &phone,
        json!({"cmd": "group-join", "group": g, "reach": true}),
    );
    assert_eq!(
        (&joined["shared"], &joined["waiting"]),
        (&json!(false), &json!(true)),
        "{joined}"
    );
    let r = reach_in(&phone, &g);
    assert_eq!(
        (&r["shared"], &r["waiting"]),
        (&json!(false), &json!(true)),
        "{r}"
    );
    // Said again, it waits as before: no error, and nothing new.
    let again = ask(
        &phone,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(
        (&again["shared"], &again["waiting"]),
        (&json!(false), &json!(true)),
        "{again}"
    );
    // The phone is restarted, and still knows.
    phone.stop();
    phone.start();
    wait("the phone is back", 30, || {
        reply(&phone, &json!({"cmd": "groups"}))["ok"] == true
    });
    let r = reach_in(&phone, &g);
    assert_eq!(
        (&r["shared"], &r["waiting"]),
        (&json!(false), &json!(true)),
        "{r}"
    );
    // The host comes back: the phone registers a token and names it.
    bo.start_with(&["--no-mount"]);
    wait("the phone names the host", 90, || {
        let r = reach_in(&phone, &g);
        r["shared"] == true && r["waiting"] == false
    });
}

/// D182 (`hosts.md#telling-others-where-to-reach-you`): the creator of a
/// group is asked about their host as they make it: `group-create` takes
/// `reach`, and says what came of it; left out, it is a no written as
/// theirs. And `group-set` takes the person's own `introduce_unasked`,
/// which `groups` shows them as an owner (D167).
#[test]
fn the_creator_answers_about_their_host_as_they_make_a_group() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Ana");
    let made = ask(
        &bo,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Ana"], "reach": true}),
    );
    assert_eq!(
        (&made["shared"], &made["waiting"]),
        (&json!(true), &json!(false)),
        "{made}"
    );
    let g = made["group"].as_str().unwrap().to_owned();
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&r["shared"], &r["ask"]),
        (&json!(true), &json!(false)),
        "{r}"
    );
    // no answer: a no, written as his, and nothing left to ask
    let quiet = ask(
        &bo,
        json!({"cmd": "group-create", "name": "Band", "people": ["Ana"]}),
    );
    assert_eq!(quiet["shared"], false, "{quiet}");
    let h = quiet["group"].as_str().unwrap().to_owned();
    let r = reach_in(&bo, &h);
    assert_eq!(
        (&r["said_no"], &r["ask"]),
        (&json!(true), &json!(false)),
        "{r}"
    );
    // his own setting for introductions asked of him there
    let unasked = |d: &Dev, g: &str| {
        let all = ask(d, json!({"cmd": "groups"}));
        let found = all["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["group"] == g)
            .cloned();
        found.unwrap()["introduce_unasked"].clone()
    };
    assert_eq!(unasked(&bo, &g), true);
    ask(
        &bo,
        json!({"cmd": "group-set", "group": g, "introduce_unasked": false}),
    );
    assert_eq!(unasked(&bo, &g), false);
}

/// `group-rejoin` answers as `group-create` does (`interface.md`, D273):
/// where the person has a host, fields 5 and 6 say whether their hosts are
/// named in the group they came back to, and whether a yes waits, as the
/// group stands; field 7 its suite. A yes given before leaving stands, and
/// the host is named again (D280); a no stays a no.
#[test]
fn a_rejoin_says_about_the_hosts_as_a_create_does() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Ana");
    let made = ask(
        &bo,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Ana"], "reach": true}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || !offers(&ana).is_empty());
    ask(&ana, json!({"cmd": "group-join", "group": g}));
    ask(
        &bo,
        json!({"cmd": "group-leave", "group": g, "admins": ["Ana"]}),
    );
    let back = ask(&bo, json!({"cmd": "group-rejoin", "group": g}));
    assert_eq!(back["group"], g.as_str(), "{back}");
    assert_eq!(back["suite"], made["suite"], "{back}");
    let r = reach_in(&bo, &g);
    assert_eq!(
        (&back["shared"], &back["waiting"]),
        (&r["shared"], &r["waiting"]),
        "{back} {r}"
    );
    assert_eq!(back["shared"], true, "{back}");
    // Bo says no, leaves, and comes back: still no
    let no = ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    assert_eq!(no["shared"], false, "{no}");
    ask(&bo, json!({"cmd": "group-leave", "group": g}));
    let back = ask(&bo, json!({"cmd": "group-rejoin", "group": g}));
    assert_eq!(back["shared"], false, "{back}");
    assert_eq!(reach_in(&bo, &g)["shared"], false);
}

/// `hosts.md`, "What software does on its own": a host that serves the
/// person no longer is taken out of the lists that name it.
#[test]
fn a_host_that_stops_serving_is_taken_out_of_the_list() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        offers(&bo).iter().any(|o| o["name"] == "Choir")
    });
    let joined = ask(&bo, json!({"cmd": "group-join", "group": g, "reach": true}));
    assert_eq!(
        (&joined["shared"], &joined["waiting"]),
        (&json!(true), &json!(false)),
        "{joined}"
    );
    bo.cli(&["host", "--off"]);
    wait("the list names it no longer", 30, || {
        reach_in(&bo, &g)["shared"] == false
    });
    // With no host there is nothing to share, and nothing waits.
    let no = reply(
        &bo,
        &json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(no["ok"], false, "{no}");
    assert_eq!(reach_in(&bo, &g)["waiting"], false);
}

/// `hosts.md`: an entry stays "until that device, or the person, takes it
/// out". Removing a device is the person saying so: a host that was lost,
/// and so never takes itself out, leaves every list when it is removed, or
/// contacts would go on leaving messages with whoever holds it.
#[test]
fn a_removed_host_leaves_the_lists_that_name_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.start();
    bo.cli(&["init", "--yes", "--name", "Bo"]);
    bo.wait_mounted();
    let mut shelf = Dev::new(root.path(), "shelf", free_port());
    shelf.start();
    pair(&bo, &shelf);
    shelf.wait_mounted();
    let at = format!("127.0.0.1:{}", shelf.port);
    shelf.cli(&["host", "--address", &at]);
    wait("bo knows of his host", 30, || {
        ask(&bo, json!({"cmd": "status"}))["hosts"] == 1
    });
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        offers(&bo).iter().any(|o| o["name"] == "Choir")
    });
    let joined = ask(&bo, json!({"cmd": "group-join", "group": g, "reach": true}));
    assert_eq!(joined["shared"], true, "{joined}");
    let shared_at = |d: &Dev| {
        ask(d, json!({"cmd": "groups"}))["groups"]
            .as_array()
            .and_then(|all| all.iter().find(|x| x["group"] == g.as_str()).cloned())
            .is_some_and(|x| x["reach"]["shared"] == true)
    };
    wait("the host names itself there", 30, || {
        shared_at(&bo) && shared_at(&shelf)
    });

    // The shelf is lost: it never takes itself out.
    shelf.stop();
    bo.cli(&["remove-device", "shelf", "--lost"]);
    wait("the list names it no longer", 30, || {
        reach_in(&bo, &g)["shared"] == false
    });
}

fn standing(d: &Dev) -> Value {
    ask(d, json!({"cmd": "call"}))["call"]["state"].clone()
}

/// A call's sound, as a client has it.
struct Line {
    m: Media,
}

impl Line {
    fn open(d: &Dev) -> Line {
        Line {
            m: Media::open(d, std::time::Duration::from_millis(20)),
        }
    }

    fn say(&mut self, tag: u8, n: u32) {
        let mut frame = n.to_be_bytes().to_vec();
        frame.extend_from_slice(&[tag; 20]);
        self.m.send(&json!({"audio": hex::encode(frame)}));
    }

    /// The voices heard so far, by who, and what each said.
    fn heard(
        &mut self,
        into: &mut std::collections::HashMap<String, std::collections::HashSet<u8>>,
    ) {
        loop {
            let Some(v) = self.m.next() else {
                return;
            };
            let (Some(from), Some(audio)) = (v["from"].as_str(), v["audio"].as_str()) else {
                continue;
            };
            let bytes = hex::decode(audio).unwrap();
            into.entry(from.to_owned()).or_default().insert(bytes[4]);
        }
    }
}

#[test]
fn a_group_call_carries_every_voice_through_whoever_links_them() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("offered", 30, || !offers(d).is_empty());
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    wait("everyone sees everyone", 30, || {
        [&ana, &bo, &cy].iter().all(|d| {
            let m = reply(d, &json!({"cmd": "group-members", "group": g}));
            m["members"].as_array().is_some_and(|m| m.len() == 3)
        })
    });

    ask(&ana, json!({"cmd": "call-start", "group": g}));
    wait("both ring", 15, || {
        standing(&bo) == "ringing" && standing(&cy) == "ringing"
    });
    assert_eq!(ask(&cy, json!({"cmd": "call"}))["call"]["name"], "Family");
    ask(&bo, json!({"cmd": "call-answer"}));
    ask(&cy, json!({"cmd": "call-answer"}));
    wait("all live", 15, || {
        [&ana, &bo, &cy].iter().all(|d| standing(d) == "live")
    });
    // Bo and Cy have no session with each other: Ana links them.
    wait("ana links both", 15, || {
        ask(&ana, json!({"cmd": "call"}))["call"]["linked"] == 2
    });

    let mut lines = [Line::open(&ana), Line::open(&bo), Line::open(&cy)];
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut heard: [std::collections::HashMap<String, std::collections::HashSet<u8>>; 3] =
        Default::default();
    for n in 0..60u32 {
        for (i, l) in lines.iter_mut().enumerate() {
            l.say(i as u8 + 1, n);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        for (i, l) in lines.iter_mut().enumerate() {
            l.heard(&mut heard[i]);
        }
    }
    for _ in 0..20 {
        for (i, l) in lines.iter_mut().enumerate() {
            l.heard(&mut heard[i]);
        }
    }
    for (i, h) in heard.iter().enumerate() {
        let mut said: Vec<u8> = h.values().flatten().copied().collect();
        said.sort_unstable();
        let others: Vec<u8> = (1..=3u8).filter(|t| *t != i as u8 + 1).collect();
        assert_eq!(said, others, "device {i} heard {h:?}");
        assert_eq!(h.len(), 2, "two voices, apart: {h:?}");
    }

    // Bo hears Cy only through Ana, and still counts three on the call.
    assert_eq!(ask(&bo, json!({"cmd": "call"}))["call"]["people"], 3);
    assert_eq!(ask(&ana, json!({"cmd": "call"}))["call"]["people"], 3);

    // Cy leaves; Ana and Bo go on.
    ask(&cy, json!({"cmd": "call-end"}));
    wait("ana links bo alone", 10, || {
        ask(&ana, json!({"cmd": "call"}))["call"]["linked"] == 1
    });
    assert_eq!(standing(&bo), "live");
}

/// The tokens a host has active, from where it keeps them.
fn active_tokens(d: &Dev) -> usize {
    let kept = std::fs::read(d.home.join("mailbox/state.json")).unwrap_or_default();
    let v: Value = serde_json::from_slice(&kept).unwrap_or_default();
    v["active"].as_array().map_or(0, Vec::len)
}

/// P14 (`hosts.md#delivery-tokens`, `spaces.md#members-and-roles`). A
/// token is what lets a space's members use a person's host. When the
/// person stops naming the host there, by saying no or by leaving, the
/// token they gave out there is ended, and not only left out of the node.
#[test]
fn a_token_ends_when_its_space_no_longer_names_the_host() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let at = format!("127.0.0.1:{}", bo.port);
    bo.cli(&["host", "--address", &at]);
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Choir", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        offers(&bo).iter().any(|o| o["name"] == "Choir")
    });
    std::thread::sleep(std::time::Duration::from_secs(2));
    let without = active_tokens(&bo);
    ask(&bo, json!({"cmd": "group-join", "group": g, "reach": true}));
    wait("bo's host is named", 10, || {
        groups(&bo).iter().any(|x| x["name"] == "Choir") && reach_in(&bo, &g)["shared"] == true
    });
    assert_eq!(active_tokens(&bo), without + 1);
    // He says no: the node is emptied, and the token ended.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": false}),
    );
    wait("the token ends with the no", 10, || {
        active_tokens(&bo) == without
    });
    // He shares again, with a new token, and leaves.
    ask(
        &bo,
        json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    assert_eq!(active_tokens(&bo), without + 1);
    ask(&bo, json!({"cmd": "group-leave", "group": g}));
    wait("the token ends with the leave", 10, || {
        active_tokens(&bo) == without
    });
}

/// The id of the group called `name` that `d` lists, if it lists one.
fn listed(d: &Dev, name: &str) -> Option<Value> {
    groups(d).into_iter().find(|x| x["name"] == name)
}

#[test]
fn taking_someone_out_replaces_the_group_for_everyone_else() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            offers(d).iter().any(|o| o["name"] == "Family")
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    ask(&ana, json!({"cmd": "say", "group": g, "text": "hello all"}));
    // Cy sends a file, which Ana keeps.
    let photo = root.path().join("photo.bin");
    std::fs::write(&photo, vec![9u8; 200_000]).unwrap();
    ask(
        &cy,
        json!({"cmd": "say", "group": g, "text": "a photo", "attach": [photo]}),
    );
    for d in [&ana, &bo] {
        wait("cy's photo arrives", 30, || {
            said(d, &g).contains(&"Cy: a photo".to_owned())
        });
    }
    // Ana makes Bo an admin, which is given in place.
    ask(
        &ana,
        json!({"cmd": "group-role", "group": g, "who": "Bo", "role": "admin"}),
    );
    let role = |d: &Dev, group: &str, who: &str| -> String {
        let m = ask(d, json!({"cmd": "group-members", "group": group}));
        let all = m["members"].as_array().unwrap().clone();
        let found = all.iter().find(|m| m["name"] == who);
        found.map_or(String::new(), |m| m["role"].as_str().unwrap().to_owned())
    };
    wait("bo is an admin", 30, || role(&bo, &g, "You") == "admin");

    // Bo is away. Ana takes Cy out.
    bo.stop();
    let out = ask(
        &ana,
        json!({"cmd": "group-remove", "group": g, "who": "Cy"}),
    );
    let g2 = out["group"].as_str().unwrap().to_owned();
    assert_ne!(g2, g);
    assert_eq!(out["was"], g.as_str());
    // Hers lists the one group, under its new id, with all that was said.
    let mine = listed(&ana, "Family").unwrap();
    assert_eq!(mine["group"], g2.as_str());
    assert_eq!(mine["was"], g.as_str());
    assert_eq!(groups(&ana).len(), 1);
    assert!(said(&ana, &g2).contains(&"You: hello all".to_owned()));
    // and the old id finds it
    assert!(said(&ana, &g).contains(&"Cy: a photo".to_owned()));
    ask(
        &ana,
        json!({"cmd": "say", "group": g2, "text": "without cy"}),
    );

    // Cy is told, and writes nothing more there.
    wait("cy is told he was left out", 30, || {
        listed(&cy, "Family")
            .is_some_and(|x| x["ended"].as_str().is_some_and(|w| w.contains("left out")))
    });
    let no = reply(&cy, &json!({"cmd": "say", "group": g, "text": "hello?"}));
    assert_eq!(no["ok"], false, "{no}");

    // Bo comes back, and his device follows on its own.
    bo.start_with(&["--no-mount"]);
    wait("bo follows", 60, || {
        listed(&bo, "Family").is_some_and(|x| x["group"] == g2.as_str())
    });
    wait("bo reads what ana wrote meanwhile", 30, || {
        said(&bo, &g2).contains(&"Ana: without cy".to_owned())
    });
    assert!(said(&bo, &g2).contains(&"Ana: hello all".to_owned()));
    // Bo does not know Cy: what Cy wrote is still his, by the name Ana
    // gave him, and the members list him as taken out.
    assert!(said(&bo, &g2).contains(&"Cy: a photo".to_owned()));
    let m = ask(&bo, json!({"cmd": "group-members", "group": g2}));
    let all = m["members"].as_array().unwrap().clone();
    let out: Vec<&Value> = all.iter().filter(|m| m["taken_out"] == true).collect();
    assert_eq!(out.len(), 1, "{m}");
    assert_eq!(out[0]["name"], "Cy");
    assert_eq!(out[0]["left"], false, "taken out is not left: {m}");
    // His groups say who moved it and what changed, until he clears it.
    let moved = listed(&bo, "Family").unwrap()["moved"].clone();
    assert_eq!(moved["by"], "Ana", "{moved}");
    assert_eq!(moved["taken_out"], json!(["Cy"]), "{moved}");
    ask(&bo, json!({"cmd": "group-moved-seen", "group": g2}));
    assert!(listed(&bo, "Family").unwrap()["moved"].is_null());
    ask(&bo, json!({"cmd": "say", "group": g, "text": "just us"}));
    wait("ana reads bo", 30, || {
        said(&ana, &g2).contains(&"Bo: just us".to_owned())
    });
    // The photo came across, and Bo still gets it, from Ana.
    let file_id = {
        let r = ask(&bo, json!({"cmd": "messages", "group": g2}));
        let all = r["messages"].as_array().unwrap().clone();
        all.iter().find(|m| m["text"] == "a photo").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let kept = root.path().join("kept.bin");
    wait("bo saves it", 30, || {
        let r = reply(
            &bo,
            &json!({"cmd": "save-attachment", "group": g2, "id": file_id, "index": 0, "to": kept}),
        );
        r["ok"] == true
    });
    assert_eq!(std::fs::read(&kept).unwrap(), vec![9u8; 200_000]);
    // Cy reads none of it.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let theirs = said(&cy, &g);
    assert!(
        !theirs
            .iter()
            .any(|m| m.contains("without cy") || m.contains("just us")),
        "{theirs:?}"
    );

    // Ana makes Bo a reader: another replacement.
    let lowered = ask(
        &ana,
        json!({"cmd": "group-role", "group": g2, "who": "Bo", "role": "reader"}),
    );
    let g3 = lowered["group"].as_str().unwrap().to_owned();
    assert_ne!(g3, g2);
    wait("bo follows again", 30, || {
        listed(&bo, "Family").is_some_and(|x| x["group"] == g3.as_str())
    });
    assert_eq!(role(&bo, &g3, "You"), "reader");
    assert_eq!(role(&ana, &g, "Bo"), "reader");
    assert!(said(&bo, &g3).contains(&"You: just us".to_owned()));
    let moved = listed(&bo, "Family").unwrap()["moved"].clone();
    assert_eq!(
        moved["roles"],
        json!([{"name": "You", "from": "admin", "to": "reader"}]),
        "{moved}"
    );
    assert_eq!(listed(&bo, "Family").unwrap()["role"], "reader");
    assert_eq!(listed(&ana, "Family").unwrap()["role"], "owner");
    // A reader reads, and writes nothing.
    let no = reply(&bo, &json!({"cmd": "say", "group": g3, "text": "can I?"}));
    assert_eq!(no["ok"], false, "{no}");
    assert!(no["error"].as_str().unwrap().contains("reader"), "{no}");

    // Someone added since holds none of the groups before: the group
    // starts, for them, from what Ana put in its place.
    let dan = person(root.path(), "dan");
    meet(&ana, &dan, "Dan");
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g3, "people": ["Dan"]}),
    );
    wait("dan is offered it", 30, || {
        offers(&dan).iter().any(|o| o["name"] == "Family")
    });
    ask(&dan, json!({"cmd": "group-join", "group": g3}));
    wait("dan reads what was said before he came", 60, || {
        let all = said(&dan, &g3);
        all.contains(&"Ana: hello all".to_owned()) && all.contains(&"Bo: just us".to_owned())
    });
}

/// D89, the Test Group: Ana owns it, with Kids and Claude, her contacts and
/// not each other's, who name no host there, so what either writes reaches
/// the other through her. Her leaving is refused until she says who looks
/// after it; then she is told her devices have been passing their messages
/// on, and leaves only anyway. Afterwards each of them is told that nothing
/// connects them with the other. Ana, still its owner, comes back, and the
/// two reach each other through her again.
#[test]
fn an_owner_leaves_only_with_someone_in_charge_and_can_come_back() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let kids = person(root.path(), "kids");
    let claude = person(root.path(), "claude");
    meet(&ana, &kids, "Kids");
    meet(&ana, &claude, "Claude");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Test Group", "people": ["Kids", "Claude"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&kids, &claude] {
        wait("the offer arrives", 30, || {
            offers(d).iter().any(|o| o["name"] == "Test Group")
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    ask(
        &kids,
        json!({"cmd": "say", "group": g, "text": "hi claude"}),
    );
    wait("kids's message reaches claude through ana", 30, || {
        said(&claude, &g).contains(&"Kids: hi claude".to_owned())
    });
    ask(
        &claude,
        json!({"cmd": "say", "group": g, "text": "hi kids"}),
    );
    wait("and back", 30, || {
        said(&kids, &g).contains(&"Claude: hi kids".to_owned())
    });
    let member = |d: &Dev, name: &str| -> Value {
        let m = ask(d, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.into_iter()
            .find(|x| x["name"] == name)
            .unwrap_or_default()
    };
    // Kids sees Claude reached through Ana, and Ana directly
    let c = member(&kids, "Claude");
    assert_eq!(c["reach"], "through", "{c}");
    assert_eq!(c["through"], "Ana", "{c}");
    assert_eq!(c["reaches_you"], true, "{c}");
    assert_eq!(member(&kids, "Ana")["reach"], "contact");

    // What leaving would leave behind
    let l = ask(&ana, json!({"cmd": "group-leaving", "group": g}));
    assert_eq!(l["choose_admin"], true, "{l}");
    assert_eq!(l["admins"], json!([]), "{l}");
    let pairs = l["relayed_for"].as_array().unwrap();
    assert_eq!(pairs.len(), 1, "{l}");
    let mut two = [
        pairs[0]["a"].as_str().unwrap(),
        pairs[0]["b"].as_str().unwrap(),
    ];
    two.sort_unstable();
    assert_eq!(two, ["Claude", "Kids"], "{l}");

    // Refused: nobody would look after it
    let no = reply(&ana, &json!({"cmd": "group-leave", "group": g}));
    assert_eq!(no["ok"], false, "{no}");
    let why = no["error"].as_str().unwrap();
    assert!(why.contains("Who looks after Test Group?"), "{why}");
    // The apps show it as it is: no command; the command line adds its own.
    assert!(why.contains("to be its admins as you leave"), "{why}");
    assert!(!why.contains("--admin"), "{why}");
    let out = ana.try_cli(&["group", "leave", "Test Group"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--admin"));
    // With someone in charge, told whom her devices pass messages between
    let no = reply(
        &ana,
        &json!({"cmd": "group-leave", "group": g, "admins": ["Kids"]}),
    );
    assert_eq!(no["ok"], false, "{no}");
    let why = no["error"].as_str().unwrap();
    assert!(
        why.contains("Your devices have been passing messages between")
            && why.contains("neither has named a host in Test Group")
            && why.contains("They may not reach each other once you leave")
            && why.contains("Introduce them to each other first, or leave anyway.")
            && !why.contains("--anyway"),
        "{why}"
    );
    let out = ana.try_cli(&["group", "leave", "Test Group", "--admin", "Kids"]);
    assert!(!out.status.success());
    let printed = String::from_utf8_lossy(&out.stderr);
    assert!(
        printed.contains("or leave anyway (`--anyway`)"),
        "{printed}"
    );
    assert_eq!(member(&kids, "Ana")["left"], false, "nothing was written");
    let out = ana.cli(&[
        "group",
        "leave",
        "Test Group",
        "--admin",
        "Kids",
        "--anyway",
    ]);
    assert!(out.contains("Kids look after Test Group now"), "{out}");

    for d in [&kids, &claude] {
        wait("they see that ana left", 30, || {
            member(d, "Ana")["left"] == true
        });
    }
    wait("kids is its admin", 30, || {
        member(&kids, "You")["role"] == "admin"
    });
    // Each is told nothing connects them with the other, and the group's
    // conversation says so
    let c = member(&kids, "Claude");
    assert_eq!(c["reach"], "none", "{c}");
    assert_eq!(c["reaches_you"], false, "{c}");
    let k = member(&claude, "Kids");
    assert_eq!(k["reach"], "none", "{k}");
    let out = kids.cli(&["group", "messages", "Test Group"]);
    assert!(
        out.contains("You can't reach Claude right now: nobody in Test Group connects you."),
        "{out}"
    );
    let out = kids.cli(&["group", "members", "Test Group"]);
    assert!(out.contains("not reachable"), "{out}");

    // Ana, still its owner, comes back
    let listed = ask(&ana, json!({"cmd": "groups"}));
    let back = listed["rejoin"].as_array().cloned().unwrap_or_default();
    assert!(back.iter().any(|r| r["group"] == g.as_str()), "{listed}");
    let out = ana.cli(&["groups"]);
    assert!(out.contains("cardinal2 group rejoin"), "{out}");
    let out = ana.cli(&["group", "rejoin", "Test Group"]);
    assert!(out.contains("You are back in Test Group"), "{out}");
    for d in [&kids, &claude] {
        wait("they see ana back", 30, || {
            member(d, "Ana")["left"] == false
        });
    }
    assert_eq!(member(&kids, "Ana")["role"], "owner");
    ask(
        &kids,
        json!({"cmd": "say", "group": g, "text": "welcome back"}),
    );
    wait("ana reads it", 60, || {
        said(&ana, &g).contains(&"Kids: welcome back".to_owned())
    });
    wait("and claude, through her", 60, || {
        said(&claude, &g).contains(&"Kids: welcome back".to_owned())
    });
    assert_eq!(member(&claude, "Kids")["reach"], "through");
}

/// D89: a member who did not look after a group cannot add themselves
/// back to it once they leave.
#[test]
fn a_member_who_left_is_added_back_by_someone_else() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Pair", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || !offers(&bo).is_empty());
    ask(&bo, json!({"cmd": "group-join", "group": g}));
    // Bo is the only other: nobody else is left behind, and he links nobody
    let l = ask(&bo, json!({"cmd": "group-leaving", "group": g}));
    assert_eq!(l["choose_admin"], false, "{l}");
    assert_eq!(l["admins"], json!(["Ana"]), "{l}");
    ask(&bo, json!({"cmd": "group-leave", "group": g}));
    let no = reply(&bo, &json!({"cmd": "group-rejoin", "group": g}));
    assert_eq!(no["ok"], false, "{no}");
    assert!(
        no["error"]
            .as_str()
            .unwrap()
            .contains("only an owner or admin"),
        "{no}"
    );
    assert!(ask(&bo, json!({"cmd": "groups"}))["rejoin"]
        .as_array()
        .is_none_or(|r| r.is_empty()));
}

/// `group-rejoin` takes the group's id as bytes, as every request that
/// names a group does (`interface.md`, Types): a window sends the id it was
/// given.
#[test]
fn a_group_is_rejoined_by_its_id_as_bytes() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Pair", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || !offers(&bo).is_empty());
    ask(&bo, json!({"cmd": "group-join", "group": g}));
    let bytes = format!("\u{0}{g}");
    // still in it: said so, by the id as bytes
    let no = reply(&ana, &json!({"cmd": "group-rejoin", "group": bytes}));
    assert_eq!(no["ok"], false, "{no}");
    assert!(no["error"].as_str().unwrap().contains("already"), "{no}");
    ask(
        &ana,
        json!({"cmd": "group-leave", "group": g, "admins": ["Bo"]}),
    );
    // an id that is no group's is not taken for one
    let other = format!("\u{0}{}", "ab".repeat(32));
    let no = reply(&ana, &json!({"cmd": "group-rejoin", "group": other}));
    assert_eq!(no["ok"], false, "{no}");
    assert!(
        no["error"].as_str().unwrap().contains("there is no group"),
        "{no}"
    );
    let back = ask(&ana, json!({"cmd": "group-rejoin", "group": bytes}));
    assert_eq!(back["group"], g.as_str(), "{back}");
    assert_eq!(back["name"], "Pair", "{back}");
    assert!(ask(&ana, json!({"cmd": "groups"}))["rejoin"]
        .as_array()
        .is_none_or(|r| r.is_empty()));

    // Bo, whom she left in charge, comes back by the id as bytes too
    ask(&bo, json!({"cmd": "group-leave", "group": g}));
    let back = ask(&bo, json!({"cmd": "group-rejoin", "group": bytes}));
    assert_eq!(back["group"], g.as_str(), "{back}");
}

/// D162 (`spaces.md#holding-a-space`): joining always writes an entry. With
/// no host to name, it is one with no ops, which changes nothing in the
/// state: the others then see the person has joined, before they write
/// anything there, and nothing of the group's changes by it.
#[test]
fn joining_with_no_host_writes_an_entry_the_others_see() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    meet(&ana, &bo, "Bo");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    let bo_joined = || {
        let m = ask(&ana, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        all.iter()
            .any(|x| x["name"] == "Bo" && x["reach"].is_string())
    };
    wait("the offer arrives", 30, || !offers(&bo).is_empty());
    assert!(!bo_joined(), "only offered yet");
    ask(&bo, json!({"cmd": "group-join", "group": g}));
    wait("ana sees bo joined", 30, bo_joined);
    assert!(said(&ana, &g).is_empty(), "{:?}", said(&ana, &g));
}

/// The events a window opened now hears within `secs`: those kept while no
/// window watched first.
fn window_events(d: &Dev, secs: u64) -> Vec<Value> {
    let mut w = d.connect();
    w.set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let r = w.ask(&json!({"cmd": "watch", "window": true})).unwrap();
    assert_eq!(r["ok"], true, "{r}");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    let mut out = Vec::new();
    while std::time::Instant::now() < until {
        match w.event() {
            Ok(Some(e)) => out.push(e),
            Ok(None) => break,
            Err(_) => {}
        }
    }
    out
}

fn space_invitations(d: &Dev) -> Vec<Value> {
    ask(d, json!({"cmd": "space-invitations"}))["invitations"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// D324: two who share a group and are not each other's contacts become
/// contacts with one tap each. Ana makes a group of Bo and Cy, who know
/// her but not each other. Bo writes an invitation there for Cy: sealed to
/// Cy, so Ana, in the same group, can neither read nor use it. Cy is told
/// of it once; a second from Bo takes the first's place and tells him
/// nothing. He says no, which tells Bo nothing and leaves it listed; then
/// takes it up from the list, and the two are contacts, met through the
/// group, the invitation gone from the group.
#[test]
fn members_who_are_not_contacts_become_contacts_from_their_group() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Club", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            offers(d).iter().any(|o| o["name"] == "Club")
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    // Bo's device knows Cy, by the name Ana gave him there, once it holds
    // his log
    wait("bo can invite cy", 60, || {
        reply(
            &bo,
            &json!({"cmd": "space-invite", "space": g, "who": "Cy"}),
        )["ok"]
            == true
    });
    let mine = space_invitations(&bo);
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert_eq!(
        (&mine[0]["mine"], &mine[0]["name"], &mine[0]["space_name"]),
        (&json!(true), &json!("Cy"), &json!("Club")),
        "{mine:?}"
    );
    let first = mine[0]["id"].as_str().unwrap().to_owned();

    // Cy finds it, and is told once
    wait("cy finds it, and is told", 60, || {
        space_invitations(&cy)
            .first()
            .is_some_and(|i| i["told"].as_u64().is_some())
    });
    let his = space_invitations(&cy);
    assert_eq!(
        (&his[0]["mine"], &his[0]["name"], &his[0]["id"]),
        (&json!(false), &json!("Bo"), &json!(first)),
        "{his:?}"
    );
    assert!(his[0]["told"].as_u64().is_some(), "{his:?}");
    let told = window_events(&cy, 3);
    let invited: Vec<&Value> = told.iter().filter(|e| e["event"] == "invited").collect();
    assert_eq!(invited.len(), 1, "{told:?}");
    assert_eq!(
        (&invited[0]["name"], &invited[0]["space_name"]),
        (&json!("Bo"), &json!("Club")),
        "{told:?}"
    );

    // Ana, in the same group, can neither read it nor use it
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(space_invitations(&ana).is_empty());
    let no = reply(
        &ana,
        &json!({"cmd": "space-invitation-accept", "id": first}),
    );
    assert_eq!(no["ok"], false, "{no}");

    // a second from Bo takes the first's place, and tells Cy nothing
    let second = ask(&bo, json!({"cmd": "space-invite", "space": g, "who": "Cy"}))["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(second, first);
    let mine = space_invitations(&bo);
    assert_eq!(mine.len(), 1, "the older one is withdrawn: {mine:?}");
    assert_eq!(mine[0]["id"], second.as_str());
    wait("cy has the newer one", 60, || {
        space_invitations(&cy)
            .iter()
            .any(|i| i["id"] == second.as_str())
    });
    assert_eq!(space_invitations(&cy).len(), 1);
    let told = window_events(&cy, 3);
    assert!(
        !told.iter().any(|e| e["event"] == "invited"),
        "told twice: {told:?}"
    );

    // he says no: it stays listed, declined, and Bo sees nothing of it
    ask(
        &cy,
        json!({"cmd": "space-invitation-decline", "id": second}),
    );
    let his = space_invitations(&cy);
    assert_eq!(his.len(), 1, "{his:?}");
    assert_eq!(his[0]["declined"], true, "{his:?}");
    let mine = space_invitations(&bo);
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(mine[0]["declined"].is_null(), "{mine:?}");

    // and takes it up from the list after all: one tap
    let r = ask(
        &cy,
        json!({"cmd": "space-invitation-accept", "id": second, "name": "Bo"}),
    );
    assert_eq!(r["name"], "Bo", "{r}");
    wait("bo lists cy", 60, || {
        ask(&bo, json!({"cmd": "contacts"}))["contacts"]
            .as_array()
            .is_some_and(|all| all.len() == 2)
    });
    assert!(cy.cli(&["contacts"]).contains("Bo"));
    // met through the group, on both sides
    let met = ask(&cy, json!({"cmd": "names", "who": "Bo"}))["met"].clone();
    assert_eq!(
        (&met["how"], &met["group"]),
        (&json!("their invitation"), &json!("Club")),
        "{met}"
    );
    let cy_id = cy.status()["identity"].as_str().unwrap().to_owned();
    let met = ask(&bo, json!({"cmd": "names", "who": &cy_id[..16]}))["met"].clone();
    assert_eq!(
        (&met["how"], &met["group"]),
        (&json!("your invitation"), &json!("Club")),
        "{met}"
    );
    // used, it is gone from both lists, and from the group
    wait("the invitation is gone", 60, || {
        space_invitations(&bo).is_empty() && space_invitations(&cy).is_empty()
    });
}

/// A group's messages here, one the owner took down as `(who: removed)`.
fn shown(d: &Dev, group: &str) -> Vec<String> {
    let r = reply(d, &json!({"cmd": "messages", "group": group}));
    let all = r["messages"].as_array().cloned().unwrap_or_default();
    all.iter()
        .map(|m| {
            let from = m["from"].as_str().unwrap_or("You");
            if m["taken_down"] == true {
                assert_eq!(m["text"], "", "{m}");
                assert_eq!(m["attachments"], json!([]), "{m}");
                assert_eq!(m["reactions"], json!([]), "{m}");
                return format!("({from}: removed)");
            }
            format!("{from}: {}", m["text"].as_str().unwrap_or(""))
        })
        .collect()
}

/// The names in the group's folder here.
fn in_folder(d: &Dev, group: &str) -> Vec<String> {
    let r = reply(
        d,
        &json!({"cmd": "files", "path": format!("Groups/{group}")}),
    );
    if r["ok"] != true {
        return vec!["(not here)".into()];
    }
    let all = r["files"].as_array().cloned().unwrap_or_default();
    let names = all.iter().map(|e| e["name"].as_str().unwrap_or(""));
    names.map(str::to_owned).collect()
}

/// D335 (`state.md#what-the-owner-takes-down`): Bo posts a picture of Cy,
/// and Ana, whose group it is, removes it. Everyone sees that she did, and
/// not the message, its picture or the copy in the group's folder. Bo, who
/// had not heard of it, edits it and tries to put it back: it stays away,
/// for one added later and in the groups that replace this one too. Only
/// Ana puts it back.
#[test]
fn the_owner_removes_a_message_for_everyone() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = person(root.path(), "ana");
    let mut bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&ana, &bo, "Bo");
    meet(&ana, &cy, "Cy");
    let made = ask(
        &ana,
        json!({"cmd": "group-create", "name": "Family", "people": ["Bo", "Cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            offers(d).iter().any(|o| o["name"] == "Family")
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    ask(&cy, json!({"cmd": "say", "group": g, "text": "hello"}));
    wait("bo reads cy", 30, || {
        shown(&bo, &g).contains(&"Cy: hello".to_owned())
    });
    let photo = root.path().join("cy.jpg");
    std::fs::write(&photo, vec![7u8; 200_000]).unwrap();
    ask(
        &bo,
        json!({"cmd": "say", "group": g, "text": "look at Cy", "attach": [photo]}),
    );
    for d in [&ana, &cy] {
        wait("bo's picture arrives", 30, || {
            shown(d, &g).contains(&"Bo: look at Cy".to_owned())
                && in_folder(d, "Family") == ["cy.jpg"]
        });
    }
    let all = ask(&ana, json!({"cmd": "messages", "group": g}));
    let all = all["messages"].as_array().unwrap().clone();
    let id = |text: &str| {
        let m = all.iter().find(|m| m["text"] == text).unwrap();
        m["id"].as_str().unwrap().to_owned()
    };
    let (picture, hello) = (id("look at Cy"), id("hello"));
    ask(
        &cy,
        json!({"cmd": "react", "group": g, "id": picture, "text": "!"}),
    );
    wait("ana sees cy's reaction", 30, || {
        let r = ask(&ana, json!({"cmd": "messages", "group": g}));
        let all = r["messages"].as_array().unwrap().clone();
        all.iter().any(|m| m["reactions"][0]["text"] == "!")
    });
    let delete = |d: &Dev, group: &str, id: &str, back: bool| {
        let mut req = json!({"cmd": "delete-message", "group": group, "id": id});
        if back {
            req["back"] = json!(true);
        }
        reply(d, &req)
    };
    let refused = |r: Value, why: &str| {
        assert_eq!(r["ok"], false, "{r}");
        assert!(r["error"].as_str().unwrap().contains(why), "{r}");
    };
    // Nobody but the owner removes what someone else wrote, and there is
    // nothing to put back yet.
    refused(delete(&cy, &g, &picture, false), "only what you wrote");
    refused(delete(&cy, &g, &picture, true), "only by them");
    refused(delete(&ana, &g, &picture, true), "not removed");
    refused(
        reply(
            &ana,
            &json!({"cmd": "delete-message", "who": "Bo", "id": picture, "back": true}),
        ),
        "only what the owner of a group",
    );

    // Bo is away as Ana removes it, and hears nothing of it.
    bo.stop();
    assert_eq!(delete(&ana, &g, &picture, false)["ok"], true);
    refused(delete(&ana, &g, &picture, false), "already");
    for d in [&ana, &cy] {
        wait("it is gone for those there", 30, || {
            shown(d, &g).last().unwrap() == "(Bo: removed)" && in_folder(d, "Family").is_empty()
        });
    }
    let printed = cy.cli(&["group", "messages", "Family"]);
    assert!(
        printed.contains("Ana removed a message from Bo"),
        "{printed}"
    );
    assert!(!printed.contains("look at Cy"), "{printed}");
    // it is not what the group is listed by
    assert_eq!(listed(&cy, "Family").unwrap()["last"]["text"], "hello");
    // and nothing is done with it any more
    for req in [
        json!({"cmd": "react", "group": g, "id": picture, "text": "+"}),
        json!({"cmd": "say", "group": g, "text": "why", "reply_to": picture}),
        json!({"cmd": "save-attachment", "group": g, "id": picture, "index": 0,
               "to": root.path().join("no.jpg")}),
    ] {
        refused(reply(&cy, &req), "owner removed that message");
    }
    ana.stop();
    bo.start_with(&["--no-mount"]);
    assert_eq!(shown(&bo, &g).last().unwrap(), "You: look at Cy");
    ask(
        &bo,
        json!({"cmd": "edit-message", "group": g, "id": picture, "text": "look at Cy!"}),
    );
    ana.start_with(&["--no-mount"]);
    for (d, who) in [(&ana, "Bo"), (&bo, "You"), (&cy, "Bo")] {
        wait("bo's edit does not bring it back", 60, || {
            shown(d, &g).last().unwrap() == &format!("({who}: removed)")
        });
    }
    refused(delete(&bo, &g, &picture, true), "only by them");
    refused(
        reply(
            &bo,
            &json!({"cmd": "edit-message", "group": g, "id": picture, "text": "again"}),
        ),
        "owner removed that message",
    );
    // Ana's own message, and Cy's to remove
    refused(delete(&bo, &g, &hello, false), "only what you wrote");

    // The group that takes its place without Cy has it removed, for Dan,
    // who came after, too.
    let out = ask(
        &ana,
        json!({"cmd": "group-remove", "group": g, "who": "Cy"}),
    );
    let g2 = out["group"].as_str().unwrap().to_owned();
    let dan = person(root.path(), "dan");
    meet(&ana, &dan, "Dan");
    ask(
        &ana,
        json!({"cmd": "group-add", "group": g2, "people": ["Dan"]}),
    );
    wait("dan is offered it", 30, || {
        offers(&dan).iter().any(|o| o["name"] == "Family")
    });
    ask(&dan, json!({"cmd": "group-join", "group": g2}));
    wait("bo follows", 60, || {
        listed(&bo, "Family").is_some_and(|x| x["group"] == g2.as_str())
    });
    wait(
        "dan sees that something was removed, and not what",
        60,
        || shown(&dan, &g2) == ["Cy: hello", "(Bo: removed)"],
    );
    assert!(in_folder(&dan, "Family").is_empty());
    assert_eq!(shown(&bo, &g2), ["Cy: hello", "(You: removed)"]);

    // Ana puts it back, as Bo had left it, with its picture.
    assert_eq!(delete(&ana, &g2, &picture, true)["ok"], true);
    for d in [&ana, &dan] {
        wait("it is back", 30, || {
            shown(d, &g2) == ["Cy: hello", "Bo: look at Cy!"]
                && in_folder(d, "Family") == ["cy.jpg"]
        });
    }
    let kept = root.path().join("kept.jpg");
    wait("dan gets the picture", 30, || {
        let req =
            json!({"cmd": "save-attachment", "group": g2, "id": picture, "index": 0, "to": kept});
        reply(&dan, &req)["ok"] == true
    });
    assert_eq!(std::fs::read(&kept).unwrap(), vec![7u8; 200_000]);
}
