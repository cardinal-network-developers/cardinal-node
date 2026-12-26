//! Guardians (`identity.md#guardians`, D77): a person names some of the
//! people they trust, who are told by their own devices and nobody else is;
//! and when the person loses every admin device and the words, a threshold
//! of them, after checking with the person and waiting, give the identity
//! back to a new device. The new device meets each guardian through a
//! recovery helper, an identity of its own, by an invitation naming whom it
//! recovers; the helper carries the `recover` and the guardians' acts
//! between them, so guardians who are strangers see each other's.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::time::Duration;

use common::*;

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

/// Someone with one device.
fn person(root: &std::path::Path, name: &'static str) -> Dev {
    person_with(root, name, &[])
}

/// Someone with one device, whose service runs with `env`.
fn person_with(root: &std::path::Path, name: &'static str, env: &[(&str, &str)]) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.env
        .extend(env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    d
}

/// `from` invites `to`, who accepts, calling them `as_name`.
fn meet(from: &Dev, to: &Dev, as_name: &str) {
    let at = format!("127.0.0.1:{}", from.port);
    let code = from.cli(&["invite", "--address", &at, "--name", as_name]);
    to.cli(&["accept", code.trim()]);
    wait("they know each other", 20, || {
        from.cli(&["contacts"]).contains(to.name)
    });
}

/// Each of `gs` accepts guarding `who`'s person, Ana: their device makes a
/// persona for it (D79), and writes it in the relationship.
fn accept_guarding(gs: &[&Dev]) {
    for g in gs {
        let o = g.cli(&["guarding", "accept", "Ana"]);
        assert!(o.contains("accepted"), "{o}");
    }
}

/// `who` asks each of `gs` to guard them, and each, shown the request,
/// accepts it.
fn ask_and_accept(who: &Dev, gs: &[&Dev]) {
    for g in gs {
        who.cli(&["guardians", "ask", g.name]);
        wait("the request is shown", 30, || {
            g.cli(&["guarding"])
                .contains("asked you to be their guardian")
        });
    }
    accept_guarding(gs);
}

/// `who`'s guardians `gs`, in touch with them as contacts, hold their
/// account, sealed.
///
/// The copy comes over a session as contacts, at the next sync with a
/// device that has one: each wait says something again every few seconds,
/// which turns `who` to the guardian, so that it is the copy arriving that
/// is waited for, however loaded the machine, and not a time; the bound is
/// past a periodic resync (180 s) in case nothing else does it.
fn hold_account(who: &Dev, gs: &[&Dev]) {
    for g in gs {
        let mut said = std::time::Instant::now();
        who.cli(&["say", g.name, "you guard me now"]);
        wait("the guardian holds the account", 240, || {
            if said.elapsed() > std::time::Duration::from_secs(5) {
                who.cli(&["say", g.name, "you guard me now"]);
                said = std::time::Instant::now();
            }
            g.cli(&["guarding"])
                .contains("sealed copy of their account")
        });
    }
}

/// Names guardians on `who`, once each has accepted and their persona has
/// reached `who`, with the words on standard input.
fn name_accepted(who: &Dev, words: &str, args: &[&str]) -> std::process::Output {
    let mut last = None;
    wait("the guardians' personas reach the person", 30, || {
        let o = name_guardians(who, words, args);
        let ok = o.status.success();
        last = Some(o);
        ok
    });
    last.unwrap()
}

/// Names guardians on `who`, with the words on standard input.
fn name_guardians(who: &Dev, words: &str, args: &[&str]) -> std::process::Output {
    let mut a = vec!["guardians", "set"];
    a.extend_from_slice(args);
    who.cli_input(&a, words)
}

fn out(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// The fingerprint `cardinal2 recover start` printed: five words on a line
/// of their own.
fn fingerprint_from(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| {
            let w: Vec<&str> = l.split(' ').collect();
            w.len() == 5 && w.iter().all(|w| w.chars().all(|c| c.is_ascii_lowercase()))
        })
        .unwrap_or_else(|| panic!("no fingerprint in {s}"))
        .to_owned()
}

/// The first invitation in what a command printed.
fn code_in(o: &str) -> String {
    o.lines()
        .map(str::trim)
        .find(|l| l.starts_with("cardinal:"))
        .unwrap_or_else(|| panic!("no invitation in {o}"))
        .to_owned()
}

/// The recovery invitation `g` makes for `who`'s new device.
fn recovery_invitation(g: &Dev, who: &str) -> String {
    // the persona's, at the address its own service listens on
    code_in(&g.cli(&["guarding", "invite", who]))
}

/// `cardinal2 guarding VERB Ana FINGERPRINT --yes` on `g`.
fn guarding(g: &Dev, verb: &str, fp: &str) -> std::process::Output {
    let mut a = vec!["guarding", verb, "Ana"];
    a.extend(fp.split(' '));
    if verb != "never" {
        a.push("--yes");
    }
    g.try_cli(&a)
}

/// A fresh device, with no identity yet.
fn new_device(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d
}

/// Endorses, waits, and confirms on each of `gs`.
fn endorse_and_confirm(gs: &[&Dev], fp: &str) {
    for g in gs {
        let o = guarding(g, "endorse", fp);
        assert!(o.status.success(), "{}", out(&o));
        // the warning comes first, in plain words
        assert!(out(&o).contains("safest done in person"), "{}", out(&o));
    }
    for g in gs {
        wait("the guardian sees the threshold", 60, || {
            g.cli(&["guarding"]).contains("pending")
        });
    }
    for g in gs {
        wait("the guardian's wait is over", 60, || {
            guarding(g, "confirm", fp).status.success()
        });
    }
}

#[test]
fn guardians_are_named_and_only_they_know() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    meet(&ana, &bo, "Ana");
    meet(&ana, &cy, "Ana");
    meet(&ana, &di, "Ana");

    assert!(ana.cli(&["guardians"]).contains("no guardians"));
    // A guardian is a contact; and a majority must agree.
    let o = name_guardians(&ana, &words, &["bo", "nobody"]);
    assert!(
        !o.status.success() && out(&o).contains("No contact"),
        "{}",
        out(&o)
    );
    let o = name_guardians(&ana, &words, &["bo", "cy", "--threshold", "1"]);
    assert!(
        !o.status.success() && out(&o).contains("more than half"),
        "{}",
        out(&o)
    );
    // A guardian is named only once they accepted, through a persona.
    let o = name_guardians(&ana, &words, &["bo", "cy"]);
    assert!(
        !o.status.success() && out(&o).contains("must accept being your guardian"),
        "{}",
        out(&o)
    );
    // D283: each list of people comes with their ids, in the same order,
    // and the one asked accepts the one who asked by id
    let contact_ids = |d: &Dev| -> Vec<(String, String)> {
        let v = ask(d, serde_json::json!({"cmd": "contacts"}));
        let all = v["contacts"].as_array().cloned().unwrap_or_default();
        all.iter()
            .map(|c| {
                let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
                (s("name"), s("identity"))
            })
            .collect()
    };
    let paired = |v: &serde_json::Value, names: &str, ids: &str| -> Vec<(String, String)> {
        let list = |k: &str| -> Vec<String> {
            let all = v[k].as_array().cloned().unwrap_or_default();
            all.iter()
                .map(|x| x.as_str().unwrap_or_default().to_owned())
                .collect()
        };
        let (n, i) = (list(names), list(ids));
        assert_eq!(n.len(), i.len(), "{names} and {ids}: {v}");
        n.into_iter().zip(i).collect()
    };
    let anas = contact_ids(&ana);
    let id_of = |name: &str| anas.iter().find(|(n, _)| n == name).unwrap().1.clone();
    for g in [&bo, &cy] {
        ana.cli(&["guardians", "ask", g.name]);
        wait("the request is shown", 30, || {
            g.cli(&["guarding"])
                .contains("asked you to be their guardian")
        });
    }
    let shown = ask(&ana, serde_json::json!({"cmd": "guardians"}));
    let mut asked = paired(&shown, "asked", "asked_ids");
    asked.sort();
    assert_eq!(
        asked,
        [("bo".into(), id_of("bo")), ("cy".into(), id_of("cy"))],
        "{shown}"
    );
    let ana_at_bo = contact_ids(&bo)[0].1.clone();
    let shown = ask(&bo, serde_json::json!({"cmd": "guarding"}));
    assert_eq!(
        paired(&shown, "asked", "asked_ids"),
        [("Ana".to_owned(), ana_at_bo.clone())],
        "{shown}"
    );
    let by_id = format!("\u{0}{ana_at_bo}");
    ask(
        &bo,
        serde_json::json!({"cmd": "guarding-accept", "who": by_id}),
    );
    accept_guarding(&[&cy]);
    assert!(!bo.cli(&["guarding"]).contains("asked you to be"));
    // ana sees who is ready to be named
    wait("ana sees them ready", 60, || {
        let shown = ana.cli(&["guardians"]);
        shown
            .lines()
            .find(|l| l.starts_with("Ready to be named"))
            .is_some_and(|l| l.contains("bo") && l.contains("cy"))
    });
    let shown = ask(&ana, serde_json::json!({"cmd": "guardians"}));
    let mut ready = paired(&shown, "ready", "ready_ids");
    ready.sort();
    assert_eq!(
        ready,
        [("bo".into(), id_of("bo")), ("cy".into(), id_of("cy"))],
        "{shown}"
    );
    wait("bo shows the acceptance", 10, || {
        bo.cli(&["guarding"]).contains("accepted guarding Ana")
    });
    // The first guardians take the words.
    let o = name_guardians(&ana, "", &["bo", "cy"]);
    assert!(!o.status.success(), "{}", out(&o));
    let o = name_accepted(&ana, &words, &["bo", "cy", "--delay", "3d"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("Your guardians are bo, cy"), "{}", out(&o));

    let shown = ana.cli(&["guardians"]);
    assert!(shown.contains("2 of your 2 guardians"), "{shown}");
    assert!(shown.contains("3 days"), "{shown}");
    assert!(shown.contains("Guardians: bo, cy"), "{shown}");
    let shown = ask(&ana, serde_json::json!({"cmd": "guardians"}));
    assert_eq!(
        paired(&shown, "names", "ids"),
        [("bo".into(), id_of("bo")), ("cy".into(), id_of("cy"))],
        "{shown}"
    );

    // Each guardian's device finds out from ana's log; di is not one.
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(di.cli(&["guarding"]).contains("You guard nobody"));
    // Nobody but a guardian can invite her new device.
    let o = di.try_cli(&["guarding", "invite", "Ana"]);
    assert!(
        !o.status.success() && out(&o).contains("do not guard"),
        "{}",
        out(&o)
    );

    // Ana keeps working: a new key came with the guardians, and her
    // contacts still hear her.
    ana.cli(&["say", "di", "still here"]);
    wait("di reads it", 30, || {
        di.cli(&["messages", "Ana"]).contains("still here")
    });
}

/// A person with a laptop and a host loses the laptop and the words. Their
/// guardians give the identity back to a new device, which keeps none of
/// the old devices, host included, and lists them to pair again. A
/// guardian is warned in plain words before endorsing, however they name
/// the person.
#[test]
fn guardians_give_an_identity_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    // Ana: a laptop, her admin device, and a host at home.
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let id = laptop.status()["identity"].as_str().unwrap().to_owned();
    let nuc = Dev::new(root.path(), "nuc", free_port());
    let mut nuc = nuc;
    nuc.start();
    pair(&laptop, &nuc);
    let at = format!("127.0.0.1:{}", nuc.port);
    // the account comes just after the pairing, over a session of its own
    wait("the host takes its place", 30, || {
        nuc.try_cli(&["host", "--address", &at]).status.success()
    });
    // the keys of her devices, as `devices` shows them
    let devices = laptop.cli(&["devices"]);
    let key_of = |name: &str| -> String {
        devices
            .lines()
            .find(|l| l.contains(name))
            .and_then(|l| l.rsplit_once('[')?.1.strip_suffix(']').map(str::to_owned))
            .unwrap_or_else(|| panic!("no {name} in {devices}"))
    };
    let (laptop_key, nuc_key) = (key_of("laptop"), key_of("nuc"));

    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    for g in [&bo, &cy, &di] {
        meet(&laptop, g, "Ana");
    }
    accept_guarding(&[&bo, &cy, &di]);
    let o = name_accepted(
        &laptop,
        &words,
        &["bo", "cy", "di", "--threshold", "2", "--delay", "6s"],
    );
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy, &di] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 3 guardians")
        });
    }
    wait("the host has the guardians' policy", 30, || {
        nuc.cli(&["guardians"]).contains("2 of your 3 guardians")
    });
    hold_account(&laptop, &[&bo, &cy]);
    laptop.stop();
    drop(laptop);

    // A new device, with no sheet. Bo's invitation meets bo, cy's cy.
    let new = new_device(root.path(), "new");
    let o = new.try_cli(&["recover", "finish"]);
    assert!(
        !o.status.success() && out(&o).contains("No recovery is under way"),
        "{}",
        out(&o)
    );
    let started = new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]);
    let fp = fingerprint_from(&started);
    // asked for on bo's proposal, once bo's device carried her log
    wait("the recovery is asked for", 30, || {
        new.cli(&["recover"]).contains("in touch:")
    });
    // said as it is asked for, just after the first is in touch
    wait("the log says whose devices go", 30, || {
        new.log().contains("removing all 2 of the person's devices")
    });
    assert!(
        new.cli(&["recover"])
            .contains("removes your 2 other device(s)"),
        "{}",
        new.cli(&["recover"])
    );
    let again = new.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    assert_eq!(fingerprint_from(&again), fp);
    assert!(new.cli(&["recover"]).contains(&fp));
    // The relationship is no contact on a guardian's devices.
    wait("cy's device shows the recovery", 30, || {
        cy.cli(&["guarding"]).contains(&fp)
    });
    assert!(!bo.cli(&["contacts"]).to_lowercase().contains("recovery"));

    // Ana's host warns of it.
    wait("the host shows the recovery", 30, || {
        nuc.cli(&["guardians"])
            .contains(&format!("fingerprint \"{fp}\""))
    });

    // The warning comes first however the guardian names the person, and
    // nothing is done without going on.
    let ana_id: String = bo
        .cli(&["contacts"])
        .lines()
        .find(|l| l.starts_with("Ana"))
        .and_then(|l| l.rsplit_once('[')?.1.strip_suffix(']').map(str::to_owned))
        .expect("ana's id in the contacts");
    let mut a = vec!["guarding", "endorse", ana_id.as_str()];
    a.extend(fp.split(' '));
    let o = bo.cli_input(&a, "no\n");
    assert!(
        !o.status.success() && out(&o).contains("safest done in person"),
        "{}",
        out(&o)
    );
    assert!(!bo.cli(&["guarding"]).contains("you endorsed"));
    // A fingerprint that does not match is refused: someone else may be
    // asking.
    let o = guarding(&bo, "endorse", "abandon ability able about above");
    assert!(
        !o.status.success() && out(&o).contains("not the fingerprint"),
        "{}",
        out(&o)
    );
    // Confirming before enough have endorsed is refused.
    let o = guarding(&bo, "confirm", &fp);
    assert!(
        !o.status.success() && out(&o).contains("endorsed"),
        "{}",
        out(&o)
    );
    // Typed as it is read out: case and four letters a word.
    let short: Vec<String> = fp
        .split(' ')
        .map(|w| w[..w.len().min(4)].to_uppercase())
        .collect();
    let o = guarding(&bo, "endorse", &short.join(" "));
    assert!(o.status.success(), "{}", out(&o));
    let o = guarding(&cy, "endorse", &fp);
    assert!(o.status.success(), "{}", out(&o));
    wait("bo sees the threshold", 30, || {
        bo.cli(&["guarding"]).contains("pending")
    });
    let o = guarding(&bo, "confirm", &fp);
    assert!(
        !o.status.success() && out(&o).contains("wait is not over"),
        "{}",
        out(&o)
    );
    // Not yet.
    let o = new.try_cli(&["recover", "finish"]);
    assert!(
        !o.status.success() && out(&o).contains("not all confirmed"),
        "{}",
        out(&o)
    );
    for g in [&bo, &cy] {
        wait("the guardian's wait is over", 30, || {
            guarding(g, "confirm", &fp).status.success()
        });
    }

    let mut finished = None;
    wait("the new device recovers", 60, || {
        let o = new.try_cli(&["recover", "finish"]);
        if o.status.success() {
            finished = Some(String::from_utf8_lossy(&o.stdout).into_owned());
        }
        o.status.success()
    });
    let finished = finished.unwrap();
    assert!(
        finished.contains("from what your guardians hold"),
        "{finished}"
    );
    // Every old device is to be paired again, the host too.
    assert!(
        finished.contains("Pair your other devices again"),
        "{finished}"
    );
    for k in [&laptop_key, &nuc_key] {
        assert!(finished.contains(k.as_str()), "{k} in {finished}");
    }
    let new_words = words_from(&finished);
    assert_ne!(new_words, words);
    assert!(!new.home.join("recovery-helper").exists());
    assert_eq!(new.status()["identity"].as_str(), Some(id.as_str()));
    // None of the old devices is the identity's now.
    let devices = new.cli(&["devices"]);
    assert!(!devices.contains(&laptop_key), "{devices}");
    assert!(!devices.contains(&nuc_key), "{devices}");
    // and `recover` still lists them, to pair again
    assert!(new.cli(&["recover"]).contains(&nuc_key));
    // No group change was confirmed before the loss: none is listed to
    // undo (D84), and one that is not listed cannot be undone or dismissed.
    let r = ask(&new, serde_json::json!({"cmd": "recover"}));
    assert_eq!(r["kept_changes"], serde_json::json!([]), "{r}");
    let fake = "ab".repeat(32);
    let o = reply(
        &new,
        &serde_json::json!({"cmd": "recover-undo", "to": fake}),
    );
    assert_eq!(o["ok"], false, "{o}");
    assert!(
        o["error"]
            .as_str()
            .unwrap()
            .contains("not a change a lost device of yours"),
        "{o}"
    );
    let o = reply(
        &new,
        &serde_json::json!({"cmd": "recover-kept-seen", "to": [fake]}),
    );
    assert_eq!(o["ok"], false, "{o}");
    let o = ask(
        &new,
        serde_json::json!({"cmd": "recover-kept-seen", "to": []}),
    );
    assert_eq!(o["kept_changes"], serde_json::json!([]), "{o}");
    // The new words are the identity's: the old ones are not.
    let o = new.cli_input(&["recovery", "check"], &words);
    assert!(!o.status.success(), "{}", out(&o));
    let o = new.cli_input(&["recovery", "check"], &new_words);
    assert!(o.status.success(), "{}", out(&o));
}

/// A person with no host and no device left, guarded by two people who do
/// not know each other: each sees the other's endorsement only through the
/// new device, and the identity comes back from what they hold.
#[test]
fn strangers_recover_a_person_with_no_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let id = laptop.status()["identity"].as_str().unwrap().to_owned();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
        // and, once the two are in touch as contacts, holds her account,
        // sealed
        laptop.cli(&["say", g.name, "you guard me now"]);
        wait("the guardian holds her account", 60, || {
            g.cli(&["guarding"])
                .contains("sealed copy of their account")
        });
    }
    // Bo writes twice; she reads the first, and her marker says so
    // (D237: her journal holds the position, her marker is a courtesy)
    let unread_from = |d: &Dev, who: &str| -> Option<u64> {
        let all = ask(d, serde_json::json!({"cmd": "conversations"}));
        let all = all["conversations"].as_array()?.clone();
        let c = all.into_iter().find(|c| c["name"] == who)?;
        c["unread"].as_u64()
    };
    bo.cli(&["say", "Ana", "read this"]);
    wait("bo's first arrives", 30, || {
        unread_from(&laptop, "bo") == Some(1)
    });
    let r = ask(
        &laptop,
        serde_json::json!({"cmd": "mark-read", "who": "bo"}),
    );
    assert_eq!(
        (&r["marked"], &r["kept"]),
        (&serde_json::json!(true), &serde_json::json!(true)),
        "{r}"
    );
    bo.cli(&["say", "Ana", "not this"]);
    wait("bo's second arrives", 30, || {
        unread_from(&laptop, "bo") == Some(1)
    });
    let journal_of = |d: &Dev| -> Vec<String> {
        let spaces = d.status()["spaces"].as_array().cloned().unwrap_or_default();
        spaces
            .into_iter()
            .filter(|s| s["kind"] == "journal")
            .filter_map(|s| s["id"].as_str().map(str::to_owned))
            .collect()
    };
    let old_journal = journal_of(&laptop);
    assert_eq!(old_journal.len(), 1, "a journal with the account");
    laptop.stop();
    drop(laptop);

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    new.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    for g in [&bo, &cy] {
        wait("the guardian sees the recovery", 30, || {
            g.cli(&["guarding"]).contains(&fp)
        });
    }
    // Strangers they stay.
    assert!(!bo.cli(&["contacts"]).contains("cy"));
    assert!(!cy.cli(&["contacts"]).contains("bo"));
    endorse_and_confirm(&[&bo, &cy], &fp);
    wait(
        "the new device sees it in effect, its account given back",
        60,
        || new.cli(&["recover"]).contains("your account among it"),
    );
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    let finished = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        finished.contains("from what your guardians hold"),
        "{finished}"
    );
    let new_words = words_from(&finished);
    assert!(!new.home.join("recovery-helper").exists());
    // The same identity, on this device, with new words.
    assert_eq!(new.status()["identity"].as_str(), Some(id.as_str()));
    // and the whole id, beside the short one
    let full = new.status()["identity_id"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    assert!(full.len() == 64 && full.starts_with(&id), "{full}");
    let o = new.cli_input(&["recovery", "check"], &new_words);
    assert!(o.status.success(), "{}", out(&o));
    let o = new.cli_input(&["recovery", "check"], &words);
    assert!(!o.status.success(), "{}", out(&o));
    // The account came back from the guardians, sealed, with no host: her
    // contacts are hers again, and so are her relationships with them.
    assert!(finished.contains("your account, contacts"), "{finished}");
    wait("her contacts are back", 30, || {
        let c = new.cli(&["contacts"]);
        c.contains("bo") && c.contains("cy")
    });
    // and the old laptop is listed, to pair again, by the name she gave it
    assert!(finished.contains("laptop"), "{finished}");
    // No host held her journal, and no guardian or contact does: an empty
    // one is started in its place. Her read positions start from her own
    // markers, which came back with her relationships (D238), and count
    // once she has reviewed what her lost laptop wrote there (D212): Bo's
    // first message read, his second not.
    let journal = journal_of(&new);
    assert_eq!(journal.len(), 1, "one journal, held: {journal:?}");
    assert_ne!(journal, old_journal, "a new one");
    // What the lost laptop wrote waits for her review, and the count of
    // spaces waiting is shown until it is none (D243).
    wait("reviews wait", 60, || {
        new.status()["reviews_waiting"].as_u64().unwrap_or(0) >= 1
    });
    // Until she reviews, her marker, which the lost laptop wrote, seeds
    // nothing: both of bo's messages count unread (D245).
    wait("both unread before the review", 60, || {
        unread_from(&new, "bo") == Some(2)
    });
    let mut unread = None;
    wait("bo's second is unread, the first read", 90, || {
        review_all(&new);
        unread = unread_from(&new, "bo");
        unread == Some(1)
    });
    assert_eq!(unread, Some(1));
    wait("no review waits", 60, || {
        review_all(&new);
        new.status()["reviews_waiting"] == 0
    });
    let r = ask(&new, serde_json::json!({"cmd": "mark-read", "who": "bo"}));
    assert_eq!(r["kept"], true, "{r}");
    assert_eq!(unread_from(&new, "bo"), Some(0));
    // The guardians see it done; their personas stay to confirm the
    // change of guardians that follows.
    for g in [&bo, &cy] {
        wait("the guardian sees it done", 30, || {
            g.cli(&["guarding"]).contains(": done")
        });
    }
}

/// Nobody finds guardians by asking: an invitation the new device makes,
/// taken to someone who is not a guardian, gets nothing back, and their
/// device tells them why. A guardian's device answers it.
#[test]
fn a_recovery_invitation_to_someone_who_is_not_a_guardian_gets_nothing_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    for g in [&bo, &cy, &di] {
        meet(&laptop, g, "Ana");
    }
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    hold_account(&laptop, &[&bo, &cy]);
    laptop.stop();
    drop(laptop);

    let new = new_device(root.path(), "new");
    new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]);
    wait("bo is in touch", 30, || {
        new.cli(&["recover"]).contains("1 guardian(s) in touch")
    });
    // The new device's own invitation, for whoever is with the person.
    let code = code_in(&new.cli(&["recover", "invite"]));
    let o = di.try_cli(&["accept", &code]);
    assert!(
        !o.status.success() && out(&o).contains("not one of their guardians"),
        "{}",
        out(&o)
    );
    assert!(out(&o).contains("Nothing was sent back"), "{}", out(&o));
    std::thread::sleep(Duration::from_secs(3));
    assert!(new.cli(&["recover"]).contains("1 guardian(s) in touch"));
    assert!(!di.cli(&["contacts"]).to_lowercase().contains("recovery"));
    // Cy is a guardian: the same invitation meets cy.
    let o = cy.try_cli(&["accept", &code]);
    assert!(
        o.status.success() && out(&o).contains("recovery for Ana"),
        "{}",
        out(&o)
    );
    wait("cy is in touch", 30, || {
        new.cli(&["recover"]).contains("2 guardian(s) in touch")
    });
    let fp = fingerprint_from(&new.cli(&["recover", "start"]));
    wait("cy sees the recovery", 30, || {
        cy.cli(&["guarding"]).contains(&fp)
    });
    // Through to the end, cy over the new device's invitation alone.
    endorse_and_confirm(&[&bo, &cy], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("your account, contacts"), "{}", out(&o));
}

/// A person changes their guardians: each new one, asked, accepts with a
/// fresh persona; the guardians in office confirm the change after the
/// wait; then the new ones hold the account, and the personas no policy
/// names are burned.
#[test]
fn guardians_change_with_the_guardians_consent() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    for g in [&bo, &cy, &di] {
        meet(&ana, g, "Ana");
    }
    ask_and_accept(&ana, &[&bo, &cy]);
    let o = name_accepted(&ana, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    // A persona named before is never named again.
    let o = name_guardians(&ana, "", &["bo", "di"]);
    assert!(
        !o.status.success() && out(&o).contains("must accept being your guardian"),
        "{}",
        out(&o)
    );
    ask_and_accept(&ana, &[&bo, &di]);
    hold_account(&ana, &[&bo, &cy]);
    // No words: the guardians in office decide.
    let o = name_accepted(&ana, "", &["bo", "di", "--delay", "6s"]);
    assert!(
        out(&o).contains("Asked your guardians to confirm"),
        "{}",
        out(&o)
    );
    // Ana sees it under way, with its fingerprint, and makes no other
    // meanwhile.
    let shown = ana.cli(&["guardians"]);
    let fp: String = shown
        .lines()
        .find_map(|l| {
            let rest = l.strip_prefix("A change of your guardians is under way (fingerprint \"")?;
            Some(rest.split('"').next()?.to_owned())
        })
        .unwrap_or_else(|| panic!("no change shown in {shown}"));
    // the change's own delay, not the policy's in office
    assert!(shown.contains("recovering after 6 seconds"), "{shown}");
    let o = name_guardians(&ana, "", &["bo", "di"]);
    assert!(
        !o.status.success() && out(&o).contains("is under way"),
        "{}",
        out(&o)
    );
    // bo's fresh persona is named in the change: not shown as unnamed
    wait("bo sees he is named in the change", 30, || {
        let shown = bo.cli(&["guarding"]);
        shown.contains("named you in a change") && !shown.contains("they have not named you")
    });
    for g in [&bo, &cy] {
        wait("the guardian sees the change", 30, || {
            g.cli(&["guarding"])
                .contains(&format!("change of guardians \"{fp}\""))
        });
    }
    // the change's id is given whole, to the person and to a guardian alike
    let ids = |r: serde_json::Value| -> Vec<String> {
        let changes = |v: &serde_json::Value| v["changes"].as_array().cloned().unwrap_or_default();
        let mut all = changes(&r);
        for g in r["guarding"].as_array().cloned().unwrap_or_default() {
            all.extend(changes(&g));
        }
        all.iter()
            .filter_map(|c| c["id"].as_str().map(str::to_owned))
            .collect()
    };
    let hers = ids(ask(&ana, serde_json::json!({"cmd": "guardians"})));
    assert_eq!(hers.len(), 1, "{hers:?}");
    assert_eq!(hers[0].len(), 64, "{hers:?}");
    assert_eq!(ids(ask(&bo, serde_json::json!({"cmd": "guarding"}))), hers);
    // after the wait, from when each saw it: bo by the fingerprint ana read
    // him, cy with the one under way; a wrong one is refused
    wait("bo confirms", 60, || {
        let mut a = vec!["guarding", "confirm-change", "Ana"];
        a.extend(fp.split(' '));
        a.push("--yes");
        bo.try_cli(&a).status.success()
    });
    let wrong = [
        "guarding",
        "confirm-change",
        "Ana",
        "abandon",
        "ability",
        "able",
        "about",
        "above",
        "--yes",
    ];
    let o = cy.try_cli(&wrong);
    assert!(
        !o.status.success() && out(&o).contains("not the fingerprint"),
        "{}",
        out(&o)
    );
    wait("cy confirms", 60, || {
        cy.try_cli(&["guarding", "confirm-change", "Ana", "--yes"])
            .status
            .success()
    });
    wait("the change is in effect", 60, || {
        di.cli(&["guarding"]).contains("Ana: one of 2 guardians")
    });
    wait("ana sees her new guardians", 30, || {
        ana.cli(&["guardians"]).contains("Guardians: bo, di")
    });
    // Cy's persona, no longer named, is burned, and what it held goes.
    wait("cy's persona is burned", 60, || {
        cy.log().contains("burned persona")
    });
    wait("cy guards nobody", 30, || {
        cy.cli(&["guarding"]).contains("You guard nobody")
    });
    // Nothing was written to tell cy: the policy in effect no longer names
    // the persona, and cy's device says so.
    assert!(
        cy.cli(&["guarding"])
            .contains("Ana no longer needs you as a guardian"),
        "{}",
        cy.cli(&["guarding"])
    );
    // and holds her account for her no more
    let account = ana.status()["spaces"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["kind"] == "account"))
        .and_then(|x| x["id"].as_str().map(str::to_owned))
        .unwrap();
    wait("cy holds no copy of ana's account", 30, || {
        cy.status()["spaces"]
            .as_array()
            .is_some_and(|a| a.iter().all(|x| x["id"] != account.as_str()))
    });
    // Di holds the account now; cy may no longer fetch it; bo, named
    // again, keeps the copy his burned persona held.
    hold_account(&ana, &[&di]);
    wait("bo's old persona is burned too", 60, || {
        bo.log().contains("burned persona")
    });
    assert!(bo
        .cli(&["guarding"])
        .contains("sealed copy of their account"));
    // Bo, named again through a fresh persona, still guards her: no notice.
    assert!(!bo.cli(&["guarding"]).contains("no longer needs you"));

    // And the new guardians recover her: the new device sees the new
    // policy in office, by the old guardians' confirmations their personas
    // carried, and the recovery is asked for, endorsed and confirmed.
    ana.stop();
    drop(ana);
    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    new.cli(&["recover", "start", &recovery_invitation(&di, "Ana")]);
    wait("the recovery is asked for", 30, || {
        new.cli(&["recover"]).contains("in touch:")
    });
    for g in [&bo, &di] {
        wait("the new guardian sees the recovery", 30, || {
            g.cli(&["guarding"]).contains(&fp)
        });
    }
    endorse_and_confirm(&[&bo, &di], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("your account, contacts"), "{}", out(&o));
    // The personas that acted stay while the policy naming them is the
    // current one, once the new device has taken the identity up too (D81).
    std::thread::sleep(Duration::from_secs(3));
    for g in [&bo, &di] {
        let o = g.cli(&["guarding"]);
        assert!(o.contains("Ana: one of 2 guardians"), "{o}");
        assert!(!o.contains("no longer needs you"), "{o}");
    }
}

/// A new device lost before the recovery is in effect is started over on
/// another. Guardians are shown one recovery of a person at a time, told
/// plainly when a second arrives, and once told never to confirm the old
/// one, never do.
#[test]
fn a_second_recovery_is_warned_of_and_starting_over_works() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    hold_account(&laptop, &[&bo, &cy]);
    laptop.stop();
    drop(laptop);

    // The first new device gets as far as one endorsement, and is lost.
    let mut first = new_device(root.path(), "first");
    let old = fingerprint_from(&first.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    first.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    wait("bo sees it", 30, || bo.cli(&["guarding"]).contains(&old));
    let o = guarding(&bo, "endorse", &old);
    assert!(o.status.success(), "{}", out(&o));
    wait("cy sees it", 30, || cy.cli(&["guarding"]).contains(&old));
    first.stop();
    drop(first);

    // Started over: a new root, a new helper, a new recover.
    let second = new_device(root.path(), "second");
    let fp = fingerprint_from(&second.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    second.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    assert_ne!(fp, old);
    // One is shown at a time, with a plain warning of the other.
    for g in [&bo, &cy] {
        wait("the guardian is warned of a second", 30, || {
            let shown = g.cli(&["guarding"]);
            shown.contains("WARNING: Another recovery of Ana arrived") && shown.contains(&old)
        });
        assert!(!g.cli(&["guarding"]).contains(&fp));
        let o = guarding(g, "endorse", &fp);
        assert!(
            !o.status.success() && out(&o).contains("waits while one is under way"),
            "{}",
            out(&o)
        );
    }
    // Told by the person, each guardian says never to the old one.
    for g in [&bo, &cy] {
        let o = guarding(g, "never", &old);
        assert!(o.status.success(), "{}", out(&o));
        // and its relationship with the lost device's helper is retired
        wait("the old helper is retired", 30, || {
            g.log().contains("retired a recovery relationship")
        });
        let shown = g.cli(&["guarding"]);
        assert!(shown.contains(&fp), "{shown}");
        assert!(shown.contains("you said never to confirm it"), "{shown}");
        assert!(!shown.contains("WARNING"), "{shown}");
    }
    // And never does.
    for verb in ["endorse", "confirm"] {
        let o = guarding(&bo, verb, &old);
        assert!(
            !o.status.success() && out(&o).contains("never to confirm"),
            "{}",
            out(&o)
        );
    }
    endorse_and_confirm(&[&bo, &cy], &fp);
    // The second device's helper is given the account as the first one's
    // was, by each guardian it met.
    wait("the second device recovers, its account back", 60, || {
        let o = second.try_cli(&["recover", "finish"]);
        o.status.success() && out(&o).contains("your account, contacts")
    });
    // The old one can never take effect now.
    let o = guarding(&cy, "confirm", &old);
    assert!(!o.status.success(), "{}", out(&o));
}

/// A new device that knows nobody's invitation yet makes one for whomever
/// the guardian names; the guardian, taking it up, says it is for Ana. And
/// a guardian that gives back no account: finish says so, and goes on only
/// when told to.
#[test]
fn a_guardian_names_whom_an_invitation_is_for() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person_with(
        root.path(),
        "bo",
        &[("CARDINAL2_TEST_GIVE_NO_ACCOUNT", "1")],
    );
    let di = person(root.path(), "di");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &di, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    laptop.stop();
    drop(laptop);

    let new = new_device(root.path(), "new");
    new.cli(&["recover", "start"]);
    let code = code_in(&new.cli(&["recover", "invite"]));
    // Taken up without saying whom: nothing is sent.
    let o = bo.try_cli(&["accept", &code]);
    assert!(
        !o.status.success() && out(&o).contains("say whom"),
        "{}",
        out(&o)
    );
    // Di guards nobody: naming Ana sends nothing either.
    let o = di.try_cli(&["accept", &code, "--for", "Ana"]);
    assert!(
        !o.status.success() && out(&o).contains("not one of their guardians"),
        "{}",
        out(&o)
    );
    let o = bo.try_cli(&["accept", &code, "--for", "Ana"]);
    assert!(o.status.success(), "{}", out(&o));
    // The new device learns whom it recovers from bo's persona.
    wait("the recovery is asked for", 30, || {
        new.cli(&["recover"]).contains("in touch:")
    });
    let fp = fingerprint_from(&new.cli(&["recover", "start"]));
    wait("bo sees the recovery", 30, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the new device sees it in effect", 60, || {
        new.cli(&["recover"]).contains("have confirmed")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(
        !o.status.success() && out(&o).contains("not given back your account"),
        "{}",
        out(&o)
    );
    let o = new.try_cli(&["recover", "finish", "--without-account"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("They held no copy"), "{}", out(&o));
}

fn reply(d: &Dev, req: &serde_json::Value) -> serde_json::Value {
    common::reply(d, req)
}

fn ask(d: &Dev, req: serde_json::Value) -> serde_json::Value {
    let r = reply(d, &req);
    assert_eq!(r["ok"], true, "{req} got {r}");
    r
}

/// A recovery removes the one device with which the person, as owner, took
/// someone out of a group. Nothing vouched for that, so until the person's
/// review the old group stands again for them and bo, and the review lists
/// it first, with what it did (D334). "Keep all" keeps it: the group they
/// moved to stands for both, with what bo wrote there since, and cy is out.
/// The discovery and presence secrets are made anew.
#[test]
fn a_lost_phones_group_change_waits_for_the_review_and_keep_all_keeps_it() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    meet(&bo, &cy, "Bo");
    // a group of the three, and cy taken out of it
    let made = ask(
        &laptop,
        json!({"cmd": "group-create", "name": "Garden club", "people": ["bo", "cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            let r = ask(d, json!({"cmd": "groups"}));
            r["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x["name"] == "Garden club"))
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    let listed = |d: &Dev| -> Option<String> {
        let r = ask(d, json!({"cmd": "groups"}));
        r["groups"].as_array().and_then(|all| {
            all.iter()
                .find(|x| x["name"] == "Garden club")
                .and_then(|x| x["group"].as_str().map(str::to_owned))
        })
    };
    // the group `g` as `d` lists it, standing: not ended
    let stands = |d: &Dev, g: &str| -> bool {
        let r = ask(d, json!({"cmd": "groups"}));
        r["groups"].as_array().is_some_and(|all| {
            all.iter()
                .any(|x| x["name"] == "Garden club" && x["group"] == g && x["ended"].is_null())
        })
    };
    wait("cy is in the group", 60, || stands(&cy, &g));
    let removed = ask(
        &laptop,
        json!({"cmd": "group-remove", "group": g, "who": "cy"}),
    );
    let g2 = removed["group"].as_str().unwrap().to_owned();
    wait("bo follows", 60, || {
        listed(&bo).as_deref() == Some(g2.as_str())
    });
    // cy is told it ended for them
    wait("cy sees it end", 60, || !stands(&cy, &g));
    cy.stop();
    ask(
        &bo,
        json!({"cmd": "say", "group": g2, "text": "since you moved it"}),
    );
    // Bo guards her, and holds her account.
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    drop(laptop);

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    wait("bo sees the recovery", 30, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    // The secrets are new.
    assert!(
        new.log().contains("new discovery and presence secrets"),
        "{}",
        new.log()
    );
    // The change waits for the review: the old group stands again
    // meanwhile, here and for bo. (With no host, they find each other by
    // address.)
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let new_at = format!("127.0.0.1:{}", new.port);
    wait("the old group stands for the person and bo", 120, || {
        review_as(&new, Moved::Wait);
        let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        let _ = bo.try_cli(&["contacts", "Ana", "--look", "--at", &new_at]);
        stands(&new, &g) && stands(&bo, &g)
    });
    // The person is told what waits: "Your lost laptop removed cy from
    // Garden club, and the group waits for you to say so."
    let mut waits = serde_json::Value::Null;
    wait("the person is told the removal waits", 60, || {
        let r = ask(&new, json!({"cmd": "groups"}));
        let here = r["groups"]
            .as_array()
            .and_then(|all| all.iter().find(|x| x["group"] == g.as_str()).cloned());
        waits = here.unwrap_or_default();
        waits["did_not_stand"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x == g2.as_str()))
    });
    let change = waits["did_not_stand_changes"][0].clone();
    assert_eq!(change["group"], g2.as_str(), "{waits}");
    assert_eq!(change["taken_out"], json!(["cy"]), "{waits}");
    assert_eq!(change["device"], "laptop", "{waits}");
    // removed by the recovery, said so (D282)
    assert_eq!(change["lost"], true, "{waits}");
    assert_eq!(change["waits"], true, "{waits}");
    let r = ask(&new, json!({"cmd": "recover"}));
    assert_eq!(r["kept_changes"], json!([]), "nothing stands yet: {r}");
    let review = ask(&new, json!({"cmd": "review"}));
    let first = &review["spaces"][0];
    assert_eq!(first["space"], g.as_str(), "first: {review}");
    assert_eq!(first["changes"][0]["taken_out"], json!(["cy"]), "{review}");
    assert_eq!(first["changes"][0]["id"], change["id"], "{review}");
    let said = new.cli(&["review"]);
    assert!(
        said.contains("Your lost device \"laptop\" removed cy from Garden club"),
        "{said}"
    );
    // Keep all: it stands again, for both, with what bo wrote there
    wait("the group they moved to stands again", 120, || {
        review_all(&new);
        let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        let _ = bo.try_cli(&["contacts", "Ana", "--look", "--at", &new_at]);
        stands(&new, &g2) && stands(&bo, &g2)
    });
    let reads = |d: &Dev| -> bool {
        let r = reply(d, &json!({"cmd": "messages", "group": g2}));
        r["messages"]
            .as_array()
            .is_some_and(|m| m.iter().any(|m| m["text"] == "since you moved it"))
    };
    wait("what bo wrote since is there", 60, || {
        reads(&new) && reads(&bo)
    });
    let r = ask(&new, json!({"cmd": "group-members", "group": g2}));
    let here = |name: &str| {
        let all = r["members"].as_array().cloned().unwrap_or_default();
        all.iter()
            .any(|m| m["name"] == name && m["role"] != "taken out")
    };
    assert!(here("bo") && !here("cy"), "{r}");
    wait("it is listed to undo", 30, || {
        let r = ask(&new, json!({"cmd": "recover"}));
        r["kept_changes"][0]["to"] == g2.as_str()
    });
    // nothing is told as undone any more
    let r = ask(&new, json!({"cmd": "groups"}));
    let all = r["groups"].as_array().unwrap();
    assert!(all.iter().all(|x| x["did_not_stand"] == json!([])), "{r}");
    // the request that once asked about one is no longer answered, its
    // number still taken
    let mut c = new.connect();
    let asked = cardinal_encoding::Record::new()
        .with(0, 165u64)
        .with(1, "x")
        .with(2, true);
    c.send_raw(&asked.encode()).unwrap();
    let got = c.recv_raw().unwrap().expect("a reply");
    let got = cardinal_encoding::Record::decode(&got).unwrap();
    assert_eq!(got.uint(0).unwrap(), cardinald::api::status::UNKNOWN);
}

/// D84 and D334, end to end: Ana's laptop takes Cy out of a group (a
/// succession), her phone follows and vouches for it, and both are lost.
/// After a recovery by guardians nothing vouches for it, and "Keep all" in
/// the review keeps it: the new device holds the successor and lists it in
/// `kept_changes`, Bo stays in it, and Cy stays out, until `recover-undo`
/// moves the group on again with Cy back.
#[test]
fn a_group_change_kept_in_the_review_stands_after_a_recovery() {
    two_devices_move_then_recovery(true, false);
}

/// The same with the person saying "Not me" to the change: it falls for
/// everyone, Cy back in the old group, and nothing is listed to undo.
#[test]
fn a_group_change_said_not_me_falls_after_a_recovery() {
    two_devices_move_then_recovery(false, false);
}

/// The change undone before the new device has reached Cy, so
/// that it does not hold their relationship yet: the undo is made and
/// kept, asking again answers the same group and makes no other, Bo
/// follows it, and Cy is offered it once the new device reaches him.
#[test]
fn a_kept_removal_is_undone_before_the_one_added_back_is_reached() {
    two_devices_move_then_recovery(true, true);
}

fn two_devices_move_then_recovery(kept: bool, undo_first: bool) {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    meet(&bo, &cy, "Bo");
    let made = ask(
        &laptop,
        json!({"cmd": "group-create", "name": "Garden club", "people": ["bo", "cy"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&bo, &cy] {
        wait("the offer arrives", 30, || {
            let r = ask(d, json!({"cmd": "groups"}));
            r["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x["name"] == "Garden club"))
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    let entry = |d: &Dev, g: &str| -> Option<serde_json::Value> {
        let r = ask(d, json!({"cmd": "groups"}));
        r["groups"]
            .as_array()
            .and_then(|all| all.iter().find(|x| x["group"] == g).cloned())
    };
    let stands = |d: &Dev, g: &str| -> bool { entry(d, g).is_some_and(|x| x["ended"].is_null()) };
    wait("cy is in the group", 60, || stands(&cy, &g));
    wait("the phone holds the group", 60, || stands(&phone, &g));
    let removed = ask(
        &laptop,
        json!({"cmd": "group-remove", "group": g, "who": "cy"}),
    );
    let g2 = removed["group"].as_str().unwrap().to_owned();
    // the phone follows, and asks nobody (D334)
    wait("the phone follows", 60, || stands(&phone, &g2));
    let shown = entry(&phone, &g2).unwrap();
    assert_eq!(shown["to_confirm"], json!([]), "{shown}");
    wait("bo follows", 60, || stands(&bo, &g2));
    wait("cy sees it end", 60, || !stands(&cy, &g));
    // Bo guards her, and holds her account.
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    phone.stop();
    drop(laptop);
    drop(phone);

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    wait("bo sees the recovery", 30, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    if undo_first {
        // nothing of cy's reaches the new device until the undo is made
        cy.stop();
    }
    let (bo_at, cy_at) = (
        format!("127.0.0.1:{}", bo.port),
        format!("127.0.0.1:{}", cy.port),
    );
    let new_at = format!("127.0.0.1:{}", new.port);
    if !kept {
        // Not theirs, they say: it falls, and the old group stands for
        // the person, bo and cy, and nothing is listed to undo.
        wait("the old group stands for the person and bo", 120, || {
            review_as(&new, Moved::NotMe);
            let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
            let _ = bo.try_cli(&["contacts", "Ana", "--look", "--at", &new_at]);
            stands(&new, &g) && stands(&bo, &g)
        });
        // The old group stands before the review too, which is refused
        // while the space still arrives: wait until it was answered.
        wait("the review is answered", 90, || {
            review_as(&new, Moved::NotMe);
            let here = entry(&new, &g).unwrap();
            here["did_not_stand_changes"][0]["waits"] == false
        });
        cy.stop();
        cy.start();
        cy.wait_mounted();
        wait("the old group stands for cy too", 120, || {
            let _ = cy.try_cli(&["contacts", "Bo", "--look", "--at", &bo_at]);
            let _ = new.try_cli(&["contacts", "cy", "--look", "--at", &cy_at]);
            stands(&cy, &g)
        });
        let r = ask(&new, json!({"cmd": "recover"}));
        assert_eq!(r["kept_changes"], json!([]), "{r}");
        for d in [&new, &bo, &cy] {
            assert!(entry(d, &g2).is_none(), "{}: g2 is listed", d.name);
        }
        let here = entry(&new, &g).unwrap();
        let fell = &here["did_not_stand_changes"][0];
        assert_eq!(fell["waits"], false, "answered: {here}");
        assert_eq!(fell["taken_out"], json!(["cy"]), "{here}");
        return;
    }
    // The move stands: the successor, for the new device and for bo; and
    // once the old group is here too (asked for once the person's review
    // made their offer of it count, D212), it is listed to undo.
    let listed_kept = |d: &Dev| {
        let r = ask(d, json!({"cmd": "recover"}));
        r["kept_changes"].as_array().is_some_and(|k| !k.is_empty())
    };
    wait("the successor stands for the person and bo", 120, || {
        review_all(&new);
        let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        let _ = bo.try_cli(&["contacts", "Ana", "--look", "--at", &new_at]);
        stands(&new, &g2) && stands(&bo, &g2) && listed_kept(&new)
    });
    // and it is listed, to undo
    let kept = ask(&new, json!({"cmd": "recover"}))["kept_changes"].clone();
    let listed = kept.as_array().cloned().unwrap_or_default();
    assert_eq!(listed.len(), 1, "{kept}");
    assert_eq!(listed[0]["group"], g.as_str(), "{kept}");
    assert_eq!(listed[0]["to"], g2.as_str(), "{kept}");
    assert_eq!(listed[0]["can_undo"], true, "{kept}");
    if undo_first {
        // Undone while cy's relationship is not here: made and kept all
        // the same, the offer to cy owed.
        let o = ask(&new, json!({"cmd": "recover-undo", "to": g2}));
        let g3 = o["group"].as_str().unwrap().to_owned();
        assert_ne!(g3, g2);
        assert_eq!(o["kept_changes"][0]["undone"], g3.as_str(), "{o}");
        let again = ask(&new, json!({"cmd": "recover-undo", "to": g2}));
        assert_eq!(again["group"], g3.as_str(), "{again}");
        wait("bo follows the undo", 60, || {
            review_all(&new);
            let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
            stands(&bo, &g3)
        });
        assert!(stands(&new, &g3), "the undo stands for the person");
        let groups = ask(&new, json!({"cmd": "groups"}));
        let standing = groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["ended"].is_null() && x["name"] == "Garden club")
            .count();
        assert_eq!(standing, 1, "one group stands, no other made: {groups}");
        cy.start();
        cy.wait_mounted();
        wait("the group is offered to cy once he is reached", 120, || {
            let _ = cy.try_cli(&["contacts", "Bo", "--look", "--at", &bo_at]);
            let _ = new.try_cli(&["contacts", "cy", "--look", "--at", &cy_at]);
            let r = ask(&cy, json!({"cmd": "groups"}));
            r["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x["group"] == g3.as_str()))
        });
        ask(&cy, json!({"cmd": "group-join", "group": g3}));
        wait("cy is in it", 60, || stands(&cy, &g3));
        return;
    }
    // Cy stays out, once he has heard of the recovery too.
    cy.stop();
    cy.start();
    cy.wait_mounted();
    for _ in 0..3 {
        let _ = cy.try_cli(&["contacts", "Bo", "--look", "--at", &bo_at]);
        let _ = new.try_cli(&["contacts", "cy", "--look", "--at", &cy_at]);
        std::thread::sleep(Duration::from_secs(2));
    }
    assert!(!stands(&cy, &g), "cy is not in the old group again");
    assert!(stands(&new, &g2) && stands(&bo, &g2));
    // Undo: the group moves on again, with cy back.
    let o = ask(&new, json!({"cmd": "recover-undo", "to": g2}));
    let g3 = o["group"].as_str().unwrap().to_owned();
    assert_eq!(o["kept_changes"][0]["undone"], g3.as_str(), "{o}");
    wait("the group is offered to cy again", 120, || {
        let _ = cy.try_cli(&["contacts", "Bo", "--look", "--at", &bo_at]);
        let _ = new.try_cli(&["contacts", "cy", "--look", "--at", &cy_at]);
        let r = ask(&cy, json!({"cmd": "groups"}));
        r["offers"]
            .as_array()
            .is_some_and(|o| o.iter().any(|x| x["group"] == g3.as_str()))
    });
    ask(&cy, json!({"cmd": "group-join", "group": g3}));
    wait("cy is in it", 60, || stands(&cy, &g3));
    wait("bo follows the undo", 60, || stands(&bo, &g3));
}

/// The recovery's end reaches the guardian before the helper goes: the
/// entries by which the guardian knows the new device are handed over and
/// held, not left to a notice, or to what the guardian asks for after a
/// reconcile, that is still on its way when the helper stops. Without them
/// the guardian never answers the new device, which tries it for ever.
#[test]
fn the_guardian_knows_the_new_device_when_the_helper_goes() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut bo = person(root.path(), "bo");
    meet(&laptop, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    drop(laptop);

    // From here bo's device and the new one are busy, as phones may be:
    // what they send unasked, and what they ask for, goes late. Nothing is
    // lost, and the recovery takes longer.
    let late = [("CARDINAL2_TEST_LATE_MS", "4000")];
    bo.stop();
    bo.env
        .extend(late.map(|(k, v)| (k.to_owned(), v.to_owned())));
    bo.start();
    bo.wait_mounted();
    // its persona's service starts a moment after the device's
    let mut invitation = String::new();
    wait("bo's persona is up again", 60, || {
        let o = bo.try_cli(&["guarding", "invite", "Ana"]);
        if o.status.success() {
            invitation = code_in(&String::from_utf8_lossy(&o.stdout));
        }
        o.status.success()
    });
    let mut new = Dev::new(root.path(), "new", free_port());
    new.env
        .extend(late.map(|(k, v)| (k.to_owned(), v.to_owned())));
    new.start();
    let fp = fingerprint_from(&new.cli(&["recover", "start", &invitation]));
    wait("bo sees the recovery", 60, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    let bo_at = format!("127.0.0.1:{}", bo.port);
    wait("the new device reaches bo", 60, || {
        let r = ask(
            &new,
            json!({"cmd": "contact-status", "who": "bo", "at": bo_at}),
        );
        r["devices"]
            .as_array()
            .is_some_and(|d| d.iter().any(|x| x["online"] == true))
    });
}

/// Ana, her laptop lost, with Bo as her one guardian holding her account,
/// and a new device on which Bo confirmed her recovery, its account given
/// back, ready to finish. Returns the new device.
fn ready_to_finish(root: &std::path::Path, bo: &mut Dev) -> Dev {
    let mut laptop = Dev::new(root, "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    meet(&laptop, bo, "Ana");
    accept_guarding(&[&*bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&*bo]);
    laptop.stop();
    drop(laptop);
    let new = new_device(root, "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(bo, "Ana")]));
    wait("bo sees the recovery", 60, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&*bo], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    new
}

/// Whether `new` has a session with one of `who`'s devices.
fn reaches(new: &Dev, who: &Dev) -> bool {
    let at = format!("127.0.0.1:{}", who.port);
    let r = ask(
        new,
        serde_json::json!({"cmd": "contact-status", "who": who.name, "at": at}),
    );
    r["devices"]
        .as_array()
        .is_some_and(|d| d.iter().any(|x| x["online"] == true))
}

/// The port the kept recovery helper of `new` listens on.
fn kept_helper_port(new: &Dev) -> u16 {
    let r: serde_json::Value =
        serde_json::from_str(&read(&new.home.join("recovered.json")).unwrap_or_default())
            .unwrap_or_default();
    r["handing"]["port"]
        .as_u64()
        .unwrap_or_else(|| panic!("no kept helper's port in {r}")) as u16
}

/// Whether nothing listens on `port` here, on either carrier.
fn nothing_listens(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

/// A guardian who confirmed is out of reach when the recovery finishes,
/// their device stopped: the helper is kept, and `cardinal2 recover` says
/// who has not heard of the new device. When the guardian's device comes
/// back, the kept helper hands it the new device's first entries, the two
/// devices connect, and the helper goes, leaving nothing on disk or
/// listening.
#[test]
fn a_guardian_away_at_the_finish_learns_the_new_device_later() {
    away_at_the_finish(false);
}

/// The same, with the new device restarted between the finish and the
/// guardian's return: the kept helper comes back with it, at its port.
#[test]
fn a_guardian_away_at_the_finish_learns_the_new_device_after_a_restart() {
    away_at_the_finish(true);
}

fn away_at_the_finish(restart: bool) {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut bo = person(root.path(), "bo");
    let mut new = ready_to_finish(root.path(), &mut bo);
    bo.stop();
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    // Said, and checked once Bo is back: without the helper kept, the new
    // device never reaches him, and that is the first thing to fail.
    let finished = out(&o);
    let shown = new.cli(&["recover"]);
    let helper = new.home.join("recovery-helper");
    let kept = helper.exists();
    let port = kept.then(|| kept_helper_port(&new));
    if restart {
        new.stop();
        new.start();
    }
    let shown_after = new.cli(&["recover"]);
    assert!(!reaches(&new, &bo), "bo is away");
    bo.start();
    bo.wait_mounted();
    wait("the new device reaches bo", 120, || reaches(&new, &bo));
    for said in [&finished, &shown, &shown_after] {
        assert!(said.contains("have not heard of this device"), "{said}");
        assert!(said.contains("yet: bo."), "{said}");
    }
    assert!(kept, "the helper was kept");
    wait("the helper goes", 60, || !helper.exists());
    let port = port.expect("kept");
    wait("nothing listens at the helper's port", 30, || {
        nothing_listens(port)
    });
    let shown = new.cli(&["recover"]);
    assert!(!shown.contains("have not heard"), "{shown}");
    // and it stays gone across a restart
    new.stop();
    new.start();
    assert!(!helper.exists());
    wait("the new device reaches bo again", 60, || reaches(&new, &bo));
}

/// A guardian who did not confirm, and is away at the finish, does not
/// keep the helper: Bo and Di confirmed and took the new device's first
/// entries, so the helper goes at the finish though Cy never heard.
#[test]
fn a_guardian_who_did_not_confirm_does_not_keep_the_helper() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    for g in [&bo, &cy, &di] {
        meet(&laptop, g, "Ana");
    }
    accept_guarding(&[&bo, &cy, &di]);
    let o = name_accepted(
        &laptop,
        &words,
        &["bo", "cy", "di", "--threshold", "2", "--delay", "4s"],
    );
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy, &di] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 3 guardians")
        });
    }
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    drop(laptop);
    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    new.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    new.cli(&["recover", "start", &recovery_invitation(&di, "Ana")]);
    for g in [&bo, &cy, &di] {
        wait("the guardian sees the recovery", 60, || {
            g.cli(&["guarding"]).contains(&fp)
        });
    }
    endorse_and_confirm(&[&bo, &di], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    cy.stop();
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(!out(&o).contains("have not heard"), "{}", out(&o));
    assert!(!new.home.join("recovery-helper").exists());
    let shown = new.cli(&["recover"]);
    assert!(!shown.contains("have not heard"), "{shown}");
    wait("the new device reaches bo", 60, || reaches(&new, &bo));
    wait("the new device reaches di", 60, || reaches(&new, &di));
}

/// The same with nothing else to arrive after the group: Ana's laptop
/// makes Bo an ordinary member again, which moves the group on. Bo is the
/// only other member, so the new device holds
/// every log the group needs before the group comes. Its succession counts
/// only once the person's review keeps it: the new device follows then, on
/// the keep, with the genesis from the trail, and not when something else
/// happens to arrive later, here nothing.
#[test]
fn a_kept_move_is_followed_with_nothing_more_arriving() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let bo = person(root.path(), "bo");
    meet(&laptop, &bo, "Ana");
    let made = ask(
        &laptop,
        json!({"cmd": "group-create", "name": "Garden club", "people": ["bo"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    wait("the offer arrives", 30, || {
        let r = ask(&bo, json!({"cmd": "groups"}));
        r["offers"]
            .as_array()
            .is_some_and(|o| o.iter().any(|x| x["name"] == "Garden club"))
    });
    ask(&bo, json!({"cmd": "group-join", "group": g}));
    let entry = |d: &Dev, g: &str| -> Option<serde_json::Value> {
        let r = ask(d, json!({"cmd": "groups"}));
        r["groups"]
            .as_array()
            .and_then(|all| all.iter().find(|x| x["group"] == g).cloned())
    };
    let stands = |d: &Dev, g: &str| -> bool { entry(d, g).is_some_and(|x| x["ended"].is_null()) };
    let role = |d: &Dev, g: &str| -> String {
        let m = ask(d, json!({"cmd": "group-members", "group": g}));
        let all = m["members"].as_array().cloned().unwrap_or_default();
        let found = all.iter().find(|m| m["name"] == "You");
        found.map_or(String::new(), |m| {
            m["role"].as_str().unwrap_or("").to_owned()
        })
    };
    wait("bo is in the group", 60, || stands(&bo, &g));
    wait("the phone holds the group", 60, || stands(&phone, &g));
    // an admin, given in place, and then an ordinary member again: a move
    ask(
        &laptop,
        json!({"cmd": "group-role", "group": g, "who": "bo", "role": "admin"}),
    );
    wait("bo is an admin", 60, || role(&bo, &g) == "admin");
    let lowered = ask(
        &laptop,
        json!({"cmd": "group-role", "group": g, "who": "bo", "role": "member"}),
    );
    let g2 = lowered["group"].as_str().unwrap().to_owned();
    assert_ne!(g2, g, "{lowered}");
    wait("the phone follows", 60, || stands(&phone, &g2));
    wait("bo follows", 60, || stands(&bo, &g2));
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    phone.stop();
    drop(laptop);
    drop(phone);

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    wait("bo sees the recovery", 30, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    let bo_at = format!("127.0.0.1:{}", bo.port);
    let new_at = format!("127.0.0.1:{}", new.port);
    wait("the new device holds the old group", 60, || {
        // the person keeps what was theirs in their relationship with bo,
        // which makes the group they offered him there count, and so asked
        // for (D212)
        review_all(&new);
        let _ = new.try_cli(&["contacts", "bo", "--look", "--at", &bo_at]);
        let _ = bo.try_cli(&["contacts", "Ana", "--look", "--at", &new_at]);
        entry(&new, &g).is_some() || stands(&new, &g2)
    });
    // The keep that makes the move count is this device's own, written as
    // the group came: it follows on it, from the trail, with nothing more
    // to come from bo.
    wait("the successor stands for the person", 20, || {
        review_all(&new);
        stands(&new, &g2)
    });
    wait("and for bo", 20, || stands(&bo, &g2));
    let kept = ask(&new, json!({"cmd": "recover"}))["kept_changes"].clone();
    let listed = kept.as_array().cloned().unwrap_or_default();
    assert_eq!(listed.len(), 1, "{kept}");
    assert_eq!(listed[0]["group"], g.as_str(), "{kept}");
    assert_eq!(listed[0]["to"], g2.as_str(), "{kept}");
}

/// Ana, her laptop lost, with Bo, Cy and Di guarding her, two of them
/// needed, Bo holding her account; all three confirmed her recovery on a
/// new device, its account given back, ready to finish. Returns the new
/// device.
fn three_confirm(root: &std::path::Path, bo: &Dev, cy: &Dev, di: &Dev) -> Dev {
    let mut laptop = Dev::new(root, "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    for g in [bo, cy, di] {
        meet(&laptop, g, "Ana");
    }
    accept_guarding(&[bo, cy, di]);
    let o = name_accepted(
        &laptop,
        &words,
        &["bo", "cy", "di", "--threshold", "2", "--delay", "4s"],
    );
    assert!(o.status.success(), "{}", out(&o));
    for g in [bo, cy, di] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 3 guardians")
        });
    }
    hold_account(&laptop, &[bo]);
    laptop.stop();
    drop(laptop);
    let new = new_device(root, "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(bo, "Ana")]));
    new.cli(&["recover", "start", &recovery_invitation(cy, "Ana")]);
    new.cli(&["recover", "start", &recovery_invitation(di, "Ana")]);
    for g in [bo, cy, di] {
        wait("the guardian sees the recovery", 60, || {
            g.cli(&["guarding"]).contains(&fp)
        });
    }
    endorse_and_confirm(&[bo, cy, di], &fp);
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    new
}

/// A guardian who confirmed and never comes back: Cy is away at the
/// finish, so the helper is kept for him and `cardinal2 recover` names him.
/// Ana replaces him with nobody, naming Bo and Di alone, and Bo and Di, in
/// office, confirm the change. Once it is in effect her guardians no longer
/// include Cy: the helper stops waiting for him, nobody is left, and it
/// goes, with the notice. Without that exit it would wait for Cy for good.
#[test]
fn replacing_a_guardian_who_never_comes_back_lets_the_helper_go() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    let new = three_confirm(root.path(), &bo, &cy, &di);
    cy.stop();
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(out(&o).contains("yet: cy."), "{}", out(&o));
    let helper = new.home.join("recovery-helper");
    assert!(helper.exists(), "the helper is kept for cy");
    let port = kept_helper_port(&new);
    wait("the new device reaches bo", 60, || reaches(&new, &bo));
    wait("the new device reaches di", 60, || reaches(&new, &di));
    // still waited for while the change is under way
    ask_and_accept(&new, &[&bo, &di]);
    let o = name_accepted(&new, "", &["bo", "di", "--delay", "4s"]);
    assert!(
        out(&o).contains("Asked your guardians to confirm"),
        "{}",
        out(&o)
    );
    assert!(new.cli(&["recover"]).contains("yet: cy."));
    assert!(helper.exists());
    for g in [&bo, &di] {
        wait("the guardian confirms the change", 60, || {
            g.try_cli(&["guarding", "confirm-change", "Ana", "--yes"])
                .status
                .success()
        });
    }
    wait("ana sees her new guardians", 60, || {
        new.cli(&["guardians"]).contains("Guardians: bo, di")
    });
    wait("the notice clears", 60, || {
        !new.cli(&["recover"]).contains("have not heard")
    });
    wait("the helper goes", 60, || !helper.exists());
    wait("nothing listens at the helper's port", 30, || {
        nothing_listens(port)
    });
}

/// The same guardian, let go on the person's word: Cy and Di are both away
/// at the finish. `cardinal2 recover stop-waiting cy` says first what it
/// means, does nothing without a yes, and with one stops waiting for Cy
/// alone: the helper stays for Di. `--all` then lets Di go too, and the
/// helper goes, with the notice. Someone who heard is not waited for, and
/// cannot be named.
#[test]
fn the_person_stops_waiting_for_a_guardian_who_never_comes_back() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let bo = person(root.path(), "bo");
    let mut cy = person(root.path(), "cy");
    let mut di = person(root.path(), "di");
    let new = three_confirm(root.path(), &bo, &cy, &di);
    cy.stop();
    di.stop();
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    let said = out(&o);
    assert!(said.contains("have not heard of this device"), "{said}");
    assert!(said.contains("stop-waiting"), "{said}");
    let helper = new.home.join("recovery-helper");
    assert!(helper.exists());
    let waited = |new: &Dev| -> Vec<String> {
        let r = ask(new, json!({"cmd": "recover"}));
        let mut v: Vec<String> = r["not_heard"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect();
        v.sort();
        v
    };
    assert_eq!(waited(&new), ["cy", "di"]);
    // Plainly said first; without a yes, nothing is done.
    let o = new.cli_input(&["recover", "stop-waiting", "cy"], "no\n");
    assert!(!o.status.success(), "{}", out(&o));
    let said = out(&o);
    assert!(
        said.contains("will not answer this device until they learn of it some other way"),
        "{said}"
    );
    assert!(said.contains("Nothing else is given up"), "{said}");
    assert!(said.contains("nothing was done"), "{said}");
    assert_eq!(waited(&new), ["cy", "di"]);
    // Bo heard: he is not among them.
    wait("the new device reaches bo", 60, || reaches(&new, &bo));
    let r = reply(&new, &json!({"cmd": "recover-stop-waiting", "who": "bo"}));
    assert_ne!(r["ok"], true, "{r}");
    assert!(
        r["error"]
            .as_str()
            .is_some_and(|e| e.contains("not among the guardians who have not heard")),
        "{r}"
    );
    // One, and not both at once.
    let r = reply(
        &new,
        &json!({"cmd": "recover-stop-waiting", "who": "cy", "all": true}),
    );
    assert_ne!(r["ok"], true, "{r}");
    let o = new.cli_input(&["recover", "stop-waiting", "cy"], "yes\n");
    assert!(o.status.success(), "{}", out(&o));
    let said = out(&o);
    assert!(said.contains("No longer waiting for cy."), "{said}");
    assert!(said.contains("yet: di."), "{said}");
    assert_eq!(waited(&new), ["di"]);
    // the helper stays for Di, across a restart too
    std::thread::sleep(Duration::from_secs(2));
    assert!(helper.exists(), "the helper is kept for di");
    let mut new = new;
    new.stop();
    new.start();
    assert_eq!(waited(&new), ["di"]);
    assert!(helper.exists());
    let port = kept_helper_port(&new);
    let o = new.try_cli(&["recover", "stop-waiting", "--all", "--yes"]);
    assert!(o.status.success(), "{}", out(&o));
    let said = out(&o);
    assert!(said.contains("No longer waiting for di."), "{said}");
    assert!(said.contains("Nobody is waited for now."), "{said}");
    assert!(waited(&new).is_empty());
    assert!(!new.cli(&["recover"]).contains("have not heard"));
    wait("the helper goes", 30, || !helper.exists());
    wait("nothing listens at the helper's port", 30, || {
        nothing_listens(port)
    });
    // and nothing is left to stop waiting for
    let r = reply(&new, &json!({"cmd": "recover-stop-waiting", "all": true}));
    assert_ne!(r["ok"], true, "{r}");
    new.stop();
    new.start();
    assert!(!helper.exists());
}

/// D223 (`contact.md#moving-a-relationship`, "Nothing is carried"): Ana's
/// guardians are bo and cy, who hold her account; she asked di too, who
/// has not answered. She moves her relationships with bo and di to suite
/// 2: in the new spaces she writes again the held copy that bo holds for
/// her, since her policy names him, and the request di has not answered,
/// which di's device then still shows.
#[test]
fn a_move_writes_again_the_held_copy_and_an_unanswered_request() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    let di = person(root.path(), "di");
    meet(&ana, &bo, "Ana");
    meet(&ana, &cy, "Ana");
    meet(&ana, &di, "Ana");
    ask_and_accept(&ana, &[&bo, &cy]);
    let o = name_accepted(&ana, &words, &["bo", "cy"]);
    assert!(o.status.success(), "{}", out(&o));
    hold_account(&ana, &[&bo, &cy]);
    ana.cli(&["guardians", "ask", "di"]);
    wait("di is asked", 30, || {
        di.cli(&["guarding"])
            .contains("asked you to be their guardian")
    });
    let suite = |d: &Dev, name: &str| {
        let all = ask(d, json!({"cmd": "contacts"}));
        let list = all["contacts"].as_array().cloned().unwrap_or_default();
        list.into_iter()
            .find(|c| c["name"] == name)
            .and_then(|c| c["suite"].as_u64())
    };
    let mut new = Vec::new();
    for (who, them) in [("bo", &bo), ("di", &di)] {
        let moved = ask(&ana, json!({"cmd": "contact-move", "who": who, "suite": 2}));
        assert_eq!(moved["sent"], true, "{moved}");
        new.push(moved["space"].as_str().unwrap().to_owned());
        wait("the move is taken", 60, || {
            suite(&ana, who) == Some(2) && suite(them, "Ana") == Some(2)
        });
    }
    let token = ask(&ana, json!({"cmd": "inspect-on"}))["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let count = |space: &str, kind: u64| {
        let nodes = reply(
            &ana,
            &json!({"cmd": "inspect-nodes", "token": token, "space": space, "kind": kind}),
        );
        let all = nodes["nodes"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|n| n["deleted"] != true).count()
    };
    wait("the held copy stands in the new space with bo", 60, || {
        count(&new[0], 14) >= 1
    });
    wait("the request stands in the new space with di", 60, || {
        count(&new[1], 13) >= 1
    });
    // nothing asks cy's or di's: the policy names bo, and bo answered
    assert_eq!(count(&new[1], 14), 0);
    assert_eq!(count(&new[0], 13), 0);
    wait("di is still asked", 30, || {
        di.cli(&["guarding"])
            .contains("asked you to be their guardian")
    });
}

/// What `d`'s `guarding` says of Ana, if anything.
fn guarding_ana(d: &Dev) -> Option<serde_json::Value> {
    let r = reply(d, &serde_json::json!({"cmd": "guarding"}));
    r["guarding"]
        .as_array()?
        .iter()
        .find(|g| g["name"] == "Ana")
        .cloned()
}

/// Whether `d` runs its persona for Ana, and counts `n` devices acting as it.
fn acts_as_persona(d: &Dev, n: u64) -> bool {
    guarding_ana(d)
        .is_some_and(|g| !g["persona_at"].is_null() && g["persona_devices"].as_u64() == Some(n))
}

/// Bo, a guardian of Ana's with a laptop, `bo`, and a phone paired after he
/// accepted: the phone starts acting as his persona for Ana, its own key
/// added to the persona's log by the persona's root (D266), and each
/// device counts both.
fn bos_phone(root: &std::path::Path, bo: &Dev) -> Dev {
    let mut phone = Dev::new(root, "bophone", free_port());
    phone.start();
    pair(bo, &phone);
    wait("the phone acts as bo's persona", 90, || {
        acts_as_persona(&phone, 2)
    });
    wait("the laptop counts the phone", 60, || acts_as_persona(bo, 2));
    phone
}

/// A guardian's other device runs the persona (D266): Bo's phone, paired
/// after he accepted, answers Ana's recovery while his laptop is off. It
/// makes the invitation, endorses, confirms and gives the account back.
#[test]
fn a_guardians_second_device_answers_a_recovery_while_the_first_is_off() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    let phone = bos_phone(root.path(), &bo);
    assert!(
        phone
            .cli(&["guarding"])
            .contains("acts from 2 of your devices"),
        "{}",
        phone.cli(&["guarding"])
    );
    hold_account(&laptop, &[&bo, &cy]);
    wait("the phone holds Ana's account too", 60, || {
        laptop.cli(&["say", "bo", "and your phone"]);
        phone
            .cli(&["guarding"])
            .contains("sealed copy of their account")
    });
    laptop.stop();
    drop(laptop);
    bo.stop();

    // Ana's new device meets Bo's persona through his phone.
    let new = new_device(root.path(), "new");
    let mut code = String::new();
    wait("the phone's persona makes an invitation", 60, || {
        let o = phone.try_cli(&["guarding", "invite", "Ana"]);
        if o.status.success() {
            code = code_in(&out(&o));
        }
        o.status.success()
    });
    let fp = fingerprint_from(&new.cli(&["recover", "start", &code]));
    new.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    wait("the phone shows the recovery", 30, || {
        phone.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&phone, &cy], &fp);
    wait("the new device recovers, its account back", 90, || {
        let o = new.try_cli(&["recover", "finish"]);
        o.status.success() && out(&o).contains("your account, contacts")
    });
}

/// A guardian's two devices never confirm opposite decisions (the chain
/// rule, `identity.md#guardian-decisions`): Bo's laptop confirmed a first
/// recovery of Ana's that was then given up, and his phone, which syncs
/// his persona's log before confirming, refuses a second one concurrent
/// with it.
#[test]
fn a_guardians_devices_never_confirm_opposite_decisions() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    let phone = bos_phone(root.path(), &bo);
    laptop.stop();
    drop(laptop);

    // A first recovery: endorsed by both, confirmed by Bo's laptop alone.
    let mut first = new_device(root.path(), "first");
    let old = fingerprint_from(&first.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    first.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    for g in [&bo, &cy] {
        wait("the guardian sees it", 30, || {
            g.cli(&["guarding"]).contains(&old)
        });
        let o = guarding(g, "endorse", &old);
        assert!(o.status.success(), "{}", out(&o));
    }
    wait("bo's laptop confirms it", 120, || {
        guarding(&bo, "confirm", &old).status.success()
    });
    first.stop();
    drop(first);

    // Started over; Ana asks never to confirm the first, too late for Bo.
    let second = new_device(root.path(), "second");
    let fp = fingerprint_from(&second.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]));
    let mut code = String::new();
    wait("the phone's persona makes an invitation", 60, || {
        let o = phone.try_cli(&["guarding", "invite", "Ana"]);
        if o.status.success() {
            code = code_in(&out(&o));
        }
        o.status.success()
    });
    second.cli(&["recover", "start", &code]);
    for g in [&bo, &cy] {
        let o = guarding(g, "never", &old);
        assert!(o.status.success(), "{}", out(&o));
    }
    wait("the phone shows the second", 30, || {
        phone.cli(&["guarding"]).contains(&fp)
    });
    for g in [&phone, &cy] {
        let o = guarding(g, "endorse", &fp);
        assert!(o.status.success(), "{}", out(&o));
    }
    // Bo's phone, past the wait, still refuses: his laptop confirmed the
    // first, which the second does not know of.
    let mut last = String::new();
    wait("the phone refuses the second", 120, || {
        let o = guarding(&phone, "confirm", &fp);
        assert!(!o.status.success(), "the phone confirmed: {}", out(&o));
        last = out(&o);
        last.contains("does not know of")
    });
    assert!(last.contains("freeze"), "{last}");
    // The laptop's own wait runs from when it saw the threshold, which
    // under load may be after the phone did: until it is over it says so
    // ("the wait is not over"). What is waited for is its refusal for the
    // first; never, at any point, a confirmation.
    let mut said = String::new();
    wait("bo's laptop refuses the second", 120, || {
        let o = guarding(&bo, "confirm", &fp);
        said = out(&o);
        assert!(!o.status.success(), "the laptop confirmed: {said}");
        assert!(
            said.contains("does not know of") || said.contains("wait is not over"),
            "{said}"
        );
        said.contains("does not know of")
    });
    eprintln!("never opposite confirmations: the phone said {last:?}; the laptop {said:?}");
}

/// A device the guardian removes stops acting as the persona, and nothing
/// more (D279): its key stays in the persona's log, which the laptop goes
/// on counting, and no device says which key in it is whose.
#[test]
fn a_removed_device_of_a_guardian_stops_acting_as_the_persona() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let bo = person(root.path(), "bo");
    meet(&ana, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&ana, &words, &["bo"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || guarding_ana(&bo).is_some());
    let phone = bos_phone(root.path(), &bo);
    let persona = guarding_ana(&phone).unwrap()["persona"]
        .as_str()
        .unwrap()
        .to_owned();
    let dir = phone.home.join("personas").join(&persona);
    assert!(dir.exists());
    bo.cli(&["remove-device", "bophone"]);
    wait("the phone stopped acting as the persona", 60, || {
        !dir.exists()
    });
    // a few of the laptop's tending rounds: the phone's key stays
    let until = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < until {
        assert!(
            acts_as_persona(&bo, 2),
            "the laptop removed the phone's key"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    for d in [&bo, &phone] {
        assert!(!d.log().contains("which key acts as persona"), "{}", d.name);
    }
}

/// D274: the person's own devices carry the persona's log, its account and
/// the spaces its purpose makes between them, over the sessions they have
/// with each other. Bo accepts on his laptop. His desktop, on with it,
/// acts as none of his personas (a test setting), so nothing but his own
/// devices' sessions can bring it the persona's things. His phone is paired
/// once the laptop is off, from the desktop: it has never been on at the
/// same time as the laptop, yet it gets the persona's account, makes a
/// recovery invitation and takes the recovery up.
#[test]
fn a_guardians_device_never_on_with_the_one_that_accepted_gets_the_account() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let mut bo = person(root.path(), "bo");
    let mut desktop = Dev::new(root.path(), "bodesk", free_port());
    desktop
        .env
        .push(("CARDINAL2_TEST_NO_PERSONAS".to_owned(), "1".to_owned()));
    desktop.start();
    pair_as(&bo, &desktop, true, None);
    meet(&ana, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&ana, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    wait("the desktop knows of the persona", 60, || {
        guarding_ana(&desktop).is_some()
    });
    // what the laptop's persona made reaches the desktop within a tending
    // round or two after it was made
    std::thread::sleep(std::time::Duration::from_secs(5));
    bo.stop();
    drop(bo);

    let mut phone = Dev::new(root.path(), "bophone", free_port());
    phone.start();
    pair(&desktop, &phone);
    wait("the phone acts as bo's persona", 90, || {
        acts_as_persona(&phone, 2)
    });
    let new = new_device(root.path(), "new");
    let mut code = String::new();
    wait("the phone's persona makes an invitation", 60, || {
        let o = phone.try_cli(&["guarding", "invite", "Ana"]);
        if o.status.success() {
            code = code_in(&out(&o));
        }
        o.status.success()
    });
    let fp = fingerprint_from(&new.cli(&["recover", "start", &code]));
    wait("the phone takes the recovery up", 60, || {
        phone.cli(&["guarding"]).contains(&fp)
    });
    phone.stop();
    desktop.stop();
}

/// How many recovery proposals the helper on `new` holds.
fn proposals_on(new: &Dev) -> u64 {
    reply(new, &serde_json::json!({"cmd": "recover"}))["proposed"]
        .as_u64()
        .unwrap_or(0)
}

/// The persona proposes a recovery once, on meeting the helper (profiles.md,
/// kind 16): only the device that met the helper proposes, though the
/// persona's other devices hold the relationship too (D274). Bo's laptop
/// meets Ana's helper but, for the test, proposes nothing at first; his
/// phone, which is given the relationship, does not propose in its place.
/// Started again as it is, the laptop proposes, and the helper holds one
/// proposal from Bo.
#[test]
fn a_persona_proposes_from_the_device_that_met_the_helper() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    let words = words_from(&ana.cli(&["init", "--yes", "--name", "ana"]));
    ana.wait_mounted();
    let mut bo = person_with(root.path(), "bo", &[("CARDINAL2_TEST_NO_PROPOSAL", "1")]);
    meet(&ana, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&ana, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("the guardian knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    let phone = bos_phone(root.path(), &bo);
    ana.stop();
    drop(ana);

    let new = new_device(root.path(), "new");
    new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]);
    wait("the helper meets bo's persona", 60, || {
        reply(&new, &serde_json::json!({"cmd": "recover"}))["guardians"].as_u64() >= Some(1)
    });
    // the relationship and the helper's contact reach the phone within a
    // few tending rounds; it proposes nothing
    let proposing = "a recovery helper of Ana is in touch";
    std::thread::sleep(Duration::from_secs(20));
    assert!(!phone.log().contains(proposing), "the phone proposed");
    assert_eq!(proposals_on(&new), 0);
    bo.stop();
    bo.env.retain(|(k, _)| k != "CARDINAL2_TEST_NO_PROPOSAL");
    bo.start();
    wait("the laptop proposes", 60, || proposals_on(&new) >= 1);
    assert!(bo.log().contains(proposing));
    std::thread::sleep(Duration::from_secs(10));
    assert_eq!(proposals_on(&new), 1);
    assert!(!phone.log().contains(proposing), "the phone proposed");
}

/// The service holds where a recovery has got to (clients.md, "Recovery,
/// step by step"; node round 1217e): Ana, a laptop and a host at home,
/// guarded by Bo with a delay of 6 s, loses the laptop and recovers through
/// Bo onto a new device.
/// - Step 3: once Bo endorsed, `recover` says when he may confirm,
///   the delay after the new device saw it.
/// - Step 4: after the finish, `recover` gives the new words, until
///   `recover-words-written`.
/// - Step 5: the host, paired again by her word, takes its old node's
///   name (D270), and `pair_again` lists it back by that name.
/// - Steps 5 to 7: what she sets aside, and that she no longer has the
///   laptop, `recover-steps` keeps in the journal (D301), where the host, back,
///   reads it too.
#[test]
fn the_service_holds_where_a_recovery_has_got_to() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut nuc = Dev::new(root.path(), "nuc", free_port());
    nuc.start();
    pair(&laptop, &nuc);
    nuc.wait_mounted();
    let key_of = |d: &Dev, name: &str| -> String {
        let st = d.status();
        let all = st["devices"].as_array().cloned().unwrap_or_default();
        all.iter()
            .find(|x| x["name"] == name)
            .and_then(|x| x["key"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("no {name} in {st}"))
    };
    let (laptop_key, nuc_key) = (key_of(&laptop, "laptop"), key_of(&laptop, "nuc"));
    let bo = person(root.path(), "bo");
    meet(&laptop, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "6s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("bo knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    laptop.stop();
    drop(laptop);

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    wait("bo sees the recovery", 60, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    let recover = |d: &Dev| ask(d, json!({"cmd": "recover"}));
    let r = recover(&new);
    assert!(r["confirm_from_ms"].is_null(), "nobody endorsed yet: {r}");
    let o = guarding(&bo, "endorse", &fp);
    assert!(o.status.success(), "{}", out(&o));
    let mut r = json!(null);
    wait("the new device sees enough endorse", 60, || {
        r = recover(&new);
        !r["confirm_from_ms"].is_null()
    });
    let (from, now) = (
        r["confirm_from_ms"].as_u64().unwrap(),
        r["now_ms"].as_u64().unwrap(),
    );
    assert!(from > now && from - now <= 6000, "{r}");
    wait("bo's wait is over", 60, || {
        guarding(&bo, "confirm", &fp).status.success()
    });
    let mut finished = String::new();
    wait("the account is given back", 60, || {
        let o = new.try_cli(&["recover", "finish"]);
        finished = out(&o);
        o.status.success()
    });
    let new_words = words_from(&finished);

    // step 4: the words, until written down
    let r = recover(&new);
    assert_eq!(r["words"].as_str(), Some(new_words.as_str()), "{r}");
    ask(&new, json!({"cmd": "recover-words-written"}));
    assert!(recover(&new)["words"].is_null());

    // steps 5 to 7: held in the journal
    let r = ask(&new, json!({"cmd": "recover-steps", "step": 7}));
    assert_eq!(r["set_aside"], json!([7]), "{r}");
    let r = ask(
        &new,
        json!({"cmd": "recover-steps", "device": laptop_key, "had": false}),
    );
    assert_eq!(r["no_longer_had"], json!([laptop_key]), "{r}");
    let o = reply(&new, &json!({"cmd": "recover-steps", "step": 4}));
    assert_eq!(o["ok"], false, "{o}");
    let r = recover(&new);
    assert_eq!(r["set_aside"], json!([7]), "{r}");
    assert_eq!(r["no_longer_had"], json!([laptop_key]), "{r}");
    assert!(r["restored"].is_null(), "{r}");

    // step 5: the host comes back by pairing, by her word
    let named = |r: &serde_json::Value, key: &str| -> serde_json::Value {
        let all = r["pair_again"].as_array().cloned().unwrap_or_default();
        all.into_iter()
            .find(|p| p["key"] == key)
            .unwrap_or_else(|| panic!("no {key} in {r}"))
    };
    let p = named(&recover(&new), &nuc_key);
    assert_eq!(p["name"], "nuc", "{p}");
    assert!(p["back"].is_null(), "{p}");
    let typed = pair_with(&new, &nuc, false, None, &["--again"], &[]);
    assert!(typed.contains("Added \"nuc\""), "{typed}");
    wait("the host is listed back, by its name", 60, || {
        let p = named(&recover(&new), &nuc_key);
        p["back"] == true && p["name"] == "nuc"
    });
    let p = named(&recover(&new), &laptop_key);
    assert!(p["back"].is_null(), "{p}");
    // and reads what she set aside there, from the journal
    wait("the host reads the steps", 60, || {
        let r = recover(&nuc);
        r["set_aside"] == json!([7]) && r["no_longer_had"] == json!([laptop_key])
    });
}

/// D287 (`link.md#identity-binding`) after a recovery: Ana's laptop and
/// phone are both off while Bo, her guardian, recovers her onto a new
/// device, which removes them. The phone comes back first and reaches only
/// Bo, a contact, whose devices hold her new log: he sends it what removed
/// it, the guardians' acts it rests on among it, and the phone learns it
/// was removed. Then the laptop comes back and reaches only the phone, its
/// own device, which knows now and tells it the same way.
#[test]
fn old_devices_off_during_a_recovery_hear_of_it_from_a_contact_then_each_other() {
    use serde_json::json;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone.start();
    pair(&laptop, &phone);
    phone.wait_mounted();
    let mut bo = person(root.path(), "bo");
    meet(&laptop, &bo, "Ana");
    accept_guarding(&[&bo]);
    let o = name_accepted(&laptop, &words, &["bo", "--delay", "4s"]);
    assert!(o.status.success(), "{}", out(&o));
    wait("bo knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    hold_account(&laptop, &[&bo]);
    wait("the phone can talk to bo", 60, || {
        phone
            .try_cli(&["say", "bo", "hello from the phone"])
            .status
            .success()
    });
    laptop.stop();
    phone.stop();

    let new = new_device(root.path(), "new");
    let fp = fingerprint_from(&new.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    wait("bo sees the recovery", 60, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    endorse_and_confirm(&[&bo], &fp);
    wait("the account is given back", 60, || {
        new.try_cli(&["recover", "finish"]).status.success()
    });
    // bo's devices hold the new log
    let bo_at = format!("127.0.0.1:{}", bo.port);
    wait("the new device and bo are in touch", 60, || {
        let r = ask(
            &new,
            json!({"cmd": "contact-status", "who": "bo", "at": bo_at}),
        );
        r["devices"]
            .as_array()
            .is_some_and(|d| d.iter().any(|x| x["online"] == true))
    });

    // the phone, from bo
    phone.start();
    wait("the phone hears it was removed, from bo", 90, || {
        let _ = reply(
            &phone,
            &json!({"cmd": "contact-status", "who": "bo", "at": bo_at}),
        );
        phone.status()["removed"] == true
    });
    wait("bo told it", 20, || {
        bo.log().contains("telling a removed device")
    });
    // the laptop, from the phone alone: bo is off
    bo.stop();
    let phone_at = format!("127.0.0.1:{}", phone.port);
    laptop.start();
    laptop.cli(&["peer", "add", &phone_at]);
    wait(
        "the laptop hears it was removed, from the phone",
        90,
        || laptop.status()["removed"] == true,
    );
    wait("phone told it", 20, || {
        phone.log().contains("telling a removed device")
    });
}

/// D292 (`identity.md#how-guardians-act`): a recovery someone else starts,
/// whose device never meets the person's own, is pushed to the person's
/// device by the guardians once it is pending: the `recover` and the
/// endorsements, signed. The person's device shows it, pending, until it
/// is in effect, and offers to object.
#[test]
fn a_recovery_the_person_never_sees_is_pushed_to_them_by_a_guardian() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "1h"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    // Someone else starts a recovery of Ana with both guardians; their
    // device never meets Ana's.
    let thief = new_device(root.path(), "thief");
    let fp = fingerprint_from(&thief.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    thief.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    for g in [&bo, &cy] {
        wait("the guardian sees it", 30, || {
            g.cli(&["guarding"]).contains(&fp)
        });
        let o = guarding(g, "endorse", &fp);
        assert!(o.status.success(), "{}", out(&o));
    }
    let pending = |d: &Dev| {
        let r = ask(d, serde_json::json!({"cmd": "guardians"}));
        r["recoveries"].as_array().is_some_and(|v| {
            v.iter().any(|x| {
                x["fingerprint"] == fp.as_str() && x["pending"] == true && x["in_effect"] != true
            })
        })
    };
    wait("Ana's device is shown the recovery, pending", 60, || {
        pending(&laptop)
    });
    // and offers to object, which reaches the guardians
    let o = laptop.try_cli(&["guardians", "object"]);
    assert!(o.status.success(), "{}", out(&o));
    let _ = thief;
}

/// D298 (`identity.md#how-guardians-act`, step 3): where a guardian's
/// devices reach none of the person's, the alert goes as carried entry
/// nodes in the relationship the two share, which reaches the person's
/// devices through the hosts; the person's device takes each as an entry
/// of its own log. Ana keeps both guardians to hosts, so no
/// session is ever opened between their devices and hers, and the thief's
/// device never meets hers: the relationship is the only way it comes.
#[test]
fn a_recovery_reaches_a_person_no_guardian_reaches_through_their_relationship() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    // Each device is its person's host: Ana's holds her mailbox, and an
    // entry too long for an envelope is fetched from its writer's host
    // (`hosts.md#envelopes`), as every carried identity entry is.
    let hosts = |d: &Dev| d.cli(&["host", "--address", &format!("127.0.0.1:{}", d.port)]);
    hosts(&laptop);
    let bo = person(root.path(), "bo");
    let cy = person(root.path(), "cy");
    hosts(&bo);
    hosts(&cy);
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &cy, "Ana");
    accept_guarding(&[&bo, &cy]);
    let o = name_accepted(&laptop, &words, &["bo", "cy", "--delay", "1h"]);
    assert!(o.status.success(), "{}", out(&o));
    for g in [&bo, &cy] {
        wait("the guardian knows", 30, || {
            g.cli(&["guarding"]).contains("Ana: one of 2 guardians")
        });
    }
    // From here on no device of a guardian's reaches Ana's.
    laptop.cli(&["contact", "bo", "hosts-only"]);
    laptop.cli(&["contact", "cy", "hosts-only"]);
    let in_touch = |d: &Dev| d.cli(&["contacts"]).contains("  connected");
    wait("their sessions end", 40, || {
        !in_touch(&laptop) && !in_touch(&bo) && !in_touch(&cy)
    });
    let thief = new_device(root.path(), "thief");
    let fp = fingerprint_from(&thief.cli(&["recover", "start", &recovery_invitation(&bo, "Ana")]));
    thief.cli(&["recover", "start", &recovery_invitation(&cy, "Ana")]);
    for g in [&bo, &cy] {
        wait("the guardian sees it", 30, || {
            g.cli(&["guarding"]).contains(&fp)
        });
        let o = guarding(g, "endorse", &fp);
        assert!(o.status.success(), "{}", out(&o));
    }
    let pending = |d: &Dev| {
        let r = ask(d, serde_json::json!({"cmd": "guardians"}));
        r["recoveries"].as_array().is_some_and(|v| {
            v.iter().any(|x| {
                x["fingerprint"] == fp.as_str() && x["pending"] == true && x["in_effect"] != true
            })
        })
    };
    wait("Ana's device is shown the recovery, pending", 90, || {
        pending(&laptop)
    });
    assert!(!in_touch(&laptop), "{}", laptop.cli(&["contacts"]));
    // by the relationship: whichever guardian saw the threshold first
    assert!(
        [&bo, &cy]
            .iter()
            .any(|g| g.log().contains("carrying an alert")),
        "no guardian carried it"
    );
    let _ = thief;
}
