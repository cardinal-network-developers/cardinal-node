//! Who learns a recovered person's new device (`identity.md#how-guardians-act`,
//! D77). A device answers only link keys it knows, and after a recovery by
//! guardians every device and host the person had is removed: an ordinary
//! contact answers the new device only once they hold the new root's first
//! entries, and the new device, which takes back only its guardians' logs,
//! reaches a contact only once it holds theirs.
//!
//! Each test is one scenario after a full recovery onto a new device, the
//! old one gone: Ana, guarded by Bo, who holds her account, and Eve, a
//! contact of hers and nobody's guardian. Five of them first showed that Eve
//! never learns the new device by itself. That is settled: Ana's new device
//! lists each contact not reached yet, and one invitation, or a friend who
//! introduces them, brings the two back into their old conversation (D242,
//! D244, D253, D269). They show that now ([`one_invitation_reaches_eve`]).
//!
//! How long they watch, and why it is enough: nothing in the service
//! creates a path between two devices on a timer alone. What could carry
//! the new entries to Eve, or Eve's log to the new device, runs over a
//! session someone already has: the reconcile at a session's start, and
//! again every 180 s (`net.rs`, `serve`), the reach for a contact in use
//! every 30 s (`rendezvous.rs`, `REACH_EVERY`), and the redial of a known
//! device every few seconds while it is new. [`WATCH`] covers two resyncs
//! and more than ten reaches, both devices are turned to (a message each
//! way), and each side is restarted and watched again, which redoes every
//! session start. Where a path exists it shows within one resync: Eve
//! reached the new device after about 178 s when Bo knows them both.
//! Each side is told the other's address as it looks (discovery is off
//! here), so that what is left to find out is who answers whom.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::time::{Duration, Instant};

use common::*;
use serde_json::json;

/// How long each side is watched for a connection that never comes.
const WATCH: Duration = Duration::from_secs(400);

/// After each restart.
const WATCH_AGAIN: Duration = Duration::from_secs(200);

/// The 24 words `cardinal2 init` printed, in order.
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

fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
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

fn out(o: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// The fingerprint `cardinal2 recover start` printed.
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

fn code_in(o: &str) -> String {
    o.lines()
        .map(str::trim)
        .find(|l| l.starts_with("cardinal:"))
        .unwrap_or_else(|| panic!("no invitation in {o}"))
        .to_owned()
}

fn guarding(g: &Dev, verb: &str, fp: &str) -> std::process::Output {
    let mut a = vec!["guarding", verb, "Ana"];
    a.extend(fp.split(' '));
    a.push("--yes");
    g.try_cli(&a)
}

/// Whether one of `d`'s sessions is with a device of `who` (as `d` names
/// them), looking for them at `at` too: with discovery off, as here, a
/// device learns a contact's address from a session or is told it, and
/// each side is told the other's, so that what is left to find out is
/// whether they answer. An error, as for a contact whose log `d` does not
/// hold, is no.
fn online(d: &Dev, who: &str, at: &Dev) -> bool {
    let at = format!("127.0.0.1:{}", at.port);
    let r = reply(d, &json!({"cmd": "contact-status", "who": who, "at": at}));
    r["devices"]
        .as_array()
        .is_some_and(|x| x.iter().any(|x| x["online"] == true))
}

/// Whether `d` holds a message `text` from or to `who`.
fn has_message(d: &Dev, who: &str, text: &str) -> bool {
    let r = reply(d, &json!({"cmd": "messages", "who": who}));
    r["messages"]
        .as_array()
        .is_some_and(|m| m.iter().any(|m| m["text"] == text))
}

/// What the scenario adds before the loss and after the recovery.
#[derive(Default, Clone, Copy)]
struct Scenario {
    /// Ana, Bo and Eve share a group, made by Ana before the loss.
    group: bool,
    /// Eve has a host of her own, a second device of hers.
    eve_host: bool,
    /// Eve has a second, ordinary device.
    eve_phone: bool,
    /// After the recovery, Ana's new device is named her host.
    new_host: bool,
    /// Bo and Eve are contacts of each other too, before the loss.
    bo_knows_eve: bool,
    /// Ana has a host of her own at home, "nuc", which stays on through
    /// the loss, and a group with Eve alone, made by the laptop.
    nuc: bool,
}

/// Everyone after the recovery: the new device of Ana's, Bo, Eve, and
/// Eve's second device if she has one.
struct After {
    _root: tempfile::TempDir,
    new: Dev,
    _bo: Dev,
    eve: Dev,
    eve2: Option<Dev>,
    /// Ana's host at home, removed by the recovery, still running.
    nuc: Option<Dev>,
}

/// Ana's laptop, guarded by Bo; Eve, her contact; what `s` adds; the
/// laptop lost; a recovery by Bo onto a new device, finished, with Bo
/// knowing the new device.
fn recovered(s: Scenario) -> After {
    let root = tempfile::tempdir().unwrap();
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let words = words_from(&laptop.cli(&["init", "--yes", "--name", "ana"]));
    laptop.wait_mounted();
    let bo = person(root.path(), "bo");
    let eve = person(root.path(), "eve");
    meet(&laptop, &bo, "Ana");
    meet(&laptop, &eve, "Ana");
    if s.bo_knows_eve {
        meet(&bo, &eve, "Bo");
    }
    let eve2 = (s.eve_host || s.eve_phone).then(|| {
        let mut d = Dev::new(root.path(), "eve2", free_port());
        d.start();
        pair(&eve, &d);
        d.wait_mounted();
        if s.eve_host {
            let at = format!("127.0.0.1:{}", d.port);
            d.cli(&["host", "--address", &at]);
        }
        d
    });
    let nuc = s.nuc.then(|| {
        let mut d = Dev::new(root.path(), "nuc", free_port());
        d.start();
        pair(&laptop, &d);
        d.wait_mounted();
        let at = format!("127.0.0.1:{}", d.port);
        d.cli(&["host", "--address", &at]);
        d
    });
    laptop.cli(&["say", "eve", "before the loss"]);
    wait("eve has ana's message", 60, || {
        has_message(&eve, "Ana", "before the loss")
    });
    if let Some(d) = &eve2 {
        wait("eve's second device has it", 60, || {
            has_message(d, "Ana", "before the loss")
        });
    }
    if let Some(nuc) = &nuc {
        wait("the nuc has it", 60, || {
            has_message(nuc, "eve", "before the loss")
        });
        let made = ask(
            &laptop,
            &json!({"cmd": "group-create", "name": "Two of us", "people": ["eve"]}),
        );
        let g = made["group"].as_str().unwrap().to_owned();
        wait("the offer arrives", 60, || {
            let r = ask(&eve, &json!({"cmd": "groups"}));
            r["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|x| x["name"] == "Two of us"))
        });
        ask(&eve, &json!({"cmd": "group-join", "group": g}));
        for d in [&laptop, nuc] {
            wait("the group has both", 60, || {
                let r = ask(d, &json!({"cmd": "group-members", "group": g}));
                r["members"].as_array().is_some_and(|x| x.len() == 2)
            });
        }
    }
    if s.group {
        let made = ask(
            &laptop,
            &json!({"cmd": "group-create", "name": "Garden club", "people": ["bo", "eve"]}),
        );
        let g = made["group"].as_str().unwrap().to_owned();
        for m in [&bo, &eve] {
            wait("the offer arrives", 60, || {
                let r = ask(m, &json!({"cmd": "groups"}));
                r["offers"]
                    .as_array()
                    .is_some_and(|o| o.iter().any(|x| x["name"] == "Garden club"))
            });
            ask(m, &json!({"cmd": "group-join", "group": g}));
        }
        for m in [&bo, &eve] {
            wait("the member sees the others", 60, || {
                let r = ask(m, &json!({"cmd": "group-members", "group": g}));
                r["members"].as_array().is_some_and(|x| x.len() == 3)
            });
        }
    }
    let o = bo.cli(&["guarding", "accept", "Ana"]);
    assert!(o.contains("accepted"), "{o}");
    wait("bo's persona reaches ana, and she names him", 30, || {
        laptop
            .cli_input(&["guardians", "set", "bo", "--delay", "4s"], &words)
            .status
            .success()
    });
    wait("bo knows", 30, || {
        bo.cli(&["guarding"]).contains("Ana: one of 1 guardians")
    });
    laptop.cli(&["say", "bo", "you guard me now"]);
    wait("bo holds the account", 60, || {
        bo.cli(&["guarding"])
            .contains("sealed copy of their account")
    });
    // what the laptop wrote has reached them before the loss
    std::thread::sleep(Duration::from_secs(3));
    laptop.stop();
    drop(laptop);

    let mut new = Dev::new(root.path(), "new", free_port());
    new.start();
    let invitation = code_in(&bo.cli(&["guarding", "invite", "Ana"]));
    let fp = fingerprint_from(&new.cli(&["recover", "start", &invitation]));
    wait("bo sees the recovery", 60, || {
        bo.cli(&["guarding"]).contains(&fp)
    });
    let o = guarding(&bo, "endorse", &fp);
    assert!(o.status.success(), "{}", out(&o));
    wait("bo's wait is over", 60, || {
        guarding(&bo, "confirm", &fp).status.success()
    });
    wait("the account is given back", 60, || {
        new.cli(&["recover"]).contains("your account among it")
    });
    let o = new.try_cli(&["recover", "finish"]);
    assert!(o.status.success(), "{}", out(&o));
    assert!(!out(&o).contains("have not heard"), "{}", out(&o));
    wait("the new device and bo are in touch", 60, || {
        online(&new, "bo", &bo)
    });
    if s.new_host {
        let at = format!("127.0.0.1:{}", new.port);
        new.cli(&["host", "--address", &at]);
    }
    // the new device knows eve, from the account given back
    wait("the new device lists eve", 30, || {
        new.cli(&["contacts"]).contains("eve")
    });
    After {
        _root: root,
        new,
        _bo: bo,
        eve,
        eve2,
        nuc,
    }
}

/// What was seen between the new device and Eve's devices.
#[derive(Debug, Default, PartialEq)]
struct Seen {
    /// The new device had a session with one of Eve's.
    new_to_eve: bool,
    /// One of Eve's had a session with a device of Ana's.
    eve_to_ana: bool,
    /// Eve's device holds what the new device said.
    to_eve: bool,
    /// The new device holds what Eve said.
    from_eve: bool,
    /// The new device could write to Eve at all: it holds the
    /// relationship the two share. Until then `say` is refused ("that
    /// space is not open yet"), and it is tried again each time round.
    new_can_say: bool,
}

impl Seen {
    fn all(&self) -> bool {
        self.new_to_eve && self.eve_to_ana && self.to_eve && self.from_eve && self.new_can_say
    }
}

/// Each says something to the other (which turns each to the other), and
/// what comes of it is watched for `long`, or until everything came.
fn watch(a: &After, round: &str, long: Duration) -> Seen {
    let to_eve = format!("from the new device, {round}");
    let from_eve = format!("from eve, {round}");
    a.eve.cli(&["say", "Ana", &from_eve]);
    let eves: Vec<&Dev> = std::iter::once(&a.eve).chain(a.eve2.as_ref()).collect();
    let mut seen = Seen::default();
    let began = Instant::now();
    while began.elapsed() < long {
        // the person keeps what was theirs as each space comes (D212)
        review_all(&a.new);
        if !seen.new_can_say {
            let o = a.new.try_cli(&["say", "eve", &to_eve]);
            seen.new_can_say = o.status.success();
            let said = out(&o);
            assert!(
                seen.new_can_say || said.contains("that space is not open yet"),
                "{said}"
            );
        }
        seen.new_to_eve |= eves.iter().any(|d| online(&a.new, "eve", d));
        seen.eve_to_ana |= eves.iter().any(|d| online(d, "Ana", &a.new));
        seen.to_eve |= eves.iter().any(|d| has_message(d, "Ana", &to_eve));
        seen.from_eve |= has_message(&a.new, "eve", &from_eve);
        if seen.all() {
            break;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    eprintln!("{round}: after {:?}: {seen:?}", began.elapsed());
    describe(a);
    seen
}

/// What each side holds of the other, for the log of a run.
fn describe(a: &After) {
    let groups = reply(&a.new, &json!({"cmd": "groups"}));
    let names: Vec<&str> = groups["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g["name"].as_str())
        .collect();
    eprintln!("  the new device's groups: {names:?}");
    if std::env::var_os("RECOVERED_CONTACTS_LOGS").is_some() {
        eprintln!(
            "  recovered.json: {}",
            read(&a.new.home.join("recovered.json")).unwrap_or_default()
        );
        eprintln!("  new status spaces: {}", a.new.status()["spaces"]);
        for d in [&a.new, &a._bo] {
            for l in d.log().lines().filter(|l| {
                let l = l.to_lowercase();
                l.contains("ask") || l.contains("offer") || l.contains("group")
            }) {
                eprintln!("  {}: {l}", d.name);
            }
        }
    }
    for (d, who) in [
        (&a.new, "eve"),
        (&a.eve, "Ana"),
        (&a._bo, "Ana"),
        (&a._bo, "eve"),
    ] {
        let r = reply(d, &json!({"cmd": "contact-status", "who": who}));
        let devices: Vec<String> = r["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| {
                format!(
                    "{}{}",
                    x["name"],
                    if x["online"] == true { " (online)" } else { "" }
                )
            })
            .collect();
        eprintln!(
            "  {} about {who}: error {}, devices {devices:?}",
            d.name, r["error"]
        );
    }
}

/// Watches as [`watch`] does, then again after the new device restarts,
/// and again after Eve's do. Returns what each round saw.
fn watch_with_restarts(a: &mut After) -> [Seen; 3] {
    let first = watch(a, "first", WATCH);
    a.new.stop();
    a.new.start();
    let second = watch(a, "after the new device restarted", WATCH_AGAIN);
    a.eve.stop();
    a.eve.start();
    a.eve.wait_mounted();
    if let Some(d) = a.eve2.as_mut() {
        d.stop();
        d.start();
        d.wait_mounted();
    }
    let third = watch(a, "after eve's restarted", WATCH_AGAIN);
    [first, second, third]
}

/// How long the two are watched before Ana does anything.
const ALONE: Duration = Duration::from_secs(20);

/// Eve does not learn the new device by itself, and Ana is not left to
/// guess it: her new device lists Eve as not reached yet, and says which
/// device recorded her (D242). One invitation of Ana's, taken by one device
/// of Eve's, and the two are in touch in their old conversation (D253), and
/// again after each side restarts.
fn one_invitation_reaches_eve(s: Scenario) {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let mut a = recovered(s);
    let seen = watch(&a, "alone", ALONE);
    assert!(
        !seen.new_can_say && !seen.to_eve && !seen.from_eve,
        "{seen:?}"
    );
    let e = contact_of(&a.new, "eve").expect("eve is listed");
    assert_eq!(e["unreached"], true, "{e}");
    assert_eq!(e["added_by"], "laptop", "{e}");

    let at = format!("127.0.0.1:{}", a.new.port);
    let code = a.new.cli(&["invite", "--address", &at, "--name", "eve"]);
    let o = a.eve.try_cli(&["accept", code.trim()]);
    assert!(o.status.success(), "{}", out(&o));
    let seen = watch_with_restarts(&mut a);
    assert!(seen.iter().all(Seen::all), "{seen:?}");
    let e = contact_of(&a.new, "eve").expect("eve is listed");
    assert!(e["unreached"].is_null(), "{e}");
    let old = |d: &Dev, who: &str| has_message(d, who, "before the loss");
    wait("what was said before is there", 60, || {
        old(&a.new, "eve") && old(&a.eve, "Ana")
    });
}

/// Eve shares no group with anyone, has no host, and is nobody's guardian.
#[test]
fn a_contact_with_no_shared_group_is_reached_by_one_invitation() {
    one_invitation_reaches_eve(Scenario::default());
}

/// Eve shares a group with Ana and Bo, the guardian who heard, made by
/// Ana before the loss and kept by the person's review (D212), but Bo and
/// Eve are not contacts of each other. The new device gets the group from
/// Bo, and with it Eve's log; Eve does not get Ana's new entries, as Bo
/// passes another member's log only over a session, and he and Eve have
/// none.
#[test]
fn a_contact_the_guardian_does_not_know_is_reached_by_one_invitation() {
    one_invitation_reaches_eve(Scenario {
        group: true,
        ..Scenario::default()
    });
}

/// The same group, and Bo and Eve are contacts of each other as well.
/// The new device gets the group from Bo; Bo, in a session with each and
/// sharing the group with both, reconciles Eve's log to the new device
/// and Ana's new entries to Eve, at the latest on his sessions' resync
/// every 180 s. The two then connect, the new device asks Eve for their
/// relationship and gets it, and the messages get through both ways; and
/// again after each side restarts.
#[test]
fn a_contact_of_the_guardian_in_a_group_with_both_learns_the_new_device() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let mut a = recovered(Scenario {
        group: true,
        bo_knows_eve: true,
        ..Scenario::default()
    });
    let seen = watch_with_restarts(&mut a);
    assert!(seen.iter().all(Seen::all), "{seen:?}");
}

/// Eve, in no group, and Ana names her new device a host after the
/// recovery: the host's grant is in Ana's account alone.
#[test]
fn a_host_named_after_the_recovery_reaches_a_contact_by_one_invitation() {
    one_invitation_reaches_eve(Scenario {
        new_host: true,
        ..Scenario::default()
    });
}

/// Eve has a host of her own, a second device of hers, which learns the
/// new device from the one that took the invitation.
#[test]
fn a_contact_with_a_host_is_reached_by_one_invitation() {
    one_invitation_reaches_eve(Scenario {
        eve_host: true,
        ..Scenario::default()
    });
}

/// Eve has a second, ordinary device.
#[test]
fn a_contact_with_two_devices_is_reached_by_one_invitation() {
    one_invitation_reaches_eve(Scenario {
        eve_phone: true,
        ..Scenario::default()
    });
}

/// A contact of `d`'s, by what `d` calls them, as `contacts` lists them.
fn contact_of(d: &Dev, name: &str) -> Option<serde_json::Value> {
    let r = ask(d, &json!({"cmd": "contacts", "all": true}));
    let all = r["contacts"].as_array().cloned().unwrap_or_default();
    all.into_iter().find(|c| c["name"] == name)
}

/// What `d` holds waiting for review, by the name `review` gives each.
fn reviews(d: &Dev) -> Vec<serde_json::Value> {
    let r = ask(d, &json!({"cmd": "review"}));
    r["spaces"].as_array().cloned().unwrap_or_default()
}

/// D242, D244 and D257 (`hosts.md#restore`, `contact.md#introductions`),
/// end to end, up to the two reaching each other again: after the
/// recovery every contact is listed to reach again, with the device that
/// recorded them, until a session with one of their devices opens. Bo, a
/// guardian, is reached; Eve, who shares no group with anyone, is not. Bo,
/// a contact of both, introduces Ana to Eve again by hand, naming no
/// group. Eve is shown it though Ana is her contact already, marked as
/// one (`contact`, D257), and says yes; her invitation, passed back by
/// Bo's devices, is shown to Ana marked the same, and reaches her new
/// device. Returns the recovery, Eve reached.
fn introduced_again() -> After {
    let a = recovered(Scenario {
        bo_knows_eve: true,
        ..Scenario::default()
    });
    let (new, bo, eve) = (&a.new, &a._bo, &a.eve);
    wait("bo is reached, eve is not", 60, || {
        let b = contact_of(new, "bo").unwrap_or_default();
        let e = contact_of(new, "eve").unwrap_or_default();
        b["unreached"].is_null() && e["unreached"] == true
    });
    let e = contact_of(new, "eve").unwrap();
    assert_eq!(e["added_by"], "laptop", "{e}");
    let waiting = |d: &Dev| -> Vec<serde_json::Value> {
        let r = ask(d, &json!({"cmd": "introductions"}));
        r["introductions"].as_array().cloned().unwrap_or_default()
    };
    // Bo introduces them, naming no group
    ask(bo, &json!({"cmd": "introduce", "who": "Ana", "to": "eve"}));
    wait("eve is shown it, though ana is her contact", 60, || {
        waiting(eve)
            .iter()
            .any(|i| i["from"] == "Bo" && i["kind"] == "meet")
    });
    let i = waiting(eve)[0].clone();
    assert_eq!(i["contact"], true, "marked as her contact: {i}");
    ask(eve, &json!({"cmd": "introduction-accept", "id": i["id"]}));
    // her yes comes back to Ana through Bo, shown though eve is hers
    wait("ana is shown eve's yes", 90, || {
        waiting(new)
            .iter()
            .any(|i| i["from"] == "bo" && i["kind"] == "introduced")
    });
    let i = waiting(new)[0].clone();
    assert_eq!(i["contact"], true, "marked as her contact: {i}");
    ask(new, &json!({"cmd": "introduction-accept", "id": i["id"]}));
    // her invitation used: reached
    let eve_at = format!("127.0.0.1:{}", eve.port);
    wait("eve is reached again", 180, || {
        let _ = new.try_cli(&["contacts", "eve", "--look", "--at", &eve_at]);
        contact_of(new, "eve").is_some_and(|e| e["unreached"].is_null())
    });
    a
}

/// How many contacts `d` lists.
fn contacts_of(d: &Dev) -> usize {
    let r = ask(d, &json!({"cmd": "contacts"}));
    r["contacts"].as_array().map_or(0, Vec::len)
}

/// The message `text` as `d` shows it in its conversation with `who`.
fn message(d: &Dev, who: &str, text: &str) -> Option<serde_json::Value> {
    let r = reply(d, &json!({"cmd": "messages", "who": who}));
    r["messages"]
        .as_array()?
        .iter()
        .find(|m| m["text"] == text)
        .cloned()
}

/// Whether `d` shows `text` in its conversation with `who` marked as
/// `mark` (`unconfirmed`, `not_theirs`), or unmarked where `mark` is
/// `None`.
fn marked(d: &Dev, who: &str, text: &str, mark: Option<&str>) -> bool {
    message(d, who, text).is_some_and(|m| match mark {
        Some(mark) => m[mark] == true,
        None => m["unconfirmed"].is_null() && m["not_theirs"].is_null(),
    })
}

/// The two write to each other at once, in the relationship they share.
fn talk(new: &Dev, eve: &Dev, to_eve: &str, to_ana: &str) {
    wait("ana can write to eve", 60, || {
        new.try_cli(&["say", "eve", to_eve]).status.success()
    });
    wait("eve has it", 120, || has_message(eve, "Ana", to_eve));
    wait("eve can write to ana", 60, || {
        eve.try_cli(&["say", "Ana", to_ana]).status.success()
    });
    wait("ana has it", 120, || has_message(new, "eve", to_ana));
}

/// The old relationship with Eve as `new` lists it for review, held.
fn listed_for_review(new: &Dev) -> serde_json::Value {
    wait("the old conversation is listed for review", 60, || {
        reviews(new)
            .iter()
            .any(|s| s["name"] == "eve" && s["held"] == true)
    });
    let listed = reviews(new);
    listed
        .iter()
        .find(|s| s["name"] == "eve" && s["held"] == true)
        .unwrap_or_else(|| panic!("listed for review: {listed:?}"))
        .clone()
}

/// D253 and D269 (`contact.md#reaching-a-contact-again`), end to end: Eve,
/// reached again after Ana's recovery by guardians, carries their old
/// relationship, whose genesis no longer counts only because the recovery
/// removed the laptop that made it. The new device takes it, keeps its
/// genesis at once, and fetches it from her with what was said before the
/// loss: it counts again for both, and the two talk on in the same
/// conversation at once, nothing new made on either side. The old message
/// is listed for review and shown marked until Ana keeps it.
#[test]
fn a_recovered_contact_reached_again_carries_the_old_conversation() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let a = introduced_again();
    let (new, eve) = (&a.new, &a.eve);
    // both write in it at once, before any review
    talk(new, eve, "back again", "welcome back");
    // what was said before the loss, fetched from her, marked until the
    // review
    let r = listed_for_review(new);
    assert!(
        marked(new, "eve", "before the loss", Some("unconfirmed")),
        "{:?}",
        message(new, "eve", "before the loss")
    );
    assert!(has_message(eve, "Ana", "before the loss"));
    ask(new, &json!({"cmd": "review-keep", "space": r["space"]}));
    for (d, who) in [(new, "eve"), (eve, "Ana")] {
        wait("the old message counts, unmarked", 60, || {
            marked(d, who, "before the loss", None)
        });
    }
    // nothing new was made on either side
    assert_eq!(contacts_of(new), 2);
    assert_eq!(contacts_of(eve), 2);
}

/// D269, where the person keeps none of their old messages: Ana leaves
/// out what the laptop said before the loss ("not me from here"). The
/// relationship still counts, its genesis kept at once, and the
/// conversation goes on in it: the old message is shown as not hers on
/// both sides, and Eve's next invitation reaches her in the same
/// relationship, nothing new made.
#[test]
fn a_recovered_contact_whose_old_messages_are_left_out_talks_on() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let a = introduced_again();
    let (new, eve) = (&a.new, &a.eve);
    let r = listed_for_review(new);
    wait("the old message is here", 60, || {
        has_message(new, "eve", "before the loss")
    });
    let old = message(new, "eve", "before the loss").unwrap();
    // not me from the old message on
    ask(
        new,
        &json!({"cmd": "review-keep", "space": r["space"], "not_me": [old["id"]]}),
    );
    for (d, who) in [(new, "eve"), (eve, "Ana")] {
        wait("the old message is shown as not hers", 60, || {
            marked(d, who, "before the loss", Some("not_theirs"))
        });
    }
    // the conversation goes on in the same relationship
    talk(new, eve, "still here", "good to hear");
    // Eve invites her again: reached in the same relationship
    let at = format!("127.0.0.1:{}", eve.port);
    let code = eve.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let o = new.try_cli(&["accept", code.trim()]);
    assert!(o.status.success(), "{}", out(&o));
    talk(new, eve, "after the invitation", "same place");
    assert!(marked(new, "eve", "before the loss", Some("not_theirs")));
    assert_eq!(contacts_of(new), 2);
    assert_eq!(contacts_of(eve), 2);
}

/// D253 and D269 the other way round: the recovered person invites Eve,
/// whom they have no other way to reach. The new device makes a fresh
/// space and sends its genesis; Eve, who has Ana as a contact, answers
/// with the old relationship's, which the new device takes in place of
/// its own and keeps at once: the two talk on in it at once, and the old
/// message waits for the review, marked.
#[test]
fn a_recovered_person_who_invites_a_contact_gets_the_old_conversation_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let a = recovered(Scenario::default());
    let (new, eve) = (&a.new, &a.eve);
    let at = format!("127.0.0.1:{}", new.port);
    let code = new.cli(&["invite", "--address", &at, "--name", "eve"]);
    let o = eve.try_cli(&["accept", code.trim()]);
    assert!(o.status.success(), "{}", out(&o));
    talk(new, eve, "back again", "welcome back");
    let r = listed_for_review(new);
    assert!(marked(new, "eve", "before the loss", Some("unconfirmed")));
    ask(new, &json!({"cmd": "review-keep", "space": r["space"]}));
    wait("the old message counts, unmarked", 60, || {
        marked(new, "eve", "before the loss", None)
    });
    // nothing new on either side: Bo and Eve, and Ana alone
    assert_eq!(contacts_of(new), 2);
    assert_eq!(contacts_of(eve), 1);
}

/// The journal `d` holds, by the start of its id as `status` gives it.
fn journals(d: &Dev) -> Vec<String> {
    let st = d.status();
    st["spaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|s| s["kind"] == "journal")
        .filter_map(|s| s["id"].as_str().map(str::to_owned))
        .collect()
}

/// Whether `d` lists a group called `name`.
fn has_group(d: &Dev, name: &str) -> bool {
    let r = reply(d, &json!({"cmd": "groups"}));
    r["groups"]
        .as_array()
        .is_some_and(|g| g.iter().any(|g| g["name"] == name))
}

/// D246, D258 and D268 end to end (`profiles.md#journal`, `hosts.md#restore`,
/// `contact.md#pairing`): Ana's own host, the nuc, stays on at home while
/// she recovers through Bo onto a new device, which starts a new journal at
/// once. The recovery removed the nuc with every old device; it has not
/// heard, and is paired again by her word, keeping what it holds: the new
/// device adds it in place of its old node, a host and restore point as
/// before. It serves what it holds: the old journal, used at once and
/// marked, one line in the review, copied in once kept and dropped; and
/// what no contact could give back, the relationship with Eve, who knows
/// nobody Ana knows, and the group of the two, both kept at once as their
/// genesis says, with what was said before the loss shown marked.
#[test]
fn a_host_at_home_pairs_again_and_brings_back_what_it_holds() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let a = recovered(Scenario {
        nuc: true,
        ..Scenario::default()
    });
    let (new, nuc) = (&a.new, a.nuc.as_ref().unwrap());
    let old = journals(nuc);
    assert_eq!(old.len(), 1, "{old:?}");
    // a new journal at once
    wait("the new device has a journal of its own", 60, || {
        let j = journals(new);
        !j.is_empty() && !j.contains(&old[0])
    });
    // neither the relationship with Eve nor the group came back
    assert!(!has_message(new, "eve", "before the loss"));
    assert!(!has_group(new, "Two of us"));
    eprintln!("the nuc heard of its removal: {}", nuc.status()["removed"]);
    // the nuc pairs again, by her word, keeping what it holds
    let typed = pair_with(new, nuc, false, None, &["--again"], &[]);
    assert!(typed.contains("Added \"nuc\""), "{typed}");
    wait("the nuc is a host and a restore point again", 60, || {
        let st = new.status();
        st["hosts"] == 1
            && st["devices"]
                .as_array()
                .is_some_and(|d| d.iter().filter(|d| d["name"] == "nuc").count() == 1)
    });
    // it serves the old journal, used at once, marked, one line to review
    wait("the old journal comes back", 120, || {
        journals(new).contains(&old[0])
    });
    wait("the old journal is one line in the review", 60, || {
        reviews(new)
            .iter()
            .any(|s| s["name"] == "Your journal" && s["held"] == true)
    });
    let r = reviews(new);
    let j = r
        .iter()
        .find(|s| s["name"] == "Your journal" && s["held"] == true)
        .unwrap();
    assert_eq!(j["latest"].as_array().map_or(0, Vec::len), 0, "{j}");
    // the name Eve gave herself, which only the old journal holds, is used
    // at once, marked (D258): `names` gives it as a past name, its
    // `old_devices` true, in the reply `--trace` shows
    let old_name = |d: &Dev| {
        let o = d.try_cli(&["--trace", "names", "eve"]);
        let said = out(&o);
        assert!(o.status.success(), "{said}");
        said.contains("old_devices")
    };
    wait("eve's name is marked as the old devices'", 30, || {
        old_name(new)
    });
    // what no contact gave back comes from the nuc, kept at once
    wait("the relationship with eve comes back", 120, || {
        has_message(new, "eve", "before the loss")
    });
    assert!(marked(new, "eve", "before the loss", Some("unconfirmed")));
    wait("the group comes back", 120, || has_group(new, "Two of us"));
    wait("ana can write to eve again", 60, || {
        new.try_cli(&["say", "eve", "from the new device"])
            .status
            .success()
    });
    // the journal reviewed: copied in, and dropped
    ask(new, &json!({"cmd": "review-keep", "space": j["space"]}));
    wait("the old journal is dropped", 60, || {
        !journals(new).contains(&old[0])
    });
    assert_eq!(journals(new).len(), 1);
    // the name copied in, unmarked
    wait("the mark goes", 30, || !old_name(new));
    assert!(new.cli(&["names", "eve"]).contains("eve"));
}

/// D270 (`contact.md#pairing`, "Pairing a device again", step 5 field 6):
/// Ana's removed host, "nuc" in her account, calls itself "attic" when it
/// pairs again (given on its command line), so no removed device's node
/// bears the name it suggests. It names its removed key, and the new
/// device carries that key's node across, by its key alone: one "nuc", a
/// host and restore point as before, no "attic", and the device takes the
/// name its node has.
#[test]
fn a_renamed_host_pairs_again_in_place_of_its_node() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let a = recovered(Scenario {
        nuc: true,
        ..Scenario::default()
    });
    let (new, nuc) = (&a.new, a.nuc.as_ref().unwrap());
    let named = |d: &Dev, name: &str| {
        d.status()["devices"]
            .as_array()
            .map_or(0, |d| d.iter().filter(|d| d["name"] == name).count())
    };
    let typed = pair_with(
        new,
        nuc,
        false,
        None,
        &["--again", "--device-name", "attic"],
        &[],
    );
    assert!(typed.contains("Added \"nuc\""), "{typed}");
    wait(
        "one nuc, a host and restore point again, no attic",
        60,
        || {
            let st = new.status();
            st["hosts"] == 1 && named(new, "nuc") == 1 && named(new, "attic") == 0
        },
    );
    wait("the device takes its node's name", 60, || {
        nuc.status()["name"] == "nuc"
    });
    assert_eq!(named(nuc, "attic"), 0);
    assert_eq!(named(nuc, "attic 2"), 0);
}
