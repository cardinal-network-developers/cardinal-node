//! Storing for a contact (D331, `hosts.md#storing-for-a-contact`): Ben's
//! desktop, always on, keeps Grandma's things for her, locked, up to the
//! room he gives. Her devices fill it and read from it what no device of
//! hers has now; what she no longer keeps, and everything once he ends it,
//! goes only after the days agreed.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::path::Path;
use std::time::Duration;

use cardinal_encoding::Record;
use cardinal_sync::Message;
use common::*;
use serde_json::{json, Value};

fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15 ^ seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A device that looks at who stores for it every moment, goes through
/// everything every other, and has a day of a tenth of a second.
fn quick(root: &Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    for (k, v) in [
        ("CARDINAL2_TEST_FILL_GAP_MS", "200"),
        ("CARDINAL2_TEST_FILL_WHOLE_MS", "1500"),
        ("CARDINAL2_TEST_RETENTION_DAY_MS", "100"),
        ("CARDINAL2_TEST_PULL_SECS", "2"),
    ] {
        d.env.push((k.into(), v.into()));
    }
    d
}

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

/// Ben, plugged in at home, and Grandma, each with one device, who trust
/// each other.
fn two(root: &Path) -> (Dev, Dev) {
    two_with(root, &[])
}

/// [`two`], with more in the environment of Grandma's.
fn two_with(root: &Path, hers: &[(&str, &str)]) -> (Dev, Dev) {
    let (ben, grandma, _) = two_and_words(root, hers);
    (ben, grandma)
}

/// [`two_with`], and Grandma's recovery words.
fn two_and_words(root: &Path, hers: &[(&str, &str)]) -> (Dev, Dev, String) {
    let (mut ben, mut grandma) = (quick(root, "ben"), quick(root, "grandma"));
    for (k, v) in hers {
        grandma.env.push(((*k).into(), (*v).into()));
    }
    let mut said = String::new();
    for (d, name) in [(&mut ben, "Ben"), (&mut grandma, "Grandma")] {
        d.start();
        said = d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
    }
    ask(
        &ben,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let at = format!("127.0.0.1:{}", ben.port);
    let code = ben.cli(&["invite", "--address", &at, "--for", "Grandma"]);
    grandma.cli(&["accept", code.trim(), "--name", "Ben"]);
    wait("each lists the other", 30, || {
        let knows = |d: &Dev| {
            let all = ask(d, &json!({"cmd": "contacts"}))["contacts"].clone();
            all.as_array().is_some_and(|a| !a.is_empty())
        };
        knows(&ben) && knows(&grandma)
    });
    (ben, grandma, words_from(&said))
}

/// The last agreement to store `d` shows, or offer of one.
fn storing(d: &Dev) -> Value {
    let v = ask(d, &json!({"cmd": "storing"}));
    let all = v["storing"].as_array().cloned().unwrap_or_default();
    all.last().cloned().unwrap_or(Value::Null)
}

/// Bytes `d`'s contact keeps for it, as it knows.
fn held(d: &Dev) -> u64 {
    storing(d)["devices"][0]["held"].as_u64().unwrap_or(0)
}

fn ben_stores(ben: &Dev, grandma: &Dev, room: &str) {
    // what each side is told is there before the first offer
    let v = ask(ben, &json!({"cmd": "storing"}));
    let keeps = v["keeps"].as_str().unwrap_or_default();
    assert!(keeps.contains("You cannot look at them"), "{v}");
    assert!(v["sees"].as_str().is_some_and(|s| !s.is_empty()), "{v}");
    let said = ben.cli(&["storing", "offer", "Grandma", "--room", room]);
    assert!(said.contains("You cannot look at them"), "{said}");
    assert!(said.contains("never names, contents"), "{said}");
    wait("grandma hears of the offer", 30, || {
        storing(grandma)["accepted"] == false
    });
    let said = grandma.cli(&["storing", "accept", "Ben"]);
    assert!(said.contains("They may stop at any time"), "{said}");
    wait("ben hears her yes", 30, || storing(ben)["accepted"] == true);
}

/// Every object kept in `dir`: its bytes, by what it is.
fn objects(dir: &Path) -> Vec<Vec<u8>> {
    let (mut out, mut dirs) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
            } else if p.file_name().is_some_and(|n| n.len() == 64) {
                out.extend(std::fs::read(&p));
            }
        }
    }
    out
}

/// What a friend stores counts as a copy with other people. His device
/// cannot open a file's index, so it only ever says it keeps each piece:
/// the pieces are counted, for the total, for the copies away, and for how
/// many files are his to give back.
#[test]
fn what_a_friend_stores_counts_as_copies_with_other_people() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, mut grandma) = two(root.path());
    grandma.stop();
    for (k, v) in [
        ("CARDINAL2_TEST_SPREAD_INTERVAL_MS", "500"),
        ("CARDINAL2_TEST_SPREAD_AGAIN_MS", "500"),
    ] {
        grandma.env.push((k.into(), v.into()));
    }
    grandma.start();
    grandma.wait_mounted();
    // three of many pieces, and one of a single piece
    for i in 0..3 {
        std::fs::write(grandma.p(&format!("photo-{i}.bin")), content(400_000, i)).unwrap();
    }
    std::fs::write(grandma.p("small.bin"), content(30_000, 9)).unwrap();
    grandma.cli(&["flush"]);
    let copies = |d: &Dev| d.status()["copies"].clone();
    // New files are said to be new, and not to have all their copies.
    wait("the new files are counted as new", 30, || {
        let t = copies(&grandma)["tally"].clone();
        t["files"] == 4 && t["young"] == 4 && t["fewer"] == 0
    });
    let said = grandma.cli(&["status"]);
    assert!(said.contains("4 files: too new"), "{said}");
    grandma.stop();
    let old = ("CARDINAL2_TEST_CHECK_MIN_AGE_MS".into(), "1".into());
    grandma.env.push(old);
    grandma.start();
    grandma.wait_mounted();
    wait("all four are only here", 30, || {
        let t = copies(&grandma)["tally"].clone();
        t["files"] == 4 && t["one"] == 4 && t["fewer_away"] == 4
    });
    ben_stores(&ben, &grandma, "100MB");
    wait("ben holds all of it", 60, || held(&grandma) > 1_200_000);
    let mut c = Value::Null;
    wait("all four are with ben too", 60, || {
        c = copies(&grandma);
        let t = &c["tally"];
        t["fewer"] == 0 && t["one"] == 0 && t["fewer_away"] == 0
    });
    let partly = c["partly"].as_array().cloned().unwrap_or_default();
    let his = partly.iter().find(|k| k["name"] == "Ben");
    assert_eq!(his.map(|k| &k["files"]), Some(&json!(4)), "{c}");
    let said = grandma.cli(&["status"]);
    assert!(!said.contains("only on this device"), "{said}");
}

/// Ben keeps Grandma's things and cannot read them; a tablet of hers reads
/// from him what it does not hold, while her phone is off; and once he ends
/// it he keeps them only for the days he said.
#[test]
fn a_friend_keeps_a_persons_things_and_gives_them_back() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut ben, mut grandma) = two(root.path());
    let photo = content(3 << 20, 1);
    std::fs::write(grandma.p("photo.bin"), &photo).unwrap();
    std::fs::write(grandma.p("secret-recipe.txt"), "two eggs and patience\n").unwrap();
    grandma.cli(&["flush"]);
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    ben_stores(&ben, &grandma, "100MB");
    wait("ben holds all of it", 60, || held(&grandma) > 3 << 20);
    let kept = ben.home.join("stored");
    wait("both say the same", 30, || {
        held(&ben) == held(&grandma) && held(&ben) > 3 << 20
    });
    // All of it locked, and none of it among his own.
    for o in objects(&kept) {
        let has = |what: &[u8]| o.windows(what.len()).any(|w| w == what);
        assert!(!has(b"recipe") && !has(b"two eggs") && !has(&photo[..64]));
    }
    assert!(!ben.p("photo.bin").exists());
    let own = dir_size(&ben.home.join("blobs"));
    assert!(own < 1 << 20, "{own} bytes among ben's own");
    // Clearing his computer would take it, and he is told so first.
    ben.stop();
    let dry = ben.cli(&["clear", "--dry-run"]);
    assert!(dry.contains("what it stores for 1 other person"), "{dry}");
    assert!(dry.contains("may be the only copy"), "{dry}");
    // and he still has it when his computer starts again
    ben.start();
    ben.wait_mounted();

    // A tablet that keeps nothing it is not asked for, and her phone off.
    let mut tablet = quick(root.path(), "tablet");
    std::fs::write(
        tablet.home.join("config.toml"),
        "[daemon]\nretention = \"on-demand\"\n",
    )
    .unwrap();
    tablet.start();
    pair(&grandma, &tablet);
    tablet.wait_mounted();
    wait("the tablet lists the photo", 30, || {
        tablet.p("photo.bin").exists()
    });
    wait("the tablet is in touch with ben", 60, || {
        held(&tablet) > 3 << 20
    });
    grandma.stop();
    wait("the tablet reads the photo from ben", 90, || {
        std::fs::read(tablet.p("photo.bin")).is_ok_and(|b| b == photo)
    });
    grandma.start();
    grandma.wait_mounted();

    // Ben ends it. He keeps it for thirty days from when she hears.
    ben.stop();
    ben.env
        .retain(|(k, _)| k != "CARDINAL2_TEST_RETENTION_DAY_MS");
    ben.start();
    ben.wait_mounted();
    ben.cli(&["storing", "end", "Grandma"]);
    wait("her tablet hears", 60, || storing(&tablet)["ended"] == true);
    assert!(dir_size(&kept) > 3 << 20, "gone at once");
    ben.stop();
    ben.env
        .push(("CARDINAL2_TEST_RETENTION_DAY_MS".into(), "100".into()));
    ben.start();
    wait("the days are up, and it is gone", 60, || {
        objects(&kept).is_empty()
    });
}

/// Nothing goes past the room given; more room is used with no new yes;
/// what Grandma deletes goes from Ben's too, once her own days for old
/// versions and his for what is let go are up; and what is new still goes.
#[test]
fn a_friends_room_is_a_limit_and_old_things_go() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, grandma) = two(root.path());
    grandma.cli(&["keep-old", "3"]);
    std::fs::write(grandma.p("film.bin"), content(4 << 20, 2)).unwrap();
    grandma.cli(&["flush"]);
    ben_stores(&ben, &grandma, "2MB");
    let kept = ben.home.join("stored");
    wait("the room is used", 60, || {
        grandma.log().contains("no room for more pieces")
    });
    let on_disk = || objects(&kept).iter().map(Vec::len).sum::<usize>();
    assert!(
        (1_000_000..=2_000_000).contains(&on_disk()),
        "{}",
        on_disk()
    );
    // What she writes now still has room.
    let before = held(&grandma);
    grandma.cli(&["say", "Ben", "still there?"]);
    std::fs::write(grandma.p("note.txt"), "small\n").unwrap();
    grandma.cli(&["flush"]);
    wait("her new entries go to ben", 30, || held(&grandma) > before);

    ben.cli(&[
        "storing", "offer", "Grandma", "--room", "50MB", "--days", "3",
    ]);
    wait("all of it fits now", 60, || held(&grandma) > 4 << 20);
    assert_eq!(storing(&grandma)["days"], 3);

    std::fs::remove_file(grandma.p("film.bin")).unwrap();
    grandma.cli(&["flush"]);
    wait("the film is gone from ben's", 60, || on_disk() < 1 << 20);
    assert!(held(&grandma) < 1 << 20);
    // and nothing else is
    wait("both say the same", 30, || held(&ben) == held(&grandma));
}

/// D340 (`blobs.md#retention`): what a lost phone saved waits for
/// Grandma's review, and until then her other device does not have Ben let
/// go of it, though his days for that and hers are long up.
#[test]
fn a_friend_goes_on_storing_what_waits_for_the_review() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, grandma) = two(root.path());
    grandma.cli(&["keep-old", "1"]);
    ben_stores(&ben, &grandma, "50MB");
    let mut phone = quick(root.path(), "phone");
    phone.start();
    pair(&grandma, &phone);
    phone.wait_mounted();
    std::fs::write(phone.p("film.bin"), content(2 << 20, 3)).unwrap();
    phone.cli(&["flush"]);
    let film = |d: &Dev| std::fs::read(d.p("film.bin")).ok();
    wait("her tablet has the film", 60, || {
        film(&grandma) == Some(content(2 << 20, 3))
    });
    wait("and so has ben", 60, || held(&grandma) > 2 << 20);
    phone.stop();
    grandma.cli(&["remove-device", "phone", "--lost"]);
    wait("the film waits", 30, || film(&grandma).is_none());
    // A day is a tenth of a second. What she writes elsewhere has her device
    // look at what ben holds: one look notes what may go, a later one has
    // him let go of it.
    for n in 0..5 {
        grandma.cli(&["say", "Ben", &format!("message {n}")]);
        std::thread::sleep(Duration::from_secs(2));
    }
    let kept = ben.home.join("stored");
    let on_disk = objects(&kept).iter().map(Vec::len).sum::<usize>();
    assert!(on_disk > 2 << 20, "ben let go of it: {on_disk} bytes left");
    assert!(held(&grandma) > 2 << 20);
    let review = ask(&grandma, &json!({"cmd": "review"}));
    for s in review["spaces"].as_array().unwrap() {
        ask(
            &grandma,
            &json!({"cmd": "review-keep", "space": s["space"]}),
        );
    }
    wait("the film is back", 30, || {
        film(&grandma) == Some(content(2 << 20, 3))
    });
}

/// Everything said with `who`, as `d` holds it.
fn said_with(d: &Dev, who: &str) -> Vec<String> {
    let v = reply(d, &json!({"cmd": "messages", "who": who}));
    let all = v["messages"].as_array().cloned().unwrap_or_default();
    all.iter()
        .filter_map(|m| Some(m["text"].as_str()?.to_owned()))
        .collect()
}

/// Grandma has one phone, and loses it (D333). With her words, and the
/// address and key Ben reads her off his screen, her new phone has her
/// account, her contacts, what she and Ben said, and her files. Nobody has
/// anything of it without the words.
#[test]
fn a_person_with_one_phone_comes_back_from_a_friend_who_stores() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut ben, mut grandma, words) = two_and_words(root.path(), &[]);
    let at = format!("127.0.0.1:{}", ben.port);
    ben.cli(&["host", "--address", &at]);
    let photo = content(2 << 20, 3);
    std::fs::create_dir(grandma.p("photos")).unwrap();
    std::fs::write(grandma.p("photos/wedding.bin"), &photo).unwrap();
    std::fs::write(grandma.p("recipe.txt"), "two eggs\n").unwrap();
    std::fs::write(grandma.p("recipe.txt"), "two eggs and patience\n").unwrap();
    grandma.cli(&["flush"]);
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    // He answers what he read. Of two written at the same moment, a device
    // that starts again may show either first (D53).
    wait("ben reads it", 30, || said_with(&ben, "Grandma").len() == 1);
    ben.cli(&["say", "Grandma", "keep it safe"]);
    wait("grandma has his answer", 30, || {
        said_with(&grandma, "Ben").len() == 2
    });
    ben_stores(&ben, &grandma, "100MB");
    wait("ben holds all of it", 60, || held(&grandma) > 2 << 20);
    // Her sheet names it, and Ben can show it, the same.
    let shown = ben.cli(&["storing", "sheet", "Grandma"]);
    let field = |sheet: &str, name: &str| {
        let line = sheet.lines().find_map(|l| l.trim().strip_prefix(name));
        line.map(|l| l.trim().to_owned())
    };
    assert_eq!(field(&shown, "Address:").as_deref(), Some(&*at), "{shown}");
    let key = field(&shown, "Key:").unwrap();
    wait("her sheet names ben's", 30, || {
        let sheet = grandma.cli(&["recovery", "sheet"]);
        field(&sheet, "Key:").as_deref() == Some(&*key) && sheet.contains("Ben's")
    });
    // It says whose device each is, and nothing of one's own: Ben's is not
    // taken for one of hers (`interface.md`, *host*).
    let hosts = |d: &Dev| ask(d, &json!({"cmd": "recovery-sheet"}))["hosts"].clone();
    let hers = hosts(&grandma);
    assert_eq!(hers.as_array().map(Vec::len), Some(1), "{hers}");
    assert_eq!(hers[0]["who"], storing(&grandma)["who"], "{hers}");
    assert!(hers[0]["who"].is_string(), "{hers}");
    let his = hosts(&ben);
    assert_eq!(his.as_array().map(Vec::len), Some(1), "{his}");
    assert!(his[0]["who"].is_null(), "{his}");
    wait("ben holds what she wrote last", 30, || {
        held(&ben) == held(&grandma)
    });
    grandma.stop();
    drop(grandma);
    ben.stop();
    ben.start();
    ben.wait_mounted();

    // Not without the words, whoever has the address and key.
    let mut new = quick(root.path(), "new-phone");
    new.start();
    let restore = ["recovery", "restore", "--host", &at, "--key", &key];
    let wrong = "abandon ".repeat(23) + "art";
    let o = new.cli_input(&restore, &wrong);
    let told = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!o.status.success(), "{o:?}");
    assert!(
        told.contains("does not know these recovery words"),
        "{told}"
    );
    // Nor does the device that stores say anything of Ben's own.
    assert!(new.status()["identity"].is_null(), "{}", new.status());

    let o = new.cli_input(&restore, &words);
    let told = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(told.contains("Restored"), "{o:?}");
    new.wait_mounted();
    wait("her files are back", 60, || {
        std::fs::read(new.p("photos/wedding.bin")).is_ok_and(|b| b == photo)
            && std::fs::read(new.p("recipe.txt")).is_ok_and(|b| b == b"two eggs and patience\n")
    });
    wait("and what they said", 60, || {
        said_with(&new, "Ben") == ["I wrote the recipe down", "keep it safe"]
    });

    // It is her phone now: they talk, and Ben goes on storing.
    new.cli(&["say", "Ben", "I am back"]);
    wait("ben hears her", 60, || {
        said_with(&ben, "Grandma").contains(&"I am back".to_owned())
    });
    let before = held(&ben);
    std::fs::write(new.p("after.bin"), content(1 << 20, 4)).unwrap();
    new.cli(&["flush"]);
    wait("ben keeps what is new", 60, || {
        held(&ben) > before + (1 << 20)
    });
}

/// Her new phone knows Ben, and where he is reached, before everything is
/// back. It asks him for her photo by itself, and turns to him as to any
/// contact, which takes the place of the session it all comes over. That
/// does not end the coming back.
#[test]
fn a_new_phone_that_turns_to_the_friend_meanwhile_still_gets_everything() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, mut grandma, words) = two_and_words(root.path(), &[]);
    let at = format!("127.0.0.1:{}", ben.port);
    ben.cli(&["host", "--address", &at]);
    let photo = content(2 << 20, 3);
    std::fs::write(grandma.p("wedding.bin"), &photo).unwrap();
    grandma.cli(&["flush"]);
    grandma.cli(&["say", "Ben", "I wrote the recipe down"]);
    ben_stores(&ben, &grandma, "100MB");
    let sheet = ben.cli(&["storing", "sheet", "Grandma"]);
    let key = sheet
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key:"))
        .unwrap()
        .trim();
    wait("ben holds all of it", 60, || {
        held(&grandma) > 2 << 20 && held(&ben) == held(&grandma)
    });
    grandma.stop();
    drop(grandma);

    let mut new = quick(root.path(), "new-phone");
    new.env
        .push(("CARDINAL2_TEST_BRING_GAP_MS".into(), "4000".into()));
    new.start();
    let o = new.cli_input(
        &["recovery", "restore", "--host", &at, "--key", key],
        &words,
    );
    let told = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(told.contains("Restored"), "{o:?}");
    let log = new.log();
    assert!(log.contains("going on over the session"), "never replaced");
    new.wait_mounted();
    wait("her photo is back", 60, || {
        std::fs::read(new.p("wedding.bin")).is_ok_and(|b| b == photo)
    });
    wait("and what she said", 60, || {
        said_with(&new, "Ben") == ["I wrote the recipe down"]
    });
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

/// Which sets each token of whoever `dir` is kept for opens, as noted there.
fn allowed(dir: &Path) -> Vec<([u8; 16], Vec<String>)> {
    let Ok(bytes) = std::fs::read(dir.join("state")) else {
        return Vec::new();
    };
    let state = Record::decode(&bytes).unwrap();
    let all = state.record_list(3).unwrap().into_iter();
    all.map(|a| {
        let labels = a.list(2).unwrap().iter();
        let labels = labels.map(|l| hex::encode(l.as_bytes().unwrap()));
        (a.bytes_n(1).unwrap(), labels.collect())
    })
    .collect()
}

/// The ids of the objects kept in `dir`.
fn ids_in(dir: &Path) -> Vec<[u8; 32]> {
    let (mut out, mut dirs) = (Vec::new(), vec![dir.to_path_buf()]);
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() {
                dirs.push(e.path());
            } else if name.len() == 64 {
                out.push(hex::decode(name).unwrap().try_into().unwrap());
            }
        }
    }
    out
}

/// How many of the entries `ids` of the set `label` someone gets with
/// `token` alone at the device `host` at `at`, from a device nobody knows.
fn read_with(token: [u8; 16], at: &str, host: [u8; 32], label: &str, ids: Vec<[u8; 32]>) -> usize {
    use cardinal_link::{
        Bind, CarrierKind, Endpoint, EndpointConfig, MemoryDirectory, Priority, Service, Target,
    };
    use tokio::io::AsyncWriteExt;
    let label: [u8; 32] = hex::decode(label).unwrap().try_into().unwrap();
    let at = at.parse().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async move {
        let key = std::sync::Arc::new(cardinal_crypto::HybridKeyPair::generate());
        let mut config = EndpointConfig::new(key, MemoryDirectory::new());
        config.connect_timeout = std::time::Duration::from_secs(5);
        let bind = Bind {
            udp: Some("127.0.0.1:0".parse().unwrap()),
            tcp: None,
        };
        let endpoint = Endpoint::bind(config, bind).await.unwrap();
        let secret = cardinal_crypto::derive(cardinal_crypto::Purpose::Token, &token);
        let target = Target::invitation(at, CarrierKind::Udp, host, &secret[..]);
        let s = endpoint.connect(target).await.expect("a token is heard");
        let mut st = s.open_stream(Service::SYNC, Priority::Interactive).unwrap();
        let want = Message::Want { label, ids };
        st.send_message(&cardinal_encoding::Value::Record(want.to_record()))
            .await
            .unwrap();
        st.shutdown().await.unwrap();
        let mut got = 0;
        loop {
            let next = st.recv_message_max(4 << 20);
            let next = tokio::time::timeout(std::time::Duration::from_secs(10), next).await;
            let Some(v) = next.expect("it answers").unwrap() else {
                return got;
            };
            match Message::from_record(v.as_record().unwrap()).unwrap() {
                Message::Objects { objects, .. } => got += objects.len(),
                other => panic!("{other:?}"),
            }
        }
    })
}

/// Ben hosts Grandma and stores for her, and knows nobody else (D332). Cy,
/// in a group with her, reads there the film she shared while both her
/// phone and Ben's knowledge of him are nowhere. When she takes Dee out of
/// the group, the token Dee has opens what it did, and nothing after.
#[test]
fn members_read_at_a_friends_and_one_taken_out_reads_no_more() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, mut grandma) = two_with(
        root.path(),
        // what she writes falls between the entries and the pieces
        &[("CARDINAL2_TEST_FILL_PIECES_MS", "1000")],
    );
    let at = format!("127.0.0.1:{}", ben.port);
    ben.cli(&["host", "--address", &at]);
    ben.cli(&["hosting", "offer", "Grandma"]);
    wait("grandma hears of the hosting", 30, || {
        let v = ask(&grandma, &json!({"cmd": "hosting"}));
        v["hosting"].as_array().is_some_and(|h| !h.is_empty())
    });
    grandma.cli(&["hosting", "accept", "Ben"]);
    ben_stores(&ben, &grandma, "100MB");
    let (mut cy, mut dee) = (quick(root.path(), "cy"), quick(root.path(), "dee"));
    for (d, name) in [(&mut cy, "Cy"), (&mut dee, "Dee")] {
        d.start();
        d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
        meet(&grandma, "Grandma", d, name);
    }
    let made = ask(
        &grandma,
        &json!({"cmd": "group-create", "name": "Cousins", "people": ["Cy", "Dee"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in [&cy, &dee] {
        wait("the group is offered", 30, || {
            let r = reply(d, &json!({"cmd": "group-join", "group": g}));
            r["ok"] == true
        });
    }
    ask(
        &grandma,
        &json!({"cmd": "group-reach", "group": g, "share": true}),
    );
    let kept = std::fs::read_dir(ben.home.join("stored")).unwrap();
    let kept = kept.flatten().next().unwrap().path();
    let opens = |g: &str| {
        let all = allowed(&kept).into_iter();
        let mut all = all.filter(|(_, labels)| labels.iter().any(|l| l == g));
        all.next().map(|(t, _)| t)
    };
    wait("ben is told what a token opens", 60, || opens(&g).is_some());
    let token = opens(&g).unwrap();

    // Cy is away while she shares it, and she is while he is back.
    wait("cy and dee are members", 30, || {
        let v = ask(&grandma, &json!({"cmd": "group-members", "group": g}));
        let v = v["members"].as_array().cloned().unwrap_or_default();
        v.len() == 3 && v.iter().all(|m| m["joined"] != false)
    });
    cy.stop();
    dee.stop();
    let film = content(3 << 20, 5);
    let path = root.path().join("film.bin");
    std::fs::write(&path, &film).unwrap();
    let before = held(&ben);
    let entries = ids_in(&kept.join(&g)).len();
    let said = ask(
        &grandma,
        &json!({"cmd": "say", "group": g, "text": "the film", "attach": [path]}),
    );
    assert_eq!(said["ok"], true, "{said}");
    wait("ben holds the film", 60, || held(&ben) > before + (3 << 20));
    wait("and all she wrote", 30, || held(&ben) == held(&grandma));
    // The entry that names the film went before the film itself.
    assert!(ids_in(&kept.join(&g)).len() > entries, "without the entry");
    grandma.stop();
    cy.start();
    cy.wait_mounted();
    // He has no host to leave him anything: he looks at hers.
    let mut film_is = String::new();
    wait("cy hears of the film", 60, || {
        let v = reply(&cy, &json!({"cmd": "messages", "group": g}));
        let all = v["messages"].as_array().cloned().unwrap_or_default();
        let id = all.iter().find(|m| m["text"] == "the film");
        film_is = id.map_or_else(String::new, |m| m["id"].as_str().unwrap().to_owned());
        !film_is.is_empty()
    });
    let to = root.path().join("cys.bin");
    wait("cy has the film from ben", 90, || {
        let ask =
            json!({"cmd": "save-attachment", "group": g, "id": film_is, "index": 0, "to": to});
        reply(&cy, &ask)["ok"] == true
    });
    assert_eq!(std::fs::read(&to).unwrap(), film);

    // Dee is taken out.
    grandma.start();
    grandma.wait_mounted();
    let mut moved = Value::Null;
    wait("grandma takes dee out", 60, || {
        moved = reply(
            &grandma,
            &json!({"cmd": "group-remove", "group": g, "who": "Dee"}),
        );
        moved["ok"] == true
    });
    let g2 = moved["group"].as_str().unwrap().to_owned();
    assert_ne!(g, g2);
    ask(
        &grandma,
        &json!({"cmd": "say", "group": g2, "text": "without dee"}),
    );
    wait("a fresh token opens the new group", 90, || {
        opens(&g2).is_some()
    });
    let fresh = opens(&g2).unwrap();
    assert_ne!(token, fresh);
    let all = allowed(&kept);
    let (_, still) = all.iter().find(|(t, _)| *t == token).unwrap();
    assert!(still.contains(&g) && !still.contains(&g2));

    let shown = ben.cli(&["storing", "sheet", "Grandma"]);
    let key = shown.lines().find(|l| l.contains("Key:")).unwrap();
    let key = key.split_whitespace().last().unwrap();
    let host = cardinald::host::read_sheet_key(key).unwrap();
    let (old_ids, new_ids) = (ids_in(&kept.join(&g)), ids_in(&kept.join(&g2)));
    assert!(!old_ids.is_empty() && !new_ids.is_empty());
    let read =
        |token, label: &str, ids: &[[u8; 32]]| read_with(token, &at, host, label, ids.to_vec());
    assert_eq!(read(token, &g, &old_ids), old_ids.len());
    assert_eq!(read(token, &g2, &new_ids), 0, "dee reads on");
    assert_eq!(read(fresh, &g2, &new_ids), new_ids.len());
}

/// Every stored piece in `dir`, overwritten with as many bytes of nothing.
fn damage(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            damage(&p);
        } else if p.file_name().is_some_and(|n| n.len() == 64) {
            let len = std::fs::metadata(&p).unwrap().len() as usize;
            std::fs::write(&p, vec![0; len]).unwrap();
        }
    }
}

/// Grandma's one phone is small. What Ben proves he holds may go from it,
/// and comes back from him when she opens it. What he can no longer prove
/// stays, however short of room the phone is (`blobs.md#dropping-a-chunk`).
#[test]
fn a_small_phone_drops_only_what_a_friend_proves() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (ben, mut grandma) = two(root.path());
    ben_stores(&ben, &grandma, "100MB");
    let budget: u64 = 4 << 20;
    grandma.stop();
    std::fs::write(
        grandma.home.join("config.toml"),
        format!("[daemon]\nretention = \"on-demand\"\non_demand_budget = {budget}\n"),
    )
    .unwrap();
    grandma
        .env
        .push(("CARDINAL2_TEST_FREE_MIN_AGE_MS".into(), "0".into()));
    grandma.start();
    grandma.wait_mounted();
    let on_phone = |g: &Dev| dir_size(&g.home.join("blobs"));
    let photos: Vec<Vec<u8>> = (0..3).map(|i| content(3 << 20, 300 + i)).collect();
    for (i, photo) in photos.iter().enumerate() {
        std::fs::write(grandma.p(&format!("photo-{i}.bin")), photo).unwrap();
    }
    grandma.cli(&["flush"]);
    wait("ben holds the three", 90, || held(&grandma) > 9 << 20);
    wait("the phone is within its room", 60, || {
        grandma.cli(&["free-space", "--yes"]);
        on_phone(&grandma) <= budget
    });
    for (i, photo) in photos.iter().enumerate() {
        wait("a photo comes back from ben", 60, || {
            std::fs::read(grandma.p(&format!("photo-{i}.bin"))).is_ok_and(|b| b == *photo)
        });
    }

    // Three more, and then every piece at Ben's is damaged on his disk.
    // Started again, the phone makes no room on its own for a minute.
    grandma.stop();
    grandma.start();
    grandma.wait_mounted();
    let more: Vec<Vec<u8>> = (0..3).map(|i| content(3 << 20, 400 + i)).collect();
    for (i, photo) in more.iter().enumerate() {
        std::fs::write(grandma.p(&format!("more-{i}.bin")), photo).unwrap();
    }
    grandma.cli(&["flush"]);
    let all = 18 << 20;
    wait("ben holds these too", 90, || held(&grandma) > all);
    damage(&ben.home.join("stored"));
    for _ in 0..3 {
        // it may say that it cannot make the room
        let _ = grandma.try_cli(&["free-space", "--yes"]);
    }
    for (i, photo) in more.iter().enumerate() {
        wait("nothing of the new ones is lost", 60, || {
            std::fs::read(grandma.p(&format!("more-{i}.bin"))).is_ok_and(|b| b == *photo)
        });
    }
}
