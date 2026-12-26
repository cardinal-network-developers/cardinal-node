//! Cardinal as it is used at home, over whole days rather than one thing at
//! a time, and said thing by thing (`--nocapture` shows it).
//!
//! `a_day_with_…`: two builds side by side while a home is being updated:
//! one person's two devices and two contacts, some on an earlier build that
//! connects to this one (`CARDINAL2_BIN_BESIDE`) and some on this one, with
//! what people do on an ordinary day. The release before does not: D336
//! changed the handshake after 0.2.4 (`versions.rs`).
//!
//! `lost_…`: Ruth's phone is lost. She and Daniel each have an always-on
//! computer, a laptop and a phone, and share a list, recipes, a folder and
//! a conversation; she has a pattern with her place in it. She comes back
//! from her laptop (a), with her 24 words (b), or with her guardians (c).
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.
#![cfg(unix)]

mod common;

use cardinal_encoding::{Record, Value};
use common::*;
use serde_json::{json, Value as Json};
use std::path::Path;

struct Prog(socket2::Socket);

impl Prog {
    fn at(path: &Path) -> Prog {
        use socket2::{Domain, SockAddr, Socket, Type};
        let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        s.connect(&SockAddr::unix(path).unwrap()).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        Prog(s)
    }

    /// A program of `d`'s, which knows the ready applications.
    fn new(d: &Dev) -> Prog {
        let mut p = Prog::at(&d.home.join("control-apps.sock"));
        let docs = opens::apps().into_iter();
        let docs = Value::list(docs.map(|a| Value::from(a.encoded.clone())));
        let r = p.ask(Record::new().with(0, 1u64).with(1, "Test").with(2, docs));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        p
    }

    /// The person's own window (D372).
    fn window(d: &Dev) -> Prog {
        let mut p = Prog::at(&d.socket());
        let r = p.ask(Record::new().with(0, 246u64));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        let docs = opens::apps().into_iter();
        let docs = Value::list(docs.map(|a| Value::from(a.encoded.clone())));
        let r = p.ask(Record::new().with(0, 1u64).with(1, "W").with(2, docs));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        p
    }

    fn try_recv(&mut self) -> Option<Record> {
        use std::io::Read;
        let mut b = vec![0; 300 * 1024];
        let n = (&self.0).read(&mut b).ok()?;
        Record::decode(&b[..n]).ok()
    }

    fn recv(&mut self) -> Record {
        self.try_recv().expect("an answer")
    }

    fn send(&mut self, r: Record) {
        self.0.send(&r.encode()).unwrap();
    }

    fn ask(&mut self, r: Record) -> Record {
        self.send(r);
        self.recv()
    }

    fn spaces(&mut self) -> Vec<(Vec<u8>, String)> {
        let r = self.ask(Record::new().with(0, 5u64));
        let all = r.opt_list(2).unwrap().unwrap_or(&[]).iter();
        all.filter_map(Value::as_record)
            .map(|s| (s.bytes(1).unwrap().to_vec(), s.text(2).unwrap().to_owned()))
            .collect()
    }

    fn space(&mut self, name: &str) -> Option<Vec<u8>> {
        let all = self.spaces();
        all.into_iter().find(|s| s.1 == name).map(|s| s.0)
    }

    fn nodes(&mut self, space: &[u8]) -> Vec<Record> {
        let r = self.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        let all = r.opt_list(2).unwrap_or(None).unwrap_or(&[]).iter();
        all.filter_map(|n| n.as_record().cloned()).collect()
    }

    /// The first text of everything of a kind in the space called `name`.
    fn texts(&mut self, name: &str, kind: u64) -> Vec<String> {
        let Some(s) = self.space(name) else {
            return Vec::new();
        };
        let all = self.nodes(&s).into_iter();
        let gone = |n: &Record| n.opt_bool(7).unwrap() == Some(true);
        let mut out: Vec<_> = all
            .filter(|n| n.uint(2).unwrap() == kind && !gone(n))
            .filter_map(|n| Some(field(&n, 1)?.as_text()?.to_owned()))
            .collect();
        out.sort();
        out
    }

    fn write(&mut self, space: &[u8], ops: Vec<Record>) -> Result<Vec<Vec<u8>>, String> {
        let ops = Value::List(ops.into_iter().map(Value::Record).collect());
        let r = self.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, ops),
        );
        match r.uint(0).unwrap() {
            0 => {
                let made = r.opt_list(2).unwrap().unwrap_or(&[]).iter();
                Ok(made.map(|n| n.as_bytes().unwrap().to_vec()).collect())
            }
            _ => Err(r.to_string()),
        }
    }

    fn add(&mut self, name: &str, kind: u64, what: &str) -> Result<Vec<u8>, String> {
        let s = self.space(name).ok_or(format!("no space {name}"))?;
        let made = self.write(
            &s,
            vec![create(kind, [0u8; 16], Record::new().with(1, what))],
        )?;
        Ok(made[0].clone())
    }
}

fn field(n: &Record, key: u64) -> Option<Value> {
    let all = n.opt_list(5).unwrap().unwrap_or(&[]).iter();
    let mut of = all
        .filter_map(Value::as_record)
        .filter(|f| f.uint(1).unwrap() == key);
    of.next().and_then(|f| f.get(2).cloned())
}

fn create(kind: u64, under: impl Into<Value>, fields: Record) -> Record {
    Record::new()
        .with(0, 32u64)
        .with(1, kind)
        .with(2, under)
        .with(3, "")
        .with(4, fields)
}

fn root_of(name: &str) -> [u8; 32] {
    let a = opens::apps().into_iter().find(|a| a.doc.name == name);
    cardinal_space::application::name_of(&a.unwrap().encoded)
}

fn questions(d: &Dev) -> Json {
    ask(d, &json!({"cmd": "app-questions"}))["questions"][0].clone()
}

fn say_yes(d: &Dev, more: Json) -> Json {
    let mut q = Json::Null;
    wait("a question", 30, || {
        q = questions(d);
        !q.is_null()
    });
    let mut a = json!({"cmd": "app-answer", "id": q["id"], "yes": true});
    for (k, v) in more.as_object().unwrap() {
        a[k] = v.clone();
    }
    ask(d, &a);
    q
}

/// A program on each device allowed everything of all four applications.
fn program(d: &Dev) -> Prog {
    let mut p = Prog::new(d);
    for a in ["Shopping list", "Recipes", "Patterns", "Chores"] {
        p.send(
            Record::new()
                .with(0, 3u64)
                .with(2, true)
                .with(3, root_of(a)),
        );
        p.0.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        for _ in 0..30 {
            if let Some(r) = p.try_recv() {
                assert_eq!(r.uint(0).unwrap(), 0, "{r}");
                break;
            }
            let q = questions(d);
            if !q.is_null() {
                ask(d, &json!({"cmd": "app-answer", "id": q["id"], "yes": true}));
            }
        }
        p.0.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
    }
    p
}

/// What was tried, and whether it came to be.
#[derive(Default)]
struct Told(Vec<String>);

impl Told {
    fn see(&mut self, what: &str, secs: u64, mut f: impl FnMut() -> bool) -> bool {
        let began = std::time::Instant::now();
        let ok = loop {
            if f() {
                break true;
            }
            if began.elapsed().as_secs() >= secs {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        let line = format!(
            "{} {what} ({:.1} s)",
            if ok { "ok  " } else { "NOT " },
            began.elapsed().as_secs_f32()
        );
        println!("TRIAL {} {line}", which_test());
        self.0.push(line);
        ok
    }
    fn note(&mut self, what: impl std::fmt::Display) {
        println!("TRIAL {} note {what}", which_test());
    }
}

fn which_test() -> String {
    let t = std::thread::current();
    t.name()
        .unwrap_or("")
        .replace("lost_", "")
        .replace("a_day_with_", "")
}

fn has(d: &Dev, who: &str, text: &str) -> bool {
    let r = reply(d, &json!({"cmd": "messages", "who": who}));
    let all = r["messages"].as_array().cloned().unwrap_or_default();
    all.iter().any(|m| m["text"] == text)
}

fn standing(d: &Dev) -> Json {
    reply(d, &json!({"cmd": "call"}))["call"]["state"].clone()
}

fn device(root: &Path, name: &'static str, old: bool) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    if old {
        d.bin = std::env::var_os("CARDINAL2_BIN_BESIDE").unwrap().into();
        d.env
            .push(("CARDINAL2_TEST_MDNS_INTERFACE".into(), "127.0.0.1".into()));
    }
    d
}

fn day(newer: bool) {
    if !fuse_available() || std::env::var_os("CARDINAL2_BIN_BESIDE").is_none() {
        skipping("no FUSE, or CARDINAL2_BIN_BESIDE is not set");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut t = Told::default();
    let which = |old: bool| if old { "old" } else { "new" };
    // `newer`: the desk, the first device, is the updated one
    let mut desk = device(root, "desk", !newer);
    let mut lap = device(root, "lap", newer);
    let mut ben = device(root, "ben", newer);
    let mut cy = device(root, "cy", !newer);
    t.note(format!(
        "desk {}, laptop {}, Ben {}, Cy {}",
        which(!newer),
        which(newer),
        which(newer),
        which(!newer)
    ));
    for (d, n) in [(&mut desk, "Ana"), (&mut ben, "Ben"), (&mut cy, "Cy")] {
        d.start();
        d.cli(&["init", "--yes", "--name", n]);
        d.wait_mounted();
    }
    let knows = |d: &Dev| reply(d, &json!({"cmd": "app-offers"}))["ok"] == true;
    if ![&desk, &ben, &cy].into_iter().all(knows) {
        println!("nothing to check: the release before knows no shared lists");
        return;
    }
    lap.start();
    pair(&desk, &lap);
    let at = format!("127.0.0.1:{}", desk.port);
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        let code = desk.cli(&["invite", "--address", &at, "--for", n]);
        d.cli(&["accept", code.trim(), "--name", "Ana"]);
    }
    // invited by the laptop too, to have a session of its own
    t.see("the laptop lists both", 60, || {
        let c = lap.cli(&["contacts"]);
        c.contains("Ben") && c.contains("Cy")
    });

    // files, one person's and between two
    std::fs::write(desk.p("a.txt"), "from the desk").unwrap();
    std::fs::write(lap.p("b.txt"), "from the laptop").unwrap();
    t.see("files go both ways between one's devices", 60, || {
        read(&lap.p("a.txt")).as_deref() == Some("from the desk")
            && read(&desk.p("b.txt")).as_deref() == Some("from the laptop")
    });
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        std::fs::write(lap.p(&format!("People/{n}/plan.txt")), n).unwrap();
        t.see(&format!("a file for {n} from the laptop"), 60, || {
            read(&d.p("People/Ana/plan.txt")).as_deref() == Some(n)
        });
        std::fs::write(d.p("People/Ana/back.txt"), "back").unwrap();
        t.see(&format!("{n}'s file on both"), 60, || {
            [&desk, &lap]
                .iter()
                .all(|x| read(&x.p(&format!("People/{n}/back.txt"))).as_deref() == Some("back"))
        });
    }
    // messages
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        for (from, w) in [
            (&desk, "hello from the desk"),
            (&lap, "hello from the laptop"),
        ] {
            from.cli(&["say", n, w]);
            t.see(&format!("{n} reads {w:?}"), 60, || has(d, "Ana", w));
        }
        d.cli(&["say", "Ana", "hello Ana"]);
        t.see(&format!("both read {n}"), 60, || {
            has(&desk, n, "hello Ana") && has(&lap, n, "hello Ana")
        });
    }
    // calls: ring, answer, hang up
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        for from in [&desk, &lap] {
            let r = reply(from, &json!({"cmd": "call-start", "who": n}));
            t.see(
                &format!("{n} rings, called from the {}", from.name),
                30,
                || r["ok"] == true && standing(d) == "ringing",
            );
            reply(d, &json!({"cmd": "call-answer"}));
            t.see("and it is live", 20, || {
                standing(d) == "live" && standing(from) == "live"
            });
            reply(from, &json!({"cmd": "call-end"}));
            t.see("and over", 20, || {
                standing(d).is_null() && standing(from).is_null()
            });
        }
        reply(d, &json!({"cmd": "call-start", "who": "Ana"}));
        t.see(&format!("{n} calls: both of Ana's ring"), 30, || {
            standing(&desk) == "ringing" && standing(&lap) == "ringing"
        });
        reply(&lap, &json!({"cmd": "call-answer"}));
        t.see("answered on the laptop, the desk is quiet", 20, || {
            standing(&desk) != "ringing" && standing(&lap) == "live"
        });
        reply(d, &json!({"cmd": "call-end"}));
        t.see("over on all", 20, || {
            [&desk, &lap, d].iter().all(|d| standing(d).is_null())
        });
    }

    // a shared list
    let shop = root_of("Shopping list");
    let (mut pd, mut pl) = (program(&desk), program(&lap));
    let (mut pb, mut pc) = (program(&ben), program(&cy));
    let r = pd.ask(
        Record::new()
            .with(0, 4u64)
            .with(1, shop)
            .with(2, "Groceries"),
    );
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let list = r.bytes(2).unwrap().to_vec();
    pd.add("Groceries", 1, "Milk").unwrap();
    t.see("a list made on the desk is on the laptop", 60, || {
        pl.texts("Groceries", 1) == ["Milk"]
    });
    pd.send(Record::new().with(0, 11u64).with(1, list.clone()));
    say_yes(&desk, json!({"people": ["Ben", "Cy"], "role": "writer"}));
    t.note(pd.recv());
    for (d, p, n) in [(&ben, &mut pb, "Ben"), (&cy, &mut pc, "Cy")] {
        t.see(&format!("{n} is offered it"), 60, || {
            !ask(d, &json!({"cmd": "app-offers"}))["offers"][0].is_null()
        });
        let o = ask(d, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        t.note(reply(d, &json!({"cmd": "app-join", "space": o["space"]})));
        t.see(&format!("{n} has it"), 60, || {
            p.texts("Groceries", 1) == ["Milk"]
        });
    }
    let mut n = 1;
    for (p, w) in [
        (&mut pd, "Bread"),
        (&mut pl, "Eggs"),
        (&mut pb, "Tea"),
        (&mut pc, "Jam"),
    ] {
        if let Err(e) = p.add("Groceries", 1, w) {
            t.note(format!("{w}: {e}"));
        }
        n += 1;
    }
    t.see("what all four add is on all four", 90, || {
        [&mut pd, &mut pl, &mut pb, &mut pc]
            .into_iter()
            .all(|p| p.texts("Groceries", 1).len() == n)
    });
    // one renames it, for herself, on each of the two
    for (p, q, name) in [(0, 1, "Weekly"), (1, 0, "Food")] {
        let mut ps = [&mut pd, &mut pl];
        let was = ps[p].spaces()[0].clone();
        let r = ps[p].ask(Record::new().with(0, 19u64).with(1, was.0).with(2, name));
        t.see(
            &format!("renamed {name} on one, and so on the other"),
            60,
            || r.uint(0).unwrap() == 0 && ps[q].spaces()[0].1 == name,
        );
    }
    t.see("Ben and Cy keep their name", 5, || {
        pb.space("Groceries").is_some() && pc.space("Groceries").is_some()
    });
    // a copy, from each of the two to each contact
    for (from, p, w) in [(&desk, &mut pd, "the desk"), (&lap, &mut pl, "the laptop")] {
        for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
            let s = p.space("Food").unwrap();
            let before = copies(d);
            p.send(Record::new().with(0, 18u64).with(1, s));
            let mut q = Json::Null;
            wait("a question", 30, || {
                q = questions(from);
                !q.is_null()
            });
            let to = q["spaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["name"] == n);
            let to = to.unwrap()["space"].clone();
            ask(
                from,
                &json!({"cmd": "app-answer", "id": q["id"], "yes": true, "copy": true, "space": to}),
            );
            p.recv();
            t.see(&format!("a copy from {w} comes to {n}"), 60, || {
                copies(d).len() > before.len()
            });
            let m = copies(d).last().cloned().unwrap_or_default();
            t.see(&format!("{n} keeps it"), 60, || {
                reply(
                    d,
                    &json!({"cmd": "copy-keep", "space": "Ana", "message": m["id"]}),
                )["ok"]
                    == true
            });
        }
    }
    t.see("each has the two copies, whole", 30, || {
        [&mut pb, &mut pc].into_iter().all(|p| {
            let all = p.spaces();
            let mut kept = all.iter().filter(|s| s.1 == "Food");
            kept.clone().count() == 2 && kept.all(|s| p.nodes(&s.0).len() == 5)
        })
    });
    // deleted on each, brought back on the other
    let r = pd.ask(Record::new().with(0, 4u64).with(1, shop).with(2, "Spare"));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    pd.add("Spare", 1, "Nails").unwrap();
    t.see("a second list is on both", 60, || {
        pl.texts("Spare", 1) == ["Nails"]
    });
    for (x, y) in [(0usize, 1usize), (1, 0)] {
        let ds = [&desk, &lap];
        let mut ps = [&mut pd, &mut pl];
        let s = ps[x].space("Spare").unwrap();
        ps[x].send(Record::new().with(0, 17u64).with(1, s));
        say_yes(ds[x], json!({}));
        ps[x].recv();
        t.see(
            &format!("deleted on the {}, gone on the other", ds[x].name),
            60,
            || ps[y].space("Spare").is_none() && deleted(ds[y]).len() == 1,
        );
        let id = deleted(ds[y])[0]["space"].clone();
        t.note(reply(
            ds[y],
            &json!({"cmd": "space-bring-back", "space": id}),
        ));
        t.see(
            &format!("brought back on the {}, there on the other", ds[y].name),
            90,
            || ps[x].texts("Spare", 1) == ["Nails"] && ps[y].texts("Spare", 1) == ["Nails"],
        );
    }

    // what is new: one's own picture, a look, a pattern
    let new = if newer { &desk } else { &lap };
    let older = if newer { &lap } else { &desk };
    let picture = root.join("me.png");
    std::fs::write(&picture, hex::decode(ME).unwrap()).unwrap();
    let r = reply(new, &json!({"cmd": "my-picture", "picture": picture}));
    t.note(format!("my-picture: {r}"));
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        // one on the release before shows her initial until it is updated
        if d.bin != Path::new(BIN) {
            continue;
        }
        t.see(&format!("{n} shows Ana's picture"), 90, || {
            let c = ask(d, &json!({"cmd": "contacts"}))["contacts"][0].clone();
            c["picture"].is_string()
        });
    }
    t.note(format!(
        "me on the older: {}",
        reply(older, &json!({"cmd": "me"}))
    ));

    // a list started in the new window, with the look that comes along
    let app = opens::apps()
        .into_iter()
        .find(|a| a.doc.name == "Patterns")
        .unwrap();
    let look = look::carry::encode(&app.look, &app.doc).unwrap();
    let mut w = Prog::window(new);
    let r = w.ask(
        Record::new()
            .with(0, 4u64)
            .with(1, root_of("Patterns"))
            .with(2, "Knitting")
            .with(3, look.clone()),
    );
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let knit = r.bytes(2).unwrap().to_vec();
    drop(w);
    let (answer, pdf) = (trial("throw.answer.txt"), trial("throw.pdf"));
    t.note(new.cli(&["import", "add", &answer, "--pages", &pdf, "--yes"]));
    let whole = Prog::window(new).nodes(&knit).len();
    t.note(format!("{whole} things in the pattern"));
    let mut po = if newer { program(&lap) } else { program(&desk) };
    t.see(
        "the older device's program has the pattern whole",
        90,
        || {
            let s = po.space("Knitting");
            s.is_some_and(|s| po.nodes(&s).len() >= whole)
        },
    );
    t.note(knitting(&mut po));
    let mut w = Prog::window(new);
    w.send(Record::new().with(0, 11u64).with(1, knit.clone()));
    say_yes(new, json!({"people": ["Ben", "Cy"], "role": "writer"}));
    w.recv();
    for (d, p, n) in [(&ben, &mut pb, "Ben"), (&cy, &mut pc, "Cy")] {
        let old = which(d.bin != Path::new(BIN));
        t.see(&format!("{n} ({old}) is offered the pattern"), 60, || {
            ask(d, &json!({"cmd": "app-offers"}))["offers"][0]["name"] == "Knitting"
        });
        let o = ask(d, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        t.note(format!("offered as {o}"));
        t.note(reply(d, &json!({"cmd": "app-join", "space": o["space"]})));
        t.see(&format!("{n} ({old})'s program has it whole"), 90, || {
            let s = p.space("Knitting");
            s.is_some_and(|s| p.nodes(&s).len() >= whole)
        });
        t.note(knitting(p));
    }
    // a row ticked on the older one, and a name changed by its program
    let patterns = &app.doc;
    let row = patterns.named("row").unwrap();
    let done = row
        .fields
        .iter()
        .map(|f| format!("{}:{}", f.key, f.name))
        .collect::<Vec<_>>();
    t.note(format!("row fields {done:?}"));
    // the look: what the new window says it is, before and after the older
    // one hands the space on (a member taken out)
    let looks = |d: &Dev| {
        let mut w = Prog::window(d);
        let s = w.space("Knitting")?;
        let r = w.ask(Record::new().with(0, 20u64).with(1, s));
        Some(r.opt_bytes(3).ok()??.to_vec())
    };
    t.see("the look is there on the new device", 30, || {
        looks(new).as_ref() == Some(&look)
    });
    let s = po.space("Knitting").unwrap();
    let r = po.ask(Record::new().with(0, 6u64).with(1, s.clone()));
    let cys = r.list(2).unwrap().iter().filter_map(Value::as_record);
    let mut cys = cys.filter(|m| m.text(2).unwrap() == "Cy");
    let cys = cys.next().map(|m| m.bytes(1).unwrap().to_vec());
    if let Some(h) = cys {
        po.send(Record::new().with(0, 12u64).with(1, s).with(2, h));
        say_yes(older, json!({}));
        t.note(format!("taken out: {}", po.recv()));
        t.see(
            "Cy taken out by the older device: the rest is whole",
            90,
            || {
                let mut w = Prog::window(new);
                let s = w.space("Knitting");
                s.is_some_and(|s| w.nodes(&s).len() == whole)
            },
        );
        t.see("and the look is still there", 30, || {
            looks(new).as_ref() == Some(&look)
        });
    }

    // updated: all are on the new one
    for d in [&mut desk, &mut lap, &mut ben, &mut cy] {
        if d.bin != Path::new(BIN) {
            d.stop();
            d.bin = BIN.into();
            d.start();
            d.wait_mounted();
        }
    }
    let (mut pd, mut pl, mut pb) = (program(&desk), program(&lap), program(&ben));
    pd.add("Food", 1, "Last").unwrap();
    t.see("all updated: the list goes on", 90, || {
        pl.texts("Food", 1).contains(&"Last".into())
            && pb.texts("Groceries", 1).contains(&"Last".into())
    });
    for (d, n) in [(&ben, "Ben"), (&cy, "Cy")] {
        t.see(&format!("all updated: {n} shows Ana's picture"), 60, || {
            let c = ask(d, &json!({"cmd": "contacts"}))["contacts"][0].clone();
            c["picture"].is_string()
        });
    }
    t.see("all updated: both devices have her picture", 60, || {
        [&desk, &lap]
            .iter()
            .all(|d| reply(d, &json!({"cmd": "my-picture"}))["picture"].is_string())
    });
    for d in [&desk, &lap, &ben, &cy] {
        let log = d.log();
        for l in log
            .lines()
            .filter(|l| l.contains("panicked") || l.contains("ERROR"))
        {
            t.note(format!("{}: {l}", d.name));
        }
    }
    let bad: Vec<_> = t.0.iter().filter(|l| l.starts_with("NOT")).collect();
    let n = t.0.len();
    println!(
        "TRIAL {} {} of {n} did not come to be",
        which_test(),
        bad.len()
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

fn copies(d: &Dev) -> Vec<Json> {
    let v = reply(d, &json!({"cmd": "messages", "who": "Ana"}));
    let all = v["messages"].as_array().cloned().unwrap_or_default();
    all.into_iter().filter(|m| m["copy"].is_object()).collect()
}

fn deleted(d: &Dev) -> Vec<Json> {
    let v = reply(d, &json!({"cmd": "deleted-spaces"}));
    v["spaces"].as_array().cloned().unwrap_or_default()
}

fn trial(name: &str) -> String {
    format!("{}/../import/trial/{name}", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn a_day_with_the_laptop_updated() {
    day(false);
}

#[test]
fn a_day_with_the_desk_updated() {
    day(true);
}

/// What a program has of the pattern.
fn knitting(p: &mut Prog) -> String {
    let all = p.spaces();
    let Some(s) = all.iter().find(|s| s.1 == "Knitting") else {
        let names: Vec<_> = all.iter().map(|s| &s.1).collect();
        return format!("not there, only {names:?}");
    };
    let r = p.ask(Record::new().with(0, 7u64).with(1, s.0.clone()));
    let n = r.opt_list(2).unwrap_or(None).map(<[_]>::len);
    let said: String = r.to_string().chars().take(200).collect();
    format!("{n:?} things: {said}")
}

/// A picture of 24 by 24.
const ME: &str = "89504e470d0a1a0a0000000d49484452000000180000001808020000006f15aaaf0000041949444154789c0dcca10e46500080d11b6926d91441506c9269c41b69f6259b22088a4d328d7823cd249b22088aaa7aa5ff3f0f708440e8081361235c848f08113142223204881251235a448f18110ab12036c481b8100fe2457c0821d0743413cd4673d17cb4102d469368191a68255a8dd6a2f568239a425bd036b403ed427bd05eb40fed1f193a86896163b8183e46881163488c0c038c12a3c668317a8c1143612c181bc68171613c182fc687f18f2c1dcbc4b2b15c2c1f2bc48ab12456860556895563b5583dd688a5b016ac0debc0bab01eac17ebc3fa478e8e63e2d8382e8e8f13e2c4381227c301a7c4a9715a9c1e67c451380bce8673e05c380fce8bf3e1fc234fc733f16c3c17cfc70bf1623c8997e18157e2d5782d5e8f37e229bc056fc33bf02ebc07efc5fbf0fe51a013980436814be0138404318124c8082028096a8296a027180914c142b0111c0417c143f0127c04ff28d2894c229bc825f28942a2984812654410954435514bd4138d448a6821da880ea28be8217a893ea27f94e82426894de292f82421494c22493212484a929aa425e949461245b2906c2407c945f290bc241fc93f923ad244da4817e92343648c94c80c09b244d6c816d92347a4422ec80d79202fe4837c911ff21fa53aa9496a93baa43e69481a934ad28c14d292b4266d497bd29154912ea41be9417a913ea42fe947fa8f729ddc24b7c95d729f3c248fc92579460e79495e93b7e43df948aec817f28dfc20bfc81ff297fc23ff47854e6152d8142e854f1152c4149222a380a2a4a8295a8a9e62a450140bc54671505c140fc54bf151fca34aa732a96c2a97caa70aa9622a499551415552d5542d554f355229aa856aa33aa82eaa87eaa5faa8fe51a3d39834368d4be3d38434318da4c968a029696a9a96a6a7196914cd42b3d11c3417cd43f3d27c34ffa8d3e94c3a9bcea5f3e942ba984ed26574d09574355d4bd7d38d748a6ea1dbe80eba8beea17be93eba7f34e80c2683cde032f80c2143cc20193206184a869aa165e8194606c5b0306c0c07c3c5f030bc0c1fc33f9a742693c96672997ca6902966924c19134c2553cdd432f54c2393625a9836a683e9627a985ea68fe91f291d65a26c948bf251212a464954860255a26a548bea51234aa116d4863a5017ea41bda80ff58f669dd964b6995d669f39648e992573c60c73c95c33b7cc3df3c8ac9817e68df960be981fe697f963fe47abce6ab2daac2eabcf1ab2c6ac92356385b564ad595bd69e756455ac0bebc67ab05eac0febcbfab1fea35d6737d96d7697dd670fd96376c99eb1c35eb2d7ec2d7bcf3eb22bf6857d633fd82ff687fd65ffd8ffd1a9739a9c36a7cbe973869c31a7e4cc38e12c396bce96b3e71c3915e7c2b9711e9c17e7c3f9727e9cffe8d6b94d6e9bdbe5f6b943ee985b7267dc7097dc3577cbdd738fdc8a7be1deb80fee8bfbe17eb93fee1f6183827fc24dfd750000000049454e44ae426082";

// ---- A lost phone, as it would happen at home ----

struct Home {
    /// Daniel's: an always-on computer, a laptop and a phone.
    dan: Vec<Dev>,
    /// Ruth's: the same, the phone last.
    ruth: Vec<Dev>,
    /// A friend of both.
    fay: Dev,
    words: String,
    t: Told,
    root: tempfile::TempDir,
}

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

fn quick(root: &Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    for (k, v) in [
        ("CARDINAL2_TEST_FILL_GAP_MS", "200"),
        ("CARDINAL2_TEST_FILL_WHOLE_MS", "1500"),
        ("CARDINAL2_TEST_PULL_SECS", "2"),
    ] {
        d.env.push((k.into(), v.into()));
    }
    d.start();
    d
}

fn always_on(d: &Dev) {
    ask(
        d,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    let at = format!("127.0.0.1:{}", d.port);
    wait("it is a host", 60, || {
        d.try_cli(&["host", "--address", &at]).status.success()
    });
}

fn meet(a: &Dev, name_a: &str, b: &Dev, name_b: &str) {
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--for", name_b]);
    b.cli(&["accept", code.trim(), "--name", name_a]);
    wait("each lists the other", 60, || {
        a.cli(&["contacts"]).contains(name_b) && b.cli(&["contacts"]).contains(name_a)
    });
}

/// `d`'s person starts a space of an application in their window, with a
/// first thing in it.
fn started(d: &Dev, app: &str, name: &str, kind: u64, what: &str) -> Vec<u8> {
    let mut w = Prog::window(d);
    let r = w.ask(
        Record::new()
            .with(0, 4u64)
            .with(1, root_of(app))
            .with(2, name),
    );
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    w.add(name, kind, what).unwrap();
    r.bytes(2).unwrap().to_vec()
}

fn shared(d: &Dev, name: &str, with: &str, other: &Dev) {
    let mut w = Prog::window(d);
    let s = w.space(name).unwrap();
    w.send(Record::new().with(0, 11u64).with(1, s));
    say_yes(d, json!({"people": [with], "role": "writer"}));
    w.recv();
    let mut o = Json::Null;
    wait("it is offered", 60, || {
        o = ask(other, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        o["name"] == name
    });
    ask(
        other,
        &json!({"cmd": "app-join", "space": o["space"], "reach": true}),
    );
}

/// The ticked rows of the pattern.
fn ticked(d: &Dev) -> usize {
    let mut w = Prog::window(d);
    let Some(s) = w.space("Knitting") else {
        return 0;
    };
    let all = w.nodes(&s).into_iter();
    all.filter(|n| n.uint(2).unwrap() == 2 && field(n, 11).is_some())
        .count()
}

const TICKED: usize = 3;

/// Which of Ruth's devices manages the others.
#[derive(Clone, Copy, PartialEq)]
enum Began {
    /// She began on her phone, and it alone does.
    Phone,
    /// On the computer that is always on, and it alone does.
    Computer,
    /// On that computer, and she let the laptop do so too.
    ComputerAndLaptop,
}

fn home(began: Began) -> Home {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let dan: Vec<Dev> = ["dsj", "dlap", "dphone"].map(|n| quick(r, n)).into();
    let ruth: Vec<Dev> = ["rsj", "rlap", "rphone"].map(|n| quick(r, n)).into();
    let fay = quick(r, "fay");
    dan[0].cli(&["init", "--yes", "--name", "Daniel"]);
    let first = if began == Began::Phone { 2 } else { 0 };
    let words = words_from(&ruth[first].cli(&["init", "--yes", "--name", "Ruth"]));
    fay.cli(&["init", "--yes", "--name", "Fay"]);
    dan[0].wait_mounted();
    ruth[first].wait_mounted();
    fay.wait_mounted();
    pair(&dan[0], &dan[1]);
    pair(&dan[0], &dan[2]);
    for n in (0..3).filter(|n| *n != first) {
        let manages = n == 1 && began == Began::ComputerAndLaptop;
        pair_as(&ruth[first], &ruth[n], manages, None);
    }
    always_on(&dan[0]);
    always_on(&ruth[0]);
    meet(&dan[0], "Daniel", &ruth[first], "Ruth");
    meet(&fay, "Fay", &ruth[first], "Ruth");
    meet(&fay, "Fay", &dan[0], "Daniel");
    let (sj, lap, phone) = (&ruth[0], &ruth[1], &ruth[2]);
    wait("all know all", 90, || {
        ruth.iter().all(|d| d.cli(&["contacts"]).contains("Daniel"))
            && dan.iter().all(|d| d.cli(&["contacts"]).contains("Ruth"))
    });

    // a shared list of hers, made on the phone, recipes of his, recipes and
    // a pattern of her own, with her place in it
    started(phone, "Shopping list", "Groceries", 1, "Milk");
    shared(phone, "Groceries", "Daniel", &dan[2]);
    started(&dan[1], "Recipes", "Suppers", 1, "Pie");
    shared(&dan[1], "Suppers", "Ruth", phone);
    started(phone, "Recipes", "Grandma's", 1, "Bread");
    let (answer, pdf) = (trial("throw.answer.txt"), trial("throw.pdf"));
    lap.cli(&[
        "import", "add", &answer, "--pages", &pdf, "--new", "Knitting", "--yes",
    ]);
    wait("the pattern is on the phone", 60, || {
        Prog::window(phone).space("Knitting").is_some()
    });
    let mut w = Prog::window(phone);
    let s = w.space("Knitting").unwrap();
    let mut rows = Vec::new();
    wait("its rows are", 60, || {
        rows = w.nodes(&s);
        rows.retain(|n| n.uint(2).unwrap() == 2);
        rows.len() >= 44
    });
    for n in &rows[..TICKED] {
        let id = n.bytes(1).unwrap().to_vec();
        let tick = Record::new()
            .with(0, 33u64)
            .with(1, id)
            .with(2, 11u64)
            .with(3, true);
        w.write(&s, vec![tick]).unwrap();
    }
    // files of her own, a folder the two share, and what they said
    std::fs::write(phone.p("photo.jpg"), vec![7u8; 300_000]).unwrap();
    std::fs::write(phone.p("People/Daniel/plan.txt"), "from ruth").unwrap();
    phone.cli(&["say", "Daniel", "I am at the shop"]);
    dan[2].cli(&["say", "Ruth", "bring bread"]);
    for d in [sj, lap, phone] {
        wait(
            &format!("{} has everything before the loss", d.name),
            120,
            || has_everything(d).iter().all(|x| x.1),
        );
    }
    wait("daniel has his", 60, || {
        dan.iter().all(|d| {
            has(d, "Ruth", "I am at the shop")
                && Prog::window(d).texts("Groceries", 1) == ["Milk"]
                && read(&d.p("People/Ruth/plan.txt")).is_some()
        })
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    Home {
        dan,
        ruth,
        fay,
        words,
        t: Told::default(),
        root,
    }
}

/// Her photo, in her files or in what they were before (D341).
fn photo(d: &Dev) -> bool {
    let all = ["photo.jpg", "Old files/photo.jpg"].map(|p| std::fs::read(d.p(p)));
    all.into_iter().flatten().any(|b| b == [7u8; 300_000])
}

fn has_everything(d: &Dev) -> Vec<(&'static str, bool)> {
    let mut w = Prog::window(d);
    let c = d.cli(&["contacts"]);
    vec![
        (
            "the shared list",
            w.texts("Groceries", 1).contains(&"Milk".into()),
        ),
        ("his recipes", w.texts("Suppers", 1).contains(&"Pie".into())),
        ("her own recipes", w.texts("Grandma's", 1) == ["Bread"]),
        ("the pattern, with her place in it", ticked(d) == TICKED),
        ("her own photo", photo(d)),
        (
            "the shared folder",
            read(&d.p("People/Daniel/plan.txt")).as_deref() == Some("from ruth"),
        ),
        (
            "what they said",
            has(d, "Daniel", "I am at the shop") && has(d, "Daniel", "bring bread"),
        ),
        ("her people", c.contains("Daniel") && c.contains("Fay")),
    ]
}

/// What waits for her word, or for a device that is off, is not here yet.
const NOT_YET: &[&str] = &["*"];
/// All of it is.
const ALL: &[&str] = &[];

/// What of hers `d` has within `secs`, said thing by thing: all of it, but
/// what may be `missing`.
fn look_at_all(t: &mut Told, d: &Dev, secs: u64, missing: &[&str]) {
    let began = std::time::Instant::now();
    let mut there = has_everything(d);
    let may_miss = |what: &str| missing.contains(&what) || missing == NOT_YET;
    while !there.iter().all(|x| x.1 || may_miss(x.0)) && began.elapsed().as_secs() < secs {
        std::thread::sleep(std::time::Duration::from_millis(500));
        there = has_everything(d);
    }
    for (what, ok) in there {
        if may_miss(what) {
            t.note(format!("{}: {what}: {ok}", d.name));
            continue;
        }
        t.see(&format!("{} has {what}", d.name), 0, || ok);
    }
}

/// Things go both ways between `d` of Ruth's and Daniel's phone, which is
/// asked nothing of him.
fn both_ways(t: &mut Told, d: &Dev, dan: &[Dev], round: &str, secs: u64) {
    let (hers, his) = (format!("hers {round}"), format!("his {round}"));
    let o = d.try_cli(&["say", "Daniel", &hers]);
    t.see(&format!("{round}: she can write to him"), 0, || {
        o.status.success()
    });
    if !o.status.success() {
        t.note(String::from_utf8_lossy(&o.stderr));
    }
    dan[2].try_cli(&["say", "Ruth", &his]);
    t.see(&format!("{round}: words go both ways"), secs, || {
        dan.iter().all(|x| has(x, "Ruth", &hers)) && has(d, "Daniel", &his)
    });
    let a = Prog::window(d).add("Groceries", 1, &hers);
    let b = Prog::window(&dan[2]).add("Groceries", 1, &his);
    t.see(&format!("{round}: the list goes both ways"), secs, || {
        let there = |d: &Dev| {
            let all = Prog::window(d).texts("Groceries", 1);
            all.contains(&hers) && all.contains(&his)
        };
        a.is_ok() && b.is_ok() && there(d) && there(&dan[2])
    });
    for (who, e) in [("her", a.err()), ("his", b.err())] {
        if let Some(e) = e {
            t.note(format!("{who} item: {e}"));
        }
    }
    let f = format!("{}.txt", round.replace(' ', "-"));
    let w = std::fs::write(d.p(&format!("People/Daniel/hers-{f}")), &hers);
    let v = std::fs::write(dan[2].p(&format!("People/Ruth/his-{f}")), &his);
    t.see(&format!("{round}: the folder goes both ways"), secs, || {
        w.is_ok()
            && v.is_ok()
            && read(&dan[2].p(&format!("People/Ruth/hers-{f}"))).as_ref() == Some(&hers)
            && read(&d.p(&format!("People/Daniel/his-{f}"))).as_ref() == Some(&his)
    });
}

/// The lost phone is turned on by whoever found it: it gets nothing of what
/// was written since, and what it writes is nobody's.
fn found(t: &mut Told, phone: &mut Dev, dan: &[Dev], hers: &Dev, round: &str) {
    phone.start();
    std::thread::sleep(std::time::Duration::from_secs(5));
    t.note(format!(
        "the lost phone's status: removed {}",
        phone.status()["removed"]
    ));
    let o = phone.try_cli(&["say", "Daniel", "send money"]);
    t.note(format!("it writes: {}", String::from_utf8_lossy(&o.stderr)));
    let _ = Prog::window(phone).add("Groceries", 1, "Whisky");
    let _ = std::fs::write(phone.p("People/Daniel/virus.txt"), "x");
    Prog::window(hers)
        .add("Groceries", 1, "after the loss")
        .unwrap();
    hers.cli(&["say", "Daniel", "after the loss"]);
    let _ = std::fs::write(hers.p("private.txt"), "after the loss");
    std::thread::sleep(std::time::Duration::from_secs(25));
    let new = format!("hers {round}");
    let list = Prog::window(phone).texts("Groceries", 1);
    t.note(format!("the list on the lost phone: {list:?}"));
    t.see("the lost phone gets nothing more", 0, || {
        !list.contains(&new)
            && !list.contains(&"after the loss".to_owned())
            && !has(phone, "Daniel", &new)
            && !has(phone, "Daniel", "after the loss")
            && !phone.p("private.txt").exists()
            && !phone
                .p(&format!(
                    "People/Daniel/hers-{}.txt",
                    round.replace(' ', "-")
                ))
                .exists()
    });
    t.see("and what it writes reaches nobody", 0, || {
        dan.iter().chain([hers]).all(|d| {
            let who = if d.name == hers.name {
                "Daniel"
            } else {
                "Ruth"
            };
            !has(d, who, "send money")
                && !Prog::window(d)
                    .texts("Groceries", 1)
                    .contains(&"Whisky".into())
                && !d.p(&format!("People/{who}/virus.txt")).exists()
        })
    });
    phone.stop();
}

/// What Daniel sees of what the lost phone had written, with nothing asked
/// of him.
fn daniel_has(t: &mut Told, dan: &[Dev], round: &str, all: bool) {
    let d = &dan[2];
    std::thread::sleep(std::time::Duration::from_secs(3));
    let there = [
        (
            "Daniel's list has what was in it",
            Prog::window(d)
                .texts("Groceries", 1)
                .contains(&"Milk".into()),
        ),
        (
            "Daniel has the folder's file",
            read(&d.p("People/Ruth/plan.txt")).is_some(),
        ),
    ];
    for (what, ok) in there {
        match all {
            true => _ = t.see(&format!("{round}: {what}"), 0, || ok),
            false => t.note(format!("{round}: {what}: {ok}")),
        }
    }
    let v = reply(d, &json!({"cmd": "messages", "who": "Ruth"}));
    let hers = v["messages"].as_array().cloned().unwrap_or_default();
    let hers = hers.iter().find(|m| m["text"] == "I am at the shop");
    let marked = hers.map(|m| m["unconfirmed"] == true);
    t.note(format!("{round}: her message with him, marked: {marked:?}"));
}

fn reviews(t: &mut Told, d: &Dev) {
    let r = ask(d, &json!({"cmd": "review"}));
    let all = r["spaces"].as_array().cloned().unwrap_or_default();
    let all: Vec<String> = all
        .iter()
        .map(|s| {
            let latest = s["latest"].as_array().cloned().unwrap_or_default();
            let latest: Vec<_> = latest.iter().map(|m| m["text"].clone()).collect();
            let here = if s["held"] == true {
                ""
            } else {
                ", not here yet"
            };
            format!("{}{here}: {}", s["name"], Json::from(latest))
        })
        .collect();
    t.note(format!(
        "{} asks her to review {}: {all:?}",
        d.name,
        all.len()
    ));
    t.see("each is called something she knows", 0, || {
        !all.iter()
            .any(|s| s.contains("A space (") || s.contains("Cardinal"))
    });
}

fn done(t: Told) {
    let bad: Vec<_> = t.0.iter().filter(|l| l.starts_with("NOT")).collect();
    let n = t.0.len();
    println!(
        "TRIAL {} {} of {n} did not come to be",
        which_test(),
        bad.len()
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

fn out(o: &std::process::Output) -> String {
    let s = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    s(&o.stdout) + &s(&o.stderr)
}

const LOST: &[&str] = &["--lost"];

/// (a) She takes the phone off and adds a new one, from her laptop.
fn from_the_laptop(began: Began, lost: &[&str]) {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let mut h = home(began);
    let mut phone = h.ruth.pop().unwrap();
    phone.stop();
    let lap = &h.ruth[1];
    let removal = [&["remove-device", "rphone"], lost].concat();
    let o = lap.cli_input(&removal, "");
    let asked = !o.status.success();
    h.t.note(format!(
        "removing it asks for the words: {asked}: {}",
        out(&o)
    ));
    let w = format!("{}\n", h.words);
    if asked {
        let o = lap.cli_input(&removal, &w);
        h.t.note(out(&o));
        h.t.see("the phone is taken off", 0, || o.status.success());
    }
    std::thread::sleep(std::time::Duration::from_secs(3));
    let r = reply(lap, &json!({"cmd": "recover"}));
    let kept = r["kept_members"].as_array().cloned().unwrap_or_default();
    h.t.see("whom it added is told by the list's name", 0, || {
        kept.iter().all(|m| m["name"] == "Groceries")
    });
    daniel_has(&mut h.t, &h.dan, "the phone taken off", lost.is_empty());
    h.t.note("on the laptop, the phone taken off");
    let set_aside = if lost.is_empty() { ALL } else { NOT_YET };
    look_at_all(&mut h.t, lap, 10, set_aside);
    reviews(&mut h.t, lap);
    let new = quick(h.root.path(), "new");
    let said = pair_as(
        lap,
        &new,
        began == Began::Phone,
        asked.then_some(w.as_str()),
    );
    h.t.note(said);
    look_at_all(&mut h.t, &new, 60, set_aside);
    // each space is asked about once it is there
    let asks = |d: &Dev| {
        let r = ask(d, &json!({"cmd": "review"}));
        r["spaces"].as_array().map_or(0, Vec::len)
    };
    h.t.see("the new one asks what the laptop does", 60, || {
        asks(&new) == asks(lap)
    });
    reviews(&mut h.t, &new);
    if review_all(&new) > 0 {
        h.t.note("she kept all");
        daniel_has(&mut h.t, &h.dan, "she kept all", true);
        look_at_all(&mut h.t, &new, 60, ALL);
        look_at_all(&mut h.t, lap, 10, ALL);
    }
    // alone with Daniel: her others are off
    for d in &mut h.ruth {
        d.stop();
    }
    both_ways(&mut h.t, &new, &h.dan, "new phone", 90);
    for d in &mut h.ruth {
        d.start();
        d.wait_mounted();
    }
    both_ways(&mut h.t, &h.ruth[1], &h.dan, "laptop", 90);
    found(&mut h.t, &mut phone, &h.dan, &new, "new phone");
    done(h.t);
}

#[test]
fn lost_a_from_the_laptop_with_the_computer_first() {
    from_the_laptop(Began::Computer, LOST);
}

#[test]
fn lost_a_from_the_laptop_which_manages_her_devices() {
    from_the_laptop(Began::ComputerAndLaptop, LOST);
}

#[test]
fn lost_a_from_the_laptop_with_the_phone_first() {
    from_the_laptop(Began::Phone, LOST);
}

/// Nobody else could have used it: she says she no longer uses it.
#[test]
fn lost_a_and_nobody_else_wrote_with_it() {
    from_the_laptop(Began::ComputerAndLaptop, &[]);
}

/// How much Ruth says in the list of where her devices are reached, as `d`
/// has it.
fn reached(d: &Dev, ruth: &Json) -> u64 {
    let token = ask(d, &json!({"cmd": "inspect-on"}))["token"].clone();
    let all = ask(d, &json!({"cmd": "inspect", "token": token}));
    let all = all["spaces"].as_array().cloned().unwrap_or_default();
    let mut most = 0;
    for s in all.iter().filter(|s| s["label"] == "Groceries") {
        let s = ask(
            d,
            &json!({"cmd": "inspect-space", "token": token, "space": s["id"]}),
        );
        let nodes = s["reach"].as_array().cloned().unwrap_or_default();
        let hers = nodes.iter().find(|n| n["identity"] == *ruth);
        most = most.max(hers.and_then(|n| n["bytes"].as_u64()).unwrap_or(0));
    }
    most
}

/// Whoever has the lost phone deletes something from the shared list and from
/// the shared folder, and the phone then writes in the list by itself. She
/// says of the change that it was not her: it is that which is asked about,
/// not the phone's own note, and both are undone for her and for Daniel.
#[test]
fn what_a_stranger_deleted_is_back_when_she_says_so() {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let mut h = home(Began::Computer);
    let mut t = std::mem::take(&mut h.t);
    let mut phone = h.ruth.pop().unwrap();
    let lap = &h.ruth[1];
    let ruth = lap.status()["identity_id"].clone();
    // her laptop and Daniel wrote last, which vouches for all before it
    Prog::window(&h.dan[2])
        .add("Groceries", 1, "Bread")
        .unwrap();
    std::fs::write(h.dan[2].p("People/Ruth/list.txt"), "from daniel").unwrap();
    wait("the laptop has both", 60, || {
        Prog::window(lap).texts("Groceries", 1).len() == 2
            && read(&lap.p("People/Daniel/list.txt")).is_some()
    });
    Prog::window(lap).add("Groceries", 1, "Eggs").unwrap();
    lap.cli(&["say", "Daniel", "thanks"]);
    let everyone = |h: &Home, all: &dyn Fn(&Dev) -> bool| h.dan.iter().chain(&h.ruth).all(all);
    let whole = ["Bread", "Eggs", "Milk"];
    // where she is reached about the list, as she lets Daniel know, or not
    let lets_know = |d: &Dev, share: bool| {
        let token = ask(d, &json!({"cmd": "inspect-on"}))["token"].clone();
        let all = ask(d, &json!({"cmd": "inspect", "token": token}));
        let all = all["spaces"].as_array().cloned().unwrap_or_default();
        let list = all.iter().find(|s| s["label"] == "Groceries").unwrap();
        reply(
            d,
            &json!({"cmd": "group-reach", "group": list["id"], "share": share}),
        )
    };
    let list = |d: &Dev| Prog::window(d).texts("Groceries", 1);
    wait("all have all three", 60, || {
        everyone(&h, &|d| list(d) == whole) && list(&phone) == whole
    });
    wait("and the phone the file", 60, || {
        read(&phone.p("People/Daniel/list.txt")).is_some() && has(&phone, "Daniel", "thanks")
    });
    lets_know(lap, true);
    wait("Daniel knows where she is reached", 60, || {
        reached(&h.dan[2], &ruth) > 0
    });
    std::thread::sleep(std::time::Duration::from_secs(5));
    let before = reached(&h.dan[2], &ruth);

    // the stranger
    let mut w = Prog::window(&phone);
    let s = w.space("Groceries").unwrap();
    let bread = w.nodes(&s).into_iter().find(|n| {
        let name = field(n, 1);
        name.as_ref().and_then(Value::as_text) == Some("Bread")
    });
    let id = bread.unwrap().bytes(1).unwrap().to_vec();
    w.write(&s, vec![Record::new().with(0, 35u64).with(1, id)])
        .unwrap();
    std::fs::remove_file(phone.p("People/Daniel/list.txt")).unwrap();
    wait("they are gone for all", 60, || {
        everyone(&h, &|d| list(d) == ["Eggs", "Milk"])
            && !h.dan[2].p("People/Ruth/list.txt").exists()
            && !h.ruth[1].p("People/Daniel/list.txt").exists()
    });
    let r = lets_know(&phone, false);
    t.note(format!("the phone's own entry: {r}"));
    wait("the phone's own entry is with Daniel", 60, || {
        reached(&h.dan[2], &ruth) < before
    });
    phone.stop();

    let lap = &h.ruth[1];
    let removal = ["remove-device", "rphone", "--lost"];
    let o = lap.cli_input(&removal, "");
    if !o.status.success() {
        let o = lap.cli_input(&removal, &format!("{}\n", h.words));
        assert!(o.status.success(), "{}", out(&o));
    }
    let waits = |d: &Dev, name: &str| {
        let r = ask(d, &json!({"cmd": "review"}));
        let all = r["spaces"].as_array().cloned().unwrap_or_default();
        all.into_iter().find(|s| s["name"] == name)
    };
    for (name, deleted) in [("Groceries", "Bread"), ("Daniel", "list.txt")] {
        wait(&format!("{name} waits for her"), 60, || {
            waits(lap, name).is_some_and(|s| s["held"] == true)
        });
        let s = waits(lap, name).unwrap();
        t.note(format!("{name}: {}", s["latest"]));
        let latest = s["latest"].as_array().unwrap();
        let said = format!("Deleted \"{deleted}\"");
        t.see(&format!("{name} asks of the change"), 0, || {
            latest.len() == 1 && latest[0]["text"].as_str().unwrap().starts_with(&said)
        });
        let r = reply(
            lap,
            &json!({"cmd": "review-keep", "space": s["space"], "not_me": [latest[0]["id"]]}),
        );
        t.note(format!("not her: {r}"));
    }
    t.see("the item is back for all", 60, || {
        everyone(&h, &|d| list(d) == whole)
    });
    t.see("and the file", 60, || {
        read(&h.dan[2].p("People/Ruth/list.txt")).is_some()
            && read(&lap.p("People/Daniel/list.txt")).is_some()
    });
    t.see("neither is asked about again", 0, || {
        waits(lap, "Groceries").is_none() && waits(lap, "Daniel").is_none()
    });
    t.see("Daniel knows again where she is reached", 60, || {
        reached(&h.dan[2], &ruth) >= before
    });
    both_ways(&mut t, &h.ruth[1], &h.dan, "after it", 90);
    t.see("and they are still there", 0, || {
        everyone(&h, &|d| {
            let all = list(d);
            whole.iter().all(|w| all.contains(&w.to_string()))
        })
    });
    done(t);
}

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
    said.lines()
        .find(|l| l.starts_with("cardinal:"))
        .unwrap()
        .to_owned()
}

/// (b) She has her 24 words. `stores`: Daniel's computer stores for her.
/// `computer_on`: hers at home is on.
fn with_words(stores: bool, computer_on: bool) {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let mut h = home(Began::Computer);
    if stores {
        h.dan[0].cli(&["storing", "offer", "Ruth", "--room", "5 GB"]);
        wait("she hears of it", 60, || {
            h.ruth[1]
                .try_cli(&["storing", "accept", "Daniel"])
                .status
                .success()
        });
        std::thread::sleep(std::time::Duration::from_secs(20));
        h.t.note(ask(&h.ruth[1], &json!({"cmd": "storing"})));
    }
    let mut phone = h.ruth.pop().unwrap();
    phone.stop();
    h.ruth[1].stop();
    if !computer_on {
        h.ruth[0].stop();
    }
    let new = quick(h.root.path(), "new");
    let code = help(&h.dan[2], "Ruth");
    let restore = |more: &[&str]| {
        let mut a = vec!["recovery", "restore", "--code", &code];
        a.extend(more);
        new.cli_input(&a, &h.words)
    };
    let o = restore(&[]);
    h.t.note(format!("with the words and Daniel's code: {}", out(&o)));
    let there = ask(&new, &json!({"cmd": "status"}))["identity"].is_string();
    if !there {
        h.t.note("not back yet: she says all are gone");
        let o = restore(&["--all-gone", "--name", "Ruth"]);
        h.t.note(out(&o));
    }
    h.t.see("she is back", 0, || new.status()["identity"].is_string());
    new.wait_mounted();
    if there {
        h.t.note(new.cli(&["devices"]));
        h.t.note(out(
            &new.cli_input(&["remove-device", "rphone", "--lost"], "")
        ));
    }
    // what is offered her again, she says yes to
    let mut took = Vec::new();
    for _ in 0..40 {
        let o = ask(&new, &json!({"cmd": "app-offers"}))["offers"].clone();
        for o in o.as_array().cloned().unwrap_or_default() {
            took.push(o["name"].clone());
            reply(
                &new,
                &json!({"cmd": "app-join", "space": o["space"], "reach": true}),
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    h.t.note(format!("spaces offered her again: {took:?}"));
    look_at_all(&mut h.t, &new, 60, NOT_YET);
    reviews(&mut h.t, &new);
    let marked = |d: &Dev| {
        let v = reply(d, &json!({"cmd": "messages", "who": "Daniel"}));
        let all = v["messages"].as_array().cloned().unwrap_or_default();
        all.iter().filter(|m| m["unconfirmed"] == true).count()
    };
    h.t.note(format!("her messages marked: {}", marked(&new)));
    daniel_has(&mut h.t, &h.dan, "she is back", false);
    let t0 = review_all(&new);
    h.t.note(format!("kept all in {t0}"));
    std::thread::sleep(std::time::Duration::from_secs(5));
    // what only her own devices had
    let hers = [
        "her own recipes",
        "the pattern, with her place in it",
        "her own photo",
        "her people",
    ];
    let missing = if stores || computer_on { ALL } else { &hers };
    look_at_all(&mut h.t, &new, 60, missing);
    both_ways(&mut h.t, &new, &h.dan, "with words", 90);
    h.t.note(new.cli(&["devices"]));
    found(&mut h.t, &mut phone, &h.dan, &new, "with words");
    if !stores {
        // the computer at home, off that day, is on again
        if !computer_on {
            h.ruth[0].start();
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
        h.t.note(format!(
            "the computer: removed {}",
            h.ruth[0].status()["removed"]
        ));
        if h.ruth[0].status()["removed"] == true {
            let said = pair_with(&new, &h.ruth[0], false, None, &["--again"], &[]);
            h.t.note(said);
        }
        std::thread::sleep(std::time::Duration::from_secs(10));
        reviews(&mut h.t, &new);
        review_all(&new);
        look_at_all(&mut h.t, &new, 90, ALL);
    }
    done(h.t);
}

/// The hardest of the three: nobody stores anything for her, and everything
/// else of hers is off. What comes back, and when:
///
/// * With her words and an invitation from Daniel, once she has said that
///   all her devices are gone, and has kept the three spaces she is asked to
///   review: the shared list, his recipes, the shared folder, what the two of
///   them said, and Daniel as a contact.
/// * Not yet, since no other device holds it: her own recipes, the pattern and
///   her place in it, her own photos and files, and her other people.
/// * Once her home computer is on again and paired again (`--again`), and she
///   has kept the six more spaces it brings: all of that too, her own files in
///   the folder `Old files`.
///
/// Without that computer, what is not back by then stays lost: that is what
/// having somebody store for her is for.
#[test]
fn lost_b_words_and_nobody_stores() {
    with_words(false, false);
}

#[test]
fn lost_b_words_and_daniel_stores() {
    with_words(true, false);
}

#[test]
fn lost_b_words_and_her_computer_is_on() {
    with_words(false, true);
}

fn code_in(o: &str) -> String {
    let mut all = o.lines().map(str::trim);
    all.find(|l| l.starts_with("cardinal:")).unwrap().to_owned()
}

/// (c) She has neither the words nor a device that manages the others:
/// Daniel and Fay guard her. `stores` as above.
fn with_guardians(stores: bool, computer_on: bool) {
    if !fuse_available() {
        return skipping("no FUSE");
    }
    let mut h = home(Began::Phone);
    if stores {
        h.dan[0].cli(&["storing", "offer", "Ruth", "--room", "5 GB"]);
        wait("she hears of it", 60, || {
            h.ruth[1]
                .try_cli(&["storing", "accept", "Daniel"])
                .status
                .success()
        });
    }
    let gs = [&h.dan[2], &h.fay];
    for (g, n) in gs.iter().zip(["Daniel", "Fay"]) {
        h.ruth[2].cli(&["guardians", "ask", n]);
        wait("they are asked", 60, || {
            g.cli(&["guarding"])
                .contains("asked you to be their guardian")
        });
        g.cli(&["guarding", "accept", "Ruth"]);
    }
    wait("she names them", 60, || {
        let a = [
            "guardians",
            "set",
            "Daniel",
            "Fay",
            "--threshold",
            "2",
            "--delay",
            "4s",
        ];
        h.ruth[2].cli_input(&a, &h.words).status.success()
    });
    for g in gs {
        wait("they hold her account", 300, || {
            g.cli(&["guarding"])
                .contains("sealed copy of their account")
        });
    }
    std::thread::sleep(std::time::Duration::from_secs(if stores { 20 } else { 3 }));
    let mut phone = h.ruth.pop().unwrap();
    phone.stop();
    h.ruth[1].stop();
    if !computer_on {
        h.ruth[0].stop();
    }
    let new = quick(h.root.path(), "new");
    let mut fp = String::new();
    for g in gs {
        let c = code_in(&g.cli(&["guarding", "invite", "Ruth"]));
        let said = new.cli(&["recover", "start", &c]);
        fp = said
            .lines()
            .map(str::trim)
            .find(|l| {
                l.split(' ').count() == 5 && l.chars().all(|c| c.is_ascii_lowercase() || c == ' ')
            })
            .unwrap()
            .to_owned();
    }
    let act = |g: &Dev, verb: &str| {
        let mut a = vec!["guarding", verb, "Ruth"];
        a.extend(fp.split(' '));
        a.push("--yes");
        g.try_cli(&a).status.success()
    };
    for g in gs {
        wait("endorsed", 60, || act(g, "endorse"));
    }
    for g in gs {
        wait("confirmed", 90, || act(g, "confirm"));
    }
    let mut said = String::new();
    wait("she is back", 90, || {
        let o = new.try_cli(&["recover", "finish"]);
        said = out(&o);
        o.status.success()
    });
    h.t.note(said);
    let folder = |t: &mut Told| {
        t.see("she has her folder", 90, || {
            new.status()["mounted"].is_string()
        });
    };
    h.t.see("what Daniel is in has come back from him", 120, || {
        let r = ask(&new, &json!({"cmd": "review"}));
        let all = r["spaces"].as_array().cloned().unwrap_or_default();
        let came = |name: &str| all.iter().any(|s| s["name"] == name && s["held"] == true);
        came("Groceries") && came("Suppers")
    });
    if stores {
        folder(&mut h.t);
    }
    h.t.see("her new phone has its name", 10, || {
        let v = ask(&new, &json!({"cmd": "devices"}));
        let all = v["devices"].as_array().cloned().unwrap_or_default();
        all.iter().any(|d| d["this"] == true && d["name"] == "new")
    });
    look_at_all(&mut h.t, &new, 60, NOT_YET);
    let took = ask(&new, &json!({"cmd": "app-offers"}))["offers"].clone();
    h.t.note(format!("offered: {took}"));
    reviews(&mut h.t, &new);
    h.t.note(new.cli(&["contacts"]));
    if stores {
        both_ways(&mut h.t, &new, &h.dan, "before the review", 60);
    }
    daniel_has(&mut h.t, &h.dan, "she is back", false);
    h.t.note(format!("she keeps all: {}", review_all(&new)));
    let hers = [
        "her own recipes",
        "the pattern, with her place in it",
        "her own photo",
        "the shared folder",
    ];
    look_at_all(&mut h.t, &new, 30, if stores { ALL } else { &hers });
    daniel_has(&mut h.t, &h.dan, "she kept all", true);
    if computer_on {
        // her computer at home was on all the while, and is taken off too
        h.t.note(format!(
            "the computer: removed {}",
            h.ruth[0].status()["removed"]
        ));
        let said = pair_with(&new, &h.ruth[0], false, None, &["--again"], &[]);
        h.t.note(said);
        std::thread::sleep(std::time::Duration::from_secs(10));
        reviews(&mut h.t, &new);
        h.t.note(format!("she keeps all: {}", review_all(&new)));
        look_at_all(&mut h.t, &new, 60, ALL);
        folder(&mut h.t);
    } else {
        let again = reply(&new, &json!({"cmd": "recover"}));
        h.t.note(&again);
        for d in again["pair_again"].as_array().cloned().unwrap_or_default() {
            let gone = json!({"cmd": "recover-steps", "device": d["key"], "had": false});
            h.t.note(reply(&new, &gone));
        }
        folder(&mut h.t);
    }
    both_ways(&mut h.t, &new, &h.dan, "guardians", 60);
    found(&mut h.t, &mut phone, &h.dan, &new, "guardians");
    done(h.t);
}

#[test]
fn lost_c_guardians() {
    with_guardians(false, true);
}

#[test]
fn lost_c_guardians_and_daniel_stores() {
    with_guardians(true, true);
}

/// Shows a hole: nobody has her files space any more, and no new one is made,
/// so she has no folder of files again, nor the one she shares with Daniel.
#[test]
#[ignore = "shows a hole, decision pending: no files again after guardians, with every device gone and nobody storing"]
fn lost_c_guardians_and_all_else_gone() {
    with_guardians(false, false);
}
