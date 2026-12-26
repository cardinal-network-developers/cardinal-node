//! The application interface (`apps.md#the-application-interface`), driven
//! by the command-line calendar (`cardinal-calendar`), which speaks nothing
//! else: Ana starts a calendar and shares it with Ben, and Ben's calendar
//! program, once he approves it, sees her events. A program without an
//! approval sees nothing, and a write of a kind its documents do not
//! declare is refused.
//!
//! The calendar is a binary of its own crate: run with `cargo test
//! --workspace`, which builds it beside `cardinal`.

mod common;

use cardinal_encoding::{Record, Value};
use common::*;
use serde_json::{json, Value as Json};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn calendar_bin() -> PathBuf {
    let p = PathBuf::from(BIN).with_file_name("cardinal-calendar");
    assert!(
        p.exists(),
        "{} is not built: run the tests with `cargo test --workspace`",
        p.display()
    );
    p
}

fn person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start_with(&["--no-mount"]);
    let mut called = name.to_owned();
    called[..1].make_ascii_uppercase();
    d.cli(&["init", "--yes", "--name", &called]);
    d
}

fn app_socket(d: &Dev) -> PathBuf {
    d.home.join("control-apps.sock")
}

/// Where a device's bridge listens, when a test starts one: beside its data
/// directory, as the service writes nothing there of its own accord that
/// `cardinal2 clear` does not know of.
fn bridge_of(d: &Dev) -> PathBuf {
    d.home.with_extension("bridge")
}

fn calendar(d: &Dev) -> Command {
    let mut c = Command::new(calendar_bin());
    c.env("CARDINAL2_APP_SOCKET", app_socket(d));
    c
}

/// Runs the calendar to the end, which must succeed: what it printed.
fn cal(d: &Dev, args: &[&str]) -> String {
    let o = calendar(d).args(args).output().unwrap();
    assert!(
        o.status.success(),
        "{} cardinal-calendar {args:?}: {}{}",
        d.name,
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Starts the calendar, which will wait for its person.
fn cal_waiting(d: &Dev, args: &[&str]) -> Child {
    calendar(d)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

fn finished(c: Child) -> String {
    let o = c.wait_with_output().unwrap();
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// The person answers the one question waiting, as `cardinal2 approve` does.
fn answer(d: &Dev, args: &[&str]) -> Json {
    let mut q = Json::Null;
    wait("a question for the person", 30, || {
        let v = ask(d, &json!({"cmd": "app-questions"}));
        q = v["questions"][0].clone();
        !q.is_null()
    });
    let id = q["id"].as_u64().unwrap().to_string();
    let mut all = vec!["approve", id.as_str()];
    all.extend_from_slice(args);
    d.cli(&all);
    q
}

/// Ana invites Ben, and each calls the other by name.
fn meet(ana: &Dev, ben: &Dev) {
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    ben.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("ana lists ben", 30, || {
        ana.cli(&["contacts"]).to_lowercase().contains("ben")
    });
    ask(ana, &json!({"cmd": "contact", "who": "ben", "name": "Ben"}));
}

/// A program of the test's own: this test binary, at the application
/// interface, record by record.
struct Raw(Client);

impl Raw {
    fn new(d: &Dev) -> Raw {
        let c = Client::connect(&app_socket(d)).expect("the application interface listens");
        c.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        Raw(c)
    }

    fn ask(&mut self, r: Record) -> Record {
        self.0.send_raw(&r.encode()).unwrap();
        Record::decode(&self.0.recv_raw().unwrap().unwrap()).unwrap()
    }

    fn hello(&mut self, doc: &[u8]) -> Record {
        let r = self.ask(
            Record::new()
                .with(0, 1u64)
                .with(1, "Test")
                .with(2, Value::list([Value::from(doc.to_vec())])),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        r
    }
}

#[test]
fn ana_shares_a_calendar_with_ben_whose_program_sees_it() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&ana, &ben);

    // Ana starts a calendar: she is asked, and says yes
    let started = cal_waiting(&ana, &["new", "Ana's calendar"]);
    let q = answer(&ana, &[]);
    assert_eq!(q["asks"], "applications");
    let what = q["what"].as_str().unwrap();
    assert!(
        what.starts_with("Calendar wants to keep your things in Cardinal. Any program on"),
        "{q}"
    );
    let handle = finished(started).trim().to_owned();
    assert_eq!(handle.len(), 32, "{handle}");
    assert!(cal(&ana, &["list"]).contains("Ana's calendar"));
    cal(
        &ana,
        &[
            "add",
            "Ana's calendar",
            "Dentist",
            "20261126T090000",
            "--zone",
            "America/Chicago",
        ],
    );

    // she shares it with Ben, choosing him in Cardinal
    let sharing = cal_waiting(&ana, &["share", "Ana's calendar"]);
    let q = answer(&ana, &["--with", "Ben"]);
    assert_eq!(q["asks"], "share");
    assert_eq!(q["role"], "reader");
    let members = finished(sharing);
    assert!(members.contains("Ben: reader"), "{members}");

    // Ben is offered it, as a calendar, and takes it
    let mut space = String::new();
    wait("ben is offered ana's calendar", 60, || {
        let v = ask(&ben, &json!({"cmd": "app-offers"}));
        let o = &v["offers"][0];
        space = o["space"].as_str().unwrap_or("").to_owned();
        o["application"] == "Calendar"
    });
    assert!(ben
        .cli(&["apps", "offers"])
        .contains("Ana shares a calendar with you: Ana's calendar"));
    ben.cli(&["apps", "join", &space]);

    // his calendar program sees nothing until he approves it
    assert!(cal(&ben, &["list"]).trim().is_empty());
    let approving = cal_waiting(&ben, &["approve"]);
    let q = answer(&ben, &[]);
    assert_eq!(q["asks"], "applications");
    assert_eq!(q["change"], false, "{q}");
    let what = q["what"].as_str().unwrap();
    assert!(what.contains("wants to see your things"), "{q}");
    assert!(what.contains("You have 1 already."), "{q}");
    let asked = &q["applications"][0];
    assert_eq!(asked["title"], "Calendar", "{q}");
    assert_eq!(asked["spaces"][0]["name"], "Ana's calendar", "{q}");
    finished(approving);
    let listed = cal(&ben, &["list"]);
    assert!(listed.contains("Ana's calendar  (to see)"), "{listed}");
    wait("ben's calendar shows the dentist", 60, || {
        cal(&ben, &["events", "Ana's calendar"]).contains("20261126T090000  Dentist")
    });
    // and what she adds later
    cal(&ana, &["add", "Ana's calendar", "Choir", "20261127T190000"]);
    wait("ben's calendar shows choir", 60, || {
        cal(&ben, &["events", "Ana's calendar"]).contains("Choir")
    });
    // he may see it, not change it
    let o = calendar(&ben)
        .args(["add", "Ana's calendar", "Mine", "20261128"])
        .output()
        .unwrap();
    assert!(!o.status.success());

    // the approvals are in the account, and listed
    let approvals = ben.cli(&["apps", "approvals"]);
    assert!(
        approvals
            .contains("may see everything of yours in Calendar, now and later, on this device"),
        "{approvals}"
    );

    // a program without an approval, on Ben's device, sees nothing
    let doc = calendar(&ben).arg("document").output().unwrap().stdout;
    let mut other = Raw::new(&ben);
    let hello = other.hello(&doc);
    assert!(hello.list(7).unwrap().is_empty(), "{hello}");
    let spaces = other.ask(Record::new().with(0, 5u64));
    assert_eq!(spaces.uint(0).unwrap(), 0);
    assert!(spaces.list(2).unwrap().is_empty(), "{spaces}");
    // nor by a handle it got hold of
    let h = hex::decode(&handle).unwrap();
    let nodes = other.ask(Record::new().with(0, 7u64).with(1, h.clone()));
    assert_eq!(nodes.uint(0).unwrap(), 5, "{nodes}");
    // and nothing at all before hello
    let mut rude = Raw::new(&ben);
    assert_eq!(rude.ask(Record::new().with(0, 5u64)).uint(0).unwrap(), 5);

    // once Ben turns it off, his calendar program sees nothing again, and
    // he is not asked again (`apps.md#approvals`)
    let listed = ask(&ben, &json!({"cmd": "approvals"}));
    let id = listed["approvals"][0]["id"].as_str().unwrap().to_owned();
    ask(&ben, &json!({"cmd": "approval-revoke", "id": id}));
    wait("the revoked approval shows nothing", 30, || {
        cal(&ben, &["list"]).trim().is_empty()
    });
    let o = calendar(&ben)
        .args(["events", "Ana's calendar"])
        .output()
        .unwrap();
    let events = String::from_utf8_lossy(&o.stdout);
    assert!(!events.contains("Dentist"), "{events}");
    let o = calendar(&ben).arg("approve").output().unwrap();
    assert!(!o.status.success());
    // on again, from the command line, as it was
    ben.cli(&["apps", "allow", &id[..8]]);
    assert!(cal(&ben, &["list"]).contains("Ana's calendar  (to see)"));
}

/// D282: a share's question names the space as the person calls it
/// (`space_name`), beside the program's name; and `app-decline` says no to
/// a space offered, which `app-offers` lists no longer, on a restart too,
/// and which can no longer be taken. Another offered stays.
#[test]
fn an_offered_space_is_declined_and_a_share_names_its_space() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut ben = person(root.path(), "ben");
    meet(&ana, &ben);
    let ben_id = ben.status()["identity_id"].as_str().unwrap().to_owned();
    for name in ["Kitchen", "Garden"] {
        // asked for the first, and nothing for the next (D366)
        let started = cal_waiting(&ana, &["new", name]);
        if name == "Kitchen" {
            answer(&ana, &[]);
        }
        finished(started);
        let sharing = cal_waiting(&ana, &["share", name]);
        let q = if name == "Kitchen" {
            answer(&ana, &["--with", "Ben"])
        } else {
            // D283: a person is named by id, here the identity whole
            let mut q = Json::Null;
            wait("the share's question", 30, || {
                q = ask(&ana, &json!({"cmd": "app-questions"}))["questions"][0].clone();
                !q.is_null()
            });
            let by_id = format!("\u{0}{ben_id}");
            ask(
                &ana,
                &json!({"cmd": "app-answer", "id": q["id"], "yes": true, "people": [by_id]}),
            );
            q
        };
        assert_eq!(q["asks"], "share", "{q}");
        assert_eq!(q["space_name"], name, "{q}");
        assert_eq!(q["name"], "Calendar", "the program's: {q}");
        finished(sharing);
    }
    let offered = |d: &Dev| -> Vec<(String, String)> {
        let v = ask(d, &json!({"cmd": "app-offers"}));
        let all = v["offers"].as_array().cloned().unwrap_or_default();
        all.iter()
            .map(|o| {
                let s = |k: &str| o[k].as_str().unwrap_or_default().to_owned();
                (s("name"), s("space"))
            })
            .collect()
    };
    wait("ben is offered both", 60, || offered(&ben).len() == 2);
    let kitchen = offered(&ben)
        .into_iter()
        .find(|(n, _)| n == "Kitchen")
        .unwrap()
        .1;
    ask(&ben, &json!({"cmd": "app-decline", "space": kitchen}));
    let left: Vec<String> = offered(&ben).into_iter().map(|(n, _)| n).collect();
    assert_eq!(left, ["Garden"]);
    let no = reply(&ben, &json!({"cmd": "app-join", "space": kitchen}));
    assert_eq!(no["ok"], false, "{no}");
    // declined twice: nothing offered is it now
    let again = reply(&ben, &json!({"cmd": "app-decline", "space": kitchen}));
    assert_eq!(again["ok"], false, "{again}");
    // the no is kept in the account
    ben.stop();
    ben.start_with(&["--no-mount"]);
    let left: Vec<String> = offered(&ben).into_iter().map(|(n, _)| n).collect();
    assert_eq!(left, ["Garden"]);
}

#[test]
fn a_write_the_documents_do_not_allow_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let doc = calendar(&ana).arg("document").output().unwrap().stdout;
    // a malformed document is no document
    let mut bad = Raw::new(&ana);
    let mut broken = doc.clone();
    broken.push(0);
    let r = bad.ask(
        Record::new()
            .with(0, 1u64)
            .with(2, Value::list([Value::from(broken)])),
    );
    assert_ne!(r.uint(0).unwrap(), 0);

    // this test, as a program, asks to start a calendar, and Ana says yes
    let socket = app_socket(&ana);
    let doc2 = doc.clone();
    let started = std::thread::spawn(move || {
        let c = Client::connect(&socket).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        let mut p = Raw(c);
        let hello = p.hello(&doc2);
        let root = hello.list(4).unwrap()[0].as_bytes().unwrap().to_vec();
        let r = p.ask(Record::new().with(0, 4u64).with(1, root).with(2, "Tests"));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        (p, r.bytes(2).unwrap().to_vec())
    });
    answer(&ana, &[]);
    let (mut p, space) = started.join().unwrap();
    let write = |p: &mut Raw, op: Record| {
        p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.clone())
                .with(2, Value::list([Value::Record(op)])),
        )
    };
    let create = |kind: u64, fields: Record| {
        Record::new()
            .with(0, 32u64)
            .with(1, kind)
            .with(2, [0u8; 16])
            .with(3, "x")
            .with(4, fields)
    };
    // an event is written
    let ok = write(
        &mut p,
        create(2, Record::new().with(1, "Lunch").with(2, "20261201T120000")),
    );
    assert_eq!(ok.uint(0).unwrap(), 0, "{ok}");
    // a kind the calendar does not declare is refused, and says which op
    let r = write(&mut p, create(9, Record::new()));
    assert_eq!(r.uint(0).unwrap(), 6, "{r}");
    assert_eq!(r.uint(2).unwrap(), 0);
    // so is a title that is not text, and a control op
    let r = write(&mut p, create(2, Record::new().with(1, 5u64)));
    assert_eq!(r.uint(0).unwrap(), 6, "{r}");
    let r = write(&mut p, Record::new().with(0, 4u64));
    assert_eq!(r.uint(0).unwrap(), 6, "{r}");

    // the space holds one document node, the calendar's, whatever was
    // written since
    let nodes = p.ask(Record::new().with(0, 7u64).with(1, space.clone()));
    assert_eq!(
        nodes.list(2).unwrap().len(),
        1,
        "a program is not given document nodes"
    );

    // what changed since a sequence number, and a watch that says so
    let seq = nodes.uint(3).unwrap();
    let since = |p: &mut Raw, seq: u64| {
        let r = p.ask(
            Record::new()
                .with(0, 7u64)
                .with(1, space.clone())
                .with(4, seq),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        (r.list(2).unwrap().len(), r.uint(3).unwrap())
    };
    assert_eq!(since(&mut p, seq), (0, seq));
    let mut watching = Raw::new(&ana);
    watching.hello(&doc);
    assert_eq!(
        watching.ask(Record::new().with(0, 2u64)).uint(0).unwrap(),
        0
    );
    let event = |w: &mut Raw| Record::decode(&w.0.recv_raw().unwrap().unwrap()).unwrap();
    let first = event(&mut watching);
    assert_eq!(first.bytes(1).unwrap(), &space[..]);
    assert_eq!(first.uint(2).unwrap(), seq);
    let ok = write(
        &mut p,
        create(2, Record::new().with(1, "Tea").with(2, "20261202")),
    );
    assert_eq!(ok.uint(0).unwrap(), 0, "{ok}");
    let next = event(&mut watching);
    assert!(next.uint(2).unwrap() > seq, "{next}");
    let (changed, now) = since(&mut p, seq);
    assert_eq!((changed, now), (1, next.uint(2).unwrap()));
    // a number this service never gave is answered whole
    assert_eq!(since(&mut p, 5).0, 2);
    let token = ask(&ana, &json!({"cmd": "inspect-on"}))["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let shown = ask(&ana, &json!({"cmd": "inspect", "token": token}));
    let spaces = shown["spaces"].as_array().cloned().unwrap_or_default();
    let ours = spaces
        .iter()
        .find(|s| s["profile"].as_str().is_some_and(|p| p.len() == 64))
        .expect("the calendar space")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let docs = ask(
        &ana,
        &json!({"cmd": "inspect-nodes", "token": token, "space": ours, "kind": 0}),
    );
    assert_eq!(docs["nodes"].as_array().unwrap().len(), 1, "{docs}");
}

/// An application of guests, a document of its own (D105): a guest is a
/// member.
fn guests() -> Vec<u8> {
    let field = Record::new().with(1, 1u64).with(2, "who").with(3, 7u64);
    let guest = Record::new()
        .with(1, 1u64)
        .with(2, "guest")
        .with(3, Value::list([Value::from(0u64)]))
        .with(5, Value::list([Value::Record(field)]));
    Record::new()
        .with(0, 14u64)
        .with(1, "Guests")
        .with(2, "Who comes to an event.")
        .with(4, Record::new().with(1, true).with(2, 0u64))
        .with(5, Value::list([Value::Record(guest)]))
        .with(6, "Guests.\n")
        .encode()
}

/// What a program is given of a space whose document it did not give is
/// typed by the document the space holds: a member as a handle, never as
/// an identity. A question goes when the program that asked it does.
#[test]
fn another_application_s_members_are_handles_and_a_question_goes_with_its_asker() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let cal_doc = calendar(&ana).arg("document").output().unwrap().stdout;
    let guest_doc = guests();
    let guest_root = cardinal_space::application::name_of(&guest_doc);
    let connect = |d: &Dev, docs: &[&[u8]]| {
        let mut p = Raw::new(d);
        let docs = Value::List(docs.iter().map(|b| Value::from(b.to_vec())).collect());
        let hello = p.ask(Record::new().with(0, 1u64).with(1, "Test").with(2, docs));
        assert_eq!(hello.uint(0).unwrap(), 0, "{hello}");
        p
    };
    // a program with both documents starts a space of guests
    let socket = app_socket(&ana);
    let both = (cal_doc.clone(), guest_doc.clone());
    let started = std::thread::spawn(move || {
        let c = Client::connect(&socket).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        let mut p = Raw(c);
        let docs = Value::list([Value::from(both.0), Value::from(both.1)]);
        let hello = p.ask(Record::new().with(0, 1u64).with(1, "Both").with(2, docs));
        assert_eq!(hello.uint(0).unwrap(), 0, "{hello}");
        let r = p.ask(
            Record::new()
                .with(0, 4u64)
                .with(1, guest_root)
                .with(2, "Party"),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        (p, r.bytes(2).unwrap().to_vec())
    });
    answer(&ana, &[]);
    let (mut p, space) = started.join().unwrap();
    // and writes a guest: Ana, by her handle
    let members = p.ask(Record::new().with(0, 6u64).with(1, space.clone()));
    let me = members.list(2).unwrap()[0]
        .as_record()
        .unwrap()
        .bytes(1)
        .unwrap()
        .to_vec();
    let kind = 1u64;
    let op = Record::new()
        .with(0, 32u64)
        .with(1, kind)
        .with(2, [0u8; 16])
        .with(3, "ana")
        .with(4, Record::new().with(1, me.clone()));
    let ok = p.ask(
        Record::new()
            .with(0, 8u64)
            .with(1, space.clone())
            .with(2, Value::list([Value::Record(op)])),
    );
    assert_eq!(ok.uint(0).unwrap(), 0, "{ok}");
    // the same program, with the calendar's document alone, is given her
    // handle, typed by the document the space holds
    let mut q = connect(&ana, &[&cal_doc]);
    let nodes = q.ask(Record::new().with(0, 7u64).with(1, space.clone()));
    assert_eq!(nodes.uint(0).unwrap(), 0, "{nodes}");
    let all = nodes.list(2).unwrap();
    let guest = all
        .iter()
        .filter_map(Value::as_record)
        .find(|n| n.uint(2).is_ok_and(|k| k == kind))
        .expect("the guest is listed");
    let field = guest.list(5).unwrap()[0].as_record().unwrap().clone();
    assert_eq!(
        field.bytes(2).unwrap(),
        &me[..],
        "a handle, not an identity: {field}"
    );
    assert!(field.get(4).is_none(), "{field}");

    // a question waits for Ana while its asker is there, and goes with it
    let mut sharing = connect(&ana, &[&cal_doc, &guest_doc]);
    sharing
        .0
        .send_raw(&Record::new().with(0, 11u64).with(1, space.clone()).encode())
        .unwrap();
    wait("ana is asked", 30, || {
        ask(&ana, &json!({"cmd": "app-questions"}))["questions"][0]["asks"] == "share"
    });
    drop(sharing);
    wait("the question went with its asker", 30, || {
        ask(&ana, &json!({"cmd": "app-questions"}))["questions"]
            .as_array()
            .is_some_and(|q| q.is_empty())
    });
}

/// Sends `msg` on `s` with the descriptors `fds` (`SCM_RIGHTS`), as the
/// Android app does on the bridge.
fn send_with_fds(s: &socket2::Socket, msg: &[u8], fds: &[std::os::fd::RawFd]) {
    use std::os::fd::AsRawFd;
    let mut iov = libc::iovec {
        iov_base: msg.as_ptr() as *mut libc::c_void,
        iov_len: msg.len(),
    };
    let bytes = std::mem::size_of_val(fds);
    // SAFETY: CMSG_SPACE only computes a size.
    let mut control = vec![0u8; unsafe { libc::CMSG_SPACE(bytes as u32) } as usize];
    // SAFETY: all zeros is a valid msghdr, filled in below.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    if !fds.is_empty() {
        m.msg_control = control.as_mut_ptr().cast();
        m.msg_controllen = control.len() as _;
        // SAFETY: `control` has room for one header and `fds`.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(bytes as u32) as _;
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(c).cast(), fds.len());
        }
    }
    // SAFETY: `m` points at `iov` and `control`, which outlive the call.
    let n = unsafe { libc::sendmsg(s.as_raw_fd(), &m, 0) };
    assert_eq!(n, msg.len() as isize, "{}", std::io::Error::last_os_error());
}

fn seqpacket_recv(s: &socket2::Socket) -> Record {
    let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 256 * 1024];
    let n = s.recv(&mut buf).unwrap();
    // SAFETY: `recv` initialised the first `n` bytes.
    let got: Vec<u8> = buf[..n]
        .iter()
        .map(|b| unsafe { b.assume_init() })
        .collect();
    Record::decode(&got).unwrap()
}

/// On Android a program of another app reaches the service through the
/// app, which names it (`apps.rs`, The bridge): the service serves the
/// connection the app hands over, for that program, isolated, and its
/// questions do not say that any program could read everything. What is
/// not one connection and one name is refused, and the connection closed.
#[test]
fn a_program_through_the_bridge_is_named_by_the_app_and_isolated() {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::os::fd::AsRawFd;
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let bridge = bridge_of(&ana);
    ana.env.push((
        "CARDINAL2_APP_BRIDGE".into(),
        bridge.to_string_lossy().into_owned(),
    ));
    ana.start_with(&["--no-mount"]);
    ana.cli(&["init", "--yes", "--name", "Ana"]);
    wait("the bridge listens", 30, || bridge.exists());
    let app = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    app.connect(&SockAddr::unix(&bridge).unwrap()).unwrap();
    app.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let name = "org.example.calendar 3f2a9c";

    // a name without a connection, a connection without a name, and a
    // name of two lines: each refused as malformed
    let named = Record::new().with(1, name).encode();
    send_with_fds(&app, &named, &[]);
    assert_eq!(seqpacket_recv(&app).uint(0).unwrap(), 2);
    let (_, spare) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    send_with_fds(&app, &Record::new().encode(), &[spare.as_raw_fd()]);
    assert_eq!(seqpacket_recv(&app).uint(0).unwrap(), 2);
    let two_lines = Record::new().with(1, "a\nb").encode();
    send_with_fds(&app, &two_lines, &[spare.as_raw_fd()]);
    assert_eq!(seqpacket_recv(&app).uint(0).unwrap(), 2);
    // a stream is not a connection of the interface's kind
    let (_, stream) = Socket::pair(Domain::UNIX, Type::STREAM, None).unwrap();
    send_with_fds(&app, &named, &[stream.as_raw_fd()]);
    assert_eq!(seqpacket_recv(&app).uint(0).unwrap(), 1);

    // the app hands one end of a pair over, with the program's name, and
    // the program the other
    let (program, theirs) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    send_with_fds(&app, &named, &[theirs.as_raw_fd()]);
    let r = seqpacket_recv(&app);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    drop(theirs);
    program
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let doc = calendar(&ana).arg("document").output().unwrap().stdout;
    let cal_root = cardinal_space::application::name_of(&doc);
    let hello = Record::new()
        .with(0, 1u64)
        .with(1, "Calendar")
        .with(2, Value::list([Value::from(doc)]));
    program.send(&hello.encode()).unwrap();
    let r = seqpacket_recv(&program);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.text(5).unwrap(), name, "{r}");
    assert_eq!(r.opt_bool(6).unwrap(), Some(true), "isolated: {r}");

    // it asks for a new calendar, and the person whether it may keep any:
    // the question says nothing of other programs
    let new = Record::new()
        .with(0, 4u64)
        .with(1, cal_root)
        .with(2, "Garden club");
    program.send(&new.encode()).unwrap();
    let mut q = Json::Null;
    wait("a question for the person", 30, || {
        let v = ask(&ana, &json!({"cmd": "app-questions"}));
        q = v["questions"][0].clone();
        !q.is_null()
    });
    assert_eq!(q["program"], name, "{q}");
    let what = q["what"].as_str().unwrap();
    assert_eq!(what, "Calendar wants to keep your things in Cardinal.");
    ask(
        &ana,
        &json!({"cmd": "app-answer", "id": q["id"], "yes": false}),
    );
    let r = seqpacket_recv(&program);
    assert_eq!(r.uint(0).unwrap(), 5, "the person said no: {r}");

    // a program that connects itself, as on Linux, is named by what it
    // runs, and not isolated: its questions say so
    let mut p = Raw::new(&ana);
    let doc = calendar(&ana).arg("document").output().unwrap().stdout;
    let r = p.hello(&doc);
    assert_eq!(r.opt_bool(6).unwrap(), None, "{r}");
    let me = std::env::current_exe().unwrap();
    assert_eq!(r.text(5).unwrap(), me.to_string_lossy(), "{r}");
    let said = cal(&ana, &["program"]);
    let bin = calendar_bin();
    assert_eq!(
        said.trim(),
        format!("{}  (not isolated)", bin.to_string_lossy())
    );
}

// ---- D318 to D322: the application interface the suite needs ----

/// A person whose service names programs as the app names them, through
/// the bridge (debug builds), so that one test has programs of several
/// names on one device.
fn bridged_person(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    let bridge = bridge_of(&d);
    d.env.push((
        "CARDINAL2_APP_BRIDGE".into(),
        bridge.to_string_lossy().into_owned(),
    ));
    d.start_with(&["--no-mount"]);
    let mut called = name.to_owned();
    called[..1].make_ascii_uppercase();
    d.cli(&["init", "--yes", "--name", &called]);
    wait("the bridge listens", 30, || bridge.exists());
    d
}

/// A program the app names `name`, on `d`'s bridge.
struct Prog(socket2::Socket);

impl Prog {
    fn new(d: &Dev, name: &str, docs: &[&[u8]]) -> Prog {
        use socket2::{Domain, SockAddr, Socket, Type};
        use std::os::fd::AsRawFd;
        let app = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        app.connect(&SockAddr::unix(bridge_of(d)).unwrap()).unwrap();
        app.set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let (program, theirs) = Socket::pair(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        send_with_fds(
            &app,
            &Record::new().with(1, name).encode(),
            &[theirs.as_raw_fd()],
        );
        assert_eq!(seqpacket_recv(&app).uint(0).unwrap(), 0);
        program
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        let mut p = Prog(program);
        let docs = Value::List(docs.iter().map(|b| Value::from(b.to_vec())).collect());
        let hello = p.ask(Record::new().with(0, 1u64).with(1, "Test").with(2, docs));
        assert_eq!(hello.uint(0).unwrap(), 0, "{hello}");
        p
    }

    fn send(&mut self, r: Record) {
        self.0.send(&r.encode()).unwrap();
    }

    /// Sends a request with open files beside it (D352).
    fn send_with(&mut self, r: &Record, files: &[&std::fs::File]) {
        use std::os::fd::AsRawFd;
        let fds: Vec<_> = files.iter().map(|f| f.as_raw_fd()).collect();
        send_with_fds(&self.0, &r.encode(), &fds);
    }

    fn ask_with(&mut self, r: &Record, files: &[&std::fs::File]) -> Record {
        self.send_with(r, files);
        self.recv()
    }

    fn recv(&mut self) -> Record {
        seqpacket_recv(&self.0)
    }

    /// The next message, or `None` once `secs` pass without one.
    fn recv_within(&mut self, secs: u64) -> Option<Record> {
        self.0
            .set_read_timeout(Some(std::time::Duration::from_secs(secs)))
            .unwrap();
        let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 256 * 1024];
        let got = self.0.recv(&mut buf).ok().map(|n| {
            // SAFETY: `recv` initialised the first `n` bytes.
            let b: Vec<u8> = buf[..n]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect();
            Record::decode(&b).unwrap()
        });
        self.0
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .unwrap();
        got
    }

    fn ask(&mut self, r: Record) -> Record {
        self.send(r);
        self.recv()
    }

    /// `spaces`: each space's handle and the person's name for it.
    fn spaces(&mut self) -> Vec<(Vec<u8>, String)> {
        let r = self.ask(Record::new().with(0, 5u64));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        r.list(2)
            .unwrap()
            .iter()
            .filter_map(Value::as_record)
            .map(|s| (s.bytes(1).unwrap().to_vec(), s.text(2).unwrap().to_owned()))
            .collect()
    }

    fn space(&mut self, name: &str) -> Vec<u8> {
        let all = self.spaces();
        all.iter()
            .find(|(_, n)| n == name)
            .unwrap_or_else(|| panic!("{name} among {all:?}"))
            .0
            .clone()
    }

    /// `members`: each one's handle, name, role and whether it is the
    /// person.
    fn members(&mut self, space: &[u8]) -> Vec<(Vec<u8>, String, String, bool)> {
        let r = self.ask(Record::new().with(0, 6u64).with(1, space.to_vec()));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        r.list(2)
            .unwrap()
            .iter()
            .filter_map(Value::as_record)
            .map(|m| {
                (
                    m.bytes(1).unwrap().to_vec(),
                    m.text(2).unwrap().to_owned(),
                    m.text(3).unwrap().to_owned(),
                    m.opt_bool(4).unwrap() == Some(true),
                )
            })
            .collect()
    }

    /// The handle of the member the person calls `name`, or of the person.
    fn member(&mut self, space: &[u8], name: &str) -> Vec<u8> {
        let all = self.members(space);
        all.iter()
            .find(|m| m.1 == name)
            .unwrap_or_else(|| panic!("{name} among {all:?}"))
            .0
            .clone()
    }
}

/// The one question waiting for `d`'s person.
fn question(d: &Dev) -> Json {
    let mut q = Json::Null;
    wait("a question for the person", 30, || {
        q = ask(d, &json!({"cmd": "app-questions"}))["questions"][0].clone();
        !q.is_null()
    });
    q
}

/// The person answers the question waiting: yes or no, and more.
fn say(d: &Dev, yes: bool, more: Json) -> Json {
    let q = question(d);
    let mut a = json!({"cmd": "app-answer", "id": q["id"], "yes": yes});
    for (k, v) in more.as_object().unwrap() {
        a[k] = v.clone();
    }
    ask(d, &a);
    q
}

/// `p` starts a space of the application `root` called `name`, which its
/// person says yes to where they are asked, the first time: its handle.
fn start(d: &Dev, p: &mut Prog, root: [u8; 32], name: &str) -> Vec<u8> {
    p.send(Record::new().with(0, 4u64).with(1, root).with(2, name));
    let mut answered = false;
    let r = loop {
        if let Some(r) = p.recv_within(1) {
            break r;
        }
        let waits = ask(d, &json!({"cmd": "app-questions"}))["questions"][0].clone();
        if !waits.is_null() {
            assert!(!answered, "asked once: {waits}");
            assert_eq!(waits["asks"], "applications", "{waits}");
            say(d, true, json!({}));
            answered = true;
        }
    };
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r.bytes(2).unwrap().to_vec()
}

/// `p` shares a space with Ben, as `role`, and its person says yes.
fn share_with_ben(d: &Dev, p: &mut Prog, space: &[u8], role: &str) {
    p.send(Record::new().with(0, 11u64).with(1, space.to_vec()));
    say(d, true, json!({"people": ["Ben"], "role": role}));
    let r = p.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
}

/// Ben takes every space of an application offered him, `n` of them:
/// their ids, by name.
fn take_offers(ben: &Dev, n: usize) -> Vec<(String, String)> {
    let mut offers = Vec::new();
    wait("ben is offered them", 60, || {
        let v = ask(ben, &json!({"cmd": "app-offers"}));
        offers = v["offers"].as_array().cloned().unwrap_or_default();
        offers.len() == n
    });
    let mut out = Vec::new();
    for o in offers {
        let id = o["space"].as_str().unwrap().to_owned();
        ask(ben, &json!({"cmd": "app-join", "space": id}));
        out.push((o["name"].as_str().unwrap().to_owned(), id));
    }
    out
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

/// What `d` lists as deleted.
fn deleted_on(d: &Dev) -> Vec<Json> {
    let v = ask(d, &json!({"cmd": "deleted-spaces"}));
    v["spaces"].as_array().cloned().unwrap()
}

const GUESTS: &str = "org.example.guests 01";
const OTHER: &str = "org.example.other 02";

/// D319 and D320: a program sees one person by one handle in every space it
/// may see, which another program of the same person's never shares; a
/// write naming a member by handle is the member to the others' programs.
/// A space Ben accepts is his program's at once, with no second question,
/// once it is approved for another space of that application; it is
/// listed beside the approvals, kept when the journal starts again, and
/// given no longer once revoked; and he leaves one in his window.
#[test]
fn one_handle_per_person_and_an_accepted_space_is_the_program_s_at_once() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let party = start(&ana, &mut pa, groot, "Party");
    let picnic = start(&ana, &mut pa, groot, "Picnic");
    share_with_ben(&ana, &mut pa, &party, "writer");
    share_with_ben(&ana, &mut pa, &picnic, "writer");

    // Ana's program sees Ben by one handle in both
    let ben_in_party = pa.member(&party, "Ben");
    assert_eq!(ben_in_party.len(), 16);
    assert_eq!(pa.member(&picnic, "Ben"), ben_in_party);
    // another program of Ana's, approved for the party, sees him otherwise
    let mut other = Prog::new(&ana, OTHER, &[&doc]);
    other.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
    let q = question(&ana);
    let party_id = q["applications"][0]["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Party")
        .unwrap()["space"]
        .clone();
    say(&ana, true, json!({"spaces": [party_id]}));
    assert_eq!(other.recv().uint(0).unwrap(), 0);
    let theirs = other.space("Party");
    assert_ne!(other.member(&theirs, "Ben"), ben_in_party);

    // Ben's program may have only what he chooses, which is nothing yet
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    pb.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
    let q = question(&ben);
    assert_eq!(q["applications"][0]["spaces"], json!([]), "{q}");
    say(&ben, true, json!({"spaces": []}));
    let r = pb.recv();
    assert_eq!(r.opt_bool(3).unwrap(), Some(true), "{r}");
    assert!(r.get(2).is_none() && pb.spaces().is_empty(), "{r}");
    // he takes both in his window, and they are the program's at once,
    // since taking them is his choice (D320)
    let taken = take_offers(&ben, 2);
    let party_ben = &taken.iter().find(|(n, _)| n == "Party").unwrap().1;
    let names: Vec<String> = pb.spaces().into_iter().map(|(_, n)| n).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert!(ask(&ben, &json!({"cmd": "app-questions"}))["questions"]
        .as_array()
        .unwrap()
        .is_empty());
    let listed = ask(&ben, &json!({"cmd": "app-taken"}))["taken"]
        .as_array()
        .cloned()
        .unwrap();
    assert_eq!(listed.len(), 2, "{listed:?}");
    assert!(
        listed.iter().all(|t| t["programs"] == json!(["Test"])
            && t["application"] == "Guests"
            && t["revoked"] == false),
        "{listed:?}"
    );

    // Ben's program sees Ana by one handle too, and not as hers sees her
    let (bparty, bpicnic) = (pb.space("Party"), pb.space("Picnic"));
    let ana_for_ben = pb.member(&bparty, "Ana");
    assert_eq!(pb.member(&bpicnic, "Ana"), ana_for_ben);
    let ana_for_ana = pa.members(&party).into_iter().find(|m| m.3).unwrap().0;
    assert_ne!(ana_for_ben, ana_for_ana);
    let ben_for_ben = pb.members(&bparty).into_iter().find(|m| m.3).unwrap().0;
    assert_ne!(ben_for_ben, ben_in_party);

    // Ana's program names Ben as a guest, by its handle for him: Ben's
    // program reads him as its own handle for him
    let op = Record::new()
        .with(0, 32u64)
        .with(1, 1u64)
        .with(2, [0u8; 16])
        .with(3, "ben")
        .with(4, Record::new().with(1, ben_in_party.clone()));
    let w = pa.ask(
        Record::new()
            .with(0, 8u64)
            .with(1, party.clone())
            .with(2, Value::list([Value::Record(op)])),
    );
    assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    wait("ben's program reads the guest", 60, || {
        let r = pb.ask(Record::new().with(0, 7u64).with(1, bparty.clone()));
        r.list(2)
            .unwrap()
            .iter()
            .filter_map(Value::as_record)
            .any(|n| {
                n.list(5).is_ok_and(|f| {
                    f.iter()
                        .filter_map(Value::as_record)
                        .any(|f| f.bytes(2).is_ok_and(|b| b == &ben_for_ben[..]))
                })
            })
    });

    // the journal started again keeps what was taken
    ask(&ben, &json!({"cmd": "journal-replace"}));
    assert_eq!(pb.spaces().len(), 2);
    // revoked, the picnic is given no longer; the party stays
    let listed = ask(&ben, &json!({"cmd": "app-taken"}))["taken"]
        .as_array()
        .cloned()
        .unwrap();
    let picnic_node = listed.iter().find(|t| t["name"] == "Picnic").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    ask(&ben, &json!({"cmd": "app-taken-revoke", "id": picnic_node}));
    let names: Vec<String> = pb.spaces().into_iter().map(|(_, n)| n).collect();
    assert_eq!(names, ["Party"]);
    let listed = ben.cli(&["apps", "taken"]);
    assert!(
        listed.contains("Picnic (Guests): given to no program (revoked)"),
        "{listed}"
    );
    // and Ben leaves the party in his window: his program sees nothing
    ask(&ben, &json!({"cmd": "app-leave", "space": party_ben}));
    assert!(pb.spaces().is_empty());
    let no = reply(&ben, &json!({"cmd": "app-leave", "space": party_ben}));
    assert_eq!(no["ok"], false, "{no}");
}

/// D322: what a program sends live reaches the programs approved for that
/// space on the other member's device, with the sender's handle, and not a
/// program of another application there; a payload larger than a live
/// message holds is refused.
#[test]
fn a_program_sends_live_to_the_other_members_programs_only() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let game = start(&ana, &mut pa, groot, "Game");
    share_with_ben(&ana, &mut pa, &game, "writer");
    let taken = take_offers(&ben, 1);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    pb.send(Record::new().with(0, 3u64).with(3, groot));
    say(&ben, true, json!({"spaces": [taken[0].1]}));
    assert_eq!(pb.recv().uint(0).unwrap(), 0);
    let bgame = pb.space("Game");
    let ana_for_ben = pb.member(&bgame, "Ana");
    // and the name she gives herself, apart, as Ben's device heard it in
    // her invitation (G27): field 6
    let r = pb.ask(Record::new().with(0, 6u64).with(1, bgame.clone()));
    let ana_row = r
        .list(2)
        .unwrap()
        .iter()
        .filter_map(Value::as_record)
        .find(|m| m.bytes(1).unwrap() == &ana_for_ben[..])
        .unwrap()
        .clone();
    assert_eq!(ana_row.text(6).unwrap(), "Ana", "{ana_row}");
    let ben_row = r
        .list(2)
        .unwrap()
        .iter()
        .filter_map(Value::as_record)
        .find(|m| m.opt_bool(4).unwrap() == Some(true))
        .unwrap()
        .clone();
    assert!(ben_row.get(6).is_none(), "{ben_row}");
    // a program of another application, with a space of its own
    let cal = calendar(&ben).arg("document").output().unwrap().stdout;
    let croot = cardinal_space::application::name_of(&cal);
    let mut qb = Prog::new(&ben, OTHER, &[&cal]);
    start(&ben, &mut qb, croot, "Ben's own");
    for p in [&mut pb, &mut qb] {
        assert_eq!(p.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    }

    // too large for a live message: refused, saying how much fits
    let r = pa.ask(
        Record::new()
            .with(0, 15u64)
            .with(1, game.clone())
            .with(2, vec![7u8; 200]),
    );
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");
    assert!(r.text(1).unwrap().contains("at most 118 bytes"), "{r}");
    // what fits arrives at Ben's program, sent again until the two are in
    // session
    let payload = vec![b'e'; 118];
    let mut got = None;
    wait("ben's program receives the move", 60, || {
        let r = pa.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, game.clone())
                .with(2, payload.clone()),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        while let Some(ev) = pb.recv_within(2) {
            if ev.uint(0).unwrap() == 2 {
                got = Some(ev);
                return true;
            }
        }
        false
    });
    let ev = got.unwrap();
    assert_eq!(ev.bytes(1).unwrap(), &bgame[..], "{ev}");
    assert_eq!(ev.bytes(2).unwrap(), &ana_for_ben[..], "{ev}");
    assert_eq!(ev.bytes(3).unwrap(), &payload[..], "{ev}");
    // and never at the program of another application
    while let Some(ev) = qb.recv_within(3) {
        assert_ne!(ev.uint(0).unwrap(), 2, "{ev}");
    }
}

/// Round 1220b: whom leaving asks about comes in fields of the refusal
/// as well as its words. Ana owns the party and is asked whom to make its
/// admin, by name and id; she names Ben by the id given. Ben leaves the
/// picnic: `app-offers` offers it him no more, and `app-taken` lists it
/// by its name, marked left.
#[test]
fn leaving_asks_in_fields_and_a_space_left_is_offered_no_more() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let party = start(&ana, &mut pa, groot, "Party");
    let picnic = start(&ana, &mut pa, groot, "Picnic");
    share_with_ben(&ana, &mut pa, &party, "writer");
    share_with_ben(&ana, &mut pa, &picnic, "writer");
    let taken = take_offers(&ben, 2);
    let id_of = |n: &str| taken.iter().find(|(x, _)| x == n).unwrap().1.clone();
    wait("ana sees ben in the party", 60, || {
        pa.members(&party).iter().any(|m| m.1 == "Ben")
    });

    // Ana, its owner, is asked whom to make admin: in words, and in fields
    let no = reply(&ana, &json!({"cmd": "app-leave", "space": id_of("Party")}));
    assert_eq!(no["ok"], false, "{no}");
    let why = no["error"].as_str().unwrap();
    assert!(why.starts_with("Who looks after"), "{no}");
    assert!(why.contains("Choose one or more of Ben"), "{no}");
    let choose = no["choose_admins"].as_array().cloned().unwrap_or_default();
    assert_eq!(choose.len(), 1, "{no}");
    assert_eq!(choose[0]["name"], "Ben", "{no}");
    let ben_id = choose[0]["id"].as_str().unwrap();
    assert_eq!(ben_id.len(), 16, "{no}");
    let by_id = format!("\u{0}{ben_id}");
    let done = ask(
        &ana,
        &json!({"cmd": "app-leave", "space": id_of("Party"), "admins": [by_id]}),
    );
    assert_eq!(done["admins"], json!(["Ben"]), "{done}");

    // Ben leaves the picnic: offered no more, and listed as deleted alone
    ask(&ben, &json!({"cmd": "app-leave", "space": id_of("Picnic")}));
    let offers = ask(&ben, &json!({"cmd": "app-offers"}))["offers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(offers.is_empty(), "{offers:?}");
    let listed = ask(&ben, &json!({"cmd": "app-taken"}))["taken"]
        .as_array()
        .cloned()
        .unwrap();
    let row = |id: &str| listed.iter().find(|t| t["space"] == id).cloned();
    assert!(row(&id_of("Picnic")).is_none(), "{listed:?}");
    let left = deleted_on(&ben);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0]["space"], id_of("Picnic"), "{left:?}");
    assert_eq!(left[0]["name"], "Picnic", "{left:?}");
    assert_eq!(left[0]["back"], "ask", "{left:?}");
    assert_eq!(left[0]["who"], json!(["Ana"]), "{left:?}");
    let staying = row(&id_of("Party")).unwrap();
    assert_eq!(staying["name"], "Party", "{staying}");
    assert!(staying["left"].is_null(), "{staying}");
    let said = ben.cli(&["apps", "deleted"]);
    assert!(said.contains("Picnic (Guests): 30 days left"), "{said}");
    assert!(said.contains("Ana can add you again"), "{said}");
    drop(picnic);
}

/// A device whose service names programs as the app names them, through
/// the bridge, with its files mounted, as pairing waits for; not set up.
fn bridged_device(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    let bridge = bridge_of(&d);
    d.env.push((
        "CARDINAL2_APP_BRIDGE".into(),
        bridge.to_string_lossy().into_owned(),
    ));
    d.start();
    d
}

/// Round 1220b (D322): what a program sends live reaches the same program
/// on the person's other device, approved there for that space, from the
/// person's own handle, which is the same on both.
#[test]
fn a_program_sends_live_to_itself_on_the_person_s_other_device() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    wait("the bridges listen", 30, || {
        [&desk, &laptop].iter().all(|d| bridge_of(d).exists())
    });
    wait("the devices know each other", 30, || {
        [&desk, &laptop].iter().all(|d| {
            d.status()["devices"]
                .as_array()
                .is_some_and(|v| v.len() == 2)
        })
    });
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pd = Prog::new(&desk, GUESTS, &[&doc]);
    let game = start(&desk, &mut pd, groot, "Game");
    // the same program on the laptop is another question, and there it has
    // the game once the laptop holds it
    let mut pl = Prog::new(&laptop, GUESTS, &[&doc]);
    pl.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
    say(&laptop, true, json!({}));
    assert_eq!(pl.recv().uint(0).unwrap(), 0);
    wait("the laptop holds the game", 60, || {
        pl.spaces().iter().any(|(_, n)| n == "Game")
    });
    let lgame = pl.space("Game");
    // Each device may have made the account's handle key before it had the
    // other's; both read the same one once they have both (D319).
    let mut me_on_laptop = Vec::new();
    wait("one handle on both", 30, || {
        me_on_laptop = pl.members(&lgame).into_iter().find(|m| m.3).unwrap().0;
        me_on_laptop == pd.members(&game).into_iter().find(|m| m.3).unwrap().0
    });
    assert_eq!(pl.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    let payload = vec![b'm'; 118];
    let mut got = None;
    wait("the laptop's program receives the move", 60, || {
        let r = pd.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, game.clone())
                .with(2, payload.clone()),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        while let Some(ev) = pl.recv_within(2) {
            if ev.uint(0).unwrap() == 2 {
                got = Some(ev);
                return true;
            }
        }
        false
    });
    let ev = got.unwrap();
    assert_eq!(ev.bytes(1).unwrap(), &lgame[..], "{ev}");
    assert_eq!(ev.bytes(2).unwrap(), &me_on_laptop[..], "{ev}");
    assert_eq!(ev.bytes(3).unwrap(), &payload[..], "{ev}");
}

/// An application of things with a picture, a document of its own.
fn album() -> Vec<u8> {
    let field = Record::new().with(1, 1u64).with(2, "picture").with(3, 8u64);
    let kind = Record::new()
        .with(1, 1u64)
        .with(2, "thing")
        .with(3, Value::list([Value::from(0u64)]))
        .with(5, Value::list([Value::Record(field)]));
    Record::new()
        .with(0, 14u64)
        .with(1, "Album")
        .with(2, "Things and their pictures.")
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(5, Value::list([Value::Record(kind)]))
        .with(6, "A thing has a picture.\n")
        .encode()
}

/// The files of an application's space are fetched as those of a
/// conversation are (`blobs.md#retention`): a device that keeps everything
/// has them all without anyone opening them, the person's own as another
/// member's, and one on demand has the pictures, up to the same size. So it
/// shows them when the device they were put in on is away.
#[test]
fn the_pictures_of_an_application_come_before_they_are_opened() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let device = |name, config: &str| {
        let mut d = Dev::new(root.path(), name, free_port());
        std::fs::write(d.home.join("config.toml"), config).unwrap();
        // on its battery, so that it takes up no copies for the person
        let power = root.path().join(format!("{name}-power"));
        std::fs::create_dir_all(power.join("BAT0")).unwrap();
        std::fs::write(power.join("BAT0/type"), "Battery\n").unwrap();
        std::fs::write(power.join("BAT0/status"), "Discharging\n").unwrap();
        let bridge = bridge_of(&d).to_string_lossy().into_owned();
        d.env.push(("CARDINAL2_APP_BRIDGE".into(), bridge));
        let power = power.to_string_lossy().into_owned();
        d.env.push(("CARDINAL2_TEST_POWER_SUPPLIES".into(), power));
        d.start();
        wait("the bridge listens", 30, || bridge_of(&d).exists());
        d
    };
    let mut desk = device("ana", "");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    let ben = device("ben", "");
    ben.cli(&["init", "--yes", "--name", "Ben"]);
    meet(&desk, &ben);
    let mut laptop = device("laptop", "");
    pair(&desk, &laptop);
    let phone = device("phone", "[daemon]\nretention = \"on-demand\"\n");
    pair(&desk, &phone);

    let doc = album();
    let kind = cardinal_space::application::name_of(&doc);
    let mut p = Prog::new(&desk, "Album", &[&doc]);
    let space = start(&desk, &mut p, kind, "Garden");
    let noise = |n: usize, seed: u64| -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15 ^ seed;
        let more = std::iter::repeat_with(|| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x.to_le_bytes()
        });
        more.flatten().take(n).collect()
    };
    let small = noise(700_000, 1);
    let large = noise((16 << 20) + 1, 2);
    for (name, bytes) in [("small", &small), ("large", &large)] {
        std::fs::write(root.path().join(name), bytes).unwrap();
        let f = std::fs::File::open(root.path().join(name)).unwrap();
        let put = Record::new().with(0, 9u64).with(1, space.clone());
        let r = p.ask_with(&put, &[&f]);
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        let fields = Record::new().with(1, r.bytes(2).unwrap().to_vec());
        let made = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, vec![0u8; 16])
            .with(3, "")
            .with(4, fields);
        let write = Record::new()
            .with(0, 8u64)
            .with(1, space.clone())
            .with(2, Value::list([Value::Record(made)]));
        let r = p.ask(write);
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    }

    let blobs = |d: &Dev| dir_size(&d.home.join("blobs")) as usize;
    let (one, both) = (small.len(), small.len() + large.len());
    wait("the laptop has both", 60, || blobs(&laptop) > both);
    wait("the phone has the small one", 60, || blobs(&phone) > one);
    // Ben has nothing of a space he was only offered
    share_with_ben(&desk, &mut p, &space, "writer");
    wait("ben is offered it", 60, || {
        let v = ask(&ben, &json!({"cmd": "app-offers"}));
        v["offers"].as_array().is_some_and(|o| o.len() == 1)
    });
    std::thread::sleep(std::time::Duration::from_secs(2));
    assert!(blobs(&ben) < one, "{}", blobs(&ben));
    take_offers(&ben, 1);
    wait("ben has both", 60, || blobs(&ben) > both);
    assert!(blobs(&phone) < large.len(), "{}", blobs(&phone));

    // away from every device that has it, the phone shows the small one
    desk.stop();
    laptop.stop();
    drop(ben);
    let mut on_phone = Prog::new(&phone, "Album", &[&doc]);
    on_phone.send(Record::new().with(0, 3u64).with(2, true).with(3, kind));
    say(&phone, true, json!({}));
    assert_eq!(on_phone.recv().uint(0).unwrap(), 0);
    let here = on_phone.space("Garden");
    let r = on_phone.ask(
        Record::new()
            .with(0, 7u64)
            .with(1, here.clone())
            .with(3, 1u64),
    );
    let things = r.list(2).unwrap().to_vec();
    assert_eq!(things.len(), 2, "{r}");
    let mut had = Vec::new();
    for t in &things {
        let fields = t.as_record().unwrap().list(5).unwrap();
        let file = fields[0].as_record().unwrap().bytes(2).unwrap().to_vec();
        let to = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(root.path().join("back"))
            .unwrap();
        let get = Record::new()
            .with(0, 10u64)
            .with(1, here.clone())
            .with(2, file);
        if on_phone.ask_with(&get, &[&to]).uint(0).unwrap() == 0 {
            had.push(std::fs::read(root.path().join("back")).unwrap());
        }
    }
    assert!(had == [small], "{} files are there", had.len());
}

/// D318: a program proposes a message with a node under it and a file; the
/// person picks where it goes. Said no, nothing is written; said yes with
/// a conversation, the message, its node and its file go there in one
/// entry, and the program learns only that it was sent.
#[test]
fn a_proposed_message_goes_only_where_the_person_picks() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let kind = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let path = root.path().join("picked.tmp");
    std::fs::write(&path, "Saturday at six").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let with_files = |files: Value| {
        Record::new()
            .with(0, 14u64)
            .with(1, "Come to the party")
            .with(2, kind)
            .with(3, Record::new().with(1, "Party").with(3, "guests://party"))
            .with(4, files)
    };
    // a program the platform isolates gives the file, not where it is
    // (D352): a path is refused, with the file beside it or without
    let by_path = with_files(Value::list([Value::from(path.to_string_lossy().as_ref())]));
    assert_eq!(pa.ask(by_path.clone()).uint(0).unwrap(), 2);
    assert_eq!(pa.ask_with(&by_path, &[&file]).uint(0).unwrap(), 2);
    let propose = with_files(Value::list([Value::from("invite.txt")]));
    assert_eq!(pa.ask(propose.clone()).uint(0).unwrap(), 2);
    let nodes = |d: &Dev| -> Vec<Json> {
        let v = ask(
            d,
            &json!({"cmd": "basic-nodes", "space": "Ben", "kind": hex::encode(kind)}),
        );
        v["nodes"].as_array().cloned().unwrap_or_default()
    };

    // said no: nothing is written, and the program is told only that
    pa.send_with(&propose, &[&file]);
    let q = question(&ana);
    assert_eq!(q["asks"], "propose", "{q}");
    assert_eq!(q["text"], "Come to the party", "{q}");
    assert_eq!(q["files"], json!(["invite.txt"]), "{q}");
    assert_eq!(q["kind"], hex::encode(kind), "{q}");
    assert_eq!(q["fields"].as_array().unwrap().len(), 2, "{q}");
    let to = q["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "Ben")
        .unwrap_or_else(|| panic!("Ben's conversation offered: {q}"))
        .clone();
    assert!(to["group"].is_null(), "{to}");
    // a yes that does not say where is refused, and the question waits
    let no = reply(
        &ana,
        &json!({"cmd": "app-answer", "id": q["id"], "yes": true}),
    );
    assert_eq!(no["ok"], false, "{no}");
    say(&ana, false, json!({}));
    let r = pa.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.opt_bool(2).unwrap(), None, "not sent: {r}");
    assert!(nodes(&ana).is_empty());
    let said = ask(&ana, &json!({"cmd": "messages", "who": "Ben"}));
    assert!(
        said["messages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["text"] != "Come to the party"),
        "{said}"
    );

    // said yes, to Ben's conversation: sent, as one message with its node
    pa.send_with(&propose, &[&file]);
    say(&ana, true, json!({"space": to["space"]}));
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let all = nodes(&ana);
    assert_eq!(all.len(), 1, "{all:?}");
    let said = ask(&ana, &json!({"cmd": "messages", "who": "Ben"}));
    let m = said["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["text"] == "Come to the party")
        .cloned()
        .expect("the message");
    assert_eq!(all[0]["parent"], m["id"], "the node is under it: {all:?}");
    assert_eq!(m["attachments"][0]["name"], "invite.txt", "{m}");
    let saved = root.path().join("saved.txt");
    ask(
        &ana,
        &json!({"cmd": "save-attachment", "who": "Ben", "id": m["id"], "index": 0, "to": saved}),
    );
    assert_eq!(std::fs::read(&saved).unwrap(), b"Saturday at six");
    // Ben has it
    wait("ben has the message", 60, || {
        let v = ask(&ben, &json!({"cmd": "messages", "who": "Ana"}));
        v["messages"]
            .as_array()
            .is_some_and(|all| all.iter().any(|m| m["text"] == "Come to the party"))
    });
}

/// D352: a program the platform isolates gives the service the open file
/// itself, to read or to write, and names none by its path: the service
/// would open that with rights the program has not, such as its own keys.
#[test]
fn an_isolated_program_hands_over_files_and_names_no_path() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let doc = guests();
    let kind = cardinal_space::application::name_of(&doc);
    let mut p = Prog::new(&ana, GUESTS, &[&doc]);
    let space = start(&ana, &mut p, kind, "Party");
    let open = |name: &str, how: &std::fs::OpenOptions| how.open(root.path().join(name)).unwrap();
    let (mut reading, mut both) = (std::fs::File::options(), std::fs::File::options());
    reading.read(true);
    both.read(true).write(true).create(true);
    std::fs::write(root.path().join("photo"), vec![7u8; 300_000]).unwrap();
    let photo = open("photo", &reading);
    let put = Record::new().with(0, 9u64).with(1, space.clone());

    // a path, whatever comes with it; nothing; two files; and what is not
    // an ordinary file
    let keys = ana.home.join("config").to_string_lossy().into_owned();
    let by_path = put.clone().with(2, keys.as_str());
    assert_eq!(p.ask(by_path.clone()).uint(0).unwrap(), 2);
    assert_eq!(p.ask_with(&by_path, &[&photo]).uint(0).unwrap(), 2);
    assert_eq!(p.ask(put.clone()).uint(0).unwrap(), 2);
    assert_eq!(p.ask_with(&put, &[&photo, &photo]).uint(0).unwrap(), 2);
    let folder = std::fs::File::open(root.path()).unwrap();
    assert_eq!(p.ask_with(&put, &[&folder]).uint(0).unwrap(), 2);
    let (waits, _never) = std::io::pipe().unwrap();
    let waits = std::fs::File::from(std::os::fd::OwnedFd::from(waits));
    assert_eq!(p.ask_with(&put, &[&waits]).uint(0).unwrap(), 2);
    // nor does one go with a request that takes none
    let spaces = Record::new().with(0, 5u64);
    assert_eq!(p.ask_with(&spaces, &[&photo]).uint(0).unwrap(), 2);
    assert_eq!(p.ask(spaces).uint(0).unwrap(), 0);

    // given the file it is stored, from its start wherever it stood
    use std::io::{Read, Seek};
    (&photo).seek(std::io::SeekFrom::End(-10)).unwrap();
    let r = p.ask_with(&put, &[&photo]);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.uint(3).unwrap(), 300_000, "{r}");
    let get = Record::new()
        .with(0, 10u64)
        .with(1, space)
        .with(2, r.bytes(2).unwrap().to_vec());

    // and got back into a file it opened, which is emptied first
    std::fs::write(root.path().join("back"), vec![1u8; 400_000]).unwrap();
    let back = open("back", &both);
    let over = root.path().join("over").to_string_lossy().into_owned();
    let by_path = get.clone().with(3, over.as_str());
    assert_eq!(p.ask_with(&by_path, &[&back]).uint(0).unwrap(), 2);
    assert!(!root.path().join("over").exists());
    let r = p.ask_with(&get, &[&back]);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.uint(2).unwrap(), 300_000, "{r}");
    let mut got = Vec::new();
    open("back", &reading).read_to_end(&mut got).unwrap();
    assert_eq!(got, vec![7u8; 300_000]);
    // one it opened only to read is not written
    let r = p.ask_with(&get, &[&photo]);
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");
    assert_eq!(
        std::fs::metadata(root.path().join("photo")).unwrap().len(),
        300_000
    );
}

/// D321: a program asks to make a member a reader, to make them a writer
/// again, and to take them out; each is done only on the person's yes, a
/// lowering and a removal by the owner's succession, which the program's
/// approval follows. Only the owner may take someone out.
#[test]
fn a_program_asks_to_lower_and_take_out_a_member() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let club = start(&ana, &mut pa, groot, "Club");
    share_with_ben(&ana, &mut pa, &club, "writer");
    let taken = take_offers(&ben, 1);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    pb.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
    say(&ben, true, json!({"spaces": [taken[0].1]}));
    assert_eq!(pb.recv().uint(0).unwrap(), 0);
    let hb = pa.member(&club, "Ben");
    let role_of_ben = |p: &mut Prog, s: &[u8]| -> Option<String> {
        p.members(s).into_iter().find(|m| m.1 == "Ben").map(|m| m.2)
    };
    assert_eq!(role_of_ben(&mut pa, &club).as_deref(), Some("writer"));

    // Ben, no owner, cannot take Ana out
    let bclub = pb.space("Club");
    let ha = pb.member(&bclub, "Ana");
    let r = pb.ask(
        Record::new()
            .with(0, 12u64)
            .with(1, bclub.clone())
            .with(2, ha),
    );
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");

    // a reader, by succession: a new handle for the space that stands
    pa.send(
        Record::new()
            .with(0, 13u64)
            .with(1, club.clone())
            .with(2, hb.clone())
            .with(3, "reader"),
    );
    let q = say(&ana, true, json!({}));
    assert_eq!(q["asks"], "set-role", "{q}");
    assert_eq!(q["who"], "Ben", "{q}");
    assert_eq!(q["role"], "reader", "{q}");
    assert_eq!(q["space_name"], "Club", "{q}");
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let club2 = r.bytes(3).unwrap().to_vec();
    assert_ne!(club2, club);
    assert_eq!(
        pa.space("Club"),
        club2,
        "the approval follows the successor"
    );
    assert_eq!(role_of_ben(&mut pa, &club2).as_deref(), Some("reader"));
    assert_eq!(pa.member(&club2, "Ben"), hb, "one handle for Ben still");

    // a writer again, in place
    pa.send(
        Record::new()
            .with(0, 13u64)
            .with(1, club2.clone())
            .with(2, hb.clone())
            .with(3, "writer"),
    );
    say(&ana, true, json!({}));
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    assert_eq!(r.bytes(3).unwrap(), &club2[..]);
    assert_eq!(role_of_ben(&mut pa, &club2).as_deref(), Some("writer"));

    // taken out: said no, nothing changes; said yes, a successor without him
    let unshare = Record::new()
        .with(0, 12u64)
        .with(1, club2.clone())
        .with(2, hb.clone());
    pa.send(unshare.clone());
    let q = say(&ana, false, json!({}));
    assert_eq!(q["asks"], "unshare", "{q}");
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), None, "{r}");
    assert_eq!(r.bytes(3).unwrap(), &club2[..]);
    assert!(role_of_ben(&mut pa, &club2).is_some());
    // Ben's program, watching, on the space that stands for him now
    wait("ben follows to the second", 60, || {
        let now = pb.space("Club");
        let me = pb.members(&now).into_iter().find(|m| m.3);
        now != bclub && me.is_some_and(|m| m.2 == "writer")
    });
    let mut pw = Prog::new(&ben, GUESTS, &[&doc]);
    assert_eq!(pw.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    while pw.recv_within(2).is_some() {}
    pa.send(unshare);
    say(&ana, true, json!({}));
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let club3 = r.bytes(3).unwrap().to_vec();
    assert_ne!(club3, club2);
    assert_eq!(role_of_ben(&mut pa, &club3), None);
    assert_eq!(pa.spaces().len(), 1);
    // over both successions, the nearest first; a program let in only now
    // is told of neither
    assert_eq!(was(&mut pa, &club3), [club2.clone(), club.clone()]);
    let mut late = Prog::new(&ana, LISTS, &[&doc]);
    late.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
    say(&ana, true, json!({}));
    assert_eq!(late.recv().uint(0).unwrap(), 0);
    let theirs = late.space("Club");
    assert_ne!(theirs, club3);
    assert!(was(&mut late, &theirs).is_empty());

    // G33: Ben's program is told the space ended, and why; it is still
    // listed, to read as it was, said ended, and no longer to change
    // (`spaces.md#what-a-member-left-out-keeps`)
    let mut ended = None;
    wait("ben's program is told it ended", 60, || {
        while let Some(ev) = pw.recv_within(2) {
            if ev.uint(0).unwrap() == 3 {
                ended = Some(ev);
                return true;
            }
        }
        false
    });
    let ev = ended.unwrap();
    let bclub2 = ev.bytes(1).unwrap().to_vec();
    assert_ne!(bclub2, bclub);
    // his program has this one space alone, from before the first
    assert_eq!(was(&mut pb, &bclub2), [bclub]);
    assert!(!ev.text(2).unwrap().is_empty(), "{ev}");
    let r = pb.ask(Record::new().with(0, 5u64));
    let listed: Vec<Record> = r
        .list(2)
        .unwrap()
        .iter()
        .filter_map(Value::as_record)
        .cloned()
        .collect();
    assert_eq!(listed.len(), 1, "{r}");
    let row = &listed[0];
    assert_eq!(row.bytes(1).unwrap(), &bclub2[..], "{row}");
    assert_eq!(row.text(6).unwrap(), ev.text(2).unwrap(), "{row}");
    assert!(row.get(5).is_none(), "no longer to change: {row}");
    // told once: a watch begun now is told at its start, and once
    let mut again = Prog::new(&ben, GUESTS, &[&doc]);
    assert_eq!(again.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    let mut told = 0;
    while let Some(ev) = again.recv_within(3) {
        if ev.uint(0).unwrap() == 3 {
            assert_eq!(ev.bytes(1).unwrap(), &bclub2[..], "{ev}");
            told += 1;
        }
    }
    assert_eq!(told, 1);

    // The person's window names it by the id it was approved by, which is
    // the first of the three: who is in it, and leaving, find the one that
    // goes on.
    let all = ask(&ana, &json!({"cmd": "approvals"}))["approvals"].clone();
    let one = all
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["space"].is_string());
    let first = one.expect("the club's approval")["space"].clone();
    let here = ask(&ana, &json!({"cmd": "app-members", "space": first}));
    assert_ne!(here["space"], first, "{here}");
    assert_eq!(here["members"].as_array().unwrap().len(), 1, "{here}");
    ask(&ana, &json!({"cmd": "app-leave", "space": first}));
    assert!(pa.spaces().is_empty(), "left, no program has it");
    let no = reply(&ana, &json!({"cmd": "app-members", "space": first}));
    assert_eq!(no["ok"], false, "{no}");
}

// ---- Round 1220c: D325, and handing a space on and stepping out ----

/// `a` invites `b`; `b` calls `a` `a_called`, and `a` calls `b` `b_called`.
fn meet_as(a: &Dev, a_called: &str, b: &Dev, b_called: &str) {
    let at = format!("127.0.0.1:{}", a.port);
    let code = a.cli(&["invite", "--address", &at, "--name", a_called]);
    b.cli(&["accept", code.trim(), "--name", a_called]);
    wait("each lists the other", 30, || {
        a.cli(&["contacts"]).to_lowercase().contains(b.name)
    });
    ask(
        a,
        &json!({"cmd": "contact", "who": b.name, "name": b_called}),
    );
}

/// `p` shares a space with `people`, as `role`, and its person says yes.
fn share_with(d: &Dev, p: &mut Prog, space: &[u8], people: &[&str], role: &str) {
    p.send(Record::new().with(0, 11u64).with(1, space.to_vec()));
    say(d, true, json!({"people": people, "role": role}));
    let r = p.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
}

/// A connection of `d`'s program of guests that only watches.
fn watching(d: &Dev, doc: &[u8]) -> Prog {
    let mut w = Prog::new(d, GUESTS, &[doc]);
    assert_eq!(w.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    w
}

/// `d` takes the one space of guests offered them, and their program of
/// guests is approved for it, to change it: the program, a connection of
/// it that watches, and the space's id.
fn taken_and_watched(d: &Dev, doc: &[u8], root: [u8; 32]) -> (Prog, Prog, String) {
    let taken = take_offers(d, 1);
    let mut p = Prog::new(d, GUESTS, &[doc]);
    p.send(Record::new().with(0, 3u64).with(2, true).with(3, root));
    say(d, true, json!({"spaces": [taken[0].1]}));
    assert_eq!(p.recv().uint(0).unwrap(), 0);
    (p, watching(d, doc), taken[0].1.clone())
}

/// Drains `p`'s watch for `secs`: the payloads `received` gave, each with
/// whose handle.
fn live_got(p: &mut Prog, secs: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some(ev) = p.recv_within(secs) {
        if ev.uint(0).unwrap() == 2 {
            out.push((ev.bytes(2).unwrap().to_vec(), ev.bytes(3).unwrap().to_vec()));
        }
    }
    out
}

/// D325, the game's case: Ben shares a game with Ana and Carl, his
/// contacts, who are not each other's. What Ana's program sends live
/// reaches Ben's program and Carl's, from her handle as each sees her,
/// Carl's passed on once by Ben's device, and once only; and Carl's
/// reaches Ana's the same way.
#[test]
fn a_live_message_reaches_every_member_contact_or_not() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    let carl = bridged_person(root.path(), "carl");
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let game = start(&ben, &mut pb, groot, "Game");
    share_with(&ben, &mut pb, &game, &["Ana", "Carl"], "writer");
    let (mut pa, mut wa, _) = taken_and_watched(&ana, &doc, groot);
    let (mut pc, mut wc, _) = taken_and_watched(&carl, &doc, groot);
    let mut wb = watching(&ben, &doc);
    let (agame, cgame) = (pa.space("Game"), pc.space("Game"));
    // how each sees the others: Carl sees Ana by a handle, and no name of
    // his own for her, since she is not his contact
    let ana_for_carl = pc
        .members(&cgame)
        .into_iter()
        .find(|m| !m.3 && m.1 != "Ben")
        .unwrap()
        .0;
    let ana_for_ben = pb.member(&game, "Ana");
    let carl_for_ana = pa
        .members(&agame)
        .into_iter()
        .find(|m| !m.3 && m.1 != "Ben")
        .unwrap()
        .0;

    // Ana's move reaches both, sent again (each time a new one) until it
    // does: the devices may not be in session yet
    let mut n = 0u8;
    let (mut at_ben, mut at_carl) = (Vec::new(), Vec::new());
    wait("ana's move reaches ben and carl", 90, || {
        n += 1;
        let r = pa.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, agame.clone())
                .with(2, vec![b'a', n]),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        at_ben.extend(live_got(&mut wb, 2));
        at_carl.extend(live_got(&mut wc, 2));
        !at_ben.is_empty() && !at_carl.is_empty()
    });
    assert!(
        at_ben.iter().all(|(from, _)| *from == ana_for_ben),
        "{at_ben:?}"
    );
    assert!(
        at_carl.iter().all(|(from, _)| *from == ana_for_carl),
        "{at_carl:?}"
    );
    // each move once, however many ways it came
    let mut moves: Vec<&Vec<u8>> = at_carl.iter().map(|(_, m)| m).collect();
    let all = moves.len();
    moves.dedup();
    assert_eq!(moves.len(), all, "a move came twice: {at_carl:?}");
    let more = live_got(&mut wc, 4);
    assert!(
        more.iter()
            .all(|(_, m)| !at_carl.iter().any(|(_, x)| x == m)),
        "a move came twice: {at_carl:?} then {more:?}"
    );

    // and Carl's reaches Ana's, through Ben's device
    let mut at_ana = Vec::new();
    wait("carl's move reaches ana", 60, || {
        n += 1;
        let r = pc.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, cgame.clone())
                .with(2, vec![b'c', n]),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        at_ana.extend(live_got(&mut wa, 2));
        !at_ana.is_empty()
    });
    assert!(
        at_ana.iter().all(|(from, _)| *from == carl_for_ana),
        "{at_ana:?}"
    );
}

/// Round 1220c, Mail's friend in the middle: Ben makes a space for Ana and
/// Carl and then steps out: his program asks, he says yes in his window,
/// Ana takes it on in hers. Her device makes the space in its place, hers,
/// naming Carl and not Ben; Ben's device ends the old one and is told it
/// handed it on and stepped out. Carl is offered it as a space handed on,
/// and takes it. Ana and Carl write there and read each other; Ben's
/// devices cannot read it. Ana and Carl are each other's contacts here, so
/// that they reach each other once Ben is gone: two who are not would
/// become so from the space first (D324,
/// `members_who_are_not_contacts_become_contacts_from_their_group`), or
/// reach each other through hosts.
#[test]
fn the_owner_hands_a_space_on_and_steps_out_keeping_nothing() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    let carl = bridged_person(root.path(), "carl");
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    meet_as(&ana, "Ana", &carl, "Carl");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let boats = start(&ben, &mut pb, groot, "Boats");
    share_with(&ben, &mut pb, &boats, &["Ana", "Carl"], "writer");
    let (mut pa, _, ana_boats) = taken_and_watched(&ana, &doc, groot);
    let (mut pc, _, _) = taken_and_watched(&carl, &doc, groot);
    let mut wb = watching(&ben, &doc);

    // Ben's program asks to hand it to Ana and step out; he says yes
    let ha = pb.member(&boats, "Ana");
    pb.send(
        Record::new()
            .with(0, 16u64)
            .with(1, boats.clone())
            .with(2, ha),
    );
    let q = say(&ben, true, json!({}));
    assert_eq!(q["asks"], "hand-on", "{q}");
    assert_eq!(q["who"], "Ana", "{q}");
    assert_eq!(q["space_name"], "Boats", "{q}");
    let r = pb.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");

    // Ana is asked in her window, and takes it on
    wait("ana is asked to take it on", 60, || {
        let taken = ask(&ana, &json!({"cmd": "app-taken"}))["taken"].clone();
        taken[0]["take_on_from"] == "Ben" && taken[0]["owner_leaves"] == true
    });
    assert!(ask(&carl, &json!({"cmd": "app-taken"}))["taken"][0]["take_on_from"].is_null());
    ask(
        &ana,
        &json!({"cmd": "app-take-on", "space": ana_boats, "yes": true}),
    );

    // Ben's device ends it, and his program is told why
    let mut ended = None;
    wait("ben's program is told it ended", 90, || {
        while let Some(ev) = wb.recv_within(2) {
            if ev.uint(0).unwrap() == 3 {
                ended = Some(ev);
                return true;
            }
        }
        false
    });
    let why = ended.unwrap().text(2).unwrap().to_owned();
    assert!(why.contains("handed it on and stepped out"), "{why}");

    // Carl is offered it, handed on, and takes it
    let mut offer = Json::Null;
    wait("carl is offered it", 90, || {
        offer = ask(&carl, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        !offer.is_null()
    });
    assert_eq!(
        offer["handed_on"], "Ben handed Boats to Ana and stepped out of it",
        "{offer}"
    );
    let new = offer["space"].as_str().unwrap().to_owned();
    ask(&carl, &json!({"cmd": "app-join", "space": new}));

    // Ana's and Carl's programs are on it now, and each reads the other
    let write = |p: &mut Prog, space: &[u8], name: &str| {
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new());
        let w = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    };
    let count = |p: &mut Prog, space: &[u8]| -> usize {
        let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        r.list(2).map(|l| l.len()).unwrap_or(0)
    };
    let mut a_now = Vec::new();
    wait("ana's program is on the new one", 60, || {
        a_now = pa.space("Boats");
        pa.members(&a_now).iter().any(|m| m.3 && m.2 == "owner")
    });
    let mut c_now = Vec::new();
    wait("carl's program is on the new one", 60, || {
        let all = pc.spaces();
        let found = all
            .iter()
            .find(|(h, n)| n == "Boats" && pc.members(h).len() == 2);
        if let Some((h, _)) = found {
            c_now = h.clone();
        }
        !c_now.is_empty()
    });
    assert!(
        pa.members(&a_now).iter().all(|m| m.1 != "Ben"),
        "Ben is no member"
    );
    write(&mut pa, &a_now, "from ana");
    wait("carl reads ana's", 60, || count(&mut pc, &c_now) == 1);
    write(&mut pc, &c_now, "from carl");
    wait("ana reads carl's", 60, || count(&mut pa, &a_now) == 2);

    // Ben's devices cannot read it: they hold none of it, and his program
    // has only the space that ended
    let held = ben.home.join("spaces").join(&new);
    assert!(!held.exists(), "ben holds {}", held.display());
    let r = pb.ask(Record::new().with(0, 5u64));
    let listed = r.list(2).unwrap();
    assert_eq!(listed.len(), 1, "{r}");
    let row = listed[0].as_record().unwrap();
    assert_eq!(row.bytes(1).unwrap(), &boats[..], "{row}");
    assert!(row.get(6).is_some(), "said ended: {row}");

    // what each took is listed once, as the space it is now: Ana took the
    // old one, and Carl the old one and then this one
    let took = |p: &Dev| ask(p, &json!({"cmd": "app-taken"}))["taken"].clone();
    for p in [&ana, &carl] {
        let listed = took(p);
        assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");
        assert_eq!(listed[0]["space"], new, "{listed}");
        assert_eq!(listed[0]["revoked"], false, "{listed}");
    }
    // and once Carl leaves it, by the id `apps taken` shows, nothing he
    // took gives it to a program
    let id = took(&carl)[0]["id"].as_str().unwrap()[..8].to_owned();
    let shown = carl.cli(&["apps", "taken"]);
    assert!(shown.contains(&id), "{shown}");
    carl.cli(&["apps", "leave", &id]);
    let listed = took(&carl);
    assert_eq!(listed.as_array().unwrap().len(), 0, "{listed}");
    let left = deleted_on(&carl);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0]["space"], new, "{left:?}");
}

/// The same, asked from Ben's phone, which goes off before Ana says yes.
/// His laptop holds the first entry of the space she made, which names him
/// nowhere, and the word that ends the old one waits for the phone. No
/// device says meanwhile that he cannot read the old one, which he can, and
/// it is handed on once the phone is back.
#[test]
fn an_owner_who_steps_out_is_not_said_to_be_locked_out() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    pair(&ben, &laptop);
    meet_as(&ben, "Ben", &ana, "Ana");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let boats = start(&ben, &mut pb, groot, "Boats");
    share_with(&ben, &mut pb, &boats, &["Ana"], "writer");
    let (_pa, _, ana_boats) = taken_and_watched(&ana, &doc, groot);
    let entries = |d: &Dev| -> i64 {
        let st = d.status();
        let all = st["spaces"].as_array().unwrap();
        let here = |s: &&Json| ana_boats.starts_with(s["id"].as_str().unwrap());
        let found = all.iter().find(here).map(|s| s["entries"].as_i64());
        found.flatten().unwrap_or(-1)
    };
    let ha = pb.member(&boats, "Ana");
    pb.send(Record::new().with(0, 16u64).with(1, boats).with(2, ha));
    say(&ben, true, json!({}));
    assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    wait("ana is asked to take it on", 60, || {
        let taken = ask(&ana, &json!({"cmd": "app-taken"}))["taken"].clone();
        taken[0]["take_on_from"] == "Ben" && taken[0]["owner_leaves"] == true
    });
    let at = format!("127.0.0.1:{}", ana.port);
    let look = |d: &Dev| drop(d.try_cli(&["contacts", "ana", "--look", "--at", &at]));
    wait("the laptop holds what ana does", 90, || {
        look(&laptop);
        entries(&laptop) == entries(&ana)
    });
    ben.stop();

    let before = entries(&ana);
    ask(
        &ana,
        &json!({"cmd": "app-take-on", "space": ana_boats, "yes": true}),
    );
    // her answer, and the first entry of the space she made
    wait("the laptop holds ana's answer", 90, || {
        look(&laptop);
        entries(&laptop) >= before + 2 && entries(&laptop) == entries(&ana)
    });
    let nobody_says_so = || {
        for d in [&laptop, &ana] {
            let r = ask(d, &json!({"cmd": "locked-out"}));
            assert_eq!(r["you"], json!([]), "{}: {r}", d.name);
            assert_eq!(r["notices"], json!([]), "{}: {r}", d.name);
        }
    };
    // past the ten seconds it may take to ask for its person's own log
    for _ in 0..30 {
        nobody_says_so();
        std::thread::sleep(Duration::from_millis(500));
    }
    ben.start_with(&["--no-mount"]);
    wait("the phone hands it on", 90, || {
        ben.log().contains("handed") && ben.log().contains("stepped out, as asked")
    });
    std::thread::sleep(Duration::from_secs(3));
    nobody_says_so();
    for d in [&laptop, &ben, &ana] {
        assert!(!d.log().contains("cannot open epoch"), "{}", d.name);
    }
}

/// Round 1220d: Ben shares a space with Ana and Carl, his contacts, who are
/// not each other's. Each takes it at once and writes there, and Ana writes
/// an invitation for Carl (D324): whatever epoch either starts, it includes
/// the other, whose identity log their device gets first (from Ben's, which
/// the space's entries came from) or waits for. Neither is ever locked out,
/// and each reads what the other writes.
#[test]
fn members_who_are_not_contacts_are_never_locked_out() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    let carl = bridged_person(root.path(), "carl");
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let boats = start(&ben, &mut pb, groot, "Boats");
    share_with(&ben, &mut pb, &boats, &["Ana", "Carl"], "writer");
    let (mut pa, _, ana_boats) = taken_and_watched(&ana, &doc, groot);
    let (mut pc, _, _) = taken_and_watched(&carl, &doc, groot);
    let (a_boats, c_boats) = (pa.space("Boats"), pc.space("Boats"));
    let write = |p: &mut Prog, space: &[u8], name: &str| {
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new());
        let w = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    };
    let count = |p: &mut Prog, space: &[u8]| -> usize {
        let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        r.list(2).map(|l| l.len()).unwrap_or(0)
    };
    write(&mut pa, &a_boats, "from ana");
    write(&mut pc, &c_boats, "from carl");
    let carl_id = carl.status()["identity"].as_str().unwrap().to_owned();
    // `app-members` (236) lists them for Ana's window, Carl as no contact
    // of hers, whom it may offer to make one (D324)
    let listed = ask(&ana, &json!({"cmd": "app-members", "space": ana_boats}));
    let members = listed["members"].as_array().unwrap().clone();
    assert_eq!(members.len(), 3, "{listed}");
    let carl_row = members
        .iter()
        .find(|m| carl_id.starts_with(m["id"].as_str().unwrap()))
        .unwrap_or_else(|| panic!("{listed}"));
    assert_eq!(carl_row["contact"], false, "{listed}");
    let ben_row = |m: &&Json| m["name"] == "Ben" && m["contact"] == true;
    assert!(
        members.iter().any(|m| ben_row(&m) && m["role"] == "owner"),
        "{listed}"
    );
    assert!(members.iter().any(|m| m["you"] == true), "{listed}");
    let mut said = Json::Null;
    wait("ana can invite carl", 60, || {
        said = reply(
            &ana,
            &json!({"cmd": "space-invite", "space": ana_boats, "who": &carl_id[..16]}),
        );
        said["ok"] == true
    });
    write(&mut pa, &a_boats, "ana again");
    write(&mut pc, &c_boats, "carl again");
    let start = std::time::Instant::now();
    loop {
        let (a, c) = (count(&mut pa, &a_boats), count(&mut pc, &c_boats));
        if a == 4 && c == 4 {
            break;
        }
        if start.elapsed().as_secs() > 90 {
            for d in [&ana, &ben, &carl] {
                let st = d.status();
                eprintln!("{} spaces: {}", d.name, st["spaces"]);
            }
            panic!("ana reads {a}, carl {c}");
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    // a little longer, for any epoch still on its way
    std::thread::sleep(std::time::Duration::from_secs(5));
    for d in [&ana, &ben, &carl] {
        let log = d.log();
        assert!(
            !log.contains("cannot open epoch"),
            "{} is locked out:\n{log}",
            d.name
        );
    }
}

/// Round 1220d, Mail's friend in the middle (D325): Ben makes a space for
/// Ana and Carl, his contacts, who are not each other's, and each of whom
/// has a device that is their own host and is named in the space. Ben
/// hands it to Ana and steps out, and his device is off from then on.
/// Ana and Carl keep writing there and read each other, and what one's
/// program sends live reaches the other's: their devices are in touch
/// through the host each names there, which is the other's own device,
/// for that space alone. They never become contacts.
#[test]
fn members_who_are_not_contacts_reach_each_other_once_the_friend_in_the_middle_steps_out() {
    let root = tempfile::tempdir().unwrap();
    let mut ben = bridged_person(root.path(), "ben");
    let ana = bridged_person(root.path(), "ana");
    let carl = bridged_person(root.path(), "carl");
    for d in [&ana, &carl] {
        let at = format!("127.0.0.1:{}", d.port);
        d.cli(&["host", "--address", &at]);
    }
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let boats = start(&ben, &mut pb, groot, "Boats");
    share_with(&ben, &mut pb, &boats, &["Ana", "Carl"], "writer");
    // each takes it, and lets the others reach them through their host
    let take = |d: &Dev| -> (Prog, String) {
        let mut offers = Vec::new();
        wait("the space is offered", 60, || {
            let v = ask(d, &json!({"cmd": "app-offers"}));
            offers = v["offers"].as_array().cloned().unwrap_or_default();
            offers.len() == 1
        });
        let id = offers[0]["space"].as_str().unwrap().to_owned();
        ask(d, &json!({"cmd": "app-join", "space": id, "reach": true}));
        let mut p = Prog::new(d, GUESTS, &[&doc]);
        p.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
        say(d, true, json!({"spaces": [id]}));
        assert_eq!(p.recv().uint(0).unwrap(), 0);
        (p, id)
    };
    let (mut pa, ana_boats) = take(&ana);
    let (mut pc, _) = take(&carl);
    let mut wb = watching(&ben, &doc);

    // Ben hands it to Ana and steps out; she takes it on
    let ha = pb.member(&boats, "Ana");
    pb.send(
        Record::new()
            .with(0, 16u64)
            .with(1, boats.clone())
            .with(2, ha),
    );
    let q = say(&ben, true, json!({}));
    assert_eq!(q["asks"], "hand-on", "{q}");
    assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    wait("ana is asked to take it on", 60, || {
        let taken = ask(&ana, &json!({"cmd": "app-taken"}))["taken"].clone();
        taken[0]["take_on_from"] == "Ben"
    });
    ask(
        &ana,
        &json!({"cmd": "app-take-on", "space": ana_boats, "yes": true}),
    );
    wait("ben's program is told it ended", 90, || {
        while let Some(ev) = wb.recv_within(2) {
            if ev.uint(0).unwrap() == 3 {
                return true;
            }
        }
        false
    });
    let mut offer = Json::Null;
    wait("carl is offered it", 90, || {
        offer = ask(&carl, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        !offer.is_null()
    });
    let new = offer["space"].as_str().unwrap().to_owned();
    ask(
        &carl,
        &json!({"cmd": "app-join", "space": new, "reach": true}),
    );
    // the friend in the middle is gone
    drop((pb, wb));
    ben.stop();

    let mut a_now = Vec::new();
    wait("ana's program is on the new one", 60, || {
        a_now = pa.space("Boats");
        pa.members(&a_now).iter().any(|m| m.3 && m.2 == "owner")
    });
    let mut c_now = Vec::new();
    wait("carl's program is on the new one", 60, || {
        let all = pc.spaces();
        let found = all
            .iter()
            .find(|(h, n)| n == "Boats" && pc.members(h).len() == 2);
        if let Some((h, _)) = found {
            c_now = h.clone();
        }
        !c_now.is_empty()
    });
    let write = |p: &mut Prog, space: &[u8], name: &str| {
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new());
        let w = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    };
    let count = |p: &mut Prog, space: &[u8]| -> usize {
        let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        r.list(2).map(|l| l.len()).unwrap_or(0)
    };
    write(&mut pa, &a_now, "from ana");
    wait("carl reads ana's", 60, || count(&mut pc, &c_now) == 1);
    write(&mut pc, &c_now, "from carl");
    wait("ana reads carl's", 60, || count(&mut pa, &a_now) == 2);

    // live: what one sends reaches the other, from their handle
    let mut wa = watching(&ana, &doc);
    let mut wc = watching(&carl, &doc);
    let carl_for_ana = pa.members(&a_now).into_iter().find(|m| !m.3).unwrap().0;
    let ana_for_carl = pc.members(&c_now).into_iter().find(|m| !m.3).unwrap().0;
    let mut n = 0u8;
    let mut at_carl = Vec::new();
    wait("ana's move reaches carl", 60, || {
        n += 1;
        let r = pa.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, a_now.clone())
                .with(2, vec![b'a', n]),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        at_carl.extend(live_got(&mut wc, 2));
        !at_carl.is_empty()
    });
    assert!(
        at_carl.iter().all(|(from, _)| *from == ana_for_carl),
        "{at_carl:?}"
    );
    let mut at_ana = Vec::new();
    wait("carl's move reaches ana", 60, || {
        n += 1;
        let r = pc.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, c_now.clone())
                .with(2, vec![b'c', n]),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        at_ana.extend(live_got(&mut wa, 2));
        !at_ana.is_empty()
    });
    assert!(
        at_ana.iter().all(|(from, _)| *from == carl_for_ana),
        "{at_ana:?}"
    );

    // and they are still not each other's contacts
    assert!(!ana.cli(&["contacts"]).to_lowercase().contains("carl"));
    assert!(!carl.cli(&["contacts"]).to_lowercase().contains("ana"));
    let linked = |d: &Dev| d.log().contains("through a host of theirs");
    assert!(
        linked(&ana) || linked(&carl),
        "in touch through no host:\n{}\n{}",
        ana.log(),
        carl.log()
    );
}

/// A program of guests on `d`'s bridge once more, after `d` restarted: the
/// bridge is up a moment after the service.
fn prog_again(d: &Dev, doc: &[u8]) -> Prog {
    again(d, GUESTS, doc)
}

/// [`prog_again`], of the program `name`.
fn again(d: &Dev, name: &str, doc: &[u8]) -> Prog {
    use socket2::{Domain, SockAddr, Socket, Type};
    wait("the bridge listens again", 30, || {
        let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
        s.connect(&SockAddr::unix(bridge_of(d)).unwrap()).is_ok()
    });
    Prog::new(d, name, &[doc])
}

/// Whether any file under `dir`, the service's log included, holds
/// `127.0.0.1:port`, as an address is written.
fn holds_address(dir: &std::path::Path, port: u16) -> Option<PathBuf> {
    let needle = format!("127.0.0.1:{port}");
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                dirs.push(p);
                continue;
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let found = text.match_indices(&needle).any(|(i, _)| {
                let next = text[i + needle.len()..].chars().next();
                !next.is_some_and(|c| c.is_ascii_digit())
            });
            if found {
                return Some(p);
            }
        }
    }
    None
}

/// D327: members who are not contacts are relayed through a host, not
/// introduced. Ben makes Boats for Ana and Carl, his contacts, who are not
/// each other's, hands it to Ana and steps out, and his device goes off.
/// Ana's only host is a device of Dee's, a contact of hers alone, which
/// hosts her (D87), and which she names in Boats when she takes it; Carl
/// names no host. Carl's device is relayed to Ana's through Dee's: what
/// they write reaches the other, at once while both are online and later
/// when one was away (by Dee's mailbox, or when they are in touch again),
/// and a program's `send` passes both ways. Neither device ever holds the
/// other's address, and they never become contacts. Someone who is no
/// member, with Ana's tokens at Dee's device, is told of no device of
/// hers and relayed to none.
#[test]
fn members_who_are_not_contacts_are_relayed_through_a_friends_host() {
    let root = tempfile::tempdir().unwrap();
    let mut ben = bridged_person(root.path(), "ben");
    let mut ana = bridged_person(root.path(), "ana");
    let mut carl = bridged_person(root.path(), "carl");
    let dee = bridged_person(root.path(), "dee");
    // Dee's device can be reached, and is plugged in: it hosts and relays
    let at = format!("127.0.0.1:{}", dee.port);
    dee.cli(&["host", "--address", &at]);
    ask(
        &dee,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    meet_as(&dee, "Dee", &ana, "Ana");
    let said = dee.cli(&["hosting", "offer", "Ana"]);
    assert!(said.contains("never what anything says"), "{said}");
    let hosting = |d: &Dev| -> Vec<Json> {
        let v = ask(d, &json!({"cmd": "hosting"}));
        v["hosting"].as_array().cloned().unwrap_or_default()
    };
    wait("ana hears of the offer", 30, || {
        hosting(&ana).iter().any(|h| h["mine"] == false)
    });
    ana.cli(&["hosting", "accept", "Dee"]);
    wait("dee hosts ana", 30, || {
        hosting(&dee).iter().any(|h| h["accepted"] == true)
    });

    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let boats = start(&ben, &mut pb, groot, "Boats");
    share_with(&ben, &mut pb, &boats, &["Ana", "Carl"], "writer");
    let take = |d: &Dev| -> (Prog, String, Json) {
        let mut offers = Vec::new();
        wait("the space is offered", 60, || {
            let v = ask(d, &json!({"cmd": "app-offers"}));
            offers = v["offers"].as_array().cloned().unwrap_or_default();
            offers.len() == 1
        });
        let id = offers[0]["space"].as_str().unwrap().to_owned();
        let joined = ask(d, &json!({"cmd": "app-join", "space": id, "reach": true}));
        let mut p = Prog::new(d, GUESTS, &[&doc]);
        p.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
        say(d, true, json!({"spaces": [id]}));
        assert_eq!(p.recv().uint(0).unwrap(), 0);
        (p, id, joined)
    };
    // Ana's yes names Dee's device, her one host; Carl has none to name
    let (pa, ana_boats, joined) = take(&ana);
    assert_eq!(joined["shared"], true, "{joined}");
    let (pc, _, _) = take(&carl);
    let mut wb = watching(&ben, &doc);

    // Ben hands it to Ana and steps out; she takes it on, Carl follows
    let ha = pb.member(&boats, "Ana");
    pb.send(
        Record::new()
            .with(0, 16u64)
            .with(1, boats.clone())
            .with(2, ha),
    );
    let q = say(&ben, true, json!({}));
    assert_eq!(q["asks"], "hand-on", "{q}");
    assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    wait("ana is asked to take it on", 60, || {
        let taken = ask(&ana, &json!({"cmd": "app-taken"}))["taken"].clone();
        taken[0]["take_on_from"] == "Ben"
    });
    ask(
        &ana,
        &json!({"cmd": "app-take-on", "space": ana_boats, "yes": true}),
    );
    wait("ben's program is told it ended", 90, || {
        while let Some(ev) = wb.recv_within(2) {
            if ev.uint(0).unwrap() == 3 {
                return true;
            }
        }
        false
    });
    let mut offer = Json::Null;
    wait("carl is offered it", 90, || {
        offer = ask(&carl, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        !offer.is_null()
    });
    let new = offer["space"].as_str().unwrap().to_owned();
    ask(
        &carl,
        &json!({"cmd": "app-join", "space": new, "reach": true}),
    );
    // the friend in the middle is gone, and his device with him
    drop((pb, wb, pa, pc));
    ben.stop();

    let mut pa = prog_again(&ana, &doc);
    let mut pc = prog_again(&carl, &doc);
    let mut a_now = Vec::new();
    wait("ana's program is on the new one", 60, || {
        a_now = pa.space("Boats");
        pa.members(&a_now).iter().any(|m| m.3 && m.2 == "owner")
    });
    let mut c_now = Vec::new();
    wait("carl's program is on the new one", 60, || {
        let all = pc.spaces();
        let found = all
            .iter()
            .find(|(h, n)| n == "Boats" && pc.members(h).len() == 2);
        if let Some((h, _)) = found {
            c_now = h.clone();
        }
        !c_now.is_empty()
    });
    let write = |p: &mut Prog, space: &[u8], name: &str| {
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new());
        let w = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    };
    let count = |p: &mut Prog, space: &[u8]| -> usize {
        let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        r.list(2).map(|l| l.len()).unwrap_or(0)
    };

    // Carl's device is relayed to Ana's through Dee's, and told of no
    // address of hers
    wait("carl is relayed to ana through dee's device", 90, || {
        carl.log().contains("relayed through a host of theirs")
    });
    assert!(
        ana.log().contains("through the host at"),
        "ana agreed to no relay:\n{}",
        ana.log()
    );

    // both online: what each writes reaches the other
    write(&mut pa, &a_now, "from ana");
    wait("carl reads ana's", 60, || count(&mut pc, &c_now) == 1);
    write(&mut pc, &c_now, "from carl");
    wait("ana reads carl's", 60, || count(&mut pa, &a_now) == 2);

    // live: what one sends reaches the other, from their handle
    let mut wa = watching(&ana, &doc);
    let mut wc = watching(&carl, &doc);
    let carl_for_ana = pa.members(&a_now).into_iter().find(|m| !m.3).unwrap().0;
    let ana_for_carl = pc.members(&c_now).into_iter().find(|m| !m.3).unwrap().0;
    let mut n = 0u8;
    let mut sends = |from: &mut Prog, space: &[u8], to: &mut Prog, what: u8| {
        let mut got = Vec::new();
        wait("a move reaches the other", 60, || {
            n += 1;
            let r = from.ask(
                Record::new()
                    .with(0, 15u64)
                    .with(1, space.to_vec())
                    .with(2, vec![what, n]),
            );
            assert_eq!(r.uint(0).unwrap(), 0, "{r}");
            got.extend(live_got(to, 2));
            !got.is_empty()
        });
        got
    };
    let at_carl = sends(&mut pa, &a_now, &mut wc, b'a');
    assert!(
        at_carl.iter().all(|(from, _)| *from == ana_for_carl),
        "{at_carl:?}"
    );
    let at_ana = sends(&mut pc, &c_now, &mut wa, b'c');
    assert!(
        at_ana.iter().all(|(from, _)| *from == carl_for_ana),
        "{at_ana:?}"
    );
    drop((wa, wc));

    // Ana is away: what Carl writes waits for her in her mailbox at Dee's
    let waiting_at_dee = |dee: &Dev| -> u64 {
        hosting(dee)
            .iter()
            .find_map(|h| h["waiting"].as_u64())
            .unwrap_or(0)
    };
    drop(pa);
    ana.stop();
    write(&mut pc, &c_now, "while ana was away");
    wait("it waits at dee's device", 60, || waiting_at_dee(&dee) >= 1);
    ana.start_with(&["--no-mount"]);
    let mut pa = prog_again(&ana, &doc);
    wait("ana reads what carl wrote while she was away", 90, || {
        count(&mut pa, &a_now) == 3
    });

    // Carl is away: what Ana writes reaches him once he is back
    drop(pc);
    carl.stop();
    write(&mut pa, &a_now, "while carl was away");
    carl.start_with(&["--no-mount"]);
    let mut pc = prog_again(&carl, &doc);
    wait("carl reads what ana wrote while he was away", 120, || {
        count(&mut pc, &c_now) == 4
    });

    // both back: a send passes once more
    let mut wa = watching(&ana, &doc);
    let mut n = 100u8;
    let mut got = Vec::new();
    wait("carl's move reaches ana again", 120, || {
        n += 1;
        let r = pc.ask(
            Record::new()
                .with(0, 15u64)
                .with(1, c_now.clone())
                .with(2, vec![b'c', n]),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        got.extend(live_got(&mut wa, 2));
        !got.is_empty()
    });

    // Each one's session with the other runs through Dee's device: it is
    // all either sees of the other
    let through = |end: &str| format!("someone with a token (Some({at}), {end})");
    assert!(ana.log().contains(&through("incoming")), "{}", ana.log());
    assert!(carl.log().contains(&through("outgoing")), "{}", carl.log());
    // Neither ever held the other's address, nor became the other's contact
    if let Some(p) = holds_address(&ana.home, carl.port) {
        panic!("ana's device holds carl's address, in {}", p.display());
    }
    if let Some(p) = holds_address(&carl.home, ana.port) {
        panic!("carl's device holds ana's address, in {}", p.display());
    }
    assert!(!ana.cli(&["contacts"]).to_lowercase().contains("carl"));
    assert!(!carl.cli(&["contacts"]).to_lowercase().contains("ana"));

    // Someone who is no member, holding every token Ana registered at Dee's
    // device, is told of no device of hers there, and relayed to none.
    let hosted = std::fs::read_dir(dee.home.join("mailbox/hosted")).unwrap();
    let mut tokens: Vec<[u8; 16]> = Vec::new();
    for e in hosted.flatten() {
        let Ok(b) = std::fs::read(e.path().join("state.json")) else {
            continue;
        };
        let state: Json = serde_json::from_slice(&b).unwrap();
        for t in state["active"].as_array().cloned().unwrap_or_default() {
            let t = hex::decode(t.as_str().unwrap()).unwrap();
            tokens.push(t.try_into().unwrap());
        }
    }
    assert!(!tokens.is_empty(), "no token of ana's at dee's device");
    let dee_static = *cardinald::keys::Keys::load_or_create(&dee.home.join("device.key"))
        .unwrap()
        .link
        .public_key()
        .x25519();
    let ana_device = cardinald::keys::Keys::load_or_create(&ana.home.join("device.key"))
        .unwrap()
        .key();
    let dee_at: std::net::SocketAddr = at.parse().unwrap();
    let agreed_before = ana.log().matches("through the host at").count();
    let rt = tokio::runtime::Runtime::new().unwrap();
    for token in tokens {
        let (found, relayed) = rt.block_on(stranger_asks(dee_at, dee_static, token, ana_device));
        assert_eq!(found, Some(0), "a stranger was told of ana's devices");
        assert_eq!(relayed, Some(0), "a stranger was given a relay");
    }
    assert_eq!(
        ana.log().matches("through the host at").count(),
        agreed_before,
        "ana's device agreed to a stranger"
    );
}

/// Round 1220f: two members who are not contacts, linked for every space
/// they share. Ben makes Letters, a correspondence, and League, a game, for
/// Ana and Carl, his contacts, who are not each other's. Ana's only host is
/// a device of Dee's, which hosts her (D87) and which she names in both;
/// Carl names no host. Ben's device goes off. Carl's device is relayed to
/// Ana's through Dee's for one of the two, and the one session two devices
/// keep is then reached with the other's token too, through the session
/// Carl's keeps with Dee's: no second session, which would end the first.
/// Letters and live moves pass both ways in both spaces.
#[test]
fn members_who_are_not_contacts_are_linked_for_every_space_they_share() {
    let root = tempfile::tempdir().unwrap();
    let mut ben = bridged_person(root.path(), "ben");
    let ana = bridged_person(root.path(), "ana");
    let carl = bridged_person(root.path(), "carl");
    let dee = bridged_person(root.path(), "dee");
    let at = format!("127.0.0.1:{}", dee.port);
    dee.cli(&["host", "--address", &at]);
    ask(
        &dee,
        &json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    meet_as(&ben, "Ben", &ana, "Ana");
    meet_as(&ben, "Ben", &carl, "Carl");
    meet_as(&dee, "Dee", &ana, "Ana");
    dee.cli(&["hosting", "offer", "Ana"]);
    let hosting = |d: &Dev| -> Vec<Json> {
        let v = ask(d, &json!({"cmd": "hosting"}));
        v["hosting"].as_array().cloned().unwrap_or_default()
    };
    wait("ana hears of the offer", 30, || {
        hosting(&ana).iter().any(|h| h["mine"] == false)
    });
    ana.cli(&["hosting", "accept", "Dee"]);
    wait("dee hosts ana", 30, || {
        hosting(&dee).iter().any(|h| h["accepted"] == true)
    });

    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    let letters = start(&ben, &mut pb, groot, "Letters");
    share_with(&ben, &mut pb, &letters, &["Ana", "Carl"], "writer");
    let league = start(&ben, &mut pb, groot, "League");
    share_with(&ben, &mut pb, &league, &["Ana", "Carl"], "writer");
    // each takes both, naming where to reach them: Ana Dee's device, Carl
    // nothing; their program, approved for one, has the other at once
    // (D320)
    let take_both = |d: &Dev| -> (Prog, Vec<String>) {
        let mut offers = Vec::new();
        wait("both spaces are offered", 60, || {
            let v = ask(d, &json!({"cmd": "app-offers"}));
            offers = v["offers"].as_array().cloned().unwrap_or_default();
            offers.len() == 2
        });
        let mut ids = Vec::new();
        for o in &offers {
            let id = o["space"].as_str().unwrap().to_owned();
            let joined = ask(d, &json!({"cmd": "app-join", "space": id, "reach": true}));
            if d.name == "ana" {
                assert_eq!(joined["shared"], true, "{joined}");
            }
            ids.push(id);
        }
        let mut p = Prog::new(d, GUESTS, &[&doc]);
        p.send(Record::new().with(0, 3u64).with(2, true).with(3, groot));
        say(d, true, json!({}));
        assert_eq!(p.recv().uint(0).unwrap(), 0);
        wait("the program has both", 30, || p.spaces().len() == 2);
        (p, ids)
    };
    let (approved, both) = take_both(&ana);
    let approved = (approved, take_both(&carl));
    // the friend in the middle goes off, once he has passed on where to
    // reach Ana in both: nobody else can tell Carl
    let token = ask(&carl, &json!({"cmd": "inspect-on"}))["token"].clone();
    let ana_is = ask(&ana, &json!({"cmd": "status"}))["identity_id"].clone();
    assert!(ana_is.is_string(), "{ana_is}");
    wait("carl hears where to reach ana in both", 30, || {
        both.iter().all(|id| {
            let v = ask(
                &carl,
                &json!({"cmd": "inspect-space", "token": token, "space": id}),
            );
            let reach = v["reach"].as_array().unwrap();
            reach.iter().any(|r| r["identity"] == ana_is)
        })
    });
    ask(&carl, &json!({"cmd": "inspect-off"}));
    drop((pb, approved));
    ben.stop();

    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let mut pc = Prog::new(&carl, GUESTS, &[&doc]);
    let write = |p: &mut Prog, space: &[u8], name: &str| {
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new());
        let w = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(w.uint(0).unwrap(), 0, "{w}");
    };
    let count = |p: &mut Prog, space: &[u8]| -> usize {
        let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
        r.list(2).map(|l| l.len()).unwrap_or(0)
    };

    // relayed through Dee's device for one space
    wait("carl is relayed to ana through dee's device", 90, || {
        carl.log().contains("relayed through a host of theirs")
    });

    let mut wa = watching(&ana, &doc);
    let mut wc = watching(&carl, &doc);
    let mut n = 0u8;
    for (name, tag) in [("Letters", b'L'), ("League", b'G')] {
        let a_space = pa.space(name);
        let c_space = pc.space(name);
        // letters, both ways
        write(&mut pa, &a_space, "from ana");
        wait(&format!("carl reads ana's in {name}"), 60, || {
            count(&mut pc, &c_space) == 1
        });
        write(&mut pc, &c_space, "from carl");
        wait(&format!("ana reads carl's in {name}"), 60, || {
            count(&mut pa, &a_space) == 2
        });
        // live moves, both ways
        for (from, space, to) in [(&mut pa, &a_space, &mut wc), (&mut pc, &c_space, &mut wa)] {
            let mut got = Vec::new();
            wait(&format!("a move in {name} reaches the other"), 60, || {
                n += 1;
                let r = from.ask(
                    Record::new()
                        .with(0, 15u64)
                        .with(1, space.to_vec())
                        .with(2, vec![tag, n]),
                );
                assert_eq!(r.uint(0).unwrap(), 0, "{r}");
                got.extend(live_got(to, 2));
                got.iter().any(|(_, data)| data.first() == Some(&tag))
            });
        }
    }

    // the same session carried the other space: no second one was set up
    assert!(
        carl.log()
            .contains("too, on the session already open with them"),
        "carl's device asked for no second space on its session:\n{}",
        carl.log()
    );
    assert!(
        ana.log().contains("carries one more space"),
        "ana's device took the session for no second space:\n{}",
        ana.log()
    );
    // they never became contacts nor learned each other's address
    if let Some(p) = holds_address(&ana.home, carl.port) {
        panic!("ana's device holds carl's address, in {}", p.display());
    }
    if let Some(p) = holds_address(&carl.home, ana.port) {
        panic!("carl's device holds ana's address, in {}", p.display());
    }
    assert!(!ana.cli(&["contacts"]).to_lowercase().contains("carl"));
    assert!(!carl.cli(&["contacts"]).to_lowercase().contains("ana"));
}

/// Someone with `token` and a device of their own, no member of anything,
/// at the host `host` at `at`: how many devices `connect` names, and the
/// op `relay` to `device` answers with (0, an error, if refused).
async fn stranger_asks(
    at: std::net::SocketAddr,
    host: [u8; 32],
    token: [u8; 16],
    device: [u8; 32],
) -> (Option<usize>, Option<u64>) {
    use cardinal_link::{
        Bind, CarrierKind, Endpoint, EndpointConfig, MemoryDirectory, Priority, Service, Target,
    };
    use tokio::io::AsyncWriteExt;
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
    let ask = |service: Service, r: Record| {
        let s = s.clone();
        async move {
            let mut st = s.open_stream(service, Priority::Interactive).ok()?;
            st.send_message(&Value::Record(r)).await.ok()?;
            st.shutdown().await.ok()?;
            let v = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                st.recv_message_max(1 << 16),
            )
            .await
            .ok()?
            .ok()??;
            v.as_record().cloned()
        }
    };
    let found = ask(
        Service::RENDEZVOUS,
        Record::new().with(0, 2u64).with(1, token),
    )
    .await
    .map(|r| r.list(1).map(|l| l.len()).unwrap_or(0));
    let relayed = ask(
        Service::RELAY,
        Record::new().with(0, 1u64).with(1, token).with(2, device),
    )
    .await
    .and_then(|r| r.uint(0).ok());
    s.close("done");
    endpoint.close();
    (found, relayed)
}

// ---- D366: one question for each program on a device ----

const LISTS: &str = "org.example.lists 03";
const MEALS: &str = "org.example.meals 04";

/// An application of one kind, `title`.
fn application(title: &str) -> (Vec<u8>, [u8; 32]) {
    let field = Record::new().with(1, 1u64).with(2, "what").with(3, 1u64);
    let kind = Record::new()
        .with(1, 1u64)
        .with(2, "thing")
        .with(3, Value::list([Value::from(0u64)]))
        .with(5, Value::list([Value::Record(field)]));
    let doc = Record::new()
        .with(0, 14u64)
        .with(1, title)
        .with(2, format!("{title} of yours."))
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(5, Value::list([Value::Record(kind)]))
        .with(6, "A thing is one thing.\n")
        .encode();
    let root = cardinal_space::application::name_of(&doc);
    (doc, root)
}

/// The request `approve`, to change.
fn wants(root: [u8; 32]) -> Record {
    Record::new().with(0, 3u64).with(2, true).with(3, root)
}

fn new_named(root: [u8; 32], name: &str) -> Record {
    Record::new().with(0, 4u64).with(1, root).with(2, name)
}

/// Whether `approve`'s reply says the program may have it.
fn allowed(r: &Record) -> bool {
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r.opt_bool(3).unwrap() == Some(true)
}

fn asked_now(d: &Dev) -> Vec<Json> {
    let v = ask(d, &json!({"cmd": "app-questions"}));
    v["questions"].as_array().cloned().unwrap_or_default()
}

fn names_of(p: &mut Prog) -> Vec<String> {
    let mut all: Vec<String> = p.spaces().into_iter().map(|(_, n)| n).collect();
    all.sort();
    all
}

/// The approval of `title` for the program, as `approvals` lists it.
fn row(d: &Dev, program: &str, title: &str, this_device: bool) -> Json {
    let v = ask(d, &json!({"cmd": "approvals"}));
    let all = v["approvals"].as_array().unwrap();
    all.iter()
        .find(|a| {
            a["program"] == program
                && a["title"] == title
                && a["this_device"] == this_device
                && !a["all"].is_null()
        })
        .cloned()
        .unwrap_or(Json::Null)
}

/// The names of the spaces an application's row marks as the program's.
fn marked(row: &Json) -> Vec<String> {
    let all = row["spaces"].as_array().unwrap();
    let given = all.iter().filter(|s| s["given"] == true);
    given
        .map(|s| s["name"].as_str().unwrap().to_owned())
        .collect()
}

fn id_in(row: &Json, name: &str) -> Json {
    let all = row["spaces"].as_array().unwrap();
    all.iter().find(|s| s["name"] == name).unwrap()["space"].clone()
}

/// D366, points 1, 2 and 5: a program is asked for once, with every
/// application it gave; what it starts after a yes is asked nothing; an
/// application it gives later is asked for alone; and another program is
/// another question. The answer outlives a restart, and a question does
/// not: asked again, it has another number, so that an answer to the old
/// one answers nothing.
#[test]
fn a_program_is_asked_for_once_and_starts_what_it_likes() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let (chores, chores_root) = application("Chores");
    let (recipes, recipes_root) = application("Recipes");
    let (trips, trips_root) = application("Trips");
    let mut p = Prog::new(&ana, LISTS, &[&chores, &recipes]);

    // a restart between the question and the answer: the question is gone
    p.send(new_named(chores_root, "Home"));
    let old = question(&ana);
    drop(p);
    ana.stop();
    ana.start_with(&["--no-mount"]);
    wait("the bridge listens", 30, || bridge_of(&ana).exists());
    assert!(asked_now(&ana).is_empty());
    let mut p = Prog::new(&ana, LISTS, &[&chores, &recipes]);
    p.send(new_named(chores_root, "Home"));
    let q = question(&ana);
    assert_ne!(q["id"], old["id"], "{q}");
    let stale = json!({"cmd": "app-answer", "id": old["id"], "yes": true});
    assert_eq!(reply(&ana, &stale)["ok"], false);
    assert_eq!(q["asks"], "applications", "{q}");
    assert_eq!(q["change"], true, "{q}");
    let what = "Test wants to keep your things in Cardinal: Chores and Recipes.";
    assert_eq!(q["what"], what, "{q}");
    let titles: Vec<&str> = q["applications"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["title"].as_str().unwrap())
        .collect();
    assert_eq!(titles, ["Chores", "Recipes"]);
    // a second connection of it asks nothing beside this
    let mut beside = Prog::new(&ana, LISTS, &[&chores, &recipes]);
    beside.send(wants(recipes_root));
    assert!(beside.recv_within(2).is_none());
    assert_eq!(asked_now(&ana).len(), 1);
    say(&ana, true, json!({}));
    assert_eq!(p.recv().uint(0).unwrap(), 0);
    assert!(allowed(&beside.recv()), "one answer is to both");
    assert!(asked_now(&ana).is_empty());

    // another list, and the first recipes: nothing is asked
    for (root, name) in [(chores_root, "Garden"), (recipes_root, "Ours")] {
        let r = p.ask(new_named(root, name));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    }
    assert_eq!(names_of(&mut p), ["Garden", "Home", "Ours"]);
    // sharing asks, as ever
    let home = p.space("Home");
    p.send(Record::new().with(0, 11u64).with(1, home));
    assert_eq!(question(&ana)["asks"], "share");
    say(&ana, false, json!({}));
    p.recv();

    // the yes outlives a restart
    drop((p, beside));
    ana.stop();
    ana.start_with(&["--no-mount"]);
    wait("the bridge listens", 30, || bridge_of(&ana).exists());
    // a new application is asked for alone, once
    let mut p = Prog::new(&ana, LISTS, &[&chores, &recipes, &trips]);
    assert!(allowed(&p.ask(wants(chores_root))));
    p.send(wants(trips_root));
    let q = question(&ana);
    assert_eq!(
        q["what"],
        "Test wants to keep your things in Cardinal: Trips."
    );
    assert_eq!(q["applications"].as_array().unwrap().len(), 1, "{q}");
    say(&ana, true, json!({}));
    assert!(allowed(&p.recv()));

    // another program is another question, and has nothing until then
    let mut other = Prog::new(&ana, MEALS, &[&recipes]);
    assert!(other.spaces().is_empty());
    other.send(wants(recipes_root));
    let q = question(&ana);
    assert_eq!(q["program"], MEALS, "{q}");
    let what = q["what"].as_str().unwrap();
    assert!(what.ends_with("Recipes. You have 1 already."), "{what}");
    say(&ana, false, json!({}));
    assert!(!allowed(&other.recv()));
    assert!(other.spaces().is_empty());
    assert_eq!(names_of(&mut p), ["Garden", "Home", "Ours"]);
}

/// D366, points 1, 2 and 4: a program let have only what the person chose
/// has that and what it starts, and learns nothing of the rest; Settings
/// change it to all and back, take one away, and turn it off and on.
#[test]
fn only_what_was_chosen_is_given_and_settings_change_it() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let (recipes, recipes_root) = application("Recipes");
    let mut p = Prog::new(&ana, LISTS, &[&recipes]);
    for name in ["Bread", "Cakes", "Secret"] {
        start(&ana, &mut p, recipes_root, name);
    }
    let mut m = Prog::new(&ana, MEALS, &[&recipes]);
    m.send(wants(recipes_root));
    let q = question(&ana);
    let what = q["what"].as_str().unwrap();
    assert!(what.ends_with("You have 3 already."), "{what}");
    let bread = id_in(&q["applications"][0], "Bread");
    say(&ana, true, json!({"spaces": [bread]}));
    let r = m.recv();
    assert!(allowed(&r));
    assert!(r.get(2).is_some(), "the one it has: {r}");
    assert_eq!(names_of(&mut m), ["Bread"]);
    // asked again, nobody is, and it is told of no others
    assert!(allowed(&m.ask(wants(recipes_root))));
    // and it starts one unasked, which the other program, with all of
    // them, has too
    let r = m.ask(new_named(recipes_root, "Meals"));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(names_of(&mut m), ["Bread", "Meals"]);
    assert_eq!(names_of(&mut p).len(), 4);

    // Settings: to all, now and later
    let r = row(&ana, MEALS, "Recipes", true);
    assert_eq!(r["all"], false, "{r}");
    assert_eq!(r["covers"], "only what you chose in Recipes", "{r}");
    assert_eq!(marked(&r), ["Bread", "Meals"]);
    let id = r["id"].clone();
    ask(&ana, &json!({"cmd": "approval-set", "id": id, "all": true}));
    start(&ana, &mut p, recipes_root, "Later");
    assert_eq!(names_of(&mut m).len(), 5);
    let r = row(&ana, MEALS, "Recipes", true);
    assert_eq!((&r["all"], &r["id"]), (&json!(true), &id), "{r}");
    assert_eq!(r["covers"], "everything of yours in Recipes, now and later");
    // while it has all of them, taking one back is refused, not feigned
    let listed = ask(&ana, &json!({"cmd": "approvals"}));
    let mut one = listed["approvals"].as_array().unwrap().iter();
    let one = one.find(|a| a["under"] == id).unwrap().clone();
    let no = reply(&ana, &json!({"cmd": "approval-revoke", "id": one["id"]}));
    assert_eq!(no["ok"], false, "{no}");
    // and back, to two of them: what it started itself is not one
    let two = json!([id_in(&r, "Bread"), id_in(&r, "Later")]);
    ask(
        &ana,
        &json!({"cmd": "approval-set", "id": id, "spaces": two}),
    );
    assert_eq!(names_of(&mut m), ["Bread", "Later"]);
    // not one the person has
    let bad = json!({"cmd": "approval-set", "id": id, "spaces": ["00".repeat(32)]});
    assert_eq!(reply(&ana, &bad)["ok"], false);
    let both = json!({"cmd": "approval-set", "id": id, "all": true, "spaces": []});
    assert_eq!(reply(&ana, &both)["ok"], false);

    // off: nothing, and nobody is asked; on again, as it was
    ask(&ana, &json!({"cmd": "approval-revoke", "id": id}));
    assert!(m.spaces().is_empty());
    assert!(!allowed(&m.ask(wants(recipes_root))));
    assert_eq!(m.ask(new_named(recipes_root, "No")).uint(0).unwrap(), 5);
    assert!(asked_now(&ana).is_empty());
    let r = row(&ana, MEALS, "Recipes", true);
    assert_eq!(r["revoked"], true, "{r}");
    assert_eq!(marked(&r), ["Bread", "Later"], "what it would have again");
    assert!(ana.cli(&["apps", "approvals"]).contains("(off)"));
    ask(&ana, &json!({"cmd": "approval-set", "id": id}));
    assert_eq!(names_of(&mut m), ["Bread", "Later"]);
    assert_eq!(names_of(&mut p).len(), 5, "the other program is as it was");

    // a watch is told of a space given again, though nothing in it changed
    let mut w = Prog::new(&ana, MEALS, &[&recipes]);
    assert_eq!(w.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    while w.recv_within(2).is_some() {}
    ask(
        &ana,
        &json!({"cmd": "approval-set", "id": id, "spaces": []}),
    );
    assert!(w.recv_within(2).is_none());
    ask(&ana, &json!({"cmd": "approval-set", "id": id, "all": true}));
    let mut told = 0;
    while w.recv_within(2).is_some() {
        told += 1;
    }
    assert_eq!(told, 5);
}

/// D366: after a second no the program is asked for no more, a restart
/// included, until the person allows it in Settings, which list it.
#[test]
fn a_program_refused_twice_is_asked_for_no_more() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let (recipes, recipes_root) = application("Recipes");
    let mut p = Prog::new(&ana, LISTS, &[&recipes]);
    p.send(wants(recipes_root));
    say(&ana, false, json!({}));
    assert!(!allowed(&p.recv()));
    let v = ask(&ana, &json!({"cmd": "approvals"}));
    assert_eq!(v["refused"], json!([]), "{v}");
    p.send(new_named(recipes_root, "Ours"));
    say(&ana, false, json!({}));
    assert_eq!(p.recv().uint(0).unwrap(), 5);
    for _ in 0..2 {
        assert!(!allowed(&p.ask(wants(recipes_root))));
        assert!(asked_now(&ana).is_empty());
        drop(p);
        ana.stop();
        ana.start_with(&["--no-mount"]);
        wait("the bridge listens", 30, || bridge_of(&ana).exists());
        p = Prog::new(&ana, LISTS, &[&recipes]);
    }
    let v = ask(&ana, &json!({"cmd": "approvals"}));
    assert_eq!(v["approvals"], json!([]), "{v}");
    let r = &v["refused"][0];
    assert_eq!(r["title"], "Recipes", "{v}");
    assert_eq!(r["program"], LISTS, "{v}");
    ask(
        &ana,
        &json!({"cmd": "approval-set", "id": r["id"], "all": true}),
    );
    assert!(allowed(&p.ask(wants(recipes_root))));
    let r = p.ask(new_named(recipes_root, "Ours"));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let v = ask(&ana, &json!({"cmd": "approvals"}));
    assert_eq!(v["refused"], json!([]), "{v}");
}

/// D366, point 6, and D320: a space the person accepts is a program's that
/// may have only what they chose; taken away from that program in
/// Settings, it stays another's; and one of an application turned off for
/// a program is not its.
#[test]
fn a_space_accepted_is_given_until_it_is_taken_from_one_program() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let (recipes, recipes_root) = application("Recipes");
    let mut pa = Prog::new(&ana, LISTS, &[&recipes]);
    let bread = start(&ana, &mut pa, recipes_root, "Bread");
    share_with_ben(&ana, &mut pa, &bread, "writer");
    let mut programs = Vec::new();
    for name in [LISTS, MEALS] {
        let mut p = Prog::new(&ben, name, &[&recipes]);
        p.send(wants(recipes_root));
        say(&ben, true, json!({"spaces": []}));
        assert!(allowed(&p.recv()));
        programs.push(p);
    }
    let taken = take_offers(&ben, 1);
    for p in &mut programs {
        assert_eq!(names_of(p), ["Bread"]);
    }
    // away from the one, and not from the other
    let id = row(&ben, MEALS, "Recipes", true)["id"].clone();
    ask(
        &ben,
        &json!({"cmd": "approval-set", "id": id, "spaces": []}),
    );
    assert!(programs[1].spaces().is_empty());
    assert_eq!(names_of(&mut programs[0]), ["Bread"]);
    // and back
    let these = json!([taken[0].1]);
    ask(
        &ben,
        &json!({"cmd": "approval-set", "id": id, "spaces": these}),
    );
    assert_eq!(names_of(&mut programs[1]), ["Bread"]);
    ask(&ben, &json!({"cmd": "approval-revoke", "id": id}));
    assert!(programs[1].spaces().is_empty());
}

/// D366: a program let only see what was chosen, which asks to change it,
/// is asked for once more, and a yes widens nothing else.
#[test]
fn a_program_that_sees_and_asks_to_change_has_no_more_than_it_saw() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let (recipes, recipes_root) = application("Recipes");
    let mut p = Prog::new(&ana, LISTS, &[&recipes]);
    start(&ana, &mut p, recipes_root, "Bread");
    start(&ana, &mut p, recipes_root, "Cakes");
    let mut m = Prog::new(&ana, MEALS, &[&recipes]);
    m.send(Record::new().with(0, 3u64).with(3, recipes_root));
    let q = question(&ana);
    let bread = id_in(&q["applications"][0], "Bread");
    say(&ana, true, json!({"spaces": [bread]}));
    assert!(allowed(&m.recv()));
    let change = |m: &mut Prog| {
        let r = m.ask(Record::new().with(0, 5u64));
        let all = r.list(2).unwrap().to_vec();
        assert_eq!(all.len(), 1, "{r}");
        all[0].as_record().unwrap().opt_bool(5).unwrap() == Some(true)
    };
    assert!(!change(&mut m));
    m.send(wants(recipes_root));
    let q = say(&ana, true, json!({}));
    let what = "Test wants to change your things in Cardinal, not only see them: Recipes.";
    assert_eq!(q["what"], what, "{q}");
    assert!(allowed(&m.recv()));
    assert!(change(&mut m), "Bread alone, and to change");
    assert!(allowed(&m.ask(wants(recipes_root))));
}

/// D366: a person's two devices are asked apart and may be answered
/// differently; either changes what the other's program may have, and the
/// other's device keeps to it.
#[test]
fn two_devices_are_answered_apart_and_either_turns_a_program_off() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    wait("the bridges listen", 30, || {
        [&desk, &laptop].iter().all(|d| bridge_of(d).exists())
    });
    let (recipes, recipes_root) = application("Recipes");
    let mut on_desk = Prog::new(&desk, LISTS, &[&recipes]);
    start(&desk, &mut on_desk, recipes_root, "Bread");
    start(&desk, &mut on_desk, recipes_root, "Cakes");
    // all of them at the desk; on the laptop, one
    let mut on_laptop = Prog::new(&laptop, LISTS, &[&recipes]);
    wait("the laptop holds both", 60, || {
        let v = ask(&laptop, &json!({"cmd": "approvals"}));
        let row = v["approvals"].as_array().unwrap();
        row.iter().any(|a| marked_or_none(a) == ["Bread", "Cakes"])
    });
    on_laptop.send(wants(recipes_root));
    let q = question(&laptop);
    let cakes = id_in(&q["applications"][0], "Cakes");
    say(&laptop, true, json!({"spaces": [cakes]}));
    assert!(allowed(&on_laptop.recv()));
    assert_eq!(names_of(&mut on_laptop), ["Cakes"]);
    assert_eq!(names_of(&mut on_desk), ["Bread", "Cakes"]);

    // the desk lists the laptop's, by its title, and changes it
    let mut far = Json::Null;
    wait("the desk hears of the laptop's", 60, || {
        far = row(&desk, LISTS, "Recipes", false);
        !far.is_null() && marked(&far) == ["Cakes"]
    });
    assert_eq!(far["all"], false, "{far}");
    let id = far["id"].clone();
    ask(
        &desk,
        &json!({"cmd": "approval-set", "id": id, "all": true}),
    );
    wait("the laptop's has both", 60, || {
        names_of(&mut on_laptop) == ["Bread", "Cakes"]
    });
    ask(&desk, &json!({"cmd": "approval-revoke", "id": id}));
    wait("the laptop's has none", 60, || {
        on_laptop.spaces().is_empty()
    });
    assert!(!allowed(&on_laptop.ask(wants(recipes_root))));
    assert!(asked_now(&laptop).is_empty());
    assert_eq!(names_of(&mut on_desk), ["Bread", "Cakes"]);
}

fn marked_or_none(row: &Json) -> Vec<String> {
    match row["spaces"].is_array() {
        true => marked(row),
        false => Vec::new(),
    }
}

// ---- D367: a program asks to delete or leave one of its spaces ----

/// A connection of `d`'s program that only watches, and is told also what
/// is no longer its to see.
fn watching_gone(d: &Dev, name: &str, doc: &[u8]) -> Prog {
    let mut w = Prog::new(d, name, &[doc]);
    let r = w.ask(Record::new().with(0, 2u64).with(1, true));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    w
}

/// `leave`, of a space by its handle.
fn leave(space: &[u8]) -> Record {
    Record::new().with(0, 17u64).with(1, space.to_vec())
}

/// What `spaces` says `space` came in place of, for `p`.
fn was(p: &mut Prog, space: &[u8]) -> Vec<Vec<u8>> {
    let r = p.ask(Record::new().with(0, 5u64));
    let all = r.list(2).unwrap();
    let one = all
        .iter()
        .filter_map(Value::as_record)
        .find(|s| s.bytes(1).unwrap() == space)
        .unwrap_or_else(|| panic!("the space among {r}"));
    match one.get(8) {
        None => Vec::new(),
        Some(v) => v
            .as_list()
            .unwrap()
            .iter()
            .map(|h| h.as_bytes().unwrap().to_vec())
            .collect(),
    }
}

/// Reads `p`'s watch until it says that `space` is gone: the event. Where
/// another came in its place, nothing was said of that one before, and the
/// next event is a change of it.
fn told_gone_then_changed(p: &mut Prog, space: &[u8]) -> Vec<u8> {
    let mut before = Vec::new();
    let mut now = Vec::new();
    wait("the program is told it is gone", 90, || {
        while let Some(ev) = p.recv_within(2) {
            if ev.uint(0).unwrap() == 4 && ev.bytes(1).unwrap() == space {
                now = ev.bytes(2).unwrap().to_vec();
                return true;
            }
            before.push(ev.bytes(1).unwrap().to_vec());
        }
        false
    });
    assert!(!before.contains(&now), "{before:?}");
    let next = p.recv();
    assert_eq!(next.uint(0).unwrap(), 1, "{next}");
    assert_eq!(next.bytes(1).unwrap(), &now[..], "{next}");
    now
}

/// Reads `p`'s watch until it says that `space` is gone: the event.
fn told_gone(p: &mut Prog, space: &[u8]) -> Record {
    let mut got = None;
    wait("the program is told it is gone", 90, || {
        while let Some(ev) = p.recv_within(2) {
            if ev.uint(0).unwrap() == 4 && ev.bytes(1).unwrap() == space {
                got = Some(ev);
                return true;
            }
        }
        false
    });
    got.unwrap()
}

/// What `app-members` says that leaving the space called `name` does.
fn leaving_of(d: &Dev, name: &str) -> Json {
    let id = ask(d, &json!({"cmd": "space-usage"}))["spaces"].clone();
    let id = id.as_array().unwrap().iter().find(|s| s["name"] == name);
    let id = id.unwrap_or_else(|| panic!("{name}"))["space"].clone();
    let r = ask(d, &json!({"cmd": "app-members", "space": id}));
    assert!(!r["members"].as_array().unwrap().is_empty(), "{r}");
    r["leaving"].clone()
}

/// Whether a reply to `leave` says it was done.
fn left(r: &Record) -> bool {
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r.opt_bool(2).unwrap() == Some(true)
}

/// Nobody else is in it: the question is of deleting, says what the devices
/// keep, and is answered with a plain yes. A no changes nothing and it may
/// be asked again, as sharing may. A question whose space the person left in
/// the window meanwhile goes, and is answered done.
#[test]
fn a_program_asks_to_delete_what_nobody_else_is_in() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let party = start(&ana, &mut pa, groot, "Party");
    let picnic = start(&ana, &mut pa, groot, "Picnic");
    let mut now = watching_gone(&ana, GUESTS, &doc);
    let mut before = watching(&ana, &doc);

    // a handle that is no space of its, and one that is no handle: nobody
    // is asked
    assert_eq!(pa.ask(leave(&[9; 16])).uint(0).unwrap(), 5);
    assert_eq!(pa.ask(leave(&[9; 3])).uint(0).unwrap(), 2);
    assert!(asked_now(&ana).is_empty());

    let alone = json!({"alone": true, "ended": false, "days": 30});
    assert_eq!(leaving_of(&ana, "Party"), alone);
    for _ in 0..3 {
        pa.send(leave(&party));
        let q = say(&ana, false, json!({}));
        assert_eq!(q["leaving"], alone, "{q}");
        assert_eq!(q["asks"], "leave", "{q}");
        assert_eq!(q["space_name"], "Party", "{q}");
        assert_eq!(q["name"], "Test", "{q}");
        assert!(q["choose_admins"].is_null(), "{q}");
        assert!(q["relayed_for"].is_null(), "{q}");
        assert_eq!(
            q["what"], "Delete Party? You can bring it back for 30 days.",
            "{q}"
        );
        assert!(!left(&pa.recv()));
        assert_eq!(names_of(&mut pa), ["Party", "Picnic"]);
    }

    pa.send(leave(&party));
    say(&ana, true, json!({}));
    assert!(left(&pa.recv()));
    assert_eq!(names_of(&mut pa), ["Picnic"]);
    let ev = told_gone(&mut now, &party);
    assert!(ev.get(2).is_none(), "nothing is in its place: {ev}");
    assert_eq!(pa.ask(leave(&party)).uint(0).unwrap(), 5);
    let r = pa.ask(Record::new().with(0, 7u64).with(1, party.clone()));
    assert_eq!(r.uint(0).unwrap(), 5, "{r}");
    // it is listed as deleted, and nowhere else
    let deleted = deleted_on(&ana);
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert_eq!(deleted[0]["name"], "Party", "{deleted:?}");
    assert_eq!(deleted[0]["back"], "whole", "{deleted:?}");
    assert_eq!(deleted[0]["days"], 30, "{deleted:?}");
    let held = ask(&ana, &json!({"cmd": "space-usage"}));
    let rows = held["spaces"].as_array().unwrap();
    let mut names: Vec<_> = rows
        .iter()
        .filter(|s| s["kind"] == "other")
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["Picnic"], "{held}");

    // the question waits, and the person deletes it in the window
    pa.send(leave(&picnic));
    assert_eq!(question(&ana)["space_name"], "Picnic");
    let all = ask(&ana, &json!({"cmd": "approvals"}))["approvals"].clone();
    let given = all.as_array().unwrap().iter().find_map(|a| {
        let of = a["spaces"].as_array()?;
        Some(of.iter().find(|s| s["name"] == "Picnic")?["space"].clone())
    });
    let id = given.expect("the picnic is listed");
    ask(&ana, &json!({"cmd": "app-leave", "space": id}));
    assert!(left(&pa.recv()));
    assert!(asked_now(&ana).is_empty());
    told_gone(&mut now, &picnic);

    // a program from before, which did not ask for it, is sent no event it
    // does not know
    while let Some(ev) = before.recv_within(2) {
        assert_ne!(ev.uint(0).unwrap(), 4, "{ev}");
    }
}

/// Others are in it: they keep it. A reader leaves by a program let only
/// see, a member's answer is a plain yes, and an owner chooses who looks
/// after it, or is asked again. The others learn of it though they were
/// away.
#[test]
fn a_program_asks_to_leave_what_others_keep() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let party = start(&ana, &mut pa, groot, "Party");
    let picnic = start(&ana, &mut pa, groot, "Picnic");
    share_with_ben(&ana, &mut pa, &party, "reader");
    share_with_ben(&ana, &mut pa, &picnic, "writer");
    take_offers(&ben, 2);
    let mut pb = Prog::new(&ben, GUESTS, &[&doc]);
    pb.send(Record::new().with(0, 3u64).with(3, groot));
    say(&ben, true, json!({}));
    assert_eq!(pb.recv().uint(0).unwrap(), 0);
    let bparty = pb.space("Party");
    let mut wb = watching_gone(&ben, GUESTS, &doc);

    // a reader, by a program that may only see it
    let leaving = json!({"alone": false, "ended": false, "ask": ["Ana"]});
    assert_eq!(leaving_of(&ben, "Party"), leaving);
    let hers = json!({"alone": false, "ended": false, "days": 30});
    assert_eq!(leaving_of(&ana, "Party"), hers);
    pb.send(leave(&bparty));
    let q = say(&ben, true, json!({}));
    assert_eq!(q["leaving"], leaving, "{q}");
    assert_eq!(
        q["what"],
        "Leave Party? The others keep it. To come back, Ana would have to add you again.",
        "{q}"
    );
    assert!(q["choose_admins"].is_null(), "{q}");
    assert!(left(&pb.recv()));
    told_gone(&mut wb, &bparty);
    assert_eq!(names_of(&mut pb), ["Picnic"]);
    let gone_from = |p: &mut Prog, space: &[u8], who: &str| {
        let r = p.ask(Record::new().with(0, 6u64).with(1, space.to_vec()));
        r.list(2)
            .unwrap()
            .iter()
            .filter_map(Value::as_record)
            .any(|m| m.text(2).unwrap() == who && m.opt_bool(5).unwrap() == Some(true))
    };
    wait("ana sees that ben left the party", 60, || {
        gone_from(&mut pa, &party, "Ben")
    });
    // so she is alone in it again, and may delete it
    pa.send(leave(&party));
    let q = say(&ana, false, json!({}));
    assert_eq!(q["leaving"]["alone"], true, "{q}");
    assert!(!left(&pa.recv()));

    // the owner, with Ben away: whom to choose from, and no way round it
    ben.stop();
    pa.send(leave(&picnic));
    let q = question(&ana);
    assert_eq!(q["leaving"]["alone"], false, "{q}");
    let choose = q["choose_admins"].as_array().cloned().unwrap();
    assert_eq!(choose.len(), 1, "{q}");
    assert_eq!(choose[0]["name"], "Ben", "{q}");
    let what = q["what"].as_str().unwrap();
    assert!(what.ends_with("one or more of Ben."), "{q}");
    let listed = ana.cli(&["approve"]);
    assert!(listed.contains("Answer with --admin and who."), "{listed}");
    let no = reply(
        &ana,
        &json!({"cmd": "app-answer", "id": q["id"], "yes": true}),
    );
    assert_eq!(no["ok"], false, "{no}");
    assert_eq!(no["choose_admins"], q["choose_admins"], "{no}");
    assert_eq!(asked_now(&ana).len(), 1, "it still waits");
    let n = q["id"].as_u64().unwrap().to_string();
    ana.cli(&["approve", &n, "--admin", "Ben"]);
    assert!(left(&pa.recv()));
    assert_eq!(names_of(&mut pa), ["Party"]);

    // Ben comes back: his, still, and he looks after it
    ben.start_with(&["--no-mount"]);
    let mut pb = prog_again(&ben, &doc);
    let bpicnic = pb.space("Picnic");
    wait("ben sees that ana left him its admin", 60, || {
        gone_from(&mut pb, &bpicnic, "Ana")
            && pb.members(&bpicnic).iter().any(|m| m.3 && m.2 == "admin")
    });
}

/// Two who are not each other's contacts reach each other through the owner:
/// the one question says so beside whom to choose, and an answer that passes
/// over either is refused, the question still waiting.
#[test]
fn leaving_two_who_met_through_the_person_is_said_in_the_question() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    let carl = bridged_person(root.path(), "carl");
    meet_as(&ana, "Ana", &ben, "Ben");
    meet_as(&ana, "Ana", &carl, "Carl");
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let game = start(&ana, &mut pa, groot, "Game");
    share_with(&ana, &mut pa, &game, &["Ben", "Carl"], "writer");
    let (mut pb, _wb, _) = taken_and_watched(&ben, &doc, groot);
    let (mut pc, _wc, _) = taken_and_watched(&carl, &doc, groot);
    let (bgame, cgame) = (pb.space("Game"), pc.space("Game"));
    let guest = |p: &mut Prog, space: &[u8]| {
        let me = p.members(space).into_iter().find(|m| m.3).unwrap().0;
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, "g")
            .with(4, Record::new().with(1, me));
        let r = p.ask(
            Record::new()
                .with(0, 8u64)
                .with(1, space.to_vec())
                .with(2, Value::list([Value::Record(op)])),
        );
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    };
    guest(&mut pb, &bgame);
    guest(&mut pc, &cgame);
    let count = |p: &mut Prog, space: &[u8]| {
        let r = p.ask(
            Record::new()
                .with(0, 7u64)
                .with(1, space.to_vec())
                .with(3, 1u64),
        );
        r.list(2).unwrap().len()
    };
    wait("each has the other's guest, through ana", 60, || {
        count(&mut pb, &bgame) == 2 && count(&mut pc, &cgame) == 2
    });

    pa.send(leave(&game));
    let q = question(&ana);
    assert_eq!(q["choose_admins"].as_array().unwrap().len(), 2, "{q}");
    let pairs = q["relayed_for"].as_array().cloned().unwrap();
    assert_eq!(pairs.len(), 1, "{q}");
    let mut two = [
        pairs[0]["a"].as_str().unwrap(),
        pairs[0]["b"].as_str().unwrap(),
    ];
    two.sort_unstable();
    assert_eq!(two, ["Ben", "Carl"], "{q}");
    let what = q["what"].as_str().unwrap();
    assert!(what.contains("They may not reach each other"), "{what}");
    let yes = |more: Json| {
        let mut a = json!({"cmd": "app-answer", "id": q["id"], "yes": true});
        for (k, v) in more.as_object().unwrap() {
            a[k] = v.clone();
        }
        reply(&ana, &a)
    };
    let no = yes(json!({"anyway": true}));
    assert_eq!(no["choose_admins"].as_array().unwrap().len(), 2, "{no}");
    let no = yes(json!({"admins": ["Ben"]}));
    assert_eq!(no["relayed_for"].as_array().unwrap().len(), 1, "{no}");
    assert_eq!(asked_now(&ana).len(), 1);
    let ok = yes(json!({"admins": ["Ben"], "anyway": true}));
    assert_eq!(ok["ok"], true, "{ok}");
    assert!(left(&pa.recv()));
}

/// A space that goes on in a successor: its old handle is gone, with the new
/// one beside it; a question asked of the old is still answered, of the one
/// in its place. Whoever was left out keeps theirs to read, until they
/// delete it.
#[test]
fn a_space_asked_to_leave_goes_on_in_its_successor() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let club = start(&ana, &mut pa, groot, "Club");
    share_with_ben(&ana, &mut pa, &club, "writer");
    let (mut pb, _, _) = taken_and_watched(&ben, &doc, groot);
    let mut wa = watching_gone(&ana, GUESTS, &doc);
    let mut wb = watching_gone(&ben, GUESTS, &doc);
    let bclub = pb.space("Club");

    // asked, and before the answer the space moves on, Ben a reader
    let mut other = Prog::new(&ana, GUESTS, &[&doc]);
    other.send(leave(&club));
    let q = question(&ana);
    let hb = pa.member(&club, "Ben");
    pa.send(
        Record::new()
            .with(0, 13u64)
            .with(1, club.clone())
            .with(2, hb.clone())
            .with(3, "reader"),
    );
    let mut role = Json::Null;
    wait("the second question", 30, || {
        let all = asked_now(&ana);
        role = all
            .into_iter()
            .find(|x| x["asks"] == "set-role")
            .unwrap_or_default();
        !role.is_null()
    });
    ask(
        &ana,
        &json!({"cmd": "app-answer", "id": role["id"], "yes": true}),
    );
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let club2 = r.bytes(3).unwrap().to_vec();
    assert_eq!(told_gone_then_changed(&mut wa, &club), club2);
    let bclub2 = told_gone_then_changed(&mut wb, &bclub);
    assert_eq!(bclub2, pb.space("Club"));
    // a program that was not running then is told which it came in place of,
    // by the handles it had; Ben's took it from an offer
    let hers = was(&mut again(&ana, GUESTS, &doc), &club2);
    assert_eq!(hers, std::slice::from_ref(&club));
    assert_eq!(was(&mut again(&ben, GUESTS, &doc), &bclub2), [bclub]);
    let still = asked_now(&ana);
    assert_eq!(still.len(), 1, "{still:?}");
    assert_eq!(still[0]["id"], q["id"]);
    assert_eq!(still[0]["space_name"], "Club", "{still:?}");

    // Ben is taken out: his ends, to read, and is no question
    let hb = pa.member(&club2, "Ben");
    pa.send(Record::new().with(0, 12u64).with(1, club2).with(2, hb));
    let mut out = Json::Null;
    wait("the third question", 30, || {
        let all = asked_now(&ana);
        out = all
            .into_iter()
            .find(|x| x["asks"] == "unshare")
            .unwrap_or_default();
        !out.is_null()
    });
    ask(
        &ana,
        &json!({"cmd": "app-answer", "id": out["id"], "yes": true}),
    );
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let bnow = pb.space("Club");
    wait("ben's has ended", 60, || {
        let r = pb.ask(Record::new().with(0, 5u64));
        let all = r.list(2).unwrap();
        all.iter()
            .filter_map(Value::as_record)
            .any(|s| s.bytes(1).unwrap() == &bnow[..] && s.get(6).is_some())
    });
    let leaving = json!({"alone": true, "ended": true, "days": 30});
    assert_eq!(leaving_of(&ben, "Club"), leaving);
    pb.send(leave(&bnow));
    let his = say(&ben, true, json!({}));
    assert_eq!(his["leaving"], leaving, "{his}");
    assert_eq!(
        his["what"],
        "Delete Club? It ended for you, and this deletes what you kept to read. \
         You can bring it back for 30 days.",
        "{his}"
    );
    assert!(left(&pb.recv()));
    told_gone(&mut wb, &bnow);
    assert!(pb.spaces().is_empty());
    let gone = deleted_on(&ben);
    assert_eq!(gone.len(), 1, "{gone:?}");
    assert_eq!(gone[0]["back"], "read", "{gone:?}");
    // brought back, it is there to read again
    let id = gone[0]["space"].as_str().unwrap();
    ben.cli(&["apps", "bring-back", &id[..12]]);
    assert!(deleted_on(&ben).is_empty());
    assert_eq!(names_of(&mut pb), ["Club"]);
    wait("his program hears that it is back", 30, || {
        wb.recv_within(2)
            .is_some_and(|ev| ev.uint(0).unwrap() == 1 && ev.bytes(1).unwrap() == &bnow[..])
    });
    // deleted in his window this time, his program hears of it as well; and
    // its days end as any other's do
    ben.cli(&["apps", "leave", &id[..12]]);
    told_gone(&mut wb, &bnow);
    assert!(pb.spaces().is_empty());
    assert_eq!(deleted_on(&ben)[0]["back"], "read");
    let folder = ben.home.join("spaces").join(id);
    assert!(folder.exists());
    ben.stop();
    soon(&mut ben, "100");
    ben.start_with(&["--no-mount"]);
    wait("ben's is erased", 60, || {
        let listed = deleted_on(&ben);
        // the club as it was before is never listed by itself
        assert!(listed.iter().all(|l| l["space"] == id), "{listed:?}");
        listed.is_empty()
    });
    assert!(!folder.exists());
    assert!(names_of(&mut again(&ben, GUESTS, &doc)).is_empty());

    // the first question, asked twice moved on: she is alone in it now
    let still = asked_now(&ana);
    assert_eq!(still[0]["leaving"]["alone"], true, "{still:?}");
    ask(
        &ana,
        &json!({"cmd": "app-answer", "id": q["id"], "yes": true}),
    );
    assert!(left(&other.recv()));
    assert!(pa.spaces().is_empty());
}

/// Two devices of one person: what is deleted on one closes on the other,
/// at once where they are in touch, and once they meet where one was away.
#[test]
fn what_is_deleted_on_one_device_closes_on_the_other() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    wait("the bridges listen", 30, || {
        [&desk, &laptop].iter().all(|d| bridge_of(d).exists())
    });
    let (recipes, recipes_root) = application("Recipes");
    let mut pd = Prog::new(&desk, LISTS, &[&recipes]);
    let bread = start(&desk, &mut pd, recipes_root, "Bread");
    let cakes = start(&desk, &mut pd, recipes_root, "Cakes");
    let mut pl = Prog::new(&laptop, LISTS, &[&recipes]);
    pl.send(wants(recipes_root));
    say(&laptop, true, json!({}));
    assert!(allowed(&pl.recv()));
    wait("the laptop holds both", 60, || {
        names_of(&mut pl) == ["Bread", "Cakes"]
    });
    let mut wl = watching_gone(&laptop, LISTS, &recipes);
    let lbread = pl.space("Bread");

    pd.send(leave(&bread));
    say(&desk, true, json!({}));
    assert!(left(&pd.recv()));
    told_gone(&mut wl, &lbread);
    assert_eq!(names_of(&mut pl), ["Cakes"]);

    // the laptop is away, so the desk is asked with nobody in touch
    laptop.stop();
    pd.send(leave(&cakes));
    say(&desk, true, json!({}));
    assert!(left(&pd.recv()));
    laptop.start();
    let mut pl = again(&laptop, LISTS, &recipes);
    wait("the laptop hears of it", 90, || {
        names_of(&mut pl).is_empty()
    });
}

/// A device whose days pass in moments, which looks at once, and for which
/// nothing is too new to erase.
fn soon(d: &mut Dev, day_ms: &str) {
    for (k, v) in [
        ("CARDINAL2_TEST_RETENTION_DAY_MS", day_ms),
        ("CARDINAL2_TEST_DELETED_MS", "200"),
        ("CARDINAL2_TEST_FREE_MIN_AGE_MS", "0"),
        ("CARDINAL2_TEST_PULL_SECS", "2"),
    ] {
        d.env.retain(|(x, _)| x != k);
        d.env.push((k.into(), v.into()));
    }
}

fn write_note(p: &mut Prog, space: &[u8], name: &str) {
    let op = Record::new()
        .with(0, 32u64)
        .with(1, 1u64)
        .with(2, [0u8; 16])
        .with(3, name)
        .with(4, Record::new());
    let w = Record::new().with(0, 8u64).with(1, space.to_vec());
    let r = p.ask(w.with(2, Value::list([Value::Record(op)])));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
}

/// How many nodes `p` sees in `space`; none where it does not see it.
fn notes_in(p: &mut Prog, space: &[u8]) -> usize {
    let ask = Record::new().with(0, 7u64).with(1, space.to_vec());
    let r = p.ask(ask.with(3, 1u64));
    r.list(2).map(|l| l.len()).unwrap_or(0)
}

/// Two devices, each with its own days: the desk erases a list while the
/// laptop still counts, and does not take it back from it; brought back on
/// the laptop, it is there again on both; and the recovery words erase it
/// from both at once, where nothing else does.
#[test]
fn a_deleted_list_is_erased_here_and_comes_back_from_the_late_device() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut desk = bridged_device(root.path(), "desk");
    let said = desk.cli(&["init", "--yes", "--name", "Ana"]);
    let words = words_from(&said);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    desk.stop();
    soon(&mut desk, "150");
    desk.start();
    laptop.stop();
    soon(&mut laptop, "86400000");
    laptop.start();
    let (recipes, recipes_root) = application("Recipes");
    let mut pd = again(&desk, LISTS, &recipes);
    let bread = start(&desk, &mut pd, recipes_root, "Bread");
    write_note(&mut pd, &bread, "flour");
    let mut pl = again(&laptop, LISTS, &recipes);
    pl.send(wants(recipes_root));
    say(&laptop, true, json!({}));
    assert!(allowed(&pl.recv()));
    wait("the laptop holds it", 60, || {
        let there = pl.spaces().into_iter().find(|(_, n)| n == "Bread");
        there.is_some_and(|(s, _)| notes_in(&mut pl, &s) == 1)
    });

    pd.send(leave(&bread));
    say(&desk, true, json!({}));
    assert!(left(&pd.recv()));
    wait("the laptop hears of it", 60, || {
        deleted_on(&laptop).len() == 1
    });
    let there = deleted_on(&laptop);
    assert_eq!(there[0]["days"], 30, "{there:?}");
    assert_eq!(there[0]["back"], "whole", "{there:?}");
    let id = there[0]["space"].as_str().unwrap().to_owned();
    let folder = |d: &Dev| d.home.join("spaces").join(&id);
    wait("the desk erases it", 60, || !folder(&desk).exists());
    wait("and lists it no longer", 10, || {
        deleted_on(&desk).is_empty()
    });
    // though the laptop has it, and they are in touch
    std::thread::sleep(Duration::from_secs(5));
    assert!(!folder(&desk).exists() && folder(&laptop).exists());
    assert!(names_of(&mut pd).is_empty() && names_of(&mut pl).is_empty());

    laptop.cli(&["apps", "bring-back", &id[..12]]);
    assert_eq!(names_of(&mut pl), ["Bread"]);
    wait("the desk has it from the laptop", 90, || {
        folder(&desk).exists() && deleted_on(&desk).is_empty()
    });
    wait("all that was in it", 60, || {
        let there = pd.spaces().into_iter().find(|(_, n)| n == "Bread");
        there.is_some_and(|(s, _)| notes_in(&mut pd, &s) == 1)
    });

    // deleted on the laptop, which has all its days before it
    desk.stop();
    soon(&mut desk, "86400000");
    desk.start();
    desk.wait_mounted();
    laptop.cli(&["apps", "leave", &id[..12]]);
    wait("the desk hears", 60, || deleted_on(&desk).len() == 1);
    let args = ["apps", "erase", &id[..12]];
    let wrong = desk.cli_input(&args, "not these words\n");
    assert!(!wrong.status.success());
    std::thread::sleep(Duration::from_secs(1));
    assert!(folder(&desk).exists() && folder(&laptop).exists());
    let o = desk.cli_input(&args, &format!("{words}\n"));
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!folder(&desk).exists());
    wait("the laptop too", 60, || !folder(&laptop).exists());
}

/// Ben leaves a list Ana shares: his copy goes, hers stays; nothing brings
/// it back but Ana adding him again, which works though his is erased. Ana,
/// who owns hers, adds herself again.
#[test]
fn a_list_left_goes_here_alone_and_being_added_again_works() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    ben.stop();
    soon(&mut ben, "100");
    ben.start_with(&["--no-mount"]);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let party = start(&ana, &mut pa, groot, "Party");
    write_note(&mut pa, &party, "a guest");
    share_with_ben(&ana, &mut pa, &party, "writer");
    wait("the bridge listens again", 30, || bridge_of(&ben).exists());
    let (mut pb, _w, id) = taken_and_watched(&ben, &doc, groot);
    wait("ben reads it", 60, || {
        let b = pb.space("Party");
        notes_in(&mut pb, &b) == 1
    });

    ben.cli(&["apps", "leave", &id[..12]]);
    assert!(pb.spaces().is_empty());
    let no = ben.try_cli(&["apps", "bring-back", &id[..12]]);
    assert!(!no.status.success());
    let folder = ben.home.join("spaces").join(&id);
    wait("ben's is erased", 60, || !folder.exists());
    assert!(deleted_on(&ben).is_empty());
    wait("ana hears that he left", 60, || {
        pa.members(&party).iter().all(|m| m.1 != "Ben")
            || ask(&ana, &json!({"cmd": "app-members", "space": id}))["members"]
                .as_array()
                .is_some_and(|all| all.iter().any(|m| m["left"] == true))
    });
    assert_eq!(notes_in(&mut pa, &party), 1, "hers is as it was");
    std::thread::sleep(Duration::from_secs(4));
    assert!(!folder.exists(), "it is not taken from ana again");

    share_with_ben(&ana, &mut pa, &party, "writer");
    let taken = take_offers(&ben, 1);
    assert_eq!(taken[0].1, id);
    std::thread::sleep(Duration::from_secs(5));
    assert!(folder.exists() && deleted_on(&ben).is_empty());
    let here = ask(&ben, &json!({"cmd": "app-members", "space": id}));
    assert_eq!(here["members"].as_array().unwrap().len(), 2, "{here}");

    // Ana steps out, and thinks better of it
    let ben_as = |v: &Json| {
        let all = v["choose_admins"].as_array().cloned().unwrap_or_default();
        all.first()
            .map(|m| format!("\u{0}{}", m["id"].as_str().unwrap()))
    };
    let out = json!({"cmd": "app-leave", "space": id});
    let said = reply(&ana, &out);
    if let Some(ben_id) = ben_as(&said) {
        ask(
            &ana,
            &json!({"cmd": "app-leave", "space": id, "admins": [ben_id]}),
        );
    }
    let listed = deleted_on(&ana);
    assert_eq!(listed[0]["back"], "rejoin", "{listed:?}");
    ana.cli(&["apps", "bring-back", &id[..12]]);
    assert!(deleted_on(&ana).is_empty());
    let here = ask(&ana, &json!({"cmd": "app-members", "space": id}));
    let me = here["members"].as_array().unwrap().iter();
    assert!(me.clone().all(|m| m["left"] != true), "{here}");
}

/// Ana makes Ben a reader of `space`, which goes on in a successor: its id.
fn made_a_reader(ana: &Dev, p: &mut Prog, space: &[u8]) -> Vec<u8> {
    let ben = p.member(space, "Ben");
    let ask = Record::new().with(0, 13u64).with(1, space.to_vec());
    p.send(ask.with(2, ben).with(3, "reader"));
    say(ana, true, json!({}));
    let r = p.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    r.bytes(3).unwrap().to_vec()
}

/// The spaces `d` holds, by their folders.
fn folders(d: &Dev) -> std::collections::BTreeSet<String> {
    let all = std::fs::read_dir(d.home.join("spaces")).unwrap().flatten();
    let names = all.map(|e| e.file_name().to_string_lossy().into_owned());
    names.filter(|n| n.len() == 64).collect()
}

/// The one space `d` holds that it did not when it held `before`.
fn new_folder(d: &Dev, before: &std::collections::BTreeSet<String>) -> String {
    let now = folders(d);
    let new: Vec<&String> = now.difference(before).collect();
    assert_eq!(new.len(), 1, "{new:?}");
    new[0].clone()
}

/// Ben's program on `d`, given every space of guests he has and takes.
fn guests_on(d: &Dev, doc: &[u8], root: [u8; 32]) -> Prog {
    let mut p = Prog::new(d, GUESTS, &[doc]);
    p.send(wants(root));
    say(d, true, json!({}));
    assert!(allowed(&p.recv()));
    p
}

/// How many spaces `d`'s person is offered.
fn offered(d: &Dev) -> usize {
    let v = ask(d, &json!({"cmd": "app-offers"}));
    v["offers"].as_array().map_or(0, |a| a.len())
}

/// Ben's club had gone on in a successor when he left it. Added to that
/// again he is asked, as anyone is, and not let in because he had been in
/// the one before; and once he has said yes it is his, whatever days pass.
#[test]
fn a_space_left_after_it_went_on_is_offered_when_added_again() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let club = start(&ana, &mut pa, groot, "Club");
    share_with_ben(&ana, &mut pa, &club, "writer");
    let (mut pb, ..) = taken_and_watched(&ben, &doc, groot);
    let mut w = watching_gone(&ben, GUESTS, &doc);
    let bclub = pb.space("Club");
    let before = folders(&ben);
    let club2 = made_a_reader(&ana, &mut pa, &club);
    told_gone(&mut w, &bclub);
    let id = new_folder(&ben, &before);
    ben.cli(&["apps", "leave", &id[..12]]);
    assert!(pb.spaces().is_empty());
    wait("ana hears that he left", 60, || {
        ask(&ana, &json!({"cmd": "app-members", "space": id}))["members"]
            .as_array()
            .is_some_and(|all| all.iter().any(|m| m["left"] == true))
    });

    share_with_ben(&ana, &mut pa, &club2, "writer");
    wait("ben is offered it, or let in", 60, || {
        offered(&ben) == 1 || !pb.spaces().is_empty()
    });
    // whatever follows of itself has had its time
    std::thread::sleep(Duration::from_secs(5));
    assert!(pb.spaces().is_empty(), "he was not asked");
    assert_eq!(offered(&ben), 1);

    assert_eq!(take_offers(&ben, 1)[0].1, id);
    assert_eq!(names_of(&mut pb), ["Club"]);
    assert!(deleted_on(&ben).is_empty());
    ben.stop();
    soon(&mut ben, "100");
    ben.start_with(&["--no-mount"]);
    std::thread::sleep(Duration::from_secs(8));
    assert!(ben.home.join("spaces").join(&id).exists());
    assert_eq!(names_of(&mut again(&ben, GUESTS, &doc)), ["Club"]);
    assert!(deleted_on(&ben).is_empty());
}

/// Ana takes Ben out of a list and adds him again, by mistake or not: he is
/// asked, says yes, and has the list as it is now, what was on it before
/// and what comes after.
#[test]
fn a_space_someone_was_taken_out_of_is_offered_when_added_again() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let list = start(&ana, &mut pa, groot, "Shopping");
    write_note(&mut pa, &list, "bread");
    share_with_ben(&ana, &mut pa, &list, "writer");
    let (mut pb, ..) = taken_and_watched(&ben, &doc, groot);
    let had = pb.space("Shopping");
    let hb = pa.member(&list, "Ben");
    pa.send(Record::new().with(0, 12u64).with(1, list).with(2, hb));
    say(&ana, true, json!({}));
    let list2 = pa.recv().bytes(3).unwrap().to_vec();
    wait("ben's has ended", 60, || {
        let r = pb.ask(Record::new().with(0, 5u64));
        let all = r.list(2).unwrap();
        all.iter()
            .filter_map(Value::as_record)
            .any(|s| s.bytes(1).unwrap() == &had[..] && s.get(6).is_some())
    });

    share_with_ben(&ana, &mut pa, &list2, "writer");
    wait("ben is asked", 60, || offered(&ben) == 1);
    take_offers(&ben, 1);
    // his program goes on in it, as it does in any that takes the place of
    // one it was let in to
    let now = |p: &mut Prog| -> Vec<u8> {
        let all = p.spaces();
        let live = all
            .iter()
            .find(|(h, _)| p.members(h).len() == 2 && *h != had);
        live.map(|(h, _)| h.clone()).unwrap_or_default()
    };
    let mut his = Vec::new();
    wait("ben's program has it", 30, || {
        his = now(&mut pb);
        !his.is_empty()
    });
    wait("with what was on it", 30, || notes_in(&mut pb, &his) == 1);
    write_note(&mut pa, &list2, "milk");
    wait("and what comes", 30, || notes_in(&mut pb, &his) == 2);
    write_note(&mut pb, &his, "eggs");
    wait("ana has his", 30, || notes_in(&mut pa, &list2) == 3);
    ben.stop();
    ben.start_with(&["--no-mount"]);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(offered(&ben), 0);
}

/// The same for a device of Ben's that was off from before the club went on
/// until he had been added to it again, and hears of all that from Ana
/// before his other device is back to tell it that he left.
#[test]
fn a_device_off_during_the_leaving_is_offered_it_too() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut desk = bridged_device(root.path(), "ben");
    desk.cli(&["init", "--yes", "--name", "Ben"]);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    meet(&ana, &desk);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let club = start(&ana, &mut pa, groot, "Club");
    share_with_ben(&ana, &mut pa, &club, "writer");
    take_offers(&desk, 1);
    let mut pd = guests_on(&desk, &doc, groot);
    wait("the laptop has it", 60, || {
        folders(&laptop) == folders(&desk)
    });
    drop(guests_on(&laptop, &doc, groot));
    let before = folders(&desk);
    laptop.stop();

    let mut w = watching_gone(&desk, GUESTS, &doc);
    let dclub = pd.space("Club");
    let club2 = made_a_reader(&ana, &mut pa, &club);
    told_gone(&mut w, &dclub);
    let id = new_folder(&desk, &before);
    desk.cli(&["apps", "leave", &id[..12]]);
    wait("ana hears that he left", 60, || {
        ask(&ana, &json!({"cmd": "app-members", "space": id}))["members"]
            .as_array()
            .is_some_and(|all| all.iter().any(|m| m["left"] == true))
    });
    share_with_ben(&ana, &mut pa, &club2, "writer");
    wait("the desk is offered it", 60, || offered(&desk) == 1);
    desk.stop();

    // it knows where Ana is, as it would from a host, with the desk off
    std::fs::copy(desk.home.join("peers.json"), laptop.home.join("peers.json")).unwrap();
    laptop.start();
    wait("the laptop holds it", 90, || {
        laptop.home.join("spaces").join(&id).exists()
    });
    // whatever follows of itself has had its time
    std::thread::sleep(Duration::from_secs(8));
    let mut pl = again(&laptop, GUESTS, &doc);
    let sees = pl.spaces();
    assert_eq!((sees.len(), offered(&laptop)), (0, 1), "{sees:?}");
    desk.start();
    std::thread::sleep(Duration::from_secs(12));
    let mut pd = again(&desk, GUESTS, &doc);
    for (d, p) in [(&desk, &mut pd), (&laptop, &mut pl)] {
        let sees = p.spaces();
        assert_eq!((sees.len(), offered(d)), (0, 1), "{}: {sees:?}", d.name);
    }
    // his yes on the late one is his yes on both, and stays
    assert_eq!(take_offers(&laptop, 1)[0].1, id);
    assert_eq!(names_of(&mut pl), ["Club"]);
    wait("the desk has it", 120, || names_of(&mut pd) == ["Club"]);
    for d in [&desk, &laptop] {
        assert!(deleted_on(d).is_empty(), "{}", d.name);
    }
    for d in [&mut desk, &mut laptop] {
        d.stop();
        soon(d, "100");
        d.start();
    }
    std::thread::sleep(Duration::from_secs(8));
    for d in [&desk, &laptop] {
        assert!(d.home.join("spaces").join(&id).exists(), "{}", d.name);
        assert_eq!(names_of(&mut again(d, GUESTS, &doc)), ["Club"]);
        assert!(deleted_on(d).is_empty(), "{}", d.name);
    }
}

/// Ben stores for Ana: once her deleted list is erased he is told to let go
/// of it, and does when the days they agreed are up; her other list he
/// keeps, and both are his until then.
#[test]
fn whoever_stores_for_the_person_lets_go_of_an_erased_list() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    for d in [&mut ana, &mut ben] {
        d.stop();
        soon(d, "100");
        for (k, v) in [
            ("CARDINAL2_TEST_FILL_GAP_MS", "200"),
            ("CARDINAL2_TEST_FILL_WHOLE_MS", "1500"),
        ] {
            d.env.push((k.into(), v.into()));
        }
        d.start_with(&["--no-mount"]);
    }
    let plugged = json!({"cmd": "conditions", "plugged_in": true, "metered": false});
    ask(&ben, &plugged);
    ben.cli(&["storing", "offer", "Ana", "--room", "100MB"]);
    wait("ana hears of the offer", 30, || {
        ana.try_cli(&["storing", "accept", "Ben"]).status.success()
    });

    let field = Record::new().with(1, 1u64).with(2, "what").with(3, 8u64);
    let kind = Record::new()
        .with(1, 1u64)
        .with(2, "photo")
        .with(3, Value::list([Value::from(0u64)]))
        .with(5, Value::list([Value::Record(field)]));
    let doc = Record::new()
        .with(0, 14u64)
        .with(1, "Photos")
        .with(2, "Photos of yours.")
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(5, Value::list([Value::Record(kind)]))
        .with(6, "A photo is one photo.\n")
        .encode();
    let of = cardinal_space::application::name_of(&doc);
    wait("the bridge listens again", 30, || bridge_of(&ana).exists());
    let mut p = again(&ana, LISTS, &doc);
    let mut with_photo = |name: &str, len: usize| {
        let space = start(&ana, &mut p, of, name);
        let photo = root.path().join(name);
        std::fs::write(&photo, name.repeat(len / name.len())).unwrap();
        let put = Record::new().with(0, 9u64).with(1, space.clone());
        let photo = std::fs::File::open(photo).unwrap();
        let r = p.ask_with(&put, &[&photo]);
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        let handle = r.bytes(2).unwrap().to_vec();
        let op = Record::new()
            .with(0, 32u64)
            .with(1, 1u64)
            .with(2, [0u8; 16])
            .with(3, name)
            .with(4, Record::new().with(1, handle));
        let w = Record::new().with(0, 8u64).with(1, space.clone());
        let r = p.ask(w.with(2, Value::list([Value::Record(op)])));
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        space
    };
    let gone = with_photo("Holiday", 400_000);
    with_photo("Garden", 300_000);
    let id_of = |name: &str| {
        let v = ask(&ana, &json!({"cmd": "space-usage"}));
        let rows = v["spaces"].as_array().unwrap().clone();
        let row = rows.iter().find(|s| s["name"] == name).cloned();
        row.unwrap()["space"].as_str().unwrap().to_owned()
    };
    let (holiday, garden) = (id_of("Holiday"), id_of("Garden"));
    // each set of what ben stores for her is a folder by its label
    let kept = ben.home.join("stored");
    let there = |id: &str| {
        let people = std::fs::read_dir(&kept).into_iter().flatten().flatten();
        let sets = people.map(|p| p.path().join(id));
        sets.map(|s| dir_size(&s.join("objects"))).sum::<u64>()
    };
    wait("ben has both", 60, || {
        there(&holiday) > 0 && there(&garden) > 0 && dir_size(&kept) > 700_000
    });

    let before = object_names(&ana.home.join("blobs"));
    p.send(leave(&gone));
    say(&ana, true, json!({}));
    assert!(left(&p.recv()));
    wait("ana's is erased", 60, || {
        !ana.home.join("spaces").join(&holiday).exists()
    });
    wait("ben lets go of it, and of its photo", 60, || {
        there(&holiday) == 0 && dir_size(&kept) < 400_000
    });
    // the other goes on, there and here
    std::thread::sleep(Duration::from_secs(4));
    assert!(there(&garden) > 0 && dir_size(&kept) > 300_000);
    assert_eq!(names_of(&mut p), ["Garden"]);
    // and nothing says any more what was in it: only the account, that it
    // was deleted
    let after = object_names(&ana.home.join("blobs"));
    let mut went: Vec<String> = before.difference(&after).cloned().collect();
    assert!(went.len() > 2, "{went:?}");
    assert!(after.is_subset(&before));
    went.push(holiday.clone());
    let account = ask(&ana, &json!({"cmd": "space-usage"}))["spaces"].clone();
    let account = account.as_array().unwrap().iter();
    let account = account.clone().find(|s| s["kind"] == "account").unwrap();
    let account = account["space"].as_str().unwrap().to_owned();
    let mut last = Vec::new();
    let clean = |last: &mut Vec<String>| {
        *last = went
            .iter()
            .flat_map(|id| naming(&ana.home, id))
            .filter(|f| !f.contains(&account))
            .collect();
        last.is_empty()
    };
    let start = std::time::Instant::now();
    while !clean(&mut last) && start.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(last.is_empty(), "{last:#?}");
}

/// The names of the objects kept in `dir`.
fn object_names(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    let (mut out, mut dirs) = (std::collections::BTreeSet::new(), vec![dir.to_owned()]);
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            match e.path().is_dir() {
                true => dirs.push(e.path()),
                false if name.len() == 64 => drop(out.insert(name)),
                false => {}
            }
        }
    }
    out
}

/// The files in `home` that have `id`, given in hex, in their name or in
/// them, in hex or as it is.
fn naming(home: &std::path::Path, id: &str) -> Vec<String> {
    let raw: Vec<u8> = (0..id.len() / 2)
        .map(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let (mut out, mut dirs) = (Vec::new(), vec![home.to_owned()]);
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = e.path();
            let kind = e.file_type().unwrap();
            if kind.is_dir() {
                dirs.push(path);
                continue;
            }
            let inside = match kind.is_file() {
                true => std::fs::read(&path).unwrap_or_default(),
                false => Vec::new(),
            };
            let has = |n: &[u8]| inside.windows(n.len()).any(|w| w == n);
            let name = path.to_string_lossy().into_owned();
            if name.contains(id) || has(&raw) || has(id.as_bytes()) {
                out.push(name);
            }
        }
    }
    out
}

// ---- D368: a copy of a space, or of one thing in it, theirs to keep ----

/// Recipes, each with a photo and who cooks it, and steps under them.
fn cookbook(title: &str) -> (Vec<u8>, [u8; 32]) {
    let field = |key: u64, name: &str, ty: u64| {
        Value::Record(Record::new().with(1, key).with(2, name).with(3, ty))
    };
    let kind = |n: u64, name: &str, under: u64, fields: Vec<Value>| {
        Value::Record(
            Record::new()
                .with(1, n)
                .with(2, name)
                .with(3, Value::list([Value::from(under)]))
                .with(5, Value::List(fields)),
        )
    };
    let recipe = vec![
        field(1, "name", 1),
        field(2, "photo", 8),
        field(3, "cook", 7),
        field(9, "order", 1),
    ];
    let doc = Record::new()
        .with(0, 14u64)
        .with(1, title)
        .with(2, "The dishes you cook.")
        .with(4, Record::new().with(1, true).with(2, 1u64))
        .with(
            5,
            Value::list([
                kind(1, "recipe", 0, recipe),
                kind(
                    2,
                    "step",
                    1,
                    vec![field(1, "words", 1), field(9, "order", 1)],
                ),
            ]),
        )
        .with(6, "A recipe has steps.\n")
        .encode();
    let root = cardinal_space::application::name_of(&doc);
    (doc, root)
}

fn create(kind: u64, under: impl Into<Value>, fields: Record) -> Record {
    Record::new()
        .with(0, 32u64)
        .with(1, kind)
        .with(2, under)
        .with(3, "")
        .with(4, fields)
}

/// `p` writes `ops` in a space: the ids of the nodes made.
fn wrote(p: &mut Prog, space: &[u8], ops: Vec<Record>) -> Vec<Vec<u8>> {
    let ops = ops.into_iter().map(Value::Record).collect();
    let w = Record::new()
        .with(0, 8u64)
        .with(1, space.to_vec())
        .with(2, Value::List(ops));
    let r = p.ask(w);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let made = r.list(2).unwrap().iter();
    made.map(|n| n.as_bytes().unwrap().to_vec()).collect()
}

/// A recipe called `name` with a step, and a photo of `photo` where there
/// is one: its id.
fn cooked(p: &mut Prog, space: &[u8], name: &str, photo: Option<&std::fs::File>) -> Vec<u8> {
    let photo = photo.map(|f| {
        let put = Record::new().with(0, 9u64).with(1, space.to_vec());
        let r = p.ask_with(&put, &[f]);
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        r.bytes(2).unwrap().to_vec()
    });
    let me = p.members(space).into_iter().find(|m| m.3).unwrap().0;
    let fields = Record::new().with(1, name).with_opt(2, photo).with(3, me);
    let step = Record::new().with(1, format!("Make {name}"));
    let made = wrote(
        p,
        space,
        vec![create(1, [0u8; 16], fields), create(2, 0u64, step)],
    );
    made[0].clone()
}

/// The nodes of a space as the program is given them.
fn nodes_of(p: &mut Prog, space: &[u8]) -> Vec<Record> {
    let r = p.ask(Record::new().with(0, 7u64).with(1, space.to_vec()));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let all = r.list(2).unwrap().iter();
    all.map(|n| n.as_record().unwrap().clone()).collect()
}

/// A node's field, as the program is given it.
fn field_of(n: &Record, key: u64) -> Option<Value> {
    let all = n.list(5).unwrap().iter().filter_map(Value::as_record);
    let mut of = all.filter(|f| f.uint(1).unwrap() == key);
    of.next().and_then(|f| f.get(2).cloned())
}

/// The names of the recipes in a space, in the order they are given.
fn recipes_in(p: &mut Prog, space: &[u8]) -> Vec<String> {
    let all = nodes_of(p, space);
    let all = all.iter().filter(|n| n.uint(2).unwrap() == 1);
    all.map(|n| field_of(n, 1).unwrap().as_text().unwrap().to_owned())
        .collect()
}

/// `send-copy`, request 18.
fn send_copy(space: &[u8]) -> Record {
    Record::new().with(0, 18u64).with(1, space.to_vec())
}

/// The spaces a question lists: the one called `name`.
fn listed_in(q: &Json, name: &str) -> Json {
    let all = q["spaces"].as_array().unwrap_or_else(|| panic!("{q}"));
    let it = all.iter().find(|s| s["name"] == name);
    it.unwrap_or_else(|| panic!("{name} listed: {q}"))["space"].clone()
}

/// The messages that carry a copy in a conversation, or a group where
/// `key` is `group`.
fn copies(d: &Dev, key: &str, who: &str) -> Vec<Json> {
    let mut req = json!({"cmd": "messages"});
    req[key] = json!(who);
    let v = ask(d, &req);
    let all = v["messages"].as_array().unwrap().iter();
    all.filter(|m| m["copy"].is_object()).cloned().collect()
}

/// The `n`th copy that comes to `d`.
fn copy_came(d: &Dev, key: &str, who: &str, n: usize) -> Json {
    wait("the copy comes", 60, || copies(d, key, who).len() >= n);
    copies(d, key, who)[n - 1].clone()
}

/// `d`'s person keeps the copy a message carries, once what it holds can
/// be fetched.
fn keep(d: &Dev, who: &str, m: &Json, more: Json) -> Json {
    let mut req = json!({"cmd": "copy-keep", "space": who, "message": m["id"]});
    for (k, v) in more.as_object().unwrap() {
        req[k] = v.clone();
    }
    let mut kept = Json::Null;
    wait("it is kept", 60, || {
        kept = reply(d, &req);
        kept["ok"] == true
    });
    kept
}

/// A photo's file, of `n` bytes that no two alike sizes share.
fn a_photo(at: &std::path::Path, n: usize) -> (std::fs::File, Vec<u8>) {
    let bytes: Vec<u8> = (0..n).map(|i| (i * 7 + n + (i >> 9)) as u8).collect();
    std::fs::write(at, &bytes).unwrap();
    (std::fs::File::open(at).unwrap(), bytes)
}

/// A file of a space, as the program gets it.
fn got_file(p: &mut Prog, space: &[u8], file: &Value, at: &std::path::Path) -> Vec<u8> {
    let to = std::fs::File::create(at).unwrap();
    let get = Record::new()
        .with(0, 10u64)
        .with(1, space.to_vec())
        .with(2, file.clone());
    let r = p.ask_with(&get, &[&to]);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    std::fs::read(at).unwrap()
}

/// A program asks to share, and its person sends a copy instead: the
/// program is told what a no tells it, and Ben, who has no program for it
/// yet, keeps it. What each changes later stays their own, and what Ben
/// kept is there though Ana took her message back and is away. The next
/// one is his program's at once.
#[test]
fn a_copy_is_sent_in_place_of_sharing_and_is_theirs() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let (doc, app) = cookbook("Recipes");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let suppers = start(&ana, &mut pa, app, "Suppers");
    let share = |holds: &str| {
        Record::new()
            .with(0, 11u64)
            .with(1, suppers.clone())
            .with(2, holds)
    };
    // nothing in it yet: it can be shared, and there is no copy to send
    pa.send(share("0 recipes"));
    let q = say(&ana, false, json!({}));
    assert!(q["copy"].is_null() && q["spaces"].is_null(), "{q}");
    pa.recv();

    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 3_000_000);
    let pie = cooked(&mut pa, &suppers, "Pie", Some(&photo));
    cooked(&mut pa, &suppers, "Soup", None);
    let gone = cooked(&mut pa, &suppers, "Stew", None);
    let delete = Record::new().with(0, 35u64).with(1, gone);
    wrote(&mut pa, &suppers, vec![delete]);

    assert_eq!(pa.ask(share("two\nlines")).uint(0).unwrap(), 1);
    pa.send(share("2 recipes"));
    let q = question(&ana);
    assert_eq!(q["asks"], "share", "{q}");
    assert_eq!(q["copy"]["called"], "Suppers", "{q}");
    assert_eq!(q["copy"]["holds"], "2 recipes", "{q}");
    assert_eq!(q["copy"]["thing"], false, "{q}");
    assert_eq!(q["copy"]["files"], 1, "{q}");
    assert_eq!(q["copy"]["size"], 3_000_000, "{q}");
    let to_ben = listed_in(&q, "Ben");
    // where it goes is said, and is one of those listed
    for wrong in [json!({}), json!({"space": hex::encode([1u8; 32])})] {
        let mut a = json!({"cmd": "app-answer", "id": q["id"], "yes": true, "copy": true});
        for (k, v) in wrong.as_object().unwrap() {
            a[k] = v.clone();
        }
        let no = reply(&ana, &a);
        assert_eq!(no["ok"], false, "{no}");
    }
    say(&ana, true, json!({"copy": true, "space": to_ben}));
    let r = pa.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.list(2).unwrap().len(), 1, "Ana alone, as after a no: {r}");
    assert!(asked_now(&ana).is_empty());

    // a message like any other, with nothing offered beside it
    let m = copy_came(&ben, "who", "Ana", 1);
    assert_eq!(m["text"], "A copy of Suppers, 2 recipes", "{m}");
    assert!(m["attachments"].as_array().unwrap().is_empty(), "{m}");
    let c = &m["copy"];
    assert_eq!(
        (&c["called"], &c["holds"]),
        (&json!("Suppers"), &json!("2 recipes"))
    );
    assert_eq!(c["thing"], false, "{c}");
    assert_eq!(c["application"], hex::encode(app), "{c}");
    assert!(c["size"].as_u64().unwrap() > 3_000_000, "{c}");
    assert!(c["kept"].is_null() && c["spaces"].is_null(), "{c}");
    let offers = ask(&ben, &json!({"cmd": "app-offers"}));
    assert!(offers["offers"].as_array().unwrap().is_empty(), "{offers}");

    let kept = keep(&ben, "Ana", &m, json!({}));
    assert_eq!(kept["name"], "Suppers", "{kept}");
    assert!(
        kept["already"].is_null() && kept["node"].is_null(),
        "{kept}"
    );
    let shown = copy_came(&ben, "who", "Ana", 1)["copy"]["kept"].clone();
    assert_eq!(shown["space"], kept["space"], "{shown}");
    let twice = keep(&ben, "Ana", &m, json!({}));
    assert_eq!(
        (&twice["space"], &twice["already"]),
        (&kept["space"], &json!(true))
    );
    let printed = ben.cli(&["messages", "Ana"]);
    assert!(printed.contains("In Suppers."), "{printed}");

    // Ana takes it back, changes hers, and goes away
    ask(
        &ana,
        &json!({"cmd": "delete-message", "who": "Ben", "id": m["id"]}),
    );
    wait("the message is gone", 60, || {
        copies(&ben, "who", "Ana").is_empty()
    });
    let no = reply(
        &ben,
        &json!({"cmd": "copy-keep", "space": "Ana", "message": m["id"]}),
    );
    assert_eq!(no["ok"], false, "{no}");
    let rename = Record::new()
        .with(0, 33u64)
        .with(1, pie)
        .with(2, 1u64)
        .with(3, "Apple pie");
    wrote(&mut pa, &suppers, vec![rename]);
    cooked(&mut pa, &suppers, "Cake", None);

    // Ben's program, had only now, sees what was there when it was sent
    ben.stop();
    ben.start_with(&["--no-mount"]);
    let mut pb = again(&ben, LISTS, &doc);
    pb.send(wants(app));
    let q = say(&ben, true, json!({}));
    assert_eq!(q["applications"][0]["spaces"][0]["name"], "Suppers", "{q}");
    assert!(allowed(&pb.recv()));
    let his = pb.space("Suppers");
    assert_eq!(recipes_in(&mut pb, &his), ["Pie", "Soup"]);
    let all = nodes_of(&mut pb, &his);
    assert_eq!(all.len(), 4, "a step each, and nothing of the stew");
    assert!(all.iter().all(|n| n.opt_bool(6).unwrap() == Some(true)));
    assert!(all.iter().all(|n| field_of(n, 3).is_none()), "{all:?}");
    let members = pb.members(&his);
    assert_eq!((members.len(), members[0].3), (1, true), "{members:?}");
    ana.stop();
    let photo = field_of(&all[0], 2).unwrap();
    let at = root.path().join("back.jpg");
    assert_eq!(got_file(&mut pb, &his, &photo, &at), bytes);
    cooked(&mut pb, &his, "Bread", None);
    ana.start_with(&["--no-mount"]);
    let mut pa = again(&ana, LISTS, &doc);
    let hers = pa.space("Suppers");
    assert_eq!(recipes_in(&mut pa, &hers), ["Apple pie", "Soup", "Cake"]);
    assert_eq!(recipes_in(&mut pb, &his), ["Pie", "Soup", "Bread"]);

    // another is his program's as he keeps it, and nobody asks him
    pa.send(Record::new().with(0, 11u64).with(1, hers));
    let q = question(&ana);
    assert!(q["copy"]["holds"].is_null(), "{q}");
    let id = q["id"].to_string();
    ana.cli(&["approve", &id, "--copy", "--space", "Ben"]);
    pa.recv();
    let m = copy_came(&ben, "who", "Ana", 1);
    assert_eq!(m["text"], "A copy of Suppers", "{m}");
    ben.cli(&["keep", "Ana", m["id"].as_str().unwrap()]);
    assert_eq!(names_of(&mut pb), ["Suppers", "Suppers"]);
    assert!(asked_now(&ben).is_empty());
}

/// `hello` lists the requests the service takes, each of which it knows,
/// and none after them; and a program that asks to send a copy for someone
/// who has nobody to send to is told so, apart from a no, and nobody is
/// asked. Once there is one, it is a question.
#[test]
fn a_program_is_told_what_it_may_ask_and_that_there_is_nobody() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let (doc, app) = cookbook("Recipes");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let docs = Value::List(vec![Value::from(doc.clone())]);
    let hello = pa.ask(Record::new().with(0, 1u64).with(1, "Test").with(2, docs));
    let takes: Vec<u64> = hello
        .list(9)
        .unwrap()
        .iter()
        .filter_map(Value::as_uint)
        .collect();
    assert!(takes.contains(&17) && takes.contains(&18) && takes.contains(&19));
    for n in 1..=takes.iter().max().unwrap() + 1 {
        let r = Prog::new(&ana, LISTS, &[&doc]).ask(Record::new().with(0, n));
        let known = r.uint(0).unwrap() != 3;
        assert_eq!(known, takes.contains(&n), "{n}: {r}");
    }
    assert!(asked_now(&ana).is_empty());

    let suppers = start(&ana, &mut pa, app, "Suppers");
    cooked(&mut pa, &suppers, "Soup", None);
    let r = pa.ask(send_copy(&suppers));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(
        (r.opt_bool(2).unwrap(), r.opt_bool(3).unwrap()),
        (None, Some(true))
    );
    assert!(asked_now(&ana).is_empty());

    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    pa.send(send_copy(&suppers));
    say(&ana, false, json!({}));
    let r = pa.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert!(r.get(2).is_none() && r.get(3).is_none(), "{r}");
}

/// `send-copy`: one thing, which the program names; from a space the
/// person may only read; refused where it says it wrongly, and nothing
/// sent on a no. Kept, it goes with the others the reader has, and where
/// they have several the window says which. What came of a newer version
/// is kept by itself.
#[test]
fn one_recipe_goes_with_those_the_reader_has() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let (doc, app) = cookbook("Recipes");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let suppers = start(&ana, &mut pa, app, "Suppers");
    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 40_000);
    let pie = cooked(&mut pa, &suppers, "Pie", Some(&photo));
    cooked(&mut pa, &suppers, "Soup", None);
    let step = nodes_of(&mut pa, &suppers)
        .iter()
        .find(|n| n.uint(2).unwrap() == 2)
        .unwrap()
        .bytes(1)
        .unwrap()
        .to_vec();

    // said wrongly, nobody is asked
    let empty = start(&ana, &mut pa, app, "Empty");
    let of = |node: &[u8]| send_copy(&suppers).with(2, node.to_vec());
    for (r, code) in [
        (send_copy(&[9; 16]), 5),
        (send_copy(&[9; 3]), 2),
        (send_copy(&empty), 1),
        (of(&pie), 1),
        (send_copy(&suppers).with(3, "Pie"), 1),
        (of(&pie).with(3, "Pie\nand more"), 1),
        (of(&pie).with(3, "p".repeat(121)), 1),
        (of(&pie).with(3, 5u64), 2),
        (of(&pie[..3]).with(3, "Pie"), 2),
        (of(&[7; 16]).with(3, "Pie"), 1),
        (of(&step).with(3, "A step"), 1),
        (send_copy(&suppers).with(4, ""), 1),
    ] {
        let a = pa.ask(r.clone());
        assert_eq!(a.uint(0).unwrap(), code, "{r}: {a}");
    }
    assert!(asked_now(&ana).is_empty());

    pa.send(of(&pie).with(3, "Pie"));
    let q = say(&ana, false, json!({}));
    assert_eq!(q["asks"], "send-copy", "{q}");
    assert_eq!(q["copy"]["called"], "Pie", "{q}");
    assert_eq!(q["copy"]["thing"], true, "{q}");
    assert_eq!(q["copy"]["size"], 40_000, "{q}");
    assert_eq!(q["space_name"], "Suppers", "{q}");
    let r = pa.recv();
    assert_eq!((r.uint(0).unwrap(), r.opt_bool(2).unwrap()), (0, None));
    assert!(copies(&ana, "who", "Ben").is_empty());

    let give = |pa: &mut Prog, r: Record| {
        pa.send(r);
        let to = listed_in(&question(&ana), "Ben");
        say(&ana, true, json!({"space": to}));
        let r = pa.recv();
        assert_eq!(r.uint(0).unwrap(), 0, "{r}");
        assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    };
    give(&mut pa, of(&pie).with(3, "Pie"));
    let m = copy_came(&ben, "who", "Ana", 1);
    assert_eq!(m["text"], "A copy of Pie", "{m}");
    assert_eq!(m["copy"]["thing"], true, "{m}");
    assert_eq!(m["copy"]["spaces"], json!([]), "{m}");

    // Ben has none: it is one of its own
    let kept = keep(&ben, "Ana", &m, json!({}));
    assert_eq!(kept["name"], "Recipes", "{kept}");
    let mut pb = Prog::new(&ben, LISTS, &[&doc]);
    pb.send(wants(app));
    say(&ben, true, json!({}));
    assert!(allowed(&pb.recv()));
    let first = pb.space("Recipes");
    let all = nodes_of(&mut pb, &first);
    assert_eq!(
        hex::encode(all[0].bytes(1).unwrap()),
        kept["node"],
        "{kept}"
    );
    let at = root.path().join("back.jpg");
    let photo = field_of(&all[0], 2).unwrap();
    assert_eq!(got_file(&mut pb, &first, &photo, &at), bytes);

    // one more goes in the one he has now
    let soup = nodes_of(&mut pa, &suppers);
    let soup = soup
        .iter()
        .find(|n| field_of(n, 1) == Some("Soup".into()))
        .unwrap();
    let soup = soup.bytes(1).unwrap().to_vec();
    give(&mut pa, of(&soup).with(3, "Soup").with(4, "4 people"));
    let m = copy_came(&ben, "who", "Ana", 2);
    assert_eq!(m["text"], "A copy of Soup, 4 people", "{m}");
    assert_eq!(m["copy"]["spaces"][0]["name"], "Recipes", "{m}");
    let into = keep(&ben, "Ana", &m, json!({}));
    assert_eq!(into["space"], kept["space"], "{into}");
    assert_eq!(recipes_in(&mut pb, &first), ["Pie", "Soup"]);

    // with several he says which
    start(&ben, &mut pb, app, "Cakes");
    give(&mut pa, of(&pie).with(3, "Pie again"));
    let m = copy_came(&ben, "who", "Ana", 3);
    let names = m["copy"]["spaces"].as_array().unwrap().iter();
    let names: Vec<_> = names.map(|s| s["name"].clone()).collect();
    assert_eq!(names, ["Cakes", "Recipes"], "{m}");
    let no = reply(
        &ben,
        &json!({"cmd": "copy-keep", "space": "Ana", "message": m["id"]}),
    );
    assert!(no["error"].as_str().unwrap().contains("which"), "{no}");
    let cakes = m["copy"]["spaces"][0]["space"].clone();
    let k = keep(&ben, "Ana", &m, json!({"into": cakes}));
    assert_eq!(k["name"], "Cakes", "{k}");
    let his = pb.space("Cakes");
    assert_eq!(recipes_in(&mut pb, &his), ["Pie"]);

    // a newer version's is another application's, kept by itself
    let (newer, newer_app) = cookbook("Recipes 2");
    let mut pa2 = Prog::new(&ana, OTHER, &[&newer]);
    let next = start(&ana, &mut pa2, newer_app, "Suppers 2");
    let tart = cooked(&mut pa2, &next, "Tart", None);
    give(
        &mut pa2,
        send_copy(&next).with(2, tart.clone()).with(3, "Tart"),
    );
    let m = copy_came(&ben, "who", "Ana", 4);
    assert_eq!(m["copy"]["spaces"], json!([]), "{m}");
    let k = keep(&ben, "Ana", &m, json!({}));
    assert_eq!(k["name"], "Recipes 2", "{k}");
    assert_eq!(names_of(&mut pb), ["Cakes", "Recipes"]);

    // from a space he may only read, and by a program let only see
    share_with_ben(&ana, &mut pa, &suppers, "reader");
    let taken = take_offers(&ben, 1);
    assert_eq!(taken[0].0, "Suppers");
    let theirs = pb.space("Suppers");
    // which is no place for a recipe that comes
    give(&mut pa, of(&pie).with(3, "Pie"));
    let m = copy_came(&ben, "who", "Ana", 5);
    assert_eq!(m["copy"]["spaces"].as_array().unwrap().len(), 2, "{m}");
    wait("ben has the recipes", 60, || {
        recipes_in(&mut pb, &theirs).len() == 2
    });
    pb.send(send_copy(&theirs).with(4, "2 recipes"));
    let to = listed_in(&question(&ben), "Ana");
    // the photo may still be on its way to him; asked again, it goes
    let q = question(&ben);
    wait("it is sent", 60, || {
        let a = json!({"cmd": "app-answer", "id": q["id"], "yes": true, "space": to});
        reply(&ben, &a)["ok"] == true
    });
    assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    wait("ana has it", 60, || {
        let all = copies(&ana, "who", "Ben");
        all.last().unwrap()["copy"]["called"] == "Suppers"
    });
}

/// In a group each keeps their own, with the sender away once the one
/// asked has it; and what the owner takes down before it was kept is not
/// there to keep, while what was kept stays.
#[test]
fn a_copy_in_a_group_is_kept_by_each() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    let cy = bridged_person(root.path(), "cy");
    meet(&ana, &ben);
    meet_as(&ana, "Ana", &cy, "Cy");
    meet_as(&ben, "Ben", &cy, "Cy");
    ask(
        &ana,
        &json!({"cmd": "group-create", "name": "Choir", "people": ["Ben", "Cy"]}),
    );
    for d in [&ben, &cy] {
        wait("the group is offered", 60, || {
            reply(d, &json!({"cmd": "group-join", "group": "Choir"}))["ok"] == true
        });
    }
    let (doc, app) = cookbook("Recipes");
    let mut pb = Prog::new(&ben, LISTS, &[&doc]);
    let suppers = start(&ben, &mut pb, app, "Suppers");
    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 200_000);
    cooked(&mut pb, &suppers, "Pie", Some(&photo));
    for _ in 0..2 {
        pb.send(send_copy(&suppers).with(4, "1 recipe"));
        let q = question(&ben);
        let all = q["spaces"].as_array().unwrap();
        let choir = all.iter().find(|s| s["name"] == "Choir").unwrap();
        assert_eq!(choir["group"], true, "{q}");
        say(&ben, true, json!({"space": choir["space"]}));
        assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    }
    let m = copy_came(&ana, "group", "Choir", 2);
    assert_eq!(m["from"], "Ben", "{m}");
    let kept = keep(&ana, "Choir", &m, json!({}));
    copy_came(&cy, "group", "Choir", 2);
    ben.stop();
    // from Ana's device, which holds it now
    let his = keep(&cy, "Choir", &m, json!({}));
    assert_ne!(his["space"], kept["space"]);
    let mut pc = Prog::new(&cy, LISTS, &[&doc]);
    pc.send(wants(app));
    say(&cy, true, json!({}));
    assert!(allowed(&pc.recv()));
    let space = pc.space("Suppers");
    let all = nodes_of(&mut pc, &space);
    let photo = field_of(&all[0], 2).unwrap();
    let at = root.path().join("back.jpg");
    assert_eq!(got_file(&mut pc, &space, &photo, &at), bytes);

    // the group's owner removes both, one of them kept by nobody
    let ids: Vec<Json> = copies(&ana, "group", "Choir")
        .iter()
        .map(|m| m["id"].clone())
        .collect();
    for id in &ids {
        ask(
            &ana,
            &json!({"cmd": "delete-message", "group": "Choir", "id": id}),
        );
    }
    wait("cy hears of it", 60, || {
        copies(&cy, "group", "Choir").is_empty()
    });
    let no = reply(
        &cy,
        &json!({"cmd": "copy-keep", "space": "Choir", "message": ids[0]}),
    );
    assert_eq!(no["ok"], false, "{no}");
    assert_eq!(recipes_in(&mut pc, &space), ["Pie"]);

    // one that came before the group moved on, without Cy, is there after
    ben.start_with(&["--no-mount"]);
    let mut pb = again(&ben, LISTS, &doc);
    let suppers = pb.space("Suppers");
    pb.send(send_copy(&suppers));
    let to = listed_in(&question(&ben), "Choir");
    say(&ben, true, json!({"space": to}));
    assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    let m = copy_came(&ana, "group", "Choir", 1);
    assert!(m["copy"]["kept"].is_null(), "{m}");
    ask(
        &ana,
        &json!({"cmd": "group-remove", "group": "Choir", "who": "Cy"}),
    );
    let m = copy_came(&ana, "group", "Choir", 1);
    let kept = keep(&ana, "Choir", &m, json!({}));
    assert_eq!(kept["name"], "Suppers", "{kept}");
    let m = copy_came(&ana, "group", "Choir", 1);
    assert_eq!(m["copy"]["kept"]["space"], kept["space"], "{m}");
}

/// The reader's two devices: kept on one, it is kept on the other, which
/// says so and keeps it no second time. Kept on both before they meet, it
/// is there twice, and nothing is taken away.
#[test]
fn a_copy_is_kept_once_by_devices_that_meet() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ben = bridged_person(root.path(), "ben");
    let mut desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    let at = format!("127.0.0.1:{}", ben.port);
    let code = ben.cli(&["invite", "--address", &at, "--name", "Ben"]);
    desk.cli(&["accept", code.trim(), "--name", "Ben"]);
    wait("each has the other", 60, || {
        [&desk, &laptop]
            .iter()
            .all(|d| d.cli(&["contacts"]).contains("Ben"))
            && ben.cli(&["contacts"]).contains("Ana")
    });
    let (doc, app) = cookbook("Recipes");
    let mut pb = Prog::new(&ben, LISTS, &[&doc]);
    let suppers = start(&ben, &mut pb, app, "Suppers");
    let (photo, _) = a_photo(&root.path().join("pie.jpg"), 100_000);
    cooked(&mut pb, &suppers, "Pie", Some(&photo));
    let send = |pb: &mut Prog| {
        pb.send(send_copy(&suppers));
        let to = listed_in(&question(&ben), "Ana");
        say(&ben, true, json!({"space": to}));
        assert_eq!(pb.recv().opt_bool(2).unwrap(), Some(true));
    };
    send(&mut pb);
    let m = copy_came(&desk, "who", "Ben", 1);
    let kept = keep(&desk, "Ben", &m, json!({}));
    wait("the laptop shows it as kept", 60, || {
        let all = copies(&laptop, "who", "Ben");
        !all.is_empty() && all[0]["copy"]["kept"]["space"] == kept["space"]
    });
    let same = keep(&laptop, "Ben", &m, json!({}));
    assert_eq!(
        (&same["space"], &same["already"]),
        (&kept["space"], &json!(true))
    );

    // the next, on each while the other is off
    send(&mut pb);
    let m = copy_came(&desk, "who", "Ben", 2);
    copy_came(&laptop, "who", "Ben", 2);
    desk.stop();
    let one = keep(&laptop, "Ben", &m, json!({}));
    laptop.stop();
    desk.start();
    let two = keep(&desk, "Ben", &m, json!({}));
    assert_ne!(one["space"], two["space"]);
    laptop.start();
    let mut pd = Prog::new(&desk, LISTS, &[&doc]);
    pd.send(wants(app));
    say(&desk, true, json!({}));
    assert!(allowed(&pd.recv()));
    wait("all three are there", 90, || pd.spaces().len() == 3);
    let mut shown = Vec::new();
    wait("both devices say the same", 90, || {
        shown = [&desk, &laptop]
            .iter()
            .map(|d| copies(d, "who", "Ben")[1]["copy"]["kept"]["space"].clone())
            .collect();
        shown[0] == shown[1]
    });
    assert!(shown[0] == one["space"] || shown[0] == two["space"]);
    for (space, _) in pd.spaces() {
        assert_eq!(recipes_in(&mut pd, &space), ["Pie"]);
    }
}

// ---- D370: the person's own name for a space ----

/// `rename`, of a space by its handle.
fn rename(space: &[u8], name: &str) -> Record {
    Record::new()
        .with(0, 19u64)
        .with(1, space.to_vec())
        .with(2, name)
}

/// The name `rename` says the space has now.
fn renamed(r: &Record) -> String {
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r.text(2).unwrap().to_owned()
}

/// Reads `p`'s watch until it says that `space` is called `name`: the
/// events of it on the way.
fn told_name(p: &mut Prog, space: &[u8], name: &str) -> Vec<Record> {
    let mut got: Vec<Record> = Vec::new();
    wait("the program is told the name", 90, || {
        while let Some(ev) = p.recv_within(2) {
            if ev.uint(0).unwrap() == 1 && ev.bytes(1).unwrap() == space {
                let is = ev.text(3).unwrap() == name;
                got.push(ev);
                if is {
                    return true;
                }
            }
        }
        false
    });
    got
}

/// A rename is the person's own: their programs show it at once, a
/// question that waits too, and whoever the space is shared with goes on
/// calling it what they do. A reader may, and a program let only see may
/// not. It goes on through a succession; whoever is offered the space
/// afterwards is offered it by the name it has then.
#[test]
fn a_space_is_renamed_for_its_person_alone() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    let cy = bridged_person(root.path(), "cy");
    meet(&ana, &ben);
    meet_as(&ana, "Ana", &cy, "Cy");
    let (doc, app) = application("Shopping");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let list = start(&ana, &mut pa, app, "List");
    let other = start(&ana, &mut pa, app, "Other");
    share_with_ben(&ana, &mut pa, &list, "reader");
    let taken = take_offers(&ben, 1);
    assert_eq!(taken[0].0, "List");
    let mut pb = Prog::new(&ben, LISTS, &[&doc]);
    pb.send(wants(app));
    say(&ben, true, json!({}));
    assert!(allowed(&pb.recv()));
    let blist = pb.space("List");

    // told as it happens, of nothing else, by the same number
    let mut wa = watching_gone(&ana, LISTS, &doc);
    let seq = told_name(&mut wa, &list, "List")[0].uint(2).unwrap();
    assert_eq!(renamed(&pa.ask(rename(&list, " Groceries "))), "Groceries");
    assert_eq!(names_of(&mut pa), ["Groceries", "Other"]);
    let ev = told_name(&mut wa, &list, "Groceries").pop().unwrap();
    assert_eq!(ev.uint(2).unwrap(), seq, "{ev}");
    assert!(asked_now(&ana).is_empty());
    // the same again is nothing new, and two may have one name
    assert_eq!(renamed(&pa.ask(rename(&list, "Groceries"))), "Groceries");
    assert_eq!(renamed(&pa.ask(rename(&other, "Groceries"))), "Groceries");
    told_name(&mut wa, &other, "Groceries");
    assert_eq!(names_of(&mut pa), ["Groceries", "Groceries"]);
    assert_eq!(renamed(&pa.ask(rename(&other, "Other"))), "Other");

    // not a name, or not there
    let long = "é".repeat(120);
    assert_eq!(renamed(&pa.ask(rename(&other, &long))), long);
    for bad in ["", "  ", "two\nlines", &"é".repeat(121)] {
        let r = pa.ask(rename(&list, bad));
        assert_eq!(r.uint(0).unwrap(), 1, "{bad:?}: {r}");
    }
    assert_eq!(pa.ask(rename(&[9; 16], "X")).uint(0).unwrap(), 5);
    let r = pa.ask(Record::new().with(0, 19u64).with(1, list.clone()));
    assert_eq!(r.uint(0).unwrap(), 2, "{r}");
    assert_eq!(renamed(&pa.ask(rename(&other, "Other"))), "Other");

    // a program let only see is refused, and told so before it asks
    let mut m = Prog::new(&ana, MEALS, &[&doc]);
    m.send(Record::new().with(0, 3u64).with(3, app));
    say(&ana, true, json!({}));
    assert!(allowed(&m.recv()));
    let mlist = m.space("Groceries");
    let r = m.ask(rename(&mlist, "Mine"));
    assert_eq!(r.uint(0).unwrap(), 5, "{r}");
    let may = |p: &mut Prog| {
        let r = p.ask(Record::new().with(0, 5u64));
        let all = r.list(2).unwrap().iter().filter_map(Value::as_record);
        all.map(|s| (s.opt_bool(5).unwrap(), s.opt_bool(7).unwrap()))
            .collect::<Vec<_>>()
    };
    assert_eq!(may(&mut m), [(None, None), (None, None)]);

    // Ben, a reader, still has his name for it, and gives it another
    assert_eq!(names_of(&mut pb), ["List"]);
    assert_eq!(may(&mut pb), [(None, Some(true))]);
    assert_eq!(renamed(&pb.ask(rename(&blist, "Ana's"))), "Ana's");
    assert_eq!(names_of(&mut pb), ["Ana's"]);
    assert_eq!(names_of(&mut pa), ["Groceries", "Other"]);

    // renamed in the person's window while the share is asked: the
    // question, the copy it offers and the offer have the new name
    wrote(
        &mut pa,
        &list,
        vec![create(1, vec![0; 16], Record::new().with(1, "Milk"))],
    );
    let id = id_in(&row(&ana, LISTS, "Shopping", true), "Groceries");
    pa.send(Record::new().with(0, 11u64).with(1, list.clone()));
    let q = question(&ana);
    assert_eq!(q["space_name"], "Groceries", "{q}");
    let r = ask(
        &ana,
        &json!({"cmd": "app-rename", "space": id, "name": "Food"}),
    );
    assert_eq!((&r["name"], &r["space"]), (&json!("Food"), &id), "{r}");
    let q = question(&ana);
    assert_eq!(q["space_name"], "Food", "{q}");
    assert_eq!(q["copy"]["called"], "Food", "{q}");
    assert!(q["what"].as_str().unwrap().contains("share Food."), "{q}");
    told_name(&mut wa, &list, "Food");
    say(&ana, true, json!({"people": ["Cy"], "role": "writer"}));
    assert_eq!(pa.recv().uint(0).unwrap(), 0);
    assert_eq!(take_offers(&cy, 1)[0].0, "Food");
    let no = reply(
        &ana,
        &json!({"cmd": "app-rename", "space": id, "name": " "}),
    );
    assert_eq!(no["ok"], false, "{no}");

    // Cy taken out: the successor goes by the name each has given it
    wait("ana sees them both", 60, || pa.members(&list).len() == 3);
    let hc = pa.member(&list, "Cy");
    pa.send(
        Record::new()
            .with(0, 12u64)
            .with(1, list.clone())
            .with(2, hc),
    );
    say(&ana, true, json!({}));
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let list = r.bytes(3).unwrap().to_vec();
    assert_eq!(pa.space("Food"), list);
    wait("ben follows, by his own name for it", 60, || {
        let all = pb.spaces();
        all.len() == 1 && all[0].0 != blist && all[0].1 == "Ana's"
    });
    // the id it had before still names it, on the command line too
    let id = id.as_str().unwrap();
    ana.cli(&["apps", "rename", id, "Weekly"]);
    assert_eq!(names_of(&mut pa), ["Other", "Weekly"]);

    // another, which Ben renames, leaves and is added to again: it is
    // offered him by the name Ana has for it then
    share_with_ben(&ana, &mut pa, &other, "writer");
    assert_eq!(take_offers(&ben, 1)[0].0, "Other");
    let bother = pb.space("Other");
    assert_eq!(renamed(&pb.ask(rename(&bother, "Mine"))), "Mine");
    wait("ana sees him in it", 60, || pa.members(&other).len() == 2);
    pb.send(leave(&bother));
    say(&ben, true, json!({}));
    assert!(left(&pb.recv()));
    let r = pb.ask(rename(&bother, "Back"));
    assert_eq!(r.uint(0).unwrap(), 5, "{r}");
    assert_eq!(renamed(&pa.ask(rename(&other, "Picnic"))), "Picnic");
    wait("ana sees that he left", 60, || {
        let r = pa.ask(Record::new().with(0, 6u64).with(1, other.clone()));
        let all = r.list(2).unwrap().iter().filter_map(Value::as_record);
        all.filter(|m| m.opt_bool(5).unwrap() == Some(true)).count() == 1
    });
    share_with_ben(&ana, &mut pa, &other, "writer");
    wait("the newer offer names it", 60, || {
        ask(&ben, &json!({"cmd": "app-offers"}))["offers"][0]["name"] == "Picnic"
    });
    assert_eq!(take_offers(&ben, 1)[0].0, "Picnic");
    assert_eq!(names_of(&mut pb), ["Ana's", "Picnic"]);
}

/// Two devices of one person: a list open on one is told its new name as
/// it is given on the other, without being opened again; and names given
/// on both while apart are one name once they meet.
#[test]
fn a_name_given_on_one_device_is_shown_on_the_other() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    wait("the bridges listen", 30, || {
        [&desk, &laptop].iter().all(|d| bridge_of(d).exists())
    });
    let (doc, app) = application("Shopping");
    let mut pd = Prog::new(&desk, LISTS, &[&doc]);
    let list = start(&desk, &mut pd, app, "List");
    let mut pl = Prog::new(&laptop, LISTS, &[&doc]);
    pl.send(wants(app));
    say(&laptop, true, json!({}));
    assert!(allowed(&pl.recv()));
    wait("the laptop holds it", 60, || names_of(&mut pl) == ["List"]);
    let llist = pl.space("List");
    let mut wl = watching_gone(&laptop, LISTS, &doc);
    told_name(&mut wl, &llist, "List");
    renamed(&pd.ask(rename(&list, "Groceries")));
    told_name(&mut wl, &llist, "Groceries");
    assert_eq!(names_of(&mut pl), ["Groceries"]);

    // on each while the other is off: the laptop's is the later
    laptop.stop();
    renamed(&pd.ask(rename(&list, "Food")));
    desk.stop();
    laptop.start();
    let mut pl = again(&laptop, LISTS, &doc);
    assert_eq!(names_of(&mut pl), ["Groceries"]);
    renamed(&pl.ask(rename(&llist, "Shop")));
    desk.start();
    let mut pd = again(&desk, LISTS, &doc);
    wait("both call it one name, the later", 90, || {
        names_of(&mut pd) == ["Shop"] && names_of(&mut pl) == ["Shop"]
    });
    renamed(&pd.ask(rename(&list, "List")));
    wait("and it is changed back", 60, || {
        names_of(&mut pl) == ["List"]
    });
}

// ---- D372: Cardinal opens an application's space itself ----

/// The person's own window on `d`: a connection of their interface, turned
/// into the application interface with no name, no document and no approval.
fn window(d: &Dev) -> Prog {
    use socket2::{Domain, SockAddr, Socket, Type};
    let s = Socket::new(Domain::UNIX, Type::SEQPACKET, None).unwrap();
    s.connect(&SockAddr::unix(d.socket()).unwrap()).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    let mut p = Prog(s);
    let r = p.ask(Record::new().with(0, 246u64));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    p
}

/// One request of the person's own interface, by its number.
fn own(d: &Dev, r: Record) -> Record {
    let mut c = Client::connect(&d.socket()).unwrap();
    c.set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .unwrap();
    c.send_raw(&r.encode()).unwrap();
    Record::decode(&c.recv_raw().unwrap().unwrap()).unwrap()
}

/// Whom something written on this device waits for, by name, as `members`
/// gives it, each with when the first of it was written.
fn waited_for(p: &mut Prog, space: &[u8]) -> Vec<(String, u64)> {
    let r = p.ask(Record::new().with(0, 6u64).with(1, space.to_vec()));
    let all = r.list(2).unwrap().iter();
    let mut out: Vec<_> = all
        .filter_map(|m| {
            let m = m.as_record()?;
            Some((m.text(2).unwrap().to_owned(), m.opt_uint(7).unwrap()?))
        })
        .collect();
    out.sort();
    out
}

/// Ana's own window is told whom a change has not reached yet, her other
/// device and Ben, and again as it gets to each. Her programs are not.
#[test]
fn a_window_is_told_whom_a_change_has_not_reached() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let mut laptop = bridged_device(root.path(), "laptop");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let doc = guests();
    let groot = cardinal_space::application::name_of(&doc);
    let mut pa = Prog::new(&ana, GUESTS, &[&doc]);
    let club = start(&ana, &mut pa, groot, "Club");
    let mut w = window(&ana);
    let seen = w.space("Club");
    // with one device and nobody else in it, it waits for nobody
    assert!(waited_for(&mut w, &seen).is_empty());

    pair(&ana, &laptop);
    share_with_ben(&ana, &mut pa, &club, "writer");
    take_offers(&ben, 1);
    wait("both have it", 90, || waited_for(&mut w, &seen).is_empty());
    laptop.stop();
    ben.stop();
    let now = || {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        t.unwrap().as_millis() as u64
    };
    let before = now();
    write_note(&mut pa, &club, "Dee");
    let first = waited_for(&mut w, &seen);
    let names =
        |all: &[(String, u64)]| -> Vec<String> { all.iter().map(|w| w.0.clone()).collect() };
    assert_eq!(names(&first), ["Ana", "Ben"]);
    assert!(first.iter().all(|w| (before..=now()).contains(&w.1)));
    write_note(&mut pa, &club, "Eve");
    assert_eq!(waited_for(&mut w, &seen), first, "since the first of them");
    assert!(
        waited_for(&mut pa, &club).is_empty(),
        "a program is not told"
    );

    // each arrival is told to a window that watches
    let mut told = window(&ana);
    assert_eq!(told.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);
    let mut heard = |p: &mut Prog, left: &[&str]| {
        for _ in 0..50 {
            if names(&waited_for(&mut w, &seen)) == left {
                return;
            }
            let ev = p.recv();
            assert!(ev.uint(0).unwrap() > 0, "{ev}");
        }
        panic!("told of much else");
    };
    laptop.start_with(&["--no-mount"]);
    heard(&mut told, &["Ben"]);
    ben.start_with(&["--no-mount"]);
    heard(&mut told, &[]);
}

/// `app-check`.
fn checked(d: &Dev, doc: &[u8], look: Option<&[u8]>) -> Record {
    own(
        d,
        Record::new()
            .with(0, 247u64)
            .with(1, doc)
            .with_opt(2, look.map(<[u8]>::to_vec)),
    )
}

/// `look`, of a space by its handle.
fn look_at(p: &mut Prog, space: &[u8]) -> Record {
    let r = p.ask(Record::new().with(0, 20u64).with(1, space.to_vec()));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    r
}

/// A look for `doc` as it is written, as it travels.
fn worn(doc: &[u8], text: &str) -> Vec<u8> {
    let doc = look::Document::decode(doc).unwrap();
    look::carry::encode(text, &doc).unwrap()
}

const RECIPES: &str = r##"{"mood": {"colour": "#20476f"},
    "home": {"each": "recipe", "show": {"over": {"picture": "photo"}, "in": [{"text": "name", "as": "title"}]}},
    "open": {"recipe": {"column": [{"text": "name", "as": "display"}, {"each": "step", "show": {"text": "words"}}]}}}"##;

/// `new-space`, with the look it brings.
fn new_with(root: [u8; 32], name: &str, look: Option<&[u8]>) -> Record {
    new_named(root, name).with_opt(3, look.map(<[u8]>::to_vec))
}

/// Another look for everyone in a space.
fn set_look(p: &mut Prog, space: &[u8], look: &[u8]) -> Record {
    p.ask(
        Record::new()
            .with(0, 21u64)
            .with(1, space.to_vec())
            .with(2, look.to_vec()),
    )
}

/// The row `spaces` gives of one, by its name.
fn space_row(p: &mut Prog, name: &str) -> Record {
    let r = p.ask(Record::new().with(0, 5u64));
    let all = r.list(2).unwrap().iter().filter_map(Value::as_record);
    let mut of = all.filter(|s| s.text(2).unwrap() == name);
    of.next().unwrap_or_else(|| panic!("{name} in {r}")).clone()
}

/// The words a window shows of a space it opened, as it is and with `thing`
/// opened: what `look` said of it, drawn by the library every window has.
fn shown(p: &mut Prog, space: &[u8], thing: Option<&[u8]>) -> Vec<String> {
    use look::{open, Is, Look, Space, Thing, View};
    let r = look_at(p, space);
    let o = open(r.bytes(2).unwrap(), r.opt_bytes(3).unwrap()).unwrap();
    let things = nodes_of(p, space).into_iter().map(|n| {
        let fields = n.list(5).unwrap().iter().filter_map(Value::as_record);
        let of = |f: &Record| {
            use look::Value as V;
            let v = match f.get(2)? {
                Value::Text(t) => V::Text(t.as_str().into()),
                v => V::File(hex(v.as_bytes()?)),
            };
            Some((f.uint(1).unwrap(), v))
        };
        let parent = n.bytes(3).unwrap();
        Thing {
            id: hex(n.bytes(1).unwrap()),
            kind: n.uint(2).unwrap(),
            within: if parent == [0; 16] {
                String::new()
            } else {
                hex(parent)
            },
            fields: fields.filter_map(of).collect(),
            by: String::new(),
            time: 0,
        }
    });
    let space = Space {
        name: "Suppers".into(),
        members: Vec::new(),
        things: things.collect(),
        change: true,
        files: Default::default(),
    };
    let view = View {
        opened: thing.map(hex),
        ..View::default()
    };
    let screen = Look::read(o.brings.as_ref().unwrap_or(&o.own), &o.doc)
        .unwrap()
        .draw(&o.doc, &space, &view);
    let all = screen.root.all().into_iter();
    let words = all.filter_map(|n| match &n.is {
        Is::Words(w) => Some(w.text.clone()),
        _ => None,
    });
    words.collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// The person's window starts a space from a document and a look, sees it as
/// its programs do and is refused what they are, and nobody is asked of any
/// program; and it finds the space again by the document it holds alone.
#[test]
fn a_window_opens_a_space_with_no_program() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let (doc, app) = cookbook("Recipes");
    let look = worn(&doc, RECIPES);

    // a document and a look checked, and nothing made
    let r = checked(&ana, &doc, Some(&look));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.bytes(2).unwrap(), app);
    assert_eq!(r.text(3).unwrap(), "Recipes");
    assert_eq!(r.text(4).unwrap(), "The dishes you cook.");
    assert_eq!(checked(&ana, &doc, None).uint(0).unwrap(), 0);
    let wrong = |doc: &[u8], look: Option<&[u8]>| {
        let r = checked(&ana, doc, look);
        assert_ne!(r.uint(0).unwrap(), 0, "{r}");
        r.text(1).unwrap().to_owned()
    };
    wrong(&doc[1..], None);
    wrong(b"", Some(&look));
    wrong(&doc, Some(b""));
    let of_another = worn(&application("Lists").0, r#"{"home": {"space": "name"}}"#);
    assert_eq!(checked(&ana, &doc, Some(&of_another)).uint(0).unwrap(), 0);
    let bad = Record::new().with(2, Record::new().with(32, "nothing"));
    let why = wrong(&doc, Some(&bad.encode()));
    assert!(why.contains("nothing"), "{why}");
    let r = own(&ana, Record::new().with(0, 247u64));
    assert_ne!(r.uint(0).unwrap(), 0, "{r}");

    // it is there without a word of itself, and starts what it gives
    let mut w = window(&ana);
    assert!(w.spaces().is_empty());
    let r = w.ask(new_named(app, "Suppers"));
    assert_ne!(r.uint(0).unwrap(), 0, "it gave no document: {r}");
    let docs = Value::list([Value::from(doc.clone())]);
    let hello = |docs| {
        Record::new()
            .with(0, 1u64)
            .with(1, "Cardinal")
            .with(2, docs)
    };
    let r = w.ask(hello(docs));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(r.list(8).unwrap().len(), 1, "{r}");
    let r = w.ask(new_with(app, "Suppers", Some(&bad.encode())));
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");
    assert!(w.spaces().is_empty(), "nothing is half made");
    let r = w.ask(new_with(app, "Suppers", Some(&look)));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let space = r.bytes(2).unwrap().to_vec();
    let plain = w.ask(new_with(app, "Plain", None));
    let plain = plain.bytes(2).unwrap().to_vec();
    assert!(asked_now(&ana).is_empty());
    let programs = ask(&ana, &json!({"cmd": "approvals"}));
    assert!(!programs.to_string().contains("Suppers"), "{programs}");

    // another window, which gave nothing, opens both
    let mut w = window(&ana);
    let row = space_row(&mut w, "Suppers");
    assert_eq!(row.bytes(1).unwrap(), space);
    assert_eq!(row.bytes(3).unwrap(), app);
    assert_eq!(row.text(9).unwrap(), "Recipes");
    assert_eq!(row.opt_bool(5).unwrap(), Some(true));
    // and its own interface knows it by its whole id
    assert_eq!(row.bytes(10).unwrap()[..16], space);
    let r = look_at(&mut w, &space);
    assert_eq!(
        (r.bytes(2).unwrap(), r.bytes(3).unwrap()),
        (&doc[..], &look[..])
    );
    assert!(r.get(4).is_none(), "{r}");
    let r = look_at(&mut w, &plain);
    assert!(r.get(3).is_none() && r.get(4).is_none(), "{r}");

    // handles are the ids' starts, which the person's interface knows
    let me = ask(&ana, &json!({"cmd": "status"}));
    let mine = w.members(&space)[0].0.clone();
    assert!(me.to_string().contains(&hex(&mine)), "{me}");
    let r = own(
        &ana,
        Record::new()
            .with(0, 244u64)
            .with(1, plain.clone())
            .with(2, "Dinners"),
    );
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(w.space("Dinners"), plain);
    assert_eq!(renamed(&w.ask(rename(&plain, "Lunches"))), "Lunches");

    // written, with a photo by its path, and told of
    let mut told = window(&ana);
    let r = told.ask(Record::new().with(0, 2u64).with(1, true));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let at = root.path().join("pie.jpg");
    let (_, bytes) = a_photo(&at, 70_000);
    let put = Record::new()
        .with(0, 9u64)
        .with(1, space.clone())
        .with(2, at.to_str().unwrap());
    let r = w.ask(put);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let photo = r.bytes(2).unwrap().to_vec();
    let pie = Record::new().with(1, "Pie").with(2, photo).with(3, mine);
    let step = Record::new().with(1, "Peel the apples");
    let ops = vec![create(1, [0u8; 16], pie), create(2, 0u64, step)];
    let made = wrote(&mut w, &space, ops);
    let all = nodes_of(&mut w, &space);
    assert_eq!(all.len(), 2, "neither the document nor the look is a thing");
    assert!(all.iter().all(|n| n.opt_bool(6).unwrap() == Some(true)));
    let out = root.path().join("out.jpg");
    let get = Record::new()
        .with(0, 10u64)
        .with(1, space.clone())
        .with(2, field_of(&all[0], 2).unwrap())
        .with(3, out.to_str().unwrap());
    assert_eq!(w.ask(get).uint(0).unwrap(), 0);
    assert_eq!(std::fs::read(&out).unwrap(), bytes);
    assert_eq!(shown(&mut w, &space, None), ["Pie"]);
    let opened = shown(&mut w, &space, Some(&made[0]));
    assert_eq!(opened, ["Pie", "Peel the apples"]);

    // what the document does not allow is refused, a look among it
    let looks = cardinal_space::looks::kind();
    for op in [
        create(7, [0u8; 16], Record::new().with(1, "x")),
        create(1, [0u8; 16], Record::new().with(1, 5u64)),
        create(2, [0u8; 16], Record::new().with(1, "a step in no recipe")),
        Record::new()
            .with(0, 32u64)
            .with(1, looks)
            .with(2, [0u8; 16])
            .with(3, "")
            .with(4, Record::new().with(1, look.clone())),
    ] {
        let w8 = Record::new()
            .with(0, 8u64)
            .with(1, space.clone())
            .with(2, Value::list([Value::Record(op)]));
        let r = w.ask(w8);
        assert_ne!(r.uint(0).unwrap(), 0, "{r}");
    }
    assert_eq!(nodes_of(&mut w, &space).len(), 2);

    // left as a program's space is, on the person's yes, and told gone
    told_name(&mut told, &space, "Suppers");
    w.send(leave(&space));
    let q = say(&ana, true, json!({}));
    assert_eq!(q["asks"], "leave", "{q}");
    assert!(left(&w.recv()));
    told_gone(&mut told, &space);
    assert_eq!(names_of(&mut w), ["Lunches"]);
}

/// Trial step 1 of `proposals/light-applications.md`: Ben has Cardinal and no
/// program at all. Ana's cookbook is offered him; he takes it, and reads a
/// recipe in it, as she had it look, within ten seconds and asked nothing.
/// Ana's program and his window then work on it at once, and it looks the
/// same after a succession.
#[test]
fn a_friend_with_no_program_joins_and_reads_a_recipe() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    let cy = person(root.path(), "cy");
    meet(&ana, &ben);
    meet_as(&ana, "Ana", &cy, "Cy");
    let (doc, app) = cookbook("Recipes");
    let look = worn(&doc, RECIPES);
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    pa.send(new_with(app, "Suppers", Some(&look)));
    say(&ana, true, json!({}));
    let r = pa.recv();
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let list = r.bytes(2).unwrap().to_vec();
    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 2_000_000);
    cooked(&mut pa, &list, "Pie", Some(&photo));
    let id = id_in(&row(&ana, LISTS, "Recipes", true), "Suppers");
    pa.send(Record::new().with(0, 11u64).with(1, list.clone()));
    say(
        &ana,
        true,
        json!({"people": ["Ben", "Cy"], "role": "writer"}),
    );
    assert_eq!(pa.recv().uint(0).unwrap(), 0);

    wait("ben is offered it", 60, || {
        let v = ask(&ben, &json!({"cmd": "app-offers"}));
        v["offers"][0]["sentence"] == "The dishes you cook."
    });
    let mut w = window(&ben);
    assert!(w.spaces().is_empty(), "offered is not taken");
    let mut told = window(&ben);
    assert_eq!(told.ask(Record::new().with(0, 2u64)).uint(0).unwrap(), 0);

    // Join
    let began = std::time::Instant::now();
    ask(&ben, &json!({"cmd": "app-join", "space": id}));
    let ev = told.recv();
    let blist = ev.bytes(1).unwrap().to_vec();
    assert_eq!(hex(&blist), id.as_str().unwrap()[..32]);
    let mut pie = Vec::new();
    wait("the recipe is there", 60, || {
        let all = nodes_of(&mut w, &blist);
        pie = all.first().map_or(vec![], |n| n.bytes(1).unwrap().to_vec());
        all.len() == 2
    });
    assert_eq!(shown(&mut w, &blist, None), ["Pie"]);
    assert_eq!(shown(&mut w, &blist, Some(&pie)), ["Pie", "Make Pie"]);
    let photo = field_of(&nodes_of(&mut w, &blist)[0], 2).unwrap();
    let out = root.path().join("ben.jpg");
    let get = Record::new()
        .with(0, 10u64)
        .with(1, blist.clone())
        .with(2, photo)
        .with(3, out.to_str().unwrap());
    let r = w.ask(get);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let took = began.elapsed();
    assert_eq!(std::fs::read(&out).unwrap(), bytes);
    println!("Join to a recipe with its photo: {took:?}");
    assert!(took.as_secs() < 10, "{took:?}");
    assert!(asked_now(&ben).is_empty());
    // whose recipe it is, is the contact it is
    let ana_is = ask(&ben, &json!({"cmd": "contacts"}));
    let by = nodes_of(&mut w, &blist)[0].bytes(8).unwrap().to_vec();
    assert_eq!(by.len(), 16);
    assert!(ana_is.to_string().contains(&hex(&by[..8])), "{ana_is}");

    // each writes, and the other sees it
    cooked(&mut window(&ben), &blist, "Bread", None);
    wait("ana's program has bread", 60, || {
        recipes_in(&mut pa, &list) == ["Pie", "Bread"]
    });
    cooked(&mut pa, &list, "Soup", None);
    wait("ben's window has soup", 60, || {
        recipes_in(&mut w, &blist) == ["Pie", "Bread", "Soup"]
    });

    // the look for everyone is ana's to change, by her program or her window
    let calm = worn(
        &doc,
        r#"{"home": {"each": "recipe", "show": {"as": "body", "text": "name"}}}"#,
    );
    let r = look_at(&mut w, &blist);
    assert!(r.get(5).is_none(), "{r}");
    let r = set_look(&mut w, &blist, &calm);
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");
    assert!(r.text(1).unwrap().contains("only its owner"), "{r}");
    assert_eq!(look_at(&mut pa, &list).opt_bool(5).unwrap(), Some(true));
    let r = set_look(&mut pa, &list, &calm[1..]);
    assert_eq!(r.uint(0).unwrap(), 1, "{r}");
    let r = set_look(&mut pa, &list, &calm);
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    wait("ben's window has the new look", 60, || {
        look_at(&mut w, &blist).bytes(3).unwrap() == calm
    });
    let look = calm;

    // Cy taken out: the space goes on in another, and its look with it
    wait("ana sees them both", 60, || pa.members(&list).len() == 3);
    let hc = pa.member(&list, "Cy");
    pa.send(
        Record::new()
            .with(0, 12u64)
            .with(1, list.clone())
            .with(2, hc),
    );
    say(&ana, true, json!({}));
    let r = pa.recv();
    assert_eq!(r.opt_bool(2).unwrap(), Some(true), "{r}");
    let next = r.bytes(3).unwrap().to_vec();
    assert_eq!(look_at(&mut pa, &next).bytes(3).unwrap(), look);
    let mut now = Vec::new();
    wait("ben follows", 60, || {
        let all = w.spaces();
        now = all.first().map_or(vec![], |s| s.0.clone());
        all.len() == 1 && now != blist
    });
    assert_eq!(look_at(&mut w, &now).bytes(3).unwrap(), look);
    assert_eq!(recipes_in(&mut w, &now), ["Pie", "Bread", "Soup"]);
}

/// What somebody who means harm puts in a shared space hurts no window: a
/// look that is none is said to be, the things in it are there, and what the
/// document has no kind for is not written.
#[test]
fn a_broken_look_is_told_of_and_the_space_opens() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let mut w = window(&ana);
    let (doc, app) = cookbook("Recipes");
    let look = worn(&doc, RECIPES);
    let docs = Value::list([Value::from(doc.clone())]);
    let r = w.ask(Record::new().with(0, 1u64).with(1, "W").with(2, docs));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let r = w.ask(new_with(app, "Suppers", Some(&look)));
    let space = r.bytes(2).unwrap().to_vec();
    cooked(&mut w, &space, "Pie", None);

    // whatever is given as a document or a look is refused or taken, and
    // the service goes on
    let mut n = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move |most: usize| {
        n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (n >> 33) as usize % most
    };
    let mut c = Client::connect(&ana.socket()).unwrap();
    let mut taken = [0, 0];
    for i in 0..3000 {
        let (mut d, mut l) = (doc.clone(), look.clone());
        let hit = if i % 2 == 0 { &mut d } else { &mut l };
        for _ in 0..=next(3) {
            let at = next(hit.len());
            match next(3) {
                0 => hit[at] = next(256) as u8,
                1 => hit.truncate(at.max(1)),
                _ => hit.insert(at, next(256) as u8),
            }
        }
        let ask = Record::new().with(0, 247u64).with(1, d).with(2, l);
        c.send_raw(&ask.encode()).unwrap();
        let r = Record::decode(&c.recv_raw().unwrap().unwrap()).unwrap();
        taken[usize::from(r.uint(0).unwrap() == 0)] += 1;
    }
    println!("refused and taken: {taken:?}");
    assert!(taken[0] > 1000 && taken[1] > 10, "{taken:?}");
    for _ in 0..300 {
        let junk: Vec<u8> = (0..next(400)).map(|_| next(256) as u8).collect();
        let r = checked(&ana, &junk, Some(&junk));
        assert_ne!(r.uint(0).unwrap(), 0, "{r}");
        let r = w.ask(new_with(app, "Junk", Some(&junk)));
        assert_ne!(r.uint(0).unwrap(), 0, "{r}");
    }
    assert_eq!(names_of(&mut w), ["Suppers"]);
    assert_eq!(shown(&mut w, &space, None), ["Pie"]);
}

/// A list from before looks had a node of their own keeps its look among its
/// things, by its document. The program for lists and the person's window
/// have it open at once: nothing is moved and nobody is asked again.
#[test]
fn a_list_from_before_is_open_in_both() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let shopping = look::library().swap_remove(0);
    let kind = shopping.doc.named("look").unwrap().kind;
    let doc = shopping.encoded;
    let app = cardinal_space::application::name_of(&doc);
    let mut p = Prog::new(&ana, LISTS, &[&doc]);
    let list = start(&ana, &mut p, app, "Groceries");
    let calm = shopping.looks[2].1;
    let look = Record::new().with(1, calm);
    let milk = || Record::new().with(1, "Milk");
    let ops = vec![create(kind, [0u8; 16], look), create(1, [0u8; 16], milk())];
    wrote(&mut p, &list, ops);

    let mut w = window(&ana);
    let row = space_row(&mut w, "Groceries");
    assert_eq!(row.text(9).unwrap(), "Shopping list");
    let there = row.bytes(1).unwrap().to_vec();
    assert_ne!(there, list, "a program's handle is its own");
    let r = look_at(&mut w, &there);
    assert_eq!(r.bytes(2).unwrap(), doc);
    assert_eq!(r.bytes(3).unwrap(), worn(&doc, calm), "{r}");
    let looks = |p: &mut Prog, space: &[u8]| -> Vec<String> {
        let all = nodes_of(p, space).into_iter();
        let looks = all.filter(|n| n.uint(2).unwrap() == kind);
        looks
            .map(|n| field_of(&n, 1).unwrap().as_text().unwrap().to_owned())
            .collect()
    };
    assert_eq!(looks(&mut w, &there), [calm]);
    // given another in the window, the program has it where it looks
    let shop = shopping.looks[1].1;
    let r = set_look(&mut w, &there, &worn(&doc, shop));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    assert_eq!(looks(&mut p, &list), [shop], "by its own words");
    // and one that is none is said to be
    let bad = Record::new().with(1, "not a look");
    wrote(&mut p, &list, vec![create(kind, [0u8; 16], bad)]);
    let r = look_at(&mut w, &there);
    assert!(r.get(3).is_none() && r.get(4).is_some(), "{r}");

    // each ticks what the other added
    let eggs = Record::new().with(1, "Eggs");
    let eggs = wrote(&mut w, &there, vec![create(1, [0u8; 16], eggs)]).remove(0);
    let got = shopping
        .doc
        .named("item")
        .unwrap()
        .field("got")
        .unwrap()
        .key;
    let tick = |id: &[u8]| {
        Record::new()
            .with(0, 33u64)
            .with(1, id.to_vec())
            .with(2, got)
            .with(3, true)
    };
    wrote(&mut p, &list, vec![tick(&eggs)]);
    let milk = nodes_of(&mut w, &there).into_iter();
    let mut milk = milk.filter(|n| field_of(n, 1).unwrap().as_text() == Some("Milk"));
    let milk = milk.next().unwrap().bytes(1).unwrap().to_vec();
    wrote(&mut w, &there, vec![tick(&milk)]);
    for (p, space) in [(&mut w, &there), (&mut p, &list)] {
        let all = nodes_of(p, space);
        let ticked = all.iter().filter(|n| field_of(n, got).is_some());
        assert_eq!(ticked.count(), 2);
    }
    assert!(asked_now(&ana).is_empty());
}

/// A space handed on keeps the look it had: whoever has it now writes it
/// again as their own in the space it goes on in, and may give it another.
#[test]
fn a_space_handed_on_keeps_its_look() {
    let root = tempfile::tempdir().unwrap();
    let ana = person(root.path(), "ana");
    let ben = person(root.path(), "ben");
    meet(&ana, &ben);
    let (doc, app) = cookbook("Recipes");
    let look = worn(&doc, RECIPES);
    let mut a = window(&ana);
    let docs = Value::list([Value::from(doc.clone())]);
    let r = a.ask(Record::new().with(0, 1u64).with(1, "W").with(2, docs));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let r = a.ask(new_with(app, "Suppers", Some(&look)));
    let space = r.bytes(2).unwrap().to_vec();
    share_with(&ana, &mut a, &space, &["Ben"], "writer");
    let mut offer = Json::Null;
    wait("ben is offered it", 60, || {
        offer = ask(&ben, &json!({"cmd": "app-offers"}))["offers"][0].clone();
        !offer.is_null()
    });
    ask(&ben, &json!({"cmd": "app-join", "space": offer["space"]}));
    let mut b = window(&ben);
    wait("ben has it", 60, || b.spaces().len() == 1);
    let his = b.space("Suppers");
    wait("ana sees him in it", 60, || a.members(&space).len() == 2);

    let to = a.member(&space, "Ben");
    let hand = Record::new().with(0, 16u64).with(1, space.clone());
    a.send(hand.with(2, to));
    say(&ana, true, json!({}));
    assert_eq!(a.recv().uint(0).unwrap(), 0);
    wait("ben is asked to take it on", 60, || {
        let taken = ask(&ben, &json!({"cmd": "app-taken"}))["taken"].clone();
        taken[0]["take_on_from"] == "Ana"
    });
    let old = ask(&ben, &json!({"cmd": "app-taken"}))["taken"][0]["space"].clone();
    ask(
        &ben,
        &json!({"cmd": "app-take-on", "space": old, "yes": true}),
    );
    let mut now = Vec::new();
    wait("ben has the one after it", 90, || {
        now = b.spaces().first().map_or(vec![], |s| s.0.clone());
        !now.is_empty() && now != his && b.members(&now).iter().any(|m| m.3 && m.2 == "owner")
    });
    let r = look_at(&mut b, &now);
    assert_eq!(r.bytes(3).unwrap(), look, "{r}");
    assert_eq!(r.opt_bool(5).unwrap(), Some(true));
    let plain = worn(&doc, r#"{"home": {"space": "name"}}"#);
    assert_eq!(set_look(&mut b, &now, &plain).uint(0).unwrap(), 0);
    assert_eq!(look_at(&mut b, &now).bytes(3).unwrap(), plain);
}

// ---- D385: lists sorted for oneself ----

/// An order of one's own over things and groups of kind 1.
fn order(things: &[[u8; 16]], groups: &[&str]) -> Record {
    let one = |r: Record| Value::list([Value::Record(r)]);
    let of = Record::new()
        .with(1, 1u64)
        .with(2, Value::list(groups.iter().map(|g| Value::from(*g))));
    let kind = Record::new()
        .with(1, 1u64)
        .with(2, Value::list(things.iter().map(|t| Value::from(*t))));
    let kind = match groups.is_empty() {
        true => kind,
        false => kind.with(3, one(of)),
    };
    Record::new().with(1, one(kind))
}

/// Which way the person has a space's lists stand, and their order.
type Stand = (Option<u64>, Option<Record>);

fn stand(p: &mut Prog, space: &[u8]) -> Stand {
    let r = p.ask(Record::new().with(0, 22u64).with(1, space.to_vec()));
    assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    let order = r.opt_record(3).unwrap().cloned();
    (r.opt_uint(2).unwrap(), order)
}

fn set_stand(p: &mut Prog, space: &[u8], sort: Option<u64>, order: Option<Record>) -> Record {
    let r = Record::new().with(0, 23u64).with(1, space.to_vec());
    let order = order.map(Value::Record);
    p.ask(r.with_opt(2, sort).with_opt(3, order))
}

/// Ana has a list stand her own way on both her devices, and after a restart;
/// set on both while they are apart, the later counts on both. Ben, who may only
/// read it, has it stand his. Neither writes anything in the list, neither
/// hears of the other's, and a program hears of none and can set none.
#[test]
fn a_list_stands_as_each_person_has_it_and_nothing_is_written_in_it() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let mut laptop = bridged_device(root.path(), "laptop");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    pair(&ana, &laptop);
    let (doc, app) = application("Shopping");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let list = start(&ana, &mut pa, app, "List");
    write_note(&mut pa, &list, "milk");
    share_with_ben(&ana, &mut pa, &list, "reader");
    take_offers(&ben, 1);
    let (mut wa, mut wl, mut wb) = (window(&ana), window(&laptop), window(&ben));
    wait("all have it", 90, || {
        [&mut wa, &mut wl, &mut wb].into_iter().all(|w| {
            let there = w.spaces().into_iter().find(|s| s.1 == "List");
            there.is_some_and(|(s, _)| notes_in(w, &s) == 1)
        })
    });
    let (sa, sl, sb) = (wa.space("List"), wl.space("List"), wb.space("List"));
    let seqs = |ws: [(&mut Prog, &[u8]); 3]| {
        ws.map(|(w, s)| {
            let r = w.ask(Record::new().with(0, 7u64).with(1, s.to_vec()));
            r.uint(3).unwrap()
        })
    };
    std::thread::sleep(Duration::from_secs(2));
    let was = seqs([(&mut wa, &sa), (&mut wl, &sl), (&mut wb, &sb)]);

    // a program is told of no such request, and has none
    let docs = Value::list([Value::from(doc.clone())]);
    let hello = |docs| Record::new().with(0, 1u64).with(1, "W").with(2, docs);
    let takes = |p: &mut Prog| {
        let r = p.ask(hello(docs.clone()));
        let all = r.list(9).unwrap().iter();
        all.filter_map(Value::as_uint).filter(|n| *n > 21).count()
    };
    assert_eq!((takes(&mut pa), takes(&mut wa)), (0, 2));
    let r = pa.ask(Record::new().with(0, 22u64).with(1, list.clone()));
    assert_eq!(r.uint(0).unwrap(), 3, "{r}");
    let r = set_stand(&mut pa, &list, Some(1), None);
    assert_eq!(r.uint(0).unwrap(), 3, "{r}");

    // as everyone has it, until she says otherwise; and that leaves no word
    let ok = |r: Record| assert_eq!(r.uint(0).unwrap(), 0, "{r}");
    ok(set_stand(&mut wa, &sa, Some(0), None));
    assert_eq!(stand(&mut wa, &sa), (None, None));
    let mut told = window(&laptop);
    ok(told.ask(Record::new().with(0, 2u64)));
    while told.recv_within(2).is_some() {}
    let mut others = window(&ben);
    ok(others.ask(Record::new().with(0, 2u64)));
    while others.recv_within(2).is_some() {}
    let mut program = watching_gone(&ana, LISTS, &doc);
    while program.recv_within(2).is_some() {}

    let mine = order(&[[2; 16], [1; 16]], &["Tins", "Bread"]);
    ok(set_stand(&mut wa, &sa, Some(2), Some(mine.clone())));
    let hers = (Some(2), Some(mine.clone()));
    assert_eq!(stand(&mut wa, &sa), hers);
    let ev = told.recv();
    assert_eq!((ev.uint(0), ev.bytes(1)), (Ok(1), Ok(&sl[..])), "{ev}");
    wait("it follows her", 60, || stand(&mut wl, &sl) == hers);
    let his = order(&[[1; 16]], &[]);
    ok(set_stand(&mut wb, &sb, Some(1), Some(his.clone())));
    assert_eq!(stand(&mut wb, &sb), (Some(1), Some(his)));
    assert_eq!(stand(&mut wa, &sa), hers);
    // his own window is told of his, and of nothing else
    assert_eq!(others.recv().uint(0).unwrap(), 1);
    assert_eq!(others.recv_within(3), None);
    assert_eq!(program.recv_within(1), None);
    let now = seqs([(&mut wa, &sa), (&mut wl, &sl), (&mut wb, &sb)]);
    assert_eq!(now, was, "nothing of it is in the list");

    // what is no order is not kept, nor one longer than it may be
    let twice = order(&[[1; 16], [1; 16]], &[]);
    let r = set_stand(&mut wa, &sa, None, Some(twice));
    assert_eq!(r.uint(0).unwrap(), 2, "{r}");
    let ids = |n: u32| -> Vec<[u8; 16]> {
        let id = |i: u32| [i.to_be_bytes(); 4].concat().try_into().unwrap();
        (0..n).map(id).collect()
    };
    let r = set_stand(&mut wa, &sa, None, Some(order(&ids(4000), &[])));
    assert_eq!(r.uint(0).unwrap(), 4, "{r}");
    assert_eq!(stand(&mut wa, &sa), hers);
    let long = order(&ids(3600), &["Tins"]);
    ok(set_stand(&mut wa, &sa, None, Some(long.clone())));
    wait("a long one follows too", 60, || {
        stand(&mut wl, &sl) == (Some(2), Some(long.clone()))
    });

    // apart, each has their own; together, the later
    laptop.stop();
    let first = order(&[[1; 16], [3; 16]], &["Bread"]);
    ok(set_stand(&mut wa, &sa, None, Some(first)));
    ana.stop();
    laptop.start_with(&["--no-mount"]);
    let mut wl = window(&laptop);
    let later = order(&[[3; 16], [1; 16]], &["Dairy", "Bread"]);
    ok(set_stand(&mut wl, &sl, Some(1), Some(later.clone())));
    ana.start_with(&["--no-mount"]);
    let mut wa = window(&ana);
    let both = (Some(1), Some(later));
    wait("the later counts on both", 90, || {
        stand(&mut wa, &sa) == both && stand(&mut wl, &sl) == both
    });
    // begun again: there is none, and the way it stands is as it was
    ok(set_stand(&mut wa, &sa, None, Some(Record::new())));
    wait("it is gone on both", 60, || {
        [stand(&mut wa, &sa), stand(&mut wl, &sl)] == [(Some(1), None), (Some(1), None)]
    });
}

/// A list that goes on in a successor, as when someone is made a reader, stands
/// as it did for each of its people; and what they set then is the new one's.
#[test]
fn a_list_stands_as_it_did_in_its_successor() {
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let (doc, app) = application("Shopping");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let list = start(&ana, &mut pa, app, "List");
    share_with_ben(&ana, &mut pa, &list, "writer");
    take_offers(&ben, 1);
    let (mut wa, mut wb) = (window(&ana), window(&ben));
    wait("ben has it", 60, || wb.spaces().len() == 1);
    wait("ana sees him in it", 60, || pa.members(&list).len() == 2);
    let (sa, sb) = (wa.space("List"), wb.space("List"));
    let mine = order(&[[2; 16], [1; 16]], &["Tins"]);
    let his = order(&[[1; 16], [2; 16]], &["Bread"]);
    set_stand(&mut wa, &sa, Some(2), Some(mine.clone()));
    set_stand(&mut wb, &sb, None, Some(his.clone()));

    made_a_reader(&ana, &mut pa, &list);
    let now = wa.space("List");
    assert_ne!(now, sa);
    assert_eq!(stand(&mut wa, &now), (Some(2), Some(mine.clone())));
    let mut new = sb.clone();
    wait("ben has the one after it", 90, || {
        new = wb.spaces().first().map_or(vec![], |s| s.0.clone());
        !new.is_empty() && new != sb
    });
    assert_eq!(stand(&mut wb, &new), (None, Some(his.clone())));
    // the one set now, and the other as it was
    set_stand(&mut wa, &now, Some(1), None);
    assert_eq!(stand(&mut wa, &now), (Some(1), Some(mine)));
    // taken away, that of the old one does not come back
    set_stand(&mut wb, &new, Some(1), Some(Record::new()));
    set_stand(&mut wb, &new, Some(0), None);
    assert_eq!(stand(&mut wb, &new), (Some(0), None));
}

/// What is of a kind in a space, or in one thing of it, as every window has
/// it stand: by its place, or its time where it has none, and then its id.
fn standing(p: &mut Prog, space: &[u8], kind: u64, within: &[u8]) -> Vec<(String, String)> {
    let all = nodes_of(p, space).into_iter();
    let all = all.filter(|n| n.uint(2).unwrap() == kind && n.bytes(3).unwrap() == within);
    let text = |n: &Record, key| field_of(n, key).and_then(|v| v.as_text().map(str::to_owned));
    let mut all: Vec<_> = all
        .map(|n| {
            let time = || format!("{:012x}", n.uint(9).unwrap());
            let place = text(&n, 9).unwrap_or_else(time);
            (
                place,
                n.bytes(1).unwrap().to_vec(),
                text(&n, 1).unwrap_or_default(),
            )
        })
        .collect();
    all.sort();
    all.into_iter().map(|(p, _, name)| (name, p)).collect()
}

/// Ana moves things about in a list for everyone, and has it stand another way
/// for herself. The copy Ben keeps stands as everyone sees it, steps and all,
/// and has nothing of her own way. The same list, going on in a successor when
/// he is made a reader, stands as it did on both sides, though much of it was
/// written in one instant.
#[test]
fn a_copy_and_a_successor_stand_as_the_list_does() {
    const MANY: usize = 14;
    let root = tempfile::tempdir().unwrap();
    let ana = bridged_person(root.path(), "ana");
    let ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    let (doc, app) = cookbook("Recipes");
    let mut pa = Prog::new(&ana, LISTS, &[&doc]);
    let list = start(&ana, &mut pa, app, "Suppers");
    let name = |n: String| Record::new().with(1, n);
    let mut made = Vec::new();
    for i in 0..MANY {
        let dish = create(1, [0u8; 16], name(format!("Dish {i}")));
        made.extend(wrote(&mut pa, &list, vec![dish]));
    }
    // these in one instant, in the order they are numbered by a place
    let step = |i: usize| {
        let f = name(format!("Step {i}")).with(9, format!("{:02x}8", MANY - i));
        create(2, made[4].clone(), f)
    };
    wrote(&mut pa, &list, (0..MANY).map(step).collect());
    let put = |n: &[u8], p: &str| {
        let set = Record::new().with(0, 33u64).with(1, n.to_vec());
        set.with(2, 9u64).with(3, p)
    };
    let moves = vec![
        put(&made[11], "0008"),
        put(&made[1], "ff"),
        put(&made[6], "0004"),
    ];
    wrote(&mut pa, &list, moves);
    let mut wa = window(&ana);
    let hers = wa.space("Suppers");
    let own: Vec<[u8; 16]> = made
        .iter()
        .rev()
        .map(|n| n[..].try_into().unwrap())
        .collect();
    set_stand(&mut wa, &hers, Some(2), Some(order(&own, &["Tins"])));
    let was = standing(&mut wa, &hers, 1, &[0; 16]);
    let steps = standing(&mut wa, &hers, 2, &made[4]);
    let names = |all: &[(String, String)]| all.iter().map(|t| t.0.clone()).collect::<Vec<_>>();
    assert_eq!(names(&was)[..3], ["Dish 6", "Dish 11", "Dish 0"]);
    assert_eq!(names(&steps)[0], format!("Step {}", MANY - 1));

    pa.send(send_copy(&list));
    let to = listed_in(&question(&ana), "Ben");
    say(&ana, true, json!({"space": to}));
    pa.recv();
    let m = copy_came(&ben, "who", "Ana", 1);
    keep(&ben, "Ana", &m, json!({}));
    let mut wb = window(&ben);
    let his = wb.space("Suppers");
    assert_eq!(stand(&mut wb, &his), (None, None));
    let now = standing(&mut wb, &his, 1, &[0; 16]);
    assert_eq!(names(&now), names(&was));
    let all = nodes_of(&mut wb, &his);
    let dish = all
        .iter()
        .find(|n| field_of(n, 1) == Some("Dish 4".into()))
        .unwrap();
    let dish = dish.bytes(1).unwrap().to_vec();
    assert_eq!(names(&standing(&mut wb, &his, 2, &dish)), names(&steps));

    // hers goes on in another space, with him in it
    share_with_ben(&ana, &mut pa, &list, "writer");
    take_offers(&ben, 1);
    wait("ana sees him in it", 60, || pa.members(&list).len() == 2);
    made_a_reader(&ana, &mut pa, &list);
    let next = wa.space("Suppers");
    assert_ne!(next, hers);
    // the very same: places, times, and which was made first
    assert_eq!(standing(&mut wa, &next, 1, &[0; 16]), was);
    assert_eq!(standing(&mut wa, &next, 2, &made[4]), steps);
    let made_in = |p: &mut Prog, s: &[u8]| -> Vec<Vec<u8>> {
        let all = nodes_of(p, s);
        all.iter().map(|n| n.bytes(1).unwrap().to_vec()).collect()
    };
    let before = made_in(&mut wa, &next);
    assert_eq!(before[..MANY], made[..]);
    wait("ben has the one after it", 90, || {
        let all: Vec<Vec<u8>> = wb.spaces().into_iter().map(|s| s.0).collect();
        all.into_iter()
            .any(|s| s != his && made_in(&mut wb, &s) == before)
    });
}

// ---- D368, D369 and D370 together ----

/// The window's id of the list called `name`, as the approvals row has it.
fn list_id(d: &Dev, title: &str, name: &str) -> String {
    let id = id_in(&row(d, LISTS, title, true), name);
    id.as_str().unwrap().to_owned()
}

/// A list renamed on one device and deleted on the other is listed by the
/// name it had, on both, whether its nodes are there or were erased; while
/// it is deleted nothing renames it, shares it or copies it; and brought
/// back it has that name on both, where it can be renamed again.
#[test]
fn a_list_deleted_and_brought_back_keeps_its_name() {
    if !fuse_available() {
        skipping("/dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut desk = bridged_device(root.path(), "desk");
    desk.cli(&["init", "--yes", "--name", "Ana"]);
    desk.wait_mounted();
    let mut laptop = bridged_device(root.path(), "laptop");
    pair(&desk, &laptop);
    desk.stop();
    soon(&mut desk, "150");
    desk.start();
    laptop.stop();
    soon(&mut laptop, "86400000");
    laptop.start();
    let (doc, app) = application("Shopping");
    let mut pd = again(&desk, LISTS, &doc);
    let list = start(&desk, &mut pd, app, "List");
    write_note(&mut pd, &list, "milk");
    let id = list_id(&desk, "Shopping", "List");
    let mut pl = again(&laptop, LISTS, &doc);
    pl.send(wants(app));
    say(&laptop, true, json!({}));
    assert!(allowed(&pl.recv()));
    wait("the laptop holds it", 60, || names_of(&mut pl) == ["List"]);
    let llist = pl.space("List");
    let mut wd = watching_gone(&desk, LISTS, &doc);
    told_name(&mut wd, &list, "List");
    renamed(&pl.ask(rename(&llist, "Groceries")));
    told_name(&mut wd, &list, "Groceries");

    // a question about it waits on the laptop while the desk deletes it
    pl.send(Record::new().with(0, 11u64).with(1, llist.clone()));
    assert_eq!(question(&laptop)["space_name"], "Groceries");
    ask(&desk, &json!({"cmd": "app-leave", "space": id}));
    told_gone(&mut wd, &list);
    wait("the laptop hears of it", 60, || {
        deleted_on(&laptop).len() == 1
    });
    assert!(asked_now(&laptop).is_empty(), "it went with the list");
    pl.recv();
    let there = deleted_on(&laptop);
    assert_eq!(there[0]["name"], "Groceries", "{there:?}");
    assert_eq!(pl.ask(rename(&llist, "Mine")).uint(0).unwrap(), 5);
    assert_eq!(pl.ask(send_copy(&llist)).uint(0).unwrap(), 5);
    let mine = json!({"cmd": "app-rename", "space": id, "name": "Mine"});
    assert_eq!(reply(&laptop, &mine)["ok"], false);

    // the desk has erased it and the laptop, which has it, brings it back
    let folder = desk.home.join("spaces").join(&id);
    wait("the desk erases it", 60, || !folder.exists());
    assert_eq!(reply(&desk, &mine)["ok"], false);
    assert_eq!(deleted_on(&laptop)[0]["name"], "Groceries");
    let r = ask(&laptop, &json!({"cmd": "space-bring-back", "space": id}));
    assert_eq!(r["name"], "Groceries", "{r}");
    assert_eq!(names_of(&mut pl), ["Groceries"]);
    told_name(&mut wd, &list, "Groceries");
    wait("the desk has it again, by its name", 90, || {
        names_of(&mut pd) == ["Groceries"] && notes_in(&mut pd, &list) == 1
    });
    renamed(&pd.ask(rename(&list, "Food")));
    wait("and it is renamed as before", 60, || {
        names_of(&mut pl) == ["Food"]
    });

    // deleted again before either has erased it, it is the newer name
    desk.stop();
    soon(&mut desk, "86400000");
    desk.start();
    laptop.cli(&["apps", "leave", &id[..12]]);
    wait("the desk hears", 60, || deleted_on(&desk).len() == 1);
    assert_eq!(deleted_on(&desk)[0]["name"], "Food");
    desk.cli(&["apps", "bring-back", &id[..12]]);
    let mut pd = again(&desk, LISTS, &doc);
    wait("both have it back", 60, || {
        names_of(&mut pd) == ["Food"] && names_of(&mut pl) == ["Food"]
    });
}

/// The photo of the recipe called `name` in a space, as the program gets it.
fn photo_of(p: &mut Prog, space: &[u8], name: &str, at: &std::path::Path) -> Vec<u8> {
    let all = nodes_of(p, space);
    let called = |n: &&Record| field_of(n, 1).is_some_and(|v| v.as_text() == Some(name));
    let one = all.iter().find(called).unwrap();
    got_file(p, space, &field_of(one, 2).unwrap(), at)
}

/// Ana has her suppers, and twice keeps the copy that Ben sends her of the
/// one she sent him. One of those, deleted, is erased with what was stored
/// for it and with nothing else: her own, the other copy, and the messages
/// have their photos though Ben is away.
#[test]
fn a_kept_copy_is_erased_by_itself() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    ana.stop();
    soon(&mut ana, "100");
    ana.start_with(&["--no-mount"]);
    wait("the bridge listens again", 30, || bridge_of(&ana).exists());
    let (doc, app) = cookbook("Recipes");
    let mut pa = again(&ana, LISTS, &doc);
    let suppers = start(&ana, &mut pa, app, "Suppers");
    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 700_000);
    cooked(&mut pa, &suppers, "Pie", Some(&photo));
    let give = |from: &Dev, p: &mut Prog, space: &[u8], to: &str| {
        p.send(send_copy(space));
        let to = listed_in(&question(from), to);
        say(from, true, json!({"space": to}));
        assert_eq!(p.recv().opt_bool(2).unwrap(), Some(true));
    };
    wait("ana may send to him", 60, || {
        pa.send(send_copy(&suppers));
        let r = pa.recv_within(2);
        if r.is_none() {
            say(&ana, false, json!({}));
            pa.recv();
        }
        r.is_none()
    });
    give(&ana, &mut pa, &suppers, "Ben");
    let m = copy_came(&ben, "who", "Ana", 1);
    keep(&ben, "Ana", &m, json!({}));
    let mut pb = Prog::new(&ben, LISTS, &[&doc]);
    pb.send(wants(app));
    say(&ben, true, json!({}));
    assert!(allowed(&pb.recv()));
    let his = pb.space("Suppers");
    give(&ben, &mut pb, &his, "Ana");
    let m = copy_came(&ana, "who", "Ben", 2);

    let blobs = ana.home.join("blobs");
    let before = folders(&ana);
    let kept = keep(&ana, "Ben", &m, json!({}));
    let first = new_folder(&ana, &before);
    assert_eq!(kept["space"], first.as_str(), "{kept}");
    // the same copy again is one of its own, where it is asked for
    let one = object_names(&blobs);
    let second = keep(&ana, "Ben", &m, json!({"new": true}));
    assert_ne!(second["space"], kept["space"], "{second}");
    let both = object_names(&blobs);
    let its_own: Vec<&String> = both.difference(&one).collect();
    assert!(its_own.len() > 1, "stored for itself: {its_own:?}");
    let second = second["space"].as_str().unwrap();
    ben.stop();

    ask(&ana, &json!({"cmd": "app-leave", "space": second}));
    let folder = ana.home.join("spaces").join(second);
    wait("it is erased", 60, || !folder.exists());
    wait("and what was stored for it", 60, || {
        let now = object_names(&blobs);
        its_own.iter().all(|o| !now.contains(*o))
    });
    // and in the looks that follow nothing else goes
    std::thread::sleep(Duration::from_secs(4));
    let now = object_names(&blobs);
    let went: Vec<&String> = one.difference(&now).collect();
    assert!(went.is_empty(), "{went:?}");
    let at = root.path().join("back.jpg");
    let left = pa.spaces();
    assert_eq!(left.len(), 2, "{left:?}");
    for (s, _) in &left {
        assert_eq!(photo_of(&mut pa, s, "Pie", &at), bytes);
    }
    // the message is a copy still, which says no more where the last one
    // kept of it is, and is kept again without asking for another
    let shown = copies(&ana, "who", "Ben").pop().unwrap();
    assert!(shown["copy"]["kept"].is_null(), "{shown}");
    let third = keep(&ana, "Ben", &m, json!({}));
    assert!(third["already"].is_null(), "{third}");
    wait("kept once more, with nobody to fetch it from", 30, || {
        pa.spaces().len() == 3
    });
    for (s, _) in pa.spaces() {
        assert_eq!(photo_of(&mut pa, &s, "Pie", &at), bytes);
    }
}

/// Ana sends a copy and erases what it was made of, before Ben has kept
/// it: what she sent is the message's, and he keeps all of it.
#[test]
fn a_copy_outlives_the_list_it_was_made_of() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = bridged_person(root.path(), "ana");
    let mut ben = bridged_person(root.path(), "ben");
    meet(&ana, &ben);
    ana.stop();
    soon(&mut ana, "100");
    ana.start_with(&["--no-mount"]);
    let (doc, app) = cookbook("Recipes");
    wait("the bridge listens again", 30, || bridge_of(&ana).exists());
    let mut pa = again(&ana, LISTS, &doc);
    let suppers = start(&ana, &mut pa, app, "Suppers");
    let id = list_id(&ana, "Recipes", "Suppers");
    let (photo, bytes) = a_photo(&root.path().join("pie.jpg"), 900_000);
    let pie = cooked(&mut pa, &suppers, "Pie", Some(&photo));
    wait("ben is there to send to", 60, || {
        ask(&ana, &json!({"cmd": "contacts"}))["contacts"]
            .as_array()
            .is_some_and(|all| !all.is_empty())
    });
    // while he is away, so that only what she keeps for him can be had
    ben.stop();
    for ask in [
        send_copy(&suppers),
        send_copy(&suppers).with(2, pie).with(3, "Pie"),
    ] {
        pa.send(ask);
        let to = listed_in(&question(&ana), "Ben");
        say(&ana, true, json!({"space": to}));
        assert_eq!(pa.recv().opt_bool(2).unwrap(), Some(true));
    }
    pa.send(leave(&suppers));
    say(&ana, true, json!({}));
    assert!(left(&pa.recv()));
    let folder = ana.home.join("spaces").join(&id);
    wait("ana's is erased", 60, || !folder.exists());
    std::thread::sleep(Duration::from_secs(4));

    ben.start_with(&["--no-mount"]);
    let whole = copy_came(&ben, "who", "Ana", 1);
    let one = copy_came(&ben, "who", "Ana", 2);
    let kept = keep(&ben, "Ana", &whole, json!({}));
    wait("the bridge listens again", 30, || bridge_of(&ben).exists());
    let mut pb = again(&ben, LISTS, &doc);
    pb.send(wants(app));
    say(&ben, true, json!({}));
    assert!(allowed(&pb.recv()));
    let his = pb.space("Suppers");
    let at = root.path().join("back.jpg");
    assert_eq!(photo_of(&mut pb, &his, "Pie", &at), bytes);

    // the one recipe cannot go into a list he has deleted, though his
    // window still names it; with no list left it is one of its own
    let into = json!({"cmd": "copy-keep", "space": "Ana", "message": one["id"],
                      "into": kept["space"]});
    ask(&ben, &json!({"cmd": "app-leave", "space": kept["space"]}));
    let no = reply(&ben, &into);
    assert_eq!(no["ok"], false, "{no}");
    assert!(copies(&ben, "who", "Ana")[1]["copy"]["kept"].is_null());
    let apart = keep(&ben, "Ana", &one, json!({}));
    assert_ne!(apart["space"], kept["space"]);
    let r = ask(
        &ben,
        &json!({"cmd": "space-bring-back", "space": kept["space"]}),
    );
    assert_eq!(r["name"], "Suppers", "{r}");
    assert_eq!(recipes_in(&mut pb, &his), ["Pie"], "nothing was added");
}
