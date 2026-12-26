//! A delivery token in the hands of someone who means harm: a client of its
//! own, with the real token, against a real host over real sockets, doing
//! what an honest device never would.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cardinal_contact::{ContactMessage, EndpointAddr, Invitation};
use cardinal_crypto::{derive, HybridKeyPair, Purpose};
use cardinal_encoding::{Record, Value};
use cardinal_link::{
    Bind, CarrierKind, Endpoint, EndpointConfig, LocalIdentity, MemoryDirectory, Priority,
    SecretEntry, Service, Session, Target,
};
use cardinal_sync::{BlobItem, BlobReply, BlobRequest, Body, MemSet, Message, Symbols};
use cardinald::keys::Keys;
use cardinald::mailbox::TOKEN_SESSIONS;
use common::*;
use tokio::io::AsyncWriteExt;

const ERROR: u64 = 0;
const NOT_PERMITTED: u64 = 1;
const DEPOSIT: u64 = 1;
const FETCH: u64 = 2;
const REGISTER: u64 = 4;
const REVOKE: u64 = 5;
const USAGE: u64 = 6;

fn hosted(root: &std::path::Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    d.start();
    d.cli(&["init", "--yes", "--name", name]);
    d.wait_mounted();
    let at = format!("127.0.0.1:{}", d.port);
    d.cli(&["host", "--address", &at]);
    d
}

/// A host, and the token someone was given for it.
struct Their {
    addr: SocketAddr,
    host: [u8; 32],
    token: [u8; 16],
}

/// Bo accepts Ana's invitation, and what Bo was given is read off Ana's disk.
fn given_a_token(ana: &Dev, bo: &Dev) -> Their {
    let at = format!("127.0.0.1:{}", ana.port);
    let args = ["invite", "--address", &at, "--name", "Ana", "--hosts-only"];
    let code = ana.cli(&args).trim().to_owned();
    bo.cli(&["accept", &code, "--hosts-only"]);
    wait("ana lists bo", 20, || ana.cli(&["contacts"]).contains("bo"));

    let state = std::fs::read(ana.home.join("mailbox/state.json")).unwrap();
    let state: serde_json::Value = serde_json::from_slice(&state).unwrap();
    let token = state["active"][0].as_str().unwrap();
    let sheet = ana.cli(&["recovery", "sheet"]);
    let key = sheet.lines().find(|l| l.contains("Key:")).unwrap();
    let key = key.split_whitespace().last().unwrap();
    Their {
        addr: at.parse().unwrap(),
        host: cardinald::host::read_sheet_key(key).unwrap(),
        token: unhex(token),
    }
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let byte = |i: usize| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    std::array::from_fn(byte)
}

/// The id of something in a blob store, which keeps them by id.
fn a_chunk(dir: &std::path::Path) -> [u8; 32] {
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().is_dir() {
                dirs.push(e.path());
            } else if name.len() == 64 {
                return unhex(&name);
            }
        }
    }
    panic!("no chunk in {}", dir.display());
}

fn spaces(d: &Dev) -> Vec<[u8; 32]> {
    let dir = std::fs::read_dir(d.home.join("spaces")).unwrap();
    let names = dir.flatten().map(|e| e.file_name());
    names.map(|n| unhex(n.to_str().unwrap())).collect()
}

/// Opens a session with the token, as someone new each time.
async fn open(t: &Their, identity: Option<LocalIdentity>) -> Option<(Endpoint, Session)> {
    open_with(t, Arc::new(HybridKeyPair::generate()), identity).await
}

/// Opens a session with the token from a device with the link key `key`.
async fn open_with(
    t: &Their,
    key: Arc<HybridKeyPair>,
    identity: Option<LocalIdentity>,
) -> Option<(Endpoint, Session)> {
    let mut config = EndpointConfig::new(key, MemoryDirectory::new());
    config.identity = identity;
    config.connect_timeout = Duration::from_secs(3);
    let bind = Bind {
        udp: Some("127.0.0.1:0".parse().unwrap()),
        tcp: None,
    };
    let endpoint = Endpoint::bind(config, bind).await.unwrap();
    let secret = derive(Purpose::Token, &t.token);
    let target = Target::invitation(t.addr, CarrierKind::Udp, t.host, &secret[..]);
    let session = endpoint.connect(target).await.ok()?;
    Some((endpoint, session))
}

/// One request, and its reply if there is one.
async fn ask(s: &Session, service: Service, ask: Record) -> Option<Record> {
    let exchange = async {
        let mut st = s.open_stream(service, Priority::Interactive).ok()?;
        st.send_message(&Value::Record(ask)).await.ok()?;
        st.shutdown().await.ok()?;
        let v = st.recv_message_max(1 << 20).await.ok()??;
        v.as_record().cloned()
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .ok()?
}

fn not_permitted(reply: Option<Record>) -> bool {
    reply.is_some_and(|r| {
        r.get(0).and_then(Value::as_uint) == Some(ERROR)
            && r.get(1).and_then(Value::as_uint) == Some(NOT_PERMITTED)
    })
}

/// What a reconcile says the host has and `have` lacks. Silence is how a device
/// refuses, so a wait that runs out counts as nothing.
async fn reconcile(s: &Session, label: [u8; 32], have: MemSet) -> Vec<[u8; 32]> {
    reconcile_within(s, label, have, Duration::from_secs(3)).await
}

/// The same, for what must be answered: a busy machine can take this long.
async fn reconcile_within(
    s: &Session,
    label: [u8; 32],
    have: MemSet,
    wait: Duration,
) -> Vec<[u8; 32]> {
    let mut st = s.open_stream(Service::SYNC, Priority::Interactive).unwrap();
    sync_peer::open(&mut st, label, have, wait).await
}

#[test]
fn a_token_opens_its_own_space_and_nothing_else() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    let private_file: Vec<u8> = (0..3_000_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(ana.p("private.bin"), &private_file).unwrap();
    ana.cli(&["flush"]);
    let t = given_a_token(&ana, &bo);
    let chunk = a_chunk(&ana.home.join("blobs"));
    let theirs = spaces(&bo);
    let (shared, private): (Vec<_>, Vec<_>) =
        spaces(&ana).into_iter().partition(|s| theirs.contains(s));
    assert_eq!(shared.len(), 1, "one space between them");
    assert!(!private.is_empty());
    let shared = shared[0];

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = open(&t, None).await.expect("a good token opens");

        // A token is a ticket to be heard (D150): with no device proof,
        // the owner's identity log alone, and not the space it was given
        // in, which is served to a current member's device only (below).
        let log = cardinal_sync::identity_log_label(&other_person(&bo));
        let own = reconcile_within(&s, log, MemSet::new(), Duration::from_secs(30)).await;
        assert!(!own.is_empty());
        let space = reconcile(&s, shared, MemSet::new()).await;
        assert!(
            space.is_empty(),
            "the space for someone who names no member"
        );
        for label in &private {
            let wanted = reconcile(&s, *label, MemSet::new()).await;
            assert!(wanted.is_empty(), "read a private space");
        }

        // Having something the host lacks does not make it ask for that.
        let mut offered = MemSet::new();
        offered.insert([9; 32]);
        reconcile(&s, shared, offered).await;
        let asked = tokio::time::timeout(Duration::from_secs(2), s.accept_stream()).await;
        assert!(asked.is_err(), "the host asked a token holder for objects");

        // Nor does pushing it.
        let push = Message::Objects {
            label: shared,
            objects: vec![b"not an entry".to_vec()],
        };
        ask(&s, Service::SYNC, push.to_record()).await;

        // What only the owner may do.
        let fetch = Record::new().with(0, FETCH).with(1, 0u64);
        assert!(not_permitted(ask(&s, Service::MAILBOX, fetch).await));
        let list = Value::list([Value::Record(Record::new().with(1, [5u8; 16]))]);
        let register = Record::new().with(0, REGISTER).with(1, list);
        assert!(not_permitted(ask(&s, Service::MAILBOX, register).await));
        let list = Value::list([Value::from(t.token)]);
        let revoke = Record::new().with(0, REVOKE).with(1, list);
        assert!(not_permitted(ask(&s, Service::MAILBOX, revoke).await));

        // What only a person's own devices may ask for.
        let rendezvous = Record::new().with(0, 2u64).with(2, [1u8; 32]);
        assert!(not_permitted(
            ask(&s, Service::RENDEZVOUS, rendezvous).await
        ));
        let relay = Record::new().with(0, 1u64).with(2, [1u8; 32]);
        assert!(not_permitted(ask(&s, Service::RELAY, relay).await));
        let storage = Record::new().with(0, 2u64);
        assert!(ask(&s, Service::STORAGE, storage)
            .await
            .is_none_or(|r| { r.get(0).and_then(Value::as_uint) == Some(ERROR) }));
        let wanted = BlobRequest { ids: vec![chunk] };
        let mut blob = s.open_stream(Service::BLOB, Priority::Interactive).unwrap();
        blob.send_message_bytes(&wanted.encode()).await.unwrap();
        let _ = blob.shutdown().await;
        let got = tokio::time::timeout(Duration::from_secs(3), blob.recv_message_max(1 << 24));
        assert!(
            !matches!(got.await, Ok(Ok(Some(_)))),
            "read a private chunk"
        );
        let hello = Record::new().with(0, 1u64).with(1, [1u8; 32]).with(2, "x");
        assert!(ask(&s, Service::CONTACT, hello).await.is_none());

        // A deposit is what it may do, under this token and no other: of
        // an envelope's size, whatever it holds (D189), and of no other.
        let envelope = vec![7u8; 3141];
        let deposit = Record::new().with(0, DEPOSIT).with(1, t.token);
        let left = deposit.clone().with(2, &envelope[..]);
        let reply = ask(&s, Service::MAILBOX, left).await.unwrap();
        assert_eq!(reply.get(0).and_then(Value::as_uint), Some(DEPOSIT));
        let short = deposit.clone().with(2, &b"not an envelope"[..]);
        let reply = ask(&s, Service::MAILBOX, short).await.unwrap();
        assert_eq!(reply.get(0).and_then(Value::as_uint), Some(ERROR));
        assert_eq!(reply.get(1).and_then(Value::as_uint), Some(4));
        let other = Record::new().with(0, DEPOSIT).with(1, [5u8; 16]);
        let other = other.with(2, &envelope[..]);
        assert!(not_permitted(ask(&s, Service::MAILBOX, other).await));

        // More than it may send is refused, and the rest of the session goes on.
        let mut long = s.open_stream(Service::SYNC, Priority::Interactive).unwrap();
        let huge = Value::from(vec![0u8; 1 << 20]);
        let _ = tokio::time::timeout(Duration::from_secs(2), long.send_message(&huge)).await;
        let usage = Record::new().with(0, USAGE);
        assert!(not_permitted(ask(&s, Service::MAILBOX, usage).await));
    });

    assert!(
        !ana.log().contains("bad object"),
        "a host took objects from a token holder: {}",
        ana.log()
    );
    // What was left that is no envelope is dropped, and holds nothing up.
    bo.cli(&["say", "Ana", "still here"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("still here")
    });

    // Bo's own device, its proof naming him, a member, is served the space
    // with the token (D150).
    let keys = Keys::load_or_create(&bo.home.join("device.key")).unwrap();
    let him = LocalIdentity {
        identity: other_person(&ana),
        signing_key: keys.key(),
    };
    bo.stop();
    rt.block_on(async {
        let (_endpoint, s) = open_with(&t, keys.link.clone(), Some(him))
            .await
            .expect("a good token opens");
        let space = reconcile_within(&s, shared, MemSet::new(), Duration::from_secs(30)).await;
        assert!(
            !space.is_empty(),
            "a member's device is not served the space"
        );
        for label in &private {
            let wanted = reconcile(&s, *label, MemSet::new()).await;
            assert!(wanted.is_empty(), "read a private space");
        }
    });
}

#[test]
fn one_token_holds_only_so_many_sessions() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let t = given_a_token(&ana, &bo);

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let mut open_ones = Vec::new();
        for _ in 0..TOKEN_SESSIONS + 3 {
            open_ones.extend(open(&t, None).await);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut answered = 0;
        for (_, s) in &open_ones {
            let usage = Record::new().with(0, USAGE);
            answered += usize::from(ask(s, Service::MAILBOX, usage).await.is_some());
        }
        assert_eq!(answered, TOKEN_SESSIONS);
    });
}

/// A session opened before the refusal, by someone who says who they are,
/// gets nowhere after it: not by the token, and not as an invitation.
#[test]
fn refusing_someone_ends_what_their_token_opened() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let t = given_a_token(&ana, &bo);
    let contacts_before = ana.cli(&["contacts", "--all"]).lines().count();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let someone = LocalIdentity {
            identity: [7; 32],
            signing_key: [7; 32],
        };
        let (_endpoint, s) = open(&t, Some(someone)).await.expect("a good token opens");
        let usage = Record::new().with(0, USAGE);
        assert!(ask(&s, Service::MAILBOX, usage.clone()).await.is_some());

        ana.cli(&["contact", "bo", "refuse"]);

        assert!(ask(&s, Service::MAILBOX, usage).await.is_none());
        let hello = Record::new().with(0, 1u64).with(1, [7u8; 32]).with(2, "x");
        assert!(ask(&s, Service::CONTACT, hello).await.is_none());
        assert!(
            open(&t, None).await.is_none(),
            "a revoked token still opens"
        );
    });
    let contacts = ana.cli(&["contacts", "--all"]).lines().count();
    assert_eq!(contacts, contacts_before);
}

/// Someone with a real device, who invited or accepted in the ordinary way.
fn contacts(ana: &Dev, bo: &Dev) {
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim()]);
    wait("the inviter lists them", 20, || {
        ana.cli(&["contacts"]).contains(bo.name)
    });
}

/// The identity of the one other person `d` knows.
fn other_person(d: &Dev) -> [u8; 32] {
    let mut names = std::fs::read_dir(d.home.join("others")).unwrap().flatten();
    let name = names.next().unwrap().file_name();
    let name = name.to_str().unwrap();
    unhex(name.split('.').next().unwrap())
}

/// A client of its own holding a real contact's keys: what modified software
/// could do with `who`'s standing. `who`'s daemon has to be stopped first.
struct Modified {
    keys: Keys,
    identity: [u8; 32],
    peer: Keys,
    peer_identity: [u8; 32],
    addr: SocketAddr,
}

impl Modified {
    fn of(who: &Dev, peer: &Dev) -> Modified {
        Modified {
            keys: Keys::load_or_create(&who.home.join("device.key")).unwrap(),
            identity: other_person(peer),
            peer: Keys::load_or_create(&peer.home.join("device.key")).unwrap(),
            peer_identity: other_person(who),
            addr: format!("127.0.0.1:{}", peer.port).parse().unwrap(),
        }
    }

    async fn open(&self) -> Option<(Endpoint, Session)> {
        let directory = MemoryDirectory::new();
        let link = self.peer.link.public_key();
        directory.add_device(self.peer_identity, self.peer.key(), link.clone());
        let mut config = EndpointConfig::new(self.keys.link.clone(), directory);
        config.identity = Some(LocalIdentity {
            identity: self.identity,
            signing_key: self.keys.key(),
        });
        config.connect_timeout = Duration::from_secs(3);
        let bind = Bind {
            udp: Some("127.0.0.1:0".parse().unwrap()),
            tcp: None,
        };
        let endpoint = Endpoint::bind(config, bind).await.unwrap();
        let target = Target::new(self.addr, CarrierKind::Udp, link);
        let session = endpoint.connect(target).await.ok()?;
        Some((endpoint, session))
    }
}

#[test]
fn a_contact_opens_what_they_share_and_nothing_else() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    let private_file: Vec<u8> = (0..3_000_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(ana.p("private.bin"), &private_file).unwrap();
    ana.cli(&["flush"]);
    // Taken now: a chunk of her own files, in no space she shares with bo.
    let chunk = a_chunk(&ana.home.join("blobs"));
    contacts(&ana, &bo);
    bo.cli(&["say", "Ana", "an honest word"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("an honest word")
    });
    // Something of hers that bo may fetch, so that what he may is not nothing.
    let sent = root.path().join("for-bo.bin");
    std::fs::write(&sent, vec![5u8; 300_000]).unwrap();
    let sent = sent.to_str().unwrap();
    ana.cli(&["say", "bo", "a file", "--attach", sent]);

    let theirs = spaces(&bo);
    let (shared, private): (Vec<_>, Vec<_>) =
        spaces(&ana).into_iter().partition(|s| theirs.contains(s));
    assert_eq!(shared.len(), 1, "one space between them");
    assert!(!private.is_empty());
    let shared = shared[0];
    let bo_as_modified = Modified::of(&bo, &ana);
    bo.stop();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = bo_as_modified.open().await.expect("a contact connects");

        assert!(!reconcile(&s, shared, MemSet::new()).await.is_empty());
        for label in &private {
            let wanted = reconcile(&s, *label, MemSet::new()).await;
            assert!(wanted.is_empty(), "read a private space");
        }

        // Nothing goes into a space they are not in, not even as far as
        // being looked at.
        for label in &private {
            let push = Message::Objects {
                label: *label,
                objects: vec![b"not an entry".to_vec()],
            };
            ask(&s, Service::SYNC, push.to_record()).await;
        }

        // What only the owner may do.
        let fetch = Record::new().with(0, FETCH).with(1, 0u64);
        assert!(not_permitted(ask(&s, Service::MAILBOX, fetch).await));
        let list = Value::list([Value::Record(Record::new().with(1, [5u8; 16]))]);
        let register = Record::new().with(0, REGISTER).with(1, list);
        assert!(not_permitted(ask(&s, Service::MAILBOX, register).await));
        let usage = Record::new().with(0, USAGE);
        assert!(not_permitted(ask(&s, Service::MAILBOX, usage).await));

        // What only a person's own devices may ask for.
        let rendezvous = Record::new().with(0, 2u64).with(2, [1u8; 32]);
        assert!(not_permitted(
            ask(&s, Service::RENDEZVOUS, rendezvous).await
        ));
        let relay = Record::new().with(0, 1u64).with(2, [1u8; 32]);
        assert!(not_permitted(ask(&s, Service::RELAY, relay).await));
        let storage = Record::new().with(0, 2u64);
        assert!(ask(&s, Service::STORAGE, storage)
            .await
            .is_none_or(|r| { r.get(0).and_then(Value::as_uint) == Some(ERROR) }));
        let wanted = BlobRequest { ids: vec![chunk] };
        let mut blob = s.open_stream(Service::BLOB, Priority::Interactive).unwrap();
        blob.send_message_bytes(&wanted.encode()).await.unwrap();
        let _ = blob.shutdown().await;
        let got = tokio::time::timeout(Duration::from_secs(3), blob.recv_message_max(1 << 24));
        // A chunk is served to a contact by its id alone, whatever space,
        // if any, the reference came in (`sync.md#blob-transfer`, "send this
        // file to Ben"): the id is unguessable, and the chunk useless
        // without the key in a reference.
        let Ok(Ok(Some(v))) = got.await else {
            panic!("a contact was not served a chunk by its id");
        };
        let reply = BlobReply::decode(&v.encode()).unwrap();
        let held = reply
            .items
            .iter()
            .any(|i| matches!(i, BlobItem::Held { .. }));
        assert!(held, "a contact was not served a chunk by its id");

        // An invitation is over once it is over.
        let hello = Record::new().with(0, 1u64).with(1, [1u8; 32]).with(2, "x");
        assert!(ask(&s, Service::CONTACT, hello).await.is_none());
    });
    assert!(
        !ana.log().contains("bad object"),
        "a private space looked at what a contact pushed: {}",
        ana.log()
    );

    // Being refused ends it, and nothing they hold opens it again. A host
    // answers anyone, so that a lost device can restore, and then asks for
    // proof before anything else.
    ana.cli(&["contact", "bo", "refuse"]);
    rt.block_on(async {
        if let Some((_endpoint, s)) = bo_as_modified.open().await {
            let usage = Record::new().with(0, USAGE);
            assert!(ask(&s, Service::MAILBOX, usage).await.is_none());
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(s.is_closed(), "a refused contact kept a session");
        }
    });
    assert!(ana.status()["devices"].is_array());
}

/// RSS of a running process.
fn resident(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    let kib = line.split_whitespace().nth(1).unwrap();
    kib.parse::<u64>().unwrap() * 1024
}

/// The processor time a running process has used.
fn worked(pid: u32) -> Duration {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after = stat.rsplit_once(") ").unwrap().1;
    let ticks: Vec<u64> = after
        .split(' ')
        .skip(11)
        .take(2)
        .flat_map(str::parse)
        .collect();
    // SAFETY: only asks for a setting.
    let a_second = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
    Duration::from_millis(ticks.iter().sum::<u64>() * 1000 / a_second)
}

/// Sets how many files a running process may have open, and gives what it
/// was allowed before.
fn may_open(pid: u32, files: u64) -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let which = libc::RLIMIT_NOFILE;
    // SAFETY: both limits are whole and live over the calls.
    unsafe {
        let none = std::ptr::null();
        assert_eq!(libc::prlimit(pid as i32, which, none, &mut limit), 0);
        let before = limit.rlim_cur;
        limit.rlim_cur = files;
        let none = std::ptr::null_mut();
        assert_eq!(libc::prlimit(pid as i32, which, &limit, none), 0);
        before
    }
}

/// While a device can open no more files, a program that connects to it
/// waits. The device asked for the connection again and again without a
/// pause, a whole processor's worth, for as long as that lasted.
#[test]
fn a_device_with_too_many_files_open_does_not_spin() {
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start_with(&["--no-mount"]);
    ana.cli(&["init", "--yes", "--name", "Ana"]);
    let pid = ana.child.as_ref().unwrap().id();
    let before = may_open(pid, 3);
    let programs: Vec<socket2::Socket> = ["control.sock", "control-apps.sock"]
        .iter()
        .map(|name| {
            let kind = socket2::Type::SEQPACKET;
            let s = socket2::Socket::new(socket2::Domain::UNIX, kind, None).unwrap();
            let at = socket2::SockAddr::unix(ana.home.join(name)).unwrap();
            s.connect(&at).unwrap();
            s
        })
        .collect();
    let (start, used) = (std::time::Instant::now(), worked(pid));
    // measured over a while, whatever else it does in it
    std::thread::sleep(Duration::from_secs(4));
    let (used, over) = (worked(pid) - used, start.elapsed());
    may_open(pid, before);
    eprintln!("MEASURE {used:?} of work in {over:?} with no file to open");
    assert!(used * 4 < over, "{used:?} of work in {over:?}");
    drop(programs);
    wait("it answers again", 20, || {
        ana.try_cli(&["status"]).status.success()
    });
}

/// Writes `count` messages of `claimed` bytes, each short of its end and
/// never let go, for as long as `within`.
async fn leave_unfinished(s: &Session, count: usize, claimed: usize, within: Duration) {
    let mut writers = Vec::new();
    for _ in 0..count {
        let mut st = s.open_stream(Service::SYNC, Priority::Interactive).unwrap();
        writers.push(tokio::spawn(async move {
            let mut message = Vec::new();
            cardinal_encoding::write_varint(claimed as u64, &mut message);
            message.resize(message.len() + claimed - 1024, 7);
            let _ = st.write_all(&message).await;
            std::future::pending::<()>().await;
            drop(st);
        }));
    }
    tokio::time::sleep(within).await;
    for w in writers {
        w.abort();
    }
}

/// The offers are small on purpose: this runs on a machine someone is using.
#[test]
fn a_contact_holds_only_so_much_memory() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    contacts(&ana, &bo);
    let bo_as_modified = Modified::of(&bo, &ana);
    bo.stop();
    let pid = ana.child.as_ref().unwrap().id();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = bo_as_modified.open().await.expect("a contact connects");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = resident(pid);

        // Too long to be read at all.
        leave_unfinished(&s, 96, 3 << 20, Duration::from_secs(10)).await;
        let grew = resident(pid).saturating_sub(before) >> 20;
        eprintln!("MEASURE 96 long messages, ana grew {grew} MiB");
        assert!(grew < 64, "a contact made a device hold {grew} MiB");
    });
    rt.block_on(async {
        let (_endpoint, s) = bo_as_modified.open().await.expect("a contact connects");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = s.stats().bytes_sent;

        // Short enough, on more streams than are read at once. What a device
        // has not read holds up the session's window, so this much goes.
        leave_unfinished(&s, 128, 200 << 10, Duration::from_secs(6)).await;
        let went = (s.stats().bytes_sent - before) >> 20;
        eprintln!("MEASURE 128 short messages, {went} MiB got through");
        assert!(went < 14, "{went} MiB was read of 25 MiB");
    });
    assert!(ana.status()["devices"].is_array());
}

/// A message that wants no reply.
async fn tell(s: &Session, service: Service, message: Record) {
    if let Ok(mut st) = s.open_stream(service, Priority::Interactive) {
        let _ = st.send_message(&Value::Record(message)).await;
        let _ = st.shutdown().await;
    }
}

fn log_sizes(d: &Dev) -> Vec<u64> {
    let dir = std::fs::read_dir(d.home.join("spaces")).unwrap();
    let logs = dir.flatten().map(|e| e.path().join("entries.log"));
    let mut sizes: Vec<u64> = logs
        .map(|p| std::fs::metadata(p).map_or(0, |m| m.len()))
        .collect();
    sizes.sort_unstable();
    sizes
}

/// The sizes once nothing has been written for a while.
fn quiet_log_sizes(d: &Dev) -> Vec<u64> {
    let mut was = log_sizes(d);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(1500));
        let now = log_sizes(d);
        if now == was {
            return now;
        }
        was = now;
    }
    was
}

/// Opens a session with an invitation, saying it is `claim` with a key made
/// up on the spot.
async fn open_claiming(ana: &Dev, secret: &[u8], claim: [u8; 32]) -> Option<(Endpoint, Session)> {
    let sheet = ana.cli(&["recovery", "sheet"]);
    let key = sheet.lines().find(|l| l.contains("Key:")).unwrap();
    let key = key.split_whitespace().last().unwrap();
    let host = cardinald::host::read_sheet_key(key).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{}", ana.port).parse().unwrap();

    let mut config =
        EndpointConfig::new(Arc::new(HybridKeyPair::generate()), MemoryDirectory::new());
    config.identity = Some(LocalIdentity {
        identity: claim,
        signing_key: [42; 32],
    });
    config.connect_timeout = Duration::from_secs(3);
    let bind = Bind {
        udp: Some("127.0.0.1:0".parse().unwrap()),
        tcp: None,
    };
    let endpoint = Endpoint::bind(config, bind).await.unwrap();
    let target = Target::invitation(addr, CarrierKind::Udp, host, secret);
    let session = endpoint.connect(target).await.ok()?;
    Some((endpoint, session))
}

fn a_code(ana: &Dev, also: &[&str]) -> Invitation {
    let at = format!("127.0.0.1:{}", ana.port);
    let mut args = vec!["invite", "--address", &at, "--name", "Ana"];
    args.extend(also);
    Invitation::from_text(ana.cli(&args).trim()).unwrap()
}

/// Who holds an invitation may become a contact. Whoever they say they are,
/// that is all it opens: not the inviter's spaces, not a contact's, and not
/// a place to leave anything.
#[test]
fn an_invitation_opens_nothing_else() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    std::fs::write(ana.p("private.txt"), "ana's\n").unwrap();
    ana.cli(&["flush"]);
    contacts(&ana, &bo);
    bo.cli(&["say", "Ana", "between us"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("between us")
    });
    let all = spaces(&ana);
    assert!(all.len() >= 3, "her own spaces, and the one with bo");
    let (ana_id, bo_id) = (other_person(&bo), other_person(&ana));
    // Making an invitation is itself a write in her account, so all of them
    // first: what counts is what comes after.
    let codes = [
        a_code(&ana, &[]),
        a_code(&ana, &[]),
        a_code(&ana, &[]),
        a_code(&ana, &["--hosts-only"]),
    ];
    std::thread::sleep(Duration::from_secs(1));
    let before = log_sizes(&ana);

    let attack = |rt: &tokio::runtime::Runtime, who: &str, code: Invitation, claim: [u8; 32]| {
        rt.block_on(async {
            let Some((_endpoint, s)) = open_claiming(&ana, &code.secret, claim).await else {
                return;
            };
            for label in &all {
                let wanted = reconcile(&s, *label, MemSet::new()).await;
                assert!(wanted.is_empty(), "{who} read {} entries", wanted.len());
                let junk = Message::Objects {
                    label: *label,
                    objects: vec![vec![7; 60_000]],
                };
                tell(&s, Service::SYNC, junk.to_record()).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let [as_ana, as_bo, new, hosts_only] = codes;
    attack(&rt, "someone saying they are ana", as_ana, ana_id);
    attack(&rt, "someone saying they are bo", as_bo, bo_id);
    attack(&rt, "someone new", new, [9; 32]);
    attack(&rt, "someone with a hosts-only code", hosts_only, ana_id);
    assert_eq!(log_sizes(&ana), before, "something was left in her spaces");

    // Refusal outlasts an invitation made before it. It is itself a write,
    // so what counts is what comes after.
    let spare = a_code(&ana, &[]);
    let renewed = |d: &Dev| d.log().matches("a new presence secret").count();
    let secrets = renewed(&ana);
    ana.cli(&["contact", "bo", "refuse"]);
    wait("the refusal is written", 10, || {
        ana.cli(&["contacts", "--all"]).contains("refused")
    });
    // Refusing makes a new presence secret (D74), written in her account
    // at the next look: that settles first.
    wait("the presence secret renewed", 20, || {
        renewed(&ana) > secrets
    });
    let before = quiet_log_sizes(&ana);
    attack(&rt, "someone refused", spare, bo_id);
    assert_eq!(log_sizes(&ana), before, "something was left in her spaces");
    assert!(!ana.log().contains("bad object"), "{}", ana.log());

    // Nor is it a way back in: such a session is not even begun.
    let seen = |d: &Dev| d.log().matches("someone with an invitation").count();
    let before = seen(&ana);
    attack(&rt, "someone refused", a_code(&ana, &[]), bo_id);
    assert_eq!(seen(&ana), before, "a refused person was let back in");
    assert!(ana.cli(&["contacts", "--all"]).contains("refused"));
    assert!(!ana.cli(&["contacts"]).contains("bo"));
}

/// An invitation is also an invitation to be lied to. Someone sends Ana a
/// code naming a person she has yet to meet. Her device opens nothing to
/// them, and goes no further when no log says the device is that person's.
#[test]
fn a_false_invitation_gets_nothing_from_who_accepts_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    std::fs::write(ana.p("private.txt"), "ana's\n").unwrap();
    ana.cli(&["flush"]);
    contacts(&ana, &bo);
    let all = spaces(&ana);
    let bo_id = other_person(&ana);
    let someone = [8; 32];
    // Meeting goes on writing a little after (her reach, for one).
    let before = quiet_log_sizes(&ana);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();
    let key = Arc::new(HybridKeyPair::generate());
    let responder = *key.public_key().x25519();
    let mut config = EndpointConfig::new(key, MemoryDirectory::new());
    config.identity = Some(LocalIdentity {
        identity: someone,
        signing_key: [42; 32],
    });
    let addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let bind = Bind {
        udp: Some(addr),
        tcp: None,
    };
    let endpoint = rt.block_on(Endpoint::bind(config, bind)).unwrap();
    let endpoint_addr = EndpointAddr::new(CarrierKind::Udp, addr);
    let code = Invitation::new(bo_id, responder, endpoint_addr.clone());
    let refused = ana.try_cli(&["accept", &code.to_text()]);
    assert!(!refused.status.success(), "a contact was made twice");

    let code = Invitation::new(someone, responder, endpoint_addr);
    endpoint.add_secret(SecretEntry::new(&code.secret));
    let text = code.to_text();

    let accepted = std::thread::scope(|scope| {
        let accepting = scope.spawn(|| ana.try_cli(&["accept", &text]));
        rt.block_on(async {
            let s = tokio::time::timeout(Duration::from_secs(10), endpoint.accept())
                .await
                .expect("ana dials")
                .expect("a session");
            for label in &all {
                let wanted = reconcile(&s, *label, MemSet::new()).await;
                assert!(wanted.is_empty(), "read {} entries", wanted.len());
                let junk = Message::Objects {
                    label: *label,
                    objects: vec![vec![7; 60_000]],
                };
                tell(&s, Service::SYNC, junk.to_record()).await;
            }

            // Far enough along for her to look at the log she holds. She
            // asks for the inviter's log first, answered as if empty.
            let mut hello = loop {
                let st = tokio::time::timeout(Duration::from_secs(10), s.accept_stream())
                    .await
                    .expect("she says hello")
                    .expect("a stream");
                if st.service() != Service::SYNC {
                    break st;
                }
                let mut log = st;
                if let Ok(Some(v)) = log.recv_message_max(1 << 16).await {
                    let first = v.as_record().and_then(|r| Message::from_record(r).ok());
                    if let Some(first @ Message::Symbols(_)) = first {
                        sync_peer::answer(&mut log, first, MemSet::new()).await;
                    }
                }
                let _ = log.shutdown().await;
            };
            let _ = hello.recv_message_max(1 << 16).await;
            let genesis = ContactMessage::Genesis(b"a genesis".to_vec());
            let _ = hello
                .send_message(&Value::Record(genesis.to_record()))
                .await;
            if let Ok(Some(mut log)) =
                tokio::time::timeout(Duration::from_secs(10), s.accept_stream()).await
            {
                if let Ok(Some(v)) = log.recv_message_max(1 << 16).await {
                    let first = v.as_record().and_then(|r| Message::from_record(r).ok());
                    if let Some(first @ Message::Symbols(_)) = first {
                        // Nothing new: an exchange answered as if empty.
                        sync_peer::answer(&mut log, first, MemSet::new()).await;
                    }
                }
                let _ = log.shutdown().await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        accepting.join().unwrap()
    });
    let said = String::from_utf8_lossy(&accepted.stderr).into_owned()
        + &String::from_utf8_lossy(&accepted.stdout);
    assert!(!accepted.status.success(), "{said}");
    assert!(said.contains("not the one who invited you"), "{said}");
    assert_eq!(log_sizes(&ana), before, "something was left in her spaces");
    assert_eq!(spaces(&ana).len(), all.len(), "a space was made");
}

/// Opens `rounds` exchanges, each listing ids this device has never seen,
/// and says how many were answered.
async fn offer_ids(s: &Session, label: [u8; 32], rounds: u64) -> u64 {
    const IDS: u64 = 7000;
    for round in 0..rounds {
        let Ok(mut st) = s.open_stream(Service::SYNC, Priority::Interactive) else {
            return round;
        };
        let ids: Vec<[u8; 32]> = (0..IDS)
            .map(|i| {
                let mut id = [1; 32];
                id[..8].copy_from_slice(&(round * IDS + i).to_be_bytes());
                id
            })
            .collect();
        let chunks: Vec<&[[u8; 32]]> = ids.chunks(1900).collect();
        let last = chunks.len() - 1;
        for (i, c) in chunks.into_iter().enumerate() {
            let offer = Message::Symbols(Symbols {
                label,
                count: IDS,
                body: Body::Ids(c.to_vec()),
                end: i == last,
                stripe: None,
            });
            if st
                .send_message(&Value::Record(offer.to_record()))
                .await
                .is_err()
            {
                return round;
            }
        }
        let reply = tokio::time::timeout(Duration::from_secs(3), st.recv_message_max(1 << 22));
        if !matches!(reply.await, Ok(Ok(Some(_)))) {
            return round;
        }
    }
    rounds
}

/// A reconcile learns what the other side has. What will never be fetched
/// is not kept, and what will be fetched is kept only so far.
#[test]
fn offers_of_ids_are_not_kept() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let t = given_a_token(&ana, &bo);
    let pid = ana.child.as_ref().unwrap().id();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = open(&t, None).await.expect("a good token opens");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let before = resident(pid);
        let answered = offer_ids(&s, [3; 32], 400).await;
        let grew = resident(pid).saturating_sub(before) >> 20;
        eprintln!("MEASURE {answered} rounds of ids from a token, ana grew {grew} MiB");
        assert!(answered > 300, "stopped early at {answered}");
        assert!(grew < 40, "a token holder made a device keep {grew} MiB");
    });

    let carol = hosted(root.path(), "carol");
    let mut cy = hosted(root.path(), "cy");
    contacts(&carol, &cy);
    let theirs = spaces(&cy);
    let shared = spaces(&carol).into_iter().find(|s| theirs.contains(s));
    let cy_as_modified = Modified::of(&cy, &carol);
    cy.stop();
    rt.block_on(async {
        let (_endpoint, s) = cy_as_modified.open().await.expect("a contact connects");
        let pid = carol.child.as_ref().unwrap().id();
        let before = resident(pid);
        let answered = offer_ids(&s, shared.unwrap(), 40).await;
        let grew = resident(pid).saturating_sub(before) >> 20;
        eprintln!("MEASURE a contact was answered {answered} rounds of ids, carol grew {grew} MiB");
        // Each exchange learns at most MAX_WANTED ids from someone else's
        // device, and what it learns waits only for that device's answers.
        assert!(grew < 80, "a contact made a device keep {grew} MiB");
    });
}

/// How long a host takes to answer a stranger's `connect` says nothing of
/// whether any of the person's devices is there, since none agrees.
#[test]
fn a_token_holder_cannot_time_whether_anyone_is_there() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    pair(&ana, &laptop);
    laptop.wait_mounted();
    let bo = hosted(root.path(), "bo");
    let t = given_a_token(&ana, &bo);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let measure = |rt: &tokio::runtime::Runtime| {
        rt.block_on(async {
            let (_e, s) = open(&t, None).await.expect("the token opens");
            let mut times = Vec::new();
            for i in 0..8 {
                tokio::time::sleep(Duration::from_millis(1100)).await;
                let start = std::time::Instant::now();
                let ask_ = Record::new().with(0, 2u64).with(1, t.token);
                let r = ask(&s, Service::RENDEZVOUS, ask_).await.expect("a reply");
                let took = start.elapsed();
                let named = r.record_list(1).map(|l| l.len()).unwrap_or(99);
                assert_eq!(r.get(0).and_then(Value::as_uint), Some(2), "{r:?}");
                assert_eq!(named, 0, "a stranger was told of a device");
                if i > 0 {
                    times.push(took);
                }
            }
            times.sort();
            times
        })
    };
    wait("the laptop is present at the host", 30, || {
        rt.block_on(async {
            let (_e, s) = open(&t, None).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let ask_ = Record::new().with(0, 2u64).with(1, t.token);
            let _ = ask(&s, Service::RENDEZVOUS, ask_).await;
        });
        ana.log()
            .contains("a token holder looks for 1 devices here")
    });
    let present = measure(&rt);
    laptop.stop();
    std::thread::sleep(Duration::from_secs(2));
    let absent = measure(&rt);
    let log = ana.log();
    eprintln!(
        "present: {present:?}\nabsent: {absent:?}\nlooks for 0: {}, looks for 1: {}",
        log.matches("looks for 0 devices").count(),
        log.matches("looks for 1 devices").count()
    );
    assert!(
        present[0] <= absent[absent.len() - 1],
        "the reply time tells whether a device is present"
    );
}

/// `hosts.md#service-messages`: a host answers rendezvous, relay and
/// mailbox with the codes the spec lists, 1 to 4, and no other, as D163
/// maps them. A device that did not agree is refused as one that is not
/// there (`hosts.md#relay`): unknown. A request missing the device it
/// names is malformed. Asking again too soon is full. An op the requester
/// is not one to ask is not permitted; one nobody defined is unknown.
#[test]
fn rendezvous_and_relay_answer_with_the_listed_codes() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let t = given_a_token(&ana, &bo);
    let code = |r: Option<Record>| {
        let r = r.expect("a reply");
        assert_eq!(r.get(0).and_then(Value::as_uint), Some(ERROR), "{r:?}");
        r.get(1).and_then(Value::as_uint).unwrap()
    };
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_e, s) = open(&t, None).await.expect("the token opens");
        // a device that never agreed to this holder
        let relay = Record::new()
            .with(0, 1u64)
            .with(1, t.token)
            .with(2, [1u8; 32]);
        assert_eq!(code(ask(&s, Service::RELAY, relay).await), 3);
        // no device named at all
        let relay = Record::new().with(0, 1u64).with(1, t.token);
        assert_eq!(code(ask(&s, Service::RELAY, relay).await), 4);
        // an op neither service has
        let other = Record::new().with(0, 9u64).with(1, t.token);
        assert_eq!(code(ask(&s, Service::RELAY, other).await), 3);
        // D163: an op a token holder is not one to ask is not permitted,
        // and one nobody defined is unknown, on rendezvous and mailbox
        let present = Record::new().with(0, 1u64).with(1, t.token);
        assert_eq!(code(ask(&s, Service::RENDEZVOUS, present).await), 1);
        let other = Record::new().with(0, 9u64).with(1, t.token);
        assert_eq!(code(ask(&s, Service::RENDEZVOUS, other).await), 3);
        let fetch = Record::new().with(0, FETCH).with(1, 0u64);
        assert_eq!(code(ask(&s, Service::MAILBOX, fetch).await), 1);
        let other = Record::new().with(0, 99u64);
        assert_eq!(code(ask(&s, Service::MAILBOX, other).await), 3);
        // a deposit with no envelope is malformed
        let bare = Record::new().with(0, DEPOSIT).with(1, t.token);
        assert_eq!(code(ask(&s, Service::MAILBOX, bare).await), 4);
        // `connect` twice at once: one is answered, after the second a
        // reply takes whoever is there, and the other is refused as full
        let connect = Record::new().with(0, 2u64).with(1, t.token);
        let (one, two) = tokio::join!(
            ask(&s, Service::RENDEZVOUS, connect.clone()),
            ask(&s, Service::RENDEZVOUS, connect),
        );
        let (one, two) = (one.expect("a reply"), two.expect("a reply"));
        let ops = [&one, &two].map(|r| r.get(0).and_then(Value::as_uint));
        let (answered, refused) = match ops {
            [Some(2), Some(ERROR)] => (one, two),
            [Some(ERROR), Some(2)] => (two, one),
            _ => panic!("{one:?} {two:?}"),
        };
        assert!(answered.record_list(1).is_ok(), "{answered:?}");
        assert_eq!(code(Some(refused)), 2);
    });
}

/// An invitation for one use, taken up by two people at once, lets in one.
#[test]
fn one_use_of_an_invitation_lets_one_person_in() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let cy = hosted(root.path(), "cy");
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let code = code.trim().to_owned();
    std::thread::sleep(Duration::from_secs(1));
    let outs = std::thread::scope(|sc| {
        let a = sc.spawn(|| bo.try_cli(&["accept", &code]));
        let b = sc.spawn(|| cy.try_cli(&["accept", &code]));
        [a.join().unwrap(), b.join().unwrap()]
    });
    for o in &outs {
        eprintln!(
            "accept: {} {} {}",
            o.status,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
    std::thread::sleep(Duration::from_secs(3));
    let listed = ana.cli(&["contacts"]);
    eprintln!("ana's contacts:\n{listed}");
    assert!(
        !(listed.contains("bo") && listed.contains("cy")),
        "one use made two contacts"
    );
}

fn active_tokens(d: &Dev) -> usize {
    std::fs::read(d.home.join("mailbox/state.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["active"].as_array().map(|a| a.len()))
        .unwrap_or(0)
}

/// Two of Ana's devices became hosts apart, so each wrote a reach node in her
/// space with Bo. Refusing Bo and taking it back renews each token once, and
/// then the host writes nothing more.
#[test]
fn a_host_renews_each_reach_node_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut l1 = Dev::new(root.path(), "lone", free_port());
    l1.start();
    l1.cli(&["init", "--yes", "--name", "lone"]);
    l1.wait_mounted();
    let mut l2 = Dev::new(root.path(), "ltwo", free_port());
    l2.start();
    pair(&l1, &l2);
    l2.wait_mounted();
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    contacts(&l1, &bo);
    wait("ltwo has the space with bo", 60, || {
        spaces(&l2).len() == spaces(&l1).len() && l2.cli(&["contacts"]).contains("bo")
    });
    std::thread::sleep(Duration::from_secs(3));

    l2.stop();
    l1.cli(&["host", "--address", &format!("127.0.0.1:{}", l1.port)]);
    wait("lone wrote where to reach it", 30, || {
        active_tokens(&l1) >= 1
    });
    std::thread::sleep(Duration::from_secs(3));
    l1.stop();

    l2.start();
    l2.wait_mounted();
    l2.cli(&["host", "--address", &format!("127.0.0.1:{}", l2.port)]);
    wait("ltwo wrote where to reach it", 30, || {
        active_tokens(&l2) >= 1
    });
    std::thread::sleep(Duration::from_secs(3));
    l1.start();
    l1.wait_mounted();
    std::thread::sleep(Duration::from_secs(15));
    let per = |d: &Dev| -> Vec<(String, u64)> {
        let dir = std::fs::read_dir(d.home.join("spaces")).unwrap();
        let mut v: Vec<(String, u64)> = dir
            .flatten()
            .map(|e| {
                let n = e.file_name().to_string_lossy()[..8].to_owned();
                (
                    n,
                    std::fs::metadata(e.path().join("entries.log")).map_or(0, |m| m.len()),
                )
            })
            .collect();
        v.sort();
        v
    };
    let b0 = per(&l1);
    std::thread::sleep(Duration::from_secs(20));
    eprintln!("baseline lone {b0:?} -> {:?}", per(&l1));

    l1.cli(&["contact", "bo", "refuse"]);
    std::thread::sleep(Duration::from_secs(8));
    l1.cli(&["contact", "bo", "unrefuse"]);
    std::thread::sleep(Duration::from_secs(15));
    let total = |d: &Dev| log_sizes(d).iter().sum::<u64>();
    let before = (total(&l1), total(&l2));
    let p0 = per(&l1);
    std::thread::sleep(Duration::from_secs(20));
    eprintln!("after unrefuse lone {p0:?} -> {:?}", per(&l1));
    let after = (total(&l1), total(&l2));
    eprintln!(
        "logs before {before:?} after {after:?}; tokens {} {}",
        active_tokens(&l1),
        active_tokens(&l2)
    );
    assert!(
        after.0 - before.0 < 4000 && after.1 - before.1 < 4000,
        "a host keeps writing"
    );
    // T3. That bound catches a fast storm. A slow one, an entry or two at
    // each look (R2), stays under it: once the two are at rest, nothing
    // at all is written through more than one look (30 seconds), in any
    // space on either host, and no token is made.
    let rest = (quiet_log_sizes(&l1), quiet_log_sizes(&l2));
    let tokens = (active_tokens(&l1), active_tokens(&l2));
    std::thread::sleep(Duration::from_secs(40));
    let later = (log_sizes(&l1), log_sizes(&l2));
    assert_eq!(later, rest, "a host writes at every look");
    assert_eq!((active_tokens(&l1), active_tokens(&l2)), tokens);
}

/// An invitation's session that ends before anything is said, as when a
/// network drops, does not use up the invitation: the person can try again.
#[test]
fn a_try_that_never_got_going_leaves_the_invitation() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let bo = hosted(root.path(), "bo");
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    let code = code.trim().to_owned();
    std::thread::sleep(Duration::from_secs(1));
    let invitation = Invitation::from_text(&code).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let key = Arc::new(HybridKeyPair::generate());
        let mut config = EndpointConfig::new(key, MemoryDirectory::new());
        config.connect_timeout = Duration::from_secs(3);
        let bind = Bind {
            udp: Some("127.0.0.1:0".parse().unwrap()),
            tcp: None,
        };
        let endpoint = Endpoint::bind(config, bind).await.unwrap();
        let target = Target::invitation(
            at.parse().unwrap(),
            CarrierKind::Udp,
            invitation.responder_static,
            &invitation.secret,
        );
        let s = endpoint
            .connect(target)
            .await
            .expect("the invitation opens");
        tokio::time::sleep(Duration::from_millis(300)).await;
        s.abandon();
    });
    std::thread::sleep(Duration::from_secs(1));
    let out = bo.try_cli(&["accept", &code]);
    eprintln!(
        "accept: {} {} {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("ana's invitations:\n{}", ana.cli(&["invitations"]));
    assert!(
        out.status.success(),
        "a try that never got going used it up"
    );
}

/// Sends `messages` on a stream of `service` and reads what comes back
/// until the stream ends; says the reason it was reset with, if it was.
async fn reset_after(s: &Session, service: Service, messages: &[Record]) -> Option<u64> {
    let mut st = s.open_stream(service, Priority::Interactive).ok()?;
    for m in messages {
        let _ = st.send_message(&Value::Record(m.clone())).await;
        // the first is answered before the next goes
        let _ =
            tokio::time::timeout(Duration::from_millis(500), st.recv_message_max(1 << 20)).await;
    }
    let wait = async { while let Ok(Some(_)) = st.recv_message_max(1 << 20).await {} };
    let _ = tokio::time::timeout(Duration::from_secs(3), wait).await;
    st.reset_by_peer()
}

/// D168 #2 and D170 #4 (`sync.md#fetching-objects`,
/// `#malformed-exchanges`): a `want` of more than 256 ids, a blob request
/// of more than 64, an `answer` that opens a stream, and a message of the
/// wrong side in an exchange are each malformed, and their stream reset
/// with reason 3.
#[test]
fn sync_messages_too_long_or_out_of_place_are_reset_as_malformed() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    contacts(&ana, &bo);
    let theirs = spaces(&bo);
    let shared = spaces(&ana)
        .into_iter()
        .find(|s| theirs.contains(s))
        .unwrap();
    let bo_as_modified = Modified::of(&bo, &ana);
    bo.stop();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = bo_as_modified.open().await.expect("a contact connects");
        let ids = |n: usize| -> Vec<[u8; 32]> {
            (0..n)
                .map(|i| {
                    let mut id = [3; 32];
                    id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    id
                })
                .collect()
        };
        let want = Message::Want {
            label: shared,
            ids: ids(257),
        };
        assert_eq!(
            reset_after(&s, Service::SYNC, &[want.to_record()]).await,
            Some(3),
            "a want of 257 ids"
        );
        let blobs = BlobRequest { ids: ids(65) };
        let blobs = Record::decode(&blobs.encode()).unwrap();
        assert_eq!(
            reset_after(&s, Service::BLOB, &[blobs]).await,
            Some(3),
            "a blob request of 65 ids"
        );
        let answer = Record::new().with(0, 7u64).with(1, shared).with(2, 1u64);
        assert_eq!(
            reset_after(&s, Service::SYNC, &[answer]).await,
            Some(3),
            "an answer that opens a stream"
        );
        let open = Message::Symbols(Symbols {
            label: shared,
            count: 2,
            body: Body::Ids(ids(1)),
            end: false,
            stripe: None,
        });
        let then = Message::Want {
            label: shared,
            ids: ids(1),
        };
        assert_eq!(
            reset_after(&s, Service::SYNC, &[open.to_record(), then.to_record()]).await,
            Some(3),
            "a want in the middle of an exchange"
        );
    });
}

/// `sync.md#decoding`: one message of symbols that hold two ids, each where
/// only the other goes, so that peeling either puts the other back. A
/// contact sends it, about a set the device does not know. Its stream is
/// reset as malformed, and the device keeps nothing for it.
#[test]
fn symbols_that_never_stop_peeling_are_reset_as_malformed() {
    use cardinal_sync::riblt::{check_of, indices, pack, Symbol};
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    const N: u64 = 64;
    let label = [7u8; 32];
    let one = |n: u8| {
        let sum = [n; 32];
        let check = check_of(&label, &sum);
        let symbol = Symbol {
            sum,
            check,
            count: 1,
        };
        (symbol, indices(check, N))
    };
    let only = |p: &[u64], q: &[u64]| p.iter().copied().find(|i| !q.contains(i));
    // Some pairs meet in another symbol, which can end the peeling by
    // chance; most do not.
    let messages: Vec<Record> = (0..8u8)
        .flat_map(|x| (8..16u8).map(move |y| (x, y)))
        .filter_map(|(x, y)| {
            let ((x, x_in), (y, y_in)) = (one(x), one(y));
            let mut syms = vec![Symbol::default(); N as usize];
            syms[0].count = 1;
            syms[only(&y_in, &x_in)? as usize] = x;
            syms[only(&x_in, &y_in)? as usize] = y;
            let m = Message::Symbols(Symbols {
                label,
                count: 1,
                body: Body::Symbols {
                    first: 0,
                    packed: pack(&syms),
                },
                end: true,
                stripe: None,
            });
            Some(m.to_record())
        })
        .collect();
    assert!(messages.len() > 32, "{} pairs", messages.len());

    let root = tempfile::tempdir().unwrap();
    let ana = hosted(root.path(), "ana");
    let mut bo = hosted(root.path(), "bo");
    contacts(&ana, &bo);
    let bo_as_modified = Modified::of(&bo, &ana);
    bo.stop();
    let pid = ana.child.as_ref().unwrap().id();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let (_endpoint, s) = bo_as_modified.open().await.expect("a contact connects");
        let before = resident(pid);
        for m in &messages {
            let reset = reset_after(&s, Service::SYNC, std::slice::from_ref(m)).await;
            let grew = resident(pid).saturating_sub(before) >> 20;
            let len = m.encode().len();
            eprintln!("MEASURE {len} bytes: reset {reset:?}, ana grew {grew} MiB");
            if reset != Some(3) {
                // It would go on until the machine has no memory left.
                let _ = std::process::Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .status();
                panic!("not reset but {reset:?}; ana grew {grew} MiB");
            }
        }
        let grew = resident(pid).saturating_sub(before) >> 20;
        assert!(grew < 20, "a contact made a device keep {grew} MiB");
    });
    assert!(ana.status()["devices"].is_array());
}
