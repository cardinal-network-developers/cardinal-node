//! Devices behind NATs, finding each other through a host
//! (`hosts.md#rendezvous`, `hosts.md#relay`). A device here sends all its UDP
//! through a simulated NAT and takes nothing else in, so nothing reaches it
//! that a real router would not let through.
//!
//! Skipped (with a message) when `/dev/fuse` or `fusermount3` is missing.

mod common;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use common::*;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::net::UdpSocket;

const HEADER: usize = 6;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// One public port for the device, open to whoever it has sent to. Most
    /// home routers do this, and two of them can be punched through.
    PortRestricted,
    /// A new public port for each address it sends to, as many carrier NATs
    /// do. What a host sees says nothing about what a peer would.
    Symmetric,
    /// One public port, known ahead and open to anyone: a forwarded port.
    Forwarded,
    /// As PortRestricted, with 80 ms on the way out.
    Slow,
}

struct Nat {
    gateway: SocketAddr,
    /// The public address, for a forwarded port.
    public: Option<SocketAddr>,
    _runtime: tokio::runtime::Runtime,
}

struct Mapping {
    public: Arc<UdpSocket>,
    opened: Arc<Mutex<HashSet<SocketAddr>>>,
}

impl Nat {
    fn new(kind: Kind) -> Nat {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let inner = runtime.block_on(UdpSocket::bind("127.0.0.1:0")).unwrap();
        let gateway = inner.local_addr().unwrap();
        let open = runtime
            .block_on(UdpSocket::bind("127.0.0.1:0"))
            .ok()
            .filter(|_| kind == Kind::Forwarded)
            .map(Arc::new);
        let public = open.as_ref().map(|s| s.local_addr().unwrap());
        runtime.spawn(run(Arc::new(inner), kind, open));
        Nat {
            gateway,
            public,
            _runtime: runtime,
        }
    }
}

async fn run(inner: Arc<UdpSocket>, kind: Kind, forwarded: Option<Arc<UdpSocket>>) {
    let mut maps: HashMap<Option<SocketAddr>, Mapping> = HashMap::new();
    let device: Arc<Mutex<Option<SocketAddr>>> = Default::default();
    if let Some(public) = forwarded {
        let opened: Arc<Mutex<HashSet<SocketAddr>>> = Default::default();
        tokio::spawn(back(public.clone(), None, inner.clone(), device.clone()));
        maps.insert(None, Mapping { public, opened });
    }
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = inner.recv_from(&mut buf).await.unwrap();
        if n < HEADER {
            continue;
        }
        *device.lock().unwrap() = Some(from);
        let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
        let to = SocketAddr::from((ip, u16::from_le_bytes([buf[4], buf[5]])));
        let key = (kind == Kind::Symmetric).then_some(to);
        let m = match maps.entry(key) {
            Entry::Occupied(m) => m.into_mut(),
            Entry::Vacant(v) => {
                let public = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let opened: Arc<Mutex<HashSet<SocketAddr>>> = Default::default();
                tokio::spawn(back(
                    public.clone(),
                    Some(opened.clone()),
                    inner.clone(),
                    device.clone(),
                ));
                v.insert(Mapping { public, opened })
            }
        };
        m.opened.lock().unwrap().insert(to);
        if kind == Kind::Slow {
            let public = m.public.clone();
            let data = buf[HEADER..n].to_vec();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
                let _ = public.send_to(&data, to).await;
            });
        } else {
            let _ = m.public.send_to(&buf[HEADER..n], to).await;
        }
    }
}

/// What comes in on a public port goes to the device, if it sent there first.
async fn back(
    public: Arc<UdpSocket>,
    opened: Option<Arc<Mutex<HashSet<SocketAddr>>>>,
    inner: Arc<UdpSocket>,
    device: Arc<Mutex<Option<SocketAddr>>>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = public.recv_from(&mut buf[HEADER..]).await.unwrap();
        if opened
            .as_ref()
            .is_some_and(|o| !o.lock().unwrap().contains(&from))
        {
            continue;
        }
        if let SocketAddr::V4(a) = from {
            buf[..4].copy_from_slice(&a.ip().octets());
            buf[4..6].copy_from_slice(&a.port().to_le_bytes());
        }
        let to = *device.lock().unwrap();
        if let Some(to) = to {
            let _ = inner.send_to(&buf[..HEADER + n], to).await;
        }
    }
}

fn carrier(from: &Dev, name: &str) -> String {
    let v = from.status();
    let d = v["devices"].as_array().unwrap();
    let d = d.iter().find(|d| d["name"] == name).unwrap();
    if d["online"] == true {
        d["carrier"].as_str().unwrap_or_default().to_owned()
    } else {
        String::new()
    }
}

fn put_behind(d: &mut Dev, nat: &Nat) {
    d.stop();
    d.env.retain(|(k, _)| k != "CARDINAL2_TEST_UDP_GATEWAY");
    d.env
        .push(("CARDINAL2_TEST_UDP_GATEWAY".into(), nat.gateway.to_string()));
    d.start();
    d.wait_mounted();
}

/// A host, and two devices that know of it, not yet behind anything.
fn three(root: &std::path::Path) -> (Dev, Dev, Dev) {
    let mut host = Dev::new(root, "host", free_port());
    let mut x = Dev::new(root, "ex", free_port());
    let mut y = Dev::new(root, "why", free_port());
    host.start();
    host.cli(&["init", "--yes", "--name", "host"]);
    host.wait_mounted();
    x.start();
    pair(&host, &x);
    y.start();
    pair(&host, &y);
    x.wait_mounted();
    y.wait_mounted();
    let shown = host.cli(&["host", "--address", &format!("127.0.0.1:{}", host.port)]);
    let key = shown
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key:"))
        .unwrap()
        .trim()
        .to_owned();
    for d in [&x, &y] {
        wait("it knows of the host", 20, || {
            d.cli(&["recovery", "sheet"]).contains(&key)
        });
    }
    (host, x, y)
}

#[test]
fn two_devices_behind_nats_reach_each_other_directly() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut host, mut x, mut y) = three(root.path());
    let (nx, ny) = (
        Nat::new(Kind::PortRestricted),
        Nat::new(Kind::PortRestricted),
    );
    put_behind(&mut x, &nx);
    put_behind(&mut y, &ny);

    wait("they reach each other directly", 30, || {
        carrier(&x, "why") == "UDP" && carrier(&y, "ex") == "UDP"
    });

    // It really is direct: the host can go.
    host.stop();
    std::fs::write(x.p("from-x.txt"), "x\n").unwrap();
    x.cli(&["flush"]);
    wait("y has it with no host", 15, || {
        std::fs::read(y.p("from-x.txt")).is_ok_and(|b| b == b"x\n")
    });

    // One moves: a new NAT, a new address, the same keys, and no name.
    host.start();
    wait("the host is back", 30, || carrier(&x, "host") == "UDP");
    let moved = Nat::new(Kind::PortRestricted);
    put_behind(&mut y, &moved);
    wait("they find each other again", 40, || {
        carrier(&x, "why") == "UDP" && carrier(&y, "ex") == "UDP"
    });
    std::fs::write(y.p("from-y.txt"), "y\n").unwrap();
    y.cli(&["flush"]);
    wait("x has it", 15, || {
        std::fs::read(x.p("from-y.txt")).is_ok_and(|b| b == b"y\n")
    });
}

/// D312 (`contact.md#pairing`): an admin device that is unplugged, behind a
/// router that lets nothing in, as a phone behind its carrier's, adds a
/// device that cannot dial it. As soon as the pairing session closes the
/// admin device opens a session to the new one itself, whatever its
/// conditions, and does not wait for its next round: the new device is in
/// touch with it, and has its files, within seconds.
#[test]
fn an_unplugged_admin_device_reaches_a_new_device_at_once() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    // on battery, as the power supplies it reads say: a window's word
    // would last only as long as its connection (D291)
    let supplies = root.path().join("power");
    std::fs::create_dir_all(supplies.join("BAT0")).unwrap();
    std::fs::write(supplies.join("BAT0/type"), "Battery\n").unwrap();
    std::fs::write(supplies.join("BAT0/status"), "Discharging\n").unwrap();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    phone
        .env
        .retain(|(k, _)| k != "CARDINAL2_TEST_POWER_SUPPLIES");
    phone.env.push((
        "CARDINAL2_TEST_POWER_SUPPLIES".into(),
        supplies.to_string_lossy().into_owned(),
    ));
    phone.start();
    phone.cli(&["init", "--yes", "--name", "phone"]);
    phone.wait_mounted();
    std::fs::write(phone.p("from-phone.txt"), "p\n").unwrap();
    phone.cli(&["flush"]);
    let nat = Nat::new(Kind::PortRestricted);
    put_behind(&mut phone, &nat);
    // so it does not help others, and dials on its slow rounds
    assert_eq!(ask(&phone, json!({"cmd": "conditions"}))["helps"], false);
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    let started = std::time::Instant::now();
    pair(&phone, &laptop);
    wait("the new device is in touch with the phone", 15, || {
        !carrier(&laptop, "phone").is_empty()
    });
    wait("and has its files", 15, || {
        std::fs::read(laptop.p("from-phone.txt")).is_ok_and(|b| b == b"p\n")
    });
    let took = started.elapsed();
    assert!(took < Duration::from_secs(40), "{took:?}");
}

#[test]
fn devices_that_cannot_punch_through_go_through_the_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut host, mut x, mut y) = three(root.path());
    let (nx, ny) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut x, &nx);
    put_behind(&mut y, &ny);

    wait("they meet through the host", 40, || {
        carrier(&x, "why") == "relay" && carrier(&y, "ex") == "relay"
    });
    let listed = x.status();
    let devices = listed["devices"].as_array().unwrap();
    let why = devices.iter().find(|d| d["name"] == "why").unwrap();
    assert_eq!(why["through"], "host", "{why}");
    assert!(why["addr"].is_null(), "{why}");

    // A file big enough for chunks, each way.
    let big: Vec<u8> = (0..3_000_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(x.p("big.bin"), &big).unwrap();
    x.cli(&["flush"]);
    wait("y has it", 40, || {
        std::fs::read(y.p("big.bin")).is_ok_and(|b| b == big)
    });
    std::fs::write(y.p("back.txt"), "back\n").unwrap();
    y.cli(&["flush"]);
    wait("x has y's file", 20, || {
        std::fs::read(x.p("back.txt")).is_ok_and(|b| b == b"back\n")
    });

    // Without the host they have no way to each other.
    host.stop();
    std::fs::write(x.p("after.txt"), "after\n").unwrap();
    x.cli(&["flush"]);
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(!y.p("after.txt").exists());
}

/// Three devices, none of them a host.
fn three_plain(root: &std::path::Path) -> (Dev, Dev, Dev) {
    let mut plain = Dev::new(root, "plain", free_port());
    let mut x = Dev::new(root, "ex", free_port());
    let mut y = Dev::new(root, "why", free_port());
    plain.start();
    plain.cli(&["init", "--yes", "--name", "plain"]);
    plain.wait_mounted();
    x.start();
    pair(&plain, &x);
    y.start();
    pair(&plain, &y);
    x.wait_mounted();
    y.wait_mounted();
    assert!(plain
        .cli(&["recovery", "sheet"])
        .contains("no always-on device"));
    (plain, x, y)
}

/// `hosts.md#help-from-a-persons-own-devices`: any device with a session to
/// two others introduces them, and they stay connected when it goes.
#[test]
fn a_device_that_is_no_host_introduces_two_others() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut plain, mut x, mut y) = three_plain(root.path());
    let (nx, ny) = (
        Nat::new(Kind::PortRestricted),
        Nat::new(Kind::PortRestricted),
    );
    put_behind(&mut x, &nx);
    put_behind(&mut y, &ny);
    wait("it introduces them", 30, || {
        carrier(&x, "why") == "UDP" && carrier(&y, "ex") == "UDP"
    });
    plain.stop();
    std::fs::write(x.p("direct.txt"), "x\n").unwrap();
    x.cli(&["flush"]);
    wait("y has it with the other gone", 15, || {
        std::fs::read(y.p("direct.txt")).is_ok_and(|b| b == b"x\n")
    });
}

#[test]
fn a_device_that_is_no_host_relays_for_two_others() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_plain, mut x, mut y) = three_plain(root.path());
    let (nx, ny) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut x, &nx);
    put_behind(&mut y, &ny);
    wait("they meet through it", 40, || {
        carrier(&x, "why") == "relay" && carrier(&y, "ex") == "relay"
    });
    std::fs::write(x.p("relayed.txt"), "r\n").unwrap();
    x.cli(&["flush"]);
    wait("y has it", 15, || {
        std::fs::read(y.p("relayed.txt")).is_ok_and(|b| b == b"r\n")
    });
}

/// The helper need not be out in the open: here it too is behind a router, one
/// with a forwarded port. And a device that comes back needs only it, not a
/// host and not a mailbox, to catch up.
#[test]
fn a_device_behind_a_forwarded_port_helps_and_catches_others_up() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut plain, mut x, mut y) = three_plain(root.path());
    let forwarded = Nat::new(Kind::Forwarded);
    let public = forwarded.public.unwrap().to_string();
    x.cli(&["peer", "add", &public]);
    y.cli(&["peer", "add", &public]);
    put_behind(&mut plain, &forwarded);
    let (nx, ny) = (
        Nat::new(Kind::PortRestricted),
        Nat::new(Kind::PortRestricted),
    );
    put_behind(&mut x, &nx);
    put_behind(&mut y, &ny);
    wait("it introduces them", 40, || {
        carrier(&x, "why") == "UDP" && carrier(&y, "ex") == "UDP"
    });

    // X is away while Y writes, and comes back to find only the helper.
    x.stop();
    std::fs::write(y.p("while-away.txt"), "news\n").unwrap();
    y.cli(&["flush"]);
    wait("the helper has it", 15, || {
        std::fs::read(plain.p("while-away.txt")).is_ok_and(|b| b == b"news\n")
    });
    y.stop();
    x.start();
    x.wait_mounted();
    wait("x catches up from the helper", 20, || {
        std::fs::read(x.p("while-away.txt")).is_ok_and(|b| b == b"news\n")
    });
}

fn ask(d: &Dev, req: Value) -> Value {
    let reply = common::reply(d, &req);
    assert_eq!(reply["ok"], true, "{req} got {reply}");
    reply
}

/// The one contact a device has, as it lists them.
fn the_contact(d: &Dev) -> Value {
    ask(d, json!({"cmd": "contacts"}))["contacts"][0].clone()
}

fn standing(d: &Dev) -> Value {
    ask(d, json!({"cmd": "call"}))["call"]["state"].clone()
}

/// Ana, with a host and a laptop, and Bo, with a laptop and no host, who have
/// met through an invitation from Ana's laptop. Nothing is behind anything yet.
fn two_people(root: &std::path::Path) -> (Dev, Dev, Dev) {
    two_people_from(root, false)
}

/// The same, with the invitation from Ana's host, the one device of hers that
/// anyone can reach.
fn two_people_from(root: &std::path::Path, from_host: bool) -> (Dev, Dev, Dev) {
    two_people_with(root, from_host, &[], &[])
}

/// The same again, with settings for Ana's laptop and for Bo.
fn two_people_with(
    root: &std::path::Path,
    from_host: bool,
    ana_env: &[(&str, &str)],
    bo_env: &[(&str, &str)],
) -> (Dev, Dev, Dev) {
    let mut host = Dev::new(root, "host", free_port());
    let mut ana = Dev::new(root, "ana", free_port());
    let mut bo = Dev::new(root, "bo", free_port());
    for (d, env) in [(&mut ana, ana_env), (&mut bo, bo_env)] {
        d.env
            .extend(env.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    }
    host.start();
    host.cli(&["init", "--yes", "--name", "host"]);
    host.wait_mounted();
    ana.start();
    pair(&host, &ana);
    ana.wait_mounted();
    let shown = host.cli(&["host", "--address", &format!("127.0.0.1:{}", host.port)]);
    let key = shown
        .lines()
        .find_map(|l| l.trim().strip_prefix("Key:"))
        .unwrap()
        .trim()
        .to_owned();
    wait("ana's laptop knows of the host", 20, || {
        ana.cli(&["recovery", "sheet"]).contains(&key)
    });
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let inviter = if from_host { &host } else { &ana };
    let at = format!("127.0.0.1:{}", inviter.port);
    let code = inviter.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("each lists the other", 30, || {
        the_contact(&ana)["name"] == "bo" && the_contact(&bo)["name"] == "Ana"
    });
    (host, ana, bo)
}

/// The case of two people where only one has a host, and neither laptop can
/// be reached or punched through: they meet through the one host, and can
/// call each other.
#[test]
fn a_contact_behind_a_nat_is_reached_through_their_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_host, mut ana, mut bo) = two_people(root.path());
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut ana, &na);
    put_behind(&mut bo, &nb);

    // Bo has no host, so he stays in touch with Ana's, one of her own
    // devices: to him she is connected directly, and her laptop through it.
    wait("they meet through ana's host", 60, || {
        let (a, b) = (the_contact(&ana), the_contact(&bo));
        a["connected"] == true && a["relayed"] == true && b["connected"] == true
    });
    bo.cli(&["say", "Ana", "through your host"]);
    wait("ana reads it", 20, || {
        ana.cli(&["messages", "bo"]).contains("through your host")
    });

    // Ana rings Bo, who has no host: the session Bo keeps is how.
    ask(&ana, json!({"cmd": "call-start", "who": "bo"}));
    wait("bo's laptop rings", 15, || standing(&bo) == "ringing");
    ask(&bo, json!({"cmd": "call-answer"}));
    wait("ana hears the answer", 10, || standing(&ana) == "live");

    let mut lines = [&ana, &bo].map(|d| Media::open(d, Duration::from_millis(50)));
    std::thread::sleep(Duration::from_millis(300));
    for n in 0..50u32 {
        for (i, m) in lines.iter_mut().enumerate() {
            let frame = hex::encode((n + 1000 * i as u32).to_be_bytes());
            m.send(&json!({"audio": frame}));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut heard = [0, 0];
    for _ in 0..100 {
        for (i, m) in lines.iter_mut().enumerate() {
            if m.next().is_some_and(|f| f.get("audio").is_some()) {
                heard[i] += 1;
            }
        }
        if heard == [50, 50] {
            break;
        }
    }
    assert!(heard[0] >= 45 && heard[1] >= 45, "heard {heard:?}");
    ask(&bo, json!({"cmd": "call-end"}));
    wait("it ends for ana", 10, || standing(&ana).is_null());
}

/// What Ana's host relays for Bo's token counts against the quota it sets
/// itself (`hosts.md#relay`, `#a-persons-own-host`), which its settings say
/// for a contact who may reach her directly: with nothing left of
/// the day's relay bytes, it relays nothing and says it is full.
#[test]
fn a_hosts_relay_for_a_token_counts_against_its_quota() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (mut host, mut ana, mut bo) = two_people(root.path());
    host.stop();
    let settings = host.home.join("config.toml");
    let text = std::fs::read_to_string(&settings).unwrap();
    let nothing = text.replace("relay_mb_a_day = 5000", "relay_mb_a_day = 0");
    assert_ne!(text, nothing, "{text}");
    std::fs::write(&settings, nothing).unwrap();
    host.start();
    host.wait_mounted();
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut ana, &na);
    // Ana's laptop may be relayed to Bo first, at its own asking, which
    // counts against no token (help between a person's own devices), and
    // then Bo asks for nothing: Bo comes back until he asks.
    let refused = |host: &Dev| host.log().contains("no relay bytes left today");
    for _ in 0..6 {
        put_behind(&mut bo, &nb);
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while !refused(&host) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
        if refused(&host) {
            return;
        }
    }
    panic!("bo's token was never refused a relay");
}

/// Ordinary NATs on both sides: the host introduces them, and the session is
/// direct.
#[test]
fn a_contact_is_met_directly_when_their_nat_allows() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_host, mut ana, mut bo) = two_people(root.path());
    let (na, nb) = (
        Nat::new(Kind::PortRestricted),
        Nat::new(Kind::PortRestricted),
    );
    put_behind(&mut ana, &na);
    put_behind(&mut bo, &nb);
    wait("they meet directly", 60, || {
        let (a, b) = (the_contact(&ana), the_contact(&bo));
        a["connected"] == true
            && b["connected"] == true
            && a["relayed"] == false
            && b["relayed"] == false
    });
}

/// Ana reaches Bo through hosts only. Bo's device still asks Ana's host, but
/// Ana's laptop says no, so the host names nothing and relays nothing.
#[test]
fn a_contact_not_trusted_back_is_not_reached_through_a_host() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_host, mut ana, mut bo) = two_people(root.path());
    ana.cli(&["contact", "bo", "hosts-only"]);
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut ana, &na);
    // Bo looks for Ana as soon as they meet, while her laptop still trusts
    // him back: only what follows counts.
    let from = bo.log().len();
    put_behind(&mut bo, &nb);
    let since = |bo: &Dev| bo.log().get(from..).unwrap_or_default().to_owned();
    wait("ana's host answers bo", 40, || {
        since(&bo).contains("host named 0 of their devices")
    });
    std::thread::sleep(Duration::from_secs(5));
    assert!(
        !since(&bo).contains("host named 1"),
        "the host named ana's laptop"
    );
    assert_eq!(the_contact(&bo)["connected"], false);
    assert_eq!(the_contact(&ana)["connected"], false);
}

/// Bo met Ana through her host and keeps a session with it, but a call has to
/// ring her laptop: Bo still looks for that, and finds it through the host.
#[test]
fn a_contact_with_a_session_to_the_host_still_finds_the_laptop() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_host, mut ana, mut bo) = two_people_from(root.path(), true);
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::Symmetric));
    put_behind(&mut ana, &na);
    put_behind(&mut bo, &nb);
    wait("bo reaches ana's laptop through her host", 60, || {
        the_contact(&ana)["connected"] == true && the_contact(&ana)["relayed"] == true
    });
    ask(&ana, json!({"cmd": "call-start", "who": "bo"}));
    wait("bo's laptop rings", 15, || standing(&bo) == "ringing");
    ask(&bo, json!({"cmd": "call-answer"}));
    wait("ana's laptop hears the answer", 10, || {
        standing(&ana) == "live"
    });
}

/// A stranger with Ana's token times the host's answer to `connect`, with her
/// laptop far enough away that its answer would show. Nobody agrees, so nobody
/// is named, and the answer takes as long whether the laptop is there or not.
#[test]
fn the_hosts_reply_time_says_nothing_of_who_is_there() {
    use cardinal_crypto::{derive, HybridKeyPair, Purpose};
    use cardinal_encoding::Record;
    use cardinal_link::{
        Bind, CarrierKind, Endpoint, EndpointConfig, MemoryDirectory, Priority, Service, Target,
    };
    use tokio::io::AsyncWriteExt;
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (host, mut ana, _bo) = two_people(root.path());
    ana.cli(&["contact", "bo", "hosts-only"]);
    let na = Nat::new(Kind::Slow);
    put_behind(&mut ana, &na);

    let state = std::fs::read(host.home.join("mailbox/state.json")).unwrap();
    let state: Value = serde_json::from_slice(&state).unwrap();
    let token: [u8; 16] = hex::decode(state["active"][0].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sheet = host.cli(&["recovery", "sheet"]);
    let key = sheet.lines().find(|l| l.contains("Key:")).unwrap();
    let key = key.split_whitespace().last().unwrap();
    let host_key = cardinald::host::read_sheet_key(key).unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{}", host.port).parse().unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let measure = |rt: &tokio::runtime::Runtime| -> Vec<Duration> {
        rt.block_on(async {
            let kp = std::sync::Arc::new(HybridKeyPair::generate());
            let mut config = EndpointConfig::new(kp, MemoryDirectory::new());
            config.connect_timeout = Duration::from_secs(3);
            let bind = Bind {
                udp: Some("127.0.0.1:0".parse().unwrap()),
                tcp: None,
            };
            let endpoint = Endpoint::bind(config, bind).await.unwrap();
            let secret = derive(Purpose::Token, &token);
            let target = Target::invitation(addr, CarrierKind::Udp, host_key, &secret[..]);
            let s = endpoint.connect(target).await.expect("the token opens");
            let mut times = Vec::new();
            while times.len() < 6 {
                tokio::time::sleep(Duration::from_millis(1100)).await;
                let start = std::time::Instant::now();
                let mut st = s
                    .open_stream(Service::RENDEZVOUS, Priority::Interactive)
                    .unwrap();
                let ask = Record::new().with(0, 2u64).with(1, token);
                st.send_message(&cardinal_encoding::Value::Record(ask))
                    .await
                    .unwrap();
                st.shutdown().await.unwrap();
                let v = st.recv_message_max(1 << 20).await.unwrap().unwrap();
                let took = start.elapsed();
                let r = v.as_record().unwrap().clone();
                if r.get(0).and_then(|v| v.as_uint()) != Some(2) {
                    continue; // busy: someone else asked within the second
                }
                assert_eq!(r.record_list(1).unwrap_or_default().len(), 0, "named");
                times.push(took);
            }
            times.sort();
            times
        })
    };
    std::thread::sleep(Duration::from_secs(5));
    let present = measure(&rt);
    ana.stop();
    std::thread::sleep(Duration::from_secs(3));
    let absent = measure(&rt);
    eprintln!("present: {present:?}\nabsent: {absent:?}");
    // Her laptop's own answer takes 80 ms more. A busy machine alone sets
    // the two apart by a fraction of a millisecond.
    let noise = Duration::from_millis(20);
    assert!(
        present[0] <= absent[absent.len() - 1] + noise,
        "the reply time tells whether ana's laptop is present"
    );
}

/// Bo accepts Ana's invitation from behind a NAT, so the session the
/// invitation opened stays theirs: nobody can open another to him. A file Ana
/// sends still reaches him through it.
#[test]
fn a_file_comes_through_the_session_an_invitation_opened() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    ana.start();
    ana.cli(&["init", "--yes", "--name", "ana"]);
    ana.wait_mounted();
    let nat = Nat::new(Kind::Symmetric);
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.env
        .push(("CARDINAL2_TEST_UDP_GATEWAY".into(), nat.gateway.to_string()));
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    // Bo has recorded Ana before he says he is done; Ana records him once
    // she has heard it, a moment later.
    wait("each lists the other, connected", 30, || {
        the_contact(&bo)["connected"] == true && the_contact(&ana)["name"] == "bo"
    });

    let photo: Vec<u8> = (0..300_000u32).map(|n| (n * 13 % 251) as u8).collect();
    let path = root.path().join("photo.jpg");
    std::fs::write(&path, &photo).unwrap();
    let attach = json!([path.to_str().unwrap()]);
    ask(
        &ana,
        json!({"cmd": "say", "who": "bo", "text": "a photo", "attach": attach}),
    );
    let said = |d: &Dev| ask(d, json!({"cmd": "messages", "who": "Ana"}))["messages"].clone();
    wait("bo has it", 20, || {
        said(&bo).as_array().is_some_and(|m| m.len() == 1)
    });
    let id = said(&bo)[0]["id"].clone();
    let to = root.path().join("saved.jpg");
    ask(
        &bo,
        json!({"cmd": "save-attachment", "who": "Ana", "id": id, "index": 0, "to": to}),
    );
    assert_eq!(std::fs::read(&to).unwrap(), photo);
}

/// How long a contact stays in use in these tests, so that they can see what a
/// device does once nobody is turning to anyone.
const BRIEFLY: (&str, &str) = ("CARDINAL2_TEST_IN_USE_SECS", "4");

/// Ends a daemon without a word, as a phone that leaves a network does to
/// the sessions it had there, and starts it again behind `nat`.
fn moves_behind(d: &mut Dev, nat: &Nat) {
    if let Some(mut c) = d.child.take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    d.env.retain(|(k, _)| k != "CARDINAL2_TEST_UDP_GATEWAY");
    d.env
        .push(("CARDINAL2_TEST_UDP_GATEWAY".into(), nat.gateway.to_string()));
    d.start();
    d.wait_mounted();
}

/// The contacts a device has a session with now, as it lists them.
fn connected(d: &Dev) -> bool {
    the_contact(d)["connected"] == true
}

/// Bo has no host, and his one device stays in touch with Ana's host, which is
/// one of her own. Nobody looks for anyone they are not turning to, so her
/// laptop, which moved, does not look for Bo until she calls him: then it
/// finds him through her host (`hosts.md#help-from-a-persons-own-devices`),
/// rings, and a message gets through too.
#[test]
fn a_contact_with_no_host_is_found_through_this_persons_own_device() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (host, mut ana, mut bo) = two_people_with(root.path(), false, &[BRIEFLY], &[BRIEFLY]);
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::PortRestricted));
    put_behind(&mut bo, &nb);
    // Long enough that neither turns to the other any more.
    std::thread::sleep(Duration::from_secs(5));
    put_behind(&mut ana, &na);
    wait("bo stays in touch with ana's host", 40, || connected(&host));
    std::thread::sleep(Duration::from_secs(8));
    assert!(!connected(&ana), "ana's laptop looked for bo unasked");

    ask(&ana, json!({"cmd": "call-start", "who": "bo"}));
    wait("bo rings", 20, || standing(&bo) == "ringing");
    assert!(
        ana.log().contains("helping to") || host.log().contains("helping to 1 of"),
        "not found through the host as a helper"
    );
    ask(&bo, json!({"cmd": "call-answer"}));
    wait("ana hears the answer", 10, || standing(&ana) == "live");
    ask(&ana, json!({"cmd": "call-end"}));
    wait("it ends for bo", 10, || standing(&bo).is_null());

    ana.cli(&["say", "bo", "found you"]);
    wait("bo reads it", 20, || {
        bo.cli(&["messages", "Ana"]).contains("found you")
    });
}

/// Ana's laptop leaves a network without a word while Bo, with no host,
/// still has a session with it there. When Bo rings, the session that looks
/// open does not answer, and Bo finds the laptop where it is now, through her
/// host, without waiting for that session to end (`calls.md#ringing`).
#[test]
fn a_ring_finds_a_device_that_moved_while_its_old_session_looks_open() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let (_host, mut ana, mut bo) = two_people_with(root.path(), false, &[BRIEFLY], &[]);
    let (na, nb) = (Nat::new(Kind::Symmetric), Nat::new(Kind::PortRestricted));
    put_behind(&mut bo, &nb);
    bo.cli(&["say", "Ana", "still here"]);
    wait("bo and ana's laptop are in touch", 40, || {
        connected(&ana) && connected(&bo)
    });
    std::thread::sleep(Duration::from_secs(5));

    moves_behind(&mut ana, &na);
    wait("the laptop is back with its host", 30, || {
        let v = ana.status();
        let d = v["devices"].as_array().unwrap();
        d.iter().any(|d| d["name"] == "host" && d["online"] == true)
    });
    assert!(connected(&bo), "bo's old session ended already");
    let rang = std::time::Instant::now();
    ask(&bo, json!({"cmd": "call-start", "who": "Ana"}));
    wait("ana's laptop rings", 20, || standing(&ana) == "ringing");
    // The old session would take up to half a minute to end by itself.
    assert!(
        rang.elapsed() < Duration::from_secs(15),
        "took {:?}",
        rang.elapsed()
    );
    ask(&ana, json!({"cmd": "call-answer"}));
    wait("bo hears the answer", 10, || standing(&bo) == "live");
}

/// The status of a contact as one device sees them.
fn status_of(d: &Dev, who: &str) -> Value {
    ask(d, json!({"cmd": "contact-status", "who": who}))
}

/// D86, 2026-11-23. Bo's phone, with no host, is on battery behind a
/// router; Ana has no host either, but her desktop is plugged in, so it
/// helps others: an anchor. When the phone wakes it reaches the anchor at
/// the path it knows, and the anchor keeps that session alive while the
/// phone sends no keepalive of its own. Ana's tablet, behind another
/// router, asks her anchor for Bo (`connect` field 3), is introduced, and
/// its message gets through. Before, nobody held a way to the phone, and
/// with no host on either side the tablet could not find it.
#[test]
fn a_phone_that_wakes_reaches_a_contacts_anchor_and_is_found_through_it() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut ana = Dev::new(root.path(), "ana", free_port());
    let mut tablet = Dev::new(root.path(), "tablet", free_port());
    let mut bo = Dev::new(root.path(), "bo", free_port());
    bo.env.push((BRIEFLY.0.into(), BRIEFLY.1.into()));
    let (nt, nb) = (
        Nat::new(Kind::PortRestricted),
        Nat::new(Kind::PortRestricted),
    );
    ana.start();
    ana.cli(&["init", "--yes", "--name", "ana"]);
    ana.wait_mounted();
    tablet.start();
    pair(&ana, &tablet);
    tablet.wait_mounted();
    put_behind(&mut tablet, &nt);
    bo.start();
    bo.cli(&["init", "--yes", "--name", "bo"]);
    bo.wait_mounted();
    let at = format!("127.0.0.1:{}", ana.port);
    let code = ana.cli(&["invite", "--address", &at, "--name", "Ana"]);
    bo.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("each lists the other", 30, || {
        the_contact(&ana)["name"] == "bo" && the_contact(&bo)["name"] == "Ana"
    });
    wait("bo's phone knows a path to the anchor", 30, || {
        status_of(&bo, "Ana")["devices"]
            .as_array()
            .is_some_and(|d| d.iter().any(|d| d["path"]["confirmed_s_ago"].is_u64()))
    });
    // Long enough that Bo turns to nobody.
    std::thread::sleep(Duration::from_secs(5));

    // The phone sleeps, and wakes behind a router, on battery.
    moves_behind(&mut bo, &nb);
    ask(
        &bo,
        json!({"cmd": "conditions", "plugged_in": false, "metered": false}),
    );
    wait("the phone reaches the anchor", 30, || connected(&ana));
    let theirs = |d: &Dev, who: &str| {
        let v = status_of(d, who);
        let all = v["devices"].as_array().cloned().unwrap_or_default();
        all.into_iter().find(|x| x["online"] == true)
    };
    let kept = |d: &Dev, who: &str| theirs(d, who).is_some_and(|x| x["kept_alive_s"].is_u64());
    assert!(kept(&ana, "bo"), "{}", status_of(&ana, "bo"));
    // The anchor is one of the phone's lifelines (`sync.md#neighbours`);
    // the phone sends it no pings, and only answers the anchor's.
    wait("the phone leaves the keepalives to the anchor", 90, || {
        theirs(&bo, "Ana").is_some_and(|x| x["neighbour"] == true && x["kept_alive_s"].is_null())
    });
    assert_eq!(
        theirs(&ana, "bo").unwrap()["kept_alive_s"],
        20,
        "{}",
        status_of(&ana, "bo")
    );

    // Ana's tablet, behind its own router, writes to Bo: it asks the anchor.
    tablet.cli(&["say", "bo", "through your anchor"]);
    wait("bo reads it", 40, || {
        bo.cli(&["messages", "Ana"]).contains("through your anchor")
    });
    assert!(
        ana.log().contains("helping to 1 of"),
        "the anchor did not introduce them"
    );
    assert!(kept(&ana, "bo"), "the anchor let the phone go");
}

/// The devices of `who` as `d` sees them.
fn devices_of(d: &Dev, who: &str) -> Vec<Value> {
    status_of(d, who)["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// How often `d` pings each device of `who` it keeps as a neighbour and is
/// in touch with, in seconds (null for none); empty if it is in touch with
/// none.
fn neighbour_pings(d: &Dev, who: &str) -> Vec<Value> {
    devices_of(d, who)
        .iter()
        .filter(|x| x["neighbour"] == true && x["online"] == true)
        .map(|x| x["kept_alive_s"].clone())
        .collect()
}

/// Whether `d` pings every neighbour of `who`'s it is in touch with as
/// `every` says, and is in touch with at least one.
fn pings_neighbours(d: &Dev, who: &str, every: Value) -> bool {
    let all = neighbour_pings(d, who);
    !all.is_empty() && all.iter().all(|x| *x == every)
}

/// Whether `d` is in touch with a device of `who` it keeps as a neighbour.
fn neighbour_online(d: &Dev, who: &str) -> bool {
    devices_of(d, who)
        .iter()
        .any(|x| x["neighbour"] == true && x["online"] == true)
}

/// What a group's conversation holds on a device, as `from: text`.
fn said_in(d: &Dev, group: &str) -> Vec<String> {
    let r = common::reply(d, &json!({"cmd": "messages", "group": group}));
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

/// `sync.md#neighbours`, 2026-11-23: neighbours are what keep a family
/// group from becoming a frustrating mess of sporadic delivery. Ana, Bo,
/// Cy and Di each have a phone on battery behind a router of their own;
/// Ana's desktop, plugged in, is the one anchor, and the only trusted
/// contact the others share. Each phone keeps its neighbours in the group
/// (at most three, as a phone), and the anchor keeps those sessions alive.
/// When the anchor restarts, the phones join it again by themselves; a
/// message any of them writes then reaches all the others with nobody
/// opening a conversation; and a phone that wakes on another network is
/// joined to its neighbours again. Before, a phone reached out only on
/// waking, and the anchor, which cannot reach a phone behind a router, lost
/// them all when it restarted.
///
/// Keepalives (`sync.md#neighbours`, 2026-11-23): a phone on battery with
/// an anchor sends no pings of its own; a phone that is charging pings as
/// an anchor does; and once nobody in the family helps, the phones ping
/// their neighbours about every two minutes.
#[test]
fn a_family_group_hears_each_other_through_its_neighbours() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut desk = Dev::new(root.path(), "ana", free_port());
    let mut phone = Dev::new(root.path(), "phone", free_port());
    desk.start();
    desk.cli(&["init", "--yes", "--name", "ana"]);
    desk.wait_mounted();
    phone.start();
    pair(&desk, &phone);
    phone.wait_mounted();
    let mut family: Vec<Dev> = Vec::new();
    for name in ["bo", "cy", "di"] {
        let mut d = Dev::new(root.path(), name, free_port());
        // Nobody turns to anyone for long: the neighbours carry it all.
        d.env.push((BRIEFLY.0.into(), BRIEFLY.1.into()));
        d.start();
        d.cli(&["init", "--yes", "--name", name]);
        d.wait_mounted();
        let at = format!("127.0.0.1:{}", desk.port);
        let code = desk.cli(&["invite", "--address", &at, "--name", "Ana"]);
        d.cli(&["accept", code.trim(), "--name", "Ana"]);
        wait("ana lists them", 30, || {
            desk.cli(&["contacts"]).contains(name)
        });
        family.push(d);
    }
    // Two-person spaces only so far: each keeps its lifelines, all it has.
    for d in &family {
        wait("a lifeline to each of ana's devices", 30, || {
            let all = devices_of(d, "Ana");
            all.len() == 2 && all.iter().all(|x| x["neighbour"] == true)
        });
    }
    let made = ask(
        &desk,
        json!({"cmd": "group-create", "name": "Family", "people": ["bo", "cy", "di"]}),
    );
    let g = made["group"].as_str().unwrap().to_owned();
    for d in &family {
        wait("the offer arrives", 30, || {
            ask(d, json!({"cmd": "groups"}))["offers"]
                .as_array()
                .is_some_and(|o| o.iter().any(|o| o["name"] == "Family"))
        });
        ask(d, json!({"cmd": "group-join", "group": g}));
    }
    wait("ana's phone has the group", 30, || {
        ask(&phone, json!({"cmd": "groups"}))["groups"]
            .as_array()
            .is_some_and(|x| x.iter().any(|x| x["name"] == "Family"))
    });

    // Everyone's phone goes behind a router of its own, on battery.
    let nats: Vec<Nat> = (0..5).map(|_| Nat::new(Kind::PortRestricted)).collect();
    put_behind(&mut phone, &nats[0]);
    for (d, n) in family.iter_mut().zip(&nats[1..4]) {
        put_behind(d, n);
    }
    let on_battery = json!({"cmd": "conditions", "plugged_in": false, "metered": false});
    ask(&phone, on_battery.clone());
    for d in &family {
        ask(d, on_battery.clone());
    }
    ask(
        &desk,
        json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    for d in &family {
        wait("the phone is in touch with the anchor", 40, || {
            neighbour_online(d, "Ana")
        });
    }
    // Bounds: a phone keeps at most three in its one group.
    for d in &family {
        let n = devices_of(d, "Ana")
            .iter()
            .filter(|x| x["neighbour"] == true)
            .count();
        assert!(n <= 3, "{}", status_of(d, "Ana"));
    }
    // On battery, with an anchor: no pings of their own.
    for d in &family {
        wait("the phone leaves the keepalives to the anchor", 60, || {
            pings_neighbours(d, "Ana", Value::Null)
        });
    }
    // Charging, a phone helps, and pings as an anchor does.
    let charging = json!({"cmd": "conditions", "plugged_in": true, "metered": false});
    ask(&family[0], charging);
    wait("the charging phone pings like an anchor", 30, || {
        pings_neighbours(&family[0], "Ana", json!(20))
    });
    ask(&family[0], on_battery.clone());
    wait(
        "off the charger it leaves them to the anchor again",
        30,
        || pings_neighbours(&family[0], "Ana", Value::Null),
    );

    // The anchor restarts: the phones join it again by themselves.
    desk.stop();
    desk.start();
    desk.wait_mounted();
    ask(
        &desk,
        json!({"cmd": "conditions", "plugged_in": true, "metered": false}),
    );
    for d in &family {
        wait("the phone joins the anchor again", 150, || {
            neighbour_online(d, "Ana")
        });
    }
    // A phone only answers the anchor, so it learns the old session is gone
    // when the anchor goes quiet on it.
    wait("the anchor holds every phone again", 150, || {
        ask(&desk, json!({"cmd": "contacts"}))["contacts"]
            .as_array()
            .is_some_and(|c| c.iter().all(|c| c["connected"] == true))
    });

    // Bo writes; nobody opens anything, and everyone has it promptly.
    let start = std::time::Instant::now();
    ask(
        &family[0],
        json!({"cmd": "say", "group": g, "text": "dinner at six"}),
    );
    for d in family[1..].iter().chain([&phone, &desk]) {
        wait("bo's message arrives", 20, || {
            said_in(d, &g)
                .iter()
                .any(|m| m.ends_with(": dinner at six"))
        });
    }
    assert!(start.elapsed() < Duration::from_secs(20));

    // Cy's phone sleeps and wakes on another network: joined again.
    moves_behind(&mut family[1], &nats[4]);
    ask(&family[1], on_battery.clone());
    wait("cy's phone is joined to its neighbours again", 40, || {
        neighbour_online(&family[1], "Ana")
    });
    ask(
        &family[2],
        json!({"cmd": "say", "group": g, "text": "on my way"}),
    );
    for d in [&family[0], &family[1], &phone] {
        wait("di's message arrives", 20, || {
            said_in(d, &g).iter().any(|m| m.ends_with(": on my way"))
        });
    }

    // The desktop goes on battery too: nobody in the family helps, so no
    // anchor. The phones ping their neighbours, but only every two minutes.
    ask(&desk, on_battery.clone());
    for d in &family {
        wait(
            "with no anchor, the phone pings every two minutes",
            180,
            || pings_neighbours(d, "Ana", json!(120)),
        );
    }
}

/// Node round 1219g (android2-7): a device just added to its person's
/// account, and not started again since, turns to a contact of theirs whom
/// only the older device is in touch with. It asks that device where they
/// are and reaches them, and the session stands: it does not reject their
/// device proof. Before, the account space that came in its catch-up was
/// not taken for the account when it first arrived, so the device never
/// learned that the contact's devices may reach it.
#[test]
fn a_device_just_added_reaches_a_contact_through_the_older_one() {
    if !fuse_available() {
        eprintln!("skipping: /dev/fuse or fusermount3 is not available");
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    let mut sam = Dev::new(root.path(), "sam", free_port());
    phone.start();
    phone.cli(&["init", "--yes", "--name", "Ana"]);
    phone.wait_mounted();
    sam.start();
    sam.cli(&["init", "--yes", "--name", "sam"]);
    sam.wait_mounted();
    let at = format!("127.0.0.1:{}", phone.port);
    let code = phone.cli(&["invite", "--address", &at, "--name", "Sam"]);
    sam.cli(&["accept", code.trim(), "--name", "Ana"]);
    wait("each lists the other", 30, || {
        the_contact(&phone)["name"] == "sam" && the_contact(&sam)["name"] == "Ana"
    });
    // Sam can reach the phone, and nothing can reach Sam.
    let ns = Nat::new(Kind::Symmetric);
    put_behind(&mut sam, &ns);
    sam.cli(&["say", "Ana", "still here"]);
    wait("sam and the phone are in touch", 40, || {
        connected(&phone) && connected(&sam)
    });

    // The laptop joins Ana, and goes on running.
    let mut laptop = Dev::new(root.path(), "laptop", free_port());
    laptop.start();
    pair(&phone, &laptop);
    wait("the laptop lists sam", 30, || {
        the_contact(&laptop)["name"] == "sam"
    });
    let from = (laptop.log().len(), sam.log().len());
    laptop.cli(&["say", "sam", "from the new laptop"]);
    wait("sam reads it", 30, || {
        sam.cli(&["messages", "Ana"])
            .contains("from the new laptop")
    });
    let rejected = |d: &Dev, from: usize| {
        let log = d.log();
        log.get(from..)
            .unwrap_or_default()
            .contains("device proof rejected")
    };
    wait("the laptop reaches sam", 60, || {
        assert!(!rejected(&laptop, from.0), "{}", laptop.log());
        assert!(!rejected(&sam, from.1), "{}", sam.log());
        connected(&laptop)
    });
    // and it stands
    std::thread::sleep(Duration::from_secs(5));
    assert!(connected(&laptop));
    assert!(!rejected(&laptop, from.0), "{}", laptop.log());
    assert!(!rejected(&sam, from.1), "{}", sam.log());
}
