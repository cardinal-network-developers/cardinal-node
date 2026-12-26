//! Pairing says nothing where the service was told to say nothing
//! (found 2026-11-25): with `--no-discovery` a code being shown was still
//! advertised by multicast DNS, one being typed was still looked for, and
//! the pairing socket was bound to every address whatever `--listen` said.
//!
//! What a service has open is read from `/proc`, and multicast is listened
//! for on loopback, on a port of the test's own (the interface the service
//! would use if it used any is named to it, so that even a service with
//! the fault announces on loopback alone).
#![cfg(target_os = "linux")]

mod common;

use common::*;
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

/// A socket in the multicast DNS group on loopback, at `port`.
fn in_group(port: u16) -> std::io::Result<UdpSocket> {
    let s = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    s.set_reuse_address(true)?;
    s.set_reuse_port(true)?;
    s.bind(&SocketAddr::from((GROUP, port)).into())?;
    s.join_multicast_v4(&GROUP, &Ipv4Addr::LOCALHOST)?;
    s.set_multicast_if_v4(&Ipv4Addr::LOCALHOST)?;
    s.set_multicast_loop_v4(true)?;
    Ok(s.into())
}

/// Someone listening to the group on loopback, if loopback carries
/// multicast here, and the port.
fn listener() -> Option<(UdpSocket, u16)> {
    let port = free_port();
    let (a, b) = (in_group(port).ok()?, in_group(port).ok()?);
    b.set_read_timeout(Some(Duration::from_millis(500))).ok()?;
    a.send_to(b"probe", (GROUP, port)).ok()?;
    let mut buf = [0u8; 16];
    matches!(b.recv_from(&mut buf), Ok((5, _))).then_some((b, port))
}

/// How many datagrams came to the group within `within`.
fn heard(l: &UdpSocket, within: Duration) -> usize {
    let until = Instant::now() + within;
    let mut buf = [0u8; 2048];
    let mut n = 0;
    while Instant::now() < until {
        if l.recv_from(&mut buf).is_ok() {
            n += 1;
        }
    }
    n
}

/// Starts a device listening on `ip` alone, with multicast, if it uses
/// any, on loopback at `mdns`.
fn start(d: &mut Dev, ip: &str, mdns: u16, args: &[&str]) {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.home.join("daemon.log"))
        .unwrap();
    let child = d
        .cmd()
        .args(["daemon", "--no-mount", "--name", d.name, "--listen"])
        .arg(format!("{ip}:{}", d.port))
        .arg("--mdns-port")
        .arg(mdns.to_string())
        .args(args)
        .env("CARDINAL2_TEST_MDNS_INTERFACE", "127.0.0.1")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    d.child = Some(child);
    wait("the service up", 20, || {
        d.try_cli(&["status"]).status.success()
    });
}

/// The local address of every UDP socket the service has open, of either
/// family.
fn udp_sockets(d: &Dev) -> Vec<SocketAddr> {
    let pid = d.child.as_ref().unwrap().id();
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap();
    let inodes: Vec<String> = fds
        .filter_map(|f| std::fs::read_link(f.ok()?.path()).ok())
        .filter_map(|l| {
            let l = l.to_str()?.strip_prefix("socket:[")?;
            Some(l.strip_suffix(']')?.to_owned())
        })
        .collect();
    let mut out = Vec::new();
    for table in ["udp", "udp6"] {
        let text = std::fs::read_to_string(format!("/proc/{pid}/net/{table}")).unwrap();
        for row in text.lines().skip(1) {
            let f: Vec<&str> = row.split_whitespace().collect();
            if !inodes.iter().any(|i| *i == f[9]) {
                continue;
            }
            let (ip, port) = f[1].split_once(':').unwrap();
            let port = u16::from_str_radix(port, 16).unwrap();
            // each 32 bits as the machine holds them
            let bytes: Vec<u8> = (0..ip.len() / 8)
                .flat_map(|w| {
                    u32::from_str_radix(&ip[w * 8..w * 8 + 8], 16)
                        .unwrap()
                        .to_ne_bytes()
                })
                .collect();
            let ip: std::net::IpAddr = match <[u8; 4]>::try_from(&bytes[..]) {
                Ok(v4) => v4.into(),
                Err(_) => <[u8; 16]>::try_from(&bytes[..]).unwrap().into(),
            };
            out.push(SocketAddr::new(ip, port));
        }
    }
    out
}

/// A code being shown, and what is said of where to find it.
struct Showing {
    child: Child,
    out: BufReader<std::process::ChildStdout>,
    code: String,
    at: SocketAddr,
}

fn show(d: &Dev) -> Showing {
    let mut child = d
        .cmd()
        .arg("pair")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let (mut code, mut at) = (None, None);
    let mut line = String::new();
    while code.is_none() || at.is_none() {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "pair ended early");
        let l = line.trim();
        if let Some(c) = l.strip_prefix("cardinal2 pair ") {
            code = Some(c.to_owned());
        }
        if let Some(i) = l.find("--at ") {
            let shown = l[i + 5..].trim_end_matches(|c: char| !c.is_ascii_digit());
            at = Some(shown.parse().unwrap());
        }
    }
    Showing {
        child,
        out,
        code: code.unwrap(),
        at: at.unwrap(),
    }
}

/// With discovery off, nothing about pairing is announced or listened for
/// by multicast on either side; the code with the address still pairs.
#[test]
fn with_discovery_off_pairing_is_by_the_code_and_the_address_alone() {
    let Some((group, mdns)) = listener() else {
        skipping("multicast on loopback is unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    start(&mut a, "127.0.0.1", mdns, &["--no-discovery"]);
    start(&mut b, "127.0.0.1", mdns, &["--no-discovery"]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let mut showing = show(&b);
    // Shown: an advertisement would come at once and each second.
    assert_eq!(heard(&group, Duration::from_millis(2500)), 0, "announced");
    let open = udp_sockets(&b);
    assert!(open.iter().all(|s| s.port() != mdns), "{open:?}");
    // Typed without the address: not looked for, said at once, and true.
    let typing = Instant::now();
    let typed = a
        .cmd()
        .args(["pair", &showing.code])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let open = udp_sockets(&a);
    assert!(open.iter().all(|s| s.port() != mdns), "{open:?}");
    assert_eq!(heard(&group, Duration::from_millis(1500)), 0, "asked for");
    let typed = typed.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&typed.stderr);
    assert!(!typed.status.success());
    assert!(
        said.contains("does not look for others on the local network: give it the address shown with the code")
            && said.contains(&format!("`cardinal2 pair {} --at <address>`", showing.code)),
        "{said}"
    );
    assert!(typing.elapsed() < Duration::from_secs(10), "{said}");
    // With it, it pairs.
    let at = showing.at.to_string();
    let typed = a.cli(&["pair", &showing.code, "--at", &at]);
    assert!(typed.contains("Added"), "{typed}");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut showing.out, &mut rest).unwrap();
    assert!(showing.child.wait().unwrap().success(), "{rest}");
    assert_eq!(heard(&group, Duration::from_millis(500)), 0, "joining");
}

/// The pairing socket is where the service listens, and no other address
/// is given for it.
#[test]
fn the_pairing_socket_is_bound_where_the_service_listens() {
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    let mdns = free_port();
    start(&mut a, "127.0.0.1", mdns, &["--no-discovery"]);
    start(&mut b, "127.0.0.9", mdns, &["--no-discovery"]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let before = udp_sockets(&b);
    let showing = show(&b);
    let open: Vec<SocketAddr> = udp_sockets(&b)
        .into_iter()
        .filter(|s| !before.contains(s))
        .collect();
    assert_eq!(open, [showing.at], "the socket, and the address shown");
    assert_eq!(showing.at.ip(), Ipv4Addr::new(127, 0, 0, 9));
    let at = showing.at.to_string();
    let typed = a.cli(&["pair", &showing.code, "--at", &at]);
    assert!(typed.contains("Added"), "{typed}");
    let mut showing = showing;
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut showing.out, &mut rest).unwrap();
    assert!(showing.child.wait().unwrap().success(), "{rest}");
}

/// With discovery on, a code is found by it, and nothing the two services
/// have open is bound to every address.
#[test]
fn with_discovery_on_a_code_is_found_and_no_socket_is_on_every_address() {
    let Some((_group, mdns)) = listener() else {
        skipping("multicast on loopback is unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    start(&mut a, "127.0.0.1", mdns, &[]);
    start(&mut b, "127.0.0.1", mdns, &[]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let mut showing = show(&b);
    wait("the code advertised", 5, || {
        udp_sockets(&b).iter().any(|s| s.port() == mdns)
    });
    wait("devices looked for", 5, || {
        udp_sockets(&a).iter().any(|s| s.port() == mdns)
    });
    for d in [&a, &b] {
        let open = udp_sockets(d);
        assert!(open.iter().all(|s| !s.ip().is_unspecified()), "{open:?}");
    }
    let typed = a.cli(&["pair", &showing.code]);
    assert!(typed.contains("Added"), "{typed}");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut showing.out, &mut rest).unwrap();
    assert!(showing.child.wait().unwrap().success(), "{rest}");
}

/// The code a showing's command line shows, with what it said once it
/// ended, and whether it ended well.
fn ended(mut s: Showing) -> (bool, String) {
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut s.out, &mut rest).unwrap();
    (s.child.wait().unwrap().success(), rest)
}

/// A code on show can be stopped (D315): `cardinal2 pair --stop` ends it,
/// the command line waiting on it says so and ends, the socket is closed,
/// the advertisement ends, and the code typed finds nothing. While it
/// shows, `pair-status` and `status`'s `pairing` give its addresses; once
/// stopped, `pair-status` says `idle` and `status` no pairing. Stopping
/// with no code on show does nothing.
#[test]
fn a_code_stopped_is_no_longer_listened_for_nor_advertised() {
    let Some((_group, mdns)) = listener() else {
        skipping("multicast on loopback is unavailable");
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    start(&mut a, "127.0.0.1", mdns, &[]);
    start(&mut b, "127.0.0.1", mdns, &[]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let on_mdns = |d: &Dev| udp_sockets(d).iter().filter(|s| s.port() == mdns).count();
    let before = on_mdns(&b);
    let showing = show(&b);
    wait("the code advertised", 5, || on_mdns(&b) > before);
    // where it listens, while it shows, as `pair-show` gave it
    let st = ask(&b, &serde_json::json!({"cmd": "pair-status"}));
    assert_eq!(st["state"], "showing", "{st}");
    assert_eq!(st["code"], showing.code.as_str(), "{st}");
    let at = showing.at.to_string();
    assert_eq!(st["addrs"], serde_json::json!([at]), "{st}");
    let status = ask(&b, &serde_json::json!({"cmd": "status"}));
    assert_eq!(status["pairing"]["state"], "showing", "{status}");
    assert_eq!(
        status["pairing"]["addrs"],
        serde_json::json!([at]),
        "{status}"
    );

    let said = b.cli(&["pair", "--stop"]);
    assert!(said.contains("Stopped"), "{said}");
    let code = showing.code.clone();
    let (ok, rest) = ended(showing);
    assert!(
        !ok,
        "the command line waiting on the code ends, and says why: {rest}"
    );
    let st = ask(&b, &serde_json::json!({"cmd": "pair-status"}));
    assert_eq!(st["state"], "idle", "{st}");
    assert!(st.get("addrs").is_none_or(|v| v.is_null()), "{st}");
    let status = ask(&b, &serde_json::json!({"cmd": "status"}));
    assert!(
        status.get("pairing").is_none_or(|v| v.is_null()),
        "{status}"
    );
    // no longer listened for, nor advertised
    wait("the code's socket closed", 5, || {
        !udp_sockets(&b).iter().any(|s| s.to_string() == at)
    });
    wait("the advertisement ended", 5, || on_mdns(&b) == before);
    // the code typed finds nothing, by the network or by the address
    let o = a.try_cli(&["pair", &code]);
    assert!(
        !o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let o = a.try_cli(&["pair", &code, "--at", &at]);
    assert!(
        !o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(!b.log().contains("paired with"), "{}", b.log());
    // with none on show, stopping does nothing
    let said = b.cli(&["pair", "--stop"]);
    assert!(said.contains("shows no code"), "{said}");
    assert_eq!(
        ask(&b, &serde_json::json!({"cmd": "pair-status"}))["state"],
        "idle"
    );
    // and a new code pairs
    let mut showing = show(&b);
    let typed = a.cli(&["pair", &showing.code]);
    assert!(typed.contains("Added"), "{typed}");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut showing.out, &mut rest).unwrap();
    assert!(showing.child.wait().unwrap().success(), "{rest}");
}

/// One code at a time (D315): showing a new code ends the one before. The
/// command line that showed the first says so and ends; the first code
/// typed fails, at its own address; `pair-status` says the second, with
/// the addresses `pair-show` gave, and the second pairs.
#[test]
fn showing_a_new_code_ends_the_one_before() {
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    let mdns = free_port();
    start(&mut a, "127.0.0.1", mdns, &["--no-discovery"]);
    start(&mut b, "127.0.0.1", mdns, &["--no-discovery"]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let first = show(&b);
    let second = ask(&b, &serde_json::json!({"cmd": "pair-show"}));
    let code = second["code"].as_str().unwrap().to_owned();
    assert_ne!(code, first.code);
    let (old_code, old_at) = (first.code.clone(), first.at.to_string());
    let (ok, rest) = ended(first);
    assert!(
        !ok,
        "the command line that showed the first code ends: {rest}"
    );
    let st = ask(&b, &serde_json::json!({"cmd": "pair-status"}));
    assert_eq!(st["state"], "showing", "{st}");
    assert_eq!(st["code"], code.as_str(), "{st}");
    assert_eq!(st["addrs"], second["addrs"], "{st}");
    wait("the first code's socket closed", 5, || {
        !udp_sockets(&b).iter().any(|s| s.to_string() == old_at)
    });
    let o = a.try_cli(&["pair", &old_code, "--at", &old_at]);
    assert!(
        !o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    // the first one's end changed nothing of the second
    let st = ask(&b, &serde_json::json!({"cmd": "pair-status"}));
    assert_eq!(
        (&st["state"], &st["code"]),
        (&"showing".into(), &code.as_str().into()),
        "{st}"
    );
    let at = second["addrs"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|a| a.as_str().filter(|a| a.starts_with("127.")))
        .unwrap()
        .to_owned();
    let typed = a.cli(&["pair", &code, "--at", &at]);
    assert!(typed.contains("Added"), "{typed}");
    wait("joined", 30, || {
        ask(&b, &serde_json::json!({"cmd": "pair-status"}))["state"] == "joined"
    });
}

/// A pairing that failed is cleared by stopping it (D317): with the code
/// typed wrong too often, `pair-status` says `failed` and `status` gives
/// it; once stopped, `pair-status` says `idle` and `status` no pairing,
/// and the command line says it was cleared. Stopping again does nothing.
#[test]
fn a_failed_pairing_is_cleared_by_stopping() {
    let root = tempfile::tempdir().unwrap();
    let mut a = Dev::new(root.path(), "laptop", free_port());
    let mut b = Dev::new(root.path(), "phone", free_port());
    let mdns = free_port();
    start(&mut a, "127.0.0.1", mdns, &["--no-discovery"]);
    start(&mut b, "127.0.0.1", mdns, &["--no-discovery"]);
    a.cli(&["init", "--yes", "--name", "Ana"]);
    let shown = ask(&b, &serde_json::json!({"cmd": "pair-show"}));
    let code = shown["code"].as_str().unwrap().to_owned();
    let at = shown["addrs"][0].as_str().unwrap().to_owned();
    // the same channel, another last word: typed wrong
    let (head, last) = code.rsplit_once('-').unwrap();
    let other = if last == "zoo" { "zone" } else { "zoo" };
    let wrong = format!("{head}-{other}");
    for _ in 0..3 {
        let o = a.try_cli(&["pair", &wrong, "--at", &at]);
        assert!(
            !o.status.success(),
            "{}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
    wait("the pairing failed", 30, || {
        ask(&b, &serde_json::json!({"cmd": "pair-status"}))["state"] == "failed"
    });
    let status = ask(&b, &serde_json::json!({"cmd": "status"}));
    assert_eq!(status["pairing"]["state"], "failed", "{status}");

    let said = b.cli(&["pair", "--stop"]);
    assert!(said.contains("cleared"), "{said}");
    let st = ask(&b, &serde_json::json!({"cmd": "pair-status"}));
    assert_eq!(st["state"], "idle", "{st}");
    assert!(st.get("error").is_none_or(|v| v.is_null()), "{st}");
    let status = ask(&b, &serde_json::json!({"cmd": "status"}));
    assert!(
        status.get("pairing").is_none_or(|v| v.is_null()),
        "{status}"
    );
    let said = b.cli(&["pair", "--stop"]);
    assert!(said.contains("shows no code"), "{said}");
    assert_eq!(
        ask(&b, &serde_json::json!({"cmd": "pair-status"}))["state"],
        "idle"
    );
}
