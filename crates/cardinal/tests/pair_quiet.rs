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
        .env("CARDINAL_TEST_MDNS_INTERFACE", "127.0.0.1")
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
        if let Some(c) = l.strip_prefix("cardinal pair ") {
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
        said.contains("does not look for others on the local network") && said.contains("--at"),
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
