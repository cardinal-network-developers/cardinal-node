//! The addresses a device offers (D316): with a pairing code, in an
//! invitation that names no host, and as `cardinal2 host`'s suggestion.
//! Each local network's and VPN's address, local networks first; never
//! loopback, link-local or a mobile carrier's.
//!
//! The service listens on every address, as an installed one does, and is
//! told its interfaces by `CARDINAL2_TEST_INTERFACES` (debug builds only),
//! so what it offers is the same on every machine. Network namespaces with
//! real interfaces are round 1219f's lab, outside the tiers.
#![cfg(target_os = "linux")]

mod common;

use cardinal_contact::{Address, Invitation};
use common::*;
use std::process::Stdio;

/// A phone away from home: loopback, the carrier's address, link-local,
/// and a WireGuard tunnel home (point-to-point).
const AWAY_PHONE: &str = "lo loopback 127.0.0.1/8; rmnet_data0 10.232.202.250/24; \
                          rmnet_data0 169.254.7.7/16; tun0 p2p 172.20.4.20/24";

/// A computer at home: a tunnel first in the system's order, then Wi-Fi.
const AT_HOME: &str = "lo loopback 127.0.0.1/8; wg0 p2p 10.8.0.2/24; wlan0 192.168.1.20/24";

/// The Android emulator: Wi-Fi on `wlan0`, and the carrier's network on
/// `eth0`, a name the rules take for a local network (android2-8).
const EMULATOR: &str = "lo loopback 127.0.0.1/8; wlan0 10.0.2.16/24; eth0 10.0.2.15/24";

/// The emulator with Wi-Fi off.
const EMULATOR_NO_WIFI: &str = "lo loopback 127.0.0.1/8; eth0 10.0.2.15/24";

/// Only loopback and a carrier's.
const NOWHERE: &str = "lo loopback 127.0.0.1/8; ccmni0 100.72.9.9/10";

fn start(d: &mut Dev, interfaces: &str) {
    start_with(d, interfaces, &[]);
}

fn start_with(d: &mut Dev, interfaces: &str, env: &[(&str, &std::path::Path)]) {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.home.join("daemon.log"))
        .unwrap();
    let child = d
        .cmd()
        .args(["daemon", "--no-mount", "--no-discovery", "--name", d.name])
        .arg("--listen")
        .arg(format!("0.0.0.0:{}", d.port))
        .env("CARDINAL2_TEST_INTERFACES", interfaces)
        .envs(env.iter().copied())
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    d.child = Some(child);
    wait("the service up", 20, || {
        d.try_cli(&["status"]).status.success()
    });
}

fn addrs(v: &serde_json::Value) -> Vec<String> {
    let all = v["addrs"].as_array().cloned().unwrap_or_default();
    all.iter()
        .map(|a| a.as_str().unwrap().rsplit_once(':').unwrap().0.to_owned())
        .collect()
}

/// A code shows each local network's and VPN's address, local networks
/// first, and neither loopback nor a carrier's; with none, no address at
/// all, the code still found by local discovery or Bluetooth.
#[test]
fn a_code_shows_the_local_networks_and_vpns_alone() {
    let root = tempfile::tempdir().unwrap();
    for (name, interfaces, want) in [
        ("phone", AWAY_PHONE, &["172.20.4.20"][..]),
        ("laptop", AT_HOME, &["192.168.1.20", "10.8.0.2"][..]),
        ("tablet", NOWHERE, &[][..]),
    ] {
        let mut d = Dev::new(root.path(), name, free_port());
        start(&mut d, interfaces);
        let shown = ask(&d, &serde_json::json!({"cmd": "pair-show"}));
        assert_eq!(addrs(&shown), want, "{name}: {shown}");
        let port = d.port.to_string();
        let st = ask(&d, &serde_json::json!({"cmd": "pair-status"}));
        assert_eq!(st["addrs"], shown["addrs"], "{st}");
        for a in st["addrs"].as_array().unwrap() {
            assert!(!a.as_str().unwrap().ends_with(&port), "the code's own port");
        }
        d.stop();
    }
}

/// An invitation with no host names this device at its local network's
/// address, else its VPN's; with neither, it is refused, in words that say
/// what the person can do. One given is used as given.
#[test]
fn an_invitation_without_a_host_names_a_local_network_or_vpn() {
    let root = tempfile::tempdir().unwrap();
    for (name, interfaces, want) in [
        ("phone", AWAY_PHONE, Some("172.20.4.20")),
        ("laptop", AT_HOME, Some("192.168.1.20")),
        ("tablet", NOWHERE, None),
    ] {
        let mut d = Dev::new(root.path(), name, free_port());
        start(&mut d, interfaces);
        d.cli(&["init", "--yes", "--name", name]);
        let o = d.try_cli(&["invite", "--name", "Ana"]);
        let out = String::from_utf8_lossy(&o.stdout);
        let err = String::from_utf8_lossy(&o.stderr);
        match want {
            Some(ip) => {
                assert!(o.status.success(), "{name}: {err}");
                let code = Invitation::from_text(out.trim()).unwrap();
                let at = code.endpoint.as_ref().unwrap().address().unwrap();
                assert_eq!(at, Address::Ip(ip.parse().unwrap()), "{name}");
                assert_eq!(
                    code.endpoint.as_ref().unwrap().port(),
                    Some(d.port),
                    "{name}"
                );
            }
            None => {
                assert!(!o.status.success(), "{name}: {out}");
                assert!(
                    err.contains("this device is on no local network or VPN"),
                    "{err}"
                );
                assert!(err.contains("(`cardinal2 host` on it)"), "{err}");
                assert!(!err.contains("127.0.0.1"), "{err}");
                // given, it is used as given
                let given = "203.0.113.9:7171";
                let code = d.cli(&["invite", "--name", "Ana", "--address", given]);
                let code = Invitation::from_text(code.trim()).unwrap();
                let at = code.endpoint.as_ref().unwrap().address().unwrap();
                assert_eq!(at, Address::Ip([203, 0, 113, 9].into()));
            }
        }
        d.stop();
    }
}

/// `cardinal2 host` given no address suggests each local network's and
/// VPN's address, never the carrier's the default route may leave from.
#[test]
fn a_host_given_no_address_is_shown_the_local_networks() {
    let root = tempfile::tempdir().unwrap();
    let mut d = Dev::new(root.path(), "laptop", free_port());
    start(&mut d, AT_HOME);
    d.cli(&["init", "--yes", "--name", "Ana"]);
    let o = d.try_cli(&["host"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    let p = d.port;
    assert!(
        err.contains(&format!(
            "for the networks it is on, `cardinal2 host --address 192.168.1.20:{p} \
             --address 10.8.0.2:{p}`."
        )),
        "{err}"
    );
    d.stop();
    let mut phone = Dev::new(root.path(), "phone", free_port());
    start(&mut phone, AWAY_PHONE);
    phone.cli(&["init", "--yes", "--name", "Bo"]);
    let o = phone.try_cli(&["host"]);
    let err = String::from_utf8_lossy(&o.stderr);
    let p = phone.port;
    assert!(
        err.contains(&format!(
            "for this network, `cardinal2 host --address 172.20.4.20:{p}`."
        )),
        "{err}"
    );
    assert!(!err.contains("10.232.202.250"), "{err}");
    phone.stop();
}

/// The app that embeds the service says which interfaces are a mobile
/// carrier's or a VPN's (`CARDINAL2_INTERFACE_KINDS` names its file), and
/// its word is taken over the names, as soon as it writes it: the
/// emulator's carrier `eth0` is no longer offered, with a code or in an
/// invitation. A file malformed is not used, and the log says so.
#[test]
fn the_apps_word_on_its_interfaces_is_taken() {
    let root = tempfile::tempdir().unwrap();
    let mut d = Dev::new(root.path(), "phone", free_port());
    let kinds = root.path().join("interface-kinds");
    start_with(
        &mut d,
        EMULATOR,
        &[("CARDINAL2_INTERFACE_KINDS", kinds.as_path())],
    );
    let show = |d: &Dev| addrs(&ask(d, &serde_json::json!({"cmd": "pair-show"})));
    // nothing said yet: the names judge
    assert_eq!(show(&d), ["10.0.2.16", "10.0.2.15"]);
    // said, and taken at once
    std::fs::write(&kinds, "cellular eth0\n").unwrap();
    assert_eq!(show(&d), ["10.0.2.16"]);
    // said otherwise: a VPN's, offered after the local network
    std::fs::write(&kinds, "vpn eth0\n").unwrap();
    assert_eq!(show(&d), ["10.0.2.16", "10.0.2.15"]);
    // malformed: not used, and said in the log
    std::fs::write(&kinds, "mobile eth0\n").unwrap();
    assert_eq!(show(&d), ["10.0.2.16", "10.0.2.15"]);
    assert!(
        d.log()
            .contains("what the app says of its interfaces is not used"),
        "{}",
        d.log()
    );
    d.stop();

    // Wi-Fi off: the carrier's alone, and an invitation is refused
    let mut d = Dev::new(root.path(), "tablet", free_port());
    std::fs::write(&kinds, "cellular eth0").unwrap();
    start_with(
        &mut d,
        EMULATOR_NO_WIFI,
        &[("CARDINAL2_INTERFACE_KINDS", kinds.as_path())],
    );
    assert!(show(&d).is_empty());
    d.cli(&["init", "--yes", "--name", "Bo"]);
    let o = d.try_cli(&["invite", "--name", "Ana"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(
        err.contains("this device is on no local network or VPN"),
        "{err}"
    );
    d.stop();
}
