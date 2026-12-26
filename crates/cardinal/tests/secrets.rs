//! Secrets at rest (`crypto.md#secrets-at-rest`, D147): a service with no
//! store for a key keeps its secrets as owner-only files and says so, and
//! one whose app gives it a key (`CARDINAL2_SECRETS=stdin`, as the Android
//! app does from the Android Keystore) keeps every secret file under it,
//! moving a store that kept them as files, and refuses a wrong key.
//!
//! No test here asks the desktop keyring of the machine it runs on: the
//! session bus each service is given is a path where nothing listens.

mod common;

use common::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

/// Every file beneath `dir` that holds `needle`, as it is or in hex.
fn holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }
    let mut all = Vec::new();
    walk(dir, &mut all);
    let hex = hex::encode(needle);
    all.into_iter()
        .filter(|p| {
            let b = std::fs::read(p).unwrap_or_default();
            b.windows(needle.len()).any(|w| w == needle)
                || b.windows(hex.len()).any(|w| w == hex.as_bytes())
        })
        .collect()
}

/// A device whose session bus is nowhere, as for a service started at
/// boot: secrets kept as the platform allows.
fn without_a_session(root: &Path, name: &'static str) -> Dev {
    let mut d = Dev::new(root, name, free_port());
    let run = root.join(format!("run-{name}"));
    std::fs::create_dir_all(&run).unwrap();
    d.env.extend([
        ("CARDINAL2_SECRETS".into(), "platform".into()),
        (
            "DBUS_SESSION_BUS_ADDRESS".into(),
            format!("unix:path={}", run.join("bus").display()),
        ),
        ("XDG_RUNTIME_DIR".into(), run.display().to_string()),
    ]);
    d
}

/// Starts the service with `key` (hex) on its standard input, as the app
/// gives it, and returns it running, or the log of one that stopped.
fn start_keyed(d: &mut Dev, key: &str) -> Result<(), String> {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(d.home.join("daemon.log"))
        .unwrap();
    let mut child: Child = d
        .cmd()
        .env("CARDINAL2_SECRETS", "stdin")
        .args(["daemon", "--no-discovery", "--no-mount", "--name", d.name])
        .arg("--listen")
        .arg(format!("127.0.0.1:{}", d.port))
        .stdin(Stdio::piped())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{key}").unwrap();
    drop(stdin);
    let start = Instant::now();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            assert!(!status.success(), "it stopped saying nothing was wrong");
            return Err(d.log());
        }
        if d.try_cli(&["status"]).status.success() {
            d.child = Some(child);
            return Ok(());
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "never up:\n{}",
            d.log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// D147: a service started where no store for a key answers, as one
/// started at boot before anyone signs in, starts, keeps its secrets as
/// owner-only files, and says so, with whether the disk is encrypted.
#[test]
fn a_service_started_without_a_session_keeps_files_and_says_so() {
    let root = tempfile::tempdir().unwrap();
    let mut d = without_a_session(root.path(), "ana");
    let started = Instant::now();
    d.start_with(&["--no-mount"]);
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "it waited on the session bus"
    );
    d.cli(&["init", "--yes", "--name", "ana"]);
    let v = d.status();
    let s = &v["secrets"];
    assert!(s["key_in"].is_null(), "{s}");
    // a token, and what was missing in words (D180)
    assert_eq!(s["why"], "missing", "{s}");
    let why = s["why_words"].as_str().unwrap();
    assert!(why.contains("no desktop session bus"), "{why}");
    let disk = s["disk"].as_str().unwrap();
    assert!(
        ["encrypted", "not encrypted", "unknown"].contains(&disk),
        "{disk}"
    );
    let text = d.cli(&["status"]);
    assert!(
        text.contains("Secrets: kept as owner-only files (there is no desktop session bus"),
        "{text}"
    );
    // as before: the keys in the clear, readable by their owner only
    let key = std::fs::read(d.home.join("device.key")).unwrap();
    assert!(key.starts_with(b"{"), "device.key as before");
    assert!(!d.home.join("secrets").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.home.join("device.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    d.stop();
}

/// D147: a store that kept its secrets as files, started with a key from
/// its app, moves every secret under it: no file holds the device's keys
/// any longer, as they are or in hex, and the device is the same device.
/// Started again with that key it opens; with another, or with none, it
/// does not start, and says why.
#[test]
fn a_key_the_app_gives_keeps_every_secret_under_it() {
    let root = tempfile::tempdir().unwrap();
    let mut d = without_a_session(root.path(), "ana");
    d.start_with(&["--no-mount"]);
    d.cli(&["init", "--yes", "--name", "ana"]);
    let before = d.status();
    let file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(d.home.join("device.key")).unwrap()).unwrap();
    let seed = hex::decode(file["signing"].as_str().unwrap()).unwrap();
    let link = hex::decode(file["link"].as_str().unwrap()).unwrap();
    assert!(!holding(&d.home, &seed).is_empty(), "the scan finds them");
    d.stop();

    let key = hex::encode([0x5a; 32]);
    start_keyed(&mut d, &key).unwrap();
    let v = d.status();
    assert_eq!(v["secrets"]["key_in"], "the app", "{}", v["secrets"]);
    assert_eq!(v["identity_id"], before["identity_id"], "the same person");
    for secret in [&seed[..], &link[..], &link[..32], &link[32..]] {
        let found = holding(&d.home, secret);
        assert!(found.is_empty(), "in the clear in {found:?}");
    }
    let marker = std::fs::read_to_string(d.home.join("secrets")).unwrap();
    assert_eq!(marker, "stdin\n");
    d.stop();
    for secret in [&seed[..], &link[..]] {
        assert!(holding(&d.home, secret).is_empty());
    }

    // the same key opens it again
    start_keyed(&mut d, &key).unwrap();
    assert_eq!(d.status()["identity_id"], before["identity_id"]);
    d.stop();

    // another does not, and says so
    let log = start_keyed(&mut d, &hex::encode([0x5b; 32])).unwrap_err();
    assert!(
        log.contains("does not open under this device's key"),
        "{log}"
    );
    // nor does a start without the app's key
    let mut c = d
        .cmd()
        .env("CARDINAL2_SECRETS", "platform")
        .args(["daemon", "--no-discovery", "--no-mount", "--name", "ana"])
        .arg("--listen")
        .arg(format!("127.0.0.1:{}", d.port))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while c.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(30) {
            let _ = c.kill();
            panic!("it started without the app's key");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let o = c.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(
        said.contains("the app that starts it gives the key"),
        "{said}"
    );
    // nor a key that is not one
    let log = start_keyed(&mut d, "not a key").unwrap_err();
    assert!(log.contains("not 64 hex digits"), "{log}");
}
