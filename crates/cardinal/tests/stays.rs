//! D376: a computer set to start before anyone signs in goes on when its
//! person logs out. Through the program itself, with a stand-in for
//! `loginctl` (`CARDINAL2_LOGINCTL`), never the real one: that would change
//! the login the tests run in.
#![cfg(unix)]

mod common;

use common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Whether the login lingers is the file `lingers`; with `no` it refuses,
/// as polkit does.
fn stand_in(dir: &Path) -> String {
    let at = dir.join("loginctl");
    let script = format!(
        "#!/bin/sh\ncd '{}' || exit 1\n\
         [ \"$1\" = --no-ask-password ] || {{ echo 'it would ask for a password' >&2; exit 1; }}\n\
         case \"$2\" in\n\
         show-user) [ -e lingers ] && echo yes || echo no; exit;;\nesac\n\
         if [ -e no ]; then echo 'Could not enable linger: Access denied' >&2; exit 1; fi\n\
         case \"$2\" in\nenable-linger) : >lingers;;\ndisable-linger) rm -f lingers;;\nesac\n",
        dir.display()
    );
    std::fs::write(&at, script).unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
    at.display().to_string()
}

const STOPS: &str = "Cardinal stops when you log out of it (`cardinal2 starts-at-boot on`";

#[test]
fn set_to_stay_on_it_does_and_says_when_it_would_not() {
    let t = tempfile::tempdir().unwrap();
    let login = t.path().join("login");
    std::fs::create_dir(&login).unwrap();
    let lingers = login.join("lingers");
    let mut a = Dev::new(t.path(), "ana", free_port());
    a.env.push(("CARDINAL2_LOGINCTL".into(), stand_in(&login)));
    a.start_with(&["--no-mount"]);
    a.cli(&["init", "--yes", "--name", "Ana"]);

    // an ordinary laptop: nothing is said
    assert!(!a.cli(&["status"]).contains("log out"));
    assert_eq!(a.status()["stops_at_logout"], false);

    // made a host, it is told at once, and status says it from then on
    let said = a.cli(&["host", "--address", &format!("127.0.0.1:{}", a.port)]);
    assert!(said.contains("(`cardinal2 starts-at-boot on`)"), "{said}");
    wait("status says it of a host", 20, || {
        a.cli(&["status"]).contains(STOPS)
    });
    a.cli(&["host", "--off"]);
    assert!(!a.cli(&["status"]).contains(STOPS));

    // where the computer refuses, the words are for an administrator, and
    // nothing changed
    std::fs::write(login.join("no"), "").unwrap();
    let o = a.try_cli(&["starts-at-boot", "on"]);
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success());
    assert!(said.contains("Access denied"), "{said}");
    assert!(said.contains("`sudo loginctl enable-linger "), "{said}");
    assert!(a
        .cli(&["starts-at-boot"])
        .contains("is not set to start before"));
    std::fs::remove_file(login.join("no")).unwrap();

    let said = a.cli(&["starts-at-boot", "on"]);
    assert!(
        said.contains("before anyone signs in, and goes on when you log out."),
        "{said}"
    );
    // and how the secrets lie, said as ever
    assert!(said.contains("kept as owner-only files"), "{said}");
    assert!(lingers.exists());
    assert!(!a.cli(&["status"]).contains(STOPS));

    // it is remembered over a restart whose lingering that is
    a.stop();
    a.start_with(&["--no-mount"]);
    let said = a.cli(&["starts-at-boot", "off"]);
    assert!(said.contains("no longer set to start"), "{said}");
    assert!(!lingers.exists());

    // on already for something else: left on, and said
    std::fs::write(&lingers, "").unwrap();
    a.cli(&["starts-at-boot", "on"]);
    let said = a.cli(&["starts-at-boot", "off"]);
    assert!(said.contains("so that was left on"), "{said}");
    assert!(lingers.exists());

    // set, as by a version before this, in a login that does not linger:
    // the service finds it at its start and says it, with what to do
    std::fs::remove_file(&lingers).unwrap();
    a.stop();
    let cfg = a.home.join("config.toml");
    let text = std::fs::read_to_string(&cfg).unwrap();
    assert!(text.contains("starts_at_boot = false"), "{text}");
    let set = text.replace("starts_at_boot = false", "starts_at_boot = true");
    std::fs::write(&cfg, set).unwrap();
    a.start_with(&["--no-mount"]);
    wait("status says it", 20, || a.cli(&["status"]).contains(STOPS));
    assert_eq!(a.status()["stops_at_logout"], true);
    a.cli(&["starts-at-boot", "on"]);
    assert!(lingers.exists());
    assert!(!a.cli(&["status"]).contains(STOPS));
    assert!(!a.log().contains("panicked"));
}
