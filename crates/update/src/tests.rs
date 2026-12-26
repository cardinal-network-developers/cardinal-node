//! Install, update, rollback, and uninstall against temporary directories,
//! with a fake `systemctl` so nothing touches the real user session.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use cardinal_crypto::SigningKey;

use crate::manifest::{self, Artifact, Manifest};
use crate::ops::{self, UpdateOutcome};
use crate::paths::Paths;
use crate::source::Source;
use crate::system::{Ctx, Output, Prompt, Runner, SystemRunner};

const TARGET: &str = "x86_64-unknown-linux-gnu";

/// Fakes `systemctl` and `loginctl`; runs anything else (the fake
/// `cardinal` scripts) for real.
struct FakeRunner {
    calls: RefCell<Vec<String>>,
    /// What the installed binary contains says how the service does:
    /// `BROKEN`, it is found failed; `FALLS`, it runs for a few looks and
    /// then stops, before it has answered; `SILENT`, it runs and does not
    /// answer.
    bin: PathBuf,
    /// Looks at the service since it was last started.
    looks: RefCell<u32>,
    /// Whether the service is running before any command.
    running: RefCell<bool>,
    systemd: bool,
    /// What `loginctl show-user` says of `Linger`.
    linger: RefCell<&'static str>,
}

impl FakeRunner {
    fn new(paths: &Paths) -> FakeRunner {
        FakeRunner {
            calls: RefCell::new(Vec::new()),
            bin: paths.bin(),
            looks: RefCell::new(0),
            running: RefCell::new(true),
            systemd: true,
            linger: RefCell::new("no\n"),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn systemctl_calls(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter(|c| {
                c.starts_with("systemctl")
                    && !c.contains("is-active")
                    && !c.contains("show-environment")
            })
            .collect()
    }
}

fn ok(stdout: &str) -> io::Result<Output> {
    Ok(Output {
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

impl Runner for FakeRunner {
    fn run(&self, program: &OsStr, args: &[&OsStr], timeout: Duration) -> io::Result<Output> {
        let line = std::iter::once(program)
            .chain(args.iter().copied())
            .map(|s| s.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        self.calls.borrow_mut().push(line);
        let args: Vec<String> = args.iter().map(|a| a.to_string_lossy().into()).collect();
        match program.to_str() {
            Some("systemctl") => {
                if !self.systemd {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "no systemctl"));
                }
                assert_eq!(args[0], "--user", "systemctl must only be used with --user");
                match args[1].as_str() {
                    "is-active" => {
                        let bin = fs::read_to_string(&self.bin).unwrap_or_default();
                        *self.looks.borrow_mut() += 1;
                        let state = if !*self.running.borrow() {
                            "inactive"
                        } else if bin.contains("BROKEN") {
                            "failed"
                        } else if bin.contains("FALLS") && *self.looks.borrow() > 4 {
                            "activating"
                        } else {
                            "active"
                        };
                        Ok(Output {
                            success: state == "active",
                            stdout: format!("{state}\n"),
                            stderr: String::new(),
                        })
                    }
                    "start" | "restart" => {
                        *self.running.borrow_mut() = true;
                        *self.looks.borrow_mut() = 0;
                        ok("")
                    }
                    "disable" if args.iter().any(|a| a == "--now") => {
                        *self.running.borrow_mut() = false;
                        ok("")
                    }
                    _ => ok(""),
                }
            }
            Some("loginctl") => ok(*self.linger.borrow()),
            Some("journalctl") => ok("Started cardinal2.service.\n\
                 cardinal2: cannot listen on 0.0.0.0:7172: another program uses port 7171\n\
                 cardinal2.service: Main process exited, code=exited, status=1/FAILURE\n"),
            _ => {
                // Retry "text file busy": another test thread may briefly
                // hold a write descriptor to a script across its fork.
                let mut tries = 0;
                loop {
                    match SystemRunner.run(
                        program,
                        &args.iter().map(OsStr::new).collect::<Vec<_>>(),
                        timeout,
                    ) {
                        Err(e) if e.raw_os_error() == Some(26) && tries < 50 => {
                            tries += 1;
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        r => return r,
                    }
                }
            }
        }
    }
}

struct FakePrompt(Option<&'static str>);

impl Prompt for FakePrompt {
    fn ask(&self, _: &str) -> Option<String> {
        self.0.map(String::from)
    }
}

/// A fake `cardinal` binary: a script reporting `version`, plus `extra` so
/// otherwise identical versions differ. Asked for the service's status, it
/// has it unless `extra` says the service does not answer.
fn script(version: &str, extra: &str) -> String {
    let answers = if ["FALLS", "SILENT"].contains(&extra) {
        1
    } else {
        0
    };
    format!(
        "#!/bin/sh\n# {extra}\nif [ \"$1\" = version ]; then echo \"cardinal2 {version}\"; exit 0; fi\n\
         if [ \"$1\" = status ]; then exit {answers}; fi\nexit 1\n"
    )
}

fn write_exe(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    paths: Paths,
    key: SigningKey,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let paths = Paths::new(root.join("bin"), &root.join("data"), &root.join("config"));
        fs::create_dir_all(&paths.bin_dir).unwrap();
        Env {
            _dir: dir,
            root,
            paths,
            key: SigningKey::from_seed(&[42; 32]),
        }
    }

    fn install_fake(&self, version: &str) {
        write_exe(&self.paths.bin(), &script(version, "installed"));
        // Pretend `cardinal2 install` wrote the unit.
        fs::create_dir_all(&self.paths.unit_dir).unwrap();
        fs::write(self.paths.unit_file(), ops::unit_file_contents(&self.paths)).unwrap();
    }

    /// Publishes a release into directory `name` under the root; returns
    /// the directory.
    fn release(&self, name: &str, version: &str, binary: &str, key: &SigningKey) -> PathBuf {
        let dir = self.root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let file = format!("cardinal-{version}-{TARGET}");
        fs::write(dir.join(&file), binary).unwrap();
        let m = Manifest {
            version: version.into(),
            commit: None,
            date: None,
            artifacts: vec![Artifact {
                target: TARGET.into(),
                file,
                size: binary.len() as u64,
                blake3: *blake3::hash(binary.as_bytes()).as_bytes(),
                sha256: Some({
                    use sha2::Digest;
                    sha2::Sha256::digest(binary.as_bytes()).into()
                }),
            }],
        };
        let text = m.render();
        fs::write(dir.join("manifest"), &text).unwrap();
        fs::write(
            dir.join("manifest.sig"),
            manifest::sign(key, text.as_bytes()),
        )
        .unwrap();
        dir
    }

    fn ctx<'a>(&self, runner: &'a FakeRunner, prompt: &'a FakePrompt) -> Ctx<'a> {
        Ctx {
            paths: self.paths.clone(),
            runner,
            prompt,
            release_key: Some(self.key.public_key()),
            release_key_2: None,
            target: TARGET.into(),
            health_timeout: Duration::from_millis(300),
            health_poll: Duration::from_millis(20),
            allow_downgrade: false,
        }
    }

    fn installed(&self) -> String {
        fs::read_to_string(self.paths.bin()).unwrap()
    }

    /// No temporary files left in the binary directory.
    fn assert_clean(&self) {
        for e in fs::read_dir(&self.paths.bin_dir).unwrap() {
            let n = e.unwrap().file_name().into_string().unwrap();
            assert!(!n.starts_with('.'), "leftover temporary {n}");
        }
    }
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn update_replaces_binary_and_restarts_service() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let new = script("0.2.0", "new");
    let rel = env.release("rel", "0.2.0", &new, &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);

    let out = ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(out, UpdateOutcome::Updated("0.2.0".into()));
    assert_eq!(env.installed(), new);
    assert_eq!(
        fs::read_to_string(env.paths.previous_bin()).unwrap(),
        script("0.1.0", "installed")
    );
    assert_eq!(
        fs::metadata(env.paths.bin()).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        runner.systemctl_calls(),
        vec!["systemctl --user restart cardinal2.service"]
    );
    env.assert_clean();

    // Again: nothing to do.
    let out = ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(out, UpdateOutcome::UpToDate("0.2.0".into()));
}

#[test]
fn check_only_reports() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "new"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let out = ops::update(&ctx, Some(s(&rel)), true).unwrap();
    assert_eq!(out, UpdateOutcome::Available("0.2.0".into()));
    assert_eq!(env.installed(), script("0.1.0", "installed"));
    assert!(runner.systemctl_calls().is_empty());
}

#[test]
fn refuses_downgrade_unless_allowed() {
    let env = Env::new();
    env.install_fake("0.3.0");
    let old = script("0.2.0", "old");
    let rel = env.release("rel", "0.2.0", &old, &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let mut ctx = env.ctx(&runner, &prompt);

    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("refusing to downgrade"), "{e:#}");
    assert_eq!(env.installed(), script("0.3.0", "installed"));

    ctx.allow_downgrade = true;
    ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(env.installed(), old);
}

#[test]
fn rejects_bad_signature() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let impostor = SigningKey::from_seed(&[7; 32]);
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "evil"), &impostor);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("signature"), "{e:#}");
    assert_eq!(env.installed(), script("0.1.0", "installed"));

    // A build with no release key refuses every update.
    let mut ctx = env.ctx(&runner, &prompt);
    ctx.release_key = None;
    let good = env.release("good", "0.2.0", &script("0.2.0", "new"), &env.key);
    assert!(ops::update(&ctx, Some(s(&good)), false).is_err());
    assert!(runner.systemctl_calls().is_empty());
}

/// D350: a build that carries the second release key takes a release only
/// with both signatures, each good; one that carries none, as every build
/// before the key was made, takes the same release on the first alone.
#[test]
fn a_build_with_the_second_key_needs_both_signatures() {
    use cardinal_crypto::suite::RootKey;
    let env = Env::new();
    env.install_fake("0.1.0");
    let second = RootKey::from_material(&[42; 80]);
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "new"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let mut ctx = env.ctx(&runner, &prompt);
    ctx.release_key_2 = Some(*second.public_key());
    let refused = |ctx: &Ctx<'_>, why: &str| {
        let e = ops::update(ctx, Some(s(&rel)), false).unwrap_err();
        assert!(format!("{e:#}").contains(why), "{e:#}");
        assert_eq!(env.installed(), script("0.1.0", "installed"));
    };
    let text = fs::read(rel.join("manifest")).unwrap();
    let sig_2 = rel.join("manifest.sig2");
    let good = manifest::sign_2(&second, &text).unwrap();

    refused(&ctx, "needs a second signature");
    // by another key, and over another manifest
    let other = RootKey::from_material(&[7; 80]);
    fs::write(&sig_2, manifest::sign_2(&other, &text).unwrap()).unwrap();
    refused(&ctx, "second signature is not valid");
    fs::write(&sig_2, manifest::sign_2(&second, b"another").unwrap()).unwrap();
    refused(&ctx, "second signature is not valid");
    // either half of it alone: SLH-DSA's, then Ed25519's
    for at in [0, 2 * 7856] {
        let mut half = good.clone().into_bytes();
        half[at..at + 128].fill(b'0');
        fs::write(&sig_2, half).unwrap();
        refused(&ctx, "second signature is not valid");
    }
    fs::write(&sig_2, "00").unwrap();
    refused(&ctx, "manifest.sig2 is not");
    // the second alone does not do either
    fs::write(&sig_2, &good).unwrap();
    let sig = fs::read(rel.join("manifest.sig")).unwrap();
    let impostor = SigningKey::from_seed(&[7; 32]);
    fs::write(rel.join("manifest.sig"), manifest::sign(&impostor, &text)).unwrap();
    refused(&ctx, "signature is not valid");
    fs::write(rel.join("manifest.sig"), sig).unwrap();

    // a build without the key takes the release, and never looks at sig2
    fs::write(&sig_2, "nonsense").unwrap();
    let plain = env.ctx(&runner, &prompt);
    let out = ops::update(&plain, Some(s(&rel)), true).unwrap();
    assert_eq!(out, UpdateOutcome::Available("0.2.0".into()));
    // and both signatures good, it is installed
    fs::write(&sig_2, &good).unwrap();
    let out = ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(out, UpdateOutcome::Updated("0.2.0".into()));
}

#[test]
fn rejects_hash_and_size_mismatch() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let new = script("0.2.0", "new");
    let rel = env.release("rel", "0.2.0", &new, &env.key);
    let artifact = rel.join(format!("cardinal-0.2.0-{TARGET}"));
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);

    // Same size, different bytes.
    fs::write(&artifact, new.replace("new", "bad")).unwrap();
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("BLAKE3"), "{e:#}");
    env.assert_clean();

    // Longer than the manifest says.
    fs::write(&artifact, format!("{new}#")).unwrap();
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("larger than expected"), "{e:#}");

    // Shorter.
    fs::write(&artifact, &new[..new.len() - 1]).unwrap();
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("bytes"), "{e:#}");

    assert_eq!(env.installed(), script("0.1.0", "installed"));
    assert!(!env.paths.previous_bin().exists());
    assert!(runner.systemctl_calls().is_empty());
    env.assert_clean();
}

#[test]
fn rejects_binary_that_lies_about_its_version() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.9.9", "liar"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert!(format!("{e:#}").contains("reports version 0.9.9"), "{e:#}");
    assert_eq!(env.installed(), script("0.1.0", "installed"));
    env.assert_clean();
}

#[test]
fn rolls_back_when_service_fails() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "BROKEN"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains("Rolled back to 0.1.0"), "{msg}");
    assert!(msg.contains("state: failed"), "{msg}");
    // The 2 line's log, not 0.1.x's (`-u cardinal`).
    assert!(msg.contains("`journalctl --user -u cardinal2`"), "{msg}");
    assert_eq!(env.installed(), script("0.1.0", "installed"));
    // Restarted onto the new binary, then back onto the old one.
    assert_eq!(
        runner.systemctl_calls(),
        vec![
            "systemctl --user restart cardinal2.service",
            "systemctl --user restart cardinal2.service"
        ]
    );
    assert_eq!(ctx.service_state(), "active");
    env.assert_clean();
}

/// The service keeps the folder read-only while it shows nothing there; an
/// older one put back could not mount on it, and once uninstalled nobody
/// would make it writable again.
#[test]
fn the_folder_is_writable_again_where_the_service_that_closed_it_goes() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let folder = env.root.join("Your files");
    let closed = || {
        fs::create_dir_all(&folder).unwrap();
        fs::create_dir_all(&env.paths.data_dir).unwrap();
        fs::write(env.paths.data_dir.join("closed-folder"), s(&folder)).unwrap();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();
    };
    let mode = || fs::metadata(&folder).unwrap().permissions().mode() & 0o777;
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(Some("y"));
    let mut ctx = env.ctx(&runner, &prompt);

    // an update that works leaves it
    closed();
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "new"), &env.key);
    ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(mode(), 0o555);
    // one that fails
    let rel = env.release("bad", "0.3.0", &script("0.3.0", "BROKEN"), &env.key);
    ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    assert_eq!(mode(), 0o755);
    assert_eq!(ctx.service_state(), "active");
    // an older one asked for
    closed();
    ctx.allow_downgrade = true;
    let rel = env.release("old", "0.1.5", &script("0.1.5", "older"), &env.key);
    ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(mode(), 0o755);
    // and none
    closed();
    ops::uninstall(&ctx, ops::Data::Keep).unwrap();
    assert_eq!(mode(), 0o755);
    assert!(!env.paths.data_dir.join("closed-folder").exists());
}

/// A new version that runs for a while and then stops, as one that cannot
/// read this person's data does, was kept, since the system called it
/// active twice.
#[test]
fn rolls_back_when_the_service_stops_before_it_answers() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "FALLS"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let e = ops::update(&ctx, Some(s(&rel)), false).unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains("Rolled back to 0.1.0"), "{msg}");
    assert!(msg.contains("does not stay running"), "{msg}");
    assert_eq!(env.installed(), script("0.1.0", "installed"));
    env.assert_clean();
}

/// One that runs and waits, for the keyring to be unlocked say, has not
/// failed: the version before would wait for the same.
#[test]
fn a_service_that_runs_and_does_not_answer_yet_is_kept() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "SILENT"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert_eq!(env.installed(), script("0.2.0", "SILENT"));
    assert_eq!(ctx.wait_service_up(), Ok(crate::system::Up::NoAnswerYet));
    env.assert_clean();
}

#[test]
fn stopped_service_is_not_started_by_update() {
    let env = Env::new();
    env.install_fake("0.1.0");
    let rel = env.release("rel", "0.2.0", &script("0.2.0", "new"), &env.key);
    let runner = FakeRunner::new(&env.paths);
    *runner.running.borrow_mut() = false;
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    ops::update(&ctx, Some(s(&rel)), false).unwrap();
    assert!(runner.systemctl_calls().is_empty());
}

#[test]
fn default_sources() {
    let env = Env::new();
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);

    // A stable install with no configured source uses the project's releases.
    assert_eq!(
        ops::resolve_source(&ctx, None, "0.1.0").unwrap(),
        Source::Url(ops::DEFAULT_SOURCE.into())
    );

    // A dev install defaults to the dev release directory.
    env.install_fake("0.1.0-dev.1");
    let new = script("0.1.0-dev.2", "new");
    let dev = &env.paths.dev_releases;
    let made = env.release("dev", "0.1.0-dev.2", &new, &env.key);
    fs::create_dir_all(dev.parent().unwrap()).unwrap();
    fs::rename(made, dev).unwrap();
    ops::update(&ctx, None, false).unwrap();
    assert_eq!(env.installed(), new);

    // A configured source wins.
    let rel = env.release("rel", "0.1.0", &script("0.1.0", "stable"), &env.key);
    fs::create_dir_all(&env.paths.config_dir).unwrap();
    fs::write(
        env.paths.config_file(),
        format!("[update]\nsource = \"{}\"\n", s(&rel)),
    )
    .unwrap();
    assert_eq!(
        ops::update(&ctx, None, true).unwrap(),
        UpdateOutcome::Available("0.1.0".into())
    );
}

#[test]
fn install_is_idempotent_and_asks_before_replacing() {
    let env = Env::new();
    let exe = env.root.join("downloaded-cardinal");
    write_exe(&exe, &script("0.2.0", "exe"));
    let runner = FakeRunner::new(&env.paths);
    *runner.running.borrow_mut() = false;
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);

    ops::install(&ctx, &exe, false).unwrap();
    assert_eq!(env.installed(), script("0.2.0", "exe"));
    let unit = fs::read_to_string(env.paths.unit_file()).unwrap();
    assert!(unit.contains(&format!("ExecStart=\"{}\" daemon", s(&env.paths.bin()))));
    assert!(unit.contains("Restart=on-failure"));
    assert!(
        unit.contains("Description=Cardinal Contact sync daemon (cardinal2)"),
        "{unit}"
    );
    assert!(env.paths.config_file().exists());
    assert_eq!(
        fs::metadata(&env.paths.data_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        runner.systemctl_calls(),
        vec![
            "systemctl --user daemon-reload",
            "systemctl --user enable cardinal2.service",
            "systemctl --user start cardinal2.service"
        ]
    );

    // Again: nothing changes, nothing is asked, the service is left alone.
    runner.calls.borrow_mut().clear();
    fs::write(env.paths.config_file(), "# mine\n").unwrap();
    ops::install(&ctx, &exe, false).unwrap();
    assert_eq!(
        fs::read_to_string(env.paths.config_file()).unwrap(),
        "# mine\n"
    );
    assert_eq!(
        runner.systemctl_calls(),
        vec![
            "systemctl --user daemon-reload",
            "systemctl --user enable cardinal2.service"
        ]
    );

    // A different binary: refused without a terminal, unless forced.
    let other = env.root.join("other");
    write_exe(&other, &script("0.3.0", "other"));
    let e = ops::install(&ctx, &other, false).unwrap_err();
    assert!(format!("{e:#}").contains("--force"), "{e:#}");
    assert!(
        format!("{e:#}").starts_with("cardinal2 0.2.0 is already installed"),
        "{e:#}"
    );
    let yes = FakePrompt(Some("n"));
    let ctx_no = env.ctx(&runner, &yes);
    assert!(ops::install(&ctx_no, &other, false).is_err());
    assert_eq!(env.installed(), script("0.2.0", "exe"));

    runner.calls.borrow_mut().clear();
    ops::install(&ctx, &other, true).unwrap();
    assert_eq!(env.installed(), script("0.3.0", "other"));
    assert_eq!(
        fs::read_to_string(env.paths.previous_bin()).unwrap(),
        script("0.2.0", "exe")
    );
    // The running service is restarted onto the new binary.
    assert!(runner
        .systemctl_calls()
        .contains(&"systemctl --user restart cardinal2.service".to_string()));
    env.assert_clean();
}

#[test]
fn install_says_when_the_service_does_not_stay_running() {
    let env = Env::new();
    let exe = env.root.join("exe");
    write_exe(&exe, &script("0.2.0", "BROKEN"));
    let runner = FakeRunner::new(&env.paths);
    *runner.running.borrow_mut() = false;
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let e = format!("{:#}", ops::install(&ctx, &exe, false).unwrap_err());
    assert!(e.contains("does not stay running (state: failed)"), "{e}");
    assert!(
        e.contains("cardinal2: cannot listen on 0.0.0.0:7172"),
        "{e}"
    );
    // The 2 line's log, not 0.1.x's (`-u cardinal`).
    assert!(e.ends_with("(logs: journalctl --user -u cardinal2)"), "{e}");
    // The binary is installed all the same.
    assert_eq!(env.installed(), script("0.2.0", "BROKEN"));
}

/// What install says to someone whose service stops at logout holds for
/// anyone, one of a family who share a computer too, and is one command,
/// without `sudo` (D376).
#[test]
fn the_hint_about_logging_out_is_for_anyone_and_is_one_command() {
    let said = ops::LINGER_HINT;
    assert!(!said.contains("server") && !said.contains("sudo"), "{said}");
    assert!(said.ends_with("\n  cardinal2 starts-at-boot on"), "{said}");
    assert!(!said.contains("loginctl"), "{said}");
}

/// D376: uninstalling turns lingering off where the service had turned it
/// on, and leaves it where it had not: another program may need it.
#[test]
fn uninstall_leaves_lingering_that_is_not_its_own() {
    let env = Env::new();
    let exe = env.root.join("exe");
    write_exe(&exe, &script("0.2.0", "exe"));
    let runner = FakeRunner::new(&env.paths);
    *runner.linger.borrow_mut() = "yes\n";
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    let cfg = env.paths.config_file();
    let off = || {
        let calls = runner.calls();
        let of = |c: &&String| c.starts_with("loginctl ") && !c.contains("show-user");
        calls.iter().filter(of).cloned().collect::<Vec<_>>()
    };
    ops::install(&ctx, &exe, false).unwrap();
    let theirs = fs::read_to_string(&cfg).unwrap();
    ops::uninstall(&ctx, ops::Data::Keep).unwrap();
    assert_eq!(off(), Vec::<String>::new());
    assert_eq!(fs::read_to_string(&cfg).unwrap(), theirs);

    let ours = "# mine\n[daemon]\nstarts_at_boot = true\nturned_lingering_on = true\n";
    fs::write(&cfg, ours).unwrap();
    ops::install(&ctx, &exe, false).unwrap();
    ops::uninstall(&ctx, ops::Data::Keep).unwrap();
    assert_eq!(off(), ["loginctl --no-ask-password disable-linger"]);
    assert_eq!(
        fs::read_to_string(&cfg).unwrap(),
        ours.replace("lingering_on = true", "lingering_on = false")
    );
}

/// D147, amended again 2026-12-09: a user who lingers has the service
/// started at boot, before they sign in, so install sets `starts_at_boot`
/// before it starts it, keeping the rest of the configuration, and
/// restarts one already running so that it moves its secrets out of the
/// keyring; a user who does not is left as they are. A value the service
/// would refuse is refused.
#[test]
fn install_for_a_user_who_lingers_sets_starts_at_boot() {
    let env = Env::new();
    let exe = env.root.join("exe");
    write_exe(&exe, &script("0.2.0", "exe"));
    let runner = FakeRunner::new(&env.paths);
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    ops::install(&ctx, &exe, false).unwrap();
    let cfg = env.paths.config_file();
    assert!(!fs::read_to_string(&cfg).unwrap().contains("starts_at_boot"));
    assert!(
        runner
            .calls()
            .iter()
            .any(|c| c.starts_with("loginctl show-user ")
                && c.ends_with(" --property=Linger --value"))
    );

    // The same binary, now lingering: set, and the service restarted.
    *runner.linger.borrow_mut() = "yes\n";
    let mine = "# mine\n[daemon]\nname = \"box\"\nstarts_at_boot = false\n\n[update]\nauto_check = false\n";
    fs::write(&cfg, mine).unwrap();
    runner.calls.borrow_mut().clear();
    ops::install(&ctx, &exe, false).unwrap();
    let text = fs::read_to_string(&cfg).unwrap();
    assert_eq!(
        text,
        mine.replace("starts_at_boot = false", "starts_at_boot = true")
    );
    let restart = "systemctl --user restart cardinal2.service".to_string();
    assert!(runner.systemctl_calls().contains(&restart));

    // Set already: nothing written, nothing restarted.
    runner.calls.borrow_mut().clear();
    ops::install(&ctx, &exe, false).unwrap();
    assert_eq!(fs::read_to_string(&cfg).unwrap(), text);
    assert!(!runner.systemctl_calls().contains(&restart));

    // Cleared by its person while they linger for something else (D376):
    // an install, as an update runs it, leaves it so.
    let cleared = "[daemon]\nstarts_at_boot = false\noff_though_lingering = true\n";
    fs::write(&cfg, cleared).unwrap();
    ops::install(&ctx, &exe, false).unwrap();
    assert_eq!(fs::read_to_string(&cfg).unwrap(), cleared);
    assert!(!runner.systemctl_calls().contains(&restart));

    // No [daemon] at all: one is made.
    fs::write(&cfg, "[update]\nauto_check = true\n").unwrap();
    assert!(ops::set_starts_at_boot(&cfg).unwrap());
    let text = fs::read_to_string(&cfg).unwrap();
    let t: toml::Table = text.parse().unwrap();
    assert_eq!(
        t["daemon"]["starts_at_boot"].as_bool(),
        Some(true),
        "{text}"
    );
    assert_eq!(t["update"]["auto_check"].as_bool(), Some(true), "{text}");

    // Strict: what the service would refuse, install refuses.
    fs::write(&cfg, "[daemon]\nstarts_at_boot = \"yes\"\n").unwrap();
    let e = format!("{:#}", ops::install(&ctx, &exe, false).unwrap_err());
    assert!(e.contains("neither true nor false"), "{e}");
}

#[test]
fn install_without_systemd_still_installs() {
    let env = Env::new();
    let exe = env.root.join("exe");
    write_exe(&exe, &script("0.2.0", "exe"));
    let mut runner = FakeRunner::new(&env.paths);
    runner.systemd = false;
    let prompt = FakePrompt(None);
    let ctx = env.ctx(&runner, &prompt);
    ops::install(&ctx, &exe, false).unwrap();
    assert!(env.paths.bin().exists());
    assert!(env.paths.unit_file().exists());
}

#[test]
fn uninstall_keeps_data_and_purge_needs_confirmation() {
    let env = Env::new();
    let exe = env.root.join("exe");
    write_exe(&exe, &script("0.2.0", "exe"));
    let runner = FakeRunner::new(&env.paths);
    let none = FakePrompt(None);
    let ctx = env.ctx(&runner, &none);
    ops::install(&ctx, &exe, false).unwrap();
    fs::write(env.paths.data_dir.join("keys"), "precious").unwrap();

    // Purge without a terminal, or with the wrong answer, removes nothing.
    for answer in [None, Some("y"), Some("yes"), Some("DELETE")] {
        let p = FakePrompt(answer);
        let c = env.ctx(&runner, &p);
        assert!(ops::uninstall(&c, ops::Data::Purge).is_err());
        assert!(env.paths.bin().exists());
        assert!(env.paths.unit_file().exists());
    }

    // Asked, anything but a clear yes removes nothing, and that includes
    // just pressing Enter.
    for answer in [
        None,
        Some(""),
        Some("n"),
        Some("no"),
        Some("yep"),
        Some("delete"),
    ] {
        let p = FakePrompt(answer);
        let c = env.ctx(&runner, &p);
        assert!(ops::uninstall(&c, ops::Data::Ask).is_err());
        assert!(env.paths.bin().exists());
        assert!(env.paths.unit_file().exists());
    }

    // Asked and agreed: data stays. It can be installed again.
    runner.calls.borrow_mut().clear();
    let p = FakePrompt(Some("y"));
    let c = env.ctx(&runner, &p);
    ops::uninstall(&c, ops::Data::Ask).unwrap();
    assert!(!env.paths.bin().exists());
    assert!(env.paths.data_dir.join("keys").exists());
    assert_eq!(
        runner.systemctl_calls()[0],
        "systemctl --user disable --now cardinal2.service"
    );
    ops::install(&ctx, &exe, false).unwrap();

    // Told to keep it, nothing needs asking.
    runner.calls.borrow_mut().clear();
    ops::uninstall(&ctx, ops::Data::Keep).unwrap();
    assert!(!env.paths.bin().exists());
    assert!(!env.paths.unit_file().exists());
    assert!(env.paths.data_dir.join("keys").exists());
    assert!(env.paths.config_file().exists());
    assert_eq!(
        runner.systemctl_calls()[0],
        "systemctl --user disable --now cardinal2.service"
    );

    // Purge with the word deletes everything.
    let p = FakePrompt(Some("delete"));
    let c = env.ctx(&runner, &p);
    ops::uninstall(&c, ops::Data::Purge).unwrap();
    assert!(!env.paths.data_dir.exists());
    assert!(!env.paths.config_dir.exists());
}
