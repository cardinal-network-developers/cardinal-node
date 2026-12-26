//! Helpers shared by the end-to-end tests: daemons with their own data
//! directories and ports on one machine, driven through the real binary.

#![allow(dead_code)]

pub mod nat;
pub mod sync_peer;

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

pub const BIN: &str = env!("CARGO_BIN_EXE_cardinal2");

/// A connection to a service's local interface, which speaks its requests
/// and replies by name (`cardinald::api`).
pub use cardinald::api::blocking::Client;

/// Asks the service on `socket`: `req` names the request in `cmd`, with its
/// arguments by name. The reply is by name too, with `ok`, and `error` when
/// it is not.
pub fn reply_at(socket: &Path, req: &serde_json::Value) -> serde_json::Value {
    // what a window says of this device's conditions lapses as its
    // connection closes (D291): said here, it is said on one kept open
    // for the service, as an open window's would be
    let says =
        req["cmd"] == "conditions" && (!req["plugged_in"].is_null() || !req["metered"].is_null());
    if says {
        return conditions_kept(socket, req);
    }
    let mut c = Client::connect(socket)
        .unwrap_or_else(|e| panic!("no service at {}: {e}", socket.display()));
    c.ask(req).unwrap_or_else(|e| panic!("{req}: {e:#}"))
}

/// `conditions` said on a connection kept open to the service on
/// `socket`, made anew where the service has gone since (D291).
fn conditions_kept(socket: &Path, req: &serde_json::Value) -> serde_json::Value {
    static KEPT: std::sync::Mutex<Option<std::collections::HashMap<std::path::PathBuf, Client>>> =
        std::sync::Mutex::new(None);
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    let kept = kept.get_or_insert_with(Default::default);
    if let Some(c) = kept.get_mut(socket) {
        if let Ok(r) = c.ask(req) {
            return r;
        }
    }
    let mut c = Client::connect(socket)
        .unwrap_or_else(|e| panic!("no service at {}: {e}", socket.display()));
    let r = c.ask(req).unwrap_or_else(|e| panic!("{req}: {e:#}"));
    kept.insert(socket.to_path_buf(), c);
    r
}

/// A client's end of a call's media (`call-media`): frames by name, as
/// `{"audio": hex}` and, in a group, `from`; or `{"frame": hex, "format":
/// hex}`.
pub struct Media {
    c: Client,
    open: bool,
}

impl Media {
    /// Asks for the call's media; a receive then waits at most `wait`.
    /// Without a call the service says so and the connection carries
    /// nothing.
    pub fn open(d: &Dev, wait: Duration) -> Media {
        let mut c = d.connect();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let r = c.ask(&serde_json::json!({"cmd": "call-media"})).unwrap();
        c.set_read_timeout(Some(wait)).unwrap();
        Media {
            c,
            open: r["ok"] == true,
        }
    }

    /// How long a receive waits from now on.
    pub fn set_wait(&mut self, wait: Duration) {
        self.c.set_read_timeout(Some(wait)).unwrap();
    }

    /// Sends a frame; one the service no longer takes is lost, as a
    /// datagram is.
    pub fn send(&mut self, frame: &serde_json::Value) {
        if self.open {
            let _ = self.c.send_frame(frame);
        }
    }

    /// The next frame, or `None` when none came in time or the media ended.
    pub fn next(&mut self) -> Option<serde_json::Value> {
        if !self.open {
            return None;
        }
        self.c.frame().ok().flatten()
    }
}

/// [`reply_at`] a device's service.
pub fn reply(d: &Dev, req: &serde_json::Value) -> serde_json::Value {
    reply_at(&d.socket(), req)
}

/// [`reply`], which must be `ok`.
pub fn ask(d: &Dev, req: &serde_json::Value) -> serde_json::Value {
    let r = reply(d, req);
    assert_eq!(r["ok"], true, "{} asked {req}: {r}", d.name);
    r
}

/// After a loss (D212): the person keeps all of their old devices' work in
/// every space held that awaits their review, as the house fire does, one
/// "Keep all" a space, group changes among it (D334). Returns how many
/// spaces it reviewed.
#[allow(dead_code)]
pub fn review_all(d: &Dev) -> usize {
    review_as(d, Moved::Keep)
}

/// What the person says in a review of the group changes a lost device
/// made (D334).
#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq)]
pub enum Moved {
    /// Kept with the rest.
    Keep,
    /// "Not me from here" on each, and the rest kept.
    NotMe,
    /// Nothing yet, where there is one. No group is reviewed: the change
    /// may arrive a moment after the rest of the group, and what arrives
    /// after a review of the space is left out by it.
    Wait,
}

/// [`review_all`], with `moved` said of the group changes.
#[allow(dead_code)]
pub fn review_as(d: &Dev, moved: Moved) -> usize {
    let r = reply(d, &serde_json::json!({"cmd": "review"}));
    let mut n = 0;
    for s in r["spaces"].as_array().cloned().unwrap_or_default() {
        if s["held"] != true {
            continue;
        }
        let changes = s["changes"].as_array().cloned().unwrap_or_default();
        if moved == Moved::Wait && s["group"] == true {
            continue;
        }
        let mut req = serde_json::json!({"cmd": "review-keep", "space": s["space"]});
        if moved == Moved::NotMe && !changes.is_empty() {
            let ids: Vec<_> = changes.iter().map(|c| c["id"].clone()).collect();
            req["not_me"] = ids.into();
        }
        n += usize::from(reply(d, &req)["ok"] == true);
    }
    n
}

pub struct Dev {
    pub name: &'static str,
    pub home: PathBuf,
    pub mount: PathBuf,
    pub port: u16,
    pub child: Option<Child>,
    /// The binary this device runs.
    pub bin: PathBuf,
    /// Extra environment for the daemon and the command line.
    pub env: Vec<(String, String)>,
}

impl Dev {
    pub fn new(root: &Path, name: &'static str, port: u16) -> Dev {
        let home = root.join(name);
        let mount = root.join(format!("mnt-{name}"));
        std::fs::create_dir_all(&home).unwrap();
        Dev {
            name,
            home,
            mount,
            port,
            child: None,
            bin: BIN.into(),
            env: vec![
                // Whether the test machine is plugged in is not under test.
                (
                    "CARDINAL2_TEST_POWER_SUPPLIES".into(),
                    "/nothing/here".into(),
                ),
                // No service looks for releases on the internet: it
                // asks through loopback, where nothing answers.
                ("ALL_PROXY".into(), "http://127.0.0.1:9".into()),
                // Secrets as owner-only files, said so: no test asks the
                // desktop keyring of the machine it runs on (D147).
                ("CARDINAL2_SECRETS".into(), "files".into()),
            ],
        }
    }

    /// Where its service listens.
    pub fn socket(&self) -> PathBuf {
        self.home.join("control.sock")
    }

    /// A connection to its service.
    pub fn connect(&self) -> Client {
        Client::connect(&self.socket()).expect("the service listens")
    }

    pub fn cmd(&self) -> Command {
        let mut c = Command::new(&self.bin);
        let mut env = vec![
            (
                "CARDINAL2_HOME".to_owned(),
                self.home.clone().into_os_string(),
            ),
            (
                "CARDINAL2_SOCKET".to_owned(),
                self.home.join("control.sock").into_os_string(),
            ),
            ("CARDINAL2_LOG".to_owned(), "info,cardinald=debug".into()),
        ];
        env.extend(self.env.iter().map(|(k, v)| (k.clone(), v.into())));
        // Another binary may be of 0.1.x, which reads none of these names:
        // it is given its own too, and a home of its own, so that it never
        // runs on the data, socket or settings of the machine's user.
        if self.bin != Path::new(BIN) {
            let ours = env.clone();
            env.extend(
                ours.into_iter()
                    .filter_map(|(k, v)| Some((name_of_0_1(&k)?, v))),
            );
            let home = self.home.with_file_name(format!("{}-user-home", self.name));
            std::fs::create_dir_all(&home).unwrap();
            env.push(("HOME".to_owned(), home.into_os_string()));
        }
        for (k, v) in env {
            c.env(k, v);
        }
        c
    }

    pub fn start(&mut self) {
        self.start_with(&[]);
    }

    /// Starts the daemon with `args` too.
    pub fn start_with(&mut self, args: &[&str]) {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.home.join("daemon.log"))
            .unwrap();
        let child = self
            .cmd()
            .args(["daemon", "--no-discovery", "--name", self.name])
            .arg("--listen")
            .arg(format!("127.0.0.1:{}", self.port))
            .arg("--mount")
            .arg(&self.mount)
            .args(args)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.child = Some(child);
        // One that stops at once, as on a port another program took, says
        // why now, rather than as a wait that ran out.
        let start = Instant::now();
        loop {
            if let Some(Ok(Some(status))) = self.child.as_mut().map(Child::try_wait) {
                self.child = None;
                panic!(
                    "{} daemon stopped before it was up ({status}):\n{}",
                    self.name,
                    self.log()
                );
            }
            if self.try_cli(&["status"]).status.success() {
                return;
            }
            if start.elapsed() > Duration::from_secs(20) {
                panic!("timed out waiting for {} daemon up", self.name);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn try_cli(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }

    /// Runs the command line with `input` on its standard input.
    pub fn cli_input(&self, args: &[&str], input: &str) -> Output {
        let mut c = self
            .cmd()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // One that stops before reading, as on a refusal, says why in its
        // output, not as a broken pipe here.
        let written = std::io::Write::write_all(&mut c.stdin.take().unwrap(), input.as_bytes());
        if let Err(e) = written {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
        }
        c.wait_with_output().unwrap()
    }

    pub fn cli(&self, args: &[&str]) -> String {
        let o = self.try_cli(args);
        assert!(
            o.status.success(),
            "{} {:?} failed: {}{}",
            self.name,
            args,
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::from_str(&self.cli(&["status", "--json"])).unwrap()
    }

    pub fn wait_mounted(&self) {
        wait(&format!("{} mounted", self.name), 60, || {
            self.status()["mounted"].is_string()
        });
    }

    /// Stops the daemon where it is, with its sessions open: it answers
    /// nobody until it goes on.
    #[allow(dead_code)]
    pub fn pause(&self) {
        self.signal("-STOP");
    }

    #[allow(dead_code)]
    pub fn go_on(&self) {
        self.signal("-CONT");
    }

    #[allow(dead_code)]
    fn signal(&self, what: &str) {
        let pid = self.child.as_ref().expect("running").id().to_string();
        let done = Command::new("kill").args([what, &pid]).status();
        assert!(done.unwrap().success());
    }

    pub fn stop(&mut self) {
        // A test may have paused it (SIGSTOP) and failed before going on:
        // a paused daemon never answers `stop`, and the test would hang.
        if let Some(c) = &self.child {
            let _ = Command::new("kill")
                .args(["-CONT", &c.id().to_string()])
                .status();
        }
        let _ = self.try_cli(&["stop"]);
        if let Some(mut c) = self.child.take() {
            let start = Instant::now();
            loop {
                if c.try_wait().unwrap().is_some() {
                    break;
                }
                if start.elapsed() > Duration::from_secs(30) {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    pub fn p(&self, rel: &str) -> PathBuf {
        self.mount.join(rel)
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.home.join("daemon.log")).unwrap_or_default()
    }
}

impl Dev {
    /// What is in the data directory that `cardinal2 clear` does not know
    /// of: nothing should be, whatever the test did.
    fn unknown_to_clear(&self) -> Vec<String> {
        let names = std::fs::read_dir(&self.home)
            .into_iter()
            .flatten()
            .flatten();
        let names = names.map(|e| e.file_name().to_string_lossy().into_owned());
        let known = |n: &String| {
            let whole = |k: &str| *n == k || Path::new(k).with_extension("tmp") == Path::new(n);
            // the harness's own
            n == "daemon.log" || cardinald::paths::IN_HOME.iter().any(|(k, _)| whole(k))
        };
        names.filter(|n| !known(n)).collect()
    }
}

impl Drop for Dev {
    fn drop(&mut self) {
        self.stop();
        let unknown = self.unknown_to_clear();
        if !unknown.is_empty() && !std::thread::panicking() {
            panic!("`clear` would leave {unknown:?} in the data directory: see IN_HOME");
        }
        let _ = Command::new("fusermount3")
            .args(["-u", "-z"])
            .arg(&self.mount)
            .status();
        if std::thread::panicking() {
            eprintln!("---- {} log ----\n{}", self.name, self.log());
        }
    }
}

/// 0.1.x's name for the setting the 2 line names `name` (`CARDINAL2_HOME`
/// is 0.1.x's `CARDINAL_HOME`), for running a release of 0.1.x; none for
/// another name.
pub fn name_of_0_1(name: &str) -> Option<String> {
    let rest = name.strip_prefix("CARDINAL2_")?;
    Some(["CARDINAL", rest].join("_"))
}

pub fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    loop {
        if f() {
            return start.elapsed();
        }
        if start.elapsed() > Duration::from_secs(secs) {
            panic!("timed out waiting for {what}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn dir_size(p: &Path) -> u64 {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => n += dir_size(&e.path()),
                Ok(m) => n += m.len(),
                Err(_) => {}
            }
        }
    }
    n
}

pub fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// Whether this run is the release tier (`scripts/test-tier release` sets
/// `CARDINAL2_TEST_STRICT=1`). There a test that cannot run here fails
/// rather than passing as a skip: a release run must run every test it
/// counts.
pub fn strict() -> bool {
    std::env::var_os("CARDINAL2_TEST_STRICT").is_some_and(|v| v == "1")
}

/// Says why a test cannot run here, before it returns: a skip, said, or in
/// the release tier ([`strict`]) a failure.
pub fn skipping(why: &str) {
    assert!(!strict(), "cannot run in the release tier: {why}");
    eprintln!("skipping: {why}");
}

/// Whether FUSE can mount here. In the release tier ([`strict`]) it must:
/// a test that would skip without it fails instead.
pub fn fuse_available() -> bool {
    let here = Path::new("/dev/fuse").exists()
        && Command::new("fusermount3")
            .arg("-V")
            .output()
            .is_ok_and(|o| o.status.success());
    assert!(
        here || !strict(),
        "cannot run in the release tier: /dev/fuse or fusermount3 is not available"
    );
    here
}

/// The block of ports this test binary has to itself, `first-last` in
/// `CARDINAL2_TEST_PORTS`: `scripts/test-tier` gives each binary running
/// side by side its own, below the range the system hands out for port 0.
/// Malformed, it fails rather than falling back.
fn port_block() -> Option<(u16, u16)> {
    let v = std::env::var("CARDINAL2_TEST_PORTS").ok()?;
    let block = v.split_once('-').and_then(|(a, b)| {
        let (a, b) = (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?);
        (a > 1024 && b > a + 200).then_some((a, b))
    });
    Some(block.unwrap_or_else(|| panic!("CARDINAL2_TEST_PORTS={v} is not first-last")))
}

/// A port free on both carriers, given out once in this binary. A daemon
/// takes it on both carriers, and tests run side by side.
///
/// With a block of its own ([`port_block`]) the binary takes its ports
/// there, 101 apart so that a daemon moving off a taken port (it tries the
/// next 99) does not land on one given to another test; the block's last
/// hundred are never given, so it does not land in the next block either.
/// Without one, the system chooses.
pub fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let free = |port: u16| {
        std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
    };
    let mut given = GIVEN.lock().unwrap();
    if let Some((first, last)) = port_block() {
        let size = u32::from(last - first + 1 - 100);
        // 101 is prime, so the steps go through the whole block once, as
        // long as the block's size is not a multiple of 101.
        assert!(size % 101 != 0, "a block of {size} ports");
        while (given.len() as u32) < size {
            let k = given.len() as u32;
            let port = first + ((k * 101) % size) as u16;
            given.push(port);
            if free(port) {
                return port;
            }
        }
        panic!("no free port left in {first}-{last}");
    }
    loop {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        if std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok() && !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

pub fn pair(a: &Dev, b: &Dev) {
    let typed = pair_as(a, b, false, None);
    assert!(typed.contains("Added"), "{typed}");
}

/// Pairs `b` to `a`: `b` shows a code, and `a` types it, adding `b` as an
/// admin device if `admin`, with `stdin` as its input (the recovery
/// words, when `a` is not an admin device). Returns what `a` printed.
pub fn pair_as(a: &Dev, b: &Dev, admin: bool, stdin: Option<&str>) -> String {
    pair_with(a, b, admin, stdin, &[], &[])
}

/// [`pair_as`], with more arguments for the device that shows the code
/// (`shows`) and the one that types it (`types`).
pub fn pair_with(
    a: &Dev,
    b: &Dev,
    admin: bool,
    stdin: Option<&str>,
    shows: &[&str],
    types: &[&str],
) -> String {
    let mut shower = b.cmd();
    shower.arg("pair").args(shows);
    let mut shower = shower
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(shower.stdout.take().unwrap());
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
            // Where it listens: loopback, but for a release before the
            // pairing socket followed the listen address, which showed the
            // machine's own address.
            let port = shown.rsplit(':').next().unwrap();
            at = Some(match shown.starts_with("127.") {
                true => shown.to_owned(),
                false => format!("127.0.0.1:{port}"),
            });
        }
    }
    let (code, at) = (code.unwrap(), at.unwrap());
    let mut typing = vec!["pair", &code, "--at", &at];
    // The power is the admin device's to choose, and the new one is told.
    if admin {
        typing.push("--admin");
    }
    typing.extend_from_slice(types);
    let o = a.cli_input(&typing, stdin.unwrap_or(""));
    let typed = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        o.status.success(),
        "{typed}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
    assert!(shower.wait().unwrap().success(), "{rest}");
    assert!(rest.contains("Done"), "{rest}");
    // Joining brings several spaces at once, each a reason to mount: the
    // files are mounted once.
    b.wait_mounted();
    assert!(!b.log().contains("cannot mount"), "{}", b.log());
    typed
}
