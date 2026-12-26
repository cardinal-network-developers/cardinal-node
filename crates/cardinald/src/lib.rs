//! The Cardinal daemon (`cardinal2 daemon`): it holds this device's keys,
//! identity log, spaces, and content store; keeps link sessions with the
//! person's other devices and syncs with them; mounts the files space as
//! a folder; and answers the `cardinal` command on a local socket.
//!
//! See `README.md` in this crate for the design.

pub mod addresses;
pub(crate) mod allowing;
pub mod api;
pub mod applog;
pub mod approvals;
pub mod apps;
pub mod basics;
pub mod bluetooth;
#[cfg(target_os = "linux")]
pub mod bluez;
pub mod callkeys;
pub mod calls;
pub mod cards;
pub mod cleanup;
pub mod clear;
pub mod clipboard;
pub mod conditions;
pub mod config;
pub mod contacts;
pub mod contest;
pub mod control;
pub mod copies;
pub mod core;
pub mod daemon;
pub mod deleted;
pub mod directory;
pub(crate) mod dropping;
pub mod elapsed;
pub mod exchange;
pub mod fetch;
pub mod file_history;
pub(crate) mod filling;
pub mod following;
pub mod format;
pub mod fs;
pub mod fsat;
pub mod groups;
pub mod guardians;
pub(crate) mod helped;
pub mod helper;
pub mod host;
pub mod hosting;
pub mod inspect;
pub mod introductions;
pub mod invited;
pub mod journal;
pub(crate) mod keeping;
pub mod keys;
pub mod known;
pub mod light;
pub mod lock;
pub mod locked_out;
pub mod mailbox;
pub mod members;
pub mod mesh;
pub mod names;
pub mod neighbours;
pub mod net;
pub mod networks;
pub mod news;
pub(crate) mod old;
pub mod onefolder;
pub(crate) mod order;
pub mod outside;
pub mod pair;
pub mod paths;
pub mod personas;
pub mod pictures;
pub mod portmap;
pub mod presence;
pub mod recovering;
pub mod recovery;
pub mod redial;
pub mod rendezvous;
pub mod resolved;
pub(crate) mod returning;
pub mod review;
pub mod sched;
#[cfg(target_os = "linux")]
pub mod secret_service;
pub mod secrets;
pub mod sent_copies;
pub mod settings;
pub mod setup;
pub(crate) mod sorted;
pub mod speedtest;
pub(crate) mod spread;
pub mod stays;
pub(crate) mod stored;
pub mod storing;
pub(crate) mod through;
pub mod transport;
pub mod unreadable;
pub mod upnp;

/// What tests in several modules set up alike.
#[cfg(test)]
pub(crate) mod testing {
    use crate::config::Config;
    use crate::paths::Paths;

    /// A device set up in `dir` as `cardinal2 init` leaves it, and the
    /// settings for a service on it that listens on a port of its own
    /// and does nothing else by itself: start it with `Daemon::start`.
    pub fn set_up(dir: &std::path::Path) -> (Paths, Config) {
        let (paths, config, _) = set_up_words(dir);
        (paths, config)
    }

    /// [`set_up`], and the device's recovery words.
    pub fn set_up_words(dir: &std::path::Path) -> (Paths, Config, String) {
        let paths = Paths::at(dir);
        let mut config = Config {
            listen: "127.0.0.1:0".into(),
            ..Default::default()
        };
        config.this_run.no_mount = true;
        config.this_run.no_discovery = true;
        config.this_run.no_udp = true;
        let p = crate::setup::prepare(&paths).unwrap();
        let words = p.phrase().to_words().to_string();
        crate::setup::install(&paths, p, &config, "Me").unwrap();
        (paths, config, words)
    }

    /// The settings whose name starts with `prefix`, not deleted, as
    /// written at the root of `st` in nodes of `kind` (field 1 the name,
    /// field 2 the value): the account's kind 6, the journal's kind 5
    /// (`profiles.md#journal-settings`, D301). Read off the nodes, not
    /// through the readers the service uses.
    pub fn settings_in(
        st: &cardinal_space::State,
        kind: u64,
        prefix: &str,
    ) -> Vec<(String, cardinal_encoding::Value)> {
        st.children(&cardinal_space::ROOT)
            .into_iter()
            .filter(|n| n.kind == cardinal_space::NodeKind::Uint(kind) && !n.deleted)
            .filter_map(|n| {
                let name = n.field(1)?.as_text()?;
                name.starts_with(prefix)
                    .then(|| Some((name.to_owned(), n.field(2)?.clone())))?
            })
            .collect()
    }

    /// The account's settings (kind 6) whose name starts with `prefix`.
    pub fn account_settings(
        d: &crate::Daemon,
        prefix: &str,
    ) -> Vec<(String, cardinal_encoding::Value)> {
        let core = d.core();
        let st = core.account().unwrap().space.as_ref().unwrap().state();
        settings_in(st, 6, prefix)
    }

    /// The journal's settings (kind 5) whose name starts with `prefix`, of
    /// every journal read.
    pub fn journal_settings(
        d: &crate::Daemon,
        prefix: &str,
    ) -> Vec<(String, cardinal_encoding::Value)> {
        let core = d.core();
        let states = core.journal_states();
        states
            .into_iter()
            .flat_map(|st| settings_in(st, 5, prefix))
            .collect()
    }
}

pub use config::Config;
pub use daemon::Daemon;
pub use paths::Paths;

/// After the service stopped: where it stopped to pair this device again
/// with new keys (D268, [`pair::again`]), it starts again in this process's
/// place, with the same arguments, and does not return. Elsewhere, or where
/// that cannot be done, it returns, and the service starts again the next
/// time it is started.
pub fn start_again_if_asked(paths: &Paths) {
    if !paths.pair_again().exists() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        tracing::info!("starting again with new keys, to pair again");
        let e = std::process::Command::new(exe)
            .args(std::env::args_os().skip(1))
            .exec();
        tracing::warn!("could not start again: {e}");
    }
}

/// Logs to stderr, which journald collects when run as a systemd service.
/// `RUST_LOG` (or `CARDINAL2_LOG`) sets the filter; the default is `info`.
/// `CARDINAL2_LOG_FILE` names a file to append to instead, for a service a
/// window starts where nothing collects what it says (Windows): the one
/// before is kept beside it, `.old`, once it passes a mebibyte.
pub fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = std::env::var("CARDINAL2_LOG")
        .ok()
        .or_else(|| std::env::var("RUST_LOG").ok())
        .unwrap_or_else(|| "info".into());
    // Under journald, timestamps are added by the journal.
    let journal = std::env::var_os("JOURNAL_STREAM").is_some();
    let b = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .with_target(false);
    if let Some(file) = std::env::var_os("CARDINAL2_LOG_FILE").and_then(|p| log_file(p.as_ref())) {
        let _ = b
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .try_init();
    } else if journal {
        let _ = b.without_time().with_ansi(false).try_init();
    } else {
        let _ = b.try_init();
    }
}

/// The log file at `path`, appended to; moved aside to `.old` whenever it
/// passes a mebibyte, at start or while running.
fn log_file(path: &std::path::Path) -> Option<LogFile> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut log = LogFile {
        path: path.to_owned(),
        file: None,
        written: 0,
        look_at: 0,
    };
    log.open();
    log.file.is_some().then_some(log)
}

/// A log file that keeps itself to about a mebibyte, with one before it.
struct LogFile {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
    /// What is in it, or was offered to it while it could not be opened.
    written: u64,
    /// When it is looked at again.
    look_at: u64,
}

impl LogFile {
    const KEEP: u64 = 1 << 20;
    const AGAIN: u64 = 64 << 10;

    fn open(&mut self) {
        let size = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if size > Self::KEEP {
            self.file = None;
            let mut old = self.path.as_os_str().to_owned();
            old.push(".old");
            let _ = std::fs::rename(&self.path, old);
        }
        self.file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .ok();
        self.written = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        // Past a mebibyte it is moved aside. A file that could not be
        // opened, or moved aside (on Windows another program may hold it),
        // is tried again after a little more, not on every line.
        self.look_at = if self.file.is_none() || self.written > Self::KEEP {
            self.written + Self::AGAIN
        } else {
            Self::KEEP + 1
        };
    }
}

impl std::io::Write for LogFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written >= self.look_at {
            self.open();
        }
        let Some(f) = self.file.as_mut() else {
            self.written += buf.len() as u64;
            return Ok(buf.len());
        };
        let n = f.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |f| f.flush())
    }
}

#[cfg(test)]
mod log_tests {
    use std::io::Write;

    #[test]
    fn a_log_that_could_not_be_opened_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logs").join("service.log");
        let mut log = super::LogFile {
            path: path.clone(),
            file: None,
            written: 0,
            look_at: 0,
        };
        // The folder is not there yet: nothing can be opened.
        log.write_all(b"lost\n").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for _ in 0..100 {
            log.write_all(&[b'y'; 1000]).unwrap();
        }
        assert!(
            std::fs::metadata(&path).is_ok_and(|m| m.len() > 0),
            "opened once it could be"
        );
    }

    #[test]
    fn a_long_running_log_is_moved_aside_and_begun_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.log");
        let mut log = super::log_file(&path).unwrap();
        let line = [b'x'; 1000];
        for _ in 0..2200 {
            log.write_all(&line).unwrap();
        }
        let now = std::fs::metadata(&path).unwrap().len();
        let old = std::fs::metadata(dir.path().join("service.log.old"))
            .unwrap()
            .len();
        assert!(now <= (1 << 20) + 1000, "{now}");
        assert!(old > 1 << 20, "{old}");
    }
}

/// Settings given on the command line, overriding the saved ones.
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    /// `--listen`.
    pub listen: Option<String>,
    /// `--mount`.
    pub mount: Option<std::path::PathBuf>,
    /// `--no-mount`.
    pub no_mount: bool,
    /// `--no-discovery`.
    pub no_discovery: bool,
    /// `--no-udp`.
    pub no_udp: bool,
    /// `--mdns-port`.
    pub mdns_port: Option<u16>,
    /// `--name`.
    pub name: Option<String>,
}

/// Runs the daemon until it is stopped. Through a pointer: polled where
/// the runtime polls it, its body would be compiled once for each place.
pub fn run(
    paths: Paths,
    o: Overrides,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>> {
    Box::pin(running(paths, o))
}

/// [`run`].
async fn running(paths: Paths, o: Overrides) -> anyhow::Result<()> {
    // Tests: let a debugger attach to a daemon that hangs (Yama allows only
    // ancestors otherwise).
    #[cfg(target_os = "linux")]
    if std::env::var_os("CARDINAL2_TEST_PTRACE").is_some() {
        // SAFETY: prctl with these arguments only changes who may trace us.
        unsafe { libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0) };
    }
    // The directory is taken before anything in it is read or written:
    // a service that is refused because one runs there already must not
    // have saved its settings over that one's (S9).
    let lock = Daemon::take(&paths)?;
    // A store written under other rules is refused before anything in it
    // is read or written.
    format::check(&paths)?;
    // A device to pair again (D268) drops its keys and its identity before
    // anything reads them.
    pair::again_at_start(&paths)?;
    let mut config = Config::load(&paths.config())?;
    let mut changed = Config::load(&paths.config()).is_ok()
        && !std::fs::read_to_string(paths.config()).is_ok_and(|t| t.contains("[daemon]"));
    if let Some(l) = o.listen {
        changed |= config.listen != l;
        config.listen = l;
        config.this_run.listen_given = true;
    }
    if let Some(m) = o.mount {
        changed |= config.mount.as_ref() != Some(&m);
        config.mount = Some(m);
    }
    if let Some(n) = o.name {
        changed |= config.name != n;
        config.name = n;
    }
    if let Some(p) = o.mdns_port {
        config.this_run.mdns_port = Some(p);
    }
    if o.no_udp {
        config.this_run.no_udp = true;
    }
    if o.no_discovery {
        config.this_run.no_discovery = true;
    }
    if changed {
        config.save(&paths.config())?;
    }
    if o.no_mount {
        config.this_run.no_mount = true;
    }
    let d = Daemon::start_holding(paths, config, lock).await?;
    d.run().await
}

#[cfg(test)]
mod words_tests {
    /// Lines that may name a command: each said only where the command
    /// line is the way, as the source has it.
    const KEPT: &[(&str, &str)] = &[
        // a release is installed by the command line alone (log only)
        ("daemon.rs", concat!("run `cardinal2", " update`")),
    ];

    /// Where a line of the service's words names a command line command:
    /// `cardinal2` and a command after it, or an option such as `--at`.
    fn names_a_command(line: &str) -> bool {
        let after = |needle: &str| {
            line.match_indices(needle).any(|(i, _)| {
                line[i + needle.len()..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_lowercase())
            })
        };
        after(&["cardinal2", " "].concat()) || after(" --") || after("`--") || after("(--")
    }

    /// The apps show the service's refusals and reasons as they are, so
    /// they name no command (the command line adds its own): every line
    /// of the service's source that is not a comment, but for [`KEPT`].
    #[test]
    fn the_service_names_no_command() {
        let mut named = Vec::new();
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                if path.extension().is_none_or(|e| e != "rs") {
                    continue;
                }
                let file = path.file_name().unwrap().to_str().unwrap();
                let text = std::fs::read_to_string(&path).unwrap();
                for (n, line) in text.lines().enumerate() {
                    let code = line.trim_start();
                    if code.starts_with("//") || !names_a_command(code) {
                        continue;
                    }
                    if KEPT.iter().any(|(f, l)| *f == file && code.contains(l)) {
                        continue;
                    }
                    named.push(format!("{}:{}: {code}", path.display(), n + 1));
                }
            }
        }
        assert!(named.is_empty(), "{}", named.join("\n"));
    }
}
