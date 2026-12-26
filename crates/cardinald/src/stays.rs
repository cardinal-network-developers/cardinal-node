//! Whether the service goes on once its person logs out (D376).
//!
//! `cardinal2 install` installs a systemd user service. Such a service lasts
//! as long as its login's user manager, which goes when the person logs out
//! and starts when they sign in, unless the login lingers: then it starts
//! with the computer and stays. So setting a device to start before anyone
//! signs in (`control::starts_at_boot`) turns lingering on with it, through
//! `loginctl`, which needs no `sudo` for one's own login; and clearing it
//! turns lingering off again only where this service turned it on
//! (`turned_lingering_on` in `[daemon]`), since another program may need it.
//!
//! Only the installed service, `cardinal2.service` of a user manager, asks
//! or changes any of this. A service run by hand, from a window or as a
//! system unit does not start by lingering, so there the setting is about
//! the secrets alone. `CARDINAL2_LOGINCTL` names another program to ask in
//! place of `loginctl`, and takes this for the installed service: for
//! tests, which never touch the login they run in.

use std::ffi::OsString;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::daemon::Daemon;

/// How often a device that is to stay on looks whether it does: a login's
/// lingering can be changed by its person, or by an administrator.
const LOOK_EVERY: Duration = Duration::from_secs(60);
/// How long `loginctl` may take.
const WAIT: Duration = Duration::from_secs(10);

/// What `cardinal2 host` says where the service stops at logout. The switch
/// does all of it, and needs no `sudo`.
pub const LOGOUT_WORDS: &str =
    "this device stops when you log out of it, so it would not be there for a restore. To keep it \
     running, set it to start before anyone signs in";

/// Said when the setting is cleared and lingering stays, not being this
/// service's to turn off.
pub const LEFT_ON: &str = "Your login was already set to keep programs running after you log out, \
     before Cardinal needed it, so that was left on: Cardinal still starts with this computer and \
     goes on when you log out. `loginctl disable-linger` turns it off, if nothing else needs it.";

pub struct Stays {
    /// What answers for the login: none where this is not the installed
    /// service.
    ask: Mutex<Option<OsString>>,
    /// Whether the login lingers, as it was last found, on a device that is
    /// to stay on.
    lingers: Mutex<Option<bool>>,
    /// One change at a time.
    pub(crate) changing: tokio::sync::Mutex<()>,
    soon: tokio::sync::Notify,
}

impl Default for Stays {
    fn default() -> Stays {
        let named = std::env::var_os("CARDINAL2_LOGINCTL").filter(|p| !p.is_empty());
        let ask = named.or_else(|| installed().then(|| "loginctl".into()));
        Stays {
            ask: Mutex::new(ask),
            lingers: Mutex::new(None),
            changing: tokio::sync::Mutex::new(()),
            soon: tokio::sync::Notify::new(),
        }
    }
}

impl Stays {
    /// Whether the login lingers, as it was last found.
    pub fn found(&self) -> Option<bool> {
        *self.lingers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Looks again soon: this device has just become one that is to stay on.
    pub fn look_soon(&self) {
        self.soon.notify_one();
    }

    fn login(&self) -> Option<Login> {
        let ask = self.ask.lock().unwrap_or_else(|e| e.into_inner());
        ask.clone().map(Login)
    }

    #[cfg(test)]
    pub(crate) fn ask_instead(&self, program: &std::path::Path) {
        *self.ask.lock().unwrap() = Some(program.into());
    }
}

/// Whether this process is the installed user service: only that one starts
/// and stays by its login lingering.
fn installed() -> bool {
    cfg!(target_os = "linux")
        && std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|c| is_installed(&c))
}

fn is_installed(cgroup: &str) -> bool {
    cgroup
        .lines()
        .any(|l| l.contains("/user@") && l.trim_end().ends_with("/cardinal2.service"))
}

/// The login this service runs in, asked through `loginctl` or what stands
/// in for it.
#[derive(Clone)]
struct Login(OsString);

impl Login {
    /// What it printed, or why it did not do it. A window may be open: with
    /// `--no-ask-password` a system that wants an administrator refuses,
    /// rather than ask for a password nobody expects.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let name = self.0.to_string_lossy();
        let mut child = Command::new(&self.0)
            .arg("--no-ask-password")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{name} could not be run: {e}"))?;
        let until = Instant::now() + WAIT;
        let done = loop {
            match child.try_wait() {
                Ok(Some(done)) => break done,
                Ok(None) if Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{name} did not answer"));
                }
                Err(e) => return Err(format!("{name}: {e}")),
            }
        };
        // it says a line at most, which the pipe held
        let read = |from: Option<&mut dyn Read>| {
            let mut said = Vec::new();
            if let Some(from) = from {
                let _ = from.take(4096).read_to_end(&mut said);
            }
            String::from_utf8_lossy(&said).trim().to_owned()
        };
        let out = read(child.stdout.as_mut().map(|o| o as &mut dyn Read));
        if done.success() {
            return Ok(out);
        }
        let err = read(child.stderr.as_mut().map(|o| o as &mut dyn Read));
        let last = err.lines().last().unwrap_or("").trim_end_matches('.');
        Err(match last {
            "" => format!("{name}: {done}"),
            said => said.to_owned(),
        })
    }

    /// Whether it lingers; none where that cannot be told.
    fn lingers(&self) -> Option<bool> {
        let uid = uid();
        let said = self.run(&["show-user", &uid, "--property=Linger", "--value"]);
        match said.as_deref() {
            Ok("yes") => Some(true),
            Ok("no") => Some(false),
            Ok(_) => None,
            Err(e) => {
                tracing::debug!("whether this login lingers: {e}");
                None
            }
        }
    }

    fn set(&self, on: bool) -> Result<(), String> {
        self.run(&[if on {
            "enable-linger"
        } else {
            "disable-linger"
        }])?;
        match self.lingers() {
            Some(now) if now != on => Err("nothing changed".into()),
            _ => Ok(()),
        }
    }
}

#[cfg(unix)]
fn uid() -> String {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }.to_string()
}

#[cfg(not(unix))]
fn uid() -> String {
    String::new()
}

/// This login by its name, for whoever administers the computer.
fn login_name() -> String {
    ["USER", "LOGNAME"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .find(|s| !s.trim().is_empty())
        .unwrap_or_else(uid)
}

/// What to do where the computer does not let this login linger.
fn refused(login: &str, why: &str) -> String {
    format!(
        "This computer does not let your login keep programs running after you log out ({why}), \
         so nothing was changed. Whoever administers it can allow that, with \
         `sudo loginctl enable-linger {login}`. Then turn this on again."
    )
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> anyhow::Result<T> {
    Ok(tokio::task::spawn_blocking(f).await?)
}

/// Has this login linger, where this is the installed service; whether that
/// was this service's doing. Refused, it says what an administrator does.
pub(crate) async fn keep_on(d: &Daemon) -> anyhow::Result<bool> {
    let Some(login) = d.stays.login() else {
        return Ok(false);
    };
    let done = blocking(move || match login.lingers() {
        Some(true) => Ok(false),
        // not known to have been off: not to be turned off again either
        was => login.set(true).map(|()| was == Some(false)),
    });
    match done.await? {
        Ok(ours) => Ok(ours),
        Err(why) => anyhow::bail!(refused(&login_name(), &why)),
    }
}

/// Undoes [`keep_on`], where this service had turned lingering on, and only
/// then. What is to be said, where the login goes on lingering.
pub(crate) async fn let_go(d: &Daemon) -> anyhow::Result<Option<String>> {
    let Some(login) = d.stays.login() else {
        return Ok(None);
    };
    let ours = d.config().turned_lingering_on;
    let done = blocking(move || match (login.lingers(), ours) {
        (Some(true), false) => Ok(Some(LEFT_ON.to_owned())),
        (Some(false), _) | (None, false) => Ok(None),
        (_, true) => login.set(false).map(|()| None),
    });
    match done.await? {
        Ok(note) => {
            not_ours(d)?;
            Ok(note)
        }
        Err(why) => Ok(Some(format!(
            "Your login still keeps programs running after you log out: that could not be turned \
             off ({why}). `loginctl disable-linger` turns it off."
        ))),
    }
}

/// Lingering is off, or another's: nothing of it is this service's to undo.
fn not_ours(d: &Daemon) -> anyhow::Result<()> {
    if std::mem::replace(&mut d.config().turned_lingering_on, false) {
        d.save_config()?;
    }
    Ok(())
}

/// Whether this device is set to stay on: its person made it a host, or set
/// it to start before anyone signs in. Never by what it does for others
/// while it is plugged in, which a laptop on its charger does too.
fn is_to_stay(d: &Daemon) -> bool {
    let c = d.config();
    c.host || c.starts_at_boot
}

/// For `status`: this device is set to stay on, and stops when its person
/// logs out.
pub(crate) fn stops_at_logout(d: &Daemon) -> bool {
    is_to_stay(d) && d.stays.found() == Some(false)
}

/// For `starts-at-boot`: whether this device, which is set to, goes on after
/// its person logs out; none where that cannot be told.
pub(crate) fn stays_on(d: &Daemon) -> Option<bool> {
    d.stays.found().filter(|_| d.config().starts_at_boot)
}

/// What a device just made a host is told, if it stops at logout.
pub(crate) fn host_warning(d: &Daemon) -> Option<String> {
    let lingers = d.stays.login()?.lingers()?;
    (!lingers).then(|| LOGOUT_WORDS.to_owned())
}

/// Looks whether the login lingers, where this device is to stay on, and
/// notes it for `status`.
pub(crate) async fn look(d: &Daemon) {
    let login = d.stays.login().filter(|_| is_to_stay(d));
    let now = match login {
        Some(login) => blocking(move || login.lingers()).await.ok().flatten(),
        None => None,
    };
    let was = {
        let mut held = d.stays.lingers.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut *held, now)
    };
    if was != now {
        d.bump();
    }
}

/// Keeps what `status` says of it current.
pub fn start(d: Arc<Daemon>) {
    if d.stays.login().is_none() {
        return;
    }
    tokio::spawn(async move {
        let mut every = tokio::time::interval(LOOK_EVERY);
        loop {
            tokio::select! {
                _ = every.tick() => {}
                _ = d.stays.soon.notified() => {}
            }
            let _one = d.stays.changing.lock().await;
            look(&d).await;
            // turned off by hand since: if it is on again later, that is
            // another's doing
            if d.stays.found() == Some(false) {
                if let Err(e) = not_ours(&d) {
                    tracing::debug!("noting that lingering was turned off: {e:#}");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn only_the_installed_user_service_stays_by_lingering() {
        let of = |tail: &str| format!("0::/user.slice/user-1001.slice/{tail}\n");
        assert!(is_installed(&of(
            "user@1001.service/app.slice/cardinal2.service"
        )));
        // cgroup v1 has a line for each controller
        assert!(is_installed(
            "2:cpu:/\n1:name=systemd:/user.slice/user-1.slice/user@1.service/cardinal2.service\n"
        ));
        for not in [
            of("user@1001.service/app.slice/app-gnome-terminal-1.scope"),
            of("user@1001.service/app.slice/cardinal.service"),
            of("session-3.scope"),
            "0::/system.slice/cardinal2.service\n".to_owned(),
        ] {
            assert!(!is_installed(&not), "{not}");
        }
    }

    /// Someone who shares a computer may not be allowed `sudo`, and the
    /// switch alone does it.
    #[test]
    fn staying_on_after_logout_is_one_step_and_no_sudo() {
        assert!(!LOGOUT_WORDS.contains("sudo") && !LOGOUT_WORDS.contains("loginctl"));
        assert!(LOGOUT_WORDS.contains("set it to start before anyone signs in"));
    }

    /// Stands in for `loginctl`: whether the login lingers is the file
    /// `lingers`, what it was told is in `told`, and with `no` it refuses,
    /// as polkit does.
    #[cfg(unix)]
    pub(crate) fn stand_in(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let at = dir.join("loginctl");
        let script = format!(
            "#!/bin/sh\ncd '{}' || exit 1\ncase \"$2\" in\n\
             show-user) [ -e lingers ] && echo yes || echo no; exit;;\nesac\n\
             echo \"$*\" >>told\n\
             if [ -e no ]; then echo 'Could not enable linger: Access denied' >&2; exit 1; fi\n\
             case \"$2\" in\nenable-linger) : >lingers;;\ndisable-linger) rm -f lingers;;\nesac\n",
            dir.display()
        );
        std::fs::write(&at, script).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        // a child that another test starts just then has it open for writing
        // until it runs its own program, and so long this cannot be run
        let runs = || Command::new(&at).args(["", "show-user"]).output();
        while runs().is_err_and(|e| e.kind() == std::io::ErrorKind::ExecutableFileBusy) {
            std::thread::sleep(Duration::from_millis(5));
        }
        at
    }

    #[cfg(unix)]
    struct Login {
        dir: tempfile::TempDir,
        _home: tempfile::TempDir,
        d: Arc<Daemon>,
    }

    #[cfg(unix)]
    impl Login {
        async fn new() -> Login {
            let (dir, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let (paths, config) = crate::testing::set_up(home.path());
            let d = Daemon::start(paths, config).await.unwrap();
            d.stays.ask_instead(&stand_in(dir.path()));
            Login {
                dir,
                _home: home,
                d,
            }
        }

        fn lingers(&self) -> bool {
            self.dir.path().join("lingers").exists()
        }

        fn mark(&self, file: &str) {
            std::fs::write(self.dir.path().join(file), "").unwrap();
        }

        fn told(&self) -> Vec<String> {
            let at = self.dir.path().join("told");
            let told = std::fs::read_to_string(&at).unwrap_or_default();
            let _ = std::fs::remove_file(at);
            told.lines()
                .map(|l| l.replace("--no-ask-password ", ""))
                .collect()
        }

        async fn set(&self, on: bool) -> anyhow::Result<crate::api::StartsAtBootReply> {
            crate::control::starts_at_boot(&self.d, Some(on)).await
        }

        fn saved(&self) -> (bool, bool) {
            let c = crate::Config::load(&self.d.paths.config()).unwrap();
            (c.starts_at_boot, c.turned_lingering_on)
        }

        fn stops(&self) -> bool {
            crate::control::status_reply(&self.d)
                .stops_at_logout
                .unwrap()
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn turned_on_it_has_the_login_linger_and_turned_off_it_no_longer_does() {
        let l = Login::new().await;
        // set to nothing, a computer is asked nothing and says nothing
        look(&l.d).await;
        assert!(!l.stops());
        let r = l.set(true).await.unwrap();
        assert_eq!((r.on, r.stays_on, r.note), (true, Some(true), None));
        assert_eq!(l.told(), ["enable-linger"]);
        assert!(l.lingers());
        assert_eq!(l.saved(), (true, true));
        assert!(!l.stops());
        // again, and there is nothing to do, nor is it forgotten whose it is
        l.set(true).await.unwrap();
        assert!(l.told().is_empty());
        assert_eq!(l.saved(), (true, true));
        let r = l.set(false).await.unwrap();
        assert_eq!((r.on, r.stays_on, r.note), (false, None, None));
        assert_eq!(l.told(), ["disable-linger"]);
        assert!(!l.lingers());
        assert_eq!(l.saved(), (false, false));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lingering_that_was_on_before_is_left_on_and_said() {
        let l = Login::new().await;
        l.mark("lingers");
        l.set(true).await.unwrap();
        assert_eq!(l.saved(), (true, false));
        let r = l.set(false).await.unwrap();
        assert_eq!(r.note.as_deref(), Some(LEFT_ON));
        assert!(l.lingers());
        assert!(l.told().is_empty());
        assert_eq!(l.saved(), (false, false));
        // noted, so that an install does not set it again; until it is set
        let noted = || {
            let c = crate::Config::load(&l.d.paths.config()).unwrap();
            c.off_though_lingering
        };
        assert!(noted());
        l.set(true).await.unwrap();
        assert!(!noted());
    }

    /// Nothing is changed where the computer says no: the secrets would lie
    /// in files, and the service stop at logout all the same.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refused_nothing_changes_and_it_says_what_an_administrator_does() {
        let l = Login::new().await;
        l.mark("no");
        let said = format!("{:#}", l.set(true).await.unwrap_err());
        assert!(said.contains("Access denied"), "{said}");
        assert!(said.contains("so nothing was changed"), "{said}");
        assert!(said.contains("`sudo loginctl enable-linger "), "{said}");
        assert_eq!(l.saved(), (false, false));
        assert!(!l.stops());
        // and one that will not turn it off says so; the rest is done
        std::fs::remove_file(l.dir.path().join("no")).unwrap();
        l.set(true).await.unwrap();
        l.mark("no");
        let r = l.set(false).await.unwrap();
        assert!(!r.on);
        assert!(r.note.unwrap().contains("could not be turned off"));
        assert_eq!(l.saved(), (false, true), "asked again, it tries again");
    }

    /// A computer set to stay on says it, whether it was set before the
    /// switch did this or lingering was turned off since, until it is put
    /// right; and then lingering is this service's only if it did it.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_set_to_stay_on_that_stops_at_logout_says_so() {
        let l = Login::new().await;
        for host in [false, true] {
            l.d.config().starts_at_boot = !host;
            l.d.config().host = host;
            look(&l.d).await;
            assert!(l.stops());
            assert!(host_warning(&l.d).is_some());
            let r = l.set(true).await.unwrap();
            assert_eq!(r.stays_on, Some(true));
            assert!(!l.stops());
            assert!(host_warning(&l.d).is_none());
            // off, a host is told again
            l.set(false).await.unwrap();
            assert_eq!(l.stops(), host);
        }
        l.set(true).await.unwrap();
        std::fs::remove_file(l.dir.path().join("lingers")).unwrap();
        // as the service looks, by itself
        start(l.d.clone());
        let until = Instant::now() + Duration::from_secs(20);
        while !l.stops() || l.d.config().turned_lingering_on {
            assert!(Instant::now() < until, "it never looked");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
