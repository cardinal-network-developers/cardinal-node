//! `install`, `update`, and `uninstall`.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context};
use sha2::Digest;

use crate::build_info;
use crate::config::{Channel, UpdateConfig};
use crate::fsutil::{self, TempFile};
use crate::manifest::{self, Manifest};
use crate::paths::{Paths, UNIT_NAME};
use crate::source::Source;
use crate::system::{self, Ctx, Up};
use crate::version::Version;
use crate::LINE;

// ---------------------------------------------------------------------------
// Unit file.

/// Quotes a value for a systemd unit (`ExecStart=`, `Environment=`).
fn unit_quote(s: &str) -> String {
    let mut q = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                q.push('\\');
                q.push(c);
            }
            '%' => q.push_str("%%"),
            '$' => q.push_str("$$"),
            _ => q.push(c),
        }
    }
    q.push('"');
    q
}

/// The systemd user unit for `paths`.
pub fn unit_file_contents(paths: &Paths) -> String {
    let bin = paths.bin();
    format!(
        "# Written by `cardinal2 install`; rewritten on reinstall.\n\
         [Unit]\n\
         Description=Cardinal Contact sync daemon ({LINE})\n\
         # Best effort: a user manager cannot see the system's network targets,\n\
         # so the daemon must (and does) retry connections on its own.\n\
         After=network-online.target\n\
         StartLimitIntervalSec=300\n\
         StartLimitBurst=5\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={exec} daemon\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         TimeoutStopSec=30\n\
         KillMode=mixed\n\
         Environment={data}\n\
         Environment={config}\n\
         Environment=RUST_BACKTRACE=1\n\
         # No NoNewPrivileges=: mounting uses the setuid helper fusermount3.\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        exec = unit_quote(&bin.to_string_lossy()),
        data = unit_quote(&format!("CARDINAL2_DATA_DIR={}", paths.data_dir.display())),
        config = unit_quote(&format!(
            "CARDINAL2_CONFIG_DIR={}",
            paths.config_dir.display()
        )),
    )
}

// ---------------------------------------------------------------------------
// Install.

fn file_hash(p: &Path) -> std::io::Result<blake3::Hash> {
    let mut h = blake3::Hasher::new();
    h.update_reader(fs::File::open(p)?)?;
    Ok(h.finalize())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn create_private_dir(p: &Path) -> anyhow::Result<()> {
    if !p.exists() {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(p)
            .with_context(|| format!("creating {}", p.display()))?;
    }
    Ok(())
}

/// Installs `exe` (normally the running binary) for the user.
pub fn install(ctx: &Ctx, exe: &Path, force: bool) -> anyhow::Result<()> {
    let paths = &ctx.paths;
    let bin = paths.bin();

    // Prerequisites: warn, never fail; the binary is still useful.
    if !Path::new("/dev/fuse").exists() {
        eprintln!(
            "warning: /dev/fuse does not exist; mounting will not work until the fuse \
             kernel module is available (try: sudo modprobe fuse)"
        );
    }
    if !system::on_path("fusermount3") {
        eprintln!(
            "warning: fusermount3 not found; install your distribution's fuse3 package \
             to mount spaces (e.g. `sudo apt install fuse3`)"
        );
    }

    // The binary.
    fs::create_dir_all(&paths.bin_dir)
        .with_context(|| format!("creating {}", paths.bin_dir.display()))?;
    let mut replaced = false;
    if same_file(exe, &bin) {
        println!("Binary already in place: {}", bin.display());
    } else if bin.exists() && file_hash(&bin).ok() == file_hash(exe).ok() {
        println!("Binary already installed: {}", bin.display());
    } else {
        if bin.exists() && !force {
            let old = ctx
                .binary_version(&bin)
                .unwrap_or_else(|_| "unknown version".into());
            let q = format!(
                "Replace installed {LINE} {old} at {} with {}? [y/N] ",
                bin.display(),
                build_info::VERSION
            );
            match ctx.prompt.ask(&q) {
                Some(a) if matches!(a.trim(), "y" | "Y" | "yes") => {}
                Some(_) => bail!("not replacing the installed binary"),
                None => bail!(
                    "{LINE} {old} is already installed at {}; rerun with --force to replace it",
                    bin.display()
                ),
            }
        }
        let mut t = TempFile::new_for(&bin, 0o755)?;
        let mut src = fs::File::open(exe).with_context(|| format!("opening {}", exe.display()))?;
        std::io::copy(&mut src, t.file())?;
        fsutil::swap_in(t, &bin, &paths.previous_bin())
            .with_context(|| format!("installing {}", bin.display()))?;
        replaced = true;
        println!("Installed {}", bin.display());
    }

    // Data and configuration.
    create_private_dir(&paths.data_dir)?;
    create_private_dir(&paths.config_dir)?;
    let cfg = paths.config_file();
    if !cfg.exists() {
        fsutil::write_atomic(&cfg, crate::config::template().as_bytes(), 0o600)
            .with_context(|| format!("writing {}", cfg.display()))?;
        println!("Wrote {}", cfg.display());
    }

    // The unit.
    fs::create_dir_all(&paths.unit_dir)?;
    let unit = paths.unit_file();
    let contents = unit_file_contents(paths);
    if fs::read_to_string(&unit).ok().as_deref() != Some(contents.as_str()) {
        fsutil::write_atomic(&unit, contents.as_bytes(), 0o644)
            .with_context(|| format!("writing {}", unit.display()))?;
        println!("Wrote {}", unit.display());
    }

    // The service.
    if ctx.have_user_systemd() {
        ctx.systemctl_ok(&["daemon-reload"])?;
        ctx.systemctl_ok(&["enable", UNIT_NAME])?;
        // A user who lingers has their user services started at boot,
        // before they sign in, and the keyring stays locked until they do:
        // such a service keeps its secrets as owner-only files (D147,
        // amended again 2026-12-09). Said before it starts, so that it
        // never puts them under a key; one already running is restarted,
        // so that it moves them out with the key it can still open now.
        // Not where they cleared it themselves and linger for something
        // else (D376): that service waits for them to sign in, as they chose.
        let at_boot = lingers(ctx) == Some(true) && !cleared_though_lingering(&cfg);
        let newly = at_boot && set_starts_at_boot(&cfg)?;
        if newly {
            println!(
                "This service starts at boot, before you sign in (you linger): set \
                 starts_at_boot in {}",
                cfg.display()
            );
        }
        let state = ctx.service_state();
        if state == "active" && (replaced || newly) {
            ctx.systemctl_ok(&["restart", UNIT_NAME])?;
        } else if state != "active" {
            ctx.systemctl_ok(&["start", UNIT_NAME])?;
        }
        // A service that fails at once is restarted every few seconds and
        // looks, for a moment, as if it runs: say so now, with its reason,
        // instead of leaving it to be found in the log.
        let up = ctx.wait_service_up();
        if let Err(state) = &up {
            let why = last_service_error(ctx)
                .map(|l| format!("\n  {l}"))
                .unwrap_or_default();
            bail!(
                "installed, but the service does not stay running (state: {state}).{why}\n\
                 Once that is fixed: systemctl --user restart {UNIT_NAME} \
                 (logs: journalctl --user -u {LINE})"
            );
        }
        println!("Service {UNIT_NAME} enabled and running (logs: journalctl --user -u {LINE})");
        if up == Ok(Up::NoAnswerYet) {
            println!("{}", no_answer_yet(ctx));
        }
        if at_boot {
            println!(
                "note: it keeps its secrets as owner-only files, since it starts before anyone \
                 signs in; encrypting the disk protects them (`cardinal2 status` says)."
            );
        } else {
            linger_hint(ctx);
        }
    } else {
        eprintln!(
            "warning: `systemctl --user` is not available here (no user session bus?).\n\
             The unit was written to {}; once a user session exists run\n  \
             systemctl --user daemon-reload && systemctl --user enable --now {UNIT_NAME}\n\
             or run `cardinal2 daemon` yourself.",
            unit.display()
        );
    }

    if !system::dir_on_path(&paths.bin_dir) {
        eprintln!(
            "note: {} is not on your PATH. Add this to your shell profile:\n  \
             export PATH=\"{}:$PATH\"",
            paths.bin_dir.display(),
            paths.bin_dir.display()
        );
    }
    Ok(())
}

/// What to say of a service that runs and has not answered yet.
fn no_answer_yet(ctx: &Ctx) -> String {
    format!(
        "It runs, and has not answered within {}s: it may be waiting for your keyring to be \
         unlocked, and its log says why (journalctl --user -u {LINE}).",
        ctx.health_timeout.as_secs()
    )
}

/// The last thing the service said before it stopped, from its log.
fn last_service_error(ctx: &Ctx) -> Option<String> {
    let args = [
        "--user",
        "-u",
        UNIT_NAME,
        "-n",
        "30",
        "-o",
        "cat",
        "--no-pager",
    ];
    let args: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
    let o = ctx
        .runner
        .run(
            "journalctl".as_ref(),
            &args,
            std::time::Duration::from_secs(10),
        )
        .ok()?;
    let lines: Vec<&str> = o
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines
        .iter()
        .rev()
        .find(|l| l.starts_with(&format!("{}:", crate::LINE)))
        .map(|l| (*l).to_owned())
}

/// Whether this user lingers, as `loginctl` says: systemd then starts
/// their user manager, and the services it wants, at boot, before they
/// sign in. `None` where it cannot be asked.
fn lingers(ctx: &Ctx) -> Option<bool> {
    let timeout = std::time::Duration::from_secs(10);
    let id = ctx
        .runner
        .run("id".as_ref(), &["-u".as_ref()], timeout)
        .ok()?;
    let uid = id.stdout.trim();
    if !id.success || uid.is_empty() {
        return None;
    }
    let args = ["show-user", uid, "--property=Linger", "--value"];
    let args: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
    let o = ctx.runner.run("loginctl".as_ref(), &args, timeout).ok()?;
    match (o.success, o.stdout.trim()) {
        (true, "yes") => Some(true),
        (true, "no") => Some(false),
        _ => None,
    }
}

/// Whether its person cleared `starts_at_boot` in a login that lingers for
/// something else, which the service notes.
fn cleared_though_lingering(cfg: &Path) -> bool {
    let doc = fs::read_to_string(cfg)
        .ok()
        .and_then(|t| t.parse::<toml_edit::DocumentMut>().ok());
    let of = |key: &str| doc.as_ref()?.get("daemon")?.get(key)?.as_bool();
    of("off_though_lingering") == Some(true) && of("starts_at_boot") != Some(true)
}

/// Sets `starts_at_boot = true` in `[daemon]` of the configuration at
/// `cfg`, keeping everything else in it as it is; whether it was not set
/// before. A value there that is not `true` or `false` is refused, as the
/// service refuses it.
pub fn set_starts_at_boot(cfg: &Path) -> anyhow::Result<bool> {
    let text = match fs::read_to_string(cfg) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(anyhow!("reading {}: {e}", cfg.display())),
    };
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| anyhow!("{} is not valid TOML: {e}", cfg.display()))?;
    let daemon = doc.entry("daemon").or_insert_with(toml_edit::table);
    let Some(daemon) = daemon.as_table_mut() else {
        bail!("[daemon] in {} is not a table", cfg.display());
    };
    match daemon.get("starts_at_boot").map(|v| v.as_bool()) {
        Some(Some(true)) => return Ok(false),
        Some(None) => bail!(
            "starts_at_boot in [daemon] of {} is neither true nor false",
            cfg.display()
        ),
        Some(Some(false)) | None => {}
    }
    daemon.insert("starts_at_boot", toml_edit::value(true));
    fsutil::write_atomic(cfg, doc.to_string().as_bytes(), 0o600)
        .with_context(|| format!("writing {}", cfg.display()))?;
    Ok(true)
}

/// A server is one such computer; one that a family shares, each with a
/// login, is another. The one command keeps the login's services running
/// and its secrets where a start at boot finds them (D376).
pub(crate) const LINGER_HINT: &str =
    "note: the service stops when you log out. On a computer that should go on for you while \
     you are logged out, run:\n  cardinal2 starts-at-boot on";

/// Turns lingering off again where the service had turned it on
/// (`turned_lingering_on` in `[daemon]`, D376): with the service gone,
/// nothing of Cardinal's needs it. Another's is left as it is.
fn let_linger_go(ctx: &Ctx) {
    const MARK: &str = "turned_lingering_on";
    let cfg = ctx.paths.config_file();
    let Ok(text) = fs::read_to_string(&cfg) else {
        return;
    };
    let Ok(mut doc) = text.parse::<toml_edit::DocumentMut>() else {
        return;
    };
    let Some(daemon) = doc.get_mut("daemon").and_then(|d| d.as_table_mut()) else {
        return;
    };
    if daemon.get(MARK).and_then(|v| v.as_bool()) != Some(true) {
        return;
    }
    let args = ["--no-ask-password", "disable-linger"].map(std::ffi::OsStr::new);
    let timeout = std::time::Duration::from_secs(10);
    match ctx.runner.run("loginctl".as_ref(), &args, timeout) {
        Ok(o) if o.success => {
            println!(
                "Your login no longer keeps programs running after you log out: Cardinal had \
                 turned that on."
            );
            daemon.insert(MARK, toml_edit::value(false));
            if let Err(e) = fsutil::write_atomic(&cfg, doc.to_string().as_bytes(), 0o600) {
                eprintln!("warning: writing {}: {e}", cfg.display());
            }
        }
        _ => eprintln!(
            "warning: Cardinal had your login keep programs running after you log out, and that \
             could not be turned off. `loginctl disable-linger` turns it off."
        ),
    }
}

fn linger_hint(ctx: &Ctx) {
    if lingers(ctx) == Some(false) {
        println!("{LINGER_HINT}");
    }
}

// ---------------------------------------------------------------------------
// Update.

/// What `update` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// The installed version is current.
    UpToDate(String),
    /// `--check`: this version is available.
    Available(String),
    /// Installed this version.
    Updated(String),
}

/// The version of the installed binary, or this binary's if that fails.
fn installed_version(ctx: &Ctx) -> String {
    let bin = ctx.paths.bin();
    if bin.exists() {
        match ctx.binary_version(&bin) {
            Ok(v) => return v,
            Err(e) => eprintln!("warning: {e}; assuming version {}", build_info::VERSION),
        }
    }
    build_info::VERSION.to_string()
}

/// Where stable releases come from when no source is configured.
///
/// The author's site (Daniel, 2026-12-18), not GitHub, so 0.1.x's
/// `cardinal update`, which follows cardinal-node's latest GitHub release,
/// never meets the 2 line. Each release is copied to
/// `cardinal/downloads/cardinal2/<version>/` and to `latest/` beside it:
/// `manifest`, `manifest.sig` and the files the manifest names, the
/// manifest last (docs/releasing.md).
/// `www.`: the bare domain redirects there.
pub const DEFAULT_SOURCE: &str =
    "https://www.stonecottageweb.com/cardinal/downloads/cardinal2/latest";

/// Where to fetch releases from.
pub fn resolve_source(ctx: &Ctx, from: Option<&str>, installed: &str) -> anyhow::Result<Source> {
    if let Some(f) = from {
        return Source::parse(f);
    }
    let cfg = UpdateConfig::load(&ctx.paths.config_file())?;
    if let Some(s) = cfg.source {
        return Source::parse(&s);
    }
    let channel = cfg
        .channel
        .unwrap_or(if build_info::is_dev_version(installed) {
            Channel::Dev
        } else {
            Channel::Stable
        });
    if channel == Channel::Dev {
        return Ok(Source::Dir(ctx.paths.dev_releases.clone()));
    }
    Source::parse(DEFAULT_SOURCE)
}

/// Fetches and verifies the manifest at `source`.
pub fn fetch_manifest(ctx: &Ctx, source: &Source) -> anyhow::Result<Manifest> {
    let key = ctx.release_key.ok_or_else(|| {
        anyhow!("this build has no release key compiled in, so it cannot verify updates")
    })?;
    let text = source.read("manifest", manifest::MAX_MANIFEST_LEN)?;
    let sig = source.read("manifest.sig", manifest::MAX_SIGNATURE_LEN)?;
    // both or nothing: a release without the second signature is refused
    // by whoever carries the second key, never taken on the first alone
    if let Some(key_2) = &ctx.release_key_2 {
        let sig_2 = source
            .read("manifest.sig2", manifest::MAX_SIGNATURE_2_LEN)
            .with_context(|| {
                format!("this build needs a second signature, manifest.sig2, on a release from {source}")
            })?;
        manifest::verify_2(key_2, &text, &sig_2)
            .with_context(|| format!("release manifest from {source}"))?;
    }
    manifest::verify_and_parse(&key, &text, &sig)
        .with_context(|| format!("release manifest from {source}"))
}

/// Downloads `art` into a temporary file next to `dest`, checking size and
/// hashes.
fn download(source: &Source, art: &manifest::Artifact, dest: &Path) -> anyhow::Result<TempFile> {
    let mut t = TempFile::new_for(dest, 0o755)?;
    let mut r = source.open(&art.file, art.size)?;
    let mut b3 = blake3::Hasher::new();
    let mut s256 = sha2::Sha256::new();
    let mut n = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let k = r
            .read(&mut buf)
            .with_context(|| format!("downloading {}", art.file))?;
        if k == 0 {
            break;
        }
        b3.update(&buf[..k]);
        s256.update(&buf[..k]);
        t.file().write_all(&buf[..k])?;
        n += k as u64;
    }
    if n != art.size {
        bail!(
            "{} is {n} bytes, but the manifest says {}; refusing it",
            art.file,
            art.size
        );
    }
    if b3.finalize().as_bytes() != &art.blake3 {
        bail!(
            "{} does not match its BLAKE3 hash in the signed manifest; refusing it",
            art.file
        );
    }
    if let Some(h) = art.sha256 {
        if s256.finalize().as_slice() != h {
            bail!(
                "{} does not match its SHA-256 in the signed manifest; refusing it",
                art.file
            );
        }
    }
    t.finish()?;
    Ok(t)
}

/// `cardinal2 update`.
pub fn update(ctx: &Ctx, from: Option<&str>, check: bool) -> anyhow::Result<UpdateOutcome> {
    let paths = &ctx.paths;
    let bin = paths.bin();
    let installed = installed_version(ctx);
    let source = resolve_source(ctx, from, &installed)?;
    let m = fetch_manifest(ctx, &source)?;
    let art = m.artifact_for(&ctx.target).ok_or_else(|| {
        anyhow!(
            "release {} from {source} has no build for {}",
            m.version,
            ctx.target
        )
    })?;

    let have = Version::parse(&installed)?;
    let want = Version::parse(&m.version)?;
    if want == have {
        println!("{LINE} {installed} is up to date (source: {source}).");
        return Ok(UpdateOutcome::UpToDate(installed));
    }
    if want < have {
        if !ctx.allow_downgrade {
            bail!(
                "the release at {source} is {}, older than the installed {installed}; \
                 refusing to downgrade (set CARDINAL2_ALLOW_DOWNGRADE=1 to force)",
                m.version
            );
        }
        eprintln!(
            "warning: downgrading from {installed} to {} (CARDINAL2_ALLOW_DOWNGRADE is set)",
            m.version
        );
    }
    if check {
        println!(
            "Update available: {installed} -> {} (source: {source}). Run `cardinal2 update` to install it.",
            m.version
        );
        return Ok(UpdateOutcome::Available(m.version));
    }
    if !bin.exists() {
        bail!(
            "{LINE} is not installed at {}; run `cardinal2 install` first",
            bin.display()
        );
    }

    println!(
        "Downloading {LINE} {} ({}) from {source}",
        m.version, art.target
    );
    let new = download(&source, art, &bin)?;

    // The new binary must run, and must be what the manifest says it is,
    // before it goes anywhere near the installed one.
    let reported = ctx
        .binary_version(new.path())
        .context("the downloaded binary does not run; installation unchanged")?;
    if reported != m.version {
        bail!(
            "the downloaded binary reports version {reported}, but the manifest says {}; \
             installation unchanged",
            m.version
        );
    }

    let managed = paths.unit_file().exists() && ctx.have_user_systemd();
    let was_running = managed
        && matches!(
            ctx.service_state().as_str(),
            "active" | "activating" | "reloading"
        );

    fsutil::swap_in(new, &bin, &paths.previous_bin())
        .with_context(|| format!("replacing {}", bin.display()))?;

    if want < have {
        open_folder(ctx, was_running);
    }

    // Health check.
    let mut up = Up::Answers;
    let mut problem = match ctx.binary_version(&bin) {
        Ok(v) if v == m.version => None,
        Ok(v) => Some(format!("installed binary reports {v}")),
        Err(e) => Some(e.to_string()),
    };
    if problem.is_none() && was_running {
        if let Err(e) = ctx.systemctl_ok(&["restart", UNIT_NAME]) {
            problem = Some(e.to_string());
        } else {
            match ctx.wait_service_up() {
                Ok(found) => up = found,
                Err(state) => {
                    problem = Some(format!(
                        "the service does not stay running (state: {state})"
                    ))
                }
            }
        }
    }

    if let Some(problem) = problem {
        fsutil::roll_back(&bin, &paths.previous_bin())
            .with_context(|| format!("ROLLBACK FAILED; restore {} by hand", bin.display()))?;
        let mut restored = String::new();
        open_folder(ctx, was_running);
        if was_running {
            match ctx.systemctl_ok(&["restart", UNIT_NAME]) {
                Ok(()) => restored = format!(" Service state: {}.", ctx.service_state()),
                Err(e) => restored = format!(" Restarting the service failed too: {e}."),
            }
        }
        bail!(
            "update to {} failed: {problem}. Rolled back to {installed}.{restored} \
             See `journalctl --user -u {LINE}` for the new version's output.",
            m.version
        );
    }

    if was_running && up == Up::NoAnswerYet {
        println!(
            "Updated {LINE} {installed} -> {}; service restarted.\n{}\n\
             The version before is kept at {}.",
            m.version,
            no_answer_yet(ctx),
            paths.previous_bin().display()
        );
    } else if was_running {
        println!(
            "Updated {LINE} {installed} -> {}; service restarted and healthy.",
            m.version
        );
    } else if managed {
        println!(
            "Updated {LINE} {installed} -> {}. The service was not running; start it with \
             `systemctl --user start {UNIT_NAME}`.",
            m.version
        );
    } else if paths.unit_file().exists() {
        // As after `su`: the service may well be running, out of reach.
        let user = std::env::var("USER").unwrap_or_else(|_| "USER".into());
        println!(
            "Updated {LINE} {installed} -> {}. The service was not restarted, because \
             `systemctl --user` cannot reach this user's services from here, so a daemon that \
             is running is still {installed}. Restart it from this user's own login, or with \
             `sudo systemctl --user -M {user}@ restart {UNIT_NAME}`.",
            m.version
        );
    } else {
        println!(
            "Updated {LINE} {installed} -> {}. A daemon that is running is still \
             {installed} until it is restarted.",
            m.version
        );
    }
    println!(
        "The previous binary is kept at {}.",
        paths.previous_bin().display()
    );
    Ok(UpdateOutcome::Updated(m.version))
}

/// Before an older version starts, which may not know that the folder is
/// read-only and could not mount there. The service is stopped for it.
fn open_folder(ctx: &Ctx, running: bool) {
    if !ctx.paths.data_dir.join(crate::folder::NOTE).exists() {
        return;
    }
    if running {
        let _ = ctx.systemctl(&["stop", UNIT_NAME]);
    }
    if let Err(folder) = crate::folder::open_again(&ctx.paths.data_dir) {
        eprintln!(
            "warning: an older version may not show your files in {0} until this is run: \
             chmod u+w '{0}'",
            folder.display()
        );
    }
}

// ---------------------------------------------------------------------------
// Uninstall.

/// What `cardinal2 uninstall` does with this device's data and keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Data {
    /// Say what stays, and ask before removing anything.
    Ask,
    /// Keep them, without asking (`--keep-data`).
    Keep,
    /// Delete them too (`--purge`), which has its own confirmation.
    Purge,
}

/// `cardinal2 uninstall`.
pub fn uninstall(ctx: &Ctx, data: Data) -> anyhow::Result<()> {
    let paths = &ctx.paths;
    if data == Data::Ask {
        // The binary goes first, so this is the last chance to run it with
        // another option. Only a clear yes goes on.
        eprintln!(
            "This removes the Cardinal service and binary. Your data and settings stay:\n  {}\n  \
             {}\nTo delete them too, answer no and run `cardinal2 uninstall --purge`.",
            paths.data_dir.display(),
            paths.config_dir.display()
        );
        match ctx.prompt.ask("Continue, keeping them? [y/N] ") {
            Some(a) if matches!(a.trim().to_lowercase().as_str(), "y" | "yes") => {}
            Some(_) => bail!("nothing was removed"),
            None => bail!(
                "with no terminal to ask on, say what to do with your data: `--keep-data` or \
                 `--purge`. Nothing was removed"
            ),
        }
    }
    if data == Data::Purge {
        eprintln!(
            "--purge permanently deletes this device's Cardinal data and keys:\n  {}\n  {}\n\
             Anything not synced to another device is lost for good. This cannot be undone.",
            paths.data_dir.display(),
            paths.config_dir.display()
        );
        match ctx.prompt.ask("Type \"delete\" to confirm: ") {
            Some(a) if a.trim() == "delete" => {}
            Some(_) => bail!("not confirmed; nothing was removed"),
            None => bail!("--purge must be confirmed on a terminal; nothing was removed"),
        }
    }

    let systemd = ctx.have_user_systemd();
    if systemd {
        // Fails harmlessly if the unit was never installed.
        let _ = ctx.systemctl(&["disable", "--now", UNIT_NAME]);
    }
    let unit = paths.unit_file();
    remove_file_if_exists(&unit)?;
    if let Err(folder) = crate::folder::open_again(&paths.data_dir) {
        println!(
            "{0} is still read-only, as the folder your files were shown in. To write there: \
             chmod u+w '{0}'",
            folder.display()
        );
    }
    if systemd {
        let _ = ctx.systemctl(&["daemon-reload"]);
        let _ = ctx.systemctl(&["reset-failed", UNIT_NAME]);
    }
    remove_file_if_exists(&paths.bin())?;
    remove_file_if_exists(&paths.previous_bin())?;
    println!("Removed the {LINE} service and binary.");
    let_linger_go(ctx);

    if data == Data::Purge {
        for d in [&paths.data_dir, &paths.config_dir] {
            match fs::remove_dir_all(d) {
                Ok(()) => println!("Deleted {}", d.display()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("deleting {}", d.display())),
            }
        }
    } else {
        println!(
            "Kept your data in {} and settings in {}. To delete them: rm -rf {0} {1}",
            paths.data_dir.display(),
            paths.config_dir.display()
        );
    }
    Ok(())
}

fn remove_file_if_exists(p: &Path) -> anyhow::Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing {}", p.display())),
    }
}
