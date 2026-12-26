//! Where things live on disk.
//!
//! Every default is named by the line (`cardinal_update::LINE`,
//! `cardinal2`), so that a 0.1.x installation, whose are `cardinal`, runs
//! beside this one:
//!
//! - Data: `$CARDINAL2_HOME`, else `$CARDINAL2_DATA_DIR` (set by the
//!   systemd unit), else `$XDG_DATA_HOME/cardinal2`, else
//!   `~/.local/share/cardinal2`.
//! - Settings: `config.toml` (table `[daemon]`; `[update]` belongs to
//!   `cardinal-update`) in `$CARDINAL2_HOME`, else `$CARDINAL2_CONFIG_DIR`,
//!   else `$XDG_CONFIG_HOME/cardinal2`, else `~/.config/cardinal2`
//!   (`%APPDATA%\cardinal2` on Windows, beside data in `%LOCALAPPDATA%`).
//! - Control socket: `$CARDINAL2_SOCKET`, else
//!   `$XDG_RUNTIME_DIR/cardinal2.sock` for the default data directory and
//!   `$XDG_RUNTIME_DIR/cardinal2-<name>.sock` when `CARDINAL2_HOME` is set
//!   (so two devices can run on one machine), else `<data>/control.sock`.

use std::path::{Path, PathBuf};

use cardinal_update::LINE;

use crate::secrets::Secrets;

/// What `cardinal2 clear` does with something in the data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clears {
    /// It goes, a folder with everything in it, a file with what an
    /// interrupted write left beside it.
    Folder,
    /// See [`Clears::Folder`].
    File,
    /// The person's own files, which exist nowhere else: it goes only when
    /// they ask for that too.
    Asked,
    /// It stays.
    Kept,
}

/// Everything the node has in a data directory, and what `cardinal2 clear`
/// does with it. This is the one list: [`in_home!`] makes the path of
/// nothing that is not on it, and does not compile with another name.
pub const IN_HOME: &[(&str, Clears)] = &[
    // the format marker, the first to go, and this device's keys and the
    // identity log, the last (`clear.rs`)
    ("format", Clears::File),
    ("device.key", Clears::File),
    ("identity.log", Clears::File),
    // what a damaged one was, set aside (`applog.rs`); one more each time,
    // with a number, which `clear` looks for
    ("identity.log.damaged", Clears::File),
    ("spaces", Clears::Folder),
    ("blobs", Clears::Folder),
    ("staging", Clears::Folder),
    ("others", Clears::Folder),
    ("mailbox", Clears::Folder),
    // what it stores for contacts, which is theirs, and knows they store
    // for its person (D331)
    ("stored", Clears::Folder),
    ("storing", Clears::Folder),
    // the days counted for deleted spaces, and what is being erased (D369)
    ("deleted", Clears::Folder),
    // the stores of a recovery's helper and of personas, with keys
    ("recovery-helper", Clears::Folder),
    ("personas", Clears::Folder),
    ("pictures", Clears::Folder),
    // where the key of the secret files is (`secrets.rs`); the key itself
    // stays where the platform keeps it
    (crate::secrets::MARKER, Clears::File),
    ("recovering.json", Clears::File),
    (crate::secrets::RECOVERY_WORDS, Clears::File),
    ("recovered.json", Clears::File),
    ("kept-for-others.json", Clears::File),
    ("help-tokens.json", Clears::File),
    // whom a lost device held guardian keys for (`guardians.rs`)
    ("lost-guardian-keys.json", Clears::File),
    ("guarding.json", Clears::File),
    ("seen-policies.json", Clears::File),
    // the key this device had before it was removed, sent when it is next
    // paired, which may be to another person (D268, D270)
    ("removed-key", Clears::File),
    ("pair-again", Clears::File),
    ("link.json", Clears::File),
    ("in-use.json", Clears::File),
    ("peers.json", Clears::File),
    ("resolved.json", Clears::File),
    // what programs were refused, and the numbers questions had
    ("asked.json", Clears::File),
    ("outside.json", Clears::File),
    ("copies.json", Clears::File),
    ("old-versions.json", Clears::File),
    ("elapsed.json", Clears::File),
    ("kept", Clears::File),
    ("held-elsewhere", Clears::File),
    ("old-software", Clears::File),
    ("names-seen", Clears::File),
    ("freezes.json", Clears::File),
    ("control.sock", Clears::File),
    ("control-apps.sock", Clears::File),
    ("bluetooth.sock", Clears::File),
    // what `.cardinalignore` keeps on this device only
    ("local", Clears::Asked),
    ("local-shared", Clears::Asked),
    // the settings, where they are in the same directory
    ("config.toml", Clears::Kept),
    // only on Windows is there such a file, and `clear` holds it until it
    // is done; elsewhere the name is not the node's (S8)
    ("lock", Clears::Kept),
    // which folder is read-only while no files are shown in it
    // (`fs/bare.rs`), wherever they are shown next
    (cardinal_update::folder::NOTE, Clears::Kept),
];

/// Whether `name` is in [`IN_HOME`], as it is compiled.
pub const fn is_in_home(name: &str) -> bool {
    let name = name.as_bytes();
    let mut i = 0;
    while i < IN_HOME.len() {
        let other = IN_HOME[i].0.as_bytes();
        if other.len() == name.len() {
            let mut j = 0;
            while j < name.len() && other[j] == name[j] {
                j += 1;
            }
            if j == name.len() {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// The path of something in a data directory, which [`IN_HOME`] must name.
macro_rules! in_home {
    ($home:expr, $name:expr) => {{
        const { assert!($crate::paths::is_in_home($name)) };
        $home.join($name)
    }};
}

/// The paths of one device's data.
#[derive(Clone, Debug)]
pub struct Paths {
    /// The data directory.
    pub home: PathBuf,
    /// The configuration directory (holds `config.toml`).
    pub config_dir: PathBuf,
    /// The control socket.
    pub socket: PathBuf,
    /// How the secret files are kept (`secrets.rs`): opened by the service
    /// at start, and shared by the stores inside this one.
    pub secrets: Secrets,
}

fn user_home() -> PathBuf {
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(home)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Where a person's programs keep their settings.
fn user_config() -> PathBuf {
    match std::env::var_os("APPDATA") {
        Some(d) if cfg!(windows) => PathBuf::from(d),
        _ => std::env::var_os("XDG_CONFIG_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| user_home().join(".config")),
    }
}

/// Settings a Windows service kept before they moved to `%APPDATA%`, in
/// `%USERPROFILE%\.config\cardinal`: moved to `to`, once, if nothing is
/// there yet. Elsewhere, nothing moved.
fn moved_from_before(to: &Path) {
    if !cfg!(windows) || to.exists() {
        return;
    }
    let before = user_home().join(".config").join(LINE);
    if before.join("config.toml").exists() {
        if let Some(up) = to.parent() {
            let _ = std::fs::create_dir_all(up);
        }
        if std::fs::rename(&before, to).is_err() {
            // Elsewhere on another volume (a roaming profile): copied, the
            // old left as it was.
            let copied = std::fs::create_dir_all(to).and_then(|()| {
                for e in std::fs::read_dir(&before)? {
                    let e = e?;
                    if e.file_type()?.is_file() {
                        std::fs::copy(e.path(), to.join(e.file_name()))?;
                    }
                }
                Ok(())
            });
            if let Err(e) = copied {
                tracing::warn!("the settings in {} stay there: {e}", before.display());
            }
        }
    }
}

/// Makes the names in a directory as lasting as the files they name. Windows
/// cannot open a folder as a file, and its file systems keep names with the
/// data they name, so there it is nothing.
pub fn flush_dir(dir: &Path) -> std::io::Result<()> {
    if cfg!(windows) {
        return Ok(());
    }
    std::fs::File::open(dir)?.sync_all()
}

/// Where a person's programs keep their data.
fn user_data() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(d) if cfg!(windows) => PathBuf::from(d),
        _ => user_home().join(".local/share"),
    }
}

impl Paths {
    /// Paths from the environment.
    pub fn from_env() -> Paths {
        let custom = std::env::var_os("CARDINAL2_HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from);
        // Where `cardinal-update` installs (systemd, so not on Windows,
        // where a HOME set by a Unix-like shell would otherwise win).
        let deploy = if cfg!(windows) {
            None
        } else {
            cardinal_update::Paths::from_env().ok()
        };
        let env_dir = |v: &str| {
            std::env::var_os(v)
                .filter(|h| !h.is_empty())
                .map(PathBuf::from)
        };
        let home = custom
            .clone()
            .or_else(|| env_dir("CARDINAL2_DATA_DIR"))
            .unwrap_or_else(|| {
                deploy
                    .as_ref()
                    .map(|p| p.data_dir.clone())
                    .unwrap_or_else(|| user_data().join(LINE))
            });
        // The directory by its one true name, so that whatever is derived
        // from it, the socket's name above all, is the same however the
        // directory was named this time: with a trailing slash, from
        // another place, or through a link.
        let home = canonical(&absolute(&home));
        let config_dir = match &custom {
            Some(_) => home.clone(),
            None => env_dir("CARDINAL2_CONFIG_DIR").unwrap_or_else(|| {
                deploy
                    .as_ref()
                    .map(|p| p.config_dir.clone())
                    .unwrap_or_else(|| {
                        let dir = user_config().join(LINE);
                        moved_from_before(&dir);
                        dir
                    })
            }),
        };
        let config_dir = absolute(&config_dir);
        let socket = if let Some(s) = std::env::var_os("CARDINAL2_SOCKET") {
            PathBuf::from(s)
        } else if cfg!(windows) {
            PathBuf::from(format!(r"\\.\pipe\{LINE}-{}", socket_name(&home)))
        } else if let Some(run) = std::env::var_os("XDG_RUNTIME_DIR") {
            let run = PathBuf::from(run);
            match &custom {
                None => run.join(format!("{LINE}.sock")),
                Some(_) => run.join(format!("{LINE}-{}.sock", socket_name(&home))),
            }
        } else {
            in_home!(home, "control.sock")
        };
        Paths {
            home,
            config_dir,
            socket,
            secrets: Secrets::default(),
        }
    }

    /// Paths for a data directory, with the socket inside it (tests).
    pub fn at(home: &Path) -> Paths {
        let home = absolute(home);
        Paths {
            socket: in_home!(home, "control.sock"),
            config_dir: home.clone(),
            home,
            secrets: Secrets::default(),
        }
    }

    /// Reads a file that holds a secret (`secrets.rs`).
    pub fn read_secret(&self, path: &Path) -> std::io::Result<crate::secrets::Zeroized> {
        self.secrets.read(path)
    }

    /// Writes a file that holds a secret, whole (`secrets.rs`).
    pub fn write_secret(&self, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        self.secrets.write(path, bytes)
    }

    /// The application interface's socket (`apps.md#the-application-interface`):
    /// `$CARDINAL2_APP_SOCKET`, else beside the control socket, its name
    /// with `-apps` added (`cardinal-apps.sock`, `control-apps.sock`).
    pub fn app_socket(&self) -> PathBuf {
        if let Some(s) = std::env::var_os("CARDINAL2_APP_SOCKET") {
            return PathBuf::from(s);
        }
        let name = self
            .socket
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        let name = name.unwrap_or_else(|| format!("{LINE}.sock"));
        let named = match name.strip_suffix(".sock") {
            Some(stem) => format!("{stem}-apps.sock"),
            None => format!("{name}-apps"),
        };
        self.socket.with_file_name(named)
    }

    /// The device's private keys.
    pub fn device_key(&self) -> PathBuf {
        in_home!(self.home, "device.key")
    }
    /// Settings, shared with `cardinal-update`.
    pub fn config(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
    /// Present while this device, its key removed, is to pair again as a
    /// new device (D268): at its next start it drops its keys and its
    /// identity, keeping what else it holds (`pair.rs`, [`crate::pair::again`]).
    pub fn pair_again(&self) -> PathBuf {
        in_home!(self.home, "pair-again")
    }
    /// The fingerprint of this device's removed key (32 bytes), kept from
    /// [`crate::pair::again`] until the device node the admin device
    /// writes for it arrives: sent in field 6 of pairing step 5 (D270).
    pub fn removed_key(&self) -> PathBuf {
        in_home!(self.home, "removed-key")
    }
    /// The identity log.
    pub fn identity_log(&self) -> PathBuf {
        in_home!(self.home, "identity.log")
    }
    /// One directory per space.
    pub fn spaces(&self) -> PathBuf {
        in_home!(self.home, "spaces")
    }
    /// The chunk and index store.
    pub fn blobs(&self) -> PathBuf {
        in_home!(self.home, "blobs")
    }
    /// Files being written, before they become blobs.
    pub fn staging(&self) -> PathBuf {
        in_home!(self.home, "staging")
    }
    /// What `.cardinalignore` keeps on this device only (`fs/local.rs`).
    pub fn local(&self) -> PathBuf {
        in_home!(self.home, "local")
    }
    /// Link counters.
    pub fn link_state(&self) -> PathBuf {
        in_home!(self.home, "link.json")
    }
    /// Other people's identity logs.
    pub fn others(&self) -> PathBuf {
        in_home!(self.home, "others")
    }
    /// What this device, as a host, holds for its owner.
    pub fn mailbox(&self) -> PathBuf {
        in_home!(self.home, "mailbox")
    }
    /// What this device stores, sealed, for contacts (`stored.rs`).
    pub fn stored(&self) -> PathBuf {
        in_home!(self.home, "stored")
    }
    /// What this device knows contacts' devices store for its person.
    pub fn storing(&self) -> PathBuf {
        in_home!(self.home, "storing")
    }

    /// What this device remembers of deleted spaces (`deleted.rs`).
    pub fn deleted(&self) -> PathBuf {
        in_home!(self.home, "deleted")
    }
    /// Known addresses of this person's devices.
    /// When this person last turned to each contact (`sync.md#neighbours`).
    pub fn in_use(&self) -> PathBuf {
        in_home!(self.home, "in-use.json")
    }

    pub fn peers(&self) -> PathBuf {
        in_home!(self.home, "peers.json")
    }
    /// What host names this device dials resolved to (`resolved.rs`).
    pub fn resolved(&self) -> PathBuf {
        in_home!(self.home, "resolved.json")
    }
    /// What programs were refused on this device (`approvals.rs`).
    pub fn asked(&self) -> PathBuf {
        in_home!(self.home, "asked.json")
    }
    /// The outside addresses this device names itself at (`outside.rs`).
    pub fn outside(&self) -> PathBuf {
        in_home!(self.home, "outside.json")
    }
    /// What copy checks saw of this person's devices.
    pub fn copies(&self) -> PathBuf {
        in_home!(self.home, "copies.json")
    }
    /// The names others gave themselves that this device has seen
    /// (`core/names.rs`).
    pub fn names_seen(&self) -> PathBuf {
        in_home!(self.home, "names-seen")
    }
    /// The members each space held when this device learned that an
    /// identity is frozen (`core.rs`, [`crate::core::Core::withheld`]).
    pub fn freezes(&self) -> PathBuf {
        in_home!(self.home, "freezes.json")
    }
    /// The devices seen running software from before D113 (`exchange.rs`).
    pub fn old_software(&self) -> PathBuf {
        in_home!(self.home, "old-software")
    }
    /// When old versions stopped being current (`cleanup.rs`).
    pub fn old_versions(&self) -> PathBuf {
        in_home!(self.home, "old-versions.json")
    }

    /// The time this device has seen pass (`elapsed.rs`).
    pub fn elapsed(&self) -> PathBuf {
        in_home!(self.home, "elapsed.json")
    }

    /// Which pieces this device keeps, where it does not keep everything
    /// (`keeping.rs`).
    pub fn kept(&self) -> PathBuf {
        in_home!(self.home, "kept")
    }

    /// What this person's other devices said they hold (`spread.rs`).
    pub fn held_elsewhere(&self) -> PathBuf {
        in_home!(self.home, "held-elsewhere")
    }
    /// When this device, as a guardian, saw what it waits from
    /// (`guardians.rs`).
    pub fn guarding(&self) -> PathBuf {
        in_home!(self.home, "guarding.json")
    }
    /// A recovery through guardians under way on this new device, with the
    /// new recovery words (`recovering.rs`).
    pub fn recovering(&self) -> PathBuf {
        in_home!(self.home, "recovering.json")
    }
    /// The new recovery words after a recovery through guardians finished,
    /// kept until the person says they wrote them down (D199).
    pub fn recovery_words(&self) -> PathBuf {
        in_home!(self.home, crate::secrets::RECOVERY_WORDS)
    }
    /// The devices a recovery through guardians removed, to pair again
    /// (`recovering.rs`).
    pub fn recovered(&self) -> PathBuf {
        in_home!(self.home, "recovered.json")
    }
    /// The removed keys whose additions were kept for others, by space
    /// (D338, `core/for_others.rs`).
    pub fn kept_for_others(&self) -> PathBuf {
        in_home!(self.home, "kept-for-others.json")
    }
    /// The delivery tokens this device made for the codes it showed to help
    /// a contact come back, until each is revoked (D343, `helped.rs`).
    pub fn help_tokens(&self) -> PathBuf {
        in_home!(self.home, "help-tokens.json")
    }
    /// The data directory of the recovery helper of a recovery through
    /// guardians under way (`helper.rs`), removed when it ends.
    pub fn recovery_helper(&self) -> PathBuf {
        in_home!(self.home, "recovery-helper")
    }
    /// The stores of the person's personas, a directory for each
    /// (`helper.rs`).
    pub fn personas(&self) -> PathBuf {
        in_home!(self.home, "personas")
    }
    /// The guardian personas a lost device held the keys of
    /// (`guardians.rs`).
    pub fn lost_guardian_keys(&self) -> PathBuf {
        in_home!(self.home, "lost-guardian-keys.json")
    }
    /// The policies of contacts' this device has seen (`contacts.rs`).
    pub fn seen_policies(&self) -> PathBuf {
        in_home!(self.home, "seen-policies.json")
    }
    /// What `.cardinalignore` keeps on this device only of folders shared
    /// with others (`fs/onefs.rs`).
    pub fn local_shared(&self) -> PathBuf {
        in_home!(self.home, "local-shared")
    }
    /// The Bluetooth helper's socket, on Android (`bluetooth.rs`).
    pub fn bluetooth_socket(&self) -> PathBuf {
        in_home!(self.home, "bluetooth.sock")
    }
    /// The format marker (`format.rs`).
    pub fn format(&self) -> PathBuf {
        in_home!(self.home, "format")
    }
    /// What a running service holds, on Windows (`lock.rs`).
    pub fn lock(&self) -> PathBuf {
        in_home!(self.home, "lock")
    }
    /// The folder that is read-only while no files are shown in it
    /// (`fs/bare.rs`).
    pub fn closed_folder(&self) -> PathBuf {
        in_home!(self.home, cardinal_update::folder::NOTE)
    }
    /// Contacts' pictures, as files windows can open (`names.rs`).
    pub fn pictures(&self) -> PathBuf {
        in_home!(self.home, "pictures")
    }
}

/// A path with links resolved and nothing redundant in it, as far as it
/// exists: what does not exist yet is kept as named, under the true name
/// of what does.
fn canonical(p: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(p) {
        return plain(c);
    }
    match (p.parent(), p.file_name()) {
        (Some(up), Some(name)) => canonical(up).join(name),
        // ends in `..` or is a root: nothing better to say
        _ => p.to_path_buf(),
    }
}

/// The name other programs understand. On Windows `canonicalize` gives the
/// extended form, `\\?\C:\...`, which many cannot use (a .NET `Uri` among
/// them), and every path the service hands a window starts from this one.
/// Rust adds the extended form itself where a path is too long without it.
fn plain(c: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if let Some(Component::Prefix(p)) = c.components().next() {
            let s = c.to_string_lossy();
            match p.kind() {
                Prefix::VerbatimDisk(_) => return PathBuf::from(&s[4..]),
                Prefix::VerbatimUNC(..) => return PathBuf::from(format!(r"\\{}", &s[8..])),
                _ => {}
            }
        }
    }
    c
}

fn absolute(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|d| d.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

/// `<last path component>-<4 hex digits of a hash of the path>`.
fn socket_name(home: &Path) -> String {
    let base: String = home
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let h = blake3::hash(home.as_os_str().as_encoded_bytes());
    format!("{}-{}", base, hex::encode(&h.as_bytes()[..2]))
}

/// The user's home directory.
pub fn home_dir() -> PathBuf {
    user_home()
}

/// The folder in the home directory where the files are shown unless the
/// person chose another: the line's own, beside 0.1.x's `~/Cardinal`, so
/// that the two can be shown at once and neither takes the other's: `~/Cardinal
/// Dev`, the author's name for it (2026-12-18).
pub const FOLDER: &str = "Cardinal Dev";

/// Where the files are shown by default: [`FOLDER`] in the home directory.
pub fn default_mount() -> PathBuf {
    home_dir().join(FOLDER)
}

/// Writes `bytes` to `path` atomically, with permissions `mode`: once it
/// returns, the file is there, whole, after a power cut too. Where it
/// fails, what was at `path` before still is, and nothing is left beside.
pub fn write_private(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let written = write_beside(&tmp, bytes, mode).and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return written;
    }
    // the name is in the directory, which is written on its own
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn write_beside(tmp: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = options.open(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file that cannot be put in place leaves nothing beside it.
    #[test]
    fn a_failed_write_leaves_nothing_beside() {
        let dir = tempfile::tempdir().unwrap();
        let taken = dir.path().join("state.json");
        std::fs::create_dir(&taken).unwrap();
        assert!(write_private(&taken, b"x", 0o600).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// Nothing in the node makes a path in the data directory but by
    /// [`in_home!`], so that nothing is there that `clear` does not know of.
    #[test]
    fn only_paths_rs_names_what_is_in_the_data_directory() {
        let mut found = Vec::new();
        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let path = e.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                if !name.ends_with(".rs") || name.ends_with("tests.rs") || name == "paths.rs" {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                let text = text.split("\nmod tests {").next().unwrap();
                let text: String = text.split_whitespace().collect();
                if text.contains(".home.join(\"") {
                    found.push(path.display().to_string());
                }
            }
        }
        assert!(found.is_empty(), "{}", found.join("\n"));
        let mut names: Vec<&str> = IN_HOME.iter().map(|(n, _)| *n).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), IN_HOME.len(), "a name is there twice");
        // every secret file `clear` would have to find is on it, and goes
        for f in crate::secrets::SECRET_FILES {
            assert!(IN_HOME.contains(&(f, Clears::File)), "{f}");
        }
    }

    /// The "2" line (Daniel, 2026-12-12) runs beside 0.1.x on one
    /// machine: its install, data and settings directories, control
    /// sockets, service unit, binaries, release source and listening port
    /// are all its own, none 0.1.x's (`cardinal`, `cardinal.service`,
    /// `cardinal.sock`, port 7171), and its updater follows a source and a
    /// key of its own.
    /// The "2" line reads no setting of 0.1.x's: every environment
    /// variable any crate here reads or sets is named `CARDINAL2_*`, so that
    /// a shell that sets one line's does not point the other at it.
    #[test]
    fn the_2_line_reads_no_environment_variable_of_0_1() {
        let old = concat!("\"CARDINAL", "_");
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = Vec::new();
        let mut dirs = vec![crates];
        while let Some(dir) = dirs.pop() {
            for e in std::fs::read_dir(&dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    if text.contains(old) {
                        found.push(path.display().to_string());
                    }
                }
            }
        }
        assert!(found.is_empty(), "0.1.x's names in {found:?}");
    }

    #[test]
    fn the_2_line_stands_apart_from_0_1_in_every_path_and_port() {
        let home = Path::new("/home/ana");
        let (data, config) = (home.join(".local/share"), home.join(".config"));
        let p = cardinal_update::Paths::new(home.join(".local/bin"), &data, &config);
        assert_eq!(p.data_dir, data.join("cardinal2"));
        assert_eq!(p.config_dir, config.join("cardinal2"));
        assert_eq!(p.bin(), home.join(".local/bin/cardinal2"));
        assert_eq!(p.dev_releases, data.join("cardinal2-dev-releases"));
        assert_eq!(cardinal_update::paths::UNIT_NAME, "cardinal2.service");
        // 0.1.x's are none of these
        for (theirs, ours) in [
            (data.join("cardinal"), &p.data_dir),
            (config.join("cardinal"), &p.config_dir),
            (home.join(".local/bin/cardinal"), &p.bin()),
        ] {
            assert_ne!(&theirs, ours);
        }
        assert_ne!(super::FOLDER, "Cardinal", "0.1.x's folder");
        assert_eq!(crate::config::DEFAULT_PORT, 7172);
        assert_ne!(crate::config::DEFAULT_PORT, 7171);
        assert_eq!(cardinal_update::LINE, "cardinal2");
        assert_eq!(cardinal_update::DAEMON_BIN, "cardinald2");
        assert_eq!(
            cardinal_update::VERSION
                .split('.')
                .take(2)
                .collect::<Vec<_>>(),
            ["0", "2"]
        );
        // its sockets
        let at = Paths {
            socket: Path::new("/run/user/1000").join(format!("{LINE}.sock")),
            ..Paths::at(Path::new("/tmp/x"))
        };
        assert_eq!(at.socket, Path::new("/run/user/1000/cardinal2.sock"));
        assert_eq!(
            at.app_socket(),
            Path::new("/run/user/1000/cardinal2-apps.sock")
        );
        // and its updater follows a source and a key of its own: 0.1.x's
        // GitHub source is not it but the author's site (fresh-start
        // 77a8fe1); the line's key is embedded from packaging/ by build.rs,
        // this constant staying the placeholder
        assert!(!cardinal_update::ops::DEFAULT_SOURCE.contains("github.com"));
        assert!(cardinal_update::ops::DEFAULT_SOURCE.contains("/cardinal2/"));
        assert_eq!(
            cardinal_update::build_info::LINE_RELEASE_PUBLIC_KEY,
            [0; 32]
        );
    }

    /// D4. What is derived from the data directory's path, the socket's
    /// name above all, is the same however the directory is named.
    #[test]
    fn a_directory_has_one_name_however_it_is_given() {
        let dir = tempfile::tempdir().unwrap();
        let real = plain(std::fs::canonicalize(dir.path()).unwrap()).join("dev1");
        std::fs::create_dir_all(&real).unwrap();
        let slash = PathBuf::from(format!("{}/", real.display()));
        let dotted = real.parent().unwrap().join("./dev1/.");
        let around = real.join("../dev1");
        for named in [&slash, &dotted, &around] {
            assert_ne!(named.as_os_str(), real.as_os_str());
            assert_eq!(canonical(named), real, "{named:?}");
            assert_eq!(socket_name(&canonical(named)), socket_name(&real));
        }
        #[cfg(unix)]
        {
            let link = real.parent().unwrap().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(canonical(&link), real);
        }
        // What is not there yet keeps its name, under the true name of
        // what is: a service names its socket before it makes the
        // directory, and a command after.
        let new = PathBuf::from(format!("{}/new/", slash.display()));
        assert_eq!(canonical(&new), real.join("new"));
        std::fs::create_dir_all(real.join("new")).unwrap();
        assert_eq!(canonical(&new), real.join("new"));
    }
}
