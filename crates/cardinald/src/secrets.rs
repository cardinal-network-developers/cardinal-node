//! Secrets at rest (`crypto.md#secrets-at-rest`, D147): one random key for
//! the device, kept in the platform's store, and every file that holds a
//! secret encrypted under it (`implementing.md#secrets-under-one-platform-key`).
//!
//! - **The secret files**: `device.key` (the signing seed and the link
//!   key), `recovering.json` (the new recovery words of a recovery under
//!   way), `recovery-words.json` (those words once it finished, until the
//!   person says they wrote them down), and each space's `light.bin` and `initial-state.bin` (a state in
//!   the clear, with the secrets it holds: the discovery and presence
//!   secrets, the keys of blob references). The same names in the stores
//!   of the recovery helper and of guardian personas, which live inside
//!   this one and are kept under the same key. The identity's encryption
//!   key and the epoch keys are never on disk in the clear: they are
//!   opened from wraps in the logs on every start. One list names them
//!   ([`SECRET_FILES`], [`SPACE_FILES`]): what moves them goes by it, and
//!   no other file can be written or read as a secret, so a new one cannot
//!   be left out of a move.
//! - **The key's store**: the Secret Service of the desktop session on
//!   Linux, DPAPI (this user) on Windows, or the app that starts the
//!   service (`CARDINAL2_SECRETS=stdin`: the key comes on standard input,
//!   as 64 hex digits and a newline, as the Android app gives it from the
//!   Android Keystore). The file `secrets` in the data directory says
//!   which, and how to find the key there; it holds no secret.
//! - **A file under the key**: [`MAGIC`], a random 24-byte nonce, and the
//!   XChaCha20-Poly1305 ciphertext of the file's bytes, with [`MAGIC`] and
//!   the file's name as associated data, so that one secret file cannot
//!   stand for another.
//! - **Owner-only files instead**: where the person chose so
//!   (`CARDINAL2_SECRETS=files`, or `secrets = "files"` in `[daemon]`), on
//!   a device set to start before anyone signs in (`starts_at_boot` in
//!   `[daemon]`, which `cardinal2 install` sets for a service it makes start
//!   at boot and the person sets with `cardinal2 starts-at-boot`; D147,
//!   amended again 2026-12-09), or where no store answers: Linux without a
//!   desktop session, as a service started at boot is, or with its keyring
//!   locked. Status says so, and whether the disk the data directory is on
//!   appears to be encrypted. Nothing is ever kept as files without that
//!   being said.
//! - **Moving**: at start, a store whose secrets are files is moved under a
//!   key wherever a store answers, file by file, each written whole before
//!   the next; a store kept under a key goes back to files where the person
//!   chose files. A move cut short is finished at the next start.
//! - **Recovery words a move left behind**: before 2026-12-21 a move left
//!   `recovery-words.json` as it was. One in the clear where secrets are
//!   under a key is put under it at the next start, as a move cut short is.
//!   One under a key this store no longer has is opened with any key of
//!   Cardinal's its store still holds, and otherwise stays as it is: the
//!   store starts all the same, and the person is told the words cannot be
//!   read (`recovering.rs`).
//! - **Strict**: a store kept under a key whose store cannot give it, or
//!   gives one that does not open `device.key`, does not start, and says
//!   why. Only a store that does not answer yet (a keyring not unlocked
//!   yet) is waited for.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use cardinal_crypto::aead::{xchacha20poly1305_decrypt, xchacha20poly1305_encrypt_random};
use cardinal_crypto::{random_bytes, Zeroizing};

use crate::paths::write_private;

/// The start of a file kept under the device's key.
pub const MAGIC: &[u8; 16] = b"cardinal secret\x01";

/// The file that says where the key is.
pub const MARKER: &str = "secrets";

/// Why secrets are kept as files on a device set to start before anyone
/// signs in (D147, amended again 2026-12-09), as status gives it.
pub const STARTS_AT_BOOT_WHY: &str = "starts at boot";

/// The names of the files that hold secrets, in a data directory and in
/// each store inside it.
pub const SECRET_FILES: [&str; 3] = ["device.key", "recovering.json", RECOVERY_WORDS];
/// The same, in each space's directory.
pub const SPACE_FILES: [&str; 2] = ["light.bin", "initial-state.bin"];
/// The new recovery words after a recovery.
pub const RECOVERY_WORDS: &str = "recovery-words.json";

/// The device's key: 32 random bytes.
pub type Key = Zeroizing<[u8; 32]>;

/// A secret file's bytes, wiped when dropped.
pub type Zeroized = Zeroizing<Vec<u8>>;

/// A future a store's answer comes in.
pub type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Unreached>> + Send + 'a>>;

/// A store that does not answer, or not yet: no session bus, no Secret
/// Service, a keyring locked. In words, for the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreached(pub String);

/// Where the platform keeps the device's key.
pub trait Platform: Send + Sync {
    /// Its word in the `secrets` file.
    fn tag(&self) -> &'static str;
    /// What it is called, for the person.
    fn name(&self) -> &'static str;
    /// A new key, kept there, and what to note to find it again. `home` is
    /// the data directory, to name the key where the person can see it.
    fn new_key<'a>(&'a self, home: &'a Path) -> Answer<'a, (Key, String)>;
    /// The key noted as `note`, none if the store answers and does not hold
    /// it.
    fn find<'a>(&'a self, note: &'a str) -> Answer<'a, Option<Key>>;
    /// Every key of Cardinal's it holds, whatever store each was made for,
    /// where it can tell.
    fn every_key(&self) -> Answer<'_, Vec<Key>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// How secrets are to be kept: `CARDINAL2_SECRETS`, else `secrets` in
/// `[daemon]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Under a key the platform keeps, where it can: the default.
    Platform,
    /// As owner-only files, the person's choice.
    Files,
    /// Under a key the app that starts the service gives on standard input.
    Stdin,
    /// As owner-only files, since this device is set to start before
    /// anyone signs in (D147, amended again 2026-12-09): a key in a store a
    /// person must sign in to open would keep it from starting after a
    /// power cut until someone did.
    StartsAtBoot,
}

impl Choice {
    /// From its word.
    pub fn parse(s: &str) -> anyhow::Result<Choice> {
        match s {
            "platform" => Ok(Choice::Platform),
            "files" => Ok(Choice::Files),
            "stdin" => Ok(Choice::Stdin),
            _ => anyhow::bail!(
                "secrets {s:?}: it is \"platform\", \"files\" or \"stdin\" (CARDINAL2_SECRETS, or \
                 `secrets` in [daemon])"
            ),
        }
    }

    /// `CARDINAL2_SECRETS`, else what the settings say.
    pub fn of(setting: &str) -> anyhow::Result<Choice> {
        match std::env::var("CARDINAL2_SECRETS") {
            Ok(v) if !v.is_empty() => Choice::parse(&v),
            _ => Choice::parse(setting),
        }
    }

    /// What is chosen for a device that is or is not set to start before
    /// anyone signs in (`starts_at_boot` in `[daemon]`): the platform's
    /// store gives way to files on one that is. Nothing else decides it,
    /// whether it helps others now least of all: a laptop on its charger
    /// still travels. A key the app gives on standard input needs nobody to
    /// sign in, and files are files.
    pub fn for_device(self, starts_at_boot: bool) -> Choice {
        match self {
            Choice::Platform if starts_at_boot => Choice::StartsAtBoot,
            other => other,
        }
    }

    /// Whether secrets are to be kept as files, and why.
    fn as_files(self) -> Option<&'static str> {
        match self {
            Choice::Files => Some("chosen"),
            Choice::StartsAtBoot => Some(STARTS_AT_BOOT_WHY),
            Choice::Platform | Choice::Stdin => None,
        }
    }
}

/// Whether the disk a directory is on appears to be encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disk {
    Encrypted,
    NotEncrypted,
    Unknown,
}

impl Disk {
    /// Its word in status.
    pub fn word(self) -> &'static str {
        match self {
            Disk::Encrypted => "encrypted",
            Disk::NotEncrypted => "not encrypted",
            Disk::Unknown => "unknown",
        }
    }
}

/// How this device keeps its secrets, as status shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// Under the platform's key: what keeps it. None: as owner-only files.
    pub key_in: Option<String>,
    /// Why as owner-only files, a token: `chosen`, `starts at boot`, or
    /// `missing` (D180).
    pub why: Option<&'static str>,
    /// With `why` `missing`: what was missing, in words.
    pub why_words: Option<String>,
    /// As owner-only files: whether the disk appears to be encrypted.
    pub disk: Option<Disk>,
}

impl Shown {
    /// As status gives it.
    pub fn api(&self) -> crate::api::SecretsShown {
        crate::api::SecretsShown {
            key_in: self.key_in.clone(),
            why: self.why.map(Into::into),
            disk: self.disk.map(|d| d.word().into()),
            why_words: self.why_words.clone(),
        }
    }

    /// The same, by name.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "key_in": self.key_in,
            "why": self.why,
            "why_words": self.why_words,
            "disk": self.disk.map(Disk::word),
        })
    }
}

/// How this device's secrets are kept, once the service has opened them;
/// shared by everything that reads or writes a secret file. Its clones
/// share one state, which a device its person sets to start before anyone
/// signs in changes while it runs ([`Secrets::to_files`]).
#[derive(Clone, Default)]
pub struct Secrets {
    kept: Arc<RwLock<Kept>>,
    /// A stand-in for the platform's store (tests).
    platform: Option<Arc<dyn Platform>>,
}

/// What [`Secrets`] holds.
#[derive(Default)]
struct Kept {
    /// The device's key, where secrets are kept under one.
    key: Option<Arc<Key>>,
    /// The tag of the store that keeps it.
    tag: Option<String>,
    /// Once opened.
    shown: Option<Arc<Shown>>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kept = self.read_kept();
        f.debug_struct("Secrets")
            .field("under_a_key", &kept.key.is_some())
            .field("shown", &kept.shown)
            .finish()
    }
}

/// Why secrets cannot be opened.
#[derive(Debug)]
pub enum Refused {
    /// The store does not answer yet: worth waiting for.
    Waiting(String),
    /// Nothing waiting changes.
    Failed(anyhow::Error),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Waiting(w) => write!(f, "{w}"),
            Refused::Failed(e) => write!(f, "{e:#}"),
        }
    }
}

impl From<anyhow::Error> for Refused {
    fn from(e: anyhow::Error) -> Refused {
        Refused::Failed(e)
    }
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        Refused::Failed(e.into())
    }
}

impl Secrets {
    /// Not opened yet, with a stand-in for the platform's store.
    pub fn with_platform(platform: Arc<dyn Platform>) -> Secrets {
        Secrets {
            platform: Some(platform),
            ..Secrets::default()
        }
    }

    fn read_kept(&self) -> std::sync::RwLockReadGuard<'_, Kept> {
        self.kept.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_kept(&self) -> std::sync::RwLockWriteGuard<'_, Kept> {
        self.kept.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Opened, as `key` and `shown` say.
    fn opened(&self, key: Option<(Key, &str)>, shown: Shown) -> Secrets {
        let (key, tag) = match key {
            Some((k, tag)) => (Some(Arc::new(k)), Some(tag.to_owned())),
            None => (None, None),
        };
        Secrets {
            kept: Arc::new(RwLock::new(Kept {
                key,
                tag,
                shown: Some(Arc::new(shown)),
            })),
            platform: self.platform.clone(),
        }
    }

    /// Whether the service has opened them.
    pub fn is_open(&self) -> bool {
        self.read_kept().shown.is_some()
    }

    /// How they are kept, once opened.
    pub fn shown(&self) -> Option<Shown> {
        self.read_kept().shown.as_deref().cloned()
    }

    /// Whether secrets are kept under a key.
    pub fn under_a_key(&self) -> bool {
        self.read_kept().key.is_some()
    }

    /// Reads a secret file: opened where it is kept under the key. A file
    /// in the clear where secrets are kept under a key, and one under a
    /// key where they are not, are refused.
    pub fn read(&self, path: &Path) -> io::Result<Zeroized> {
        listed(path)?;
        // held while reading, so that no move runs beneath it
        let kept = self.read_kept();
        let bytes = Zeroizing::new(std::fs::read(path)?);
        match (&kept.key, is_wrapped(&bytes)) {
            (Some(k), true) => unwrap(k, path, &bytes),
            (None, false) => Ok(bytes),
            (Some(_), false) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} is in the clear, but this device keeps its secrets under a key",
                    path.display()
                ),
            )),
            (None, true) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} is kept under this device's key, which only the service opens",
                    path.display()
                ),
            )),
        }
    }

    /// Writes a secret file, whole, readable by its owner only: under the
    /// key where secrets are kept under one.
    pub fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        listed(path)?;
        let kept = self.read_kept();
        match &kept.key {
            Some(k) => write_private(path, &wrap(k, path, bytes), 0o600),
            None => write_private(path, bytes, 0o600),
        }
    }

    /// Opens the secrets of the data directory `home` as `choice` says,
    /// moving them under a key or back to files where they are kept
    /// otherwise. Once only: an open one is given back as it is.
    pub async fn open(&self, home: &Path, choice: Choice) -> Result<Secrets, Refused> {
        if self.is_open() {
            return Ok(self.clone());
        }
        let platform: Option<Arc<dyn Platform>> = match choice {
            Choice::Stdin => Some(Arc::new(Supplied(read_stdin_key()?))),
            _ => self.platform.clone().or_else(os_platform),
        };
        let opened = self.open_moving(home, choice, &platform).await?;
        opened.mend_words(home, &platform).await;
        Ok(opened)
    }

    /// Recovery words kept under a key other than this store's, as a move
    /// made before 2026-12-21 left them: kept again as the other secrets
    /// are, where the platform still holds the key that opens them.
    async fn mend_words(&self, home: &Path, platform: &Option<Arc<dyn Platform>>) {
        let lost: Vec<PathBuf> = secret_files(home)
            .into_iter()
            .filter(|f| is_words(f) && f.exists() && self.read(f).is_err())
            .collect();
        if lost.is_empty() {
            return;
        }
        let keys = match platform {
            Some(p) => p.every_key().await.unwrap_or_default(),
            None => Vec::new(),
        };
        for f in lost {
            let words = std::fs::read(&f).ok().filter(|b| is_wrapped(b));
            let words = words.and_then(|b| keys.iter().find_map(|k| unwrap(k, &f, &b).ok()));
            let mended = words.map(|w| self.write(&f, &w));
            match mended {
                Some(Ok(())) => tracing::info!("the new recovery words can be read again"),
                Some(Err(e)) => tracing::warn!("cannot keep the new recovery words: {e}"),
                None => tracing::warn!(
                    "{} cannot be read: the key it was kept under is gone",
                    f.display()
                ),
            }
        }
    }

    async fn open_moving(
        &self,
        home: &Path,
        choice: Choice,
        platform: &Option<Arc<dyn Platform>>,
    ) -> Result<Secrets, Refused> {
        let marker = read_marker(home)?;
        match (choice.as_files(), marker) {
            (Some(why), None) => {
                refuse_wrapped_without_marker(home)?;
                Ok(self.opened(None, files_shown(home, why)))
            }
            (Some(why), Some((tag, note))) => {
                // back to files: the key is needed once more
                let p = platform_for(platform, &tag)?;
                let key = find(&*p, &note).await?;
                check(home, &key)?;
                unwrap_all(home, &key)?;
                tracing::info!("this device's secrets are kept as files again ({why})");
                Ok(self.opened(None, files_shown(home, why)))
            }
            (None, Some((tag, note))) => {
                let p = platform_for(platform, &tag)?;
                let key = find(&*p, &note).await?;
                check(home, &key)?;
                // a move cut short is finished
                move_all(home, Move::Wrap(&key))?;
                let shown = Shown {
                    key_in: Some(p.name().into()),
                    why: None,
                    why_words: None,
                    disk: None,
                };
                Ok(self.opened(Some((key, p.tag())), shown))
            }
            (None, None) => {
                refuse_wrapped_without_marker(home)?;
                let Some(p) = platform else {
                    let why = "no store for a key here";
                    return Ok(self.opened(None, files_shown(home, why)));
                };
                let (key, note) = match p.new_key(home).await {
                    Ok(made) => made,
                    Err(Unreached(why)) => return Ok(self.opened(None, files_shown(home, &why))),
                };
                std::fs::create_dir_all(home)?;
                let line = match note.is_empty() {
                    true => format!("{}\n", p.tag()),
                    false => format!("{} {note}\n", p.tag()),
                };
                write_private(&home.join(MARKER), line.as_bytes(), 0o600)?;
                move_all(home, Move::Wrap(&key))?;
                tracing::info!("this device's secrets are kept under a key in {}", p.name());
                let shown = Shown {
                    key_in: Some(p.name().into()),
                    why: None,
                    why_words: None,
                    disk: None,
                };
                Ok(self.opened(Some((key, p.tag())), shown))
            }
        }
    }

    /// Moves secrets kept under a key back to owner-only files while the
    /// service runs, with the key it holds, for `why`: a device its person
    /// has just set to start before anyone signs in would otherwise not
    /// start after a power cut until someone signed in to open the store
    /// (D147, amended again 2026-12-09). Nothing reads or writes a secret
    /// file meanwhile. A key
    /// the app gives on standard input stays: the app gives it with nobody
    /// signed in. Returns whether anything moved. The key itself stays
    /// where the platform keeps it, as `cardinal2 clear` leaves it.
    pub fn to_files(&self, home: &Path, why: &str) -> io::Result<bool> {
        let mut kept = self.write_kept();
        let Some(key) = kept.key.clone() else {
            return Ok(false);
        };
        if kept.tag.as_deref() == Some("stdin") {
            return Ok(false);
        }
        unwrap_all(home, &key)?;
        kept.key = None;
        kept.tag = None;
        kept.shown = Some(Arc::new(files_shown(home, why)));
        tracing::info!("this device's secrets are kept as files again ({why})");
        Ok(true)
    }

    /// Moves secrets kept as owner-only files under a key while the
    /// service runs, as a start does where a store answers: for a device
    /// its person has just said no longer starts before anyone signs in
    /// (`crypto.md#secrets-at-rest`, D147), where `choice` is the
    /// platform's store. A new key is made there, the `secrets` file
    /// written, and each secret file moved under the key, whole before the
    /// next, while nothing reads or writes one. A store that does not
    /// answer leaves them files, for the next start to move. Returns
    /// whether anything moved; a move that fails is undone, and one cut
    /// short is finished by the next start.
    pub async fn to_key(&self, home: &Path, choice: Choice) -> io::Result<bool> {
        if choice != Choice::Platform || self.under_a_key() {
            return Ok(false);
        }
        let Some(p) = self.platform.clone().or_else(os_platform) else {
            return Ok(false);
        };
        // asked before the lock is taken: a store's answer may take a while
        let (key, note) = match p.new_key(home).await {
            Ok(made) => made,
            Err(Unreached(why)) => {
                tracing::info!("this device's secrets stay files for now: {why}");
                return Ok(false);
            }
        };
        let mut kept = self.write_kept();
        if kept.key.is_some() {
            return Ok(false);
        }
        let line = match note.is_empty() {
            true => format!("{}\n", p.tag()),
            false => format!("{} {note}\n", p.tag()),
        };
        let moved = write_private(&home.join(MARKER), line.as_bytes(), 0o600)
            .and_then(|()| move_all(home, Move::Wrap(&key)));
        if let Err(e) = moved {
            if let Err(back) = unwrap_all(home, &key) {
                tracing::warn!(
                    "this device's secrets are kept half under a key until the next start: {back}"
                );
            }
            return Err(e);
        }
        kept.key = Some(Arc::new(key));
        kept.tag = Some(p.tag().to_owned());
        kept.shown = Some(Arc::new(Shown {
            key_in: Some(p.name().into()),
            why: None,
            why_words: None,
            disk: None,
        }));
        tracing::info!("this device's secrets are kept under a key in {}", p.name());
        Ok(true)
    }

    /// For a program beside the service, as the command line setting up a
    /// device while the service runs: the key where the secrets are kept
    /// under one, found in its store, with nothing moved and nothing made.
    /// Where they are not, they stay read and written as files, and the
    /// service moves them at its next start.
    pub async fn open_existing(&self, home: &Path) -> anyhow::Result<Secrets> {
        if self.is_open() {
            return Ok(self.clone());
        }
        let Some((tag, note)) = read_marker(home)? else {
            return Ok(self.clone());
        };
        let platform = self.platform.clone().or_else(os_platform);
        let refused = |r: Refused| anyhow::anyhow!("{r}");
        let p = platform_for(&platform, &tag).map_err(refused)?;
        let key = find(&*p, &note).await.map_err(refused)?;
        check(home, &key).map_err(refused)?;
        let shown = Shown {
            key_in: Some(p.name().into()),
            why: None,
            why_words: None,
            disk: None,
        };
        Ok(self.opened(Some((key, p.tag())), shown))
    }

    /// [`open`](Self::open), waiting for a store that does not answer yet,
    /// as a keyring until its person signs in.
    pub async fn open_waiting(&self, home: &Path, choice: Choice) -> anyhow::Result<Secrets> {
        let mut said = None;
        loop {
            match self.open(home, choice).await {
                Ok(s) => return Ok(s),
                Err(Refused::Failed(e)) => return Err(e),
                Err(Refused::Waiting(why)) => {
                    if said.as_ref() != Some(&why) {
                        tracing::warn!("waiting: {why}");
                        said = Some(why);
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }
}

/// Whether a file is on the list of those that hold secrets, by its name
/// and whether it is in a space's directory: one that is not is refused,
/// since a move would leave it behind.
fn listed(path: &Path) -> io::Result<()> {
    let up = |n: usize| path.ancestors().nth(n).and_then(Path::file_name);
    let names: &[&str] = match up(2) {
        Some(d) if d == "spaces" => &SPACE_FILES,
        _ => &SECRET_FILES,
    };
    if names.iter().any(|n| up(0).is_some_and(|f| f == *n)) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} is not a file that holds secrets", path.display()),
    ))
}

/// Whether a file is that of the new recovery words.
fn is_words(path: &Path) -> bool {
    path.file_name().is_some_and(|f| f == RECOVERY_WORDS)
}

/// Whether bytes are a file kept under a key.
pub fn is_wrapped(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The associated data of a file: the magic and its name.
fn aad(path: &Path) -> Vec<u8> {
    let name = path
        .file_name()
        .map(|n| n.as_encoded_bytes())
        .unwrap_or_default();
    [&MAGIC[..], name].concat()
}

fn wrap(key: &Key, path: &Path, bytes: &[u8]) -> Vec<u8> {
    let (nonce, ct) = xchacha20poly1305_encrypt_random(key, &aad(path), bytes);
    [&MAGIC[..], &nonce[..], &ct[..]].concat()
}

fn unwrap(key: &Key, path: &Path, bytes: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let damaged = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} does not open under this device's key: the key is not the one it was kept \
                 under, or the file is damaged",
                path.display()
            ),
        )
    };
    let rest = &bytes[MAGIC.len()..];
    if rest.len() < 24 {
        return Err(damaged());
    }
    let nonce: [u8; 24] = rest[..24].try_into().expect("24 bytes");
    xchacha20poly1305_decrypt(key, &nonce, &aad(path), &rest[24..])
        .map(Zeroizing::new)
        .map_err(|_| damaged())
}

/// The `secrets` file: which store, and what finds the key there.
fn read_marker(home: &Path) -> anyhow::Result<Option<(String, String)>> {
    let path = home.join(MARKER);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => anyhow::bail!("{}: {e}", path.display()),
    };
    let line = text
        .strip_suffix('\n')
        .filter(|l| !l.contains('\n'))
        .ok_or_else(|| anyhow::anyhow!("{} is damaged: it is one line", path.display()))?;
    let (tag, note) = line.split_once(' ').unwrap_or((line, ""));
    if tag.is_empty() || !note.bytes().all(|b| b.is_ascii_alphanumeric()) {
        anyhow::bail!("{} is damaged: {line:?}", path.display());
    }
    Ok(Some((tag.to_owned(), note.to_owned())))
}

/// The store a `secrets` file names, if this device can ask it.
fn platform_for(
    platform: &Option<Arc<dyn Platform>>,
    tag: &str,
) -> Result<Arc<dyn Platform>, Refused> {
    match platform {
        Some(p) if p.tag() == tag => Ok(p.clone()),
        _ => Err(Refused::Failed(anyhow::anyhow!(
            "this device's secrets are kept under a key in {}, which this service cannot ask{}",
            called(tag),
            match tag {
                "stdin" => ": the app that starts it gives the key (CARDINAL2_SECRETS=stdin)",
                _ => "",
            }
        ))),
    }
}

/// What a store's tag names, for the person.
fn called(tag: &str) -> String {
    match tag {
        "secret-service" => "the Secret Service (the desktop keyring)".into(),
        "dpapi" => "Windows (DPAPI)".into(),
        "stdin" => "the app".into(),
        other => format!("{other:?}"),
    }
}

/// The key noted, from its store: a store that does not answer is waited
/// for; one that answers without it refuses.
async fn find(p: &dyn Platform, note: &str) -> Result<Key, Refused> {
    match p.find(note).await {
        Ok(Some(k)) => Ok(k),
        Ok(None) => Err(Refused::Failed(anyhow::anyhow!(
            "this device's secrets are kept under a key in {}, and it does not hold that key: \
             open the keyring that holds it, or put back the data directory it was made with",
            p.name()
        ))),
        Err(Unreached(why)) => Err(Refused::Waiting(format!(
            "this device's secrets are kept under a key in {}: {why}",
            p.name()
        ))),
    }
}

/// That the key opens `device.key`, where there is one.
fn check(home: &Path, key: &Key) -> Result<(), Refused> {
    let path = home.join("device.key");
    match std::fs::read(&path) {
        Ok(b) if is_wrapped(&b) => match unwrap(key, &path, &b) {
            Ok(_) => Ok(()),
            Err(e) => Err(Refused::Failed(e.into())),
        },
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// A file kept under a key with no `secrets` file to say where the key is.
/// Not the recovery words, which a move left so before 2026-12-21: nothing
/// else needs them, and the person is told.
fn refuse_wrapped_without_marker(home: &Path) -> Result<(), Refused> {
    for f in secret_files(home).into_iter().filter(|f| !is_words(f)) {
        if std::fs::read(&f).is_ok_and(|b| is_wrapped(&b)) {
            return Err(Refused::Failed(anyhow::anyhow!(
                "{} is kept under a key, and {} that would say where it is is missing",
                f.display(),
                home.join(MARKER).display()
            )));
        }
    }
    Ok(())
}

enum Move<'a> {
    Wrap(&'a Key),
    Unwrap(&'a Key),
}

/// Every secret file back out of the key, and the `secrets` file gone.
fn unwrap_all(home: &Path, key: &Key) -> io::Result<()> {
    move_all(home, Move::Unwrap(key))?;
    std::fs::remove_file(home.join(MARKER))?;
    crate::paths::flush_dir(home)
}

/// What status shows of secrets kept as owner-only files for `why`, with
/// whether the disk appears to be encrypted; and said in the log.
fn files_shown(home: &Path, why: &str) -> Shown {
    let disk = disk_of(home);
    if disk != Disk::Encrypted {
        tracing::warn!(
            "this device's secrets are kept as owner-only files ({why}), and its disk is {}: \
             encrypting the disk protects them",
            disk.word()
        );
    } else {
        tracing::info!("this device's secrets are kept as owner-only files ({why})");
    }
    // a token, and what was missing in words (D180)
    let (token, words) = match why {
        "chosen" => ("chosen", None),
        STARTS_AT_BOOT_WHY => (STARTS_AT_BOOT_WHY, None),
        missing => ("missing", Some(missing.to_owned())),
    };
    Shown {
        key_in: None,
        why: Some(token),
        why_words: words,
        disk: Some(disk),
    }
}

/// Moves every secret file under the key, or back out of it: each written
/// whole before the next, so a move cut short goes on at the next start.
/// What an interrupted write left beside a secret file is removed.
fn move_all(home: &Path, how: Move) -> io::Result<()> {
    for f in secret_files(home) {
        let _ = std::fs::remove_file(f.with_extension("tmp"));
        let bytes = match std::fs::read(&f) {
            Ok(b) => Zeroizing::new(b),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        match (&how, is_wrapped(&bytes)) {
            (Move::Wrap(k), false) => write_private(&f, &wrap(k, &f, &bytes), 0o600)?,
            (Move::Unwrap(k), true) => match unwrap(k, &f, &bytes) {
                Ok(plain) => write_private(&f, &plain, 0o600)?,
                // under a key from before this one (`mend_words`): the
                // other secrets are not held up for it
                Err(e) if is_words(&f) => tracing::warn!("{e}"),
                Err(e) => return Err(e),
            },
            _ => {}
        }
    }
    Ok(())
}

/// Every file that holds a secret in a data directory, in the stores
/// inside it too.
pub fn secret_files(home: &Path) -> Vec<PathBuf> {
    let mut all = Vec::new();
    add_secret_files(home, &mut all);
    all
}

fn add_secret_files(home: &Path, all: &mut Vec<PathBuf>) {
    all.extend(SECRET_FILES.iter().map(|f| home.join(f)));
    for space in subdirs(&home.join("spaces")) {
        all.extend(SPACE_FILES.iter().map(|f| space.join(f)));
    }
    let helper = home.join("recovery-helper");
    if helper.is_dir() {
        add_secret_files(&helper, all);
    }
    for persona in subdirs(&home.join("personas")) {
        add_secret_files(&persona, all);
    }
}

fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

/// The key the app gives: one line of 64 hex digits on standard input,
/// within 30 seconds.
fn read_stdin_key() -> anyhow::Result<Key> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = Zeroizing::new(String::new());
        let read = io::stdin().read_line(&mut line).map(|_| line);
        let _ = tx.send(read);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(30))
        .map_err(|_| anyhow::anyhow!("CARDINAL2_SECRETS=stdin: no key came on standard input"))??;
    let hex = line.strip_suffix('\n').unwrap_or(&line);
    let mut key = Zeroizing::new([0u8; 32]);
    match hex::decode_to_slice(hex, &mut key[..]) {
        Ok(()) => Ok(key),
        Err(_) => anyhow::bail!(
            "CARDINAL2_SECRETS=stdin: the key on standard input is not 64 hex digits and a newline"
        ),
    }
}

/// A key the app that starts the service gives (`CARDINAL2_SECRETS=stdin`).
struct Supplied(Key);

impl Platform for Supplied {
    fn tag(&self) -> &'static str {
        "stdin"
    }
    fn name(&self) -> &'static str {
        "the app"
    }
    fn new_key<'a>(&'a self, _home: &'a Path) -> Answer<'a, (Key, String)> {
        Box::pin(async move { Ok((self.0.clone(), String::new())) })
    }
    fn find<'a>(&'a self, _note: &'a str) -> Answer<'a, Option<Key>> {
        Box::pin(async move { Ok(Some(self.0.clone())) })
    }
}

/// This system's store: the Secret Service on Linux, DPAPI on Windows.
/// Never the real one in this crate's tests.
fn os_platform() -> Option<Arc<dyn Platform>> {
    if cfg!(test) {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        Some(Arc::new(crate::secret_service::SecretService::session()))
    }
    #[cfg(windows)]
    {
        Some(Arc::new(dpapi::Dpapi))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

/// A new random key.
pub fn new_key() -> Key {
    Zeroizing::new(random_bytes::<32>())
}

/// Whether the disk `dir` is on appears to be encrypted.
pub fn disk_of(dir: &Path) -> Disk {
    #[cfg(target_os = "linux")]
    {
        disk::of(dir, Path::new("/proc/self/mountinfo"), Path::new("/sys"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        Disk::Unknown
    }
}

/// Telling whether a directory is on an encrypted disk, on Linux: the
/// mount it is in (`/proc/self/mountinfo`), that mount's block device, and
/// down through the devices it is made of (`/sys/dev/block/*/slaves`) to
/// one dm-crypt made (LUKS and plain dm-crypt both name it `CRYPT-`). An
/// eCryptfs mount is encrypted too. What is not on a block device (tmpfs,
/// ZFS, a network file system) is unknown, as is fscrypt.
#[cfg(target_os = "linux")]
pub(crate) mod disk {
    use std::path::{Path, PathBuf};

    use super::Disk;

    /// One line of mountinfo: where, the device number, the type, and the
    /// source.
    struct Mount {
        at: PathBuf,
        dev: (u32, u32),
        fstype: String,
        source: String,
    }

    /// `\040` and the like, as mountinfo writes spaces in names.
    fn unescape(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 4], 8) {
                    out.push(v);
                    i += 4;
                    continue;
                }
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn parse(line: &str) -> Option<Mount> {
        let (before, after) = line.split_once(" - ")?;
        let f: Vec<&str> = before.split(' ').collect();
        let (maj, min) = f.get(2)?.split_once(':')?;
        let mut a = after.split(' ');
        Some(Mount {
            at: PathBuf::from(unescape(f.get(4)?)),
            dev: (maj.parse().ok()?, min.parse().ok()?),
            fstype: a.next()?.to_owned(),
            source: unescape(a.next()?),
        })
    }

    /// The device numbers of a block device file.
    fn rdev(path: &Path) -> Option<(u32, u32)> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = std::fs::metadata(path).ok()?;
        if !m.file_type().is_block_device() {
            return None;
        }
        let r = m.rdev();
        Some((libc::major(r), libc::minor(r)))
    }

    /// Whether a block device in `sys` (a `/sys/dev/block/M:m` directory,
    /// resolved) is dm-crypt, or made of one.
    fn crypt(dev: &Path, depth: u32) -> bool {
        if depth > 8 {
            return false;
        }
        let uuid = std::fs::read_to_string(dev.join("dm/uuid")).unwrap_or_default();
        if uuid.starts_with("CRYPT-") {
            return true;
        }
        let Ok(rd) = std::fs::read_dir(dev.join("slaves")) else {
            return false;
        };
        rd.flatten()
            .any(|e| std::fs::canonicalize(e.path()).is_ok_and(|p| crypt(&p, depth + 1)))
    }

    /// Whether `dir` is on an encrypted disk, from `mountinfo` and `sys`.
    pub fn of(dir: &Path, mountinfo: &Path, sys: &Path) -> Disk {
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let Ok(text) = std::fs::read_to_string(mountinfo) else {
            return Disk::Unknown;
        };
        // the last mount over the deepest place that holds the directory
        let mut best: Option<Mount> = None;
        for m in text.lines().filter_map(parse) {
            if dir.starts_with(&m.at)
                && best
                    .as_ref()
                    .is_none_or(|b| m.at.as_os_str().len() >= b.at.as_os_str().len())
            {
                best = Some(m);
            }
        }
        let Some(m) = best else {
            return Disk::Unknown;
        };
        if m.fstype == "ecryptfs" {
            return Disk::Encrypted;
        }
        // a file system on a block device names it; btrfs's own device
        // numbers are not one
        let dev = if m.source.starts_with("/dev/") {
            rdev(Path::new(&m.source))
        } else {
            None
        };
        let dev = match dev {
            Some(d) => d,
            None if m.dev.0 != 0 && m.source.starts_with("/dev/") => m.dev,
            None => return Disk::Unknown,
        };
        let at = sys.join(format!("dev/block/{}:{}", dev.0, dev.1));
        let Ok(at) = std::fs::canonicalize(at) else {
            return Disk::Unknown;
        };
        if crypt(&at, 0) {
            Disk::Encrypted
        } else {
            Disk::NotEncrypted
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A made-up `/sys`: `dev/block/M:m` links to devices, each with a
        /// `dm/uuid` and `slaves`.
        fn sys_with(dir: &Path, devs: &[(&str, &str, Option<&str>, &[&str])]) -> PathBuf {
            let sys = dir.join("sys");
            std::fs::create_dir_all(sys.join("dev/block")).unwrap();
            for (name, num, uuid, slaves) in devs {
                let d = sys.join("devices").join(name);
                std::fs::create_dir_all(d.join("slaves")).unwrap();
                if let Some(u) = uuid {
                    std::fs::create_dir_all(d.join("dm")).unwrap();
                    std::fs::write(d.join("dm/uuid"), format!("{u}\n")).unwrap();
                }
                for s in *slaves {
                    std::os::unix::fs::symlink(
                        sys.join("devices").join(s),
                        d.join("slaves").join(s),
                    )
                    .unwrap();
                }
                std::os::unix::fs::symlink(&d, sys.join("dev/block").join(num)).unwrap();
            }
            sys
        }

        fn mountinfo(dir: &Path, lines: &[String]) -> PathBuf {
            let p = dir.join("mountinfo");
            std::fs::write(&p, lines.join("\n")).unwrap();
            p
        }

        /// D147: a data directory on LVM on LUKS is on an encrypted disk;
        /// one on a plain partition is not; one on tmpfs or a network file
        /// system is not known.
        #[test]
        fn the_disk_is_told_through_the_devices_it_is_made_of() {
            let t = tempfile::tempdir().unwrap();
            let sys = sys_with(
                t.path(),
                &[
                    ("nvme0n1p3", "259:3", None, &[]),
                    (
                        "dm-0",
                        "252:0",
                        Some("CRYPT-LUKS2-abc-luks"),
                        &["nvme0n1p3"],
                    ),
                    ("dm-1", "252:1", Some("LVM-xyz"), &["dm-0"]),
                    ("sda1", "8:1", None, &[]),
                ],
            );
            let data = t.path().join("data");
            let home = data.join("home dir");
            std::fs::create_dir_all(&home).unwrap();
            let at = |p: &Path| p.display().to_string().replace(' ', "\\040");
            let info = mountinfo(
                t.path(),
                &[
                    "1 0 8:1 / / rw - ext4 /dev/nope rw".into(),
                    format!("2 1 252:1 / {} rw - ext4 /dev/nope rw", at(&data)),
                ],
            );
            // the source is not a device here: its numbers are used
            assert_eq!(of(&home, &info, &sys), Disk::Encrypted);
            let info = mountinfo(
                t.path(),
                &[format!("2 1 8:1 / {} rw - xfs /dev/nope rw", at(&data))],
            );
            assert_eq!(of(&home, &info, &sys), Disk::NotEncrypted);
            for (num, fs, source) in [("0:40", "tmpfs", "tmpfs"), ("0:50", "nfs4", "srv:/x")] {
                let info = mountinfo(
                    t.path(),
                    &[format!("2 1 {num} / {} rw - {fs} {source} rw", at(&data))],
                );
                assert_eq!(of(&home, &info, &sys), Disk::Unknown, "{fs}");
            }
            let info = mountinfo(
                t.path(),
                &[format!("2 1 0:60 / {} rw - ecryptfs /x rw", at(&data))],
            );
            assert_eq!(of(&home, &info, &sys), Disk::Encrypted);
        }
    }
}

/// DPAPI, this user's: the key wrapped by Windows, the wrap noted in the
/// `secrets` file.
#[cfg(windows)]
mod dpapi {
    use std::path::Path;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    use super::{Answer, Key, Platform, Unreached};

    /// Mixed into each wrap, so that only a program that knows it opens
    /// one: not a secret, a name.
    const ENTROPY: &[u8] = b"cardinal secrets";

    pub struct Dpapi;

    fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: b.len() as u32,
            pbData: b.as_ptr() as *mut u8,
        }
    }

    /// Takes what Windows gave, and frees it.
    unsafe fn taken(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        v
    }

    fn protect(key: &[u8; 32]) -> std::io::Result<Vec<u8>> {
        let (input, entropy) = (blob(key), blob(ENTROPY));
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: the blobs point at live buffers for the call; what
        // Windows allocates is freed in `taken`.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: on success `out` is Windows' allocation.
        Ok(unsafe { taken(out) })
    }

    fn unprotect(wrapped: &[u8]) -> std::io::Result<Key> {
        let (input, entropy) = (blob(wrapped), blob(ENTROPY));
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: as in `protect`.
        let plain = zeroize::Zeroizing::new(unsafe { taken(out) });
        let key: [u8; 32] = plain[..]
            .try_into()
            .map_err(|_| std::io::Error::other("not a key"))?;
        Ok(zeroize::Zeroizing::new(key))
    }

    impl Platform for Dpapi {
        fn tag(&self) -> &'static str {
            "dpapi"
        }
        fn name(&self) -> &'static str {
            "Windows (DPAPI)"
        }
        fn new_key<'a>(&'a self, _home: &'a Path) -> Answer<'a, (Key, String)> {
            Box::pin(async move {
                let key = super::new_key();
                let wrapped = protect(&key).map_err(|e| Unreached(format!("DPAPI: {e}")))?;
                Ok((key, hex::encode(wrapped)))
            })
        }
        fn find<'a>(&'a self, note: &'a str) -> Answer<'a, Option<Key>> {
            Box::pin(async move {
                let Ok(wrapped) = hex::decode(note) else {
                    return Ok(None);
                };
                // a wrap this user cannot open is a key Windows does not
                // hold for them
                Ok(unprotect(&wrapped).ok())
            })
        }
    }
}

/// A store in memory, for tests.
#[cfg(test)]
pub(crate) mod fake {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use super::{Answer, Key, Platform, Unreached};

    #[derive(Default)]
    pub struct Fake {
        pub keys: Mutex<HashMap<String, Key>>,
        pub unreachable: AtomicBool,
    }

    impl Fake {
        pub fn reachable(&self, yes: bool) {
            self.unreachable.store(!yes, Ordering::SeqCst);
        }
    }

    impl Platform for Fake {
        fn tag(&self) -> &'static str {
            "test"
        }
        fn name(&self) -> &'static str {
            "a test store"
        }
        fn new_key<'a>(&'a self, _home: &'a Path) -> Answer<'a, (Key, String)> {
            Box::pin(async move {
                if self.unreachable.load(Ordering::SeqCst) {
                    return Err(Unreached("the test store is away".into()));
                }
                let key = super::new_key();
                let note = hex::encode(cardinal_crypto::random_bytes::<8>());
                self.keys.lock().unwrap().insert(note.clone(), key.clone());
                Ok((key, note))
            })
        }
        fn find<'a>(&'a self, note: &'a str) -> Answer<'a, Option<Key>> {
            Box::pin(async move {
                if self.unreachable.load(Ordering::SeqCst) {
                    return Err(Unreached("the test store is away".into()));
                }
                Ok(self.keys.lock().unwrap().get(note).cloned())
            })
        }
        fn every_key(&self) -> Answer<'_, Vec<Key>> {
            Box::pin(async { Ok(self.keys.lock().unwrap().values().cloned().collect()) })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::fake::Fake;
    use super::*;

    /// Every file beneath `dir`, with its bytes.
    fn every_file(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut all = Vec::new();
        let mut todo = vec![dir.to_path_buf()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                if e.file_type().unwrap().is_dir() {
                    todo.push(e.path());
                } else {
                    all.push((e.path(), std::fs::read(e.path()).unwrap()));
                }
            }
        }
        all
    }

    /// The files beneath `dir` that hold `needle`, as it is or in hex.
    fn holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
        let hex = hex::encode(needle);
        every_file(dir)
            .into_iter()
            .filter(|(_, b)| {
                b.windows(needle.len()).any(|w| w == needle)
                    || b.windows(hex.len()).any(|w| w == hex.as_bytes())
            })
            .map(|(p, _)| p)
            .collect()
    }

    /// A store as one that kept its secrets as files leaves it: the
    /// device's keys, a recovery under way, a light holder's state and a
    /// successor's initial state, and a guardian persona's keys, each
    /// holding its own known secret.
    fn plain_store(home: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let files = [
            "device.key",
            "recovering.json",
            "recovery-words.json",
            "spaces/0a0b/light.bin",
            "spaces/0a0b/initial-state.bin",
            "spaces/0c0d/light.bin",
            "personas/77/device.key",
            "personas/77/spaces/0e/light.bin",
            "recovery-helper/device.key",
        ];
        let mut written = Vec::new();
        for f in files {
            let p = home.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let secret = random_bytes::<32>().to_vec();
            std::fs::write(&p, &secret).unwrap();
            written.push((p, secret));
        }
        // and what is no secret stays as it is
        std::fs::write(home.join("peers.json"), b"[]").unwrap();
        written
    }

    /// Why secrets are files, in words where something was missing, or
    /// the token; and the disk.
    fn files_of(s: &Secrets) -> (Option<String>, Option<Disk>) {
        let shown = s.shown().unwrap();
        assert_eq!(shown.key_in, None);
        let why = shown.why_words.clone().or(shown.why.map(str::to_owned));
        (why, shown.disk)
    }

    /// D147: with a store for the key, every secret file of a store kept
    /// as files is moved under it, nothing is lost, and no file holds a
    /// secret's bytes any longer; opened again, the same key opens them.
    #[tokio::test]
    async fn plain_secrets_are_moved_under_the_key_and_open_again() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let written = plain_store(home);
        let fake = Arc::new(Fake::default());
        let s = Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        assert!(s.under_a_key());
        assert_eq!(s.shown().unwrap().key_in.as_deref(), Some("a test store"));
        let marker = std::fs::read_to_string(home.join(MARKER)).unwrap();
        assert!(marker.starts_with("test "), "{marker}");
        for (p, secret) in &written {
            assert!(
                holding(home, secret).is_empty(),
                "{} in the clear",
                p.display()
            );
            assert!(is_wrapped(&std::fs::read(p).unwrap()), "{}", p.display());
            assert_eq!(&s.read(p).unwrap()[..], &secret[..], "{}", p.display());
        }
        assert_eq!(std::fs::read(home.join("peers.json")).unwrap(), b"[]");
        // a file written now is under the key too
        let more = home.join("spaces/0a0b/light.bin");
        s.write(&more, b"the state now").unwrap();
        assert!(holding(home, b"the state now").is_empty());
        assert_eq!(&s.read(&more).unwrap()[..], b"the state now");
        // the next start opens what this one kept
        let again = Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        assert_eq!(&again.read(&more).unwrap()[..], b"the state now");
        // one file cannot stand for another
        std::fs::copy(&more, home.join("device.key")).unwrap();
        let e = again.read(&home.join("device.key")).unwrap_err();
        assert!(e.to_string().contains("does not open"), "{e}");
    }

    /// The new recovery words move with the other secrets, both ways, while
    /// the service runs and at a start; and only a file on the list can be
    /// written or read as a secret, so that no other is left behind.
    #[tokio::test]
    async fn recovery_words_move_with_the_other_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        plain_store(home);
        let words = home.join(RECOVERY_WORDS);
        let said = b"twenty four words";
        let fake = Arc::new(Fake::default());
        fake.reachable(false);
        let fresh = || Secrets::with_platform(fake.clone());
        let s = fresh().open(home, Choice::Platform).await.unwrap();
        s.write(&words, said).unwrap();
        fake.reachable(true);
        let s = fresh().open(home, Choice::Platform).await.unwrap();
        assert!(holding(home, said).is_empty(), "left in the clear");
        assert_eq!(&s.read(&words).unwrap()[..], said);
        s.to_files(home, STARTS_AT_BOOT_WHY).unwrap();
        assert_eq!(&s.read(&words).unwrap()[..], said);
        s.to_key(home, Choice::Platform).await.unwrap();
        assert!(holding(home, said).is_empty(), "left in the clear");
        assert_eq!(&s.read(&words).unwrap()[..], said);
        let s = fresh().open(home, Choice::StartsAtBoot).await.unwrap();
        assert_eq!(&s.read(&words).unwrap()[..], said);

        for other in ["new-secret.json", "spaces/0a0b/device.key", "light.bin"] {
            let other = home.join(other);
            assert!(s.write(&other, b"x").is_err(), "{}", other.display());
            assert!(s.read(&other).is_err(), "{}", other.display());
        }
    }

    /// What a move before 2026-12-21 left: words in the clear beside secrets
    /// under a key, and words under a key whose `secrets` file is gone. The
    /// first go under the key at a start. The second are read with the key
    /// the store still holds; without it the device starts all the same,
    /// and the words are said to be unreadable, not absent.
    #[tokio::test]
    async fn recovery_words_left_behind_are_mended() {
        let said = b"twenty four words";
        for gone in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            plain_store(home);
            let words = home.join(RECOVERY_WORDS);
            let fake = Arc::new(Fake::default());
            let fresh = || Secrets::with_platform(fake.clone());
            fresh().open(home, Choice::Platform).await.unwrap();
            std::fs::write(&words, said).unwrap();
            let s = fresh().open(home, Choice::Platform).await.unwrap();
            assert!(holding(home, said).is_empty(), "left in the clear");
            assert_eq!(&s.read(&words).unwrap()[..], said);

            let wrapped = std::fs::read(&words).unwrap();
            s.to_files(home, STARTS_AT_BOOT_WHY).unwrap();
            std::fs::write(&words, &wrapped).unwrap();
            if gone {
                fake.keys.lock().unwrap().clear();
            }
            let s = fresh().open(home, Choice::StartsAtBoot).await.unwrap();
            if gone {
                let e = s.read(&words).unwrap_err();
                assert_ne!(e.kind(), io::ErrorKind::NotFound);
                assert_eq!(std::fs::read(&words).unwrap(), wrapped, "kept as it is");
                // nor do they hold up a later move, either way
                let s = fresh().open(home, Choice::Platform).await.unwrap();
                s.to_files(home, STARTS_AT_BOOT_WHY).unwrap();
                assert_eq!(std::fs::read(&words).unwrap(), wrapped, "kept as it is");
            } else {
                assert_eq!(&s.read(&words).unwrap()[..], said);
            }
        }
    }

    /// D147: a move cut short, some files under the key and some not, is
    /// finished at the next start; what an interrupted write left beside a
    /// secret file goes.
    #[tokio::test]
    async fn a_move_cut_short_is_finished() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let written = plain_store(home);
        let fake = Arc::new(Fake::default());
        Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        // as if the move had stopped after the first file
        let (first, secret) = &written[1];
        std::fs::write(first, secret).unwrap();
        std::fs::write(home.join("device.tmp"), b"half a device.key").unwrap();
        let s = Secrets::with_platform(fake)
            .open(home, Choice::Platform)
            .await
            .unwrap();
        assert!(holding(home, secret).is_empty());
        assert_eq!(&s.read(first).unwrap()[..], &secret[..]);
        assert!(!home.join("device.tmp").exists());
    }

    /// D147: where no store answers, secrets stay owner-only files, and it
    /// is said why and whether the disk is encrypted; where the person
    /// chose files, that is said too. Nothing is written.
    #[tokio::test]
    async fn without_a_store_secrets_stay_files_and_it_is_said() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let written = plain_store(home);
        let fake = Arc::new(Fake::default());
        fake.reachable(false);
        let s = Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        assert!(!s.under_a_key());
        let (why, disk) = files_of(&s);
        assert_eq!(why.as_deref(), Some("the test store is away"));
        assert!(disk.is_some());
        assert!(!home.join(MARKER).exists());
        for (p, secret) in &written {
            assert_eq!(std::fs::read(p).unwrap(), *secret);
        }
        // and none at all on this system
        let s = Secrets::default().open(home, Choice::Platform).await;
        let s = s.unwrap();
        assert_eq!(files_of(&s).0.as_deref(), Some("no store for a key here"));
        // D180: `why` is a token, and what was missing is in words beside it
        let shown = s.shown().unwrap();
        assert_eq!(shown.why, Some("missing"));
        let api = shown.api();
        assert_eq!(api.why.as_deref(), Some("missing"));
        assert_eq!(api.why_words.as_deref(), Some("no store for a key here"));
        fake.reachable(true);
        let s = Secrets::with_platform(fake)
            .open(home, Choice::Files)
            .await
            .unwrap();
        assert_eq!(files_of(&s).0.as_deref(), Some("chosen"));
        assert!(!home.join(MARKER).exists());
        assert_eq!(std::fs::read(&written[0].0).unwrap(), written[0].1);
    }

    /// D147: the person's choice of files moves a store kept under a key
    /// back, once its key is found.
    #[tokio::test]
    async fn files_chosen_move_secrets_back_out_of_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let written = plain_store(home);
        let fake = Arc::new(Fake::default());
        Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        let s = Secrets::with_platform(fake)
            .open(home, Choice::Files)
            .await
            .unwrap();
        assert!(!s.under_a_key());
        assert!(!home.join(MARKER).exists());
        for (p, secret) in &written {
            assert_eq!(std::fs::read(p).unwrap(), *secret, "{}", p.display());
        }
    }

    /// D147, amended again 2026-12-09: a device set to start before
    /// anyone signs in (`starts_at_boot`, as `cardinal2 install` writes it
    /// for a service started at boot) keeps its secrets as owner-only
    /// files: its start moves a store under a key back out, though a store
    /// answers, puts nothing in the store, and says why. A value that is
    /// not true or false is refused before anything is opened.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_set_to_start_at_boot_keeps_its_secrets_as_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let (mut paths, mut config) = crate::testing::set_up(&home);
        let fake = Arc::new(Fake::default());
        // it ran once in a session, under a key
        let before = Secrets::with_platform(fake.clone())
            .open(&home, Choice::Platform)
            .await
            .unwrap();
        assert!(before.under_a_key());
        assert!(home.join(MARKER).exists());
        let made = fake.keys.lock().unwrap().len();
        // strict: what is not true or false is refused
        let cfg = paths.config();
        std::fs::write(&cfg, "[daemon]\nstarts_at_boot = \"yes\"\n").unwrap();
        let e = crate::Config::load(&cfg).unwrap_err().to_string();
        assert!(e.contains("is not valid"), "{e}");
        std::fs::write(&cfg, "[daemon]\nstarts_at_boot = true\n").unwrap();
        assert!(crate::Config::load(&cfg).unwrap().starts_at_boot);
        // then installed to start at boot
        config.starts_at_boot = true;
        paths.secrets = Secrets::with_platform(fake.clone());
        let d = crate::Daemon::start(paths, config).await.unwrap();
        let seed = d.keys.signing.seed();
        assert!(!d.paths.secrets.under_a_key());
        assert!(!home.join(MARKER).exists());
        assert!(!holding(&home, &seed[..]).is_empty(), "files again");
        assert_eq!(fake.keys.lock().unwrap().len(), made);
        let shown = crate::control::status_reply(&d).secrets.unwrap();
        assert_eq!(shown.key_in, None);
        assert_eq!(shown.why.as_deref(), Some("starts at boot"));
        assert_eq!(STARTS_AT_BOOT_WHY, "starts at boot");
        // the choices it gives way to, and those it does not
        assert_eq!(Choice::Platform.for_device(true), Choice::StartsAtBoot);
        assert_eq!(Choice::Platform.for_device(false), Choice::Platform);
        assert_eq!(Choice::Stdin.for_device(true), Choice::Stdin);
        assert_eq!(Choice::Files.for_device(true), Choice::Files);
    }

    /// D147, amended again 2026-12-09: helping others now (plugged in, on
    /// a network not metered, its device node's field 3) has nothing to do
    /// with how a device keeps its secrets: a laptop on its charger still
    /// travels, and keeps them under the platform's key, now and at its
    /// next start. Its person setting it to start before anyone signs in
    /// moves them back to files at once, with the key the service holds,
    /// saves the setting, and status says why; every clone of the secrets
    /// then reads and writes files. Cleared, they move under a key at once
    /// where a store answers and the person did not choose files, as a
    /// start would move them; otherwise they stay files. A key the app
    /// gives on standard input stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn helping_others_keeps_the_key_and_starting_at_boot_moves_out() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_path_buf();
        let (mut paths, config) = crate::testing::set_up(&home);
        let fake = Arc::new(Fake::default());
        paths.secrets = Secrets::with_platform(fake.clone());
        let d = crate::Daemon::start(paths, config).await.unwrap();
        let seed = d.keys.signing.seed();
        assert!(d.paths.secrets.under_a_key());
        // plugged in, not metered: it says it helps others ...
        d.conditions.tell(crate::conditions::Told {
            plugged_in: true,
            metered: false,
        });
        crate::hosting::say_always_on(&d);
        let field_3 = || {
            let core = d.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            let me = d.keys.key();
            let n = cardinal_space::account::devices(st)
                .into_iter()
                .find(|n| n.key == me);
            n.unwrap().always_on
        };
        assert!(field_3());
        // ... and keeps its secrets under the key, now and at its next start
        assert!(d.paths.secrets.under_a_key());
        assert!(home.join(MARKER).exists());
        assert!(holding(&home, &seed[..]).is_empty());
        let shown = crate::control::status_reply(&d).secrets.unwrap();
        assert_eq!(shown.key_in.as_deref(), Some("a test store"));
        let now = d.config().clone();
        assert!(!now.starts_at_boot);
        let choice = Choice::of(&now.secrets)
            .unwrap()
            .for_device(now.starts_at_boot);
        assert_eq!(choice, Choice::Platform);
        // asked, nothing changes
        let r = crate::control::starts_at_boot(&d, None).await.unwrap();
        assert!(!r.on);
        assert!(d.paths.secrets.under_a_key());
        // its person sets it to start at boot: files at once, and saved
        let r = crate::control::starts_at_boot(&d, Some(true))
            .await
            .unwrap();
        assert!(r.on);
        let shown = r.secrets.unwrap();
        assert_eq!(shown.key_in, None);
        assert_eq!(shown.why.as_deref(), Some("starts at boot"));
        assert!(!d.paths.secrets.under_a_key());
        assert!(!home.join(MARKER).exists());
        assert!(!holding(&home, &seed[..]).is_empty(), "files again");
        assert!(
            crate::Config::load(&d.paths.config())
                .unwrap()
                .starts_at_boot
        );
        let shown = crate::control::status_reply(&d).secrets.unwrap();
        assert_eq!(shown.why.as_deref(), Some("starts at boot"));
        // what is written now is a file, and every clone reads it so
        let light = home.join("spaces/0a0b/light.bin");
        std::fs::create_dir_all(light.parent().unwrap()).unwrap();
        d.paths.write_secret(&light, b"the state now").unwrap();
        assert_eq!(std::fs::read(&light).unwrap(), b"the state now");
        assert_eq!(
            &d.paths.secrets.clone().read(&light).unwrap()[..],
            b"the state now"
        );
        // set again, nothing moves; the next start keeps files and makes
        // no key
        crate::control::starts_at_boot(&d, Some(true))
            .await
            .unwrap();
        let made = fake.keys.lock().unwrap().len();
        let saved = crate::Config::load(&d.paths.config()).unwrap();
        let choice = Choice::of(&saved.secrets)
            .unwrap()
            .for_device(saved.starts_at_boot);
        let next = Secrets::with_platform(fake.clone())
            .open(&home, choice)
            .await
            .unwrap();
        assert_eq!(files_of(&next).0.as_deref(), Some("starts at boot"));
        assert_eq!(fake.keys.lock().unwrap().len(), made);
        // cleared while the store does not answer: files, until a store
        // answers at a start
        fake.reachable(false);
        let r = crate::control::starts_at_boot(&d, Some(false))
            .await
            .unwrap();
        assert!(!r.on);
        assert!(!d.paths.secrets.under_a_key());
        let saved = crate::Config::load(&d.paths.config()).unwrap();
        assert!(!saved.starts_at_boot);
        // cleared where the person chose files: files
        crate::control::starts_at_boot(&d, Some(true))
            .await
            .unwrap();
        fake.reachable(true);
        d.config().secrets = "files".into();
        crate::control::starts_at_boot(&d, Some(false))
            .await
            .unwrap();
        assert!(!d.paths.secrets.under_a_key());
        assert!(!home.join(MARKER).exists());
        d.config().secrets = "platform".into();
        // cleared with a store that answers: under a key at once, as a
        // start would move them
        crate::control::starts_at_boot(&d, Some(true))
            .await
            .unwrap();
        let made = fake.keys.lock().unwrap().len();
        let r = crate::control::starts_at_boot(&d, Some(false))
            .await
            .unwrap();
        assert!(!r.on);
        let shown = r.secrets.unwrap();
        assert_eq!(shown.key_in.as_deref(), Some("a test store"));
        assert_eq!(shown.why, None);
        assert!(d.paths.secrets.under_a_key());
        assert!(home.join(MARKER).exists());
        assert!(holding(&home, &seed[..]).is_empty());
        assert_eq!(fake.keys.lock().unwrap().len(), made + 1);
        // what is written now is under the key, and every clone reads it
        d.paths.write_secret(&light, b"later").unwrap();
        assert!(is_wrapped(&std::fs::read(&light).unwrap()));
        assert_eq!(&d.paths.secrets.clone().read(&light).unwrap()[..], b"later");
        let shown = crate::control::status_reply(&d).secrets.unwrap();
        assert_eq!(shown.key_in.as_deref(), Some("a test store"));
        // the next start finds that key, and makes none
        let saved = crate::Config::load(&d.paths.config()).unwrap();
        let choice = Choice::of(&saved.secrets)
            .unwrap()
            .for_device(saved.starts_at_boot);
        let after = Secrets::with_platform(fake.clone())
            .open(&home, choice)
            .await
            .unwrap();
        assert!(after.under_a_key());
        assert_eq!(&after.read(&light).unwrap()[..], b"later");
        assert_eq!(fake.keys.lock().unwrap().len(), made + 1);
        // a key the app gives on standard input stays: the app gives it
        // with nobody signed in
        let shown = Shown {
            key_in: Some("the app".into()),
            why: None,
            why_words: None,
            disk: None,
        };
        let s = Secrets::default().opened(Some((new_key(), "stdin")), shown);
        assert!(!s.to_files(&home, STARTS_AT_BOOT_WHY).unwrap());
        assert!(s.under_a_key());
    }

    /// D147, strict: a key the store does not hold, a key that does not
    /// open the files, a store this service cannot ask, and a file under a
    /// key with nothing to say where the key is, each refuse to start and
    /// say why; a store that does not answer yet is waited for.
    #[tokio::test]
    async fn a_missing_or_wrong_key_refuses_loudly() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        plain_store(home);
        let fake = Arc::new(Fake::default());
        Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        let failed = |r: Result<Secrets, Refused>| match r {
            Err(Refused::Failed(e)) => format!("{e:#}"),
            Err(w) => panic!("not refused: {w}"),
            Ok(_) => panic!("opened"),
        };
        // the store answers, and does not hold it
        let other = Arc::new(Fake::default());
        let e = failed(
            Secrets::with_platform(other.clone())
                .open(home, Choice::Platform)
                .await,
        );
        assert!(e.contains("does not hold that key"), "{e}");
        // it gives another key
        let note = std::fs::read_to_string(home.join(MARKER)).unwrap();
        let note = note.trim().split(' ').nth(1).unwrap().to_owned();
        other.keys.lock().unwrap().insert(note, new_key());
        let e = failed(
            Secrets::with_platform(other)
                .open(home, Choice::Platform)
                .await,
        );
        assert!(e.contains("does not open under this device's key"), "{e}");
        // nothing here can ask the store it names
        let e = failed(Secrets::default().open(home, Choice::Platform).await);
        assert!(e.contains("which this service cannot ask"), "{e}");
        // the store does not answer yet: waited for, not refused
        fake.reachable(false);
        match Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
        {
            Err(Refused::Waiting(w)) => assert!(w.contains("away"), "{w}"),
            _ => panic!("not waited for"),
        }
        // and the file that says where the key is, gone
        std::fs::remove_file(home.join(MARKER)).unwrap();
        fake.reachable(true);
        let e = failed(
            Secrets::with_platform(fake)
                .open(home, Choice::Platform)
                .await,
        );
        assert!(e.contains("is missing"), "{e}");
        // and a `secrets` file that is not one line
        std::fs::write(home.join(MARKER), "test\nmore\n").unwrap();
        let e = failed(Secrets::default().open(home, Choice::Files).await);
        assert!(e.contains("is damaged"), "{e}");
    }

    /// D147: a device set up with its secrets as files, its service then
    /// started where a store keeps a key, holds none of its keys in the
    /// clear in any file, as they are or in hex: not its signing seed, not
    /// its link key, not the discovery secret of its account; and status
    /// says where the key is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_running_device_holds_no_key_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let (mut paths, config) = crate::testing::set_up(dir.path());
        let fake = Arc::new(Fake::default());
        paths.secrets = Secrets::with_platform(fake);
        let d = crate::Daemon::start(paths, config).await.unwrap();
        let seed = d.keys.signing.seed();
        let link = d.keys.link.secret_bytes();
        let discovery = d.core().discovery_secret().unwrap();
        // the scan finds what is there to find
        assert!(!holding(dir.path(), &d.keys.key()).is_empty());
        for secret in [
            &seed[..],
            &link[..],
            &link[..32],
            &link[32..],
            &discovery[..],
        ] {
            let found = holding(dir.path(), secret);
            assert!(found.is_empty(), "in the clear in {found:?}");
        }
        let shown = crate::control::status_reply(&d).secrets.unwrap();
        assert_eq!(shown.key_in.as_deref(), Some("a test store"));
        assert_eq!((shown.why, shown.disk), (None, None));
    }

    /// D147: beside the service, the command line finds the key and moves
    /// nothing; with no key to find, it reads files as they are.
    #[tokio::test]
    async fn beside_the_service_the_key_is_found_and_nothing_moves() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let written = plain_store(home);
        let fake = Arc::new(Fake::default());
        let plain = Secrets::with_platform(fake.clone())
            .open_existing(home)
            .await
            .unwrap();
        assert!(!plain.under_a_key() && !plain.is_open());
        assert_eq!(&plain.read(&written[0].0).unwrap()[..], &written[0].1[..]);
        Secrets::with_platform(fake.clone())
            .open(home, Choice::Platform)
            .await
            .unwrap();
        // as if the service were writing one of them in the clear now
        std::fs::write(home.join("device.tmp"), b"being written").unwrap();
        let s = Secrets::with_platform(fake.clone())
            .open_existing(home)
            .await
            .unwrap();
        assert!(home.join("device.tmp").exists(), "nothing moved");
        assert_eq!(&s.read(&written[0].0).unwrap()[..], &written[0].1[..]);
        let e = Secrets::with_platform(Arc::new(Fake::default()))
            .open_existing(home)
            .await
            .unwrap_err();
        assert!(e.to_string().contains("does not hold that key"), "{e}");
    }

    /// D147: only what the service opened reads a file under the key; a
    /// file in the clear where secrets are kept under a key is refused.
    #[tokio::test]
    async fn reading_is_strict_both_ways() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let fake = Arc::new(Fake::default());
        let s = Secrets::with_platform(fake)
            .open(home, Choice::Platform)
            .await
            .unwrap();
        let p = home.join("device.key");
        s.write(&p, b"keys").unwrap();
        let e = Secrets::default().read(&p).unwrap_err();
        assert!(e.to_string().contains("only the service opens"), "{e}");
        std::fs::write(&p, b"keys").unwrap();
        let e = s.read(&p).unwrap_err();
        assert!(e.to_string().contains("is in the clear"), "{e}");
    }
}
