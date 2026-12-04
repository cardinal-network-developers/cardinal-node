//! The application interface (`apps.md#the-application-interface`): a
//! second endpoint beside the person's own, for any program. A program
//! gives the application documents it implements, and sees and changes
//! only the spaces of the families the person approved it for, through
//! handles, with what it writes checked against its documents
//! (`profiles.md#applications-normative`) before this device signs it.
//!
//! Approvals are nodes of the account (kind 18), so every device of the
//! person lists them. The person is asked through their window: here a
//! question the person's interface lists (`app-questions`) and answers
//! (`app-answer`), as `cardinal approve` does.
//!
//! How a program is named (`apps.md#approvals`, "A device knows a program
//! by what its platform says of it"):
//!
//! - **Linux**: by the executable its connection's peer runs
//!   (`/proc/<pid>/exe` of the peer, `SO_PEERCRED`). Every program there
//!   runs as the person and can read this service's files, so an approval
//!   records what the person chose, and protects nothing, and the question
//!   says so.
//! - **Windows**: by the image its process runs, the pipe's client
//!   (`GetNamedPipeClientProcessId`, `QueryFullProcessImageNameW`); only
//!   the person's own account may open the pipe. Not isolated either.
//! - **Android**: the socket is in the app's own folder, which no other
//!   app can reach. A process of the app's own, of this service's user
//!   (`SO_PEERCRED`), is named by its executable, as on Linux, and one of
//!   another user is refused. A program of another app reaches the service
//!   through the app ([the bridge](#the-bridge)): the app, asked over
//!   Binder, knows the caller's user and so its package and signing
//!   certificate, which it names; such a program is isolated.
//!
//! ## The bridge
//!
//! Where `CARDINAL_APP_BRIDGE` names a socket (on Android; elsewhere only
//! in a debug build, for tests), the service listens there too: a Unix
//! `SOCK_SEQPACKET` socket of mode 0600, whose peer must be of this
//! service's own user, else the connection is closed. Each message on it
//! is one record, `{1: program}`, the program's name as the platform gives
//! it (one line, at most [`MOST_PLATFORM_NAME`] bytes; on Android its
//! package, a space, and the SHA-256 of its signing certificate in hex),
//! with exactly one descriptor (`SCM_RIGHTS`): one end of a connected Unix
//! `SOCK_SEQPACKET` pair, whose other end the app hands the program. The
//! service serves the application interface on it, for that program,
//! isolated, and answers on the bridge `{0: 0}`, or `{0: error, 1: why}`
//! with the descriptor closed: 1 when it could not, 2 for a malformed
//! message.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use cardinal_encoding::{Record, Value};
use cardinal_identity::EntryId;
use cardinal_link::Priority;
use cardinal_space::application::{self, Document, Family, FieldDef, KindDef, Type};
use cardinal_space::entry::derived_id;
use cardinal_space::{
    account, NodeId, NodeKind, Profile, Space, SpaceId, SpaceOp, SpaceOpBody, ROOT,
};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};
use tokio::sync::oneshot;

use crate::core::{now_ms, Core};
use crate::daemon::Daemon;
use crate::transport::{Listener, Peer, Reader, Received, Writer, MAX_MESSAGE};

/// The version of this interface: 1, a draft until it is published.
pub const API: u64 = 1;
/// The account's approval kind (`profiles.md#account`).
pub const APPROVAL: u64 = 18;
/// The most a page holds of what a reply lists, so that it fits a message.
const PAGE_BYTES: usize = 200 * 1024;

/// The requests, by number (`apps.md`, Numbers).
mod req {
    pub const HELLO: u64 = 1;
    pub const WATCH: u64 = 2;
    pub const APPROVE: u64 = 3;
    pub const NEW_SPACE: u64 = 4;
    pub const SPACES: u64 = 5;
    pub const MEMBERS: u64 = 6;
    pub const NODES: u64 = 7;
    pub const WRITE: u64 = 8;
    pub const FILE_PUT: u64 = 9;
    pub const FILE_GET: u64 = 10;
    pub const SHARE: u64 = 11;
}

/// The errors, by number.
mod err {
    pub const FAILED: u64 = 1;
    pub const MALFORMED: u64 = 2;
    pub const UNKNOWN: u64 = 3;
    pub const TOO_LARGE: u64 = 4;
    pub const NOT_APPROVED: u64 = 5;
    pub const REFUSED: u64 = 6;
}

/// A request not done: the error's number, why, and for a refused write
/// the op's place.
struct No {
    code: u64,
    why: String,
    at: Option<usize>,
}

fn no(code: u64, why: impl Into<String>) -> No {
    No {
        code,
        why: why.into(),
        at: None,
    }
}

fn failed(e: impl std::fmt::Display) -> No {
    no(err::FAILED, format!("{e:#}"))
}

impl From<anyhow::Error> for No {
    fn from(e: anyhow::Error) -> No {
        failed(e)
    }
}

type Answer = Result<Record, No>;

/// What the person is asked.
#[derive(Clone, Debug)]
pub enum Asks {
    /// Which of the person's spaces of an application the program may see,
    /// or see and change (D105): the picker lists them.
    Space {
        root: [u8; 32],
        change: bool,
        spaces: Vec<(SpaceId, String)>,
    },
    /// May it start a space, which the yes approves it for, to change it.
    NewSpace { root: [u8; 32], name: String },
    /// Whom to share a space with, and as what.
    Share { space: SpaceId, role: u64 },
}

/// The person's answer.
#[derive(Debug, Default)]
pub struct Said {
    pub yes: bool,
    pub people: Vec<String>,
    pub role: Option<u64>,
    /// Of [`Asks::Space`]: the space picked.
    pub space: Option<SpaceId>,
}

/// A question waiting for the person.
pub struct Question {
    pub id: u64,
    pub program: String,
    pub named: String,
    pub asks: Asks,
    pub what: String,
    answer: Option<oneshot::Sender<Said>>,
}

/// What the service keeps for the application interface, in memory.
pub struct Apps {
    /// The sequence numbers given since this service started are above
    /// this; one below it is answered whole.
    base: u64,
    questions: Mutex<(u64, Vec<Question>)>,
    seqs: Mutex<HashMap<SpaceId, Tracker>>,
    /// The files programs were given or put, by handle, while a connection
    /// that had them is open, and at most [`MOST_FILES`].
    files: Mutex<Files>,
    /// The number of the next connection.
    conns: std::sync::atomic::AtomicU64,
}

/// The most file handles kept at once: past them the oldest go.
const MOST_FILES: usize = 65_536;

/// A file handle's space and file, and the connections that had it.
struct HeldFile {
    space: SpaceId,
    file: Record,
    conns: HashSet<u64>,
}

#[derive(Default)]
struct Files {
    by: HashMap<[u8; 16], HeldFile>,
    /// The handles in the order they were first kept.
    order: std::collections::VecDeque<[u8; 16]>,
}

impl Files {
    fn keep(&mut self, h: [u8; 16], space: SpaceId, file: Record, conn: u64) {
        match self.by.get_mut(&h) {
            Some(f) => {
                f.conns.insert(conn);
            }
            None => {
                self.by.insert(
                    h,
                    HeldFile {
                        space,
                        file,
                        conns: HashSet::from([conn]),
                    },
                );
                self.order.push_back(h);
            }
        }
        while self.by.len() > MOST_FILES {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            self.by.remove(&old);
        }
    }

    /// The file a handle names in `space`.
    fn get(&self, h: &[u8; 16], space: &SpaceId) -> Option<&Record> {
        self.by
            .get(h)
            .filter(|f| f.space == *space)
            .map(|f| &f.file)
    }

    /// A connection went: the handles only it had go too.
    fn gone(&mut self, conn: u64) {
        self.by.retain(|_, f| {
            f.conns.remove(&conn);
            !f.conns.is_empty()
        });
        let by = &self.by;
        self.order.retain(|h| by.contains_key(h));
    }
}

impl Default for Apps {
    fn default() -> Apps {
        Apps {
            base: now_ms().saturating_mul(1000),
            questions: Mutex::new((1, Vec::new())),
            seqs: Mutex::new(HashMap::new()),
            files: Mutex::new(Files::default()),
            conns: std::sync::atomic::AtomicU64::new(1),
        }
    }
}

/// The order in which this device took a space's entries, since it
/// started: what a sequence number counts.
#[derive(Default)]
struct Tracker {
    seen: HashMap<EntryId, u64>,
    next: u64,
    /// How many of the space's applied entries were looked at, and the last
    /// of them: while they are the same, nothing is new.
    walked: usize,
    last: Option<EntryId>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Apps {
    /// The space's sequence number now, taking note of what is new.
    fn seq(&self, sp: &Space) -> u64 {
        let mut all = lock(&self.seqs);
        let t = all.entry(sp.id()).or_default();
        // what was there when this service first looked counts as 0
        let first = t.seen.is_empty();
        let applied = sp.state().applied();
        // Entries are only added, and those applied keep their order among
        // themselves: while the last one looked at is still where it was,
        // only those after it are new.
        let from = match t.walked.checked_sub(1).map(|i| applied.get(i)) {
            Some(at) if at == t.last.as_ref() => t.walked,
            _ => 0,
        };
        for e in &applied[from.min(applied.len())..] {
            if !t.seen.contains_key(e) {
                let n = if first { 0 } else { t.next + 1 };
                t.next = n;
                t.seen.insert(*e, n);
            }
        }
        t.walked = applied.len();
        t.last = applied.last().copied();
        self.base + t.next
    }

    /// The entries taken after `since`, or `None` when it is no number
    /// given since this service started: then everything.
    fn since(&self, sp: &Space, since: u64) -> Option<Vec<EntryId>> {
        let now = self.seq(sp);
        if since < self.base || since > now {
            return None;
        }
        let all = lock(&self.seqs);
        let t = all.get(&sp.id())?;
        let after = since - self.base;
        Some(
            t.seen
                .iter()
                .filter(|(_, n)| **n > after)
                .map(|(e, _)| *e)
                .collect(),
        )
    }

    /// Asks the person, and waits for the answer. Should the asking stop,
    /// as when its connection goes, the question goes with it.
    async fn ask(&self, d: &Daemon, program: &str, named: &str, asks: Asks, what: String) -> Said {
        struct Asked<'a>(&'a Apps, &'a Daemon, u64);
        impl Drop for Asked<'_> {
            fn drop(&mut self) {
                let mut q = lock(&self.0.questions);
                let before = q.1.len();
                q.1.retain(|q| q.id != self.2);
                if q.1.len() != before {
                    drop(q);
                    self.1.bump();
                }
            }
        }
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut q = lock(&self.questions);
            let id = q.0;
            q.0 += 1;
            q.1.retain(|q| q.answer.as_ref().is_some_and(|a| !a.is_closed()));
            q.1.push(Question {
                id,
                program: program.to_owned(),
                named: named.to_owned(),
                asks,
                what,
                answer: Some(tx),
            });
            id
        };
        let _asked = Asked(self, d, id);
        d.bump();
        let said = rx.await.unwrap_or_default();
        d.bump();
        said
    }
}

// ---- Approvals in the account ----

/// An approval node of the account.
#[derive(Clone, Debug)]
pub struct Approval {
    pub node: NodeId,
    pub device: [u8; 32],
    pub program: String,
    pub named: String,
    /// Field 4: the id of the one space it covers (D105). One made before
    /// named an application there, which is no space's id, and so covers
    /// nothing.
    pub space: [u8; 32],
    pub change: bool,
    pub revoked: bool,
}

/// Every approval the account holds.
pub fn approvals(core: &Core) -> Vec<Approval> {
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    let st = acc.state();
    let last = |n: &cardinal_space::Node, k| n.values(k).iter().rev().find_map(|v| v.value.clone());
    st.children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(APPROVAL) && !n.deleted)
        .filter_map(|n| {
            let b32 =
                |v: Option<Value>| v.and_then(|v| v.as_bytes().and_then(|b| b.try_into().ok()));
            let text = |k| last(n, k).and_then(|v| v.as_text().map(str::to_owned));
            let flag = |k| last(n, k).and_then(|v| v.as_bool()).unwrap_or(false);
            Some(Approval {
                node: n.id,
                device: b32(last(n, 1))?,
                program: text(2)?,
                named: text(3).unwrap_or_default(),
                space: b32(last(n, 4))?,
                change: flag(5),
                revoked: n
                    .values(6)
                    .iter()
                    .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(true)),
            })
        })
        .collect()
}

/// The spaces a program is approved for on this device, and whether it may
/// change each.
fn approved(d: &Daemon, program: &str) -> HashMap<SpaceId, bool> {
    let me = d.keys.key();
    let mut out: HashMap<SpaceId, bool> = HashMap::new();
    for a in approvals(&d.core()) {
        if a.device == me && a.program == program && !a.revoked {
            *out.entry(a.space).or_default() |= a.change;
        }
    }
    out
}

/// Records the person's approval of one space for a program (D105).
pub(crate) fn record_approval(
    d: &Arc<Daemon>,
    program: &str,
    named: &str,
    space: SpaceId,
    change: bool,
) -> anyhow::Result<()> {
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let fields = Record::new()
        .with(1, d.keys.key())
        .with(2, program)
        .with(3, named)
        .with(4, space)
        .with(5, change);
    let op = SpaceOp::create(NodeKind::Uint(APPROVAL), ROOT, "approval", fields);
    d.write_and_push(&account, vec![op])?;
    Ok(())
}

// ---- Handles ----

fn handle_key(d: &Daemon) -> [u8; 32] {
    blake3::derive_key("cardinal application handles 1", &d.keys.signing.seed()[..])
}

/// A handle: opaque, and different for each program on this device.
fn handle(d: &Daemon, program: &str, what: &[u8], id: &[u8]) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(&handle_key(d));
    h.update(&(program.len() as u64).to_le_bytes());
    h.update(program.as_bytes());
    h.update(&(what.len() as u64).to_le_bytes());
    h.update(what);
    h.update(id);
    h.finalize().as_bytes()[..16].try_into().expect("16")
}

fn space_handle(d: &Daemon, program: &str, space: &SpaceId) -> [u8; 16] {
    handle(d, program, b"space", space)
}

fn member_handle(d: &Daemon, program: &str, space: &SpaceId, who: &[u8; 32]) -> [u8; 16] {
    let mut what = b"member".to_vec();
    what.extend_from_slice(space);
    handle(d, program, &what, who)
}

fn file_handle(d: &Daemon, program: &str, space: &SpaceId, blob: &Record) -> [u8; 16] {
    let mut what = b"file".to_vec();
    what.extend_from_slice(space);
    handle(d, program, &what, &blob.encode())
}

// ---- A connection ----

struct Conn {
    /// This connection's number, for the file handles it was given.
    id: u64,
    program: String,
    /// Whether the platform isolates the program, so that an approval
    /// protects something (`hello`'s `isolated`).
    isolated: bool,
    named: String,
    family: Option<Family>,
}

impl Conn {
    fn family(&self) -> Result<&Family, No> {
        self.family
            .as_ref()
            .ok_or_else(|| no(err::NOT_APPROVED, "say hello first, with your documents"))
    }
}

/// A program, as the platform names it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Program {
    name: String,
    isolated: bool,
}

/// The executable a process runs, by `/proc`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn exe_of(pid: u32) -> Option<String> {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let p = exe.to_string_lossy();
    let p = p.strip_suffix(" (deleted)").unwrap_or(&p);
    (!p.is_empty()).then(|| p.to_owned())
}

/// How the platform names the program at the other end of a connection:
/// `None` when it cannot tell, and then the connection is refused.
#[cfg(target_os = "linux")]
fn program_of(peer: Peer) -> Option<Program> {
    Some(Program {
        name: exe_of(peer.pid?)?,
        isolated: false,
    })
}

/// On Android only the app's own processes reach the socket, which is in
/// the app's folder: of this service's user, and named by their executable,
/// which the platform lets the app's own read. One of another user, which
/// could only have come some other way, is refused: another app's program
/// comes through the bridge, named by the app.
#[cfg(target_os = "android")]
fn program_of(peer: Peer) -> Option<Program> {
    // SAFETY: getuid cannot fail.
    if peer.uid? != unsafe { libc::getuid() } {
        return None;
    }
    Some(Program {
        name: exe_of(peer.pid?)?,
        isolated: false,
    })
}

/// On Windows the image the pipe's client runs: every program there runs
/// as the person, as on Linux.
#[cfg(windows)]
fn program_of(peer: Peer) -> Option<Program> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let pid = peer.pid?;
    // SAFETY: plain call; the handle is closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` wide characters, and `len` is written.
    let ok =
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    // SAFETY: opened above, used no more.
    unsafe { CloseHandle(h) };
    if ok == 0 || len == 0 {
        return None;
    }
    Some(Program {
        name: String::from_utf16_lossy(&buf[..len as usize]),
        isolated: false,
    })
}

/// Elsewhere nothing here names a program, and every one is refused.
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
fn program_of(_: Peer) -> Option<Program> {
    None
}

/// The most bytes of a program's name as the bridge gives it.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const MOST_PLATFORM_NAME: usize = 512;

/// A program's name as the bridge gives it, if it is one: one line, not
/// empty, no control characters, no space at either end, at most
/// [`MOST_PLATFORM_NAME`] bytes. Anything else is refused, not cleaned.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_name(given: &str) -> Option<&str> {
    let ok = !given.is_empty()
        && given.len() <= MOST_PLATFORM_NAME
        && given.trim() == given
        && !given.chars().any(char::is_control);
    ok.then_some(given)
}

/// The most characters of the name a program gives itself that the person
/// is shown.
const MOST_NAMED: usize = 60;

/// The name a program gives itself, as the person is shown it: plain text
/// on one line, no control characters, at most [`MOST_NAMED`] characters.
fn plain_name(named: &str) -> String {
    let words: Vec<&str> = named
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect();
    let mut out: String = words.join(" ").chars().take(MOST_NAMED).collect();
    out.truncate(out.trim_end().len());
    out
}

/// Starts serving the application interface, and the bridge where there
/// is one.
pub fn serve(d: Arc<Daemon>) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let path = d.paths.app_socket();
    let mut listener =
        Listener::bind(&path).map_err(|e| anyhow::anyhow!("{e:#} for {}", path.display()))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let bridge = match bridge_path() {
        Some(p) => Some(bridge::serve(d.clone(), &p)?),
        None => None,
    };
    Ok(tokio::spawn(async move {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _bridge = bridge.map(AbortOnDrop);
        loop {
            let Ok((r, w, peer)) = listener.accept_peer().await else {
                continue;
            };
            // A program this device cannot name is not one it can approve.
            let Some(program) = program_of(peer) else {
                tracing::info!(
                    "refused a program at the application interface: it cannot be told ({peer:?})"
                );
                continue;
            };
            start(&d, program, r, w);
        }
    }))
}

/// Serves a connection for `program`.
fn start(d: &Arc<Daemon>, program: Program, r: Reader, w: Writer) {
    let conn = Conn {
        id: d
            .apps
            .conns
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        program: program.name,
        isolated: program.isolated,
        named: String::new(),
        family: None,
    };
    tokio::spawn(connection(d.clone(), conn, r, w));
}

/// Ends a task when dropped: the bridge goes with the interface.
#[cfg(any(target_os = "linux", target_os = "android"))]
struct AbortOnDrop(tokio::task::JoinHandle<()>);

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Where the bridge listens: `CARDINAL_APP_BRIDGE`, on Android, and
/// elsewhere only in a debug build, for tests. On a Linux desktop every
/// program runs as the person, so any of them could name itself anything
/// there.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bridge_path() -> Option<std::path::PathBuf> {
    let p = std::env::var_os("CARDINAL_APP_BRIDGE").filter(|p| !p.is_empty())?;
    if cfg!(target_os = "android") || cfg!(debug_assertions) {
        return Some(p.into());
    }
    tracing::warn!("CARDINAL_APP_BRIDGE is for Android, and is not used here");
    None
}

/// The bridge (see the module's documentation).
#[cfg(any(target_os = "linux", target_os = "android"))]
mod bridge {
    use super::*;

    /// The most bytes of a message on the bridge.
    const MOST: usize = 4096;

    pub fn serve(
        d: Arc<Daemon>,
        path: &std::path::Path,
    ) -> anyhow::Result<tokio::task::JoinHandle<()>> {
        let mut listener =
            Listener::bind(path).map_err(|e| anyhow::anyhow!("{e:#} for {}", path.display()))?;
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        Ok(tokio::spawn(async move {
            loop {
                let Ok((r, w, peer)) = listener.accept_peer().await else {
                    continue;
                };
                if peer.uid != Some(me) {
                    tracing::info!("refused a connection to the bridge: not this user ({peer:?})");
                    continue;
                }
                tokio::spawn(conn(d.clone(), r, w));
            }
        }))
    }

    async fn conn(d: Arc<Daemon>, mut r: Reader, mut w: Writer) {
        loop {
            let said = match r.recv_with_fds(MOST).await {
                Ok(Some((msg, fds))) => take(&d, &msg, fds),
                Ok(None) => return,
                Err(e) => Err(no(err::MALFORMED, e.to_string())),
            };
            let answer = match said {
                Ok(()) => Record::new().with(0, 0u64),
                Err(n) => {
                    tracing::info!("the bridge was given no program: {}", n.why);
                    Record::new().with(0, n.code).with(1, n.why.as_str())
                }
            };
            if w.send(&answer.encode()).await.is_err() {
                return;
            }
        }
    }

    /// Serves the connection a message hands over, for the program it
    /// names. What it carried is closed where it is refused.
    fn take(d: &Arc<Daemon>, msg: &[u8], mut fds: Vec<std::os::fd::OwnedFd>) -> Result<(), No> {
        let rec =
            Record::decode(msg).map_err(|_| no(err::MALFORMED, "not one canonical record"))?;
        let given = match rec.get(1) {
            Some(v) => v
                .as_text()
                .ok_or_else(|| no(err::MALFORMED, "a program's name is text"))?,
            None => return Err(no(err::MALFORMED, "the program's name is missing")),
        };
        let name = platform_name(given)
            .ok_or_else(|| no(err::MALFORMED, "a program's name is one line, not empty"))?;
        if fds.len() != 1 {
            return Err(no(err::MALFORMED, "one connection goes with each program"));
        }
        let (pr, pw) =
            crate::transport::adopt(fds.remove(0)).map_err(|e| no(err::FAILED, e.to_string()))?;
        tracing::info!("a program through the bridge: {name}");
        let program = Program {
            name: name.to_owned(),
            isolated: true,
        };
        start(d, program, pr, pw);
        Ok(())
    }
}

fn reply(r: Answer) -> Vec<u8> {
    let rec = match r {
        Ok(rec) => rec.with(0, 0u64),
        Err(n) => Record::new()
            .with(0, n.code)
            .with(1, n.why.as_str())
            .with_opt(2, n.at.map(|a| a as u64)),
    };
    let bytes = rec.encode();
    if bytes.len() > MAX_MESSAGE {
        return Record::new()
            .with(0, err::TOO_LARGE)
            .with(1, "the answer would be larger than a message: ask for less")
            .encode();
    }
    bytes
}

async fn connection(d: Arc<Daemon>, conn: Conn, r: Reader, w: Writer) {
    let id = conn.id;
    serve_conn(&d, conn, r, w).await;
    lock(&d.apps.files).gone(id);
}

async fn serve_conn(d: &Arc<Daemon>, mut conn: Conn, mut r: Reader, mut w: Writer) {
    // A message that came while a request was being answered: the next.
    let mut early: Option<Received> = None;
    loop {
        let got = match early.take() {
            Some(m) => m,
            None => match r.recv().await {
                Ok(Some(m)) => m,
                _ => return,
            },
        };
        let msg = match got {
            Received::Message(m) => m,
            Received::TooLarge => {
                let why = format!("a message is at most {MAX_MESSAGE} bytes");
                if w.send(&reply(Err(no(err::MALFORMED, why)))).await.is_err() {
                    return;
                }
                continue;
            }
        };
        let Ok(rec) = Record::decode(&msg) else {
            if w.send(&reply(Err(no(err::MALFORMED, "not one canonical record"))))
                .await
                .is_err()
            {
                return;
            }
            continue;
        };
        let number = rec.get(0).and_then(Value::as_uint);
        if number == Some(req::WATCH) {
            if conn.family.is_none() {
                let _ = w
                    .send(&reply(Err(no(err::NOT_APPROVED, "say hello first"))))
                    .await;
                continue;
            }
            if w.send(&reply(Ok(Record::new()))).await.is_ok() {
                watch(d, &conn, r, w).await;
            }
            return;
        }
        let answer = match number {
            Some(req::HELLO) => hello(d, &mut conn, &rec),
            Some(n) => {
                // While it waits, as for the person, the connection may go:
                // then the request, and any question it asked, go too.
                let asked = request(d, &conn, n, &rec);
                tokio::pin!(asked);
                loop {
                    tokio::select! {
                        a = &mut asked => break a,
                        m = r.recv(), if early.is_none() => match m {
                            Ok(Some(m)) => early = Some(m),
                            _ => return,
                        },
                    }
                }
            }
            None => Err(no(err::MALFORMED, "a request's key 0 is its number")),
        };
        if w.send(&reply(answer)).await.is_err() {
            return;
        }
    }
}

async fn request(d: &Arc<Daemon>, conn: &Conn, n: u64, rec: &Record) -> Answer {
    match n {
        req::APPROVE => approve(d, conn, rec).await,
        req::NEW_SPACE => new_space(d, conn, rec).await,
        req::SPACES => spaces(d, conn, rec),
        req::MEMBERS => members(d, conn, rec),
        req::NODES => nodes(d, conn, rec),
        req::WRITE => write(d, conn, rec),
        req::FILE_PUT => file_put(d, conn, rec).await,
        req::FILE_GET => file_get(d, conn, rec).await,
        req::SHARE => share(d, conn, rec).await,
        _ => Err(no(err::UNKNOWN, format!("there is no request {n}"))),
    }
}

// ---- Arguments ----

fn bytes_arg<const N: usize>(rec: &Record, k: u64, what: &str) -> Result<[u8; N], No> {
    rec.get(k)
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| no(err::MALFORMED, format!("{what} is {N} bytes")))
}

fn text_arg<'a>(rec: &'a Record, k: u64, what: &str) -> Result<&'a str, No> {
    rec.get(k)
        .and_then(Value::as_text)
        .ok_or_else(|| no(err::MALFORMED, format!("{what} is text")))
}

fn uint_opt(rec: &Record, k: u64) -> Result<Option<u64>, No> {
    match rec.get(k) {
        None => Ok(None),
        Some(v) => v
            .as_uint()
            .map(Some)
            .ok_or_else(|| no(err::MALFORMED, format!("field {k} is an unsigned integer"))),
    }
}

/// A page of `items`, each already encoded as a value: those from `after`,
/// as many as `limit` says or as fit. Answers them, `more` and `next`.
fn page(
    items: Vec<Value>,
    rec: &Record,
    after_key: u64,
    limit_key: u64,
) -> Result<(Vec<Value>, bool, u64), No> {
    let after = uint_opt(rec, after_key)?.unwrap_or(0) as usize;
    let limit = uint_opt(rec, limit_key)?
        .filter(|l| *l > 0)
        .map(|l| l as usize);
    let mut out = Vec::new();
    let mut size = 0;
    let mut at = after;
    for v in items.into_iter().skip(after) {
        let n = v.encoded_len();
        if limit.is_some_and(|l| out.len() >= l) || (!out.is_empty() && size + n > PAGE_BYTES) {
            return Ok((out, true, at as u64));
        }
        if n > PAGE_BYTES {
            return Err(no(
                err::TOO_LARGE,
                format!("item {at} is too large for a message on its own"),
            ));
        }
        size += n;
        out.push(v);
        at += 1;
    }
    Ok((out, false, at as u64))
}

// ---- What a program may see ----

/// The spaces a program may see, with the application each is of, and
/// whether it may change it: those approved for it, one by one (D105).
fn visible(d: &Daemon, program: &str) -> Vec<(SpaceId, [u8; 32], bool)> {
    let ok = approved(d, program);
    if ok.is_empty() {
        return Vec::new();
    }
    let core = d.core();
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else { continue };
        let Profile::Named(root) = sp.profile() else {
            continue;
        };
        let Some(change) = ok.get(id) else {
            continue;
        };
        if !core.is_joined(id) || core.is_superseded(id) || sp.has_left(&me) {
            continue;
        }
        let role = sp.role_of(&me).unwrap_or(0);
        out.push((*id, root, *change && role >= cardinal_space::group::WRITER));
    }
    out
}

/// The space a handle names, if the program may see it.
fn space_of(
    d: &Daemon,
    conn: &Conn,
    rec: &Record,
    k: u64,
) -> Result<(SpaceId, [u8; 32], bool), No> {
    let h: [u8; 16] = bytes_arg(rec, k, "a space")?;
    visible(d, &conn.program)
        .into_iter()
        .find(|(id, _, _)| space_handle(d, &conn.program, id) == h)
        .ok_or_else(|| {
            no(
                err::NOT_APPROVED,
                "no space this program may see has that handle",
            )
        })
}

fn hello(d: &Arc<Daemon>, conn: &mut Conn, rec: &Record) -> Answer {
    let named = plain_name(rec.get(1).and_then(Value::as_text).unwrap_or(""));
    let docs = match rec.get(2) {
        None => Vec::new(),
        Some(v) => v
            .as_list()
            .ok_or_else(|| no(err::MALFORMED, "documents are a list of bytes"))?
            .iter()
            .map(|b| {
                let b = b
                    .as_bytes()
                    .ok_or_else(|| no(err::MALFORMED, "a document is bytes"))?;
                Document::parse(b).map_err(|e| no(err::FAILED, e))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    let names: Vec<Value> = docs.iter().map(|d| Value::from(d.name)).collect();
    let family = Family::new(docs).map_err(|e| no(err::FAILED, e))?;
    conn.named = if named.is_empty() {
        "A program".into()
    } else {
        named
    };
    conn.family = Some(family);
    // field 1, the family, is no longer used: field 3 is the space's handle
    let approved: Vec<Value> = visible(d, &conn.program)
        .iter()
        .map(|(id, _, c)| {
            Value::Record(
                Record::new()
                    .with_opt(2, c.then_some(true))
                    .with(3, space_handle(d, &conn.program, id)),
            )
        })
        .collect();
    Ok(Record::new()
        .with(2, API)
        .with(3, env!("CARGO_PKG_VERSION"))
        .with(4, Value::List(names))
        .with(5, conn.program.as_str())
        .with_opt(6, conn.isolated.then_some(true))
        .with(7, Value::List(approved)))
}

/// The title of an application the program gave, or of one a space holds.
fn title(conn: &Conn, root: &[u8; 32]) -> String {
    conn.family
        .as_ref()
        .and_then(|f| f.document(root))
        .map(|d| d.title.clone())
        .unwrap_or_else(|| "an application".into())
}

/// What a question adds where the platform does not isolate programs: said
/// of a device, as a phone and a computer alike are.
const UNISOLATED: &str = "Any program on this device could read all of your Cardinal data.";

/// What a question to this program ends with: [`UNISOLATED`], with a space
/// before it, where the platform does not isolate it, and else nothing.
fn caveat(conn: &Conn) -> String {
    match conn.isolated {
        true => String::new(),
        false => format!(" {UNISOLATED}"),
    }
}

/// An application's title after "a", as a question says it: "a calendar",
/// "an event list". The first letter is made small where the first word is
/// an ordinary capitalised one ("Calendar"), and left as it is in a name
/// written otherwise ("TV guide", "WhatsApp", "iCal").
fn a_title(title: &str) -> String {
    let first = title.split_whitespace().next().unwrap_or("");
    let mut chars = first.chars();
    let ordinary = chars.next().is_some_and(char::is_uppercase) && chars.all(|c| !c.is_uppercase());
    let t = match ordinary {
        true => {
            let mut c = title.chars();
            let head: String = c.next().into_iter().flat_map(char::to_lowercase).collect();
            head + c.as_str()
        }
        false => title.to_owned(),
    };
    let vowel = t.chars().next().is_some_and(|c| "aeiouAEIOU".contains(c));
    format!("{} {t}", if vowel { "an" } else { "a" })
}

fn root_given(conn: &Conn, rec: &Record, k: u64) -> Result<[u8; 32], No> {
    let root: [u8; 32] = bytes_arg(rec, k, "an application")?;
    match conn.family()?.document(&root) {
        Some(_) => Ok(root),
        None => Err(no(err::FAILED, "that application was not given in hello")),
    }
}

/// The person's spaces of an application, as the picker lists them: those
/// joined and not left or succeeded, with the person's name for each.
fn spaces_of_application(d: &Daemon, root: &[u8; 32]) -> Vec<(SpaceId, String)> {
    let core = d.core();
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let mut out: Vec<(SpaceId, String)> = core
        .spaces
        .iter()
        .filter_map(|(id, h)| {
            let sp = h.space.as_ref()?;
            let ok = sp.profile() == Profile::Named(*root)
                && core.is_joined(id)
                && !core.is_superseded(id)
                && !sp.has_left(&me);
            ok.then(|| (*id, local_name(&core, id)))
        })
        .collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    out
}

/// `approve`: asks the person which of their spaces of an application the
/// program implements to approve for it (D105). A program from before
/// this, which sends only `family` (argument 1), is asked nothing and
/// answered nothing.
async fn approve(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    if rec.get(3).is_none() {
        return Ok(Record::new());
    }
    let root = root_given(conn, rec, 3)?;
    let change = rec.get(2).and_then(Value::as_bool).unwrap_or(false);
    let had = approved(d, &conn.program);
    // those not yet approved as asked
    let spaces: Vec<(SpaceId, String)> = spaces_of_application(d, &root)
        .into_iter()
        .filter(|(id, _)| !had.get(id).is_some_and(|c| *c || !change))
        .collect();
    if spaces.is_empty() {
        return Ok(Record::new());
    }
    let t = a_title(&title(conn, &root));
    let names: Vec<String> = spaces
        .iter()
        .map(|(_, n)| {
            if n.is_empty() {
                "(unnamed)".into()
            } else {
                n.clone()
            }
        })
        .collect();
    let what = match change {
        true => format!(
            "{} wants to see and change {t}: {}. Only the one you pick.{}",
            conn.named,
            names.join(", "),
            caveat(conn)
        ),
        false => format!(
            "{} wants to see {t}: {}. Only the one you pick.{}",
            conn.named,
            names.join(", "),
            caveat(conn)
        ),
    };
    let asks = Asks::Space {
        root,
        change,
        spaces: spaces.clone(),
    };
    let said = d.apps.ask(d, &conn.program, &conn.named, asks, what).await;
    let picked = said.space.filter(|p| spaces.iter().any(|(id, _)| id == p));
    let Some(space) = picked.filter(|_| said.yes) else {
        return Ok(Record::new());
    };
    record_approval(d, &conn.program, &conn.named, space, change)?;
    Ok(Record::new().with(
        2,
        Record::new()
            .with_opt(2, change.then_some(true))
            .with(3, space_handle(d, &conn.program, &space)),
    ))
}

async fn new_space(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let root = root_given(conn, rec, 1)?;
    let name = text_arg(rec, 2, "a name")?.trim().to_owned();
    if name.is_empty() || name.contains('\n') {
        return Err(no(err::FAILED, "a space's name is one line, not empty"));
    }
    // asked every time: the yes approves this new space, and no other
    let t = a_title(&title(conn, &root));
    let what = format!(
        "{} wants to start {t}: {name}. It will be able to see and change it, and no other.{}",
        conn.named,
        caveat(conn)
    );
    let asks = Asks::NewSpace {
        root,
        name: name.clone(),
    };
    if !d
        .apps
        .ask(d, &conn.program, &conn.named, asks, what)
        .await
        .yes
    {
        return Err(no(err::NOT_APPROVED, "the person said no"));
    }
    let doc = conn.family()?.document(&root).expect("given").clone();
    let genesis = vec![SpaceOp::from_record(application::document_node(&doc))];
    let id = d.core().create_app_space(root, genesis)?;
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::create_space(&id, &name)])?;
    record_approval(d, &conn.program, &conn.named, id, true)?;
    d.bump();
    Ok(Record::new().with(2, space_handle(d, &conn.program, &id)))
}

/// The person's name for a space: the account's.
fn local_name(core: &Core, id: &SpaceId) -> String {
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return String::new();
    };
    account::spaces(acc.state())
        .into_iter()
        .filter(|s| s.space == *id && !s.declined)
        .map(|s| s.name)
        .find(|n| !n.is_empty())
        .unwrap_or_default()
}

fn spaces(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    conn.family()?;
    let all = visible(d, &conn.program);
    let items: Vec<Value> = {
        let core = d.core();
        all.iter()
            .map(|(id, root, change)| {
                let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
                let owner = sp.and_then(|sp| {
                    sp.members()
                        .iter()
                        .find(|m| m.role == cardinal_space::group::OWNER)
                        .map(|m| m.identity)
                });
                Value::Record(
                    Record::new()
                        .with(1, space_handle(d, &conn.program, id))
                        .with(2, local_name(&core, id))
                        .with(3, *root)
                        .with_opt(4, owner.map(|o| member_handle(d, &conn.program, id, &o)))
                        .with_opt(5, change.then_some(true)),
                )
            })
            .collect()
    };
    let (items, more, next) = page(items, rec, 1, 2)?;
    Ok(Record::new()
        .with(2, Value::List(items))
        .with_opt(3, more.then_some(true))
        .with_opt(4, more.then_some(next)))
}

fn role_name(role: u64) -> &'static str {
    match role {
        cardinal_space::group::OWNER => "owner",
        cardinal_space::group::ADMIN => "admin",
        cardinal_space::group::WRITER => "writer",
        _ => "reader",
    }
}

/// The members of a space, as the program is given them.
fn member_list(d: &Daemon, program: &str, id: &SpaceId) -> Vec<Value> {
    let me_name = crate::names::my_name(d);
    let core = d.core();
    let me = core.me();
    let contacts = core.contacts();
    let Some(sp) = core.spaces.get(id).and_then(|h| h.space.as_ref()) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in sp.members() {
        if !seen.insert(m.identity) {
            continue;
        }
        let you = Some(m.identity) == me;
        let name = if you {
            me_name.clone()
        } else {
            contacts
                .iter()
                .find(|c| c.identity == m.identity)
                .map(|c| match c.petname.is_empty() {
                    false => c.petname.clone(),
                    true => c.suggested.clone().unwrap_or_default(),
                })
                .unwrap_or_default()
        };
        let role = sp.role_of(&m.identity).unwrap_or(m.role);
        out.push(Value::Record(
            Record::new()
                .with(1, member_handle(d, program, id, &m.identity))
                .with(2, name)
                .with(3, role_name(role))
                .with_opt(4, you.then_some(true))
                .with_opt(5, sp.has_left(&m.identity).then_some(true)),
        ));
    }
    out
}

fn members(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let items = member_list(d, &conn.program, &id);
    let (items, more, next) = page(items, rec, 2, 3)?;
    Ok(Record::new()
        .with(2, Value::List(items))
        .with_opt(3, more.then_some(true))
        .with_opt(4, more.then_some(next)))
}

/// The nodes the entries named or made, with what is beneath those they
/// deleted or restored.
fn touched(sp: &Space, entries: &[EntryId]) -> HashSet<NodeId> {
    let st = sp.state();
    let mut out = HashSet::new();
    let mut below = Vec::new();
    for e in entries {
        let Some(entry) = sp.entry(e) else { continue };
        for (i, op) in entry.ops().iter().enumerate() {
            match op.body() {
                SpaceOpBody::Create { .. } => {
                    out.insert(derived_id(e, i));
                }
                SpaceOpBody::Set { node, .. } | SpaceOpBody::Move { node, .. } => {
                    out.insert(*node);
                }
                SpaceOpBody::Delete { node, .. } | SpaceOpBody::Restore { node } => {
                    out.insert(*node);
                    below.push(*node);
                }
                _ => {}
            }
        }
    }
    while let Some(n) = below.pop() {
        for c in st.children(&n) {
            if out.insert(c.id) {
                below.push(c.id);
            }
        }
    }
    out
}

/// A value of the space as the program is given it (`apps.md`, Values):
/// one of the type its field is declared with, members and files as
/// handles. `None`, withheld, when no document says the field's type, or
/// the value is not of it: a program never sees a member's identity or a
/// file's keys as they are.
fn given(
    f: Option<&FieldDef>,
    v: &Value,
    member: &dyn Fn(&[u8; 32]) -> [u8; 16],
    file: &mut dyn FnMut(&Record) -> [u8; 16],
) -> Option<Value> {
    let f = f.filter(|f| f.holds(v))?;
    let mut one = |x: &Value| -> Option<Value> {
        match f.ty {
            Type::Member => {
                let who: [u8; 32] = x.as_bytes()?.try_into().ok()?;
                Some(Value::from(member(&who)))
            }
            Type::File => Some(Value::from(file(x.as_record()?))),
            _ => Some(x.clone()),
        }
    };
    match (f.ty, f.list) {
        (Type::Member | Type::File, true) => {
            let items = v.as_list()?.iter().map(&mut one);
            Some(Value::List(items.collect::<Option<_>>()?))
        }
        (Type::Member | Type::File, false) => one(v),
        _ => Some(v.clone()),
    }
}

/// [`given`], with this device's handles for `conn`.
fn outward(
    d: &Daemon,
    conn: &Conn,
    space: &SpaceId,
    f: Option<&FieldDef>,
    v: &Value,
) -> Option<Value> {
    let member = |who: &[u8; 32]| member_handle(d, &conn.program, space, who);
    let mut file = |r: &Record| {
        let h = file_handle(d, &conn.program, space, r);
        lock(&d.apps.files).keep(h, *space, r.clone(), conn.id);
        h
    };
    given(f, v, &member, &mut file)
}

/// The kinds the space's own application document declares, as the space
/// names them, from its document node. A document of another application
/// says nothing here.
fn held_kinds(st: &cardinal_space::State, root: &[u8; 32]) -> HashMap<NodeKind, KindDef> {
    let mut out = HashMap::new();
    for doc in application::documents_in(st) {
        if doc.name != *root {
            continue;
        }
        for k in &doc.kinds {
            out.entry(doc.node_kind(k.kind))
                .or_insert_with(|| k.clone());
        }
    }
    out
}

fn nodes(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, _) = space_of(d, conn, rec, 1)?;
    let family = conn.family()?.only(&[root]);
    let parent: Option<NodeId> = match rec.get(2) {
        None => None,
        Some(_) => Some(bytes_arg(rec, 2, "a parent")?),
    };
    let kind = match rec.get(3) {
        None => None,
        Some(v) => Some(match (v.as_uint(), v.as_bytes()) {
            (Some(n), _) => NodeKind::Uint(n),
            (_, Some(b)) => NodeKind::Named(
                b.try_into()
                    .map_err(|_| no(err::MALFORMED, "a kind is a number or 32 bytes"))?,
            ),
            _ => return Err(no(err::MALFORMED, "a kind is a number or 32 bytes")),
        }),
    };
    let since = uint_opt(rec, 4)?;
    let program = &conn.program;
    let (items, seq) = {
        let core = d.core();
        let sp = core
            .spaces
            .get(&id)
            .and_then(|h| h.space.as_ref())
            .ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
        let seq = d.apps.seq(sp);
        let changed = since
            .and_then(|s| d.apps.since(sp, s))
            .map(|e| touched(sp, &e));
        let st = sp.state();
        let held = held_kinds(st, &root);
        let mut all: Vec<&cardinal_space::Node> = st
            .nodes()
            .filter(|n| n.kind != NodeKind::Uint(application::DOCUMENT_NODE))
            .filter(|n| parent.is_none_or(|p| n.parent == p))
            .filter(|n| kind.is_none_or(|k| n.kind == k))
            .filter(|n| match &changed {
                Some(c) => c.contains(&n.id),
                None => st.is_visible(&n.id),
            })
            .collect();
        all.sort_by_key(|n| (n.created, n.id));
        let items: Vec<Value> = all
            .into_iter()
            .map(|n| {
                // Typed by the program's documents, or else by those the
                // space holds.
                let def = family
                    .known(&n.kind)
                    .map(|k| &k.def)
                    .or_else(|| held.get(&n.kind));
                let mut fields = Vec::new();
                for (key, values) in &n.fields {
                    if *key == application::AUTHOR_OWNED {
                        continue;
                    }
                    let ty = def.and_then(|k| k.field(*key));
                    let set: Vec<_> = values
                        .iter()
                        .filter_map(|v| v.value.as_ref().map(|x| (v.entry, x)))
                        .collect();
                    // a value withheld is marked so, with nothing in its place
                    let f = match set.as_slice() {
                        [] => continue,
                        [(_, v)] => match outward(d, conn, &id, ty, v) {
                            Some(v) => Record::new().with(1, *key).with(2, v),
                            None => Record::new().with(1, *key).with(4, true),
                        },
                        many => {
                            let versions = many.iter().map(|(e, v)| {
                                let by = sp
                                    .entry(e)
                                    .map(|e| member_handle(d, program, &id, &e.author()));
                                let v = outward(d, conn, &id, ty, v);
                                Value::Record(
                                    Record::new()
                                        .with_opt(3, v.is_none().then_some(true))
                                        .with_opt(1, v)
                                        .with_opt(2, by),
                                )
                            });
                            Record::new()
                                .with(1, *key)
                                .with(3, Value::List(versions.collect()))
                        }
                    };
                    fields.push(Value::Record(f));
                }
                let deleted = !st.is_visible(&n.id);
                Value::Record(
                    Record::new()
                        .with(1, n.id)
                        .with(2, n.kind.to_value())
                        .with(3, n.parent)
                        .with(4, n.name.as_str())
                        .with(5, Value::List(fields))
                        .with_opt(6, family.fits(st, n).then_some(true))
                        .with_opt(7, deleted.then_some(true))
                        .with(8, member_handle(d, program, &id, &n.creator))
                        .with_opt(9, n.created),
                )
            })
            .collect();
        (items, seq)
    };
    let (items, more, next) = page(items, rec, 5, 6)?;
    Ok(Record::new()
        .with(2, Value::List(items))
        .with(3, seq)
        .with_opt(4, more.then_some(true))
        .with_opt(5, more.then_some(next)))
}

/// A value the program wrote, as the space holds it: handles of members
/// and files turned back into what they name.
fn inward(
    d: &Daemon,
    program: &str,
    space: &SpaceId,
    sp: &Space,
    ty: Option<(Type, bool)>,
    v: &Value,
) -> Result<Value, String> {
    let one = |t: Type, v: &Value| -> Result<Value, String> {
        let h: Option<[u8; 16]> = v.as_bytes().and_then(|b| b.try_into().ok());
        match t {
            Type::Member => {
                let h = h.ok_or("a member is given by its handle")?;
                sp.members()
                    .iter()
                    .find(|m| member_handle(d, program, space, &m.identity) == h)
                    .map(|m| Value::from(m.identity))
                    .ok_or_else(|| "no member of the space has that handle".into())
            }
            Type::File => {
                let h = h.ok_or("a file is given by its handle")?;
                let files = lock(&d.apps.files);
                match files.get(&h, space) {
                    Some(r) => Ok(Value::Record(r.clone())),
                    None => Err("no file of the space has that handle".into()),
                }
            }
            _ => Ok(v.clone()),
        }
    };
    match ty {
        Some((t @ (Type::Member | Type::File), false)) => one(t, v),
        Some((t @ (Type::Member | Type::File), true)) => match v.as_list() {
            Some(items) => Ok(Value::List(
                items.iter().map(|x| one(t, x)).collect::<Result<_, _>>()?,
            )),
            None => Ok(v.clone()),
        },
        _ => Ok(v.clone()),
    }
}

fn write(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let family = conn.family()?.only(&[root]);
    let ops: Vec<Record> = rec
        .get(2)
        .and_then(Value::as_list)
        .ok_or_else(|| no(err::MALFORMED, "ops are a list of records"))?
        .iter()
        .map(|v| {
            v.as_record()
                .cloned()
                .ok_or_else(|| no(err::MALFORMED, "an op is a record"))
        })
        .collect::<Result<_, _>>()?;
    if ops.is_empty() {
        return Err(no(err::FAILED, "a write has one op at least"));
    }
    let program = &conn.program;
    let refused = |at: usize, why: String| No {
        code: err::REFUSED,
        why,
        at: Some(at),
    };
    let written = {
        let mut core = d.core();
        let me = core
            .me()
            .ok_or_else(|| no(err::FAILED, "this device has no identity yet"))?;
        let checked = {
            let sp = core
                .spaces
                .get(&id)
                .and_then(|h| h.space.as_ref())
                .ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
            // members and files back from their handles
            let mut inside = Vec::new();
            for (at, op) in ops.iter().enumerate() {
                let mut op = op.clone();
                match op.get(0).and_then(Value::as_uint) {
                    Some(32) => {
                        let kind = op.get(1).and_then(|v| match (v.as_uint(), v.as_bytes()) {
                            (Some(n), _) => Some(NodeKind::Uint(n)),
                            (_, Some(b)) => b.try_into().ok().map(NodeKind::Named),
                            _ => None,
                        });
                        let def = kind.and_then(|k| family.known(&k)).map(|k| k.def.clone());
                        if let (Some(def), Some(fields)) =
                            (def, op.get(4).and_then(Value::as_record).cloned())
                        {
                            let mut out = Record::new();
                            for (k, v) in fields.iter() {
                                let ty = def.field(*k).map(|f| (f.ty, f.list));
                                out.insert(
                                    *k,
                                    inward(d, program, &id, sp, ty, v)
                                        .map_err(|e| refused(at, e))?,
                                );
                            }
                            op.insert(4, out);
                        }
                    }
                    Some(33) => {
                        let node: Option<NodeId> = op
                            .get(1)
                            .and_then(Value::as_bytes)
                            .and_then(|b| b.try_into().ok());
                        let n = node.and_then(|n| sp.state().node(&n));
                        let def = n.and_then(|n| family.known(&n.kind)).map(|k| k.def.clone());
                        let key = op.get(2).and_then(Value::as_uint);
                        if let (Some(def), Some(key), Some(v)) = (def, key, op.get(3).cloned()) {
                            let ty = def.field(key).map(|f| (f.ty, f.list));
                            op.insert(
                                3,
                                inward(d, program, &id, sp, ty, &v).map_err(|e| refused(at, e))?,
                            );
                        }
                    }
                    _ => {}
                }
                inside.push(op);
            }
            application::check(&family, sp.state(), &me, &inside)
                .map_err(|r| refused(r.at, r.why))?
        };
        let ops: Vec<SpaceOp> = checked.into_iter().map(SpaceOp::from_record).collect();
        core.write_entry(&id, ops)?
    };
    let (entry, bytes) = written;
    d.push(&id, vec![bytes]);
    d.bump();
    let made: Vec<Value> = ops
        .iter()
        .enumerate()
        .filter(|(_, op)| op.get(0).and_then(Value::as_uint) == Some(32))
        .map(|(i, _)| Value::from(derived_id(&entry, i)))
        .collect();
    Ok(Record::new().with(2, Value::List(made)).with(3, "waiting"))
}

/// The key content is stored under in a space now.
fn secret(d: &Daemon, space: &SpaceId) -> anyhow::Result<cardinal_blob::ConvergenceSecret> {
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
    let key = sp.current_epoch().and_then(|e| sp.keyring().get(&e));
    let key = key.ok_or_else(|| anyhow::anyhow!("that space has no key yet"))?;
    Ok(cardinal_blob::ConvergenceSecret::from_epoch_key(
        key.bytes(),
    ))
}

async fn file_put(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let from = std::path::PathBuf::from(text_arg(rec, 2, "from")?);
    let secret = secret(d, &id)?;
    let dd = d.clone();
    let blob = tokio::task::spawn_blocking(move || -> anyhow::Result<cardinal_blob::BlobRef> {
        let mut f = std::fs::File::open(&from)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", from.display()))?;
        anyhow::ensure!(f.metadata()?.is_file(), "{} is not a file", from.display());
        let mut w = cardinal_blob::BlobWriter::new(&secret, &*dd.store);
        std::io::copy(&mut f, &mut w)?;
        Ok(w.finish()?.0)
    })
    .await
    .map_err(failed)??;
    let r = blob.to_record();
    let h = file_handle(d, &conn.program, &id, &r);
    lock(&d.apps.files).keep(h, id, r, conn.id);
    Ok(Record::new().with(2, h).with(3, blob.size))
}

async fn file_get(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let h: [u8; 16] = bytes_arg(rec, 2, "a file")?;
    let to = std::path::PathBuf::from(text_arg(rec, 3, "to")?);
    let blob = {
        let files = lock(&d.apps.files);
        match files.get(&h, &id) {
            Some(r) => r.clone(),
            None => {
                return Err(no(
                    err::FAILED,
                    "no file of that space has that handle: list its nodes first",
                ))
            }
        }
    };
    let blob = cardinal_blob::BlobRef::from_record(&blob)
        .map_err(|_| no(err::FAILED, "that file cannot be read"))?;
    let members: Vec<[u8; 32]> = {
        let core = d.core();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        sp.map(|sp| sp.present()).unwrap_or_default()
    };
    let in_touch = d.people_in_touch();
    let from: Vec<[u8; 32]> = members
        .into_iter()
        .filter(|w| in_touch.contains(w))
        .collect();
    let mut last = anyhow::anyhow!("nobody who has it is in touch right now");
    for who in from.into_iter().map(Some).chain([None]) {
        let (dd, written) = (d.clone(), to.clone());
        let got = tokio::task::spawn_blocking(move || -> anyhow::Result<u64> {
            let fetch = match who {
                Some(w) => crate::fetch::Fetcher::from_contact(&dd, Priority::Interactive, w),
                None => crate::fetch::Fetcher::new(&dd, Priority::Interactive),
            };
            let mut reader = cardinal_blob::BlobReader::new(&*dd.store, &fetch, blob);
            crate::contacts::write_new(&written, |out| crate::contacts::write_out(&mut reader, out))
        })
        .await
        .map_err(failed)?;
        match got {
            Ok(size) => return Ok(Record::new().with(2, size)),
            Err(e) => last = e,
        }
    }
    Err(failed(last))
}

async fn share(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let (shared, role) = conn
        .family()?
        .document(&root)
        .and_then(|doc| doc.sharing)
        .unwrap_or((false, 0));
    if !shared {
        return Err(no(
            err::FAILED,
            "a space of this application has no members but its owner",
        ));
    }
    {
        let core = d.core();
        let me = core
            .me()
            .ok_or_else(|| no(err::FAILED, "this device has no identity yet"))?;
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let mine = sp.and_then(|sp| sp.role_of(&me)).unwrap_or(0);
        if mine < cardinal_space::group::ADMIN {
            return Err(no(err::FAILED, "only its owner or an admin shares a space"));
        }
    }
    let name = local_name(&d.core(), &id);
    let what = format!(
        "{} wants to share {name}. Choose whom to share it with: they can {} unless you say otherwise.",
        conn.named,
        if role >= 1 { "see and change it" } else { "see it" }
    );
    let said = d
        .apps
        .ask(
            d,
            &conn.program,
            &conn.named,
            Asks::Share { space: id, role },
            what,
        )
        .await;
    if said.yes && !said.people.is_empty() {
        let role = said.role.unwrap_or(role);
        let theirs: Vec<_> = said
            .people
            .iter()
            .map(|p| crate::contacts::listed(d, p))
            .collect::<anyhow::Result<_>>()?;
        let ids: Vec<[u8; 32]> = theirs.iter().map(|c| c.identity).collect();
        let bytes = d.core().add_to_space(&id, &ids, role)?;
        d.push(&id, vec![bytes]);
        for c in &theirs {
            let op = cardinal_space::group::create_offer_of(&id, &name, Profile::Named(root));
            d.write_and_push(&c.space, vec![op])?;
        }
        d.bump();
    }
    Ok(Record::new().with(2, Value::List(member_list(d, &conn.program, &id))))
}

/// Tells the program whenever a space it may see changed, with the
/// space's sequence number, each one at the start.
async fn watch(d: &Arc<Daemon>, conn: &Conn, mut r: Reader, mut w: Writer) {
    let mut changed = d.changed.subscribe();
    let mut stopping = d.stopping.subscribe();
    let mut told: HashMap<SpaceId, u64> = HashMap::new();
    loop {
        changed.borrow_and_update();
        let now: Vec<(SpaceId, u64)> = {
            let visible = visible(d, &conn.program);
            let core = d.core();
            visible
                .iter()
                .filter_map(|(id, _, _)| {
                    let sp = core.spaces.get(id)?.space.as_ref()?;
                    Some((*id, d.apps.seq(sp)))
                })
                .collect()
        };
        for (id, seq) in now {
            if told.get(&id) == Some(&seq) {
                continue;
            }
            let ev = Record::new()
                .with(0, 1u64)
                .with(1, space_handle(d, &conn.program, &id))
                .with(2, seq);
            if w.send(&ev.encode()).await.is_err() {
                return;
            }
            told.insert(id, seq);
        }
        tokio::select! {
            c = changed.changed() => if c.is_err() { return },
            _ = stopping.changed() => return,
            m = r.recv() => match m {
                Ok(Some(_)) => {}
                _ => return,
            },
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

// ---- The person's side (`interface.md`, numbers 220 to 229) ----

/// A question waiting for the person, as a program's connection leaves
/// one: for tests, which have no program to ask.
#[cfg(test)]
pub(crate) fn ask_for_test(
    d: &Daemon,
    program: &str,
    named: &str,
    asks: Asks,
    what: &str,
) -> oneshot::Receiver<Said> {
    let (tx, rx) = oneshot::channel();
    let mut q = lock(&d.apps.questions);
    let id = q.0;
    q.0 += 1;
    q.1.push(Question {
        id,
        program: program.into(),
        named: named.into(),
        asks,
        what: what.into(),
        answer: Some(tx),
    });
    rx
}

fn asks_name(a: &Asks) -> &'static str {
    match a {
        Asks::Space { .. } => "space",
        Asks::NewSpace { .. } => "new-space",
        Asks::Share { .. } => "share",
    }
}

/// `app-questions`: what programs ask the person, waiting.
pub fn questions(d: &Daemon) -> Vec<crate::api::AppQuestion> {
    let mut q = lock(&d.apps.questions);
    q.1.retain(|q| q.answer.as_ref().is_some_and(|a| !a.is_closed()));
    q.1.iter()
        .map(|q| {
            let role = match q.asks {
                Asks::Share { role, .. } => Some(role_name(role).into()),
                _ => None,
            };
            let spaces = match &q.asks {
                Asks::Space { spaces, .. } => Some(
                    spaces
                        .iter()
                        .map(|(id, name)| crate::api::AppSpace {
                            name: name.clone(),
                            space: *id,
                        })
                        .collect(),
                ),
                _ => None,
            };
            crate::api::AppQuestion {
                asks: asks_name(&q.asks).into(),
                id: q.id,
                name: q.named.clone(),
                program: q.program.clone(),
                role,
                what: q.what.clone(),
                spaces,
            }
        })
        .collect()
}

/// `app-questions`: what programs ask the person, waiting.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn questions_by_name(d: &Daemon) -> Json {
    let mut q = lock(&d.apps.questions);
    q.1.retain(|q| q.answer.as_ref().is_some_and(|a| !a.is_closed()));
    let all: Vec<Json> =
        q.1.iter()
            .map(|q| {
                let role = match q.asks {
                    Asks::Share { role, .. } => Some(role_name(role)),
                    _ => None,
                };
                let spaces = match &q.asks {
                    Asks::Space { spaces, .. } => Some(
                        spaces
                            .iter()
                            .map(|(id, name)| json!({"name": name, "space": hex::encode(id)}))
                            .collect::<Vec<_>>(),
                    ),
                    _ => None,
                };
                json!({"id": q.id, "program": q.program, "name": q.named, "what": q.what,
                   "asks": asks_name(&q.asks), "role": role, "spaces": spaces})
            })
            .collect();
    json!({"questions": all})
}

/// `app-answer`: the person's answer to a question.
pub fn answer(d: &Daemon, a: &crate::api::AppAnswerArgs) -> anyhow::Result<crate::api::Done> {
    let id = a.id.ok_or_else(|| anyhow::anyhow!("missing argument id"))?;
    let yes = a.yes == Some(true);
    // as the window gives them: text as typed, an id given as bytes in hex
    let people: Vec<String> = a
        .people
        .iter()
        .flatten()
        .map(|p| match p {
            crate::api::typed::Reference::Typed(t) => t.clone(),
            crate::api::typed::Reference::Id(b) => hex::encode(b),
        })
        .collect();
    let role = match a.role.as_deref() {
        None | Some("") => None,
        Some("reader") => Some(cardinal_space::group::READER),
        Some("writer") => Some(cardinal_space::group::WRITER),
        Some(r) => anyhow::bail!("a role is reader or writer, not {r}"),
    };
    let space = match &a.space {
        None => None,
        Some(crate::api::typed::Reference::Id(b)) => Some(
            <[u8; 32]>::try_from(&b[..])
                .map_err(|_| anyhow::anyhow!("a space is its 32-byte id"))?,
        ),
        Some(crate::api::typed::Reference::Typed(t)) => Some(
            hex::decode(t)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| anyhow::anyhow!("a space is its id, in hex"))?,
        ),
    };
    let tx = take_answer(d, id, yes, !people.is_empty(), &space)?;
    if let Some((tx, space)) = tx {
        let _ = tx.send(Said {
            yes,
            people,
            role,
            space,
        });
    }
    d.bump();
    Ok(crate::api::Done {})
}

/// `app-answer`: the person's answer to a question.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn answer_by_name(d: &Daemon, req: &Json) -> anyhow::Result<Json> {
    let id = req["id"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing argument id"))?;
    let yes = req["yes"].as_bool() == Some(true);
    let people: Vec<String> = req["people"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(|s| crate::api::id_hex(s).to_owned()))
        .collect();
    let role = match req["role"].as_str() {
        None | Some("") => None,
        Some("reader") => Some(cardinal_space::group::READER),
        Some("writer") => Some(cardinal_space::group::WRITER),
        Some(r) => anyhow::bail!("a role is reader or writer, not {r}"),
    };
    let space = match req["space"].as_str() {
        None => None,
        Some(t) => Some(
            hex::decode(t)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| anyhow::anyhow!("a space is its id, in hex"))?,
        ),
    };
    let tx = take_answer(d, id, yes, !people.is_empty(), &space)?;
    if let Some((tx, space)) = tx {
        let _ = tx.send(Said {
            yes,
            people,
            role,
            space,
        });
    }
    d.bump();
    Ok(json!({}))
}

/// Takes the waiting question `id` for its answer, checking the answer
/// fits it: a share says whom to; a yes to a space says which, one of
/// those listed, unless only one was. Gives where to send the answer, and
/// the space picked.
#[allow(clippy::type_complexity)]
fn take_answer(
    d: &Daemon,
    id: u64,
    yes: bool,
    people: bool,
    space: &Option<SpaceId>,
) -> anyhow::Result<Option<(oneshot::Sender<Said>, Option<SpaceId>)>> {
    let mut q = lock(&d.apps.questions);
    let at = q.1.iter().position(|q| q.id == id);
    let at = at.ok_or_else(|| anyhow::anyhow!("no question {id} is waiting"))?;
    let mut picked = None;
    match &q.1[at].asks {
        Asks::Share { .. } => {
            anyhow::ensure!(!yes || people, "say whom to share it with");
        }
        Asks::Space { spaces, .. } if yes => {
            picked = match space {
                Some(s) => {
                    anyhow::ensure!(
                        spaces.iter().any(|(id, _)| id == s),
                        "that space is not one this question lists"
                    );
                    Some(*s)
                }
                // a window from before, which shows no picker: a yes is to
                // the one space listed, where there is only one
                None if spaces.len() == 1 => Some(spaces[0].0),
                None => anyhow::bail!("say which space, of those listed"),
            };
        }
        _ => {}
    }
    let q = q.1.remove(at);
    Ok(q.answer.map(|tx| (tx, picked)))
}

/// What an approval covers, in words: the person's name for its space, or
/// that it covers nothing, as one made before approvals were for one space
/// does (D105). Gives the space where one held has that id.
fn covers(core: &Core, a: &Approval) -> (String, Option<SpaceId>) {
    if core.spaces.contains_key(&a.space) {
        let name = local_name(core, &a.space);
        let name = if name.is_empty() {
            hex::encode(&a.space[..8])
        } else {
            name
        };
        return (name, Some(a.space));
    }
    (
        "nothing: it was made for every space of an application, and covers none now".into(),
        None,
    )
}

/// `approvals`: every approval of the person's, on every device.
pub fn list_approvals(d: &Daemon) -> Vec<crate::api::ApprovalShown> {
    let core = d.core();
    let acc = core.account().and_then(|a| a.space.as_ref());
    let me = d.keys.key();
    approvals(&core)
        .into_iter()
        .map(|a| {
            let device = acc.and_then(|s| account::device_name(s.state(), &a.device));
            let (covers, space) = covers(&core, &a);
            crate::api::ApprovalShown {
                change: a.change,
                covers,
                device,
                id: a.node,
                name: a.named,
                program: a.program,
                revoked: a.revoked,
                this_device: a.device == me,
                space,
            }
        })
        .collect()
}

/// `approvals`: every approval of the person's, on every device.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_approvals_by_name(d: &Daemon) -> Json {
    let core = d.core();
    let acc = core.account().and_then(|a| a.space.as_ref());
    let me = d.keys.key();
    let all: Vec<Json> = approvals(&core)
        .into_iter()
        .map(|a| {
            let device = acc.and_then(|s| account::device_name(s.state(), &a.device));
            let (covers, space) = covers(&core, &a);
            json!({"id": hex::encode(a.node), "device": device, "program": a.program, "name": a.named,
                   "covers": covers, "change": a.change,
                   "revoked": a.revoked, "this_device": a.device == me,
                   "space": space.map(hex::encode)})
        })
        .collect();
    json!({"approvals": all})
}

/// `approval-revoke`: sets an approval's field 6.
pub fn revoke(d: &Arc<Daemon>, id: crate::api::Ref<'_>) -> anyhow::Result<crate::api::Done> {
    // the start of its id in hex, as the way by name read it, given as
    // bytes too (DEVIATIONS.md, Old oddities kept)
    let id = match id {
        crate::api::Ref::Typed(t) => t.to_ascii_lowercase(),
        crate::api::Ref::Id(b) => b.hex().to_ascii_lowercase(),
    };
    let (account, node) = {
        let core = d.core();
        let found: Vec<NodeId> = approvals(&core)
            .into_iter()
            .map(|a| a.node)
            .filter(|n| !id.is_empty() && hex::encode(n).starts_with(&id))
            .collect();
        let node = match found[..] {
            [one] => one,
            [] => anyhow::bail!("there is no approval {id}"),
            _ => anyhow::bail!("more than one approval starts with {id}"),
        };
        let account = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        (account, node)
    };
    d.write_and_push(&account, vec![account::set_field(node, 6, true)])?;
    Ok(crate::api::Done {})
}

/// `approval-revoke`: sets an approval's field 6.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn revoke_by_name(d: &Arc<Daemon>, id: &str) -> anyhow::Result<Json> {
    let id = crate::api::id_hex(id).to_ascii_lowercase();
    let (account, node) = {
        let core = d.core();
        let found: Vec<NodeId> = approvals(&core)
            .into_iter()
            .map(|a| a.node)
            .filter(|n| !id.is_empty() && hex::encode(n).starts_with(&id))
            .collect();
        let node = match found[..] {
            [one] => one,
            [] => anyhow::bail!("there is no approval {id}"),
            _ => anyhow::bail!("more than one approval starts with {id}"),
        };
        let account = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        (account, node)
    };
    d.write_and_push(&account, vec![account::set_field(node, 6, true)])?;
    Ok(json!({}))
}

/// A space offered: its id, the name it was offered by, who offered it,
/// and its application's title and sentence where the space says them.
type Offered = (SpaceId, String, String, Option<(String, String)>);

/// The spaces of applications offered to this person and not yet taken:
/// (space, name, from, the application's title and sentence).
fn offers(core: &Core) -> Vec<Offered> {
    let declined = core.declined();
    let mut out: Vec<Offered> = Vec::new();
    for c in core.contacts().into_iter().filter(|c| !c.refused) {
        for o in core.offers_from(&c.identity) {
            let Some(sp) = core.spaces.get(&o.space).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            let Profile::Named(root) = sp.profile() else {
                continue;
            };
            if core.is_joined(&o.space)
                || declined.contains(&o.space)
                || out.iter().any(|x| x.0 == o.space)
            {
                continue;
            }
            let doc = application::documents_in(sp.state())
                .into_iter()
                .find(|d| d.name == root)
                .map(|d| (d.title, d.sentence));
            let from = if c.petname.is_empty() {
                c.suggested.clone().unwrap_or_default()
            } else {
                c.petname.clone()
            };
            out.push((o.space, o.name, from, doc));
        }
    }
    out
}

/// `app-offers`: spaces of applications offered to this person.
pub fn list_offers(d: &Daemon) -> Vec<crate::api::AppOffer> {
    offers(&d.core())
        .into_iter()
        .map(|(id, name, from, doc)| {
            let (application, sentence) = doc.unzip();
            crate::api::AppOffer {
                application,
                from,
                name,
                sentence,
                space: id,
            }
        })
        .collect()
}

/// `app-offers`: spaces of applications offered to this person.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_offers_by_name(d: &Daemon) -> Json {
    let all: Vec<Json> = offers(&d.core())
        .into_iter()
        .map(|(id, name, from, doc)| {
            let (app, sentence) = doc.unzip();
            json!({"space": hex::encode(id), "name": name, "from": from,
                   "application": app, "sentence": sentence})
        })
        .collect();
    json!({"offers": all})
}

/// `app-join`: the person takes a space offered them; it is kept in the
/// account, as a group joined with nothing to say there is (D75).
pub fn join(
    d: &Arc<Daemon>,
    space: crate::api::Ref<'_>,
) -> anyhow::Result<crate::api::AppJoinReply> {
    // The start of its id in hex, given as bytes too, or its name; an id
    // given as bytes is named NUL first, as the way by name held it
    // (DEVIATIONS.md, Old oddities kept).
    let (s, held) = match space {
        crate::api::Ref::Typed(t) => (t.to_ascii_lowercase(), t.to_owned()),
        crate::api::Ref::Id(b) => (
            b.hex().to_ascii_lowercase(),
            format!("{}{}", crate::api::EXACT, b.hex()),
        ),
    };
    let space = held.as_str();
    let (id, name, account) = {
        let core = d.core();
        let all = offers(&core);
        let found: Vec<_> = all
            .into_iter()
            .filter(|o| (!s.is_empty() && hex::encode(o.0).starts_with(&s)) || o.1 == space)
            .collect();
        let (id, name) = match &found[..] {
            [one] => (one.0, one.1.clone()),
            [] => anyhow::bail!("nothing offered to you is {space}"),
            _ => anyhow::bail!("more than one offer is {space}: give its id"),
        };
        let account = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        (id, name, account)
    };
    d.write_and_push(&account, vec![account::create_space(&id, &name)])?;
    d.bump();
    Ok(crate::api::AppJoinReply { space: id, name })
}

/// `app-join`: the person takes a space offered them; it is kept in the
/// account, as a group joined with nothing to say there is (D75).
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn join_by_name(d: &Arc<Daemon>, space: &str) -> anyhow::Result<Json> {
    let s = crate::api::id_hex(space).to_ascii_lowercase();
    let (id, name, account) = {
        let core = d.core();
        let all = offers(&core);
        let found: Vec<_> = all
            .into_iter()
            .filter(|o| (!s.is_empty() && hex::encode(o.0).starts_with(&s)) || o.1 == space)
            .collect();
        let (id, name) = match &found[..] {
            [one] => (one.0, one.1.clone()),
            [] => anyhow::bail!("nothing offered to you is {space}"),
            _ => anyhow::bail!("more than one offer is {space}: give its id"),
        };
        let account = core
            .account_id()
            .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        (id, name, account)
    };
    d.write_and_push(&account, vec![account::create_space(&id, &name)])?;
    d.bump();
    Ok(json!({"space": hex::encode(id), "name": name}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(ty: Type, list: bool) -> FieldDef {
        FieldDef {
            key: 1,
            name: "f".into(),
            ty,
            list,
        }
    }

    /// Only what a document types is given, members as handles; what no
    /// document types, or is not of its type, is withheld, never raw.
    #[test]
    fn a_value_is_given_only_as_a_document_types_it() {
        let member = |who: &[u8; 32]| -> [u8; 16] { who[..16].try_into().unwrap() };
        let mut file = |_: &Record| -> [u8; 16] { [9; 16] };
        let who = Value::from([7u8; 32]);
        let m = def(Type::Member, false);
        assert_eq!(
            given(Some(&m), &who, &member, &mut file),
            Some(Value::from([7u8; 16]))
        );
        let ms = def(Type::Member, true);
        assert_eq!(
            given(Some(&ms), &Value::list([who.clone()]), &member, &mut file),
            Some(Value::list([Value::from([7u8; 16])]))
        );
        // no document says the type: withheld
        assert_eq!(given(None, &who, &member, &mut file), None);
        assert_eq!(given(None, &Value::from("hi"), &member, &mut file), None);
        // not of its type: withheld, a record of keys above all
        let keys = Value::Record(Record::new().with(1, [1u8; 32]));
        assert_eq!(given(Some(&m), &keys, &member, &mut file), None);
        let f = def(Type::File, false);
        assert_eq!(given(Some(&f), &keys, &member, &mut file), None);
        assert_eq!(given(Some(&ms), &who, &member, &mut file), None);
        // text as it is
        let t = def(Type::Text, false);
        assert_eq!(
            given(Some(&t), &Value::from("hi"), &member, &mut file),
            Some(Value::from("hi"))
        );
    }

    /// A question says "a calendar" of an application called "Calendar",
    /// as the specification's examples do, and leaves a name alone.
    #[test]
    fn a_question_names_an_application_in_lower_case() {
        assert_eq!(a_title("Calendar"), "a calendar");
        assert_eq!(a_title("calendar"), "a calendar");
        assert_eq!(a_title("Event list"), "an event list");
        assert_eq!(a_title("TV guide"), "a TV guide");
        assert_eq!(a_title("WhatsApp"), "a WhatsApp");
        assert_eq!(a_title("iCal"), "an iCal");
        assert_eq!(a_title("Über"), "a über");
        assert!(!UNISOLATED.contains("computer"));
    }

    #[test]
    fn a_program_s_name_is_one_short_line() {
        assert_eq!(plain_name("  Cal\nendar\t\u{7}x  "), "Cal endar x");
        assert_eq!(plain_name(&"a".repeat(500)).chars().count(), MOST_NAMED);
        assert_eq!(
            plain_name(&"é ".repeat(100)).chars().count(),
            MOST_NAMED - 1
        );
        assert_eq!(plain_name("\n\n"), "");
    }

    #[test]
    fn a_program_that_cannot_be_told_is_not_named() {
        assert_eq!(program_of(Peer::default()), None);
        let me = Peer {
            pid: Some(std::process::id()),
            // SAFETY: getuid cannot fail.
            uid: Some(unsafe { libc::getuid() }),
        };
        let named = program_of(me).expect("this process is named");
        assert!(!named.isolated);
        assert_eq!(
            Some(named.name),
            std::env::current_exe()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        );
    }

    /// A name the bridge gives is taken as it is, or refused: never cleaned.
    #[test]
    fn a_platform_name_is_one_line() {
        let ok = "org.example.calendar 3f2a";
        assert_eq!(platform_name(ok), Some(ok));
        for bad in ["", " x", "x ", "a\nb", "a\u{7}b"] {
            assert_eq!(platform_name(bad), None, "{bad:?}");
        }
        assert!(platform_name(&"a".repeat(MOST_PLATFORM_NAME)).is_some());
        assert!(platform_name(&"a".repeat(MOST_PLATFORM_NAME + 1)).is_none());
    }

    /// A yes to a `space` question without `space` approves the one space
    /// listed where only one is, as a window made for api 3 answers, and is
    /// otherwise refused, saying to choose, the question still waiting
    /// (`interface.md`, `app-questions`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_yes_without_a_space_is_to_the_one_listed_or_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let space = |spaces: Vec<(SpaceId, String)>| Asks::Space {
            root: [5; 32],
            change: false,
            spaces,
        };
        let one = ask_for_test(&d, "/p", "P", space(vec![([8; 32], "A".into())]), "q");
        let both = vec![([8; 32], "A".into()), ([9; 32], "B".into())];
        let two = ask_for_test(&d, "/p", "P", space(both), "q");
        let yes = |id: u64, space: Option<SpaceId>| crate::api::AppAnswerArgs {
            id: Some(id),
            yes: Some(true),
            people: None,
            role: None,
            space: space.map(|s| crate::api::typed::Reference::Id(s.to_vec())),
        };
        let ids: Vec<u64> = questions(&d).iter().map(|q| q.id).collect();
        let [first, second] = ids[..] else {
            panic!("two questions: {ids:?}")
        };
        answer(&d, &yes(first, None)).unwrap();
        assert_eq!(one.await.unwrap().space, Some([8; 32]));
        let e = answer(&d, &yes(second, None)).unwrap_err().to_string();
        assert!(e.contains("say which space"), "{e}");
        assert_eq!(questions(&d).len(), 1, "the question still waits");
        let e = answer(&d, &yes(second, Some([7; 32])))
            .unwrap_err()
            .to_string();
        assert!(e.contains("not one this question lists"), "{e}");
        answer(&d, &yes(second, Some([9; 32]))).unwrap();
        let said = two.await.unwrap();
        assert!(said.yes);
        assert_eq!(said.space, Some([9; 32]));
    }

    /// File handles go with the connections that had them, and are bounded.
    #[test]
    fn file_handles_go_with_their_connections() {
        let mut f = Files::default();
        let space = [1; 32];
        let r = Record::new().with(1, 1u64);
        f.keep([1; 16], space, r.clone(), 1);
        f.keep([1; 16], space, r.clone(), 2);
        f.keep([2; 16], space, r.clone(), 2);
        assert!(f.get(&[1; 16], &space).is_some());
        assert!(f.get(&[1; 16], &[2; 32]).is_none());
        f.gone(2);
        assert!(f.get(&[1; 16], &space).is_some());
        assert!(f.get(&[2; 16], &space).is_none());
        f.gone(1);
        assert!(f.by.is_empty() && f.order.is_empty());
        for i in 0..MOST_FILES + 5 {
            let mut h = [0u8; 16];
            h[..8].copy_from_slice(&(i as u64).to_le_bytes());
            f.keep(h, space, r.clone(), 3);
        }
        assert_eq!(f.by.len(), MOST_FILES);
        assert!(f.get(&[0; 16], &space).is_none(), "the oldest went");
    }
}
