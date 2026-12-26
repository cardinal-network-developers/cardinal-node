//! The application interface (`apps.md#the-application-interface`): a
//! second endpoint beside the person's own, for any program. A program
//! gives the application documents it implements, and sees and changes
//! only the spaces of the families the person approved it for, through
//! handles, with what it writes checked against its documents
//! (`profiles.md#applications-normative`) before this device signs it.
//!
//! Approvals are nodes of the account (kind 18), so every device of the
//! person lists them (`approvals.rs`). The person is asked through their
//! window: here a question the person's interface lists (`app-questions`)
//! and answers (`app-answer`), as `cardinal2 approve` does. What a program
//! may have is asked once, for all its applications (D366), the first time
//! it needs a space.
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
//! Where `CARDINAL2_APP_BRIDGE` names a socket (on Android; elsewhere only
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
//!
//! ## The person's own window
//!
//! After `app-window` a connection to the person's own interface speaks this
//! one (D372, [`window`]): its program is [`WINDOW`], which has every space
//! of every application, with no approval. Its handles are the starts of the
//! ids themselves, and what it reads and writes is by the document each space
//! holds, not by those it gave.
//!
//! An isolated program names no file by its path, which the service would
//! open with rights the program has not: it sends the open file with its
//! request (D352; [`file_arg`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Seek;
use std::sync::{Arc, Mutex};

use cardinal_encoding::{Record, Value};
use cardinal_identity::EntryId;
use cardinal_link::Priority;
use cardinal_space::application::{self, Document, Family, FieldDef, KindDef, Type};
use cardinal_space::entry::derived_id;
use cardinal_space::state::{AUTHOR_OWNED_FIELD, MAX_FIELD_KEY};
use cardinal_space::{
    account, looks, relationship, NodeId, NodeKind, Profile, Space, SpaceId, SpaceOp, SpaceOpBody,
    ROOT,
};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};
use tokio::sync::oneshot;

use crate::approvals::{
    accepted_ops, application_of, approvals, given_before, spaces_given, standings, yes_ops,
    Approval, Asked, Covers, Which, Yes, MOST_NOS,
};
use crate::core::{now_ms, Core};
use crate::daemon::Daemon;
use crate::sent_copies::Asked as Copied;
use crate::transport::{Listener, Peer, Reader, Received, Writer, MAX_MESSAGE};

/// The version of this interface: 1, a draft until it is published.
pub const API: u64 = 1;
/// The account's approval kind (`profiles.md#account`).
pub const APPROVAL: u64 = 18;
/// The account's handle key kind (`profiles.md#account`, D319).
pub const HANDLE_KEY: u64 = 22;
/// The journal's `taken for programs` kind (`profiles.md#journal`, D320).
pub const TAKEN: u64 = cardinal_space::journal::TAKEN_FOR_PROGRAMS;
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
    pub const UNSHARE: u64 = 12;
    pub const SET_ROLE: u64 = 13;
    pub const PROPOSE: u64 = 14;
    pub const SEND: u64 = 15;
    pub const HAND_ON: u64 = 16;
    pub const LEAVE: u64 = 17;
    pub const SEND_COPY: u64 = 18;
    pub const RENAME: u64 = 19;
    pub const LOOK: u64 = 20;
    pub const SET_LOOK: u64 = 21;

    /// Every request [`super::request`] takes, as `hello` lists them.
    pub const ALL: [u64; 21] = [
        HELLO, WATCH, APPROVE, NEW_SPACE, SPACES, MEMBERS, NODES, WRITE, FILE_PUT, FILE_GET, SHARE,
        UNSHARE, SET_ROLE, PROPOSE, SEND, HAND_ON, LEAVE, SEND_COPY, RENAME, LOOK, SET_LOOK,
    ];

    /// For the person's own window alone (D385): to a program there are none.
    pub const SORT: u64 = 22;
    pub const SET_SORT: u64 = 23;
}

/// The events of `watch`, by number.
mod event {
    pub const CHANGED: u64 = 1;
    pub const RECEIVED: u64 = 2;
    pub const ENDED: u64 = 3;
    pub const GONE: u64 = 4;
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
    /// May the program keep the person's spaces of these applications, or
    /// see them where it does not ask to `change` them (D366): the one
    /// question, for every application it gave that was not asked before.
    Applications { asked: Vec<Wanted>, change: bool },
    /// Whom to share a space with, and as what; or, where there is one to
    /// send, whom to send a copy instead (D368).
    Share {
        space: SpaceId,
        role: u64,
        copy: Option<Box<Copied>>,
    },
    /// Where to send a copy of a space, or of one thing in it (D368).
    SendCopy(Box<Copied>),
    /// May the member `who`, whom the person calls `name`, be taken out
    /// of the space (D321).
    Unshare {
        space: SpaceId,
        who: [u8; 32],
        name: String,
    },
    /// May the member `who` be made a reader or a writer (D321).
    SetRole {
        space: SpaceId,
        who: [u8; 32],
        name: String,
        role: u64,
    },
    /// May the space be handed to the member `who`, whom the person calls
    /// `name`, the person stepping out of it and keeping nothing of it
    /// (round 1220c).
    HandOn {
        space: SpaceId,
        who: [u8; 32],
        name: String,
    },
    /// May the space be left, or deleted where nobody else is in it (D367).
    Leave { space: SpaceId },
    /// Where to send a message the program prepared, if anywhere (D318):
    /// the conversations and groups it may go to, each with the person's
    /// name for it and whether it is a group.
    Propose(Box<Proposed>),
}

/// An application a program asks for (D366): its document's hash, title and
/// sentence, and the person's spaces of it, each with their name for it
/// and whether the program has it already.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub root: [u8; 32],
    pub title: String,
    pub sentence: String,
    pub spaces: Vec<(SpaceId, String, bool)>,
}

/// A message a program proposes (D318): its text, the kind and fields of
/// the node under it, the files it attaches, by their paths here or, of an
/// isolated program, their names alone (D352), and the conversations and
/// groups the person may pick from.
#[derive(Clone, Debug)]
pub struct Proposed {
    pub text: String,
    pub kind: [u8; 32],
    pub fields: Vec<(u64, Value)>,
    pub files: Vec<String>,
    pub targets: Vec<(SpaceId, String, bool)>,
}

/// The person's answer.
#[derive(Debug, Default)]
pub struct Said {
    pub yes: bool,
    pub people: Vec<String>,
    pub role: Option<u64>,
    /// Of [`Asks::Propose`]: where to.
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
    questions: Mutex<Vec<Question>>,
    /// What this device keeps of asking: the noes, and the questions'
    /// numbers.
    pub(crate) asked: Asked,
    /// Held while a copy is being kept, so that one asked for twice at
    /// once is kept once (D368).
    pub(crate) keeping_copy: tokio::sync::Mutex<()>,
    /// The questions whose copy is being sent.
    sending: Mutex<HashSet<u64>>,
    /// By program: held while the person is asked what it may have, so
    /// that two connections of it do not ask the same at once.
    asking: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    seqs: Mutex<HashMap<SpaceId, Tracker>>,
    /// The files programs were given or put, by handle, while a connection
    /// that had them is open, and at most [`MOST_FILES`].
    files: Mutex<Files>,
    /// The number of the next connection.
    conns: std::sync::atomic::AtomicU64,
    /// What programs elsewhere sent live (D322), as it comes: the space,
    /// who sent it, and what.
    live: tokio::sync::broadcast::Sender<Live>,
    /// The live messages taken in the last [`TAKEN_FOR`], so that one that
    /// comes again, passed on by another member (D325), is taken once.
    taken: Mutex<LiveTaken>,
}

/// How long a live message taken is remembered, against a copy of it
/// passed on by another member.
const TAKEN_FOR: std::time::Duration = std::time::Duration::from_secs(3);

/// Live messages taken lately: by the hash of who sent it, its space and
/// its payload, when, and whether it came passed on.
#[derive(Default)]
struct LiveTaken(HashMap<[u8; 32], (std::time::Instant, bool)>);

impl LiveTaken {
    /// Whether a message of `key` is to be taken: a passed-on copy of one
    /// taken already is not, and nor is a message that came directly after
    /// a copy of it came passed on. Two sent directly are both taken: a
    /// program may send one thing twice.
    fn take(&mut self, key: [u8; 32], passed: bool) -> bool {
        let now = std::time::Instant::now();
        self.0
            .retain(|_, (at, _)| now.duration_since(*at) < TAKEN_FOR);
        let seen = self.0.get(&key).map(|(_, p)| *p);
        let take = match (seen, passed) {
            (None, _) => true,
            (Some(_), true) => false,
            (Some(was_passed), false) => !was_passed,
        };
        if take {
            self.0.insert(key, (now, passed));
        }
        take
    }
}

/// What tells two live messages apart: the sender, the space and the
/// payload.
fn taken_key(from: &[u8; 32], space: &SpaceId, data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("cardinal 2 live message taken");
    h.update(from);
    h.update(space);
    h.update(data);
    *h.finalize().as_bytes()
}

/// A live message that came (D322): the space, its sender's identity, and
/// the program's payload.
pub type Live = (SpaceId, [u8; 32], Vec<u8>);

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

impl Apps {
    /// With what this device kept of asking in `asked`.
    pub fn new(asked: std::path::PathBuf) -> Apps {
        Apps {
            base: now_ms().saturating_mul(1000),
            questions: Mutex::new(Vec::new()),
            asked: Asked::new(Some(asked)),
            keeping_copy: tokio::sync::Mutex::new(()),
            sending: Mutex::new(HashSet::new()),
            asking: Mutex::new(HashMap::new()),
            seqs: Mutex::new(HashMap::new()),
            files: Mutex::new(Files::default()),
            conns: std::sync::atomic::AtomicU64::new(1),
            live: tokio::sync::broadcast::channel(256).0,
            taken: Mutex::new(LiveTaken::default()),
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
                let before = q.len();
                q.retain(|q| q.id != self.2);
                if q.len() != before {
                    drop(q);
                    self.1.bump();
                }
            }
        }
        let (tx, rx) = oneshot::channel();
        let id = self.asked.next();
        {
            let mut q = lock(&self.questions);
            q.retain(|q| q.answer.as_ref().is_some_and(|a| !a.is_closed()));
            q.push(Question {
                id,
                program: program.to_owned(),
                named: named.to_owned(),
                asks,
                what,
                answer: Some(tx),
            });
        }
        let _asked = Asked(self, d, id);
        d.bump();
        let said = rx.await.unwrap_or_default();
        d.bump();
        said
    }
}

// ---- The person's own window ----

/// The name the person's own window goes by among programs (D372): none,
/// which no platform gives a program.
const WINDOW: &str = "";

/// Serves the application interface to the person's own window, on a
/// connection of the person's interface (`app-window`).
pub async fn window(d: Arc<Daemon>, r: Reader, w: Writer) {
    let mut conn = Conn::new(&d, WINDOW.into(), false);
    // it need give no documents: only one of whose application it starts a
    // space
    conn.named = "Cardinal".into();
    conn.family = Family::new(Vec::new()).ok();
    connection(d, conn, r, w).await;
}

/// `app-check` (D372): what a document is, once it and a look for it are
/// seen to be what they should; or why one is not.
pub fn check(document: &[u8], look: Option<&[u8]>) -> anyhow::Result<crate::api::AppCheckReply> {
    let doc = Document::parse(document).map_err(|e| anyhow::anyhow!(e))?;
    if let Some(look) = look {
        look_ok(&doc, look).map_err(|e| anyhow::anyhow!(e))?;
    }
    Ok(crate::api::AppCheckReply {
        application: doc.name,
        title: doc.title,
        sentence: doc.sentence,
    })
}

/// Whether a look is one for spaces of the application, or why not.
pub(crate) fn look_ok(doc: &Document, look: &[u8]) -> Result<(), String> {
    with_look(doc, look, |_| ())
}

/// Hands `to` a look, given in its encoding, as spaces of the application
/// hold theirs; or says why it is none.
pub(crate) fn with_look<T>(
    doc: &Document,
    look: &[u8],
    to: impl FnOnce(looks::Look) -> T,
) -> Result<T, String> {
    let known = look::open(&doc.bytes, None).ok_or("the document cannot be read")?;
    let written = look::written(&known.doc, known.looks, look).map_err(|e| e.to_string())?;
    Ok(to(match looks::in_document(doc) {
        true => looks::Look::Written(&written),
        false => looks::Look::Encoded(look),
    }))
}

/// A look as a space holds it, in its encoding; or why it is none.
fn encoded(doc: &Document, look: looks::Look<'_>) -> Result<Vec<u8>, String> {
    match look {
        looks::Look::Encoded(b) => look_ok(doc, b).map(|()| b.to_vec()),
        looks::Look::Written(t) => {
            let known = look::Document::decode(&doc.bytes).ok_or("the document cannot be read")?;
            look::carry::encode(t, &known).map_err(|e| e.to_string())
        }
    }
}

// ---- Approvals in the account ----

/// The spaces a program has on this device, and whether it may change each
/// ([`spaces_given`]).
fn approved(d: &Daemon, program: &str) -> HashMap<SpaceId, bool> {
    if program == WINDOW {
        return all_applications(&d.core());
    }
    let me = d.keys.key();
    let core = d.core();
    approved_in(&core, &me, program)
}

fn approved_in(core: &Core, me: &[u8; 32], program: &str) -> HashMap<SpaceId, bool> {
    spaces_given(core, &approvals(core), me, program, None)
}

/// Every space of an application, which the person's own window may see and
/// change.
fn all_applications(core: &Core) -> HashMap<SpaceId, bool> {
    let all = core.spaces.iter().filter(|(_, h)| {
        let sp = h.space.as_ref();
        sp.is_some_and(|sp| matches!(sp.profile(), Profile::Named(_)))
    });
    all.map(|(id, _)| (*id, true)).collect()
}

/// The spaces `space` came in place of, the nearest first.
fn came_before(core: &Core, space: &SpaceId) -> Vec<SpaceId> {
    let acc = core.account().and_then(|a| a.space.as_ref());
    let chain = acc.map(|a| account::succeeded_chain(a.state(), space));
    chain.unwrap_or_default().into_iter().skip(1).collect()
}

// ---- Spaces taken for programs (D320) ----

/// A `taken for programs` node of the journal (`profiles.md#journal`,
/// kind 6).
#[derive(Clone, Debug)]
pub struct Taken {
    pub node: NodeId,
    pub space: SpaceId,
    pub application: [u8; 32],
    pub revoked: bool,
}

/// Every `taken for programs` node of the journals read, those whose
/// fields 1 and 2 are not what they must be left out.
pub fn taken(core: &Core) -> Vec<Taken> {
    let mut out = Vec::new();
    for st in core.journal_states() {
        for n in st.children(&ROOT) {
            if n.kind != NodeKind::Uint(TAKEN) || n.deleted {
                continue;
            }
            let b32 = |k| -> Option<[u8; 32]> {
                n.values(k)
                    .iter()
                    .rev()
                    .find_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok())
            };
            let (Some(space), Some(application)) = (b32(1), b32(2)) else {
                continue;
            };
            let revoked = n
                .values(3)
                .iter()
                .any(|v| v.value.as_ref().and_then(Value::as_bool) == Some(true));
            out.push(Taken {
                node: n.id,
                space,
                application,
                revoked,
            });
        }
    }
    out
}

/// Writes that the person took `space`, of the application `root`, for
/// their programs (D320).
pub(crate) fn record_taken(
    d: &Arc<Daemon>,
    space: &SpaceId,
    root: &[u8; 32],
) -> anyhow::Result<()> {
    let op = cardinal_space::journal::create_taken(space, root);
    crate::journal::write(d, |_| vec![op])
}

/// Gives `space`, which the person is back in, to their programs again,
/// where it was taken for them before they left it ([`leave`]).
pub(crate) fn take_for_programs(d: &Arc<Daemon>, space: &SpaceId) {
    let before = {
        let core = d.core();
        let now = core.current(space);
        let of = |t: &Taken| core.current(&t.space) == now;
        taken(&core).into_iter().find(of).map(|t| t.application)
    };
    let Some(root) = before else { return };
    clear_taken_away(d, space);
    if let Err(e) = record_taken(d, space, &root) {
        tracing::warn!(
            "{} is not yet for programs again: {e:#}",
            crate::core::short(space)
        );
    }
}

/// Deletes the revoked approvals for `space`, which the person takes now:
/// they would keep it from the programs it was once taken away from.
fn clear_taken_away(d: &Arc<Daemon>, space: &SpaceId) {
    let account = d.core().account_id();
    let Some(account) = account else { return };
    let written = d.write_and_push_with(&account, |core| {
        let ops = accepted_ops(core, space);
        Ok((!ops.is_empty()).then_some(ops))
    });
    if let Err(e) = written {
        tracing::warn!("a space taken stays away from some programs: {e:#}");
    }
}

/// Sets field 3 of every node not yet revoked that takes `space` for
/// programs: they give it no longer.
fn revoke_taken(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<()> {
    let nodes: Vec<NodeId> = {
        let core = d.core();
        // a node names the space by the id it had when it was taken
        let now = core.current(space);
        taken(&core)
            .into_iter()
            .filter(|t| core.current(&t.space) == now && !t.revoked)
            .map(|t| t.node)
            .collect()
    };
    if nodes.is_empty() {
        return Ok(());
    }
    crate::journal::write(d, |st| {
        nodes
            .iter()
            .filter(|n| st.node(n).is_some())
            .map(|n| SpaceOp::set(*n, 3, Some(Value::from(true))))
            .collect()
    })
}

/// Records the approval of one space for a program (D105): the one it
/// started.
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
    let op = crate::approvals::approval_op(&d.keys.key(), program, named, &space, change);
    d.write_and_push(&account, vec![op])?;
    Ok(())
}

// ---- Handles ----

fn handle_key(d: &Daemon) -> [u8; 32] {
    blake3::derive_key("cardinal application handles 1", &d.keys.signing.seed()[..])
}

/// The account's handle key (D319, kind 22): of those made, the one with
/// the smallest node id; a node whose field 1 is not 32 bytes is none.
pub fn handle_key_in(core: &Core) -> Option<[u8; 32]> {
    let acc = core.account()?.space.as_ref()?;
    acc.state()
        .children(&ROOT)
        .into_iter()
        .filter(|n| n.kind == NodeKind::Uint(HANDLE_KEY) && !n.deleted)
        .filter_map(|n| {
            let key = n
                .values(1)
                .iter()
                .find_map(|v| v.value.as_ref()?.as_bytes()?.try_into().ok())?;
            Some((n.id, key))
        })
        .min_by_key(|(id, _)| *id)
        .map(|(_, k)| k)
}

/// The account's handle key, made by this device where the account has
/// none yet: the first device that needs it makes it (D319). Two made at
/// once are both kept, and the one with the smaller node id is read.
fn member_key(d: &Arc<Daemon>) -> Result<[u8; 32], No> {
    if let Some(k) = handle_key_in(&d.core()) {
        return Ok(k);
    }
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| no(err::FAILED, "the account space is not here yet"))?;
    let key: [u8; 32] = cardinal_crypto::random_bytes();
    let op = SpaceOp::create(
        NodeKind::Uint(HANDLE_KEY),
        ROOT,
        "handle key",
        Record::new().with(1, key),
    );
    d.write_and_push(&account, vec![op])?;
    handle_key_in(&d.core()).ok_or_else(|| no(err::FAILED, "the handle key was not kept"))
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
    if program == WINDOW {
        return start_of(space);
    }
    handle(d, program, b"space", space)
}

/// The handle `program` sees the person `who` by, in every space it may
/// see (D319): the first 16 bytes of HMAC-SHA-256, keyed by the account's
/// handle key, of the program's name, a zero byte, and the identity id.
fn member_handle(key: &[u8; 32], program: &str, who: &[u8; 32]) -> [u8; 16] {
    if program == WINDOW {
        return start_of(who);
    }
    cardinal_crypto::member_handle(key, program, who)
}

fn file_handle(d: &Daemon, program: &str, space: &SpaceId, blob: &Record) -> [u8; 16] {
    let mut what = b"file".to_vec();
    what.extend_from_slice(space);
    handle(d, program, &what, &blob.encode())
}

/// What the person's own window has for a handle: the start of the id, so
/// that it knows a member for the contact they are, and may name the space to
/// the person's interface.
fn start_of(id: &[u8; 32]) -> [u8; 16] {
    id[..16].try_into().expect("16 of 32")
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
    fn new(d: &Daemon, program: String, isolated: bool) -> Conn {
        let next = &d.apps.conns;
        Conn {
            id: next.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            program,
            isolated,
            named: String::new(),
            family: None,
        }
    }

    /// Whether it is the person's own window.
    fn is_window(&self) -> bool {
        self.program == WINDOW
    }

    /// The documents a space of the application `root` is read and written
    /// by: the program's own, or, for the person's window, the one the space
    /// holds.
    fn family_of(&self, st: &cardinal_space::State, root: &[u8; 32]) -> Result<Family, No> {
        let given = self.family()?.only(&[*root]);
        if !self.is_window() {
            return Ok(given);
        }
        match held_document(st, root) {
            Some(doc) => Family::new(vec![doc]).map_err(|e| no(err::FAILED, e)),
            None => Ok(given),
        }
    }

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

/// The most characters of an application's sentence that the person is
/// shown in a question.
const MOST_SENTENCE: usize = 240;

/// The name a program gives itself, or an application's title, as the
/// person is shown it: at most [`MOST_NAMED`] characters.
pub(crate) fn plain_name(named: &str) -> String {
    plain_line(named, MOST_NAMED)
}

/// What a program gives, as the person is shown it: plain text on one
/// line, no control characters, at most `most` characters.
fn plain_line(named: &str, most: usize) -> String {
    let words: Vec<&str> = named
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|w| !w.is_empty())
        .collect();
    let mut out: String = words.join(" ").chars().take(most).collect();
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
            let (r, w, peer) = crate::transport::next_client(&mut listener).await;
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
    let conn = Conn::new(d, program.name, program.isolated);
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

/// Where the bridge listens: `CARDINAL2_APP_BRIDGE`, on Android, and
/// elsewhere only in a debug build, for tests. On a Linux desktop every
/// program runs as the person, so any of them could name itself anything
/// there.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bridge_path() -> Option<std::path::PathBuf> {
    let p = std::env::var_os("CARDINAL2_APP_BRIDGE").filter(|p| !p.is_empty())?;
    if cfg!(target_os = "android") || cfg!(debug_assertions) {
        return Some(p.into());
    }
    tracing::warn!("CARDINAL2_APP_BRIDGE is for Android, and is not used here");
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
                let (r, w, peer) = crate::transport::next_client(&mut listener).await;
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

/// The next message of a program, with the open files that came with it,
/// which only one the platform isolates sends (D352): those of any other
/// are closed unread.
async fn next_message(
    r: &mut Reader,
    isolated: bool,
) -> std::io::Result<Option<(Received, Vec<std::fs::File>)>> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if isolated {
        return match r.recv_with_fds(MAX_MESSAGE).await {
            Ok(m) => Ok(m.map(|(m, fds)| {
                let files = fds.into_iter().map(Into::into).collect();
                (Received::Message(m), files)
            })),
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                Ok(Some((Received::TooLarge, Vec::new())))
            }
            Err(e) => Err(e),
        };
    }
    let _ = isolated;
    Ok(r.recv().await?.map(|m| (m, Vec::new())))
}

async fn serve_conn(d: &Arc<Daemon>, mut conn: Conn, mut r: Reader, mut w: Writer) {
    // A message that came while a request was being answered: the next.
    let mut early: Option<(Received, Vec<std::fs::File>)> = None;
    let isolated = conn.isolated;
    loop {
        let (got, files) = match early.take() {
            Some(m) => m,
            None => match next_message(&mut r, isolated).await {
                Ok(Some(m)) => m,
                _ => return,
            },
        };
        let msg = match got {
            Received::Message(m) => m,
            Received::TooLarge => {
                let why = match isolated {
                    true => format!("a message is at most {MAX_MESSAGE} bytes, with 16 files"),
                    false => format!("a message is at most {MAX_MESSAGE} bytes"),
                };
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
        let takes = [req::FILE_PUT, req::FILE_GET, req::PROPOSE];
        if !files.is_empty() && !number.is_some_and(|n| takes.contains(&n)) {
            let why = "no file goes with this request";
            if w.send(&reply(Err(no(err::MALFORMED, why)))).await.is_err() {
                return;
            }
            continue;
        }
        if number == Some(req::WATCH) {
            if conn.family.is_none() {
                let _ = w
                    .send(&reply(Err(no(err::NOT_APPROVED, "say hello first"))))
                    .await;
                continue;
            }
            let gone = match rec.get(1).map(Value::as_bool) {
                None => false,
                Some(Some(yes)) => yes,
                Some(None) => {
                    let why = "gone is true or false";
                    let _ = w.send(&reply(Err(no(err::MALFORMED, why)))).await;
                    continue;
                }
            };
            if w.send(&reply(Ok(Record::new()))).await.is_ok() {
                watch(d, &conn, gone, r, w).await;
            }
            return;
        }
        let answer = match number {
            Some(req::HELLO) => hello(d, &mut conn, &rec),
            Some(n) => {
                // While it waits, as for the person, the connection may go:
                // then the request, and any question it asked, go too.
                let asked = request(d, &conn, n, &rec, files);
                tokio::pin!(asked);
                loop {
                    tokio::select! {
                        a = &mut asked => break a,
                        m = next_message(&mut r, isolated), if early.is_none() => match m {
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

async fn request(
    d: &Arc<Daemon>,
    conn: &Conn,
    n: u64,
    rec: &Record,
    files: Vec<std::fs::File>,
) -> Answer {
    match n {
        req::APPROVE => approve(d, conn, rec).await,
        req::NEW_SPACE => new_space(d, conn, rec).await,
        req::SPACES => spaces(d, conn, rec),
        req::MEMBERS => members(d, conn, rec),
        req::NODES => nodes(d, conn, rec),
        req::WRITE => write(d, conn, rec),
        req::FILE_PUT => file_put(d, conn, rec, files).await,
        req::FILE_GET => file_get(d, conn, rec, files).await,
        req::SHARE => share(d, conn, rec).await,
        req::UNSHARE => unshare(d, conn, rec).await,
        req::SET_ROLE => set_role(d, conn, rec).await,
        req::PROPOSE => propose(d, conn, rec, files).await,
        req::SEND => send(d, conn, rec),
        req::HAND_ON => hand_on(d, conn, rec).await,
        req::LEAVE => ask_to_leave(d, conn, rec).await,
        req::SEND_COPY => send_copy(d, conn, rec).await,
        req::RENAME => rename_asked(d, conn, rec),
        req::LOOK => look_of(d, conn, rec),
        req::SET_LOOK => set_look(d, conn, rec),
        req::SORT if conn.is_window() => sort_of(d, conn, rec),
        req::SET_SORT if conn.is_window() => set_sort(d, conn, rec),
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
/// whether it may change it.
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
        // A space that ended with nothing here in its place (the person
        // was left out, or did not follow) is kept as it was, to read, and
        // changed no more (`spaces.md#what-a-member-left-out-keeps`).
        let open = !sp.ended();
        out.push((
            *id,
            root,
            *change && open && role >= cardinal_space::group::WRITER,
        ));
    }
    out
}

/// The spaces of applications the person's own window is given.
pub(crate) fn spaces_seen(d: &Daemon) -> Vec<SpaceId> {
    visible(d, WINDOW)
        .into_iter()
        .map(|(id, _, _)| id)
        .collect()
}

/// Whether a space is one of [`spaces_seen`].
pub(crate) fn is_seen(d: &Daemon, id: &SpaceId) -> bool {
    spaces_seen(d).contains(id)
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
    // the applications it has a yes for, whether or not there is a space
    let allowed: Vec<Value> = {
        let stand = standings(&approvals(&d.core()), &d.keys.key(), &conn.program);
        let given = conn.family()?.documents().map(|doc| doc.name);
        given
            .filter(|root| conn.is_window() || stand.get(root).is_some_and(|s| !s.off))
            .map(Value::from)
            .collect()
    };
    let own = [req::SORT, req::SET_SORT].into_iter();
    let requests = (req::ALL.into_iter()).chain(own.filter(|_| conn.is_window()));
    Ok(Record::new()
        .with(2, API)
        .with(3, env!("CARGO_PKG_VERSION"))
        .with(4, Value::List(names))
        .with(5, conn.program.as_str())
        .with_opt(6, conn.isolated.then_some(true))
        .with(7, Value::List(approved))
        .with(8, Value::List(allowed))
        .with(9, Value::List(requests.map(Value::from).collect())))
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

fn root_given(conn: &Conn, rec: &Record, k: u64) -> Result<[u8; 32], No> {
    let root: [u8; 32] = bytes_arg(rec, k, "an application")?;
    match conn.family()?.document(&root) {
        Some(_) => Ok(root),
        None => Err(no(err::FAILED, "that application was not given in hello")),
    }
}

/// Whether the program may start a space of the application: with any yes,
/// one to see only included, since what it starts holds nothing of the
/// person's yet. Without one, the person is asked, as for [`may_have`], to
/// let it change what it is given.
async fn may_start(d: &Arc<Daemon>, conn: &Conn, root: &[u8; 32]) -> Result<bool, No> {
    match said_already(d, conn, root, false) {
        Some(said) => Ok(said),
        None => may_have(d, conn, root, true).await,
    }
}

/// The person's spaces of an application, as a question lists them: those
/// joined and not left or succeeded, with the person's name for each.
fn spaces_of_application(d: &Daemon, root: &[u8; 32]) -> Vec<(SpaceId, String)> {
    spaces_in(&d.core(), root)
}

fn spaces_in(core: &Core, root: &[u8; 32]) -> Vec<(SpaceId, String)> {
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
            ok.then(|| (*id, local_name(core, id)))
        })
        .collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    out
}

/// What the person said already of `root` to this program: whether it may
/// have it, to `change` it where it asks to; `None` where they are to be
/// asked. One turned off, or refused twice, is asked no more.
fn said_already(d: &Daemon, conn: &Conn, root: &[u8; 32], change: bool) -> Option<bool> {
    if conn.is_window() {
        return Some(true);
    }
    let stand = standings(&approvals(&d.core()), &d.keys.key(), &conn.program);
    let s = stand.get(root);
    if s.is_some_and(|s| s.off) {
        return Some(false);
    }
    if s.is_some_and(|s| s.change || !change) {
        return Some(true);
    }
    (d.apps.asked.times(&conn.program, root) >= MOST_NOS).then_some(false)
}

/// Whether the program may have the application `root`, asking the person
/// where they have not said (D366): one question, which names every
/// application the program gave and was not asked for before. What the
/// person answers is written by [`answer`], so that it stands though the
/// program is gone by then.
async fn may_have(d: &Arc<Daemon>, conn: &Conn, root: &[u8; 32], change: bool) -> Result<bool, No> {
    if let Some(said) = said_already(d, conn, root, change) {
        return Ok(said);
    }
    let noes = d.apps.asked.times(&conn.program, root);
    let turn = {
        let mut all = lock(&d.apps.asking);
        all.entry(conn.program.clone()).or_default().clone()
    };
    let _turn = turn.lock().await;
    // what was answered while another connection of the program had the
    // question answers this one too
    if let Some(said) = said_already(d, conn, root, change) {
        return Ok(said);
    }
    if d.apps.asked.times(&conn.program, root) > noes {
        return Ok(false);
    }
    let had = approved(d, &conn.program);
    let mut asked: Vec<Wanted> = conn
        .family()?
        .documents()
        .filter(|doc| said_already(d, conn, &doc.name, change).is_none())
        .map(|doc| Wanted {
            root: doc.name,
            title: plain_name(&doc.title),
            sentence: plain_line(&doc.sentence, MOST_SENTENCE),
            spaces: spaces_of_application(d, &doc.name)
                .into_iter()
                .map(|(id, name)| (id, name, had.contains_key(&id)))
                .collect(),
        })
        .collect();
    asked.sort_by(|a, b| a.title.cmp(&b.title).then(a.root.cmp(&b.root)));
    // a program that sees them already, and now asks to change them
    let more = {
        let stand = standings(&approvals(&d.core()), &d.keys.key(), &conn.program);
        asked.iter().all(|a| stand.contains_key(&a.root))
    };
    let what = format!(
        "{}{}",
        wants(&conn.named, &asked, change, more),
        caveat(conn)
    );
    let asks = Asks::Applications { asked, change };
    d.apps.ask(d, &conn.program, &conn.named, asks, what).await;
    Ok(said_already(d, conn, root, change) == Some(true))
}

/// The most titles a question's sentence lists.
const MOST_TITLES: usize = 6;

/// The one question, as a sentence: "Lists wants to keep your things in
/// Cardinal: Lists, Chores and Recipes. You have 3 already." Titles are
/// given as they are written, after a colon, and never put into the
/// sentence as if they named one thing.
fn wants(named: &str, asked: &[Wanted], change: bool, more: bool) -> String {
    let mut titles: Vec<&str> = asked.iter().map(|a| a.title.as_str()).collect();
    if titles.len() == 1 && titles[0].to_lowercase() == named.to_lowercase() {
        titles.clear();
    }
    let rest = titles.len().saturating_sub(MOST_TITLES);
    if rest > 1 {
        titles.truncate(MOST_TITLES);
    }
    let others = format!("{rest} more");
    if rest > 1 {
        titles.push(&others);
    }
    let list = match titles.split_last() {
        None => String::new(),
        Some((one, [])) => format!(": {one}"),
        Some((last, first)) => format!(": {} and {last}", first.join(", ")),
    };
    let wants = match (change, more) {
        (true, true) => "wants to change your things in Cardinal, not only see them",
        (true, false) => "wants to keep your things in Cardinal",
        (false, _) => "wants to see your things in Cardinal",
    };
    let have = match asked.iter().map(|a| a.spaces.len()).sum::<usize>() {
        n if n > 0 && !more => format!(" You have {n} already."),
        _ => String::new(),
    };
    format!("{named} {wants}{list}.{have}")
}

/// `approve`: whether the program may have an application it implements,
/// asking the person only where they have not said (D366). A program from
/// before D105, which sends only `family` (argument 1), is asked nothing
/// and answered nothing.
async fn approve(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    if rec.get(3).is_none() {
        return Ok(Record::new());
    }
    let root = root_given(conn, rec, 3)?;
    let change = rec.get(2).and_then(Value::as_bool).unwrap_or(false);
    if !may_have(d, conn, &root, change).await? {
        return Ok(Record::new());
    }
    // one of the spaces it has, for a program that reads only this
    let has: HashMap<SpaceId, bool> = visible(d, &conn.program)
        .into_iter()
        .map(|(id, _, change)| (id, change))
        .collect();
    let first = spaces_of_application(d, &root)
        .into_iter()
        .find_map(|(id, _)| has.get(&id).map(|change| (id, *change)));
    let first = first.map(|(id, change)| {
        Record::new()
            .with_opt(2, change.then_some(true))
            .with(3, space_handle(d, &conn.program, &id))
    });
    Ok(Record::new().with_opt(2, first).with(3, true))
}

/// `new-space`: a new space is empty and the person's own, so a program
/// that may have the application starts one unasked, and it is approved for
/// it, to change it, as it is made (D366).
async fn new_space(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let root = root_given(conn, rec, 1)?;
    let name = text_arg(rec, 2, "a name")?.trim().to_owned();
    if name.is_empty() || name.contains('\n') {
        return Err(no(err::FAILED, "a space's name is one line, not empty"));
    }
    let doc = conn.family()?.document(&root).expect("given").clone();
    let mut genesis = vec![SpaceOp::from_record(application::document_node(&doc))];
    if let Some(v) = rec.get(3) {
        let look = v
            .as_bytes()
            .ok_or_else(|| no(err::MALFORMED, "a look is bytes"))?;
        let made = with_look(&doc, look, |l| looks::create(&doc, l));
        genesis.push(made.map_err(wrong_look)?);
    }
    if !may_start(d, conn, &root).await? {
        return Err(no(err::NOT_APPROVED, "the person said no"));
    }
    let id = d.core().create_app_space(root, genesis)?;
    // its genesis to the person's other devices at once, as a group's goes
    // (round 1220b: until they next met, a space made here was not there)
    let sealed = {
        let core = d.core();
        let open = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        open.and_then(|s| s.sealed(&id).map(|s| s.encode()))
    };
    if let Some(g) = sealed {
        d.push(&id, vec![g]);
    }
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push(&account, vec![account::create_space(&id, &name)])?;
    if !conn.is_window() {
        record_approval(d, &conn.program, &conn.named, id, true)?;
    }
    d.bump();
    Ok(Record::new().with(2, space_handle(d, &conn.program, &id)))
}

/// The person's name for a space: the account's.
pub(crate) fn local_name(core: &Core, id: &SpaceId) -> String {
    local_names(core).remove(id).unwrap_or_default()
}

/// [`local_name`] of each space the account lists.
fn local_names(core: &Core) -> BTreeMap<SpaceId, String> {
    let acc = core.account().and_then(|a| a.space.as_ref());
    acc.map(account::space_names).unwrap_or_default()
}

/// Gives a space of an application the person's own name `name`, on all
/// their devices (D370): the account's, and nothing in the space. What it
/// is called now.
pub(crate) fn rename(d: &Arc<Daemon>, id: &SpaceId, name: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        cardinal_space::copy::words_ok(name),
        "a name is one line of 1 to {} characters",
        cardinal_space::copy::MOST_WORDS
    );
    let name = name.trim();
    let (account, ops) = {
        let core = d.core();
        let acc = core.account();
        let acc = acc.and_then(|a| Some((a.id, a.space.as_ref()?)));
        let (account, sp) =
            acc.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        (account, account::rename_space_ops(sp, id, name))
    };
    if !ops.is_empty() {
        d.write_and_push(&account, ops)?;
        d.bump();
    }
    Ok(name.to_owned())
}

/// `rename` (D370): the person's own name for a space the program may see.
/// Nobody is asked. It changes nothing in the space, so what the person may
/// do there does not matter, nor whether it ended; but a program they let
/// only see their things changes no name either.
fn rename_asked(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let name = text_arg(rec, 2, "a name")?;
    if approved(d, &conn.program).get(&id) != Some(&true) {
        return Err(no(
            err::NOT_APPROVED,
            "this program may only see that space",
        ));
    }
    Ok(Record::new().with(2, rename(d, &id, name)?))
}

/// `app-rename` (D370): the same, by the person in their own window, of a
/// space `space` names as `app-leave` takes it.
pub fn rename_ref(
    d: &Arc<Daemon>,
    space: crate::api::Ref<'_>,
    name: &str,
) -> anyhow::Result<crate::api::AppRenameReply> {
    let space = crate::groups::application_space(d, space)?;
    let name = rename(d, &space, name)?;
    Ok(crate::api::AppRenameReply { space, name })
}

fn spaces(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    conn.family()?;
    let key = member_key(d)?;
    let all = visible(d, &conn.program);
    let given = approved(d, &conn.program);
    let items: Vec<Value> = {
        let core = d.core();
        let names = local_names(&core);
        let approvals = approvals(&core);
        let was = |id: &SpaceId| -> Option<Value> {
            let before = match conn.is_window() {
                true => came_before(&core, id),
                false => given_before(&core, &approvals, &d.keys.key(), &conn.program, id),
            };
            let handles = before.iter().map(|p| space_handle(d, &conn.program, p));
            (!before.is_empty()).then(|| Value::List(handles.map(Value::from).collect()))
        };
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
                        .with(2, names.get(id).map_or("", String::as_str))
                        .with(3, *root)
                        .with_opt(4, owner.map(|o| member_handle(&key, &conn.program, &o)))
                        .with_opt(5, change.then_some(true))
                        .with_opt(6, core.succession_news(id).0)
                        .with_opt(7, given.get(id).filter(|change| **change).copied())
                        .with_opt(8, was(id))
                        .with_opt(9, sp.and_then(|sp| title_of(sp.state(), root)))
                        // by which its own interface knows the space
                        .with_opt(10, conn.is_window().then(|| id.to_vec())),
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

/// The names a program is given for `who` (G27): the person's own name
/// for them, empty for someone who is not their contact; and, kept apart
/// as theirs, the last name they gave themselves that this person's
/// devices saw, contact or not, as the person's window is given it for a
/// group's member (`suggested`, D148, D283). Of the person, their own
/// name, and nothing beside it.
fn member_names(
    contacts: &[cardinal_space::account::ContactRecord],
    seen: &std::collections::BTreeMap<[u8; 32], cardinal_space::journal::PersonSeen>,
    me: Option<[u8; 32]>,
    me_name: &str,
    who: &[u8; 32],
) -> (String, Option<String>) {
    if Some(*who) == me {
        return (me_name.to_owned(), None);
    }
    let contact = contacts.iter().find(|c| c.identity == *who);
    let name = contact
        .map(|c| match c.petname.is_empty() {
            false => c.petname.clone(),
            true => c.suggested.clone().unwrap_or_default(),
        })
        .unwrap_or_default();
    let theirs = crate::core::last_self_given(seen, who)
        .or_else(|| contact.and_then(|c| c.suggested.clone()))
        .filter(|n| !n.is_empty());
    (name, theirs)
}

/// The members of a space, as the program is given them.
fn member_list(d: &Daemon, key: &[u8; 32], program: &str, id: &SpaceId) -> Vec<Value> {
    let me_name = crate::names::my_name(d);
    let waited_for = waited_for(d, program, id);
    let core = d.core();
    let me = core.me();
    let contacts = core.contacts();
    let people_seen = core.seen();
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
        let (name, theirs) = member_names(&contacts, &people_seen, me, &me_name, &m.identity);
        let role = sp.role_of(&m.identity).unwrap_or(m.role);
        out.push(Value::Record(
            Record::new()
                .with(1, member_handle(key, program, &m.identity))
                .with(2, name)
                .with(3, role_name(role))
                .with_opt(4, you.then_some(true))
                .with_opt(5, sp.has_left(&m.identity).then_some(true))
                .with_opt(6, theirs)
                .with_opt(7, waited_for.get(&m.identity).copied()),
        ));
    }
    out
}

/// Whom something this device wrote in a space has not reached, for the
/// person's own window, and when the first of it was written: members none
/// of whose devices or hosts have it, as far as this device knows, and the
/// person themself where they have other devices and none of them has. To no
/// program: when a person's devices are on is not a program's to know.
fn waited_for(d: &Daemon, program: &str, id: &SpaceId) -> HashMap<[u8; 32], u64> {
    if program != WINDOW {
        return HashMap::new();
    }
    let mine = crate::mailbox::written_here(d, id);
    let core = d.core();
    let Some(sp) = core.spaces.get(id).and_then(|h| h.space.as_ref()) else {
        return HashMap::new();
    };
    let contacts = core.contacts();
    let me = core.me().filter(|_| !core.has_other_devices());
    let written = |e: &EntryId| sp.entry(e).and_then(|e| e.time()).unwrap_or(0);
    sp.present()
        .into_iter()
        .filter(|m| Some(*m) != me)
        .filter(|m| !contacts.iter().any(|c| c.identity == *m && c.refused))
        .filter_map(|m| {
            let unsent = d.mailbox.not_sent(id, &m, mine.clone());
            Some((m, unsent.iter().map(written).min()?))
        })
        .collect()
}

fn members(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let key = member_key(d)?;
    let items = member_list(d, &key, &conn.program, &id);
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

/// [`given`], with this device's handles for `conn`; and `files`, what is
/// said of each file given (*file* in `apps.md`), which its handle does not.
fn outward(
    d: &Daemon,
    key: &[u8; 32],
    conn: &Conn,
    space: &SpaceId,
    f: Option<&FieldDef>,
    v: &Value,
    files: &mut Vec<Value>,
) -> Option<Value> {
    let member = |who: &[u8; 32]| member_handle(key, &conn.program, who);
    let mut file = |r: &Record| {
        let h = file_handle(d, &conn.program, space, r);
        lock(&d.apps.files).keep(h, *space, r.clone(), conn.id);
        let called = application::Called::of(r).unwrap_or_default();
        files.push(Value::Record(
            Record::new()
                .with(1, h)
                .with_opt(2, called.name)
                .with_opt(3, called.media)
                .with_opt(4, r.get(3).cloned()),
        ));
        h
    };
    given(f, v, &member, &mut file)
}

/// The application document a space holds, from its document node: one of
/// another application says nothing here.
fn held_document(st: &cardinal_space::State, root: &[u8; 32]) -> Option<Document> {
    let mut all = application::documents_in(st).into_iter();
    all.find(|doc| doc.name == *root)
}

/// What the application a space is of calls itself, on one short line.
fn title_of(st: &cardinal_space::State, root: &[u8; 32]) -> Option<String> {
    let title = plain_name(&held_document(st, root)?.title);
    (!title.is_empty()).then_some(title)
}

/// `look` (D372): what a space is and how it appears, by what it holds: its
/// application's document, and the look it brings, or why that is none.
fn look_of(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, _) = space_of(d, conn, rec, 1)?;
    let core = d.core();
    let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
    let Some(doc) = held_document(sp.state(), &root) else {
        return Ok(Record::new());
    };
    let reply = match looks::look(sp, &doc).map(|l| encoded(&doc, l)) {
        None => Record::new(),
        Some(Ok(look)) => Record::new().with(3, look),
        Some(Err(why)) => Record::new().with(4, why),
    };
    let mine = core.me() == Some(looks::whose(sp));
    Ok(reply.with(2, doc.bytes).with_opt(5, mine.then_some(true)))
}

/// `set-look` (D372): another look for everyone in a space, which is its
/// owner's to give.
fn set_look(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let look = rec.get(2).and_then(Value::as_bytes);
    let look = look.ok_or_else(|| no(err::MALFORMED, "a look is bytes"))?;
    let (_, entry) = {
        let mut core = d.core();
        let me = core.me();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
        let me = me.filter(|me| *me == looks::whose(sp)).ok_or_else(|| {
            let why = "only its owner gives it a look for everyone";
            no(err::FAILED, why)
        })?;
        let doc = held_document(sp.state(), &root)
            .ok_or_else(|| no(err::FAILED, "nothing says what that space holds"))?;
        let op = with_look(&doc, look, |l| looks::set(sp, &doc, &me, l)).map_err(wrong_look)?;
        core.write_entry(&id, vec![op])?
    };
    d.push(&id, vec![entry]);
    d.bump();
    Ok(Record::new())
}

/// `sort` (D385): how the person has the lists of a space stand for themselves.
fn sort_of(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let core = d.core();
    let stand = crate::sorted::read(&core, &id, &came_before(&core, &id));
    Ok(Record::new()
        .with_opt(2, stand.sort)
        .with_opt(3, stand.order.map(|o| Value::Record(o.write()))))
}

/// `set-sort` (D385): they have them stand so from now on.
fn set_sort(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let order = match rec.get(3) {
        None => None,
        Some(v) => {
            let r = v.as_record();
            if r.is_some_and(|r| r.encode().len() > look::own::MOST) {
                return Err(no(err::TOO_LARGE, "an order is at most 64 KiB"));
            }
            let order = r.and_then(look::Own::read);
            Some(order.ok_or_else(|| no(err::MALFORMED, "that is no order"))?)
        }
    };
    let new = crate::sorted::Stand {
        sort: uint_opt(rec, 2)?,
        order,
    };
    let before = came_before(&d.core(), &id);
    crate::journal::write(d, |st| crate::sorted::ops(st, &id, &before, new))?;
    Ok(Record::new())
}

fn wrong_look(why: String) -> No {
    no(err::FAILED, format!("that look is wrong: {why}"))
}

/// The kinds the space's own application document declares, as the space
/// names them.
fn held_kinds(st: &cardinal_space::State, root: &[u8; 32]) -> HashMap<NodeKind, KindDef> {
    let mut out = HashMap::new();
    if let Some(doc) = held_document(st, root) {
        for k in &doc.kinds {
            out.entry(doc.node_kind(k.kind))
                .or_insert_with(|| k.clone());
        }
    }
    out
}

fn nodes(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, _) = space_of(d, conn, rec, 1)?;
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
    let hkey = member_key(d)?;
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
        let family = conn.family_of(st, &root)?;
        let held = held_kinds(st, &root);
        let mut all: Vec<&cardinal_space::Node> = st
            .nodes()
            .filter(|n| n.kind != NodeKind::Uint(application::DOCUMENT_NODE))
            // `look` says which counts
            .filter(|n| n.kind != NodeKind::Named(looks::kind()))
            // the kinds every space allows are the person's window's, never
            // a program's (round 1220c)
            .filter(|n| !cardinal_space::shared::is_shared_kind(&n.kind))
            .filter(|n| parent.is_none_or(|p| n.parent == p))
            .filter(|n| kind.is_none_or(|k| n.kind == k))
            .filter(|n| match &changed {
                Some(c) => c.contains(&n.id),
                None => st.is_visible(&n.id),
            })
            .collect();
        // of those of one moment, as everything a write made and a copy
        // kept is, the order they were made in
        all.sort_by_cached_key(|n| cardinal_space::copy::made_order(sp, n));
        let items: Vec<Value> = all
            .into_iter()
            .map(|n| {
                // Typed by the program's documents, or else by those the
                // space holds.
                let def = family
                    .known(&n.kind)
                    .map(|k| &k.def)
                    .or_else(|| held.get(&n.kind));
                let (mut fields, mut files) = (Vec::new(), Vec::new());
                // nothing of what the owner took down is given out (D335)
                let down = st.is_taken_down(&n.id);
                for (key, values) in n.fields.iter().filter(|_| !down) {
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
                        [(_, v)] => match outward(d, &hkey, conn, &id, ty, v, &mut files) {
                            Some(v) => Record::new().with(1, *key).with(2, v),
                            None => Record::new().with(1, *key).with(4, true),
                        },
                        many => {
                            let versions = many.iter().map(|(e, v)| {
                                let by = sp
                                    .entry(e)
                                    .map(|e| member_handle(&hkey, program, &e.author()));
                                let v = outward(d, &hkey, conn, &id, ty, v, &mut files);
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
                        .with(8, member_handle(&hkey, program, &n.creator))
                        .with_opt(9, n.created)
                        .with_opt(10, (!files.is_empty()).then_some(Value::List(files))),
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
    key: &[u8; 32],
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
                    .find(|m| member_handle(key, program, &m.identity) == h)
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
    let hkey = member_key(d)?;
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
            let family = conn.family_of(sp.state(), &root)?;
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
                                    inward(d, &hkey, program, &id, sp, ty, v)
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
                                inward(d, &hkey, program, &id, sp, ty, &v)
                                    .map_err(|e| refused(at, e))?,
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
pub(crate) fn secret(
    d: &Daemon,
    space: &SpaceId,
) -> anyhow::Result<cardinal_blob::ConvergenceSecret> {
    let core = d.core();
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
    let key = sp.current_epoch().and_then(|e| sp.keyring().get(&e));
    let key = key.ok_or_else(|| anyhow::anyhow!("that space has no key yet"))?;
    Ok(cardinal_blob::ConvergenceSecret::from_epoch_key(
        key.bytes(),
    ))
}

/// A file a program names for the service to read or write: by its path, or,
/// where the platform isolates the program, the open file itself, which can
/// only be one the program could open (D352).
enum Named {
    Path(std::path::PathBuf),
    Open(std::fs::File),
}

/// The one file of a request: field `k`, or what came with it.
fn file_arg(
    conn: &Conn,
    rec: &Record,
    k: u64,
    what: &str,
    mut files: Vec<std::fs::File>,
) -> Result<Named, No> {
    if !conn.isolated {
        return Ok(Named::Path(text_arg(rec, k, what)?.into()));
    }
    by_file_alone(rec.get(k).is_none() && files.len() == 1)?;
    let f = files.remove(0);
    an_ordinary_file(&f)?;
    Ok(Named::Open(f))
}

/// Refuses what an isolated program asks unless it gave the files
/// themselves.
fn by_file_alone(given: bool) -> Result<(), No> {
    if given {
        return Ok(());
    }
    Err(no(
        err::MALFORMED,
        "on this device a program sends the open file with its request, not a path",
    ))
}

/// Refuses a pipe, a device or a folder, which could keep the service
/// waiting or is nothing to read.
fn an_ordinary_file(f: &std::fs::File) -> Result<(), No> {
    if f.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    Err(no(err::MALFORMED, "what came with it is not a file"))
}

async fn file_put(d: &Arc<Daemon>, conn: &Conn, rec: &Record, files: Vec<std::fs::File>) -> Answer {
    let (id, _, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let called = {
        let said = |k, what| match rec.get(k) {
            None => Ok(None),
            Some(_) => text_arg(rec, k, what).map(|t| Some(t.to_owned())),
        };
        application::Called::new(said(3, "name")?, said(4, "media")?)
            .map_err(|why| no(err::MALFORMED, why))?
    };
    let from = file_arg(conn, rec, 2, "from", files)?;
    let secret = secret(d, &id)?;
    let dd = d.clone();
    let blob = tokio::task::spawn_blocking(move || -> anyhow::Result<cardinal_blob::BlobRef> {
        let mut f = match from {
            Named::Path(from) => {
                let f = std::fs::File::open(&from)
                    .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", from.display()))?;
                anyhow::ensure!(f.metadata()?.is_file(), "{} is not a file", from.display());
                f
            }
            Named::Open(mut f) => {
                f.rewind()?;
                f
            }
        };
        let mut w = cardinal_blob::BlobWriter::new(&secret, &*dd.store);
        std::io::copy(&mut f, &mut w)?;
        Ok(w.finish()?.0)
    })
    .await
    .map_err(failed)??;
    let r = called.beside(blob.to_record());
    let h = file_handle(d, &conn.program, &id, &r);
    lock(&d.apps.files).keep(h, id, r, conn.id);
    Ok(Record::new().with(2, h).with(3, blob.size))
}

async fn file_get(d: &Arc<Daemon>, conn: &Conn, rec: &Record, files: Vec<std::fs::File>) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let h: [u8; 16] = bytes_arg(rec, 2, "a file")?;
    let to = Arc::new(file_arg(conn, rec, 3, "to", files)?);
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
            match &*written {
                Named::Path(to) => crate::contacts::write_new(to, |out| {
                    crate::contacts::write_out(&mut reader, out)
                }),
                Named::Open(f) => {
                    let mut f = f.try_clone()?;
                    // emptied first: one opened to append ignores where it
                    // stands
                    f.set_len(0)?;
                    f.rewind()?;
                    crate::contacts::write_out(&mut reader, &mut f)
                }
            }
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
    let sharing = {
        let core = d.core();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let family = sp.map(|sp| conn.family_of(sp.state(), &root)).transpose()?;
        family.and_then(|f| f.document(&root)?.sharing)
    };
    let (shared, role) = sharing.unwrap_or((false, 0));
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
    let holds = line_opt(rec, 2, "what it holds")?;
    // one with nothing in it, or with nobody to send it to, is only shared
    let copy = crate::sent_copies::asked(d, &id, None, None, holds)
        .ok()
        .filter(|c| !c.targets.is_empty())
        .map(Box::new);
    // what it says is made as it is shown, by the name the space has then
    let said = d
        .apps
        .ask(
            d,
            &conn.program,
            &conn.named,
            Asks::Share {
                space: id,
                role,
                copy,
            },
            String::new(),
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
        let name = local_name(&d.core(), &id);
        for c in &theirs {
            let op = cardinal_space::group::create_offer_of(&id, &name, Profile::Named(root));
            d.write_and_push(&c.space, vec![op])?;
        }
        d.bump();
    }
    let key = member_key(d)?;
    Ok(Record::new().with(2, Value::List(member_list(d, &key, &conn.program, &id))))
}

/// The member of a space a handle names (D319), with the person's name for
/// them, their role, and whether they left; never this person.
fn member_of(
    d: &Arc<Daemon>,
    conn: &Conn,
    id: &SpaceId,
    h: &[u8; 16],
) -> Result<([u8; 32], String, u64, bool), No> {
    let key = member_key(d)?;
    let core = d.core();
    let me = core
        .me()
        .ok_or_else(|| no(err::FAILED, "this device has no identity yet"))?;
    let sp = core
        .spaces
        .get(id)
        .and_then(|h| h.space.as_ref())
        .ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
    let who = sp
        .members()
        .iter()
        .map(|m| m.identity)
        .find(|w| member_handle(&key, &conn.program, w) == *h)
        .ok_or_else(|| no(err::FAILED, "no member of the space has that handle"))?;
    if who == me {
        return Err(no(
            err::FAILED,
            "that is the person: they leave in Cardinal",
        ));
    }
    let name = core
        .contacts()
        .into_iter()
        .find(|c| c.identity == who)
        .map(|c| match c.petname.is_empty() {
            false => c.petname,
            true => c.suggested.unwrap_or_default(),
        })
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| account::short_key(&who));
    let role = sp.role_of(&who).unwrap_or(0);
    Ok((who, name, role, sp.has_left(&who)))
}

/// The person's role in a space, and whether it has an owner who is them.
fn my_standing(d: &Daemon, id: &SpaceId) -> Result<(u64, bool), No> {
    let core = d.core();
    let me = core
        .me()
        .ok_or_else(|| no(err::FAILED, "this device has no identity yet"))?;
    let sp = core
        .spaces
        .get(id)
        .and_then(|h| h.space.as_ref())
        .ok_or_else(|| no(err::FAILED, "that space is not open here"))?;
    Ok((sp.role_of(&me).unwrap_or(0), sp.owner() == Some(me)))
}

/// A reply to `unshare` and `set-role`: whether it was done, and the
/// space's handle now, a new one where a successor stands in its place.
fn changed_reply(d: &Daemon, conn: &Conn, done: bool, now: &SpaceId) -> Record {
    Record::new()
        .with_opt(2, done.then_some(true))
        .with(3, space_handle(d, &conn.program, now))
}

/// `unshare` (D321): asks the person whether to take a member out of a
/// space the program may change; on their yes the owner succeeds it with
/// one that leaves them out, as `group-remove` does, and the program's
/// approval holds for the successor. Only its owner can.
async fn unshare(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let h: [u8; 16] = bytes_arg(rec, 2, "a member")?;
    let (who, name, _, left) = member_of(d, conn, &id, &h)?;
    if left {
        return Err(no(err::FAILED, format!("{name} has left it already")));
    }
    let (_, owner) = my_standing(d, &id)?;
    if !owner {
        return Err(no(
            err::FAILED,
            "only its owner can take someone out of a space",
        ));
    }
    let space_name = local_name(&d.core(), &id);
    let what = format!(
        "{} wants to take {name} out of {space_name}. {name} keeps what they have seen of it, and sees \
         nothing new.",
        conn.named
    );
    let asks = Asks::Unshare {
        space: id,
        who,
        name,
    };
    if !d
        .apps
        .ask(d, &conn.program, &conn.named, asks, what)
        .await
        .yes
    {
        return Ok(changed_reply(d, conn, false, &id));
    }
    let done = crate::following::succeed(d, &id, |sp| {
        anyhow::ensure!(sp.role_of(&who).is_some(), "they are not in it any more");
        Ok(crate::groups::staying(sp, Some(&who), None))
    })
    .await?;
    Ok(changed_reply(d, conn, true, &done.new))
}

/// `set-role` (D321): asks the person whether to make a member a reader or
/// a writer of a space the program may change; on their yes a higher role
/// is given in place, by an admin or the owner, and a lower one by the
/// owner's succession, as `group-role` does.
async fn set_role(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let h: [u8; 16] = bytes_arg(rec, 2, "a member")?;
    let role = match text_arg(rec, 3, "a role")? {
        "reader" => cardinal_space::group::READER,
        "writer" => cardinal_space::group::WRITER,
        r => {
            return Err(no(
                err::FAILED,
                format!("a role is reader or writer, not {r}"),
            ))
        }
    };
    let (who, name, now, left) = member_of(d, conn, &id, &h)?;
    if left {
        return Err(no(err::FAILED, format!("{name} has left it")));
    }
    if role == now {
        return Ok(changed_reply(d, conn, true, &id));
    }
    let (mine, owner) = my_standing(d, &id)?;
    if role > now && mine < cardinal_space::group::ADMIN {
        return Err(no(
            err::FAILED,
            "only its owner or an admin gives someone a role",
        ));
    }
    if role < now && !owner {
        return Err(no(err::FAILED, "only its owner lowers someone's role"));
    }
    let space_name = local_name(&d.core(), &id);
    let what = match role {
        cardinal_space::group::READER => format!(
            "{} wants {name} only to see {space_name}, no longer to change it.",
            conn.named
        ),
        _ => format!(
            "{} wants {name} to be able to change {space_name}, not only to see it.",
            conn.named
        ),
    };
    let asks = Asks::SetRole {
        space: id,
        who,
        name,
        role,
    };
    if !d
        .apps
        .ask(d, &conn.program, &conn.named, asks, what)
        .await
        .yes
    {
        return Ok(changed_reply(d, conn, false, &id));
    }
    if role > now {
        d.write_and_push(&id, vec![SpaceOp::add_member(who, role)])?;
        d.bump();
        return Ok(changed_reply(d, conn, true, &id));
    }
    let done = crate::following::succeed(d, &id, |sp| {
        anyhow::ensure!(sp.role_of(&who).is_some(), "they are not in it any more");
        Ok(crate::groups::staying(sp, None, Some((&who, role))))
    })
    .await?;
    Ok(changed_reply(d, conn, true, &done.new))
}

/// `hand-on` (round 1220c): asks the person whether to hand a space the
/// program may change, which they own, to the member a handle names, and
/// step out of it, keeping nothing of it. On their yes, a take-on ask is
/// written in the space for that member ([`cardinal_space::shared`]);
/// once they take it on, their device makes the space in its place, owned
/// by them and naming every member who has not left but this person, and
/// this person's device ends this one with a `succeed` naming it: no key
/// of it was ever this person's. Replies whether the member was asked.
async fn hand_on(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let h: [u8; 16] = bytes_arg(rec, 2, "a member")?;
    let (who, name, _, left) = member_of(d, conn, &id, &h)?;
    if left {
        return Err(no(err::FAILED, format!("{name} has left it")));
    }
    let (_, owner) = my_standing(d, &id)?;
    if !owner {
        return Err(no(err::FAILED, "only its owner can hand a space on"));
    }
    if d.core().untrusted(&who) == Some(crate::core::Untrusted::Frozen) {
        return Err(no(
            err::FAILED,
            format!("{name} can no longer be trusted: nothing is handed to them"),
        ));
    }
    let space_name = local_name(&d.core(), &id);
    let what = format!(
        "{} wants to hand {space_name} to {name} and take you out of it. {name} would look after \
         it, once they agree; you would keep nothing of it, and could not read what is written \
         there after.",
        conn.named
    );
    let asks = Asks::HandOn {
        space: id,
        who,
        name,
    };
    if !d
        .apps
        .ask(d, &conn.program, &conn.named, asks, what)
        .await
        .yes
    {
        return Ok(Record::new());
    }
    // one ask at a time: any earlier one of the person's goes
    let mut ops: Vec<SpaceOp> = {
        let core = d.core();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        sp.map(cardinal_space::shared::take_on_asks)
            .unwrap_or_default()
            .into_iter()
            .map(|a| SpaceOp::delete(a.node))
            .collect()
    };
    ops.push(cardinal_space::shared::create_take_on(&who, true));
    d.write_and_push(&id, ops).map_err(failed)?;
    d.bump();
    Ok(Record::new().with(2, true))
}

/// A line of a copy's words (D368), where it is given.
fn line_opt(rec: &Record, k: u64, what: &str) -> Result<Option<String>, No> {
    if rec.get(k).is_none() {
        return Ok(None);
    }
    let t = text_arg(rec, k, what)?;
    match cardinal_space::copy::words_ok(t) {
        true => Ok(Some(t.trim().to_owned())),
        false => Err(no(
            err::FAILED,
            format!(
                "{what} is said in one line of at most {} characters",
                cardinal_space::copy::MOST_WORDS
            ),
        )),
    }
}

/// `send-copy` (D368): asks the person where to send a copy of a space the
/// program may see, or of one thing in it. The answer makes and sends it,
/// before this hears of it ([`answered_with_a_copy`]); the program learns
/// whether, never where.
async fn send_copy(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let node: Option<NodeId> = match rec.get(2) {
        None => None,
        Some(_) => Some(bytes_arg(rec, 2, "a node")?),
    };
    let called = line_opt(rec, 3, "what it is called")?;
    let holds = line_opt(rec, 4, "what it holds")?;
    if node.is_some() != called.is_some() {
        return Err(no(
            err::FAILED,
            match node {
                Some(_) => "say what the one thing is called",
                None => "a whole space goes by the person's name for it",
            },
        ));
    }
    let asked = crate::sent_copies::asked(d, &id, node, called, holds)
        .map_err(|why| no(err::FAILED, why))?;
    // the person has nobody at all to send to, and is not asked: said apart
    // from their no, and never how many there are
    if asked.targets.is_empty() {
        return Ok(Record::new().with(3, true));
    }
    let asks = Asks::SendCopy(Box::new(asked));
    let said = d
        .apps
        .ask(d, &conn.program, &conn.named, asks, String::new())
        .await;
    Ok(Record::new().with_opt(2, said.yes.then_some(true)))
}

/// Where the person stands in a space a program asked to leave (D367).
enum InIt {
    Yes,
    Left,
}

fn in_it(d: &Daemon, id: &SpaceId) -> InIt {
    let core = d.core();
    let now = core.current(id);
    let open = core.spaces.get(&now).is_some_and(|h| h.space.is_some());
    // one not open here just now is no news of the person, unless they
    // deleted it, and it is erased by now (D369)
    match (open && !core.is_joined(&now)) || core.is_deleted(&now) {
        true => InIt::Left,
        false => InIt::Yes,
    }
}

/// `leave` (D367): asks the person whether to leave a space the program
/// may see, or to delete it where nobody else is in it. The answer leaves
/// it, before this hears of it ([`take_answer`]). A question whose space
/// the person left by other means meanwhile goes, answered done.
async fn ask_to_leave(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, _, _) = space_of(d, conn, rec, 1)?;
    let done = || Ok(Record::new().with(2, true));
    let mut changed = d.changed.subscribe();
    let asks = Asks::Leave { space: id };
    // what it says is made as it is shown, from who is in the space then
    let asking = d
        .apps
        .ask(d, &conn.program, &conn.named, asks, String::new());
    tokio::pin!(asking);
    loop {
        match in_it(d, &id) {
            InIt::Yes => {}
            InIt::Left => return done(),
        }
        tokio::select! {
            said = &mut asking => return match said.yes {
                true => done(),
                false => Ok(Record::new()),
            },
            c = changed.changed() => if c.is_err() {
                return Err(no(err::FAILED, "the service is stopping"));
            },
        }
    }
}

/// `app-take-on` (round 1220c): the person answers its owner's ask to
/// take an application's space on. A yes makes the space in its place,
/// owned by this person, naming every member who has not left at their
/// role, and its owner as an admin, or not at all where they step out;
/// its sealed genesis goes in the space's set, where the owner's device
/// finds it and ends the space with a `succeed` naming it. A no is kept
/// in the person's journal, as a group's is (D311), and the owner is not
/// told.
pub async fn take_on(
    d: &Arc<Daemon>,
    space: crate::api::Ref<'_>,
    yes: bool,
) -> anyhow::Result<crate::api::Done> {
    let id = crate::control::space_held_ref(d, space)?;
    let id = d.core().current(&id);
    let ask = d
        .core()
        .app_take_on_asked(&id)
        .ok_or_else(|| anyhow::anyhow!("nobody asked you to take that on"))?;
    if !yes {
        let written = d.core().decline_take_on(&id)?;
        for (space, bytes) in written {
            d.push(&space, vec![bytes]);
        }
        d.bump();
        return Ok(crate::api::Done {});
    }
    let genesis = {
        let mut core = d.core();
        let me = core.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let owner = sp.owner();
        let named: Vec<([u8; 32], u64)> = sp
            .present()
            .into_iter()
            .filter(|w| *w != me && !sp.has_left(w))
            .filter(|w| !(ask.leaving && Some(*w) == owner))
            .filter_map(|w| {
                let r = sp.role_of(&w)?;
                let r = if Some(w) == owner {
                    cardinal_space::group::ADMIN
                } else {
                    r
                };
                Some((w, r))
            })
            .collect();
        let (made, genesis) = core.make_handed(&*d.store, &id, &named)?;
        // the answer, under the ask, which tells an owner who steps out,
        // and so cannot open what was made, which space it is
        let sealed = cardinal_space::SealedEntry::decode(&genesis)?.sealed_id();
        let answer = cardinal_space::shared::create_took_on(ask.node, &made, &sealed);
        let (_, answered) = core.write_entry(&id, vec![answer])?;
        vec![genesis, answered]
    };
    d.push(&id, genesis);
    let d2 = d.clone();
    d.rt.spawn(async move {
        crate::following::reconcile_with_peers(&d2, &id).await;
    });
    d.bump();
    Ok(crate::api::Done {})
}

/// The most bytes of a proposed message's text and node, encoded: well
/// within one entry, with the files' references beside them.
const MOST_PROPOSED: usize = 64 * 1024;

/// The conversations and groups this person may write in now, as `propose`
/// offers them: each one's space, the person's name for it, and whether
/// it is a group; by name.
pub(crate) fn targets(d: &Daemon) -> Vec<(SpaceId, String, bool)> {
    let core = d.core();
    let Some(me) = core.me() else {
        return Vec::new();
    };
    let writable = |id: &SpaceId| {
        let sp = core.spaces.get(id).and_then(|h| h.space.as_ref());
        sp.is_some_and(|sp| {
            relationship::conversation(sp).is_some()
                && !sp.has_left(&me)
                && !sp.ended()
                && sp.role_of(&me).unwrap_or(0) >= cardinal_space::group::WRITER
        })
    };
    let mut out: Vec<(SpaceId, String, bool)> = Vec::new();
    for c in core.contacts() {
        if c.refused || c.recovery_of.is_some() || !writable(&c.space) {
            continue;
        }
        let name = match c.petname.is_empty() {
            false => c.petname.clone(),
            true => c.suggested.clone().unwrap_or_default(),
        };
        if !out.iter().any(|t| t.0 == c.space) {
            out.push((c.space, name, false));
        }
    }
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else { continue };
        if sp.profile() != cardinal_space::group::GROUP
            || !core.is_joined(id)
            || core.is_superseded(id)
            || !writable(id)
        {
            continue;
        }
        let name = match local_name(&core, id) {
            n if n.is_empty() => cardinal_space::group::name(sp),
            n => n,
        };
        out.push((*id, name, true));
    }
    out.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
    out
}

/// `propose` (D318): the program prepares a message, with a node of a kind
/// named by hash under it and files attached; the person's window asks
/// which of their conversations or groups to send it to, and shows it.
/// Sent only on their choice, as one entry; the program learns only
/// whether it was sent, never where.
async fn propose(d: &Arc<Daemon>, conn: &Conn, rec: &Record, open: Vec<std::fs::File>) -> Answer {
    conn.family()?;
    let text = text_arg(rec, 1, "a message's text")?.to_owned();
    if text.trim().is_empty() {
        return Err(no(err::FAILED, "say something in the message"));
    }
    let kind: [u8; 32] = bytes_arg(rec, 2, "a kind named by hash")?;
    let given = match rec.get(3) {
        None => Record::new(),
        Some(v) => v
            .as_record()
            .cloned()
            .ok_or_else(|| no(err::MALFORMED, "fields are a record"))?,
    };
    let mut fields: Vec<(u64, Value)> = Vec::new();
    for (k, v) in given.iter() {
        if *k < 1 || *k > MAX_FIELD_KEY || *k == AUTHOR_OWNED_FIELD {
            return Err(no(
                err::FAILED,
                format!("field {k} is not one a node may set"),
            ));
        }
        fields.push((*k, v.clone()));
    }
    let files: Vec<String> = match rec.get(4) {
        None => Vec::new(),
        Some(v) => v
            .as_list()
            .ok_or_else(|| no(err::MALFORMED, "files are a list of paths"))?
            .iter()
            .map(|p| {
                p.as_text()
                    .map(str::to_owned)
                    .ok_or_else(|| no(err::MALFORMED, "a file is its path, as text"))
            })
            .collect::<Result<_, _>>()?,
    };
    if conn.isolated {
        // each is then only the name the open file beside it is sent by
        by_file_alone(files.len() == open.len())?;
        open.iter().try_for_each(an_ordinary_file)?;
        for f in &files {
            if std::path::Path::new(f).file_name() != Some(f.as_ref()) {
                return Err(no(err::MALFORMED, "a file's name is a name, not a path"));
            }
        }
    }
    for f in files.iter().filter(|_| !conn.isolated) {
        if !std::fs::metadata(f).is_ok_and(|m| m.is_file()) {
            return Err(no(
                err::FAILED,
                format!("{f} is not a file this device can read"),
            ));
        }
    }
    let node = fields
        .iter()
        .fold(Record::new(), |r, (k, v)| r.with(*k, v.clone()));
    if text.len() + node.encode().len() > MOST_PROPOSED {
        return Err(no(
            err::FAILED,
            format!("a message proposed is at most {MOST_PROPOSED} bytes, its node too"),
        ));
    }
    let targets = targets(d);
    if targets.is_empty() {
        return Ok(Record::new());
    }
    let what = format!(
        "{} wants to send a message: \u{201c}{}\u{201d}. Choose where it goes, or say no.",
        conn.named,
        text.trim()
    );
    let asks = Asks::Propose(Box::new(Proposed {
        text: text.clone(),
        kind,
        fields,
        files: files.clone(),
        targets: targets.clone(),
    }));
    let said = d.apps.ask(d, &conn.program, &conn.named, asks, what).await;
    let picked = said
        .space
        .filter(|p| said.yes && targets.iter().any(|t| t.0 == *p));
    let Some(space) = picked else {
        return Ok(Record::new());
    };
    let attached = match conn.isolated {
        false => crate::contacts::encode_attachments(d, &space, &files).await,
        true => {
            let opened = files.into_iter().zip(open).map(|(name, mut f)| {
                f.rewind()?;
                Ok((name, f))
            });
            crate::contacts::encode_opened(d, &space, opened).await
        }
    };
    let sent = match attached {
        Ok(a) => post(d, &space, &text, kind, node, &a),
        Err(e) => Err(e),
    };
    match sent {
        Ok(()) => Ok(Record::new().with(2, true)),
        Err(e) => {
            tracing::info!("a message a program proposed was not sent: {e:#}");
            Ok(Record::new())
        }
    }
}

/// Writes a proposed message in `space`, the node of `kind` under it, and
/// its files, in one entry (D318, `basics/links.md`).
pub(crate) fn post(
    d: &Arc<Daemon>,
    space: &SpaceId,
    text: &str,
    kind: [u8; 32],
    node: Record,
    attachments: &[relationship::Attachment],
) -> anyhow::Result<()> {
    let ops = {
        let core = d.core();
        let me = core.me().ok_or_else(|| anyhow::anyhow!("no identity"))?;
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let sp = sp.ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        anyhow::ensure!(
            !sp.has_left(&me) && sp.role_of(&me).unwrap_or(0) >= cardinal_space::group::WRITER,
            "this person may not write there"
        );
        let conversation = relationship::conversation(sp)
            .ok_or_else(|| anyhow::anyhow!("that space is not open here"))?;
        let mut fields = Record::new().with(AUTHOR_OWNED_FIELD, 1u32);
        for (k, v) in node.iter() {
            fields.insert(*k, v.clone());
        }
        let mut ops = vec![
            relationship::create_with(conversation, text, None, attachments),
            SpaceOp::create_under(NodeKind::Named(kind), 0, "", fields),
        ];
        ops.extend(relationship::shared_files(attachments, Some(now_ms())));
        ops
    };
    let size: usize = ops.iter().map(|o| o.record().encode().len() + 8).sum();
    anyhow::ensure!(
        size <= crate::core::MAX_ENTRY_OPS_BYTES,
        "the message and its node do not fit one entry"
    );
    let written = d
        .write_and_push_if(space, ops, |_| true)?
        .ok_or_else(|| anyhow::anyhow!("nothing was written"))?;
    anyhow::ensure!(
        written.len() == 1,
        "the message and its node did not fit one entry"
    );
    d.bump();
    Ok(())
}

/// The most a live message on the `ephemeral` service is from a contact's
/// device (`spaces.md#ephemeral-messages`, D180): 192 bytes, encoded,
/// labels and all.
const MOST_LIVE: usize = crate::calls::MAX_SIGNAL;

/// A live message (D322): `{0: the application, by its document's hash;
/// 1: the space's id; 2: the program's payload}`. Its field 0 is bytes, so
/// it is no call's signal (`calls.md#signals`).
fn live_message(root: &[u8; 32], space: &SpaceId, data: &[u8]) -> Record {
    Record::new()
        .with(0, *root)
        .with(1, *space)
        .with(2, data.to_vec())
}

/// The most bytes a program's payload may be: what leaves a live message
/// at [`MOST_LIVE`] with its labels.
pub fn most_payload() -> usize {
    let labels = live_message(&[0xff; 32], &[0xff; 32], &[]).encode().len();
    // the payload's own length takes a byte or two more as it grows
    let mut n = MOST_LIVE.saturating_sub(labels);
    while n > 0
        && live_message(&[0xff; 32], &[0xff; 32], &vec![0; n])
            .encode()
            .len()
            > MOST_LIVE
    {
        n -= 1;
    }
    n
}

/// `send` (D322): a payload of the program's for a space it may change, to
/// the online devices of the other members whose devices this one is in
/// session with, as an ephemeral message labeled by the space and its
/// application; and to the person's own other devices in session where the
/// same program is approved for that space, so that it is open live on
/// both. Nothing is kept and nothing says whether it arrived.
fn send(d: &Arc<Daemon>, conn: &Conn, rec: &Record) -> Answer {
    let (id, root, change) = space_of(d, conn, rec, 1)?;
    if !change {
        return Err(no(
            err::NOT_APPROVED,
            "this program may not change that space",
        ));
    }
    let data = rec
        .get(2)
        .and_then(Value::as_bytes)
        .ok_or_else(|| no(err::MALFORMED, "data is bytes"))?;
    let message = live_message(&root, &id, data);
    if message.encode().len() > MOST_LIVE {
        return Err(no(
            err::FAILED,
            format!("what is sent live is at most {} bytes", most_payload()),
        ));
    }
    let others: Vec<[u8; 32]> = {
        let core = d.core();
        let me = core.me();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        sp.map(|sp| {
            sp.present()
                .into_iter()
                .filter(|m| Some(*m) != me && !sp.has_left(m))
                .collect()
        })
        .unwrap_or_default()
    };
    let mut sessions: Vec<cardinal_link::Session> =
        others.iter().flat_map(|w| d.sessions_of(w)).collect();
    // and members' devices linked for the space through a token, as two
    // who are not contacts are once nobody connected to both is there
    // (round 1220d, `crate::members`)
    let linked = d.member_sessions(&id).into_iter();
    sessions.extend(linked.filter(|(w, _)| others.contains(w)).map(|(_, s)| s));
    sessions.extend(own_devices_given(d, &conn.program, &id));
    let message = Value::Record(message);
    for s in sessions {
        send_live(s, message.clone());
    }
    Ok(Record::new())
}

/// The sessions with the person's own other devices on which `program` is
/// approved for `space`, as each device's approvals in the account say,
/// spaces taken for programs included (D320).
fn own_devices_given(d: &Daemon, program: &str, space: &SpaceId) -> Vec<cardinal_link::Session> {
    let own = d.own_sessions_keyed();
    let core = d.core();
    own.into_iter()
        .filter(|(device, _)| approved_in(&core, device, program).contains_key(space))
        .map(|(_, s)| s)
        .collect()
}

/// Whether an ephemeral message is a program's live message (D322): its
/// field 0 is 32 bytes, and not the clipboard's name; or it is one passed
/// on by another member (D325), with no field 0 and 32 bytes in field 3.
pub fn is_live(v: &Value) -> bool {
    let Some(r) = v.as_record() else {
        return false;
    };
    let b32 = |k| {
        r.get(k)
            .and_then(Value::as_bytes)
            .is_some_and(|b| b.len() == 32)
    };
    match r.get(0) {
        Some(_) => b32(0) && !crate::clipboard::is_clip(v),
        None => b32(3),
    }
}

/// A live message passed on (D325): `{1: the space's id; 2: the payload;
/// 3: the identity id of the member whose device sent it}`. The space
/// names its application, so field 0 gives way to the sender, and it is
/// as long as the message it passes on.
fn passed_message(space: &SpaceId, data: &[u8], from: &[u8; 32]) -> Record {
    Record::new()
        .with(1, *space)
        .with(2, data.to_vec())
        .with(3, *from)
}

/// A live message from another member's device (D322), or from one of the
/// person's own, handed to the programs approved here for its space, as a
/// `received` event, from the person's own handle where it came from their
/// own device. Taken only from a contact's device or the person's own, at
/// most [`MOST_LIVE`] bytes (one rule for both, though the base allows an
/// own device more), of the three fields it must have, about a space of
/// that application held and joined here of which the sender is a member
/// who has not left; and not from an identity known to be contested or
/// frozen, or refused.
///
/// One passed on (D325, [`passed_message`]) is from the member field 3
/// names, as the member's device that passed it on says: taken where
/// both are members who have not left, and not where this device took
/// it already, directly or passed on by another ([`LiveTaken`]). One taken
/// directly is passed on once, to the devices of the space's other
/// members this device is in session with, so that it reaches members
/// who are not the sender's contacts; one passed on is never passed on
/// again. `false` where it is malformed, for the stream to be reset so;
/// anything else not taken is dropped in silence.
pub fn live_came(d: &Daemon, s: &cardinal_link::Session, v: &Value) -> bool {
    use crate::daemon::PeerKind;
    let me = d.core().me();
    // the spaces a member's device linked through a token is for, the one
    // thing it may send about (round 1220d, `crate::members`): more than
    // one where the session was reached with more than one token (1220f)
    let mut linked = None;
    let by = match d.classify(s) {
        PeerKind::Contact(who, _) | PeerKind::Inviting(who, Some(_)) => who,
        // the person's own other device: from the person
        PeerKind::Own(_) => match me {
            Some(me) => me,
            None => return true,
        },
        PeerKind::Token(token, Some(asker)) => {
            let spaces = d.member_spaces(&token, &asker);
            if spaces.is_empty() {
                return true;
            }
            linked = Some(spaces);
            asker.identity
        }
        _ => return true,
    };
    if v.encode().len() > MOST_LIVE {
        return false;
    }
    let Some(r) = v.as_record() else {
        return false;
    };
    let b32 = |k| -> Option<[u8; 32]> { r.get(k)?.as_bytes()?.try_into().ok() };
    let data = r.get(2).and_then(Value::as_bytes);
    let passed = r.get(0).is_none();
    let (root, space, from, data) = match (passed, b32(0), b32(1), b32(3), data) {
        (false, Some(root), Some(space), None, Some(data)) => (Some(root), space, by, data),
        (true, None, Some(space), Some(from), Some(data)) => (None, space, from, data),
        _ => return false,
    };
    let ok = {
        let core = d.core();
        let sp = core.spaces.get(&space).and_then(|h| h.space.as_ref());
        let member =
            |sp: &cardinal_space::Space, w: &[u8; 32]| sp.present().contains(w) && !sp.has_left(w);
        let refused = |w: &[u8; 32]| {
            core.contacts()
                .iter()
                .any(|c| c.identity == *w && c.refused)
        };
        linked
            .as_ref()
            .is_none_or(|l| l.contains(&core.current(&space)))
            && core.untrusted(&from).is_none()
            && core.untrusted(&by).is_none()
            && !refused(&from)
            && me.is_some()
            && !(passed && Some(from) == me)
            && sp.is_some_and(|sp| {
                root.is_none_or(|root| sp.profile() == Profile::Named(root))
                    && matches!(sp.profile(), Profile::Named(_))
                    && core.is_joined(&space)
                    && !me.is_some_and(|m| sp.has_left(&m))
                    && member(sp, &from)
                    && member(sp, &by)
            })
    };
    if !ok {
        return true;
    }
    let key = taken_key(&from, &space, data);
    if !lock(&d.apps.taken).take(key, passed) {
        return true;
    }
    let _ = d.apps.live.send((space, from, data.to_vec()));
    if !passed {
        pass_on(d, s, &space, &from, data);
    }
    true
}

/// Passes a live message taken directly on, once, to the devices of the
/// space's other members, and of the person's own, that this device is in
/// session with (D325): not to the device it came from, nor to any of its
/// sender's, nor to the person's own where it is the person's own. A
/// member who is not the sender's contact is reached so through a member
/// who is both's, as what they write is (`spaces.md#holding-a-space`).
fn pass_on(
    d: &Daemon,
    came: &cardinal_link::Session,
    space: &SpaceId,
    from: &[u8; 32],
    data: &[u8],
) {
    let (others, me) = {
        let core = d.core();
        let me = core.me();
        let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
        let others: Vec<[u8; 32]> = sp
            .map(|sp| {
                sp.present()
                    .into_iter()
                    .filter(|m| Some(*m) != me && m != from && !sp.has_left(m))
                    .collect()
            })
            .unwrap_or_default();
        (others, me)
    };
    let mut sessions: Vec<cardinal_link::Session> =
        others.iter().flat_map(|w| d.sessions_of(w)).collect();
    // and members' devices linked for the space through a token
    let linked = d.member_sessions(space).into_iter();
    sessions.extend(linked.filter(|(w, _)| others.contains(w)).map(|(_, s)| s));
    if me.is_some_and(|me| me != *from) {
        sessions.extend(d.own_sessions());
    }
    let here = came.peer_static();
    sessions.retain(|s| s.peer_static() != here);
    sessions.dedup_by_key(|s| s.peer_static());
    if sessions.is_empty() {
        return;
    }
    let message = Value::Record(passed_message(space, data, from));
    for s in sessions {
        send_live(s, message.clone());
    }
}

/// Sends one live message on a session of its own stream, in the
/// background: nothing says whether it arrived.
fn send_live(s: cardinal_link::Session, m: Value) {
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let sent = async {
            let mut st = s.open_stream(cardinal_link::Service::EPHEMERAL, Priority::RealTime)?;
            st.send_message(&m).await?;
            st.shutdown().await?;
            anyhow::Ok(())
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), sent).await;
    });
}

/// What `watch` tells of a space: its number, the person's name for it, and
/// for their own window how often something written here arrived, and how they
/// have its lists stand, which are told of as a change, for `members` and
/// `sort` to be asked again.
type SpaceNews = (u64, String, u64, u64);

/// Tells the program whenever a space it may see changed, with the
/// space's sequence number, each one at the start; and whenever the
/// person's name for it did, which goes with each (D370).
/// Where it asked, `tell_gone`, also of each that is no longer its to see.
async fn watch(d: &Arc<Daemon>, conn: &Conn, tell_gone: bool, mut r: Reader, mut w: Writer) {
    let mut changed = d.changed.subscribe();
    let mut stopping = d.stopping.subscribe();
    let mut live = d.apps.live.subscribe();
    let mut told: HashMap<SpaceId, SpaceNews> = HashMap::new();
    let mut told_ended: HashSet<SpaceId> = HashSet::new();
    loop {
        changed.borrow_and_update();
        let now: Vec<(SpaceId, SpaceNews, Option<String>)> = {
            let visible = visible(d, &conn.program);
            let core = d.core();
            let mut names = local_names(&core);
            let stand = match conn.is_window() {
                true => crate::sorted::marks(&core),
                false => HashMap::new(),
            };
            visible
                .iter()
                .filter_map(|(id, _, _)| {
                    let sp = core.spaces.get(id)?.space.as_ref()?;
                    let name = names.remove(id).unwrap_or_default();
                    let arrived = match conn.is_window() {
                        true => d.mailbox.arrived(id),
                        false => 0,
                    };
                    let stand = stand.get(id).copied().unwrap_or(0);
                    let news = (d.apps.seq(sp), name, arrived, stand);
                    Some((*id, news, core.succession_news(id).0))
                })
                .collect()
        };
        let seen = |id: &SpaceId| now.iter().any(|(n, _, _)| n == id);
        // those no longer the program's to see (D367), each with the one
        // in its place, where it may see that; one held and not open here
        // for the moment is not among them
        let gone: Vec<(SpaceId, Option<SpaceId>)> = {
            let core = d.core();
            let shut = |id: &SpaceId| core.spaces.get(id).is_some_and(|h| h.space.is_none());
            let left = told.keys().filter(|id| !seen(id) && !shut(id));
            left.map(|id| (*id, Some(core.current(id)).filter(|n| n != id && seen(n))))
                .collect()
        };
        // one given again after it was taken away is told of anew
        for (id, _) in &gone {
            told.remove(id);
            told_ended.remove(id);
        }
        // before what changed, so that a program puts the one in its place
        // where the old one was and shows neither a list missing nor one
        // twice; to one that asked, since programs from before D367 read
        // any event of a space as a change of it
        for (id, now) in gone.into_iter().filter(|_| tell_gone) {
            let ev = Record::new()
                .with(0, event::GONE)
                .with(1, space_handle(d, &conn.program, &id))
                .with_opt(2, now.map(|n| space_handle(d, &conn.program, &n)));
            if w.send(&ev.encode()).await.is_err() {
                return;
            }
        }
        for (id, news, ended) in now {
            if told.get(&id) != Some(&news) {
                let ev = Record::new()
                    .with(0, event::CHANGED)
                    .with(1, space_handle(d, &conn.program, &id))
                    .with(2, news.0)
                    .with(3, news.1.as_str());
                if w.send(&ev.encode()).await.is_err() {
                    return;
                }
                told.insert(id, news);
            }
            // and once, at the start or as it happens, that it ended with
            // nothing here in its place, and why: the person is told so
            // (`spaces.md#the-successor`, "Left out")
            let Some(why) = ended.filter(|_| !told_ended.contains(&id)) else {
                continue;
            };
            let ev = Record::new()
                .with(0, event::ENDED)
                .with(1, space_handle(d, &conn.program, &id))
                .with(2, why);
            if w.send(&ev.encode()).await.is_err() {
                return;
            }
            told_ended.insert(id);
        }
        // a live message is told as it comes, and changes wait their turn
        let came = tokio::select! {
            c = changed.changed() => if c.is_err() { return } else { None },
            _ = stopping.changed() => return,
            m = r.recv() => match m {
                Ok(Some(_)) => None,
                _ => return,
            },
            l = live.recv() => match l {
                Ok(l) => Some(l),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => None,
                Err(_) => return,
            },
        };
        match came {
            Some((space, from, data)) => {
                if let Some(ev) = received(d, conn, &space, &from, data) {
                    if w.send(&ev.encode()).await.is_err() {
                        return;
                    }
                }
            }
            None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
        }
    }
}

/// The `received` event of a live message (D322), for a program that may
/// see its space: the space's handle, the sender's, and the payload.
/// `None` for one that may not.
fn received(
    d: &Arc<Daemon>,
    conn: &Conn,
    space: &SpaceId,
    from: &[u8; 32],
    data: Vec<u8>,
) -> Option<Record> {
    if !visible(d, &conn.program)
        .iter()
        .any(|(id, _, _)| id == space)
    {
        return None;
    }
    let key = member_key(d).ok()?;
    Some(
        Record::new()
            .with(0, event::RECEIVED)
            .with(1, space_handle(d, &conn.program, space))
            .with(2, member_handle(&key, &conn.program, from))
            .with(3, data),
    )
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
    let id = d.apps.asked.next();
    lock(&d.apps.questions).push(Question {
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
        Asks::Applications { .. } => "applications",
        Asks::Share { .. } => "share",
        Asks::Unshare { .. } => "unshare",
        Asks::SetRole { .. } => "set-role",
        Asks::HandOn { .. } => "hand-on",
        Asks::Leave { .. } => "leave",
        Asks::Propose(_) => "propose",
        Asks::SendCopy(_) => "send-copy",
    }
}

/// Of a share, an unshare or a change of role: the person's name for the
/// space (D282).
fn share_name(d: &Daemon, a: &Asks) -> Option<String> {
    match a {
        Asks::Share { space, .. }
        | Asks::Unshare { space, .. }
        | Asks::SetRole { space, .. }
        | Asks::HandOn { space, .. } => Some(local_name(&d.core(), space)),
        Asks::Leave { space } => {
            let core = d.core();
            Some(local_name(&core, &core.current(space)))
        }
        Asks::SendCopy(c) => Some(local_name(&d.core(), &c.space)),
        _ => None,
    }
}

/// The role a question asks about: a share's default, or the one a change
/// of role asks for.
fn role_asked(a: &Asks) -> Option<&'static str> {
    match a {
        Asks::Share { role, .. } | Asks::SetRole { role, .. } => Some(role_name(*role)),
        _ => None,
    }
}

/// Of an unshare or a change of role: the person's name for the member.
fn who_asked(a: &Asks) -> Option<String> {
    match a {
        Asks::Unshare { name, .. } | Asks::SetRole { name, .. } | Asks::HandOn { name, .. } => {
            Some(name.clone())
        }
        _ => None,
    }
}

/// Of a leave: what leaving would leave behind as things are now, and the
/// question in words (D367).
fn leave_asked(d: &Daemon, q: &Question) -> Option<(crate::groups::LeavingAsked, String)> {
    let Asks::Leave { space } = &q.asks else {
        return None;
    };
    let now = d.core().current(space);
    let l = crate::groups::leaving_asked(d, &now);
    let name = share_name(d, &q.asks).unwrap_or_default();
    let back = match (l.what.days, l.what.ask.as_deref().unwrap_or_default()) {
        (Some(n), _) if l.what.alone => format!("You can bring it back for {n} days."),
        (Some(n), _) => format!("You can come back for {n} days."),
        (None, []) => "To come back, one of them would have to add you again.".to_owned(),
        (None, who) => format!(
            "To come back, {} would have to add you again.",
            who.join(" or ")
        ),
    };
    let mut what = match (l.what.alone, l.what.ended) {
        (true, true) => format!(
            "Delete {name}? It ended for you, and this deletes what you kept to read. {back}"
        ),
        (true, false) => format!("Delete {name}? {back}"),
        (false, _) => format!("Leave {name}? The others keep it. {back}"),
    };
    if !l.choose_admins.is_empty() {
        let who: Vec<&str> = l.choose_admins.iter().map(|s| s.name.as_str()).collect();
        what.push_str(&format!(
            " You own it: choose who looks after it once you leave, one or more of {}.",
            who.join(", ")
        ));
    }
    if !l.warning.is_empty() {
        what.push(' ');
        what.push_str(&l.warning);
    }
    Some((l, what))
}

/// Of a share, or of a copy to send: the question in words, by the name the
/// space goes by now, which may change while it waits (D370).
fn sharing_asked(d: &Daemon, q: &Question) -> Option<String> {
    match &q.asks {
        Asks::Share { space, role, .. } => Some(format!(
            "{} wants to share {}. Choose whom to share it with: they can {} unless you say \
             otherwise.",
            q.named,
            local_name(&d.core(), space),
            match *role >= cardinal_space::group::WRITER {
                true => "see and change it",
                false => "see it",
            }
        )),
        Asks::SendCopy(c) => Some(format!(
            "{} wants to send a copy of {}{}. It is theirs to keep: changes either of you makes \
             later stay your own. Choose where it goes, or say no.",
            q.named,
            c.called_now(&d.core()),
            match &c.holds {
                Some(h) => format!(" ({h})"),
                None => String::new(),
            }
        )),
        _ => None,
    }
}

/// The copy a question is of, or could be answered with (D368).
fn copy_asked(a: &Asks) -> Option<&Copied> {
    match a {
        Asks::Share { copy, .. } => copy.as_deref(),
        Asks::SendCopy(c) => Some(c),
        _ => None,
    }
}

/// The conversations and groups a question's answer may name.
fn targets_asked(a: &Asks) -> Option<&[(SpaceId, String, bool)]> {
    match a {
        Asks::Propose(p) => Some(&p.targets),
        _ => copy_asked(a).map(|c| &c.targets[..]),
    }
}

/// The names of the files a proposed message attaches.
fn file_names(files: &[String]) -> Vec<String> {
    files
        .iter()
        .map(|f| {
            std::path::Path::new(f)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| f.clone())
        })
        .collect()
}

/// A proposed node's fields as `basic-nodes` gives them: each value as its
/// encoding.
fn basic_fields(fields: &[(u64, Value)]) -> Vec<crate::api::BasicField> {
    fields
        .iter()
        .map(|(k, v)| crate::api::BasicField {
            key: *k,
            value: v.encode().into(),
        })
        .collect()
}

/// The questions waiting, but those nobody waits for any more, and those of
/// a space the person deleted meanwhile (D369), which are answered no: a yes
/// would share a space, or write in it, that they have deleted.
fn standing(d: &Daemon) -> std::sync::MutexGuard<'_, Vec<Question>> {
    let mut all = lock(&d.apps.questions);
    let core = d.core();
    all.retain_mut(|q| {
        let deleted = match &q.asks {
            Asks::Share { space, .. }
            | Asks::Unshare { space, .. }
            | Asks::SetRole { space, .. }
            | Asks::HandOn { space, .. } => core.is_deleted(&core.current(space)),
            Asks::SendCopy(c) => core.is_deleted(&core.current(&c.space)),
            // its asker sees that it was left
            Asks::Leave { .. } | Asks::Applications { .. } | Asks::Propose(_) => false,
        };
        if deleted {
            if let Some(tx) = q.answer.take() {
                let _ = tx.send(Said::default());
            }
        }
        q.answer.as_ref().is_some_and(|a| !a.is_closed())
    });
    all
}

/// `app-questions`: what programs ask the person, waiting.
pub fn questions(d: &Daemon) -> Vec<crate::api::AppQuestion> {
    let q = standing(d);
    q.iter()
        .map(|q| {
            let spaces = targets_asked(&q.asks).map(|all| {
                all.iter()
                    .map(|(id, name, group)| crate::api::AppSpace {
                        name: name.clone(),
                        space: *id,
                        group: group.then_some(true),
                        given: None,
                    })
                    .collect()
            });
            let proposed = match &q.asks {
                Asks::Propose(p) => Some(p),
                _ => None,
            };
            let (applications, change) = match &q.asks {
                Asks::Applications { asked, change } => {
                    (Some(asked.iter().map(asked_shown).collect()), Some(*change))
                }
                _ => (None, None),
            };
            let (leave, what) = leave_asked(d, q).unzip();
            crate::api::AppQuestion {
                asks: asks_name(&q.asks).into(),
                id: q.id,
                name: q.named.clone(),
                program: q.program.clone(),
                role: role_asked(&q.asks).map(Into::into),
                what: what
                    .or_else(|| sharing_asked(d, q))
                    .unwrap_or_else(|| q.what.clone()),
                spaces,
                space_name: share_name(d, &q.asks),
                who: who_asked(&q.asks),
                text: proposed.map(|p| p.text.clone()),
                files: proposed.map(|p| file_names(&p.files)),
                kind: proposed.map(|p| p.kind),
                fields: proposed.map(|p| basic_fields(&p.fields)),
                applications,
                change,
                leaving: leave.as_ref().map(|l| l.what.clone()),
                choose_admins: leave
                    .as_ref()
                    .map(|l| l.choose_admins.clone())
                    .filter(|a| !a.is_empty()),
                relayed_for: leave.map(|l| l.relayed_for).filter(|r| !r.is_empty()),
                copy: copy_asked(&q.asks).map(|c| c.shown(&d.core())),
            }
        })
        .collect()
}

fn asked_shown(w: &Wanted) -> crate::api::AskedApplication {
    let spaces = w
        .spaces
        .iter()
        .map(|(id, name, given)| app_space(id, name, *given));
    crate::api::AskedApplication {
        application: w.root,
        title: w.title.clone(),
        sentence: w.sentence.clone(),
        spaces: spaces.collect(),
    }
}

/// A space of an application, as the person's window lists it to choose:
/// their name for it, and whether the program has it.
fn app_space(id: &SpaceId, name: &str, given: bool) -> crate::api::AppSpace {
    crate::api::AppSpace {
        name: name.to_owned(),
        space: *id,
        group: None,
        given: Some(given),
    }
}

/// `app-questions`: what programs ask the person, waiting.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn questions_by_name(d: &Daemon) -> Json {
    let q = standing(d);
    let all: Vec<Json> = q
        .iter()
        .map(|q| {
            let spaces = targets_asked(&q.asks).map(|all| {
                all.iter()
                    .map(|(id, name, group)| {
                        json!({"name": name, "space": hex::encode(id),
                                   "group": group.then_some(true)})
                    })
                    .collect::<Vec<_>>()
            });
            let copy = copy_asked(&q.asks).map(|c| {
                json!({"called": c.called_now(&d.core()), "holds": c.holds, "thing": c.node.is_some(),
                           "files": c.files, "size": c.size})
            });
            let p = match &q.asks {
                Asks::Propose(p) => Some(p),
                _ => None,
            };
            let fields = p.map(|p| {
                p.fields
                    .iter()
                    .map(|(k, v)| json!({"key": k, "value": hex::encode(v.encode())}))
                    .collect::<Vec<_>>()
            });
            let (applications, change) = match &q.asks {
                Asks::Applications { asked, change } => (
                    Some(
                        asked
                            .iter()
                            .map(|w| {
                                let spaces: Vec<Json> = w
                                    .spaces
                                    .iter()
                                    .map(|(id, name, given)| {
                                        json!({"name": name, "space": hex::encode(id),
                                                   "given": given})
                                    })
                                    .collect();
                                json!({"application": hex::encode(w.root), "title": w.title,
                                           "sentence": w.sentence, "spaces": spaces})
                            })
                            .collect::<Vec<_>>(),
                    ),
                    Some(*change),
                ),
                _ => (None, None),
            };
            let (leave, what) = leave_asked(d, q).unzip();
            let leaving = leave.as_ref().map(|l| {
                json!({"alone": l.what.alone, "ended": l.what.ended, "days": l.what.days,
                       "ask": l.what.ask})
            });
            let choose: Option<Vec<Json>> = leave
                .as_ref()
                .filter(|l| !l.choose_admins.is_empty())
                .map(|l| {
                    l.choose_admins
                        .iter()
                        .map(|s| json!({"id": hex::encode(s.id), "name": s.name}))
                        .collect()
                });
            let relayed: Option<Vec<Json>> = leave
                .as_ref()
                .filter(|l| !l.relayed_for.is_empty())
                .map(|l| {
                    l.relayed_for
                        .iter()
                        .map(|r| {
                            json!({"a": r.a, "a_id": hex::encode(r.a_id),
                                   "b": r.b, "b_id": hex::encode(r.b_id)})
                        })
                        .collect()
                });
            json!({"id": q.id, "program": q.program, "name": q.named,
                   "what": what.or_else(|| sharing_asked(d, q)).unwrap_or_else(|| q.what.clone()),
                   "leaving": leaving, "choose_admins": choose,
                   "relayed_for": relayed, "copy": copy,
                   "applications": applications, "change": change,
                   "asks": asks_name(&q.asks), "role": role_asked(&q.asks), "spaces": spaces,
                   "space_name": share_name(d, &q.asks), "who": who_asked(&q.asks),
                   "text": p.map(|p| &p.text), "files": p.map(|p| file_names(&p.files)),
                   "kind": p.map(|p| hex::encode(p.kind)), "fields": fields})
        })
        .collect();
    json!({"questions": all})
}

/// A space's id, as a window gives it: its bytes, or its hex.
fn space_given(r: &crate::api::typed::Reference) -> anyhow::Result<SpaceId> {
    match r {
        crate::api::typed::Reference::Id(b) => {
            <[u8; 32]>::try_from(&b[..]).map_err(|_| anyhow::anyhow!("a space is its 32-byte id"))
        }
        crate::api::typed::Reference::Typed(t) => hex::decode(t)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| anyhow::anyhow!("a space is its id, in hex")),
    }
}

/// `app-answer`: the person's answer to a question.
pub async fn answer(
    d: &Arc<Daemon>,
    a: &crate::api::AppAnswerArgs,
) -> anyhow::Result<crate::api::Done> {
    let id = a.id.ok_or_else(|| anyhow::anyhow!("missing argument id"))?;
    // as the window gives them: text as typed, an id given as bytes held
    // as one, its start or whole, as every other request takes a person
    // (D283)
    let people: Vec<String> = a
        .people
        .iter()
        .flatten()
        .map(|p| p.held().into_owned())
        .collect();
    let role = match a.role.as_deref() {
        None | Some("") => None,
        Some("reader") => Some(cardinal_space::group::READER),
        Some("writer") => Some(cardinal_space::group::WRITER),
        Some(r) => anyhow::bail!("a role is reader or writer, not {r}"),
    };
    let space = a.space.as_ref().map(space_given).transpose()?;
    let chosen = match &a.spaces {
        None => None,
        Some(all) => Some(all.iter().map(space_given).collect::<Result<_, _>>()?),
    };
    let said = Said {
        yes: a.yes == Some(true),
        people,
        role,
        space,
    };
    let leaving = LeaveHow {
        admins: a.admins.clone().unwrap_or_default(),
        anyway: a.anyway == Some(true),
    };
    drop(standing(d));
    if answered_with_a_copy(d, id, &said, a.copy == Some(true)).await? {
        return Ok(crate::api::Done {});
    }
    take_answer(d, id, said, chosen, leaving)?;
    d.bump();
    Ok(crate::api::Done {})
}

/// `app-answer`: the person's answer to a question.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn answer_by_name(d: &Arc<Daemon>, req: &Json) -> anyhow::Result<Json> {
    let id = req["id"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("missing argument id"))?;
    let yes = req["yes"].as_bool() == Some(true);
    let people: Vec<String> = req["people"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_owned))
        .collect();
    let role = match req["role"].as_str() {
        None | Some("") => None,
        Some("reader") => Some(cardinal_space::group::READER),
        Some("writer") => Some(cardinal_space::group::WRITER),
        Some(r) => anyhow::bail!("a role is reader or writer, not {r}"),
    };
    let one = |t: &str| {
        hex::decode(t)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| anyhow::anyhow!("a space is its id, in hex"))
    };
    let space = req["space"].as_str().map(one).transpose()?;
    let chosen = match req["spaces"].as_array() {
        None => None,
        Some(all) => Some(
            all.iter()
                .filter_map(|s| s.as_str())
                .map(one)
                .collect::<Result<_, _>>()?,
        ),
    };
    let said = Said {
        yes,
        people,
        role,
        space,
    };
    let admins = req["admins"].as_array().into_iter().flatten();
    let leaving = LeaveHow {
        admins: admins
            .filter_map(|p| p.as_str())
            .map(|p| crate::api::typed::Reference::Typed(p.to_owned()))
            .collect(),
        anyway: req["anyway"].as_bool() == Some(true),
    };
    if answered_with_a_copy(d, id, &said, req["copy"].as_bool() == Some(true)).await? {
        return Ok(json!({}));
    }
    take_answer(d, id, said, chosen, leaving)?;
    d.bump();
    Ok(json!({}))
}

/// What a yes to a leave says besides (D367), as `app-leave` takes it.
#[derive(Default)]
struct LeaveHow {
    admins: Vec<crate::api::typed::Reference>,
    anyway: bool,
}

/// Sends a copy where that is the answer (D368): to a share, with `copy`;
/// to the question for a copy alone, any yes. It has gone when this
/// returns. Where it could not be sent the question goes on waiting, and
/// the person is told why. False where the answer is another.
async fn answered_with_a_copy(
    d: &Arc<Daemon>,
    id: u64,
    said: &Said,
    copy: bool,
) -> anyhow::Result<bool> {
    let (asked, alone) = {
        let all = lock(&d.apps.questions);
        let Some(q) = all.iter().find(|q| q.id == id) else {
            // said by what takes every other answer
            return Ok(false);
        };
        let alone = matches!(q.asks, Asks::SendCopy(_));
        if !said.yes || !(copy || alone) {
            return Ok(false);
        }
        let asked = copy_asked(&q.asks).cloned();
        let none = || anyhow::anyhow!("that question has no copy to send");
        (asked.ok_or_else(none)?, alone)
    };
    let to = said
        .space
        .ok_or_else(|| anyhow::anyhow!("say where to send it, of those listed"))?;
    anyhow::ensure!(
        asked.targets.iter().any(|t| t.0 == to),
        "that is not one this question lists"
    );
    // once, though it is said twice while the first is on its way
    struct Sending<'a>(&'a Apps, u64);
    impl Drop for Sending<'_> {
        fn drop(&mut self) {
            lock(&self.0.sending).remove(&self.1);
        }
    }
    anyhow::ensure!(lock(&d.apps.sending).insert(id), "it is being sent already");
    let _sending = Sending(&d.apps, id);
    crate::sent_copies::send(d, &asked, &to).await?;
    let mut all = lock(&d.apps.questions);
    let at = all.iter().position(|q| q.id == id);
    if let Some(tx) = at.and_then(|at| all.remove(at).answer) {
        // to a share it is a no: a program is not told of a copy it did
        // not ask for
        let _ = tx.send(Said {
            yes: alone,
            ..Said::default()
        });
    }
    drop(all);
    d.bump();
    Ok(true)
}

/// Answers the waiting question `id`, checking that the answer fits it: a
/// share says whom to; a yes to a message, where it goes. A yes to the one
/// question for applications is written here, before the program hears of
/// it, to every space of them where `chosen` is absent and else to those
/// alone; a no to it is remembered. Where that cannot be written the
/// question goes on waiting, and the person is told why. A yes to a leave
/// leaves the space here, likewise, asked first as `app-leave` is (D367).
fn take_answer(
    d: &Arc<Daemon>,
    id: u64,
    said: Said,
    chosen: Option<HashSet<SpaceId>>,
    leaving: LeaveHow,
) -> anyhow::Result<()> {
    let to_leave = lock(&d.apps.questions).iter().find_map(|q| match &q.asks {
        Asks::Leave { space } if q.id == id && said.yes => Some(*space),
        _ => None,
    });
    if let Some(space) = to_leave {
        let now = crate::api::typed::Reference::Id(d.core().current(&space).to_vec());
        leave(d, now.as_ref(), &leaving.admins, leaving.anyway)?;
        let mut all = lock(&d.apps.questions);
        // its asker, which sees that the space was left, may have taken it
        // off the list first
        let at = all.iter().position(|q| q.id == id);
        if let Some(tx) = at.and_then(|at| all.remove(at).answer) {
            let _ = tx.send(said);
        }
        return Ok(());
    }
    let q = {
        let mut all = lock(&d.apps.questions);
        let at = all.iter().position(|q| q.id == id);
        let at = at.ok_or_else(|| anyhow::anyhow!("no question {id} is waiting"))?;
        match &all[at].asks {
            Asks::Share { .. } => {
                anyhow::ensure!(
                    !said.yes || !said.people.is_empty(),
                    "say whom to share it with"
                );
            }
            // where the message goes: one of those listed, always named,
            // since a window that does not name one has not shown where
            // (D318)
            Asks::Propose(p) if said.yes => {
                let s = said
                    .space
                    .ok_or_else(|| anyhow::anyhow!("say where to send it, of those listed"))?;
                anyhow::ensure!(
                    p.targets.iter().any(|t| t.0 == s),
                    "that is not one this question lists"
                );
            }
            Asks::Applications { asked, .. } if said.yes => {
                // one space alone is no answer to this question, and is
                // not taken for a yes to all of them
                anyhow::ensure!(
                    said.space.is_none(),
                    "say which in spaces, or leave it out for all of them"
                );
                let listed = |s: &SpaceId| {
                    asked
                        .iter()
                        .any(|w| w.spaces.iter().any(|(id, _, _)| id == s))
                };
                anyhow::ensure!(
                    chosen.iter().flatten().all(listed),
                    "that space is not one this question lists"
                );
            }
            _ => {}
        }
        all.remove(at)
    };
    if let Asks::Applications { asked, change } = &q.asks {
        if let Err(e) = answered(d, &q, asked, *change, said.yes, chosen) {
            lock(&d.apps.questions).push(q);
            return Err(e);
        }
    }
    if let Some(tx) = q.answer {
        let _ = tx.send(said);
    }
    Ok(())
}

/// Writes the person's answer to what a program asked for (D366): a yes in
/// the account, in one entry for every application asked; a no on this
/// device.
fn answered(
    d: &Arc<Daemon>,
    q: &Question,
    asked: &[Wanted],
    change: bool,
    yes: bool,
    chosen: Option<HashSet<SpaceId>>,
) -> anyhow::Result<()> {
    if !yes {
        let of: Vec<([u8; 32], String)> = asked.iter().map(|w| (w.root, w.title.clone())).collect();
        d.apps.asked.no(&q.program, &q.named, &of, change);
        return Ok(());
    }
    // one that sees some already and asks to change them has the same
    // ones after a yes, though it is said of all of them
    let had = standings(&approvals(&d.core()), &d.keys.key(), &q.program);
    let which = |root: &[u8; 32]| match &chosen {
        Some(these) => Which::These(these.clone()),
        None if had.contains_key(root) => Which::AsItWas,
        None => Which::All,
    };
    let shown: Vec<Vec<SpaceId>> = asked
        .iter()
        .map(|w| w.spaces.iter().map(|(id, _, _)| *id).collect())
        .collect();
    let me = d.keys.key();
    let yeses = asked.iter().zip(&shown).map(|(w, shown)| Yes {
        device: &me,
        program: &q.program,
        named: &q.named,
        root: w.root,
        title: &w.title,
        change,
        which: which(&w.root),
        shown,
    });
    write_yeses(d, &yeses.collect::<Vec<_>>())?;
    let roots: Vec<[u8; 32]> = asked.iter().map(|w| w.root).collect();
    d.apps.asked.yes(&q.program, &roots);
    Ok(())
}

/// Writes yeses in the account, judged against it as it is then.
fn write_yeses(d: &Arc<Daemon>, yeses: &[Yes]) -> anyhow::Result<()> {
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push_with(&account, |core| {
        let ops: Vec<SpaceOp> = yeses.iter().flat_map(|y| yes_ops(core, y)).collect();
        Ok((!ops.is_empty()).then_some(ops))
    })?;
    Ok(())
}

/// What an approval covers, in words that follow "may see": the person's
/// name for its one space, or that it covers nothing, as one made before
/// approvals were for one space does (D105). Gives the space where one held
/// has that id.
fn covers(core: &Core, a: &Approval) -> (String, Option<SpaceId>) {
    let space = match &a.covers {
        Covers::Space(space) => space,
        Covers::Application { chosen, title, .. } => {
            return (covers_of(title, *chosen), None);
        }
    };
    if core.spaces.contains_key(space) {
        let name = local_name(core, space);
        let name = if name.is_empty() {
            hex::encode(&space[..8])
        } else {
            name
        };
        return (name, Some(*space));
    }
    (
        "nothing: it was made for every space of an application, and covers none now".into(),
        None,
    )
}

/// What an approval for an application covers, in words (D366).
fn covers_of(title: &str, chosen: bool) -> String {
    let title = plain_name(title);
    match (title.is_empty(), chosen) {
        (false, false) => format!("everything of yours in {title}, now and later"),
        (false, true) => format!("only what you chose in {title}"),
        (true, false) => "everything of yours in an application, now and later".into(),
        (true, true) => "only what you chose in an application".into(),
    }
}

/// The title of an application, from the document node of a space of it.
fn title_held(core: &Core, root: &[u8; 32]) -> Option<String> {
    let mut held = core.spaces.values().filter_map(|h| h.space.as_ref());
    let sp = held.find(|sp| sp.profile() == Profile::Named(*root))?;
    let docs = application::documents_in(sp.state());
    docs.into_iter().find(|d| d.name == *root).map(|d| d.title)
}

/// `approvals`: every approval of the person's, on every device. An
/// application's is one row, though two devices made it at once, and lists
/// the person's spaces of it with whether the program has each; that for
/// one space names the row it is under (`under`).
pub fn list_approvals(d: &Daemon) -> Vec<crate::api::ApprovalShown> {
    let core = d.core();
    let acc = core.account().and_then(|a| a.space.as_ref());
    let me = d.keys.key();
    let all = approvals(&core);
    let mut out = Vec::new();
    for a in &all {
        let (words, space) = covers(&core, a);
        let mut row = crate::api::ApprovalShown {
            change: a.change,
            covers: words,
            device: acc.and_then(|s| account::device_name(s.state(), &a.device)),
            id: a.node,
            name: a.named.clone(),
            program: a.program.clone(),
            revoked: a.revoked,
            this_device: a.device == me,
            space,
            application: None,
            title: None,
            all: None,
            spaces: None,
            under: None,
        };
        let stand = standings(&all, &a.device, &a.program);
        match &a.covers {
            Covers::Application { root, .. } => {
                let s = &stand[root];
                if s.nodes[0] != a.node {
                    continue;
                }
                let given = spaces_given(&core, &all, &a.device, &a.program, Some(root));
                let spaces = spaces_in(&core, root);
                row.covers = covers_of(&s.title, s.chosen);
                row.change = s.change;
                row.revoked = s.off;
                row.application = Some(*root);
                row.title = Some(plain_name(&s.title));
                row.all = Some(!s.chosen);
                let spaces = spaces.iter();
                row.spaces = Some(
                    spaces
                        .map(|(id, name)| app_space(id, name, given.contains_key(id)))
                        .collect(),
                );
            }
            Covers::Space(space) => {
                row.application = application_of(&core, &core.current(space));
                row.title = row.application.and_then(|root| title_held(&core, &root));
                if let Some(s) = row.application.and_then(|root| stand.get(&root)) {
                    row.revoked |= s.off;
                    row.under = Some(s.nodes[0]);
                }
            }
        }
        out.push(row);
    }
    out
}

/// `approvals`' `refused`: what programs on this device were refused twice,
/// and are asked for no more.
pub fn list_refused(d: &Daemon) -> Vec<crate::api::RefusedProgram> {
    let core = d.core();
    d.apps
        .asked
        .no_more()
        .into_iter()
        .map(|r| crate::api::RefusedProgram {
            id: r.id(),
            program: r.program,
            name: r.named,
            application: r.application,
            title: r.title,
            change: r.change,
            spaces: spaces_in(&core, &r.application)
                .iter()
                .map(|(id, name)| app_space(id, name, false))
                .collect(),
        })
        .collect()
}

/// `approvals`: every approval of the person's, on every device.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn list_approvals_by_name(d: &Daemon) -> Json {
    let spaces = |all: Option<Vec<crate::api::AppSpace>>| {
        all.map(|all| {
            all.iter()
                .map(|s| json!({"name": s.name, "space": hex::encode(s.space), "given": s.given}))
                .collect::<Vec<_>>()
        })
    };
    let all: Vec<Json> = list_approvals(d)
        .into_iter()
        .map(|a| {
            json!({"id": hex::encode(a.id), "device": a.device, "program": a.program, "name": a.name,
                   "covers": a.covers, "change": a.change,
                   "revoked": a.revoked, "this_device": a.this_device,
                   "space": a.space.map(hex::encode),
                   "application": a.application.map(hex::encode), "title": a.title,
                   "all": a.all, "spaces": spaces(a.spaces), "under": a.under.map(hex::encode)})
        })
        .collect();
    let refused: Vec<Json> = list_refused(d)
        .into_iter()
        .map(|r| {
            json!({"id": hex::encode(r.id), "program": r.program, "name": r.name,
                   "application": hex::encode(r.application), "title": r.title,
                   "change": r.change, "spaces": spaces(Some(r.spaces))})
        })
        .collect();
    json!({"approvals": all, "refused": refused})
}

/// What an id, or the start of it in hex, given as bytes too, names of
/// `ids`: the way by name read it so (DEVIATIONS.md, Old oddities kept).
fn one_named(id: &str, ids: impl Iterator<Item = [u8; 16]>) -> anyhow::Result<[u8; 16]> {
    let found: Vec<[u8; 16]> = ids
        .filter(|n| !id.is_empty() && hex::encode(n).starts_with(id))
        .collect();
    match found[..] {
        [one] => Ok(one),
        [] => anyhow::bail!("there is no approval {id}"),
        _ => anyhow::bail!("more than one approval starts with {id}"),
    }
}

/// `approval-revoke`: sets an approval's field 6. Of an application's it is
/// turned off for the program, with every space of it; of one space's, the
/// program has that space no longer, which is refused while it has all of
/// its application.
pub fn revoke(d: &Arc<Daemon>, id: crate::api::Ref<'_>) -> anyhow::Result<crate::api::Done> {
    let id = match id {
        crate::api::Ref::Typed(t) => t.to_ascii_lowercase(),
        crate::api::Ref::Id(b) => b.hex().to_ascii_lowercase(),
    };
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push_with(&account, |core| {
        let all = approvals(core);
        let node = one_named(&id, all.iter().map(|a| a.node))?;
        let a = all.iter().find(|a| a.node == node).expect("found in it");
        let mut stand = standings(&all, &a.device, &a.program);
        let nodes = match &a.covers {
            Covers::Application { root, .. } => stand.remove(root).expect("of it").nodes,
            Covers::Space(space) => {
                let root = application_of(core, &core.current(space));
                let of = root.and_then(|root| stand.remove(&root));
                if let Some(s) = of.filter(|s| !s.off && !s.chosen) {
                    anyhow::bail!(
                        "{} has everything of yours in {}: choose which it may have, or turn \
                         it off",
                        a.named,
                        plain_name(&s.title)
                    );
                }
                vec![node]
            }
        };
        let ops = nodes.into_iter().map(|n| account::set_field(n, 6, true));
        Ok(Some(ops.collect()))
    })?;
    Ok(crate::api::Done {})
}

/// `approval-set` (D366): what a program may have of an application, by the
/// approval's id, or by that of a `refused` one: all of it, now and later;
/// only `spaces`; or, with `all` no and no `spaces`, only those chosen
/// before. With neither, it is turned on again as it was.
pub fn set_approval(
    d: &Arc<Daemon>,
    a: &crate::api::ApprovalSetArgs,
) -> anyhow::Result<crate::api::Done> {
    let id = match a.id.as_ref().map(|r| r.as_ref()) {
        None => anyhow::bail!("missing argument id"),
        Some(crate::api::Ref::Typed(t)) => t.to_ascii_lowercase(),
        Some(crate::api::Ref::Id(b)) => b.hex().to_ascii_lowercase(),
    };
    let which = match (a.all, &a.spaces) {
        (Some(true), Some(_)) => anyhow::bail!("say all of them, or which, not both"),
        (Some(true), None) => Which::All,
        (_, Some(these)) => Which::These(these.iter().map(space_given).collect::<Result<_, _>>()?),
        (Some(false), None) => Which::Chosen,
        (None, None) => Which::AsItWas,
    };
    let me = d.keys.key();
    let refused = d.apps.asked.no_more();
    let account = d
        .core()
        .account_id()
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let mut said = None;
    d.write_and_push_with(&account, |core| {
        let all = approvals(core);
        let ids = all.iter().map(|a| a.node);
        let id = one_named(&id, ids.chain(refused.iter().map(|r| r.id())))?;
        let (device, program, named, root, title, change) = match all.iter().find(|a| a.node == id)
        {
            Some(a) => {
                let Covers::Application { root, title, .. } = &a.covers else {
                    anyhow::bail!("that is for one thing alone: it can only be taken back");
                };
                (a.device, &a.program, &a.named, *root, title, false)
            }
            None => {
                let r = refused.iter().find(|r| r.id() == id).expect("found in it");
                (me, &r.program, &r.named, r.application, &r.title, r.change)
            }
        };
        let shown: Vec<SpaceId> = spaces_in(core, &root)
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        if let Which::These(these) = &which {
            anyhow::ensure!(
                these.iter().all(|s| shown.contains(s)),
                "that is not one of yours in {}",
                plain_name(title)
            );
        }
        if which == Which::AsItWas {
            anyhow::ensure!(
                standings(&all, &device, program).contains_key(&root),
                "say all of them, or which"
            );
        }
        let ops = yes_ops(
            core,
            &Yes {
                device: &device,
                program,
                named,
                root,
                title,
                change,
                which: which.clone(),
                shown: &shown,
            },
        );
        said = Some((device == me, program.clone(), root));
        Ok((!ops.is_empty()).then_some(ops))
    })?;
    if let Some((true, program, root)) = said {
        d.apps.asked.yes(&program, &[root]);
    }
    d.bump();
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
type Offered = (
    SpaceId,
    String,
    String,
    Option<(String, String)>,
    Option<String>,
);

/// What `who` offers this person, each space once, by the newest offer of
/// it: whoever is added again, after its name was changed for the one who
/// offers it, is offered it by the name it has now (D370).
fn newest_offers(core: &Core, who: &[u8; 32]) -> Vec<cardinal_space::group::Offer> {
    let mut all = core.offers_from(who);
    all.sort_by_key(|o| std::cmp::Reverse((o.made, o.node)));
    let mut seen = HashSet::new();
    all.retain(|o| seen.insert(o.space));
    all.sort_by(|a, b| (&a.name, a.node).cmp(&(&b.name, b.node)));
    all
}

/// The spaces of applications offered to this person and not yet taken,
/// nor left: (space, name, from, the application's title and sentence).
fn offers(core: &Core) -> Vec<Offered> {
    let declined = core.declined();
    let me = core.me();
    let mut out: Vec<Offered> = Vec::new();
    for c in core.contacts().into_iter().filter(|c| !c.refused) {
        for o in newest_offers(core, &c.identity) {
            let Some(sp) = core.spaces.get(&o.space).and_then(|h| h.space.as_ref()) else {
                continue;
            };
            let Profile::Named(root) = sp.profile() else {
                continue;
            };
            // A space this person left is not offered again, until someone
            // adds them again, as a group left is not theirs to find.
            if core.is_joined(&o.space)
                || core.is_deleted(&o.space)
                || me.is_some_and(|m| sp.has_left(&m))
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
            out.push((o.space, o.name, from, doc, None));
        }
    }
    // a space handed on in place of one the person took (round 1220c),
    // offered as any space handed on is (`spaces.md#following`)
    let contacts = core.contacts();
    let me = me.unwrap_or_default();
    for (id, h) in &core.spaces {
        // one they are added to again is offered them as any space is
        let handed = core.offered_successor(id);
        let handed = handed.filter(|o| o.why != crate::core::Offered::AddedAgain);
        let Some(o) = handed else {
            continue;
        };
        let Some(sp) = h.space.as_ref() else { continue };
        let Profile::Named(root) = sp.profile() else {
            continue;
        };
        if declined.contains(id) || core.is_deleted(id) || out.iter().any(|x| x.0 == *id) {
            continue;
        }
        let name = taken_name(core, &o.old, &o.old);
        let named = |w: &[u8; 32]| crate::groups::name_of(&me, &contacts, &[], w);
        let from = o
            .from
            .map(|f| named(&f))
            .unwrap_or_else(|| "Its owner".into());
        let stepped_out = o.from.is_some_and(|f| sp.role_of(&f).is_none());
        let text = match (o.to, stepped_out) {
            (Some(to), true) if to == me => {
                format!("{from} handed {name} to you and stepped out of it")
            }
            (Some(to), true) => format!(
                "{from} handed {name} to {} and stepped out of it",
                named(&to)
            ),
            (Some(to), false) if to == me => format!("{from} handed {name} to you"),
            (Some(to), false) => format!("{from} handed {name} to {}", named(&to)),
            (None, _) => format!("{from} handed {name} on, with no owner"),
        };
        let doc = application::documents_in(sp.state())
            .into_iter()
            .find(|d| d.name == root)
            .map(|d| (d.title, d.sentence));
        out.push((*id, name, from, doc, Some(text)));
    }
    out
}

/// `app-offers`: spaces of applications offered to this person.
pub fn list_offers(d: &Daemon) -> Vec<crate::api::AppOffer> {
    offers(&d.core())
        .into_iter()
        .map(|(id, name, from, doc, handed_on)| {
            let (application, sentence) = doc.unzip();
            crate::api::AppOffer {
                application,
                from,
                name,
                sentence,
                space: id,
                handed_on,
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
        .map(|(id, name, from, doc, handed_on)| {
            let (app, sentence) = doc.unzip();
            json!({"space": hex::encode(id), "name": name, "from": from,
                   "application": app, "sentence": sentence, "handed_on": handed_on})
        })
        .collect();
    json!({"offers": all})
}

/// `app-join`: the person takes a space offered them; it is kept in the
/// account, as a group joined with nothing to say there is (D75). Whether
/// to name their host there is asked in the window that accepts it
/// (D166); `app-join` has no field for the answer yet, and no answer is a
/// no, written as theirs where they have a host. They may change it in
/// the space's settings.
pub async fn join(
    d: &Arc<Daemon>,
    space: crate::api::Ref<'_>,
    reach: Option<bool>,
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
    let (id, name) = {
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
        if let Some(me) = core.identity.as_ref().map(|i| i.id()) {
            if let Some(why) = crate::groups::offered_by_untrusted(&core, &id, &me) {
                anyhow::bail!(why);
            }
        }
        (id, name)
    };
    // deleted before, perhaps, and offered anew (D369)
    crate::deleted::taken_again(d, &id)?;
    // one they started themselves, with a device since lost (D341)
    crate::groups::take_up_own(d, &id, &name)?;
    if !d.core().is_joined(&id) {
        let (account, ops) = {
            let core = d.core();
            let account = core
                .account_id()
                .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
            // a successor handed on takes the place of the space it succeeds,
            // as one followed does (round 1220c)
            (account, core.joining_ops(&id, &name))
        };
        d.write_and_push(&account, ops)?;
    }
    // and an entry in the space, which is the joining (D162); the core's
    // lock is let go before it is taken again
    let me = d.core().identity.as_ref().map(|i| i.id());
    if let Some(me) = me {
        crate::groups::accept_with_an_entry(d, &id, &me)?;
    }
    // taken for the person's programs, on every device of theirs (D320)
    let root = {
        let core = d.core();
        let sp = core.spaces.get(&id).and_then(|h| h.space.as_ref());
        match sp.map(|sp| sp.profile()) {
            Some(Profile::Named(root)) => Some(root),
            _ => None,
        }
    };
    if let Some(root) = root {
        clear_taken_away(d, &id);
        if let Err(e) = record_taken(d, &id, &root) {
            tracing::warn!(
                "{} taken, but not yet for programs: {e:#}",
                crate::core::short(&id)
            );
        }
    }
    // The person's answer about their hosts, asked in the accepting window
    // where they have one; left out, a no (D166, D182). In a space not
    // open yet it is noted, and written once it opens.
    let (shared, waiting) = match crate::groups::answer_reach(d, &id, reach).await {
        Ok(answered) => answered,
        Err(e) => {
            tracing::debug!(
                "the answer about hosts in {}: {e:#}",
                crate::core::short(&id)
            );
            (false, false)
        }
    };
    d.bump();
    Ok(crate::api::AppJoinReply {
        space: id,
        name,
        shared: Some(shared),
        waiting: Some(waiting),
    })
}

/// `app-decline`: the person says no to a space offered them (D282). The
/// no is kept in the account, as a group's decline is (field 3 of its
/// space node), so that `app-offers` lists it no longer, on any of the
/// person's devices; offered again, by the same person or another, it is
/// still not listed, and nothing is written in it.
pub fn decline(d: &Arc<Daemon>, space: crate::api::Ref<'_>) -> anyhow::Result<crate::api::Done> {
    let (id, name, account) = {
        let core = d.core();
        // as `app-join` takes it: the start of its id in hex, or its
        // name; or its id as bytes
        let found: Vec<Offered> = offers(&core)
            .into_iter()
            .filter(|o| match space {
                crate::api::Ref::Typed(t) => {
                    let low = t.to_ascii_lowercase();
                    (!low.is_empty() && hex::encode(o.0).starts_with(&low)) || o.1 == *t
                }
                crate::api::Ref::Id(_) => space.is_id(&o.0),
            })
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
    d.write_and_push(&account, vec![account::create_declined(&id, &name)])?;
    d.bump();
    Ok(crate::api::Done {})
}

/// The name a space taken for programs goes by in `app-taken`: the
/// person's, from the account; and, once they left it, which takes the
/// account's node for it away, the name it was offered to them by, of it
/// or of a space it succeeds.
pub(crate) fn taken_name(core: &Core, now: &SpaceId, was: &SpaceId) -> String {
    let named = [now, was]
        .into_iter()
        .map(|id| local_name(core, id))
        .find(|n| !n.is_empty());
    named.unwrap_or_else(|| {
        let chain = core.chain(now);
        let contacts = core.contacts();
        let offered = contacts
            .iter()
            .flat_map(|c| newest_offers(core, &c.identity));
        offered
            .filter(|o| chain.contains(&o.space) || o.space == *was)
            .map(|o| o.name)
            .find(|n| !n.is_empty())
            .unwrap_or_default()
    })
}

/// `app-taken`: the spaces the person took for their programs (D320),
/// listed beside the approvals: each with the person's name for it, its
/// application's, whether it was revoked, whether the person left it, and
/// the programs on this device it is given to now.
pub fn list_taken(d: &Daemon) -> Vec<crate::api::AppTaken> {
    let me = d.keys.key();
    let core = d.core();
    let person = core.me();
    // the programs with an approval here, by the name each gave itself
    let mut programs: Vec<(String, String)> = Vec::new();
    for a in approvals(&core) {
        if a.device == me && !a.revoked && !programs.iter().any(|(p, _)| *p == a.program) {
            programs.push((a.program.clone(), a.named.clone()));
        }
    }
    // one for each space that stands: one taken, and taken again as the
    // space went on in another, is one, given to programs if either is
    let mut each: Vec<(SpaceId, Taken)> = Vec::new();
    for t in taken(&core) {
        let now = core.current(&t.space);
        // `deleted-spaces` lists it (D369)
        if core.is_deleted(&now) {
            continue;
        }
        match each.iter_mut().find(|(id, _)| *id == now) {
            Some((_, had)) if had.revoked && !t.revoked => *had = t,
            Some(_) => {}
            None => each.push((now, t)),
        }
    }
    each.into_iter()
        .map(|(now, t)| {
            let sp = core.spaces.get(&now).and_then(|h| h.space.as_ref());
            let application = sp.and_then(|sp| {
                application::documents_in(sp.state())
                    .into_iter()
                    .find(|doc| doc.name == t.application)
                    .map(|doc| doc.title)
            });
            let given: Vec<String> = match t.revoked {
                true => Vec::new(),
                false => programs
                    .iter()
                    .filter(|(p, _)| approved_in(&core, &me, p).contains_key(&now))
                    .map(|(_, named)| named.clone())
                    .collect(),
            };
            let left = sp.zip(person).is_some_and(|(sp, p)| sp.has_left(&p));
            // its owner asks the person to take it on (round 1220c)
            let ask = core.app_take_on_asked(&now);
            let asker = ask.as_ref().and(sp).and_then(|sp| sp.owner()).map(|o| {
                let me = person.unwrap_or_default();
                crate::groups::name_of(&me, &core.contacts(), &[], &o)
            });
            crate::api::AppTaken {
                id: t.node,
                space: now,
                name: taken_name(&core, &now, &t.space),
                application,
                revoked: t.revoked,
                programs: given,
                left: left.then_some(true),
                take_on_from: asker,
                owner_leaves: ask.filter(|a| a.leaving).map(|_| true),
            }
        })
        .collect()
}

/// `app-taken-revoke`: withdraws a space taken for programs (D320), by its
/// node's id or the start of it: field 3 is set on it, and on every other
/// node that takes the same space, so that no program is given it.
pub fn revoke_taken_ref(
    d: &Arc<Daemon>,
    id: crate::api::Ref<'_>,
) -> anyhow::Result<crate::api::Done> {
    let id = match id {
        crate::api::Ref::Typed(t) => t.to_ascii_lowercase(),
        crate::api::Ref::Id(b) => b.hex().to_ascii_lowercase(),
    };
    let found: Vec<Taken> = taken(&d.core())
        .into_iter()
        .filter(|t| !id.is_empty() && hex::encode(t.node).starts_with(&id))
        .collect();
    let space = match &found[..] {
        [one] => one.space,
        [] => anyhow::bail!("nothing taken for programs is {id}"),
        _ => anyhow::bail!("more than one taken for programs starts with {id}"),
    };
    revoke_taken(d, &space)?;
    d.bump();
    Ok(crate::api::Done {})
}

/// `app-leave`: the person deletes an application's space of theirs (D369).
/// Where others are in it they leave it, as they leave a group (D321): said
/// in it, with their reach node emptied, and asked first as a group's
/// leaving is (D89). What took it for programs is then revoked, so no
/// program is given it. One only they are in, or that ended, is as it was
/// once they bring it back.
pub fn leave(
    d: &Arc<Daemon>,
    space: crate::api::Ref<'_>,
    admins: &[crate::api::typed::Reference],
    anyway: bool,
) -> anyhow::Result<crate::api::AppLeaveReply> {
    let (id, left, made) = crate::groups::leave_application_space(d, space, admins, anyway)?;
    if left {
        revoke_taken(d, &id)?;
    }
    d.bump();
    Ok(crate::api::AppLeaveReply { admins: made })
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
            choices: Vec::new(),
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

    fn wanted(title: &str, have: usize) -> Wanted {
        Wanted {
            root: [0; 32],
            title: title.into(),
            sentence: String::new(),
            spaces: vec![([1; 32], "x".into(), false); have],
        }
    }

    /// The one question is a sentence that holds whatever the applications
    /// are called: their titles are listed as written, and never said as if
    /// they named one thing ("a recipes" was no sentence). It says how many
    /// spaces there are already.
    #[test]
    fn the_question_lists_titles_as_they_are_and_says_what_is_there() {
        let three = [
            wanted("Chores", 0),
            wanted("Recipes", 2),
            wanted("TV guide", 1),
        ];
        assert_eq!(
            wants("Lists", &three, true, false),
            "Lists wants to keep your things in Cardinal: Chores, Recipes and TV guide. \
             You have 3 already."
        );
        assert_eq!(
            wants("Lists", &three[..1], false, false),
            "Lists wants to see your things in Cardinal: Chores."
        );
        // one named as its program is says it once
        assert_eq!(
            wants("Calendar", &[wanted("calendar", 0)], true, false),
            "Calendar wants to keep your things in Cardinal."
        );
        assert_eq!(
            wants("Calendar", &[wanted("Calendar", 1)], true, true),
            "Calendar wants to change your things in Cardinal, not only see them."
        );
        let many: Vec<Wanted> = (0..9).map(|n| wanted(&format!("A{n}"), 0)).collect();
        assert!(wants("P", &many, true, false).ends_with(": A0, A1, A2, A3, A4, A5 and 3 more."));
        // seven are all listed: "and 1 more" says less than its name
        assert!(wants("P", &many[..7], true, false).ends_with("A5 and A6."));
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

    /// D366: a yes to the one question is to every space where `spaces` is
    /// absent, and to those alone where it is there, though it be empty. A
    /// space the question did not list, or one alone in `space`, is
    /// refused, and the question goes on waiting. The answer is written
    /// though the program is gone before it hears.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answer_is_to_all_or_to_those_chosen() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let ask = |program: &str, root: u8| {
            let one = Wanted {
                root: [root; 32],
                title: "Recipes".into(),
                sentence: "Recipes.".into(),
                spaces: vec![([8; 32], "A".into(), false), ([9; 32], "B".into(), false)],
            };
            let asks = Asks::Applications {
                asked: vec![one],
                change: true,
            };
            ask_for_test(&d, program, "P", asks, "q")
        };
        let yes = |id: u64, spaces: Option<Vec<[u8; 32]>>| crate::api::AppAnswerArgs {
            id: Some(id),
            yes: Some(true),
            people: None,
            role: None,
            space: None,
            admins: None,
            anyway: None,
            copy: None,
            spaces: spaces.map(|all| {
                let id = |s: [u8; 32]| crate::api::typed::Reference::Id(s.to_vec());
                all.into_iter().map(id).collect()
            }),
        };
        let stand = |program: &str, root: u8| {
            standings(&approvals(&d.core()), &d.keys.key(), program).remove(&[root; 32])
        };
        let waits = [ask("/all", 1), ask("/some", 1), ask("/none", 1)];
        let ids: Vec<u64> = questions(&d).iter().map(|q| q.id).collect();
        let [all, some, none] = ids[..] else {
            panic!("three questions: {ids:?}")
        };
        let mut alone = yes(some, None);
        alone.space = Some(crate::api::typed::Reference::Id(vec![9; 32]));
        assert!(answer(&d, &alone).await.is_err());
        assert!(answer(&d, &yes(some, Some(vec![[7; 32]]))).await.is_err());
        assert_eq!(questions(&d).len(), 3, "they still wait");
        answer(&d, &yes(all, None)).await.unwrap();
        answer(&d, &yes(some, Some(vec![[9; 32]]))).await.unwrap();
        answer(&d, &yes(none, Some(vec![]))).await.unwrap();
        for w in waits {
            assert!(w.await.unwrap().yes);
        }
        assert!(!stand("/all", 1).unwrap().chosen);
        assert!(stand("/some", 1).unwrap().chosen);
        assert!(stand("/none", 1).unwrap().chosen);
        let one: Vec<(String, Covers)> = approvals(&d.core())
            .into_iter()
            .filter(|a| matches!(a.covers, Covers::Space(_)))
            .map(|a| (a.program, a.covers))
            .collect();
        assert_eq!(one, [("/some".to_owned(), Covers::Space([9; 32]))]);
        // answered twice: nothing waits by that number now
        assert!(answer(&d, &yes(all, None)).await.is_err());
        drop(ask("/gone", 2));
        assert!(questions(&d).is_empty(), "a question goes with its asker");
    }

    /// An approval from before D366 is for one space: it gives that one,
    /// and a space taken from an offer beside it, and is no yes for the
    /// application, so the person is asked the one question once. A space
    /// taken away from a program by Settings and then accepted anew is
    /// given again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_approval_from_before_gives_its_one_space() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let root = [5; 32];
        let account = d.core().account_id().unwrap();
        let start = |name: &str| {
            let id = d.core().create_app_space(root, Vec::new()).unwrap();
            d.write_and_push(&account, vec![account::create_space(&id, name)])
                .unwrap();
            id
        };
        let (one, two) = (start("One"), start("Two"));
        let conn = Conn {
            id: 1,
            program: "/bin/l".into(),
            isolated: false,
            named: "Lists".into(),
            family: None,
        };
        let has = || {
            let mut all: Vec<SpaceId> = visible(&d, "/bin/l").into_iter().map(|v| v.0).collect();
            all.sort();
            all
        };
        let both = {
            let mut both = vec![one, two];
            both.sort();
            both
        };
        record_approval(&d, "/bin/l", "Lists", one, false).unwrap();
        assert_eq!(has(), [one]);
        assert_eq!(said_already(&d, &conn, &root, false), None);
        let rows = list_approvals(&d);
        assert_eq!((rows.len(), rows[0].covers.as_str()), (1, "One"));
        assert!(rows[0].under.is_none() && rows[0].all.is_none());
        record_taken(&d, &two, &root).unwrap();
        assert_eq!(has(), both);

        // the one question, answered with the one it had not: the other,
        // which the person did not leave ticked, is taken back
        let me = d.keys.key();
        let yes = |which: Which| {
            let y = Yes {
                device: &me,
                program: "/bin/l",
                named: "Lists",
                root,
                title: "Recipes",
                change: true,
                which,
                shown: &both,
            };
            write_yeses(&d, &[y]).unwrap();
        };
        yes(Which::These([two].into()));
        assert_eq!(said_already(&d, &conn, &root, true), Some(true));
        assert_eq!(has(), [two]);
        assert!(visible(&d, "/bin/l")[0].2, "to change now");
        // the taken one away too, though what took it stands
        yes(Which::These(HashSet::new()));
        assert!(has().is_empty());
        clear_taken_away(&d, &two);
        assert_eq!(has(), [two], "accepted anew");
        yes(Which::All);
        assert_eq!(has(), both);
        // written again, nothing changes and nothing is written
        let before = d
            .core()
            .account()
            .unwrap()
            .space
            .as_ref()
            .unwrap()
            .state()
            .applied()
            .len();
        yes(Which::All);
        let after = d
            .core()
            .account()
            .unwrap()
            .space
            .as_ref()
            .unwrap()
            .state()
            .applied()
            .len();
        assert_eq!(before, after);
    }

    /// D319: the account's handle key is made by the first device that
    /// needs it, once; of two made at once the one with the smaller node
    /// id is read; and a member's handle is the first 16 bytes of
    /// HMAC-SHA-256 of the program's name, a zero byte and the identity id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_handle_key_is_made_once_and_the_smaller_node_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        assert!(handle_key_in(&d.core()).is_none());
        let made = member_key(&d).ok().unwrap();
        assert_eq!(member_key(&d).ok(), Some(made), "made once");
        let keys = |d: &Daemon| -> Vec<(NodeId, Vec<u8>)> {
            let core = d.core();
            let acc = core.account().unwrap().space.as_ref().unwrap();
            acc.state()
                .children(&ROOT)
                .into_iter()
                .filter(|n| n.kind == NodeKind::Uint(HANDLE_KEY))
                .map(|n| {
                    let v = n.values(1)[0].value.clone().unwrap();
                    (n.id, v.as_bytes().unwrap().to_vec())
                })
                .collect()
        };
        assert_eq!(keys(&d).len(), 1);
        // another device made one at the same moment
        let account = d.core().account_id().unwrap();
        let other = SpaceOp::create(
            NodeKind::Uint(HANDLE_KEY),
            ROOT,
            "handle key",
            Record::new().with(1, [9u8; 32]),
        );
        d.write_and_push(&account, vec![other]).unwrap();
        let mut both = keys(&d);
        assert_eq!(both.len(), 2);
        both.sort();
        let read: [u8; 32] = both[0].1.clone().try_into().unwrap();
        assert_eq!(handle_key_in(&d.core()), Some(read));
        assert_eq!(member_key(&d).ok(), Some(read));
        let who = [3u8; 32];
        let h = member_handle(&read, "org.example.calendar", &who);
        let mac = cardinal_crypto::hmac_sha256(&read, &[b"org.example.calendar\0", &who]);
        assert_eq!(h[..], mac[..16]);
    }

    /// G27 (round 1220b): a member who is not the person's contact is
    /// given no name of the person's, but the name they gave themselves,
    /// as this person's devices last saw it, apart (`suggested`); a
    /// contact keeps the person's name for them, and theirs beside it; the
    /// person is their own name, with nothing beside it; and someone never
    /// heard of is neither.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_member_who_is_no_contact_is_given_the_name_they_give_themselves() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (carl, dee, ben) = ([7u8; 32], [8u8; 32], [9u8; 32]);
        d.core()
            .saw_self_name(&carl, "Carl", crate::core::Heard::Hello);
        d.core()
            .saw_self_name(&carl, "Carl Lima", crate::core::Heard::Hello);
        let core = d.core();
        let seen = core.seen();
        let me = core.me();
        assert!(me.is_some());
        let contact = cardinal_space::account::ContactRecord {
            node: [1; 16],
            identity: ben,
            petname: "Benny".into(),
            own: true,
            suggested: Some("Ben".into()),
            public_name: None,
            picture: None,
            space: [1; 32],
            regard: cardinal_space::account::Regard {
                trusted: true,
                introductions: true,
            },
            refused: false,
            category: "People".into(),
            met: None,
            guardian: false,
            recovery_of: None,
        };
        let contacts = [contact];
        let names = |who: &[u8; 32]| member_names(&contacts, &seen, me, "Ana", who);
        assert_eq!(names(&carl), (String::new(), Some("Carl Lima".into())));
        assert_eq!(names(&ben), ("Benny".into(), Some("Ben".into())));
        assert_eq!(names(&dee), (String::new(), None));
        assert_eq!(names(&me.unwrap()), ("Ana".into(), None));
    }

    /// D322: a live message holds 192 bytes at most, labels and all, so a
    /// program's payload is at most 118; its field 0, 32 bytes, tells it
    /// from a call's signal and the clipboard's copy.
    #[test]
    fn a_live_message_fits_what_a_contact_may_send() {
        assert_eq!(most_payload(), 118);
        let at_most = live_message(&[1; 32], &[2; 32], &[0; 118]);
        assert_eq!(at_most.encode().len(), MOST_LIVE);
        assert!(live_message(&[1; 32], &[2; 32], &[0; 119]).encode().len() > MOST_LIVE);
        assert!(is_live(&Value::Record(at_most)));
        let clip = Record::new().with(0, crate::clipboard::draft_name());
        assert!(!is_live(&Value::Record(clip)));
        let signal = Record::new().with(0, 1u64).with(1, [2u8; 32]);
        assert!(!is_live(&Value::Record(signal)));
    }

    /// D318: a yes to a proposed message says where, one of those listed:
    /// left out, or another, it is refused and the question waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_yes_to_a_proposal_names_where() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let proposed = Proposed {
            text: "hi".into(),
            kind: [4; 32],
            fields: vec![(1, Value::from("x"))],
            files: vec!["/tmp/a/b.txt".into()],
            targets: vec![([8; 32], "Ann".into(), false)],
        };
        let rx = ask_for_test(&d, "/p", "P", Asks::Propose(Box::new(proposed)), "q");
        let qs = questions(&d);
        let q = &qs[0];
        assert_eq!(q.asks, "propose");
        assert_eq!(q.files.as_deref(), Some(&["b.txt".to_owned()][..]));
        let yes = |space: Option<SpaceId>| crate::api::AppAnswerArgs {
            id: Some(q.id),
            yes: Some(true),
            people: None,
            role: None,
            space: space.map(|s| crate::api::typed::Reference::Id(s.to_vec())),
            spaces: None,
            admins: None,
            anyway: None,
            copy: None,
        };
        let e = answer(&d, &yes(None)).await.unwrap_err().to_string();
        assert!(e.contains("say where"), "{e}");
        let e = answer(&d, &yes(Some([7; 32])))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("not one this question lists"), "{e}");
        answer(&d, &yes(Some([8; 32]))).await.unwrap();
        assert_eq!(rx.await.unwrap().space, Some([8; 32]));
    }

    /// D367: the question of a leave is made as things are when it is shown:
    /// alone; then with Bo, whom the owner has to choose; then with Bo an
    /// admin, when there is nobody to choose, and a plain yes leaves. A
    /// second answer finds no question.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_leave_is_asked_as_things_are() {
        use cardinal_space::group::{ADMIN, WRITER};
        let h = crate::hosting::tests::Two::new().await;
        let d = &h.d;
        let id = d.core().create_app_space([5; 32], vec![]).unwrap();
        let account = d.core().account_id().unwrap();
        d.write_and_push(&account, vec![account::create_space(&id, "Bread")])
            .unwrap();
        let rx = ask_for_test(d, "/p", "Lists", Asks::Leave { space: id }, "");
        let now = || questions(d).remove(0);
        let q = now();
        assert_eq!(q.asks, "leave");
        let l = q.leaving.unwrap();
        assert_eq!(
            (l.alone, l.ended, l.days, l.ask),
            (true, false, Some(30), None)
        );
        assert_eq!(q.space_name.as_deref(), Some("Bread"));
        assert_eq!(q.what, "Delete Bread? You can bring it back for 30 days.");
        d.write_and_push(&id, vec![SpaceOp::add_member(h.bo_id, WRITER)])
            .unwrap();
        let q = now();
        assert!(!q.leaving.unwrap().alone);
        assert_eq!(q.choose_admins.unwrap()[0].name, "Bo");
        let yes = crate::api::AppAnswerArgs {
            yes: Some(true),
            id: Some(q.id),
            people: None,
            role: None,
            space: None,
            spaces: None,
            admins: None,
            anyway: None,
            copy: None,
        };
        let e = answer(d, &yes).await.unwrap_err();
        assert!(e.is::<crate::groups::LeaveAsks>(), "{e}");
        d.write_and_push(&id, vec![SpaceOp::add_member(h.bo_id, ADMIN)])
            .unwrap();
        let q = now();
        assert_eq!(q.choose_admins, None);
        let l = q.leaving.unwrap();
        assert_eq!(
            (l.alone, l.ended, l.days, l.ask),
            (false, false, Some(30), None)
        );
        assert_eq!(
            q.what,
            "Leave Bread? The others keep it. You can come back for 30 days."
        );
        answer(d, &yes).await.unwrap();
        assert!(rx.await.unwrap().yes);
        assert!(!d.core().is_joined(&id));
        assert!(answer(d, &yes).await.is_err());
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
