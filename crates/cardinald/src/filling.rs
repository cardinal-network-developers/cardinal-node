//! Filling the devices of contacts that store for this person
//! (`hosts.md#storage`, D331): what each of the person's devices sends, and
//! has let go of.
//!
//! Entries go first, of every space the person holds, then the person's own
//! pieces: those with fewer than N keepers, the fewest first, then those
//! with fewer than M copies on other people's devices
//! (`blobs.md#how-many-copies`). A device can send only the pieces it
//! holds. Several devices share the work with nobody in charge: each looks
//! again at what the host's set lists after every few pieces, and each goes
//! through pieces that are equally short in an order of its own.
//!
//! What a host holds is what its set of pieces lists. This device remembers
//! the list, so that reconciling it again costs what changed. It counts it
//! only in a session in which it caught up with the relationship the two
//! people share and found no end there ([`keepers`]).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_blob::{BlobRef, ObjectStore};
use cardinal_encoding::{Record, Value};
use cardinal_link::{Priority, Service, Session};
use cardinal_space::{account, SpaceId};
use cardinal_sync::exchange::{first_symbols, Opener, Step};
use cardinal_sync::{stored_pieces_label, Id, Label, MemSet, Message, SetStore};
use tokio::io::AsyncWriteExt;

use crate::core::{short, Core};
use crate::daemon::{Daemon, PeerKind};
use crate::net::{self, to_value, Access};
use crate::stored::{day_ms, Keeper};
use crate::storing::{stored_by_in, By};

/// How long this device waits after it looked at a host before it looks
/// again for a change. `CARDINAL2_TEST_FILL_GAP_MS` sets it.
const GAP: Duration = Duration::from_secs(10);
/// How often it goes through everything with a host again, changed or not,
/// and tries again one that had no room. `CARDINAL2_TEST_FILL_WHOLE_MS`
/// sets it.
const WHOLE: Duration = Duration::from_secs(60 * 60);
/// How long entries may go without a host taking any before this device
/// takes it that it has no room.
const NO_PROGRESS: Duration = Duration::from_secs(20);
/// Pieces sent between two looks at the host's list, and at once.
const PIECES: usize = 64;
const AT_ONCE: usize = 8;
/// The part of the room given that is left for entries: pieces are sent
/// into the rest. What is written tomorrow has to fit too.
const FOR_ENTRIES: u64 = 16;
/// The most ids one `drop` names.
const DROP_AT_ONCE: usize = 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn set_or(name: &str, or: Duration) -> Duration {
    let set = std::env::var(name).ok().and_then(|s| s.parse().ok());
    set.map_or(or, Duration::from_millis)
}

fn gap() -> Duration {
    set_or("CARDINAL2_TEST_FILL_GAP_MS", GAP)
}

fn whole_every() -> Duration {
    set_or("CARDINAL2_TEST_FILL_WHOLE_MS", WHOLE)
}

/// Tests: how long [`bring`] waits each time before it asks for a set, as
/// over a slow line (`CARDINAL2_TEST_BRING_GAP_MS`).
fn bring_gap() -> Duration {
    set_or("CARDINAL2_TEST_BRING_GAP_MS", Duration::ZERO)
}

/// Tests: how long after the entries the pieces are looked at, as where
/// much comes between (`CARDINAL2_TEST_FILL_PIECES_MS`).
fn pieces_gap() -> Duration {
    set_or("CARDINAL2_TEST_FILL_PIECES_MS", Duration::ZERO)
}

/// What this device knows of one host, by its key.
#[derive(Default)]
struct Host {
    /// The pieces its set lists.
    pieces: MemSet,
    /// The session in which they were last compared with the host's: they
    /// count only in that one.
    compared: Option<[u8; 32]>,
    /// The session in which it was last gone through to the end.
    session: Option<[u8; 32]>,
    /// The heads of each space all of whose entries it held in this
    /// session.
    entries: HashMap<SpaceId, Vec<Id>>,
    /// Bytes in its sets, as it last said.
    held: Option<u64>,
    /// It had no room for entries, or for pieces: under which limit, and
    /// when.
    no_entries: Option<(u64, Instant)>,
    no_pieces: Option<(u64, Instant)>,
    /// The sets each of the person's tokens opens there, told it in this
    /// session (`allowing.rs`).
    allowed: HashSet<([u8; 16], SpaceId)>,
    /// Pieces it does not hold that have keepers enough without it.
    enough: HashSet<Id>,
    /// When everything was last gone through, and when it was last looked
    /// at.
    whole: Option<Instant>,
    looked: Option<Instant>,
    /// What there was to go by at the last look that left nothing to do.
    settled: Option<Version>,
}

/// What this device's spaces say, how much its store holds, whether it may
/// send pieces, and what of deleted spaces there is to tell: it changes
/// whenever there may be something new to do.
type Version = (u64, u64, bool, u64);

fn version(d: &Daemon) -> Version {
    let spaces = d.core().state_version();
    let told = d.deleted.changes();
    (spaces, d.store.usage().objects, sends_pieces(d), told)
}

/// Pieces are not sent over a metered network. Entries are: they are small,
/// and are what a person cannot do without.
fn sends_pieces(d: &Daemon) -> bool {
    !d.conditions.now().1
}

/// The contacts' devices that store for this person, as this device knows
/// them.
pub struct Hosts {
    dir: PathBuf,
    /// Every device of a contact's that stores for this person or did, by
    /// its key: a list made without the core, for whoever holds its lock.
    ever: Mutex<HashSet<[u8; 32]>>,
    /// The session with each contact's device in which this one caught up
    /// with their relationship.
    caught: Mutex<HashMap<[u8; 32], [u8; 32]>>,
    hosts: Mutex<HashMap<[u8; 32], Arc<Mutex<Host>>>>,
    /// Those being filled now.
    filling: Mutex<HashSet<[u8; 32]>>,
    /// Since when each thing stored has been seen not to be live.
    dead: Mutex<Option<HashMap<Id, u64>>>,
    /// Wakes the look at once.
    pub(crate) poke: tokio::sync::Notify,
}

impl Hosts {
    /// What is remembered in `dir`.
    pub fn new(dir: PathBuf) -> Hosts {
        Hosts {
            dir,
            ever: Mutex::default(),
            caught: Mutex::default(),
            hosts: Mutex::default(),
            filling: Mutex::default(),
            dead: Mutex::default(),
            poke: tokio::sync::Notify::new(),
        }
    }

    /// The file with the ids a host's set of pieces listed: 32 bytes each,
    /// ascending, and nothing else.
    fn list_file(&self, key: &[u8; 32]) -> PathBuf {
        self.dir.join(hex::encode(key))
    }

    fn dead_file(&self) -> PathBuf {
        self.dir.join("not-live")
    }

    fn host(&self, key: &[u8; 32]) -> Arc<Mutex<Host>> {
        let mut hosts = lock(&self.hosts);
        let one = hosts.entry(*key).or_insert_with(|| {
            let bytes = std::fs::read(self.list_file(key)).unwrap_or_default();
            let ids = bytes.chunks_exact(32).map(|c| c.try_into().expect("32"));
            let pieces = MemSet::from_unsorted(ids.collect());
            Arc::new(Mutex::new(Host {
                pieces,
                ..Host::default()
            }))
        });
        one.clone()
    }

    fn remember(&self, key: &[u8; 32], pieces: &MemSet) {
        let bytes: Vec<u8> = pieces.iter().flatten().copied().collect();
        let written = std::fs::create_dir_all(&self.dir)
            .and_then(|()| crate::paths::write_private(&self.list_file(key), &bytes, 0o600));
        if let Err(e) = written {
            tracing::debug!("cannot remember what a host holds: {e}");
        }
    }

    /// Bytes the device with `key` keeps for this person, as it last said.
    pub(crate) fn held(&self, key: &[u8; 32]) -> Option<u64> {
        lock(&self.host(key)).held
    }

    /// Notes that this device caught up with a relationship with the
    /// contact's device in `s`, in this session.
    pub(crate) fn caught_up(&self, s: &Session) {
        lock(&self.caught).insert(s.peer_static(), s.handshake_hash());
        self.poke.notify_one();
    }

    fn is_caught_up(&self, s: &Session) -> bool {
        lock(&self.caught).get(&s.peer_static()) == Some(&s.handshake_hash())
    }
}

/// [`crate::stored::keepers`]: locks the core.
pub(crate) fn keepers(d: &Daemon) -> Vec<Keeper> {
    let by = stored_by_in(&d.core());
    by.into_iter()
        .filter_map(|b| {
            let session = d.session(&b.key()).filter(|s| d.storing.is_caught_up(s))?;
            Some(Keeper {
                who: b.who,
                session,
            })
        })
        .collect()
}

/// The sessions with contacts' devices that store for this person or did,
/// which give its devices every piece they still hold. Locks no core.
pub(crate) fn sessions(d: &Daemon) -> Vec<Session> {
    let mut keys: Vec<[u8; 32]> = lock(&d.storing.ever).iter().copied().collect();
    let old = d.old_asked.keep_things().into_iter();
    keys.extend(old.filter(|k| !keys.contains(k)).collect::<Vec<_>>());
    let kind = |k: &[u8; 32]| matches!(d.session_kind(k), Some(PeerKind::Contact(..)));
    keys.iter()
        .filter(|k| kind(k))
        .filter_map(|k| d.session(k))
        .collect()
}

/// Whether `asker`, a contact's device that stores for this person now, may
/// ask for entries of `label`: any space the person holds, all of them
/// sealed.
pub(crate) fn may_want(d: &Daemon, asker: PeerKind, s: &Session, label: &Label) -> bool {
    let PeerKind::Contact(who, _) = asker else {
        return false;
    };
    let core = d.core();
    let key = s.peer_static();
    let by = stored_by_in(&core);
    core.spaces.contains_key(label) && by.iter().any(|b| b.who == who && b.key() == key)
}

/// Starts filling each host in session that is due.
pub(crate) fn look(d: &Arc<Daemon>) {
    let (by, ever) = {
        let core = d.core();
        (stored_by_in(&core), crate::storing::ever_by_in(&core))
    };
    *lock(&d.storing.ever) = ever;
    for b in by {
        let key = b.key();
        let theirs = matches!(d.session_kind(&key), Some(PeerKind::Contact(..)));
        let Some(s) = d.session(&key).filter(|_| theirs) else {
            continue;
        };
        if !due(d, &b, &s) || !lock(&d.storing.filling).insert(key) {
            continue;
        }
        let d = d.clone();
        tokio::spawn(async move {
            let one = async {
                // A session that began as an invitation's, say, went through
                // nothing yet: whether the storing ended is read first.
                if !d.storing.is_caught_up(&s) {
                    net::reconcile(&d, &s, b.space).await?;
                    d.storing.caught_up(&s);
                    if !stored_by_in(&d.core()).iter().any(|x| x.key() == key) {
                        return Ok(());
                    }
                }
                // An account started again is not all the person had: what
                // this device keeps of the old one is brought here before it
                // is told to let go of anything (D341).
                if d.core().account_started_again() {
                    crate::old::bring(&d, &s).await?;
                }
                fill(&d, &b, &s).await
            };
            if let Err(e) = one.await {
                tracing::debug!("filling {}'s device: {e:#}", short(&b.who));
            }
            lock(&d.storing.host(&key)).looked = Some(Instant::now());
            lock(&d.storing.filling).remove(&key);
        });
    }
}

fn due(d: &Daemon, b: &By, s: &Session) -> bool {
    let host = d.storing.host(&b.key());
    let now = version(d);
    let h = lock(&host);
    if h.looked.is_some_and(|t| t.elapsed() < gap()) {
        return false;
    }
    h.session != Some(s.handshake_hash())
        || h.settled != Some(now)
        || h.whole.is_none_or(|t| t.elapsed() >= whole_every())
        || [h.no_entries, h.no_pieces]
            .iter()
            .flatten()
            .any(|(limit, _)| *limit != b.limit())
}

/// Brings one host up to what it should hold, as far as this device can.
async fn fill(d: &Arc<Daemon>, b: &By, s: &Session) -> anyhow::Result<()> {
    let host = d.storing.host(&b.key());
    let now = version(d);
    let whole = {
        let mut h = lock(&host);
        let new = h.session != Some(s.handshake_hash());
        let whole = new || h.whole.is_none_or(|t| t.elapsed() >= whole_every());
        if whole {
            h.entries.clear();
            h.allowed.clear();
            h.enough.clear();
        }
        let still =
            |(limit, at): &(u64, Instant)| *limit == b.limit() && at.elapsed() < whole_every();
        h.no_entries = h.no_entries.filter(still);
        h.no_pieces = h.no_pieces.filter(still);
        whole
    };
    if whole {
        relist(d, b, s, &host).await?;
    }
    entries(d, b, s, &host).await?;
    let mut allowed = lock(&host).allowed.clone();
    let told = crate::allowing::keep(d, s, &mut allowed).await;
    lock(&host).allowed = allowed;
    told?;
    erased(d, b, s, &host).await?;
    tokio::time::sleep(pieces_gap()).await;
    pieces(d, b, s, &host).await?;
    if whole {
        let_go(d, b, s, &host).await?;
    }
    let sets = list(s).await?;
    let mut h = lock(&host);
    h.held = Some(sets.iter().map(|x| x.bytes).sum());
    h.session = Some(s.handshake_hash());
    if whole {
        h.whole = Some(Instant::now());
    }
    h.settled = Some(now);
    Ok(())
}

// ---- Asking the host ----

/// Brings here every entry of `space` the device at `s` keeps for this
/// person: for a device that holds nothing yet (`returning.rs`).
pub(crate) async fn bring(d: &Arc<Daemon>, s: &Session, space: SpaceId) -> anyhow::Result<()> {
    let mut last = usize::MAX;
    loop {
        tokio::time::sleep(bring_gap()).await;
        let set = d.core().set(&space);
        let lacks = exchange(d, s, space, set, |_| None).await?.here_lacks;
        if lacks.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(lacks.len() < last, "it does not give all it lists");
        last = lacks.len();
        net::fetch_objects(d, s, space, lacks, Access::Full).await?;
    }
}

pub(crate) struct Listed {
    pub label: Label,
    count: u64,
    bytes: u64,
}

async fn storage(s: &Session, r: Record) -> anyhow::Result<Record> {
    let mut st = s.open_stream(Service::STORAGE, Priority::Background)?;
    st.send_message(&Value::Record(r)).await?;
    let _ = st.shutdown().await;
    let wait = net::patience(s);
    let reply = tokio::time::timeout(wait, st.recv_message_max(net::MAX_MESSAGE)).await;
    let reply = reply.map_err(|_| anyhow::anyhow!("it did not answer"))??;
    match reply {
        Some(Value::Record(r)) => Ok(r),
        _ => anyhow::bail!("it gave no answer"),
    }
}

/// What the host says it holds, set by set.
pub(crate) async fn list(s: &Session) -> anyhow::Result<Vec<Listed>> {
    let r = storage(s, Record::new().with(0, 2u64)).await?;
    anyhow::ensure!(r.uint(0)? == 2, "it does not store for this person");
    let sets = r.record_list(1)?.into_iter().map(|x| {
        anyhow::Ok(Listed {
            label: x.bytes_n(1)?,
            count: x.uint(2)?,
            bytes: x.uint(3)?,
        })
    });
    sets.collect()
}

async fn drop_at(s: &Session, label: &Label, ids: &[Id]) -> anyhow::Result<()> {
    for some in ids.chunks(DROP_AT_ONCE) {
        let list = Value::list(some.iter().map(|i| Value::from(*i)));
        let r = Record::new().with(0, 1u64).with(1, *label).with(2, list);
        let r = storage(s, r).await?;
        anyhow::ensure!(r.uint(0)? == 1, "it did not let go of what it was told to");
    }
    Ok(())
}

/// What an exchange found: ids the host holds and this side's set does not,
/// and the other way round.
#[derive(Default)]
struct Found {
    here_lacks: Vec<Id>,
    host_lacks: Vec<Id>,
}

/// Reconciles `set` with the host's set `label` by the ordinary method. It
/// takes nothing unasked; where the host asks to be pushed what it lacks,
/// it gets what `give` gives.
async fn exchange(
    d: &Arc<Daemon>,
    s: &Session,
    label: Label,
    set: MemSet,
    give: impl Fn(&Id) -> Option<Vec<u8>>,
) -> anyhow::Result<Found> {
    let tuning = crate::exchange::tuning(s);
    let first = first_symbols(tuning.rtt_bytes);
    let (mut opener, first) = Opener::new(label, set, None, first, None);
    let mut st = s.open_stream(Service::SYNC, Priority::Background)?;
    for m in &first {
        st.send_message(&to_value(m)).await?;
    }
    let wait = net::patience(s);
    let (mut found, mut asked) = (Found::default(), false);
    while let Some(m) = crate::exchange::next(d, s, &mut st, wait).await? {
        let step = match &m {
            Message::Objects { .. } => opener.on_objects(&[(None, 0)]).map(|()| Step::Nothing),
            m => opener.on_message(m),
        };
        let step = match step {
            Ok(step) => step,
            Err(e) => {
                st.reset(cardinal_link::reset::MALFORMED);
                return Err(e.into());
            }
        };
        match step {
            Step::Nothing => {}
            Step::Send(ms) => {
                for m in &ms {
                    st.send_message(&to_value(m)).await?;
                }
            }
            Step::PushAsked(ids) => {
                asked = true;
                for some in ids.chunks(cardinal_sync::MAX_WANT) {
                    let objects = some.iter().filter_map(&give);
                    for m in cardinal_sync::objects_messages(label, objects) {
                        st.send_message(&to_value(&m)).await?;
                    }
                }
                st.shutdown().await?;
                found.host_lacks = ids;
            }
            Step::Lacks(ids) => {
                found.here_lacks = ids;
                if !asked {
                    st.shutdown().await?;
                }
            }
            Step::Difference {
                lack, they_lack, ..
            } => {
                for m in &opener.found(Vec::new()) {
                    st.send_message(&to_value(m)).await?;
                }
                st.shutdown().await?;
                found = Found {
                    here_lacks: lack,
                    host_lacks: they_lack,
                };
            }
        }
    }
    Ok(found)
}

/// Reads the host's list of pieces again, as far as it changed; and all of
/// it where what is remembered then is not as many as it says it holds.
async fn relist(
    d: &Arc<Daemon>,
    b: &By,
    s: &Session,
    host: &Arc<Mutex<Host>>,
) -> anyhow::Result<()> {
    let Some(me) = d.core().me() else {
        return Ok(());
    };
    let label = stored_pieces_label(&me);
    let mut set = lock(host).pieces.clone();
    let mut changed = false;
    for again in [false, true] {
        let found = exchange(d, s, label, set.clone(), |_| None).await?;
        changed |= !found.here_lacks.is_empty() || !found.host_lacks.is_empty();
        for id in &found.host_lacks {
            set.remove(id);
        }
        set.extend_from(found.here_lacks);
        let sets = list(s).await?;
        let count = sets
            .iter()
            .find(|x| x.label == label)
            .map_or(0, |x| x.count);
        if count == set.len() as u64 || again {
            break;
        }
        (set, changed) = (MemSet::new(), true);
    }
    if changed {
        d.storing.remember(&b.key(), &set);
    }
    let mut h = lock(host);
    h.pieces = set;
    h.compared = Some(s.handshake_hash());
    Ok(())
}

// ---- Entries ----

/// Has the host hold every entry of every space the person holds, the
/// account first and the journal next, while there is room.
async fn entries(
    d: &Arc<Daemon>,
    b: &By,
    s: &Session,
    host: &Arc<Mutex<Host>>,
) -> anyhow::Result<()> {
    let mut spaces: Vec<(SpaceId, Vec<Id>)> = {
        let core = d.core();
        let first = [core.account_id(), core.journal_id()];
        let rank = |id: &SpaceId| first.iter().position(|f| *f == Some(*id));
        let mut all: Vec<SpaceId> = core.spaces.keys().copied().collect();
        // of a deleted one it is given no more (D369)
        all.retain(|id| !core.is_deleted(id));
        all.sort_by_key(|id| rank(id).unwrap_or(first.len()));
        all.into_iter().map(|id| (id, core.heads(&id))).collect()
    };
    {
        let h = lock(host);
        if h.no_entries.is_some() {
            return Ok(());
        }
        spaces.retain(|(id, heads)| h.entries.get(id) != Some(heads));
    }
    for (space, heads) in spaces {
        if !space_entries(d, s, space).await? {
            tracing::info!("{}'s device has no room for all entries", short(&b.who));
            lock(host).no_entries = Some((b.limit(), Instant::now()));
            return Ok(());
        }
        lock(host).entries.insert(space, heads);
    }
    Ok(())
}

/// Reconciles one space until the host lacks nothing of it. Gives false
/// where it stopped taking.
async fn space_entries(d: &Arc<Daemon>, s: &Session, space: SpaceId) -> anyhow::Result<bool> {
    let (mut fewest, mut since) = (usize::MAX, Instant::now());
    let mut pause = Duration::from_millis(100);
    loop {
        let set = d.core().set(&space);
        let give = |id: &Id| d.core().get(&space, id);
        let found = exchange(d, s, space, set, give).await?;
        if !found.here_lacks.is_empty() {
            // what another of this person's devices left there
            net::fetch_objects(d, s, space, found.here_lacks, Access::Full).await?;
        }
        let n = found.host_lacks.len();
        if n == 0 {
            return Ok(true);
        }
        if n < fewest {
            (fewest, since) = (n, Instant::now());
            pause = Duration::from_millis(100);
        } else if since.elapsed() >= NO_PROGRESS {
            return Ok(false);
        }
        // The host asks for what it was not pushed, on streams of its own.
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(Duration::from_secs(5));
    }
}

// ---- Pieces ----

/// The person's own live blobs (`blobs.md#whose-copy-it-is`), each with how
/// many keepers its pieces should have.
fn own_live(core: &Core) -> Vec<(BlobRef, u64)> {
    let all = crate::keeping::current(core).into_iter();
    let all = all.filter(|l| !l.spaces.iter().all(|s| core.is_deleted(s)));
    all.filter_map(|l| Some((l.blob, l.copies?))).collect()
}

/// A piece to send, and how many keepers it should have.
type Wanted = (Id, u64);

/// The person's own live pieces that this device holds and `there` does
/// not list.
fn to_send(d: &Daemon, there: &MemSet) -> anyhow::Result<Vec<Wanted>> {
    let own = own_live(&d.core());
    let mut out: HashMap<Id, u64> = HashMap::new();
    for (b, copies) in own {
        let mut held = HashSet::new();
        crate::cleanup::held_objects(&*d.store, &b, &mut held)?;
        for id in held.into_iter().filter(|id| !there.contains(id)) {
            let n = out.entry(id).or_insert(0);
            *n = (*n).max(copies);
        }
    }
    Ok(out.into_iter().collect())
}

/// How many keepers each of `ids` has now, as far as this device can tell:
/// itself, the person's other devices in session, and the contacts' devices
/// that store for them; and how many of those are other people's.
async fn counts(d: &Arc<Daemon>, ids: &[Id]) -> HashMap<Id, (u64, u64)> {
    let me = PeerKind::Own(d.keys.key());
    let mut out: HashMap<Id, (u64, u64)> = ids
        .iter()
        .map(|id| (*id, (u64::from(crate::keeping::told(d, me, id).keeps()), 0)))
        .collect();
    for k in keepers(d) {
        let host = d.storing.host(&k.session.peer_static());
        let h = lock(&host);
        if h.compared != Some(k.session.handshake_hash()) {
            continue;
        }
        for (_, n) in out.iter_mut().filter(|(id, _)| h.pieces.contains(id)) {
            n.0 += 1;
            n.1 += 1;
        }
    }
    let mut asks = tokio::task::JoinSet::new();
    let turns = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
    for s in d.own_sessions() {
        for some in ids.chunks(cardinal_sync::MAX_BLOB_REQUEST) {
            let (s, some, turns) = (s.clone(), some.to_vec(), turns.clone());
            asks.spawn(async move {
                let _turn = turns.acquire_owned().await;
                let ask = net::held_request(&s, some.clone());
                let reply = tokio::time::timeout(net::patience(&s), ask).await;
                let reply = reply.ok().and_then(Result::ok);
                let kept = |id: &Id| reply.as_ref().is_some_and(|r| r.of(id).keeps());
                some.into_iter().filter(kept).collect::<Vec<Id>>()
            });
        }
    }
    while let Some(kept) = asks.join_next().await {
        for id in kept.into_iter().flatten() {
            if let Some(n) = out.get_mut(&id) {
                n.0 += 1;
            }
        }
    }
    out
}

/// How soon a piece goes: whether enough keepers have it, how many, and
/// this device's own order.
type Rank = (bool, u64, [u8; 32]);

/// Which of `wanted` to send a host, in which order: first those with
/// fewer keepers than they should have, the fewest first, then those with
/// fewer than `away` on other people's devices. What is as short as
/// another goes in this device's own order.
fn in_order(
    wanted: Vec<Wanted>,
    counts: &HashMap<Id, (u64, u64)>,
    away: u64,
    device: &[u8; 32],
) -> Vec<Id> {
    let mut out: Vec<(Rank, Id)> = Vec::new();
    for (id, copies) in wanted {
        let (all, others) = counts.get(&id).copied().unwrap_or_default();
        let own_order = *blake3::keyed_hash(device, &id).as_bytes();
        if all < copies {
            out.push(((false, all, own_order), id));
        } else if others < away {
            out.push(((true, others, own_order), id));
        }
    }
    out.sort_unstable();
    out.into_iter().map(|(_, id)| id).collect()
}

/// Sends the host the pieces it should have and this device holds, while
/// there is room. What was written since [`entries`] looked goes before
/// each round of them: the entry that names a piece is there before the
/// piece, and a message does not wait for the end of a long film.
async fn pieces(
    d: &Arc<Daemon>,
    b: &By,
    s: &Session,
    host: &Arc<Mutex<Host>>,
) -> anyhow::Result<()> {
    if lock(host).no_pieces.is_some() || !sends_pieces(d) {
        return Ok(());
    }
    let (Some(me), away) = ({
        let core = d.core();
        let acc = core.account().and_then(|a| a.space.as_ref());
        let asked = acc.map(|a| account::copies_asked(a.state()));
        let away = asked
            .and_then(|a| a.away)
            .unwrap_or(crate::keeping::COPIES_AWAY);
        (core.me(), away)
    }) else {
        return Ok(());
    };
    let label = stored_pieces_label(&me);
    let there = {
        let h = lock(host);
        let mut there = h.pieces.clone();
        there.extend_from(h.enough.iter().copied());
        there
    };
    let d2 = d.clone();
    let wanted = tokio::task::spawn_blocking(move || to_send(&d2, &there)).await??;
    if wanted.is_empty() {
        return Ok(());
    }
    let ids: Vec<Id> = wanted.iter().map(|(id, _)| *id).collect();
    let counts = counts(d, &ids).await;
    let order = in_order(
        wanted,
        &counts,
        away,
        blake3::hash(&d.keys.key()).as_bytes(),
    );
    let sending: HashSet<Id> = order.iter().copied().collect();
    let enough = ids.into_iter().filter(|id| !sending.contains(id));
    lock(host).enough.extend(enough);
    let room = b.limit() - b.limit() / FOR_ENTRIES;
    let used: u64 = list(s).await?.iter().map(|x| x.bytes).sum();
    let mut left = room.saturating_sub(used);
    let mut order = order.into_iter().peekable();
    while order.peek().is_some() {
        // what another of this person's devices sent meanwhile
        relist(d, b, s, host).await?;
        entries(d, b, s, host).await?;
        let there = lock(host).pieces.clone();
        let mut sent = Vec::new();
        let mut sending = tokio::task::JoinSet::new();
        while sent.len() < PIECES {
            let Some(id) = order.next() else { break };
            if there.contains(&id) {
                continue;
            }
            // being dropped here, or gone meanwhile: not this device's to send
            let Some(bytes) = d.store.get(&id)? else {
                continue;
            };
            if cardinal_blob::object_id(&bytes) != id {
                continue;
            }
            if bytes.len() as u64 > left {
                lock(host).no_pieces = Some((b.limit(), Instant::now()));
                break;
            }
            left -= bytes.len() as u64;
            sent.push(id);
            if sending.len() >= AT_ONCE {
                sending.join_next().await.transpose()?.transpose()?;
            }
            let s = s.clone();
            sending.spawn(async move { send(&s, label, bytes).await });
        }
        while let Some(done) = sending.join_next().await {
            done??;
        }
        if !sent.is_empty() {
            relist(d, b, s, host).await?;
        }
        let mut h = lock(host);
        // It does not list what it was just sent: no room there.
        if sent.iter().any(|id| !h.pieces.contains(id)) {
            h.no_pieces = Some((b.limit(), Instant::now()));
        }
        if h.no_pieces.is_some() {
            tracing::info!("{}'s device has no room for more pieces", short(&b.who));
            break;
        }
    }
    Ok(())
}

/// Sends one object of a set, and waits until the other side is done with
/// it: it ends its half of the stream only then.
async fn send(s: &Session, label: Label, object: Vec<u8>) -> anyhow::Result<()> {
    let objects = vec![object];
    let mut st = s.open_stream(Service::SYNC, Priority::Background)?;
    st.send_message(&to_value(&Message::Objects { label, objects }))
        .await?;
    st.shutdown().await?;
    let end = tokio::time::timeout(net::patience(s), st.recv_message_max(1024)).await;
    end.map_err(|_| anyhow::anyhow!("it did not take a piece in"))??;
    Ok(())
}

// ---- Letting go ----

/// Has the host let go of each deleted space this device has erased
/// (`spaces.md#deleting-a-space`), at once: it still keeps it for the days
/// its grant says.
async fn erased(
    d: &Arc<Daemon>,
    b: &By,
    s: &Session,
    host: &Arc<Mutex<Host>>,
) -> anyhow::Result<()> {
    let key = b.key();
    let d2 = d.clone();
    let to_tell = tokio::task::spawn_blocking(move || crate::deleted::to_tell(&d2, &key)).await??;
    let me = d.core().me().filter(|_| !to_tell.is_empty());
    let Some(me) = me else { return Ok(()) };
    relist(d, b, s, host).await?;
    for (space, pieces) in &to_tell {
        let all = exchange(d, s, *space, MemSet::new(), |_| None).await?;
        drop_at(s, space, &all.here_lacks).await?;
        let there: Vec<Id> = {
            let h = lock(host);
            let there = pieces.iter().filter(|id| h.pieces.contains(id));
            there.copied().collect()
        };
        drop_at(s, &stored_pieces_label(&me), &there).await?;
        lock(host).entries.remove(space);
        crate::deleted::told(d, &key, space)?;
        tracing::info!(
            "{}'s device was told to let go of {}, which was deleted",
            short(&b.who),
            short(space)
        );
    }
    relist(d, b, s, host).await
}

/// What of everything the host lists may be let go: pieces that nothing
/// live names, and spaces the person keeps no longer. `None` while this
/// device cannot tell: a space not open here, an index not held.
fn not_live(d: &Daemon, pieces: &MemSet, spaces: &[Label]) -> Option<HashSet<Id>> {
    let live: Vec<BlobRef> = {
        let core = d.core();
        let mut held = core.listed_in_account();
        held.push(core.account_id()?);
        let open = |id: &SpaceId| core.spaces.get(id).is_some_and(|h| h.space.is_some());
        if !held.iter().all(open) {
            return None;
        }
        let all = core.spaces.keys().flat_map(|id| core.live_blobs(id));
        all.map(|w| w.blob).collect()
    };
    let named = crate::cleanup::named_objects(&*d.store, &live).ok()?;
    if named.missing > 0 || named.unreadable > 0 {
        return None;
    }
    let core = d.core();
    let gone = spaces.iter().filter(|l| !core.spaces.contains_key(*l));
    let dead = pieces.iter().filter(|id| !named.objects.contains(*id));
    Some(gone.chain(dead).copied().collect())
}

/// The longest this device keeps old versions of anything, in days, since
/// nothing says which space a piece was in. `None` where it keeps some for
/// good.
fn kept_days(d: &Daemon) -> Option<u64> {
    use crate::cleanup::Keep;
    let spaces: Vec<SpaceId> = d.core().spaces.keys().copied().collect();
    let cfg = d.config().clone();
    let of_all = Keep::parse(&cfg.keep_old).unwrap_or(Keep::Forever);
    let each = spaces.iter().map(|s| cfg.keep_for(s)).chain([of_all]);
    let days = each.map(|k| match k {
        Keep::Days(n) => Some(n),
        Keep::Forever => None,
    });
    days.collect::<Option<Vec<u64>>>()?.into_iter().max()
}

/// Tells the host to let go of what has not been live for as long as the
/// person keeps old versions. Never where they keep them for good.
async fn let_go(
    d: &Arc<Daemon>,
    b: &By,
    s: &Session,
    host: &Arc<Mutex<Host>>,
) -> anyhow::Result<()> {
    let Some(days) = kept_days(d) else {
        return Ok(());
    };
    let Some(me) = d.core().me() else {
        return Ok(());
    };
    let label = stored_pieces_label(&me);
    let sets = list(s).await?;
    let spaces: Vec<Label> = sets
        .iter()
        .map(|x| x.label)
        .filter(|l| *l != label)
        .collect();
    let pieces = lock(host).pieces.clone();
    let (d2, there) = (d.clone(), spaces.clone());
    let dead = tokio::task::spawn_blocking(move || not_live(&d2, &pieces, &there)).await?;
    let Some(dead) = dead else {
        return Ok(());
    };
    let listed: HashSet<Id> = {
        let h = lock(host);
        h.pieces.iter().chain(&spaces).copied().collect()
    };
    let over = note_dead(
        &d.storing,
        &listed,
        dead,
        d.elapsed.now_ms(),
        days.saturating_mul(day_ms()),
    );
    if over.is_empty() || !d.elapsed.settled() {
        return Ok(());
    }
    for space in spaces.iter().filter(|l| over.contains(*l)) {
        let all = exchange(d, s, *space, MemSet::new(), |_| None).await?;
        drop_at(s, space, &all.here_lacks).await?;
    }
    let mut ids: Vec<Id> = {
        let h = lock(host);
        h.pieces
            .iter()
            .filter(|i| over.contains(*i))
            .copied()
            .collect()
    };
    ids.sort_unstable();
    drop_at(s, &label, &ids).await?;
    if !ids.is_empty() {
        tracing::info!(
            "{} old pieces let go at {}'s device",
            ids.len(),
            short(&b.who)
        );
    }
    relist(d, b, s, host).await
}

/// Of what a host lists, notes what is seen not to be live, forgets what is
/// live again, and gives what has not been for `keep` milliseconds, `now`
/// being the time this device has seen pass (`elapsed.rs`).
fn note_dead(
    hosts: &Hosts,
    listed: &HashSet<Id>,
    dead: HashSet<Id>,
    now: u64,
    keep: u64,
) -> HashSet<Id> {
    let file = hosts.dead_file();
    let mut since = lock(&hosts.dead);
    let since = since.get_or_insert_with(|| read_dead(&file).unwrap_or_default());
    let before = since.len();
    since.retain(|id, _| dead.contains(id) || !listed.contains(id));
    let mut changed = since.len() != before;
    for id in &dead {
        since.entry(*id).or_insert_with(|| {
            changed = true;
            now
        });
    }
    if changed {
        let list = since.iter().map(|(id, at)| {
            let r = Record::new().with(1, *id).with(2, *at);
            Value::Record(r)
        });
        let bytes = Record::new().with(1, Value::list(list)).encode();
        let written = std::fs::create_dir_all(&hosts.dir)
            .and_then(|()| crate::paths::write_private(&file, &bytes, 0o600));
        if let Err(e) = written {
            tracing::debug!("cannot note what is no longer live: {e}");
        }
    }
    let over = |id: &Id| now.saturating_sub(since[id]) >= keep;
    dead.into_iter().filter(over).collect()
}

fn read_dead(path: &std::path::Path) -> Option<HashMap<Id, u64>> {
    let r = Record::decode(&std::fs::read(path).ok()?).ok()?;
    let list = r.record_list(1).ok()?;
    let one = |x: &Record| Some((x.bytes_n(1).ok()?, x.uint(2).ok()?));
    list.into_iter().map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// First what has fewer keepers than it should, the fewest first, then
    /// what has too few copies away; nothing else; and two devices go
    /// through what is as short in orders of their own.
    #[test]
    fn the_shortest_goes_first() {
        let id = |n: u8| [n; 32];
        let wanted: Vec<Wanted> = (1..=6).map(|n| (id(n), 2)).collect();
        let counts = [
            (id(1), (1, 0)),
            (id(2), (0, 0)),
            (id(3), (2, 0)),
            (id(4), (2, 1)),
            (id(5), (3, 1)),
            // nobody answered of the sixth
        ];
        let counts = HashMap::from(counts);
        let order = in_order(wanted.clone(), &counts, 1, &[7; 32]);
        assert_eq!(order.len(), 4);
        let first: HashSet<Id> = order[..2].iter().copied().collect();
        assert_eq!(first, HashSet::from([id(2), id(6)]));
        assert_eq!(order[2..], [id(1), id(3)]);
        // none away asked for: the third has enough
        let order = in_order(wanted, &counts, 0, &[7; 32]);
        assert!(!order.contains(&id(3)));

        let many: Vec<Wanted> = (0..64).map(|n| (id(n), 2)).collect();
        let one = in_order(many.clone(), &HashMap::new(), 1, &[1; 32]);
        let other = in_order(many, &HashMap::new(), 1, &[2; 32]);
        assert_ne!(one, other);
    }

    /// Something is let go only once it has not been live for as long as
    /// old versions are kept, counted over a restart; what is live again
    /// starts over.
    #[test]
    fn what_is_not_live_waits_its_days() {
        let dir = tempfile::tempdir().unwrap();
        let hosts = Hosts::new(dir.path().join("storing"));
        let (a, b) = ([1; 32], [2; 32]);
        let listed = HashSet::from([a, b]);
        let day = 60 * 60 * 1000;
        let now = 1_000 * day;
        assert!(note_dead(&hosts, &listed, HashSet::from([a]), now, day).is_empty());
        let since = read_dead(&hosts.dead_file()).unwrap();
        assert_eq!(since.keys().collect::<Vec<_>>(), [&a]);

        // the service starts again, a day later
        let hosts = Hosts::new(dir.path().join("storing"));
        *lock(&hosts.dead) = Some(HashMap::from([(a, now - day - 1)]));
        let over = note_dead(&hosts, &listed, HashSet::from([a, b]), now, day);
        assert_eq!(over, HashSet::from([a]), "b was live until now");
        // live again, and then not: its days start over
        assert!(note_dead(&hosts, &listed, HashSet::new(), now, day).is_empty());
        let over = note_dead(&hosts, &listed, HashSet::from([a]), now, day);
        assert!(over.is_empty());
    }
}
