//! What this device is to a piece of content (`blobs.md#whose-copy-it-is`,
//! D330): a keeper, which means to go on holding it, or a viewer, which
//! fetched it only to open it; and what it tells others of that.
//!
//! A device that keeps everything is a keeper of all it holds. One that
//! keeps files on demand marks what it keeps ([`Marks`]): what it wrote,
//! what it took up as a copy (`spread.rs`), and what its person pinned.
//! Whatever has no mark it only viewed. The marks are this device's own
//! bookkeeping: nothing of them goes on the wire or into a space.
//!
//! "Not held" is always a safe answer, and "a viewer" is nearly as safe:
//! both make others keep more. So a mark is on the disk before it is
//! spoken of, and one that is lost costs a copy too many, never a copy. A
//! mark goes only with the piece, once others have proved it
//! (`dropping.rs`): unpinning a file, or going from keeping everything to
//! keeping on demand, takes none away, since other devices may have dropped
//! theirs on the strength of this one.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_blob::{decrypt, BlobRef, Id, Index, ObjectStore as _};
use cardinal_space::{account, group, relationship, SpaceId};
use cardinal_sync::Standing;

use crate::daemon::{Daemon, PeerKind};

/// How many keepers a person's own pieces should have where they said
/// nothing: this implementation's choice (D329).
pub const COPIES: u64 = 2;
/// How many of those should be on other people's devices, likewise.
pub const COPIES_AWAY: u64 = 1;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- The marks ----

/// The first bytes of the marks' file: what it is, and its version.
const MAGIC: &[u8; 16] = b"cardinal kept 1\n";
/// A record: what it says, and the id it says it of.
const RECORD: usize = 33;

/// What a record of the marks' file says of an id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Note {
    /// This device keeps the piece.
    Kept = 1,
    /// It does not any more.
    NotKept = 2,
    /// This device wrote the blob with this top piece, and what it held of
    /// it is marked: said once, so that a piece it dropped and later
    /// fetched to open is a viewed one.
    Written = 3,
    /// Room was made by dropping some of this blob, so it is not fetched
    /// unasked again.
    LetGo = 4,
    /// The two above, no more: the blob is not current.
    Forgotten = 5,
    /// This device keeps everything (the id says nothing).
    Everything = 6,
    /// It no longer does, and what it kept is marked.
    OnDemand = 7,
}

impl Note {
    fn of(b: u8) -> Option<Note> {
        use Note::*;
        let all = [
            Kept, NotKept, Written, LetGo, Forgotten, Everything, OnDemand,
        ];
        all.into_iter().find(|n| *n as u8 == b)
    }
}

#[derive(Default)]
struct Said {
    kept: HashSet<Id>,
    written: HashSet<Id>,
    let_go: HashSet<Id>,
    everything: bool,
    /// Records in the file.
    records: usize,
}

impl Said {
    fn note(&mut self, n: Note, id: Id) {
        match n {
            Note::Kept => drop(self.kept.insert(id)),
            Note::NotKept => drop(self.kept.remove(&id)),
            Note::Written => drop(self.written.insert(id)),
            Note::LetGo => drop(self.let_go.insert(id)),
            Note::Forgotten => {
                self.written.remove(&id);
                self.let_go.remove(&id);
            }
            Note::Everything => self.everything = true,
            Note::OnDemand => self.everything = false,
        }
    }

    fn len(&self) -> usize {
        self.kept.len() + self.written.len() + self.let_go.len() + usize::from(self.everything)
    }
}

/// Which pieces this device keeps, where it does not keep everything: a
/// file of records only ever added to, and written anew when most of them
/// say nothing any more.
pub struct Marks {
    path: PathBuf,
    said: Mutex<Said>,
    /// Counts the times this device came to hold less than it did, so that
    /// what thinks it has everything looks again (`fetch.rs`).
    losses: AtomicU64,
}

impl Marks {
    /// Reads the marks from `path`. A record cut short by a crash is none,
    /// and a file that cannot be read marks nothing, which is safe.
    pub fn load(path: PathBuf) -> Marks {
        let mut said = Said::default();
        match std::fs::read(&path) {
            Ok(b) if b.starts_with(MAGIC) => {
                for r in b[MAGIC.len()..].chunks_exact(RECORD) {
                    let id: Id = r[1..].try_into().expect("32 bytes");
                    if let Some(n) = Note::of(r[0]) {
                        said.note(n, id);
                    }
                    said.records += 1;
                }
            }
            Ok(_) => tracing::warn!("{} is not a list of what is kept", path.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!("cannot read {}: {e}", path.display()),
        }
        let marks = Marks {
            path,
            said: Mutex::new(said),
            losses: AtomicU64::new(0),
        };
        // whole records only from here on
        if let Err(e) = marks.rewrite(&mut lock(&marks.said)) {
            tracing::warn!("cannot save {}: {e}", marks.path.display());
        }
        marks
    }

    fn rewrite(&self, said: &mut Said) -> io::Result<()> {
        let mut out = MAGIC.to_vec();
        let mut put = |n: Note, id: &Id| {
            out.push(n as u8);
            out.extend_from_slice(id);
        };
        if said.everything {
            put(Note::Everything, &[0; 32]);
        }
        said.kept.iter().for_each(|id| put(Note::Kept, id));
        said.written.iter().for_each(|id| put(Note::Written, id));
        said.let_go.iter().for_each(|id| put(Note::LetGo, id));
        crate::paths::write_private(&self.path, &out, 0o600)?;
        said.records = said.len();
        Ok(())
    }

    /// Adds records and flushes them, and only then goes by them.
    fn note(&self, notes: &[(Note, Id)]) -> io::Result<()> {
        if notes.is_empty() {
            return Ok(());
        }
        let mut said = lock(&self.said);
        let bytes: Vec<u8> = notes
            .iter()
            .flat_map(|(n, id)| std::iter::once(*n as u8).chain(*id))
            .collect();
        let whole = (MAGIC.len() + said.records * RECORD) as u64;
        let mut f = std::fs::OpenOptions::new().write(true).open(&self.path)?;
        // over whatever a write that failed left behind
        f.set_len(whole)?;
        io::Seek::seek(&mut f, io::SeekFrom::Start(whole))?;
        f.write_all(&bytes)?;
        f.sync_data()?;
        said.records += notes.len();
        for (n, id) in notes {
            said.note(*n, *id);
        }
        if said.records > 1024 + 2 * said.len() {
            self.rewrite(&mut said)?;
        }
        Ok(())
    }

    /// Something that was held is not any more: dropped, or found damaged.
    pub fn lost_some(&self) {
        self.losses.fetch_add(1, Ordering::Relaxed);
    }

    /// How often that was so.
    pub fn losses(&self) -> u64 {
        self.losses.load(Ordering::Relaxed)
    }

    /// Whether this device means to go on holding a piece.
    pub fn keeps(&self, id: &Id) -> bool {
        lock(&self.said).kept.contains(id)
    }

    /// Marks pieces as kept. They must be held, and flushed. After an error
    /// none of them is.
    pub fn keep(&self, ids: impl IntoIterator<Item = Id>) -> io::Result<()> {
        let new: Vec<(Note, Id)> = {
            let said = lock(&self.said);
            let ids = ids.into_iter().filter(|id| !said.kept.contains(id));
            ids.map(|id| (Note::Kept, id)).collect()
        };
        self.note(&new)
    }

    /// Takes the marks off pieces about to be deleted. One left in the file
    /// after an error is of a piece that is not here, and does no harm.
    pub fn keep_no_more(&self, ids: impl IntoIterator<Item = Id>) {
        let gone: Vec<(Note, Id)> = {
            let said = lock(&self.said);
            let ids = ids.into_iter().filter(|id| said.kept.contains(id));
            ids.map(|id| (Note::NotKept, id)).collect()
        };
        if let Err(e) = self.note(&gone) {
            tracing::warn!("cannot save {}: {e}", self.path.display());
            let mut said = lock(&self.said);
            gone.iter().for_each(|(n, id)| said.note(*n, *id));
        }
    }

    /// Whether room was made by dropping some of the blob with this top
    /// piece: it is fetched when it is opened, and not unasked.
    pub fn was_let_go(&self, top: &Id) -> bool {
        lock(&self.said).let_go.contains(top)
    }

    /// Notes that some of these blobs were dropped to make room.
    pub fn let_go(&self, tops: impl IntoIterator<Item = Id>) -> io::Result<()> {
        let new: Vec<(Note, Id)> = {
            let said = lock(&self.said);
            let tops = tops.into_iter().filter(|id| !said.let_go.contains(id));
            tops.map(|id| (Note::LetGo, id)).collect()
        };
        self.note(&new)
    }

    /// Forgets what is said of blobs that are not `live`, and the marks of
    /// pieces that `held` says are not here.
    fn tidy(&self, live: &HashSet<Id>, held: impl Fn(&Id) -> bool) -> io::Result<()> {
        let (kept, mut gone) = {
            let said = lock(&self.said);
            let blobs = said.written.union(&said.let_go);
            let gone: Vec<(Note, Id)> = blobs
                .filter(|id| !live.contains(*id))
                .map(|id| (Note::Forgotten, *id))
                .collect();
            (said.kept.iter().copied().collect::<Vec<Id>>(), gone)
        };
        let lost = kept.into_iter().filter(|id| !held(id));
        gone.extend(lost.map(|id| (Note::NotKept, id)));
        self.note(&gone)
    }
}

// ---- What there is to keep ----

/// A blob that current state references, and whose it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Live {
    /// The reference.
    pub blob: BlobRef,
    /// Of this person's own, how many keepers it should have, N; of what
    /// others wrote, `None`.
    pub copies: Option<u64>,
    /// Whether this device wrote it.
    pub here: bool,
    /// The spaces that reference it.
    pub spaces: Vec<SpaceId>,
}

/// How many copies the person wants (`blobs.md#how-many-copies`), as the
/// account says, or this implementation where it says nothing.
pub(crate) fn asked(core: &crate::core::Core) -> account::CopiesAsked {
    let acc = core.account().and_then(|a| a.space.as_ref());
    acc.map(|a| account::copies_asked(a.state()))
        .unwrap_or_default()
}

/// Everything current state references in any space open here, and what
/// waits (D340), each blob once: whose it is, and how many keepers it should have. A blob that is
/// the person's own in one space is their own, and of several numbers the
/// largest counts.
pub(crate) fn current(core: &crate::core::Core) -> Vec<Live> {
    let Some(me) = core.identity.as_ref().map(|i| i.id()) else {
        return Vec::new();
    };
    let everywhere = asked(core).copies.unwrap_or(COPIES);
    let acc = core.account().and_then(|a| a.space.as_ref());
    let mut out: Vec<Live> = Vec::new();
    let mut at: HashMap<Id, usize> = HashMap::new();
    for (id, h) in &core.spaces {
        if h.space.is_none() {
            continue;
        }
        // a number on a space stands for all of it, whoever wrote it; one
        // on what succeeded it stands for it too
        let whole = acc.and_then(|a| {
            let of = |s: &SpaceId| account::space_copies(a.state(), s);
            of(id).max(of(&core.current(id)))
        });
        let device = core.my_signer_in(id);
        for x in core.live_blobs(id) {
            let mine = x.author == me;
            let copies = whole.or(mine.then_some(everywhere));
            let here = mine && x.signer.is_some() && x.signer == device;
            let n = *at.entry(x.blob.id).or_insert_with(|| {
                out.push(Live {
                    blob: x.blob,
                    copies: None,
                    here: false,
                    spaces: Vec::new(),
                });
                out.len() - 1
            });
            let p = &mut out[n];
            p.copies = p.copies.max(copies);
            p.here |= here;
            if !p.spaces.contains(id) {
                p.spaces.push(*id);
            }
        }
    }
    out
}

/// The blobs of what the person pinned on this device, in whatever folder.
pub(crate) fn pinned(d: &Daemon) -> Vec<BlobRef> {
    let pins = d.config().pins.clone();
    if pins.is_empty() {
        return Vec::new();
    }
    let pinned = |p: &str| {
        pins.iter()
            .any(|pin| p == pin || p.starts_with(&format!("{pin}/")))
    };
    let shown = crate::onefolder::relationships(d);
    let core = d.core();
    let space = |id: &SpaceId| core.spaces.get(id).and_then(|h| h.space.as_ref());
    let mut out = Vec::new();
    if let Some(sp) = core.files_id().and_then(|f| space(&f)) {
        let files = crate::fetch::current_blobs(sp).into_iter();
        out.extend(files.filter(|(p, _)| pinned(p)).map(|(_, b)| b));
    }
    for s in shown {
        let Some(sp) = space(&s.space) else { continue };
        let base = s.path();
        let files = crate::fetch::current_blobs(sp).into_iter();
        let sent = relationship::messages(sp).into_iter();
        let sent = sent.flat_map(|m| m.attachments).filter_map(|a| {
            let b = BlobRef::from_record(&a.blob).ok()?;
            Some((a.name, b))
        });
        let all = files.chain(sent);
        out.extend(
            all.filter(|(p, _)| pinned(&format!("{base}/{p}")))
                .map(|(_, b)| b),
        );
    }
    // a group with no folder shown is pinned under its name, as it is
    // fetched (`fetch.rs`)
    for h in core.spaces.values() {
        let Some(sp) = h.space.as_ref().filter(|s| s.profile() == group::GROUP) else {
            continue;
        };
        let base = format!("{}/{}", crate::onefolder::GROUPS, group::name(sp));
        for a in relationship::messages(sp)
            .into_iter()
            .flat_map(|m| m.attachments)
        {
            if pinned(&format!("{base}/{}", a.name)) {
                out.extend(BlobRef::from_record(&a.blob).ok());
            }
        }
    }
    out
}

/// Brings the marks up to what is so (blocking): marks what this device
/// wrote, what is pinned, and, where it kept everything until now, its
/// person's own pieces it holds.
///
/// So a device from before the marks, which kept files on demand, finds
/// what it wrote and still holds marked, as the keeper it is. What else it
/// holds is viewed, and it takes up what has too few keepers
/// (`spread.rs`). None of it can be lost by that: dropping needs another
/// keeper's proof, whatever the mark.
pub(crate) fn refresh(d: &Daemon) -> io::Result<()> {
    let marks = &d.keeping;
    if !d.config().on_demand() {
        if !lock(&marks.said).everything {
            marks.note(&[(Note::Everything, [0; 32])])?;
        }
        return Ok(());
    }
    let pieces = current(&d.core());
    let everything = lock(&marks.said).everything;
    let mut keep: HashSet<Id> = HashSet::new();
    let mut written: Vec<(Note, Id)> = Vec::new();
    for p in &pieces {
        let new = p.here && !lock(&marks.said).written.contains(&p.blob.id);
        if new || (everything && p.copies.is_some()) {
            crate::cleanup::held_objects(&*d.store, &p.blob, &mut keep)?;
        }
        if new {
            written.push((Note::Written, p.blob.id));
        }
    }
    for b in pinned(d) {
        crate::cleanup::held_objects(&*d.store, &b, &mut keep)?;
    }
    if !keep.is_empty() {
        // a mark says the piece is here for good: on the disk first
        d.store.sync()?;
        marks.keep(keep)?;
    }
    marks.note(&written)?;
    if everything {
        marks.note(&[(Note::OnDemand, [0; 32])])?;
    }
    Ok(())
}

/// Forgets what the marks say of what is gone.
pub(crate) fn tidy(d: &Daemon) -> io::Result<()> {
    if !d.config().on_demand() {
        return Ok(());
    }
    let core = d.core();
    let live: HashSet<Id> = current(&core).iter().map(|p| p.blob.id).collect();
    // a space that is not open, or not here yet, could name them
    if core.spaces.values().any(|h| h.space.is_none()) {
        return Ok(());
    }
    drop(core);
    let held = |id: &Id| d.store.has(id).unwrap_or(true);
    d.keeping.tidy(&live, held)
}

// ---- What others are told ----

/// The keys of the indexes this device can look beneath, for `held`.
#[derive(Default)]
pub struct Indexes {
    /// The spaces' versions these are of, and when they were looked at.
    of: Option<(Vec<(SpaceId, u64)>, Instant)>,
    /// Every top piece that is live: its key, and whether it is an
    /// index.
    tops: HashMap<Id, ([u8; 32], bool)>,
    /// Indexes beneath those, found in answering.
    beneath: HashMap<Id, [u8; 32]>,
}

/// The most pieces looked at to answer one `held`: past it, an index is
/// said to be kept without what is beneath, and whoever asks goes down a
/// step. That answer is always true too.
const LOOKED_AT: usize = 16 * 1024;
/// The most indexes beneath tops whose keys are remembered.
const REMEMBERED: usize = 64 * 1024;

impl Indexes {
    fn refresh(&mut self, d: &Daemon) {
        let recent = |at: &Instant| at.elapsed() < Duration::from_secs(1);
        if self.of.as_ref().is_some_and(|(_, at)| recent(at)) {
            return;
        }
        let core = d.core();
        let mut now: Vec<(SpaceId, u64)> =
            core.spaces.iter().map(|(id, h)| (*id, h.version)).collect();
        now.sort();
        if self.of.as_ref().is_none_or(|(was, _)| *was != now) {
            self.tops = core
                .spaces
                .keys()
                .flat_map(|id| core.live_blobs(id))
                .map(|w| (w.blob.id, (w.blob.key, w.blob.levels > 0)))
                .collect();
            self.beneath.clear();
        }
        self.of = Some((now, Instant::now()));
    }
}

/// Whether this device means to go on holding a piece it holds.
fn keeps(d: &Daemon, id: &Id) -> bool {
    // a device that keeps everything means to keep this too
    !d.config().on_demand() || d.keeping.keeps(id)
}

/// Whether this device holds a piece, is not dropping it, and means to go
/// on holding it.
pub(crate) fn keeps_here(d: &Daemon, id: &Id) -> bool {
    keeps(d, id) && !lock(&d.leaving).contains(id) && d.store.has(id).unwrap_or(false)
}

/// Whether this device keeps the index `id` and everything beneath it, as
/// far as looking at `left` more pieces can tell.
fn keeps_beneath(d: &Daemon, id: &Id, key: &[u8; 32], left: &mut usize) -> bool {
    let everything = !d.config().on_demand();
    let mut stack = vec![(*id, *key, true)];
    let mut beneath = Vec::new();
    let mut all = true;
    while let Some((id, key, index)) = stack.pop() {
        if *left == 0 {
            all = false;
            break;
        }
        *left -= 1;
        let held = (everything || d.keeping.keeps(&id))
            && !lock(&d.leaving).contains(&id)
            && d.store.has(&id).unwrap_or(false);
        if !held {
            all = false;
            break;
        }
        if !index {
            continue;
        }
        let ct = d.store.get(&id).ok().flatten();
        let ix = ct.and_then(|ct| Index::decode(&decrypt(&key, &ct).ok()?).ok());
        let Some(ix) = ix else {
            all = false;
            break;
        };
        for e in &ix.entries {
            if ix.level > 0 {
                beneath.push((e.id, e.key));
            }
            stack.push((e.id, e.key, ix.level > 0));
        }
    }
    let mut known = lock(&d.indexes);
    if known.beneath.len() + beneath.len() > REMEMBERED {
        known.beneath.clear();
    }
    known.beneath.extend(beneath);
    all
}

/// What this device is to a piece it holds and is not dropping, and to what
/// is beneath it, looking at `left` more pieces at most.
fn standing(d: &Daemon, id: &Id, left: &mut usize) -> Standing {
    if !keeps(d, id) {
        return Standing::Viewer;
    }
    let found = {
        let mut known = lock(&d.indexes);
        known.refresh(d);
        let top = known.tops.get(id).copied();
        top.or_else(|| known.beneath.get(id).map(|k| (*k, true)))
    };
    match found {
        // nothing is beneath a chunk
        Some((_, false)) => Standing::KeeperOfAll,
        Some((key, true)) if keeps_beneath(d, id, &key, left) => Standing::KeeperOfAll,
        // not known to be an index, or not all of it kept
        _ => Standing::Keeper,
    }
}

/// This device's own copy of a piece, if it holds it whole. One that is
/// damaged on the disk is deleted, being no copy, so that nothing counts it
/// and it is fetched again.
pub(crate) fn own_copy(d: &Daemon, id: &Id) -> Option<Vec<u8>> {
    let bytes = match d.store.get(id) {
        Ok(b) => b?,
        Err(e) => {
            tracing::warn!("cannot read a stored object: {e}");
            return None;
        }
    };
    if cardinal_blob::object_id(&bytes) == *id {
        return Some(bytes);
    }
    tracing::warn!("a stored object is damaged: {}", hex::encode(id));
    if let Err(e) = d.store.delete(id) {
        tracing::warn!("cannot delete a damaged object: {e}");
    }
    d.keeping.lost_some();
    None
}

/// What this device itself is to the piece `id`, whatever it takes to tell.
pub(crate) fn mine(d: &Daemon, id: &Id) -> Standing {
    if lock(&d.leaving).contains(id) || !d.store.has(id).unwrap_or(false) {
        return Standing::NotHeld;
    }
    standing(d, id, &mut usize::MAX.clone())
}

/// What a person only viewed says that they opened it, so where they give
/// no read markers nobody but their own devices is told
/// (`sync.md#asking-without-moving`).
fn may_be_told(d: &Daemon, asker: PeerKind, s: Standing) -> Standing {
    let own = matches!(asker, PeerKind::Own(_) | PeerKind::Proven);
    match s {
        Standing::Viewer if !own && !crate::settings::read_markers_on(&d.core()) => {
            Standing::NotHeld
        }
        s => s,
    }
}

/// What this device answers `asker` of the piece `id`, which it holds and
/// is not dropping.
#[allow(dead_code)] // what is stored for a contact is filled by it
pub(crate) fn told(d: &Daemon, asker: PeerKind, id: &Id) -> Standing {
    told_within(d, asker, id, &mut looked_at())
}

/// [`told`] for each piece of one `held`: `left` starts at [`looked_at`]
/// for each request.
pub(crate) fn told_within(d: &Daemon, asker: PeerKind, id: &Id, left: &mut usize) -> Standing {
    may_be_told(d, asker, standing(d, id, left))
}

/// The most pieces to look at for one request.
pub(crate) fn looked_at() -> usize {
    LOOKED_AT
}

/// What this device is to the piece `id`, which it proves to `asker`: a
/// keeper or a viewer.
pub(crate) fn proving(d: &Daemon, asker: PeerKind, id: &Id) -> Standing {
    let s = match keeps(d, id) {
        true => Standing::Keeper,
        false => Standing::Viewer,
    };
    may_be_told(d, asker, s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_blob::ObjectStore;
    use cardinal_sync::{BlobAsk, BlobReply, BlobRequest, HeldReply, ProveReply};
    use std::sync::Arc;

    async fn daemon(on_demand: bool) -> (tempfile::TempDir, Arc<Daemon>, [u8; 32]) {
        let dir = tempfile::tempdir().unwrap();
        let (paths, mut config) = crate::testing::set_up(dir.path());
        if on_demand {
            config.retention = "on-demand".into();
        }
        let d = Daemon::start(paths, config).await.unwrap();
        let id = cardinal_blob::object_id(b"a piece");
        d.store.put(&id, b"a piece").unwrap();
        (dir, d, id)
    }

    fn asked(d: &Daemon, kind: PeerKind, id: [u8; 32]) -> (Standing, Standing) {
        let held = BlobAsk::Held(vec![id]);
        let held = HeldReply::decode(&crate::net::answer_ask(d, kind, &held)).unwrap();
        let nonce = [7; 32];
        let prove = BlobAsk::Prove {
            nonce,
            ids: vec![id],
        };
        let proof = ProveReply::decode(&crate::net::answer_ask(d, kind, &prove)).unwrap();
        (held.of(&id), proof.checked(&nonce, &id, b"a piece"))
    }

    /// `sync.md#asking-without-moving`: who holds a piece says so and proves
    /// it, a piece being dropped is not held, and nobody without the right
    /// to fetch is told anything.
    #[tokio::test]
    async fn what_a_device_holds_it_says_and_proves() {
        let (_dir, d, id) = daemon(false).await;
        let me = PeerKind::Own(d.keys.key());
        let friend = PeerKind::Contact([5; 32], d.keys.key());
        let keeper = (Standing::Keeper, Standing::Keeper);
        let none = (Standing::NotHeld, Standing::NotHeld);
        assert_eq!(asked(&d, me, id), keeper);
        assert_eq!(asked(&d, friend, id), keeper);
        assert_eq!(asked(&d, me, [1; 32]), none);
        assert_eq!(asked(&d, PeerKind::Stranger, id), none);
        d.leaving.lock().unwrap().insert(id);
        assert_eq!(asked(&d, me, id), none, "being dropped");
        let fetch = BlobAsk::Fetch(BlobRequest { ids: vec![id] });
        let got = BlobReply::decode(&crate::net::answer_ask(&d, me, &fetch)).unwrap();
        assert!(got.verified().is_empty(), "being dropped");
    }

    /// Someone who gives no read markers tells nobody else what they viewed.
    #[tokio::test]
    async fn what_was_only_viewed_is_told_as_read_markers_are() {
        let (_dir, d, id) = daemon(true).await;
        let me = PeerKind::Own(d.keys.key());
        let friend = PeerKind::Contact([5; 32], d.keys.key());
        let viewer = (Standing::Viewer, Standing::Viewer);
        assert_eq!(asked(&d, friend, id), viewer);
        crate::settings::read_markers(&d, Some(false)).unwrap();
        assert_eq!(
            asked(&d, friend, id),
            (Standing::NotHeld, Standing::NotHeld)
        );
        assert_eq!(asked(&d, me, id), viewer);
    }

    /// The marks outlast a restart, and a crash in the middle of writing
    /// one takes nothing but that one.
    #[test]
    fn marks_are_kept_on_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept");
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        let m = Marks::load(path.clone());
        m.keep([a, b]).unwrap();
        m.let_go([c]).unwrap();
        m.keep_no_more([b]);
        assert!(m.keeps(&a) && !m.keeps(&b) && m.was_let_go(&c));
        // cut short: a kind, and some of an id
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&[1, 9, 9, 9]).unwrap();
        drop(f);
        let m = Marks::load(path.clone());
        assert!(m.keeps(&a) && !m.keeps(&b) && m.was_let_go(&c));
        m.keep([b]).unwrap();
        // many that come to nothing are not kept for good
        for _ in 0..1000 {
            m.keep([c]).unwrap();
            m.keep_no_more([c]);
        }
        let most = (MAGIC.len() + 1200 * RECORD) as u64;
        assert!(std::fs::metadata(&path).unwrap().len() < most);
        let m = Marks::load(path.clone());
        assert!(m.keeps(&a) && m.keeps(&b) && !m.keeps(&c));
        // what is gone is forgotten
        m.tidy(&HashSet::new(), |id| *id == a).unwrap();
        assert!(m.keeps(&a) && !m.keeps(&b) && !m.was_let_go(&c));
        // a file that is something else marks nothing
        std::fs::write(&path, b"something else entirely").unwrap();
        let m = Marks::load(path.clone());
        assert!(!m.keeps(&a));
        m.keep([a]).unwrap();
        assert!(Marks::load(path).keeps(&a));
    }

    /// Where the marks cannot be written, nothing is marked: what is not on
    /// the disk is not spoken of.
    #[test]
    fn a_mark_that_cannot_be_written_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kept");
        let m = Marks::load(path.clone());
        m.keep([[1; 32]]).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(m.keep([[2; 32]]).is_err());
        assert!(!m.keeps(&[2; 32]));
        m.keep_no_more([[1; 32]]);
        assert!(!m.keeps(&[1; 32]), "it is about to go all the same");
    }

    /// The top piece of the only content in the person's own folder.
    fn only_blob(d: &Daemon) -> BlobRef {
        let core = d.core();
        let files = core.files_id().unwrap();
        let sp = core.spaces.get(&files).unwrap().space.as_ref().unwrap();
        let all = crate::fetch::current_refs(sp);
        assert_eq!(all.len(), 1);
        all[0]
    }

    async fn with_a_file(on_demand: bool) -> (tempfile::TempDir, Arc<Daemon>, BlobRef) {
        let dir = tempfile::tempdir().unwrap();
        let (paths, mut config) = crate::testing::set_up(dir.path());
        if on_demand {
            config.retention = "on-demand".into();
        }
        let d = Daemon::start(paths, config).await.unwrap();
        let from = dir.path().join("video.bin");
        let bytes: Vec<u8> = (0..1u32 << 18).flat_map(|n| n.to_le_bytes()).collect();
        std::fs::write(&from, bytes).unwrap();
        crate::onefolder::put(&d, from.to_str().unwrap(), "")
            .await
            .unwrap();
        let b = only_blob(&d);
        assert!(b.levels > 0);
        (dir, d, b)
    }

    /// `blobs.md#whose-copy-it-is`: a device keeps what it wrote. What it
    /// keeps whole it says so of (3), and of a file some of which is gone
    /// only that it keeps the index (2), and of its chunks each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_device_keeps_what_it_wrote_and_says_how_much_of_it() {
        let (_dir, d, b) = with_a_file(true).await;
        let me = PeerKind::Own(d.keys.key());
        assert_eq!(asked(&d, me, b.id).0, Standing::Viewer, "not marked yet");
        refresh(&d).unwrap();
        assert_eq!(asked(&d, me, b.id).0, Standing::KeeperOfAll);
        assert_eq!(mine(&d, &b.id), Standing::KeeperOfAll);
        let mut all = HashSet::new();
        crate::cleanup::held_objects(&*d.store, &b, &mut all).unwrap();
        all.remove(&b.id);
        let one = *all.iter().next().unwrap();
        assert!(asked(&d, me, one).0.keeps());
        // one of them is being dropped: not all of it is kept
        lock(&d.leaving).insert(one);
        assert_eq!(asked(&d, me, b.id).0, Standing::Keeper);
        lock(&d.leaving).clear();
        assert_eq!(asked(&d, me, b.id).0, Standing::KeeperOfAll);
        // and one gone from the disk unasked
        d.store.delete(&one).unwrap();
        assert_eq!(asked(&d, me, b.id).0, Standing::Keeper);
        assert_eq!(asked(&d, me, one).0, Standing::NotHeld);
        // too much to look through for one request is not said to be whole
        let found = standing(&d, &b.id, &mut 1);
        assert_eq!(found, Standing::Keeper);
        // what it dropped, and fetched again to open, it only views
        d.keeping.keep_no_more([b.id]);
        refresh(&d).unwrap();
        assert_eq!(asked(&d, me, b.id).0, Standing::Viewer);
    }

    /// Unpinning, and going from keeping everything to keeping on demand,
    /// take no mark away: others may have dropped theirs since.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_was_kept_stays_kept() {
        let (_dir, d, b) = with_a_file(false).await;
        assert_eq!(mine(&d, &b.id), Standing::KeeperOfAll);
        refresh(&d).unwrap();
        // as though another device had written it
        d.keeping.note(&[(Note::Written, b.id)]).unwrap();
        d.config().retention = "on-demand".into();
        refresh(&d).unwrap();
        assert_eq!(mine(&d, &b.id), Standing::KeeperOfAll);
        // nor does it all over again once it is dropped
        d.keeping.keep_no_more([b.id]);
        refresh(&d).unwrap();
        assert_eq!(mine(&d, &b.id), Standing::Viewer);
        // pinned, and then not
        d.config().pins = vec!["video.bin".into()];
        refresh(&d).unwrap();
        assert_eq!(mine(&d, &b.id), Standing::KeeperOfAll);
        d.config().pins.clear();
        refresh(&d).unwrap();
        assert_eq!(mine(&d, &b.id), Standing::KeeperOfAll);
    }

    /// A device that ends between the lock and deleting: the lock is gone
    /// with it, and the piece and its mark are both still there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_crash_after_the_lock_loses_nothing() {
        let (dir, d, b) = with_a_file(true).await;
        refresh(&d).unwrap();
        lock(&d.leaving).insert(b.id);
        assert_eq!(mine(&d, &b.id), Standing::NotHeld);
        let marks = Marks::load(d.paths.kept());
        assert!(marks.keeps(&b.id));
        // and one that ends with the mark off and the piece not deleted
        // yet only views it, which counts for nobody
        d.keeping.keep_no_more([b.id]);
        let marks = Marks::load(d.paths.kept());
        assert!(!marks.keeps(&b.id));
        assert!(d.store.has(&b.id).unwrap());
        drop(dir);
    }
}
