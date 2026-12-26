//! Spreading copies of a person's own pieces over their devices
//! (`blobs.md#taking-up-copies`, D330).
//!
//! Every so often a device asks the person's others which of their files
//! they keep, and remembers what each said ([`Elsewhere`]). Asking about a
//! file's top piece answers for the whole file. From that it counts how
//! many keepers each file has, which is what the person is shown.
//!
//! A device that keeps files on demand also takes up copies: while it is
//! plugged in and its network is not metered, and it has room to spare, it
//! goes through the person's files in a random order, and what fewer than N
//! devices keep it fetches and keeps too. It asks again just before each
//! batch, since another device may have got there first.
//!
//! **Taking up and dropping do not chase each other** ([`Room`]). Copies
//! are taken only while what this device keeps stays within three quarters
//! of its budget, and in the place of nothing but what was viewed. It drops
//! below N only once nothing that was viewed is left to drop, and then what
//! it keeps fills the whole budget. So what it drops for want of room it
//! does not take up again until a quarter of its room is free.
//!
//! What another device said is a claim, enough to count by and to take up
//! by, never to drop by: that asks for a proof (`dropping.rs`). A device
//! not heard from for a week stops counting, and others take up what it
//! kept.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_blob::{decrypt, BlobRef, Id, Index, ObjectStore as _};
use cardinal_encoding::{Record, Value};
use cardinal_link::{Priority, Session};
use cardinal_space::relationship;
use cardinal_sync::{BlobItem, HeldReply, Standing, MAX_BLOB_REQUEST};

use crate::copies::{Outcome, Rng};
use crate::core::{now_ms, short};
use crate::daemon::Daemon;
use crate::dropping::{drop_from, held_here, Far, Held};
use crate::keeping::Live;

/// When copies are looked after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Between two rounds, where nothing changed: 10 minutes.
    pub every: Duration,
    /// How soon after a change: a minute.
    pub soon: Duration,
    /// How long what a device said of a file is gone by before it is asked
    /// again of all of them: 6 hours.
    pub again_ms: u64,
    /// How long a device counts that is not heard from: 7 days
    /// (`blobs.md#counting-copies`, "silence ages").
    pub silence_ms: u64,
    /// Between two readings of part of this device's own store: an hour.
    pub read_every: Duration,
}

impl Rules {
    /// The defaults, with `CARDINAL2_TEST_SPREAD_INTERVAL_MS`,
    /// `CARDINAL2_TEST_SPREAD_AGAIN_MS` and
    /// `CARDINAL2_TEST_SPREAD_SILENCE_MS` for tests.
    fn from_env() -> Rules {
        let ms = |v: &str| std::env::var(v).ok().and_then(|s| s.parse::<u64>().ok());
        let mut r = Rules {
            every: Duration::from_secs(600),
            soon: Duration::from_secs(60),
            again_ms: 6 * 3_600_000,
            silence_ms: 7 * 86_400_000,
            read_every: Duration::from_secs(3600),
        };
        if let Some(n) = ms("CARDINAL2_TEST_SPREAD_INTERVAL_MS") {
            r.every = Duration::from_millis(n.max(1));
            r.soon = r.every;
            r.read_every = r.every;
        }
        if let Some(n) = ms("CARDINAL2_TEST_SPREAD_AGAIN_MS") {
            r.again_ms = n;
        }
        if let Some(n) = ms("CARDINAL2_TEST_SPREAD_SILENCE_MS") {
            r.silence_ms = n;
        }
        r
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one device said it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Said {
    /// When it last answered (ms, by this device's clock).
    heard: u64,
    /// When it was last asked about everything.
    asked: u64,
    /// Whose it is, where it is a contact's that stores for this person.
    whose: Option<[u8; 32]>,
    /// What it said of each file, by its top piece.
    files: HashMap<Id, Standing>,
}

/// A device that said it keeps some of the person's files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeptBy {
    pub key: [u8; 32],
    /// The contact it belongs to, where it is not this person's.
    pub whose: Option<[u8; 32]>,
    pub heard: u64,
    /// How many files it keeps whole.
    pub files: u64,
}

/// How many copies there are of the person's own files.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Files, and their bytes.
    pub files: u64,
    pub bytes: u64,
    /// Of those, the ones with fewer copies than the person wants.
    pub fewer: u64,
    /// The bytes still to be copied for each to have them.
    pub missing: u64,
    /// The ones with a single copy.
    pub one: u64,
    pub one_bytes: u64,
    /// The ones no device of theirs, nor one that stores for them, is known
    /// to keep.
    pub none: u64,
    /// The ones with fewer copies on other people's devices than wanted.
    pub fewer_away: u64,
    /// Bytes this device could still take up as copies.
    pub room: u64,
    /// The ones too new to judge, counted among `files` alone.
    pub young: u64,
}

/// A file some devices keep in part, counted by its pieces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Parts {
    /// How many copies there are of the piece with the fewest.
    fewest: u64,
    /// The same of copies on other people's devices alone.
    away: u64,
    /// The devices that said they keep every piece. One that stores for a
    /// contact can never say so of the file: it cannot open its index.
    every: Vec<[u8; 32]>,
    /// When it was counted.
    at: u64,
}

#[derive(Default)]
struct Inner {
    /// By signing key, or of a contact's device by its link key.
    said: HashMap<[u8; 32], Said>,
    /// Of files that some device keeps in part, what counting their pieces gave.
    parts: HashMap<Id, Parts>,
    tally: Option<Tally>,
    /// What the last whole round went by, and when it was.
    last: Option<(Sign, Instant)>,
    /// Indexes that were fetched and name nothing that is here.
    tried: HashSet<Id>,
    /// How far this device has read through its own store, and when.
    read: Option<(Id, Instant)>,
    dirty: bool,
}

/// What a round goes by: while it is the same nothing new is to be done
/// until the next is due anyway.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sign {
    files: [u8; 32],
    others: Vec<[u8; 32]>,
    losses: u64,
    helps: bool,
}

impl Sign {
    fn of(d: &Daemon, own: &[Live], others: &[Other], helps: bool) -> Sign {
        let mut files: Vec<(Id, Option<u64>)> = own.iter().map(|l| (l.blob.id, l.copies)).collect();
        files.sort();
        let mut hash = blake3::Hasher::new();
        for (id, n) in files {
            hash.update(&id);
            hash.update(&n.unwrap_or(0).to_le_bytes());
        }
        let mut others: Vec<[u8; 32]> = others.iter().map(|o| o.key).collect();
        others.sort();
        Sign {
            files: *hash.finalize().as_bytes(),
            others,
            losses: d.keeping.losses(),
            helps,
        }
    }
}

/// What this person's other devices said they hold.
pub struct Elsewhere {
    pub rules: Rules,
    path: PathBuf,
    inner: Mutex<Inner>,
    saved: Mutex<Option<Instant>>,
}

impl Elsewhere {
    /// Loads what was said before from `path`, if anything.
    pub fn load(path: PathBuf) -> Elsewhere {
        let said = std::fs::read(&path)
            .ok()
            .and_then(|b| Elsewhere::decode(&b))
            .unwrap_or_default();
        Elsewhere {
            rules: Rules::from_env(),
            path,
            inner: Mutex::new(Inner {
                said,
                ..Inner::default()
            }),
            saved: Mutex::new(None),
        }
    }

    fn decode(bytes: &[u8]) -> Option<HashMap<[u8; 32], Said>> {
        let r = Record::decode(bytes).ok()?;
        let one = |d: &Record| {
            let mut files = HashMap::new();
            for (at, s) in [(5, Standing::KeeperOfAll), (6, Standing::Keeper)] {
                let ids = d.bytes(at).ok()?.chunks_exact(32);
                files.extend(ids.map(|id| (Id::try_from(id).expect("32 bytes"), s)));
            }
            let said = Said {
                heard: d.uint(2).ok()?,
                asked: d.uint(3).ok()?,
                whose: d.opt_bytes(4).ok()?.and_then(|b| b.try_into().ok()),
                files,
            };
            Some((d.bytes_n::<32>(1).ok()?, said))
        };
        r.record_list(1).ok()?.into_iter().map(one).collect()
    }

    fn encode(said: &HashMap<[u8; 32], Said>) -> Vec<u8> {
        let one = |(key, s): (&[u8; 32], &Said)| {
            let of = |x: Standing| -> Vec<u8> {
                let files = s.files.iter().filter(|(_, s)| **s == x);
                files.flat_map(|(id, _)| *id).collect()
            };
            let whose = s.whose.map(|w| w.to_vec());
            Record::new()
                .with(1, *key)
                .with(2, s.heard)
                .with(3, s.asked)
                .with_opt(4, whose)
                .with(5, of(Standing::KeeperOfAll))
                .with(6, of(Standing::Keeper))
                .into()
        };
        Record::new()
            .with(1, Value::List(said.iter().map(one).collect()))
            .encode()
    }

    /// Saves what was said, if it changed, at most every ten minutes, or
    /// with `now` at once.
    fn save(&self, now: bool) {
        let mut saved = lock(&self.saved);
        let recent = saved.is_some_and(|t| t.elapsed() < Duration::from_secs(600));
        let mut inner = lock(&self.inner);
        if !inner.dirty || (recent && !now) {
            return;
        }
        let bytes = Elsewhere::encode(&inner.said);
        inner.dirty = false;
        drop(inner);
        *saved = Some(Instant::now());
        if let Err(e) = crate::paths::write_private(&self.path, &bytes, 0o600) {
            tracing::warn!("cannot save {}: {e}", self.path.display());
        }
    }

    /// How many copies there are, as of the last round.
    pub fn tally(&self) -> Option<Tally> {
        lock(&self.inner).tally
    }

    /// Takes what the device `key` said of these pieces.
    fn heard(&self, key: [u8; 32], whose: Option<[u8; 32]>, ids: &[Id], reply: &HeldReply) {
        let mut inner = lock(&self.inner);
        let s = inner.said.entry(key).or_default();
        s.heard = now_ms();
        s.whose = whose;
        let mut changed = false;
        for id in ids {
            let now = reply.of(id);
            changed |= s.files.insert(*id, now) != Some(now);
        }
        inner.dirty |= changed;
    }

    /// Takes back that a device keeps the file `top`, if one is given, and
    /// has it asked about everything again: a check of it failed.
    pub fn doubt(&self, key: &[u8; 32], top: Option<Id>) {
        let mut inner = lock(&self.inner);
        if let Some(s) = inner.said.get_mut(key) {
            s.asked = 0;
            if let Some(top) = top {
                s.files.insert(top, Standing::NotHeld);
            }
            inner.dirty = true;
            inner.last = None;
        }
    }

    /// The devices that said they keep something, this one too.
    pub fn keepers(&self) -> Vec<KeptBy> {
        let inner = lock(&self.inner);
        let keeping = |s: &Said| s.files.values().any(|s| s.keeps());
        let whole = |k: &[u8; 32], s: &Said| {
            let every = |id: &Id| inner.parts.get(id).is_some_and(|p| p.every.contains(k));
            let all = s.files.iter().filter(|(id, s)| match s {
                Standing::KeeperOfAll => true,
                Standing::Keeper => every(id),
                _ => false,
            });
            all.count() as u64
        };
        let all = inner.said.iter().filter(|(_, s)| keeping(s));
        let one = |(k, s): (&[u8; 32], &Said)| KeptBy {
            key: *k,
            whose: s.whose,
            heard: s.heard,
            files: whole(k, s),
        };
        all.map(one).collect()
    }
}

/// How much of its budget a device gives to copies it takes up, in
/// quarters. The rest it keeps for what its person writes and opens.
const COPIES_SHARE: u64 = 3;

/// Room for copies on a device that keeps files on demand, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Room {
    /// The most it holds of what is not pinned.
    pub budget: u64,
    /// What it holds of it.
    pub held: u64,
    /// Of that, what it keeps of its person's own.
    pub kept: u64,
}

/// Whether a copy may be taken up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Take {
    Yes,
    /// Once this many bytes of what was viewed have gone.
    InPlaceOf(u64),
    No,
}

impl Room {
    /// The most it keeps when it takes up copies.
    fn most(&self) -> u64 {
        self.budget / 4 * COPIES_SHARE
    }

    /// Bytes it could still take up.
    pub fn left(&self) -> u64 {
        self.most().saturating_sub(self.kept)
    }

    /// How many of these pieces it may keep, each with its size and how much
    /// of that is new here, taken in order; with `beside`, only what fits
    /// beside everything held now.
    fn most_of(&self, sizes: &[(u64, u64)], beside: bool) -> usize {
        let (mut bytes, mut new) = (0, 0);
        let fits = |(b, n): &&(u64, u64)| {
            (bytes, new) = (bytes + b, new + n);
            match self.take(bytes, new) {
                Take::Yes => true,
                Take::InPlaceOf(_) => !beside,
                Take::No => false,
            }
        };
        sizes.iter().take_while(fits).count()
    }

    /// Whether to keep `bytes` more, of which `new` are not here yet.
    pub fn take(&self, bytes: u64, new: u64) -> Take {
        if self.kept + bytes > self.most() {
            return Take::No;
        }
        match (self.held + new).saturating_sub(self.budget) {
            0 => Take::Yes,
            over => Take::InPlaceOf(over),
        }
    }
}

/// What the disk keeps free whatever the budget: 1 GiB.
const DISK_FREE: u64 = 1 << 30;

/// Bytes free on the disk the data directory is on, where the system says.
#[cfg(unix)]
pub(crate) fn disk_free(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the struct; the path is a valid C string.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::statvfs(path.as_ptr(), &mut s) } == 0;
    #[allow(clippy::unnecessary_cast)] // narrower on some systems
    ok.then(|| s.f_bavail as u64 * s.f_frsize as u64)
}

#[cfg(windows)]
pub(crate) fn disk_free(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: the path ends in a nul, and `free` outlives the call.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn disk_free(_: &std::path::Path) -> Option<u64> {
    None
}

/// A device in touch that may keep the person's own pieces.
#[derive(Clone)]
struct Other {
    key: [u8; 32],
    whose: Option<[u8; 32]>,
    session: Session,
}

fn in_touch(d: &Daemon) -> Vec<Other> {
    let own = d
        .own_sessions_keyed()
        .into_iter()
        .map(|(key, session)| Other {
            key,
            whose: None,
            session,
        });
    let stored = crate::stored::keepers(d).into_iter().map(|k| Other {
        key: k.session.peer_static(),
        whose: Some(k.who),
        session: k.session,
    });
    own.chain(stored).collect()
}

/// Asks a device which of these pieces it holds; `None` if it said nothing:
/// it is from before `held`, or away.
fn ask_held(d: &Daemon, o: &Other, ids: &[Id]) -> Option<HeldReply> {
    let within = crate::dropping::patience(d, &o.session, ids.len());
    let asking = crate::net::held_request(&o.session, ids.to_vec());
    match d.wait_for(async { tokio::time::timeout(within, asking).await }) {
        Ok(Ok(reply)) => Some(reply),
        Ok(Err(e)) => {
            tracing::debug!("{} does not say what it holds: {e:#}", short(&o.key));
            None
        }
        Err(_) => None,
    }
}

fn stopping(d: &Daemon) -> bool {
    *d.stopping.borrow()
}

/// One round (blocking): what this device keeps is marked, the others are
/// asked what they keep, copies are counted, and, where this device may,
/// taken up.
fn round(d: &Arc<Daemon>, rng: &mut Rng) -> anyhow::Result<()> {
    if d.core().removed() {
        return Ok(());
    }
    let mut own = crate::keeping::current(&d.core());
    own.retain(|l| l.copies.is_some());
    let helps = d.conditions.helps();
    let (me, now) = (d.keys.key(), now_ms());
    let e = &d.elsewhere;
    // forget what is not current, and devices that are not theirs any more
    {
        let tops: HashSet<Id> = own.iter().map(|l| l.blob.id).collect();
        let core = d.core();
        let keys = core.identity.as_ref().map(|i| i.state().keys.clone());
        let theirs =
            |k: &[u8; 32]| *k == me || keys.as_ref().is_some_and(|keys| keys.contains_key(k));
        let storing = storing(&core);
        let mut inner = lock(&e.inner);
        inner.said.retain(|k, s| match s.whose {
            Some(w) => storing.contains(&w),
            None => theirs(k),
        });
        for s in inner.said.values_mut() {
            s.files.retain(|id, _| tops.contains(id));
        }
        inner.parts.retain(|id, _| tops.contains(id));
    }
    let others = in_touch(d);
    let sign = Sign::of(d, &own, &others, helps);
    {
        let inner = lock(&e.inner);
        let same = |(s, at): &(Sign, Instant)| *s == sign && at.elapsed() < e.rules.every;
        if inner.last.as_ref().is_some_and(same) {
            return Ok(());
        }
    }
    crate::keeping::refresh(d)?;
    look_here(d, &own, now);
    let mut mute: HashSet<[u8; 32]> = HashSet::new();
    for o in &others {
        // everything again now and then; but by a device that is saving its
        // battery or its data only what it never asked about
        let ids: Vec<Id> = {
            let mut inner = lock(&e.inner);
            let s = inner.said.entry(o.key).or_default();
            s.whose = o.whose;
            let all = helps && now.saturating_sub(s.asked) >= e.rules.again_ms;
            if all {
                s.asked = now;
            }
            let ids = own.iter().map(|l| l.blob.id);
            ids.filter(|id| all || !s.files.contains_key(id)).collect()
        };
        for part in ids.chunks(MAX_BLOB_REQUEST) {
            if stopping(d) {
                return Ok(());
            }
            let Some(reply) = ask_held(d, o, part) else {
                mute.insert(o.key);
                if let Some(s) = lock(&e.inner).said.get_mut(&o.key) {
                    s.asked = 0;
                }
                break;
            };
            e.heard(o.key, o.whose, part, &reply);
        }
        // in touch is heard from
        if let Some(s) = lock(&e.inner).said.get_mut(&o.key) {
            if s.heard > 0 && !mute.contains(&o.key) {
                s.heard = now_ms();
            }
        }
    }
    let answering: Vec<Other> = others
        .into_iter()
        .filter(|o| !mute.contains(&o.key))
        .collect();
    if helps {
        for o in &answering {
            spot_check(d, &own, o, rng);
        }
        read_through(d, rng);
        reach_again(d, rng)?;
        look_here(d, &own, now);
    }
    count_parts(d, &own, &answering, helps);
    count(d, &own);
    if d.config().on_demand() && helps && !stopping(d) {
        let taken = take_up(d, &own, &answering, rng)?;
        if taken > 0 {
            tracing::info!("took up copies: {taken} pieces that had too few");
            look_here(d, &own, now);
            count(d, &own);
        }
    }
    lock(&e.inner).last = Some((sign, Instant::now()));
    e.save(false);
    Ok(())
}

/// The contacts who store for this person: offered, said yes to, and not
/// ended by either (`hosts.md#storing-for-a-contact`).
fn storing(core: &crate::core::Core) -> HashSet<[u8; 32]> {
    let mut out = HashSet::new();
    for c in core.contacts() {
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref());
        let offers = sp.map(relationship::storings).unwrap_or_default();
        if offers
            .iter()
            .any(|o| o.host == c.identity && o.accepted && !o.ended)
        {
            out.insert(c.identity);
        }
    }
    out
}

/// Notes what this device itself keeps of each file. One it keeps whole is
/// looked at again only now and then, or once something here was lost.
fn look_here(d: &Daemon, own: &[Live], now: u64) {
    let me = d.keys.key();
    let e = &d.elsewhere;
    let losses = d.keeping.losses();
    let known: HashMap<Id, Standing> = {
        let mut inner = lock(&e.inner);
        let s = inner.said.entry(me).or_default();
        // `heard` holds the count of losses, for this device alone
        if s.heard != losses || now.saturating_sub(s.asked) >= e.rules.again_ms {
            s.files.clear();
            (s.heard, s.asked) = (losses, now);
        }
        s.files.clone()
    };
    let mut found: Vec<(Id, Standing)> = Vec::new();
    for l in own {
        let was = known.get(&l.blob.id).copied();
        if was != Some(Standing::KeeperOfAll) {
            let is = crate::keeping::mine(d, &l.blob.id);
            if was != Some(is) {
                found.push((l.blob.id, is));
            }
        }
    }
    if let Some(s) = lock(&e.inner).said.get_mut(&me) {
        s.files.extend(found);
    }
}

/// Checks a device that keeps some of the files, not one meant to keep them
/// all (`copies.rs` does those): asks for a few pieces, at random, of files
/// it said it keeps whole (`blobs.md#counting-copies`). A piece that is here
/// too it need only prove. One it cannot give stops it counting for that
/// file, and it is asked afresh what it keeps.
fn spot_check(d: &Daemon, own: &[Live], o: &Other, rng: &mut Rng) {
    let started = now_ms();
    if crate::copies::meant_to_keep_all(d, &o.key) || !d.copies.due(&o.key, started) {
        return;
    }
    let mut kept: Vec<&Live> = {
        let inner = lock(&d.elsewhere.inner);
        let Some(s) = inner.said.get(&o.key) else {
            return;
        };
        let whole = |l: &&Live| s.files.get(&l.blob.id) == Some(&Standing::KeeperOfAll);
        own.iter().filter(whole).collect()
    };
    if kept.is_empty() {
        return;
    }
    // big files as often as they have more pieces
    let total: u64 = kept.iter().map(|l| 1 + l.blob.size / 65_536).sum();
    let mut asked: HashMap<Id, Id> = HashMap::new();
    for _ in 0..d.copies.rules.sample {
        let mut x = rng.below(total);
        let at = kept.iter().position(|l| {
            let w = 1 + l.blob.size / 65_536;
            let here = x < w;
            x = x.saturating_sub(w);
            here
        });
        let l = kept[at.unwrap_or(0)];
        let get = |id: &Id| crate::keeping::own_copy(d, id);
        asked.insert(crate::copies::pick(&l.blob, rng, &get), l.blob.id);
    }
    kept.clear();
    let mut here: HashMap<Id, Vec<u8>> = HashMap::new();
    for id in asked.keys() {
        here.extend(crate::keeping::own_copy(d, id).map(|b| (*id, b)));
    }
    let away: Vec<Id> = asked
        .keys()
        .filter(|id| !here.contains_key(*id))
        .copied()
        .collect();
    let mut failed: Vec<Id> = Vec::new();
    let mut silent = false;
    if !here.is_empty() {
        let ids: Vec<Id> = here.keys().copied().collect();
        let asking = crate::dropping::proved(d, &o.session, false, ids.clone(), &here);
        match d.wait_for(asking) {
            Some(said) => failed.extend(ids.iter().filter(|id| {
                let s = said.get(*id).copied().unwrap_or(Standing::NotHeld);
                s == Standing::NotHeld
            })),
            None => silent = true,
        }
    }
    if !away.is_empty() {
        let within = crate::dropping::patience(d, &o.session, away.len());
        let asking = crate::net::blob_request(&o.session, away.clone(), Priority::Background);
        let reply = d.wait_for(async { tokio::time::timeout(within, asking).await });
        match reply {
            Ok(Ok(reply)) => failed.extend(away.iter().filter(|id| {
                !reply.items.iter().any(|i| {
                    matches!(i, BlobItem::Held { id: x, ciphertext }
                        if x == *id && cardinal_blob::object_id(ciphertext) == *x)
                })
            })),
            _ => silent = true,
        }
    }
    let outcome = match (failed.len(), silent) {
        _ if o.session.is_closed() => None,
        (0, true) => Some(Outcome::Unanswered("no answer".into())),
        (0, false) => Some(Outcome::Passed),
        (n, _) => Some(Outcome::Failed(format!(
            "did not have {n} of the {} pieces of your files asked for",
            asked.len()
        ))),
    };
    if outcome.is_some() {
        for id in &failed {
            d.elsewhere.doubt(&o.key, Some(asked[id]));
        }
    }
    d.copies.finish(o.key, started, outcome);
    d.copies.save();
}

/// Reads through some of what this device holds, going on from where it was,
/// all of it in about a month: what no longer matches its id is deleted, so
/// that nobody counts it, and fetched again (`blobs.md#counting-copies`).
fn read_through(d: &Daemon, rng: &mut Rng) {
    let e = &d.elsewhere;
    let from = {
        let inner = lock(&e.inner);
        let recent = |(_, t): &(Id, Instant)| t.elapsed() < e.rules.read_every;
        if inner.read.as_ref().is_some_and(recent) {
            return;
        }
        inner.read.map(|(id, _)| id)
    };
    let mut ids: Vec<Id> = match d.store.list() {
        Ok(all) => all.into_iter().map(|o| o.id).collect(),
        Err(e) => {
            tracing::warn!("cannot look through what is stored here: {e}");
            return;
        }
    };
    if ids.is_empty() {
        return;
    }
    ids.sort_unstable();
    let from = match from {
        Some(id) => ids.partition_point(|x| *x <= id),
        None => rng.below(ids.len() as u64) as usize,
    };
    let part = (ids.len() / 720).max(64).min(ids.len());
    let mut last = [0; 32];
    for i in 0..part {
        if stopping(d) {
            return;
        }
        last = ids[(from + i) % ids.len()];
        crate::keeping::own_copy(d, &last);
    }
    lock(&e.inner).read = Some((last, Instant::now()));
}

/// How many indexes a round fetches at most to find what names the pieces
/// here that nothing does.
const LOOKED_FOR: usize = 256;

/// Fetches again the indexes of pieces that are here with none: earlier
/// builds dropped a file's index before its pieces, and one damaged on the
/// disk is deleted. Until then such pieces only go where the person's own
/// keepers prove them, since nobody here can tell whose they are. Which
/// files they are of is not known either, so the indexes that are not here
/// are tried in a random order, each once, and kept where they name
/// something that is.
fn reach_again(d: &Arc<Daemon>, rng: &mut Rng) -> anyhow::Result<()> {
    if !d.config().on_demand() {
        return Ok(()); // it fetches what is missing anyway
    }
    let mut unreached = held_here(d, Duration::ZERO)?.unreached;
    if unreached.is_empty() {
        return Ok(());
    }
    let mut live = crate::keeping::current(&d.core());
    live.retain(|l| l.blob.levels > 0);
    rng.shuffle(&mut live);
    let mut left = LOOKED_FOR;
    for l in live {
        let from = holder_in_touch(d, &l);
        // the indexes fetched for this file, each with the one that names it
        let mut fetched: HashMap<Id, (Option<Id>, Vec<u8>)> = HashMap::new();
        let mut stack = vec![(l.blob.id, l.blob.key, None)];
        while let Some((id, key, up)) = stack.pop() {
            if unreached.is_empty() || stopping(d) {
                return Ok(());
            }
            if left == 0 {
                // what is beneath these was not looked at
                let mut inner = lock(&d.elsewhere.inner);
                inner.tried.retain(|id| !fetched.contains_key(id));
                return Ok(());
            }
            let bytes = match d.store.get(&id)? {
                Some(bytes) => bytes,
                None => {
                    if !lock(&d.elsewhere.inner).tried.insert(id) {
                        continue;
                    }
                    left -= 1;
                    let ids = [id];
                    let asking = crate::net::fetch_blobs_from(d, &ids, Priority::Background, from);
                    let Some((_, bytes)) = d.wait_for(asking).pop() else {
                        // nobody in touch has it now
                        lock(&d.elsewhere.inner).tried.remove(&id);
                        continue;
                    };
                    fetched.insert(id, (up, bytes.clone()));
                    bytes
                }
            };
            let Some(ix) = open_index(&bytes, &key) else {
                continue;
            };
            let entries = ix.entries.iter();
            let named = entries.filter(|e| unreached.remove(&e.id)).count();
            if ix.level > 0 {
                stack.extend(ix.entries.iter().map(|e| (e.id, e.key, Some(id))));
            }
            if named == 0 {
                continue;
            }
            tracing::info!("found again what {named} pieces here belong to");
            // it, and what leads to it
            let mut next = Some(id);
            while let Some((up, bytes)) = next.and_then(|id| fetched.get(&id)) {
                let id = next.expect("just looked up");
                d.store.put(&id, bytes)?;
                lock(&d.elsewhere.inner).tried.remove(&id);
                next = *up;
            }
        }
    }
    Ok(())
}

/// The devices that count, each with what it said of `top`: those heard
/// from lately, this one, and, of those that never said, the ones the
/// account says keep everything and that passed a check lately.
struct Counting<'a> {
    said: Vec<(&'a [u8; 32], &'a Said)>,
    /// Devices that count for every file.
    whole: Vec<[u8; 32]>,
}

impl<'a> Counting<'a> {
    fn new(d: &Daemon, inner: &'a Inner, full: Vec<[u8; 32]>) -> Counting<'a> {
        let (me, now) = (d.keys.key(), now_ms());
        let silence = d.elsewhere.rules.silence_ms;
        let speaks = |k: &[u8; 32], s: &Said| {
            *k == me || (s.heard > 0 && now.saturating_sub(s.heard) <= silence)
        };
        let said: Vec<_> = inner.said.iter().filter(|(k, s)| speaks(k, s)).collect();
        // one that never answered `held` is from before it, and counts as
        // it did then
        let never = |k: &[u8; 32]| inner.said.get(k).is_none_or(|s| s.heard == 0);
        let whole = full.into_iter().filter(|k| *k != me && never(k)).collect();
        Counting { said, whole }
    }

    /// How many keep all of `top`, and how many of those are other
    /// people's; and whether anyone keeps part of it.
    fn of(&self, top: &Id) -> (u64, u64, bool) {
        let (mut all, mut away, mut part) = (self.whole.len() as u64, 0, false);
        for (_, s) in &self.said {
            match s.files.get(top) {
                Some(Standing::KeeperOfAll) => {
                    all += 1;
                    away += u64::from(s.whose.is_some());
                }
                Some(Standing::Keeper) => part = true,
                _ => {}
            }
        }
        (all, away, part)
    }
}

/// Of files that somebody keeps in part, and too few whole, of all or on
/// other people's devices: counts the copies of each of its pieces, and
/// notes the fewest. Only where every index of it is here.
fn count_parts(d: &Daemon, own: &[Live], others: &[Other], helps: bool) {
    let e = &d.elsewhere;
    let now = now_ms();
    let full = crate::copies::full_and_counted(d);
    let wanted_away = crate::keeping::asked(&d.core()).away;
    let wanted_away = wanted_away.unwrap_or(crate::keeping::COPIES_AWAY);
    let wanted: Vec<(BlobRef, u64, u64)> = {
        let inner = lock(&e.inner);
        let c = Counting::new(d, &inner, full);
        let short = |l: &&Live| {
            let (all, away, part) = c.of(&l.blob.id);
            let few = all < l.copies.unwrap_or(1) || away < wanted_away;
            let known = inner.parts.get(&l.blob.id);
            let lately =
                known.is_some_and(|p| !helps || now.saturating_sub(p.at) < e.rules.again_ms);
            part && few && !lately
        };
        let all = own.iter().filter(short);
        all.map(|l| {
            let (all, away, _) = c.of(&l.blob.id);
            (l.blob, all, away)
        })
        .collect()
    };
    for (b, all, all_away) in wanted {
        if stopping(d) {
            return;
        }
        let Some(pieces) = pieces_of(d, &b) else {
            continue;
        };
        let parts: Vec<&Other> = {
            let inner = lock(&e.inner);
            let part = |o: &&Other| {
                let s = inner.said.get(&o.key).and_then(|s| s.files.get(&b.id));
                s == Some(&Standing::Keeper)
            };
            others.iter().filter(part).collect()
        };
        let mine = crate::keeping::mine(d, &b.id);
        let mut n = Parts {
            fewest: u64::MAX,
            away: u64::MAX,
            every: parts.iter().map(|o| o.key).collect(),
            at: now,
        };
        for ids in pieces.chunks(MAX_BLOB_REQUEST) {
            let said: Vec<(&Other, HeldReply)> = parts
                .iter()
                .filter_map(|o| Some((*o, ask_held(d, o, ids)?)))
                .collect();
            for id in ids {
                let here = mine == Standing::Keeper && crate::keeping::keeps_here(d, id);
                let keep = || said.iter().filter(|(_, r)| r.of(id).keeps());
                let there = keep().count() as u64;
                let away = keep().filter(|(o, _)| o.whose.is_some()).count() as u64;
                n.fewest = n.fewest.min(all + u64::from(here) + there);
                n.away = n.away.min(all_away + away);
                n.every.retain(|k| keep().any(|(o, _)| o.key == *k));
            }
        }
        lock(&e.inner).parts.insert(b.id, n);
    }
}

/// Every piece of a blob, if every index of it is here.
fn pieces_of(d: &Daemon, b: &BlobRef) -> Option<Vec<Id>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut stack = vec![(b.id, b.key, b.levels > 0)];
    while let Some((id, key, index)) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        out.push(id);
        if index {
            let ix = open_index(&d.store.get(&id).ok()??, &key)?;
            let beneath = ix.entries.iter();
            stack.extend(beneath.map(|e| (e.id, e.key, ix.level > 0)));
        }
    }
    Some(out)
}

fn open_index(ct: &[u8], key: &[u8; 32]) -> Option<Index> {
    Index::decode(&decrypt(key, ct).ok()?).ok()
}

/// Counts the copies of the person's own files, for what they are shown. A
/// file younger than what the spot checks go by counts among the files and
/// not yet among those with too few: the others are only now copying it.
fn count(d: &Daemon, own: &[Live]) {
    let full = crate::copies::full_and_counted(d);
    let away = crate::keeping::asked(&d.core()).away;
    let away = away.unwrap_or(crate::keeping::COPIES_AWAY);
    let now = now_ms();
    let on_demand = d.config().on_demand();
    let budget = d.config().on_demand_budget;
    let room = match on_demand {
        true => held_here(d, Duration::ZERO)
            .map(|h| room_of(budget, &h).left())
            .unwrap_or(0),
        false => u64::MAX,
    };
    let disk = disk_free(&d.paths.home).unwrap_or(0);
    let mut t = Tally {
        room: room.min(disk.saturating_sub(DISK_FREE)),
        ..Tally::default()
    };
    let young = |id: &Id| {
        let born = crate::copies::born(&d.store, id);
        born.is_some_and(|t| now.saturating_sub(t) < d.copies.rules.min_age_ms)
    };
    let mut inner = lock(&d.elsewhere.inner);
    let c = Counting::new(d, &inner, full);
    for l in own {
        let wanted = l.copies.unwrap_or(1);
        let (all, mut others, part) = c.of(&l.blob.id);
        let (copies, sure) = match inner.parts.get(&l.blob.id) {
            Some(p) if part => {
                others = others.max(p.away);
                (all.max(p.fewest), true)
            }
            // kept in parts by others, and the indexes to count them by are
            // not here: too few whole ones, and no more can be said
            None if part => (all, false),
            _ => (all, true),
        };
        t.files += 1;
        t.bytes += l.blob.size;
        if young(&l.blob.id) {
            t.young += 1;
            continue;
        }
        if copies < wanted {
            t.fewer += 1;
            t.missing += l.blob.size * (wanted - copies);
        }
        if !sure {
            t.fewer_away += u64::from(others < away);
            continue;
        }
        if copies == 1 {
            t.one += 1;
            t.one_bytes += l.blob.size;
        }
        t.none += u64::from(copies == 0);
        t.fewer_away += u64::from(others < away);
    }
    inner.tally = Some(t);
}

fn room_of(budget: u64, h: &Held) -> Room {
    Room {
        budget,
        held: h.bytes,
        kept: h.kept,
    }
}

/// Taking up copies, for one round.
struct Taking<'a> {
    d: &'a Arc<Daemon>,
    others: &'a [Other],
    room: Room,
    /// Pieces taken up.
    taken: u64,
    /// No room, or this device no longer helps.
    done: bool,
    /// Pieces waiting to be taken together, with how many keepers each is to
    /// have, how many it has besides those that can be asked, and its size
    /// or a guess at it.
    batch: Vec<(Id, u64, u64, u64)>,
    /// A contact whose devices may have them too.
    from: Option<[u8; 32]>,
}

/// Takes up copies of what has fewer than the person wants. Gives how many
/// pieces.
fn take_up(d: &Arc<Daemon>, own: &[Live], others: &[Other], rng: &mut Rng) -> anyhow::Result<u64> {
    let full = crate::copies::full_and_counted(d);
    let me = d.keys.key();
    // the files with too few, each with how many keep it all that are not
    // asked again: away now, or from before `held`
    let mut short: Vec<(&Live, u64)> = {
        let inner = lock(&d.elsewhere.inner);
        let c = Counting::new(d, &inner, full);
        let asked = |k: &[u8; 32]| *k == me || others.iter().any(|o| o.key == *k);
        let mine = |id: &Id| inner.said.get(&me).and_then(|s| s.files.get(id)).copied();
        own.iter()
            .filter(|l| mine(&l.blob.id) != Some(Standing::KeeperOfAll))
            .filter(|l| c.of(&l.blob.id).0 < l.copies.unwrap_or(1))
            .map(|l| {
                let all = |s: &Said| s.files.get(&l.blob.id) == Some(&Standing::KeeperOfAll);
                let away = c.said.iter().filter(|(k, s)| !asked(k) && all(s)).count();
                (l, (away + c.whole.len()) as u64)
            })
            .collect()
    };
    if short.is_empty() {
        return Ok(0);
    }
    let budget = d.config().on_demand_budget;
    let mut t = Taking {
        d,
        others,
        room: room_of(budget, &held_here(d, Duration::ZERO)?),
        taken: 0,
        done: false,
        batch: Vec::new(),
        from: None,
    };
    if t.room.left() == 0 {
        return Ok(0);
    }
    rng.shuffle(&mut short);
    for (l, base) in short {
        if t.done {
            break;
        }
        let from = holder_in_touch(d, l);
        if from != t.from {
            t.take_batch()?;
            t.from = from;
        }
        let top = lock(&d.elsewhere.inner);
        let parts: Vec<Other> = others
            .iter()
            .filter(|o| {
                let s = top.said.get(&o.key).and_then(|s| s.files.get(&l.blob.id));
                s.is_some_and(|s| s.keeps())
            })
            .cloned()
            .collect();
        drop(top);
        t.blob(l, base, parts)?;
    }
    t.take_batch()?;
    Ok(t.taken)
}

/// Someone in touch, not this person, who may hold a blob of theirs: a
/// member of a space it is in, or a contact who stores for them.
fn holder_in_touch(d: &Daemon, l: &Live) -> Option<[u8; 32]> {
    let members = l.spaces.iter();
    let member = members
        .filter_map(|s| crate::fetch::member_in_touch(d, s))
        .next();
    member.or_else(|| crate::stored::keepers(d).first().map(|k| k.who))
}

impl Taking<'_> {
    /// Goes through a blob from its top, and gathers the pieces of it that
    /// have too few keepers. `parts` are the devices that keep some of what
    /// is beneath, and `base` how many keep it all that are not asked.
    fn blob(&mut self, l: &Live, base: u64, parts: Vec<Other>) -> anyhow::Result<()> {
        let n = l.copies.unwrap_or(1);
        let b = &l.blob;
        let size = if b.levels > 0 { 4096 } else { b.size };
        let mut stack = vec![(b.id, b.key, b.levels > 0, size, parts)];
        while let Some((id, key, index, size, parts)) = stack.pop() {
            if self.done {
                return Ok(());
            }
            self.add((id, n, base, size))?;
            if !index {
                continue;
            }
            let Some(ix) = self.index(&id, &key) else {
                // nobody in touch has it now
                return Ok(());
            };
            let mut short = false;
            for part in ix.entries.chunks(MAX_BLOB_REQUEST) {
                let ids: Vec<Id> = part.iter().map(|e| e.id).collect();
                let mut said: Vec<(&Other, HeldReply)> = Vec::new();
                for o in &parts {
                    if let Some(r) = ask_held(self.d, o, &ids) {
                        said.push((o, r));
                    }
                }
                for e in part {
                    let deeper = ix.level > 0;
                    let whole = said
                        .iter()
                        .filter(|(_, r)| r.of(&e.id) == Standing::KeeperOfAll)
                        .count() as u64;
                    let some: Vec<&(&Other, HeldReply)> =
                        said.iter().filter(|(_, r)| r.of(&e.id).keeps()).collect();
                    let enough = match deeper {
                        true => whole,
                        false => some.len() as u64,
                    };
                    if base + enough >= n {
                        continue;
                    }
                    short = true;
                    let some = some.into_iter().map(|(o, _)| (*o).clone()).collect();
                    let size = if deeper { 4096 } else { e.len };
                    stack.push((e.id, e.key, deeper, size, some));
                }
            }
            if short {
                // whoever keeps a piece keeps what leads to it, however many
                // do already: that it keeps a part of the file is told by
                // the top alone
                self.add((id, u64::MAX, 0, size))?;
            }
        }
        Ok(())
    }

    /// Adds a piece to what is gathered, and takes that up once it is as much
    /// as one request asks for.
    fn add(&mut self, piece: (Id, u64, u64, u64)) -> anyhow::Result<()> {
        match self.batch.iter_mut().find(|(id, ..)| *id == piece.0) {
            // taken for the stronger reason
            Some(p) if p.1 < piece.1 => *p = piece,
            Some(_) => {}
            None => self.batch.push(piece),
        }
        match self.batch.len() < MAX_BLOB_REQUEST {
            true => Ok(()),
            false => self.take_batch(),
        }
    }

    /// An index, from the store or fetched: it is needed to know what is
    /// beneath, and is only viewed until it is taken up itself.
    fn index(&self, id: &Id, key: &[u8; 32]) -> Option<Index> {
        let here = crate::keeping::own_copy(self.d, id);
        let bytes = here.or_else(|| {
            let ids = [*id];
            let asking =
                crate::net::fetch_blobs_from(self.d, &ids, Priority::Background, self.from);
            let (_, bytes) = self.d.wait_for(asking).pop()?;
            self.d.store.put(id, &bytes).ok()?;
            Some(bytes)
        })?;
        open_index(&bytes, key)
    }

    /// Takes up what is gathered: asks once more who keeps each piece,
    /// fetches those that still have too few, and marks them once they are
    /// on the disk.
    fn take_batch(&mut self) -> anyhow::Result<()> {
        let d = self.d;
        let mut batch = std::mem::take(&mut self.batch);
        batch.retain(|(id, ..)| !crate::keeping::keeps_here(d, id));
        if batch.is_empty() || self.done {
            return Ok(());
        }
        if stopping(d) || !d.conditions.helps() || !d.config().on_demand() {
            self.done = true;
            return Ok(());
        }
        let ids: Vec<Id> = batch.iter().map(|(id, ..)| *id).collect();
        for o in self.others {
            let Some(said) = ask_held(d, o, &ids) else {
                continue;
            };
            for (id, _, base, _) in &mut batch {
                *base += u64::from(said.of(id).keeps());
            }
        }
        batch.retain(|(_, n, keepers, _)| keepers < n);
        let here = |id: &Id| d.store.has(id).unwrap_or(false);
        // as many of them as there is room for
        let all = batch.len();
        let sizes: Vec<(u64, u64)> = batch
            .iter()
            .map(|(id, .., size)| (*size, if here(id) { 0 } else { *size }))
            .collect();
        let sum = |n: usize| {
            let add = |a: (u64, u64), b: &(u64, u64)| (a.0 + b.0, a.1 + b.1);
            sizes[..n].iter().fold((0, 0), add)
        };
        let mut n = self.room.most_of(&sizes, false);
        if !self.make_way(sum(n).0, sum(n).1)? {
            // what was viewed may not go, or not yet
            n = self.room.most_of(&sizes, true);
            if n == 0 || !self.make_way(sum(n).0, sum(n).1)? {
                self.done = true;
                return Ok(());
            }
        }
        batch.truncate(n);
        self.done = n < all;
        let bytes = sum(n).0;
        let missing: Vec<Id> = batch
            .iter()
            .map(|(id, ..)| *id)
            .filter(|id| !here(id))
            .collect();
        if !missing.is_empty() {
            let asking = crate::net::fetch_blobs_from(d, &missing, Priority::Background, self.from);
            for (id, bytes) in d.wait_for(asking) {
                d.store.put(&id, &bytes)?;
                self.room.held += bytes.len() as u64;
            }
        }
        // on the disk before it is said to be kept, and with nothing dropped
        // between looking and marking
        let marked = d.cleanup.with_nothing_dropped(|| -> std::io::Result<u64> {
            let ids = batch.iter().map(|(id, ..)| *id);
            let here: Vec<Id> = ids
                .filter(|id| crate::keeping::own_copy(d, id).is_some())
                .collect();
            d.store.sync()?;
            let n = here.len() as u64;
            d.keeping.keep(here)?;
            Ok(n)
        })?;
        self.room.kept += bytes;
        self.taken += marked;
        Ok(())
    }

    /// Whether there is room to keep `bytes` more, `new` of them not here
    /// yet, dropping what was only viewed if that makes it.
    fn make_way(&mut self, bytes: u64, new: u64) -> anyhow::Result<bool> {
        let free = disk_free(&self.d.paths.home);
        if free.is_some_and(|f| f < DISK_FREE + new) {
            return Ok(false);
        }
        let over = match self.room.take(bytes, new) {
            Take::Yes => return Ok(true),
            Take::No => return Ok(false),
            Take::InPlaceOf(over) => over,
        };
        // some more than this batch needs, so as not to look through the
        // store for each
        let over = over.max((self.room.budget / 16).min(self.room.left()));
        let d = self.d;
        d.cleanup.with_nothing_dropped(|| -> anyhow::Result<()> {
            let held = held_here(d, d.cleanup.min_age())?;
            drop_from(d, &held, over, Far::Viewed, false);
            Ok(())
        })?;
        self.room = room_of(self.room.budget, &held_here(d, Duration::ZERO)?);
        Ok(self.room.take(bytes, new) == Take::Yes)
    }
}

/// Starts looking after copies.
pub fn start(d: Arc<Daemon>) {
    tokio::spawn(async move {
        let rules = d.elsewhere.rules;
        // what this device itself keeps it looks at afresh
        lock(&d.elsewhere.inner).said.remove(&d.keys.key());
        let mut rng = Some(Rng::new());
        let mut stop = d.stopping.subscribe();
        let mut changed = d.changed.subscribe();
        loop {
            // soon after something changed, though not all devices at once,
            // and now and then
            let spread = rng.as_mut().map_or(1.0, |r| 0.5 + r.unit());
            let turn = async {
                tokio::time::sleep(rules.soon.mul_f64(spread)).await;
                let _ =
                    tokio::time::timeout(rules.every.saturating_sub(rules.soon), changed.changed())
                        .await;
            };
            tokio::select! {
                _ = turn => {}
                _ = stop.changed() => {}
            }
            if *d.stopping.borrow() {
                break;
            }
            let (d2, mut r) = (d.clone(), rng.take().unwrap_or_default());
            let done = tokio::task::spawn_blocking(move || {
                if let Err(e) = round(&d2, &mut r) {
                    tracing::warn!("looking after copies: {e:#}");
                }
                r
            });
            match done.await {
                Ok(r) => rng = Some(r),
                Err(e) => tracing::warn!("looking after copies: {e}"),
            }
        }
        d.elsewhere.save(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_are_taken_only_into_room_to_spare() {
        let room = |held, kept| Room {
            budget: 1000,
            held,
            kept,
        };
        assert_eq!(room(0, 0).take(100, 100), Take::Yes);
        assert_eq!(room(700, 700).take(50, 50), Take::Yes);
        // a quarter stays for what is written and opened here
        assert_eq!(room(700, 700).take(51, 51), Take::No);
        assert_eq!(room(750, 750).left(), 0);
        // in the place of what was viewed, never beyond the budget
        assert_eq!(room(1000, 300).take(100, 100), Take::InPlaceOf(100));
        assert_eq!(room(950, 300).take(100, 100), Take::InPlaceOf(50));
        // what is here already, viewed, needs no more room to be kept
        assert_eq!(room(1000, 300).take(100, 0), Take::Yes);
        // over the budget with its own things, it takes nothing
        assert_eq!(room(2000, 2000).take(1, 1), Take::No);
        // of more than there is room for, it takes what fits
        let ten = [(100, 100); 10];
        assert_eq!(room(0, 0).most_of(&ten, false), 7);
        assert_eq!(room(600, 100).most_of(&ten, false), 6);
        assert_eq!(room(600, 100).most_of(&ten, true), 4);
        assert_eq!(room(1000, 750).most_of(&ten, false), 0);
    }

    #[test]
    fn what_devices_said_outlives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("held-elsewhere");
        let e = Elsewhere::load(path.clone());
        assert!(e.keepers().is_empty());
        let (key, friend) = ([1; 32], [2; 32]);
        let said = Said {
            heard: 5,
            asked: 3,
            whose: None,
            files: [
                ([7; 32], Standing::KeeperOfAll),
                ([8; 32], Standing::Keeper),
                ([9; 32], Standing::Viewer),
            ]
            .into(),
        };
        let theirs = Said {
            whose: Some([3; 32]),
            ..said.clone()
        };
        {
            let mut inner = lock(&e.inner);
            inner.said.insert(key, said.clone());
            inner.said.insert(friend, theirs.clone());
            inner.dirty = true;
        }
        e.save(true);
        let again = Elsewhere::load(path.clone());
        let inner = lock(&again.inner);
        let kept = |s: &Said| {
            let mut s = s.clone();
            // that a device only viewed something need not outlive it
            s.files.retain(|_, s| s.keeps());
            s
        };
        assert_eq!(inner.said[&key], kept(&said));
        assert_eq!(inner.said[&friend], kept(&theirs));
        drop(inner);
        // a file that is no record is taken for nothing said
        std::fs::write(&path, b"not this").unwrap();
        assert!(Elsewhere::load(path).keepers().is_empty());
    }

    #[test]
    fn a_failed_check_takes_back_what_was_said_of_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let e = Elsewhere::load(dir.path().join("held-elsewhere"));
        let key = [1; 32];
        let files = |e: &Elsewhere| e.keepers().first().map_or(0, |k| k.files);
        lock(&e.inner).said.insert(
            key,
            Said {
                heard: 5,
                asked: 3,
                whose: None,
                files: [
                    ([7; 32], Standing::KeeperOfAll),
                    ([8; 32], Standing::KeeperOfAll),
                ]
                .into(),
            },
        );
        assert_eq!(files(&e), 2);
        e.doubt(&key, Some([7; 32]));
        assert_eq!(files(&e), 1);
        assert_eq!(lock(&e.inner).said[&key].asked, 0, "asked again");
    }
}
