//! Storing for a contact (`hosts.md#storage`, D331, D332): what this
//! device keeps, sealed, for the people it stores for, and the devices that
//! store for this device's person. What the two people agree is in
//! [`crate::storing`].
//!
//! For each person stored for there is a directory of its own, with a store
//! for each of their sets: the entries of a space under the space's id, and
//! the pieces of every space under one label of the person's
//! ([`cardinal_sync::stored_pieces_label`]). Nothing here is ever mixed with
//! what this device holds as its own person's device. An object is taken by
//! its id and nothing else, since nothing else of it can be read, and is on
//! the disk before anything is answered of it.
//!
//! What the person's devices drop leaves its set at once and stays on the
//! disk, noted as leaving, until the days its grant gives are up. It still
//! takes up the room given until then: a device that drops and fills over
//! and over cannot fill this one's disk.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use cardinal_blob::{object_id, FsStore, Fsync, ObjectStore};
use cardinal_encoding::{Record, Value};
use cardinal_link::{Priority, Service, Session, Stream};
use cardinal_space::grant::Grant;
use cardinal_sync::exchange::{Responder, Step};
use cardinal_sync::{
    identity_log_label, stored_pieces_label, Id, Label, MemSet, Message, SetStore, Standing,
};
use tokio::io::AsyncWriteExt;

use crate::allowing::OP_ALLOW;
use crate::core::short;
use crate::daemon::{Daemon, PeerKind};
use crate::mailbox::Token;
use crate::net::{from_value, to_value, Access};

/// A device of a contact's that stores for this person and is in session.
#[derive(Clone)]
#[allow(dead_code)] // whose it is, for what counts copies
pub(crate) struct Keeper {
    /// Whose it is.
    pub who: [u8; 32],
    /// The session.
    pub session: Session,
}

/// The contacts' devices that store for this person, in session now, each
/// caught up with in this session on the relationship they share, with no
/// end there (`hosts.md#letting-go`). Each is a keeper of what its list
/// says it holds.
pub(crate) fn keepers(d: &Daemon) -> Vec<Keeper> {
    crate::filling::keepers(d)
}

/// The most ids one `push me` names, as in any exchange; the rest go by
/// `want`.
const MOST_ASKED: usize = 16 * 1024;
/// The file, in a person's directory, that says what was agreed and when an
/// end was heard; and in a set's, the ids leaving it.
const STATE: &str = "state";
const LEAVING: &str = "leaving";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The time, in milliseconds since 1970.
#[cfg(test)]
pub(crate) fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |t| t.as_millis() as u64)
}

/// A day, for what token holders are given in one.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// How long a day of retention lasts. `CARDINAL2_TEST_RETENTION_DAY_MS`
/// makes it shorter.
pub(crate) fn day_ms() -> u64 {
    std::env::var("CARDINAL2_TEST_RETENTION_DAY_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DAY_MS)
}

/// Something dropped: when, and how many bytes it still takes up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Leaving {
    at: u64,
    size: u64,
}

/// One set kept for someone: its objects on the disk, the ids in the set,
/// and those dropped from it and not deleted yet.
struct Set {
    dir: PathBuf,
    store: FsStore,
    ids: MemSet,
    leaving: BTreeMap<Id, Leaving>,
}

impl Set {
    fn open(dir: PathBuf) -> std::io::Result<Set> {
        let store = FsStore::open(&dir, Fsync::Deferred)?;
        // One that cannot be read says nothing left: what it named is kept.
        let mut leaving = read_leaving(&dir.join(LEAVING)).unwrap_or_default();
        let held: Vec<Id> = store.list()?.into_iter().map(|o| o.id).collect();
        let on_disk: std::collections::HashSet<Id> = held.iter().copied().collect();
        leaving.retain(|id, _| on_disk.contains(id));
        let ids = held.into_iter().filter(|id| !leaving.contains_key(id));
        Ok(Set {
            ids: MemSet::from_unsorted(ids.collect()),
            dir,
            store,
            leaving,
        })
    }

    fn on_disk(&self) -> u64 {
        self.store.usage().bytes
    }

    fn save(&self) -> std::io::Result<()> {
        let list = self.leaving.iter().map(|(id, l)| {
            let r = Record::new().with(1, *id).with(2, l.at).with(3, l.size);
            Value::Record(r)
        });
        let bytes = Record::new().with(1, Value::list(list)).encode();
        crate::paths::write_private(&self.dir.join(LEAVING), &bytes, 0o600)
    }

    /// An object, checked against its id as it is read: one damaged on the
    /// disk is deleted, and out of the set, so that its owner sends it again
    /// and nothing counts it as held.
    fn get(&mut self, id: &Id) -> Option<Vec<u8>> {
        let bytes = self.store.get(id).ok().flatten()?;
        if object_id(&bytes) == *id {
            return Some(bytes);
        }
        tracing::warn!("a stored object is damaged: {}", hex::encode(id));
        self.ids.remove(id);
        if let Err(e) = self.store.delete(id) {
            tracing::warn!("cannot delete a damaged object: {e}");
        }
        None
    }
}

fn read_leaving(path: &Path) -> Option<BTreeMap<Id, Leaving>> {
    let r = Record::decode(&std::fs::read(path).ok()?).ok()?;
    let mut out = BTreeMap::new();
    for l in r.record_list(1).ok()? {
        let (at, size) = (l.uint(2).ok()?, l.uint(3).ok()?);
        out.insert(l.bytes_n(1).ok()?, Leaving { at, size });
    }
    Some(out)
}

/// What was last agreed with a person stored for, kept beside their sets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    /// The days of retention in the last grant.
    days: u64,
    /// When one of their devices first heard of the end from this one.
    heard: Option<u64>,
    /// The sets each token of theirs opens (`allow`).
    allowed: BTreeMap<Token, BTreeSet<Label>>,
}

impl State {
    fn read(path: &Path) -> Option<State> {
        let r = Record::decode(&std::fs::read(path).ok()?).ok()?;
        let mut allowed = BTreeMap::new();
        for a in r.record_list(3).ok()? {
            let labels = a.list(2).ok()?;
            let labels = labels.iter().map(|l| l.as_bytes()?.try_into().ok());
            allowed.insert(a.bytes_n(1).ok()?, labels.collect::<Option<_>>()?);
        }
        Some(State {
            days: r.uint(1).ok()?,
            heard: r.opt_uint(2).ok()?,
            allowed,
        })
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let allowed = self.allowed.iter().map(|(t, labels)| {
            let labels = Value::list(labels.iter().map(|l| Value::from(*l)));
            Value::Record(Record::new().with(1, *t).with(2, labels))
        });
        let r = Record::new()
            .with(1, self.days)
            .with_opt(2, self.heard)
            .with(3, Value::list(allowed));
        crate::paths::write_private(path, &r.encode(), 0o600)
    }
}

/// What this device keeps for one person.
struct Kept {
    dir: PathBuf,
    sets: BTreeMap<Label, Set>,
    state: State,
}

impl Kept {
    fn open(dir: PathBuf) -> std::io::Result<Kept> {
        std::fs::create_dir_all(&dir)?;
        let mut sets = BTreeMap::new();
        for e in std::fs::read_dir(&dir)? {
            let e = e?;
            let label = e.file_name().to_str().and_then(|n| hex::decode(n).ok());
            if let Some(label) = label.and_then(|b| Label::try_from(b).ok()) {
                sets.insert(label, Set::open(e.path())?);
            }
        }
        let state = State::read(&dir.join(STATE)).unwrap_or(State {
            days: crate::storing::RETENTION_DAYS,
            ..State::default()
        });
        Ok(Kept { dir, sets, state })
    }

    fn set_state(&mut self, state: State) -> std::io::Result<()> {
        if state != self.state {
            state.write(&self.dir.join(STATE))?;
            self.state = state;
        }
        Ok(())
    }

    /// Everything it takes up, what is leaving too.
    fn on_disk(&self) -> u64 {
        self.sets.values().map(Set::on_disk).sum()
    }

    /// Takes objects of a set, each by its own id, while there is room, and
    /// has them on the disk before it returns. Gives how many of them the
    /// set now holds.
    fn take(&mut self, label: &Label, objects: &[Vec<u8>], limit: u64) -> std::io::Result<usize> {
        let mut used = self.on_disk();
        if !self.sets.contains_key(label) {
            let fits = objects.iter().any(|o| used + o.len() as u64 <= limit);
            if !fits {
                return Ok(0);
            }
            let set = Set::open(self.dir.join(hex::encode(label)))?;
            self.sets.insert(*label, set);
        }
        let set = self.sets.get_mut(label).expect("just made");
        let (mut held, mut new, mut back) = (0, Vec::new(), false);
        for o in objects {
            let id = object_id(o);
            if set.ids.contains(&id) {
                held += 1;
                continue;
            }
            // Sent again before it was deleted: kept. It took up its room
            // all along.
            let was = set.leaving.contains_key(&id);
            if !was && used + o.len() as u64 > limit {
                continue;
            }
            if set.store.put(&id, o)? {
                used += o.len() as u64;
            }
            back |= set.leaving.remove(&id).is_some();
            new.push(id);
        }
        set.store.sync()?;
        if back {
            set.save()?;
        }
        held += new.len();
        set.ids.extend_from(new);
        Ok(held)
    }

    /// Takes objects out of a set at `at`, by the time this device has
    /// seen pass: they are kept until their days are up.
    fn drop_ids(&mut self, label: &Label, ids: &[Id], at: u64) -> std::io::Result<usize> {
        let Some(set) = self.sets.get_mut(label) else {
            return Ok(0);
        };
        let mut gone = Vec::new();
        for id in ids {
            if set.ids.contains(id) && !set.leaving.contains_key(id) {
                let path = set.store.path_of(id);
                let size = std::fs::metadata(path).map_or(0, |m| m.len());
                set.leaving.insert(*id, Leaving { at, size });
                gone.push(*id);
            }
        }
        if !gone.is_empty() {
            if let Err(e) = set.save() {
                // not noted, so not dropped
                for id in &gone {
                    set.leaving.remove(id);
                }
                return Err(e);
            }
            for id in &gone {
                set.ids.remove(id);
            }
        }
        Ok(gone.len())
    }

    /// Deletes what left a set longer ago than its days.
    fn expire(&mut self, now: u64) -> std::io::Result<()> {
        let keep = self.state.days.saturating_mul(day_ms());
        let mut empty = Vec::new();
        for (label, set) in &mut self.sets {
            let over: Vec<Id> = set
                .leaving
                .iter()
                .filter(|(_, l)| now.saturating_sub(l.at) >= keep)
                .map(|(id, _)| *id)
                .collect();
            for id in &over {
                set.store.delete(id)?;
                set.leaving.remove(id);
            }
            if !over.is_empty() {
                set.save()?;
            }
            if set.ids.is_empty() && set.leaving.is_empty() {
                empty.push(*label);
            }
        }
        for label in empty {
            if let Some(set) = self.sets.remove(&label) {
                std::fs::remove_dir_all(&set.dir)?;
            }
        }
        Ok(())
    }

    /// An object of one of the sets, or of any with `label` left out; one
    /// that is leaving only with `leaving`.
    fn get(&mut self, label: Option<&Label>, id: &Id, leaving: bool) -> Option<Vec<u8>> {
        self.sets
            .iter_mut()
            .filter(|(l, _)| label.is_none_or(|w| w == *l))
            .filter(|(_, s)| s.ids.contains(id) || (leaving && s.leaving.contains_key(id)))
            .find_map(|(_, s)| s.get(id))
    }

    fn ids(&self, label: &Label) -> MemSet {
        self.sets
            .get(label)
            .map_or_else(MemSet::new, |s| s.ids.clone())
    }

    /// Each set: its label, how many objects are in it and their bytes.
    fn list(&self) -> Vec<(Label, u64, u64)> {
        self.sets
            .iter()
            .filter(|(_, s)| !s.ids.is_empty())
            .map(|(l, s)| {
                let leaving: u64 = s.leaving.values().map(|l| l.size).sum();
                let bytes = s.on_disk().saturating_sub(leaving);
                (*l, s.ids.len() as u64, bytes)
            })
            .collect()
    }
}

/// What this device keeps for the people it stores for.
pub struct Stored {
    dir: PathBuf,
    /// Each person's, opened when it is first asked for.
    people: Mutex<HashMap<[u8; 32], Arc<Mutex<Kept>>>>,
    /// Bytes given to the holders of each person's tokens, and on which day.
    given: Mutex<HashMap<[u8; 32], (u64, u64)>>,
}

impl Stored {
    /// What is kept in `dir`, a directory for each person.
    pub fn new(dir: PathBuf) -> Stored {
        Stored {
            dir,
            people: Mutex::default(),
            given: Mutex::default(),
        }
    }

    fn dir_of(&self, who: &[u8; 32]) -> PathBuf {
        self.dir.join(hex::encode(who))
    }

    /// Everyone something is kept for.
    pub(crate) fn people(&self) -> Vec<[u8; 32]> {
        let dirs = std::fs::read_dir(&self.dir).into_iter().flatten().flatten();
        dirs.filter_map(|e| hex::decode(e.file_name().to_str()?).ok()?.try_into().ok())
            .collect()
    }

    /// What is kept for `who`, if anything is; with `make`, a place for it.
    fn of(&self, who: &[u8; 32], make: bool) -> Option<Arc<Mutex<Kept>>> {
        let mut people = lock(&self.people);
        if let Some(k) = people.get(who) {
            return Some(k.clone());
        }
        let dir = self.dir_of(who);
        if !make && !dir.is_dir() {
            return None;
        }
        match Kept::open(dir) {
            Ok(k) => {
                let k = Arc::new(Mutex::new(k));
                people.insert(*who, k.clone());
                Some(k)
            }
            Err(e) => {
                tracing::warn!("cannot open what is stored for {}: {e}", short(who));
                None
            }
        }
    }

    /// Whether `bytes` more may go to the holders of `who`'s tokens today,
    /// of `most` in all; if so they are counted.
    fn may_give(&self, who: &[u8; 32], bytes: u64, most: u64, day: u64) -> bool {
        let mut given = lock(&self.given);
        let so_far = given.entry(*who).or_default();
        if so_far.0 != day {
            *so_far = (day, 0);
        }
        let fits = so_far.1.saturating_add(bytes) <= most;
        if fits {
            so_far.1 += bytes;
        }
        fits
    }

    /// Bytes kept for `who` in their sets.
    pub(crate) fn held(&self, who: &[u8; 32]) -> Option<u64> {
        let kept = self.of(who, false)?;
        let kept = lock(&kept);
        Some(kept.list().iter().map(|(_, _, bytes)| bytes).sum())
    }

    /// Deletes everything kept for `who` now, by this device's person's
    /// hand. Gives how many bytes, if anything was kept.
    pub(crate) fn delete(&self, who: &[u8; 32]) -> std::io::Result<Option<u64>> {
        let Some(kept) = self.of(who, false) else {
            return Ok(None);
        };
        let mut people = lock(&self.people);
        let mut kept = lock(&kept);
        let bytes = kept.on_disk();
        std::fs::remove_dir_all(&kept.dir)?;
        kept.sets.clear();
        people.remove(who);
        Ok(Some(bytes))
    }
}

/// What someone may do with what this device stores for `who`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Right {
    pub who: [u8; 32],
    /// The most it keeps for them, where they may send more now: one of
    /// their devices, while the agreement stands.
    pub limit: Option<u64>,
    /// One of their devices, not a token holder, who only reads.
    pub owner: bool,
    /// The most all their token holders together are given in a day.
    pub a_day: u64,
    /// Objects a member's side of this device holds too: a space only
    /// offered to its person (`Access::Offered`).
    pub offered: bool,
}

/// The grant by which this device stores for `who` now.
fn grant_for(d: &Daemon, who: &[u8; 32]) -> Option<Grant> {
    let here = *d.keys.link.public_key().x25519();
    let all = crate::storing::stored_for_in(&d.core(), &here);
    let one = all.into_iter().find(|f| f.who == *who && f.active)?;
    Some(one.grant)
}

/// Whose device `asker` is, as their log says now: a device taken out of it
/// may do nothing more with what is stored here.
fn owner_device(d: &Daemon, asker: PeerKind) -> Option<[u8; 32]> {
    let PeerKind::Contact(who, key) = asker else {
        return None;
    };
    let core = d.core();
    let st = core.others.get(&who)?.log.state();
    (!st.frozen && st.keys.contains_key(&key)).then_some(who)
}

/// What `asker` may do with what is stored here for the person whose device
/// it is. `None` where nothing is stored for them, nor is to be.
fn owner_right(d: &Daemon, asker: PeerKind) -> Option<Right> {
    let who = owner_device(d, asker)?;
    let limit = grant_for(d, &who).and_then(|g| g.storage_bytes);
    if limit.is_none() && d.stored.of(&who, false).is_none() {
        return None;
    }
    Some(Right {
        who,
        limit,
        owner: true,
        a_day: 0,
        offered: false,
    })
}

/// What the holder of a token of someone this device stores for may do:
/// read, while the storing stands (`hosts.md#serving-a-spaces-members`).
/// With it, the token.
fn holder_right(d: &Daemon, asker: PeerKind) -> Option<(Right, Token)> {
    let PeerKind::Token(token, _) = asker else {
        return None;
    };
    let who = crate::hosting::token_owner(d, &token)?.who;
    let quota = grant_for(d, &who)?.quota;
    let right = Right {
        who,
        limit: None,
        owner: false,
        // what the grant does not give, it does not give
        a_day: quota.and_then(|q| q.relay_bytes).unwrap_or(0),
        offered: false,
    };
    Some((right, token))
}

/// Whether `asker` is a token holder this device gives pieces by id.
pub(crate) fn gives_pieces(d: &Daemon, asker: PeerKind) -> bool {
    holder_right(d, asker).is_some()
}

/// An object, for whom `right` says: one of a token holder's counts toward
/// what they are given in a day, and is not given past it.
fn give(d: &Daemon, right: &Right, bytes: Vec<u8>) -> Option<Vec<u8>> {
    let day = d.elapsed.now_ms() / DAY_MS;
    let size = bytes.len() as u64;
    if right.owner || d.stored.may_give(&right.who, size, right.a_day, day) {
        return Some(bytes);
    }
    tracing::debug!(
        "{}'s tokens have had all they are given in a day",
        short(&right.who)
    );
    None
}

/// What `asker` may do with the set `label`, where it is one stored here:
/// `access` is what they may do with it otherwise, as a member would.
pub(crate) fn right(d: &Daemon, asker: PeerKind, access: Access, label: &Label) -> Option<Right> {
    if let (Access::None, Some((right, token))) = (access, holder_right(d, asker)) {
        let kept = d.stored.of(&right.who, false)?;
        let kept = lock(&kept);
        let allowed = kept.state.allowed.get(&token);
        return allowed.is_some_and(|a| a.contains(label)).then_some(right);
    }
    let offered = match access {
        Access::None => false,
        Access::Offered => true,
        _ => return None,
    };
    let right = owner_right(d, asker)?;
    Some(Right { offered, ..right })
}

/// Whether `asker` is a device this one takes stored objects from, which may
/// be as long as a whole piece.
pub(crate) fn takes_from(d: &Daemon, asker: PeerKind) -> bool {
    owner_right(d, asker).is_some_and(|r| r.limit.is_some())
}

/// A piece this device stores for the person `asker` is a device of, or
/// whose token opened the session: its bytes, if held. One let go is given
/// to their own devices still, until it is deleted.
pub(crate) fn piece(d: &Daemon, asker: PeerKind, id: &[u8; 32]) -> Option<Vec<u8>> {
    let right = owner_right(d, asker).or_else(|| Some(holder_right(d, asker)?.0))?;
    let kept = d.stored.of(&right.who, false)?;
    let bytes = lock(&kept).get(None, id, right.owner)?;
    give(d, &right, bytes)
}

/// [`piece`], for a proof: what was let go is held no more.
pub(crate) fn counted(d: &Daemon, asker: PeerKind, id: &[u8; 32]) -> Option<Vec<u8>> {
    let right = owner_right(d, asker)?;
    let kept = d.stored.of(&right.who, false)?;
    let mut kept = lock(&kept);
    kept.get(None, id, false)
}

/// What this device answers `asker` of a piece it stores for them.
pub(crate) fn told(d: &Daemon, asker: PeerKind, id: &[u8; 32]) -> Standing {
    let held = || {
        let right = owner_right(d, asker)?;
        let kept = d.stored.of(&right.who, false)?;
        let kept = lock(&kept);
        kept.sets.values().any(|s| s.ids.contains(id)).then_some(())
    };
    match held() {
        Some(()) => Standing::Keeper,
        None => Standing::NotHeld,
    }
}

// ---- The sync service ----

/// What a set holds, as an exchange sees it. A space its owner also offers
/// this device's person is lacking here while either side of this device
/// lacks it, or the side that is a member would never be given what the
/// other holds.
fn set_for(d: &Daemon, right: &Right, label: &Label) -> MemSet {
    let kept = d.stored.of(&right.who, false);
    let ids = kept.map_or_else(MemSet::new, |k| lock(&k).ids(label));
    if !right.offered {
        return ids;
    }
    let core = d.core();
    ids.iter()
        .filter(|id| core.has(label, id))
        .copied()
        .collect()
}

/// Takes objects a person's device sent of a set. Gives whether all of them
/// are kept now.
async fn take(
    d: &Arc<Daemon>,
    s: &Session,
    right: Right,
    label: Label,
    objects: Vec<Vec<u8>>,
) -> anyhow::Result<bool> {
    let Some(limit) = right.limit else {
        return Ok(false);
    };
    let n = objects.len();
    let (d2, ours) = (d.clone(), right.offered.then(|| objects.clone()));
    let held = tokio::task::spawn_blocking(move || {
        let kept = d2.stored.of(&right.who, true);
        let kept = kept.ok_or_else(|| std::io::Error::other("no place to store"))?;
        let mut kept = lock(&kept);
        kept.take(&label, &objects, limit)
    })
    .await??;
    if let Some(objects) = ours {
        crate::net::ingest_from(d, s, label, objects, Access::Offered, true).await?;
    }
    if held < n {
        tracing::debug!(
            "no room for {} of {n} objects of {}",
            n - held,
            short(&right.who)
        );
    }
    Ok(held == n)
}

/// Serves a `sync` stream about a set stored here, whose first message is
/// `first`.
pub(crate) async fn serve(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    right: Right,
    first: Message,
) -> anyhow::Result<()> {
    match first {
        Message::Symbols(_) => return answer(d, s, st, right, first).await,
        // An answer opens nothing (`sync.md#malformed-exchanges`, D170).
        Message::Answer(_) => {
            st.reset(cardinal_link::reset::MALFORMED);
            return Ok(());
        }
        Message::Want { label, ids } => {
            let kept = d.stored.of(&right.who, false);
            let msgs = kept.map_or_else(Vec::new, |k| {
                let mut kept = lock(&k);
                cardinal_sync::answer_want(label, &ids, |id| {
                    let bytes = kept.get(Some(&label), id, right.owner)?;
                    give(d, &right, bytes)
                })
            });
            for m in msgs {
                st.send_message(&to_value(&m)).await?;
            }
        }
        Message::Objects { label, objects } => {
            take(d, s, right, label, objects).await?;
        }
        Message::Heads { label, ids } => {
            let set = set_for(d, &right, &label);
            let lack: Vec<Id> = ids.into_iter().filter(|i| !set.contains(i)).collect();
            fetch(d, s, right, label, lack).await?;
        }
    }
    // Ended only now: whoever sent objects knows by it that they were taken
    // in, as far as they were.
    let _ = st.shutdown().await;
    Ok(())
}

/// Answers an exchange about a set stored here, by the ordinary method: of
/// a person's own device it asks for what it lacks; of anyone else, nothing.
async fn answer(
    d: &Arc<Daemon>,
    s: &Session,
    mut st: Stream,
    right: Right,
    first: Message,
) -> anyhow::Result<()> {
    let label = *first.label();
    let mut r = Responder::new(
        label,
        set_for(d, &right, &label),
        crate::exchange::tuning(s),
    );
    let wait = crate::net::patience(s);
    let (mut first, mut lacks) = (Some(first), Vec::new());
    loop {
        let m = match first.take() {
            Some(m) => m,
            None => match crate::exchange::next(d, s, &mut st, wait).await? {
                Some(m) => m,
                None => break,
            },
        };
        if let Message::Objects { objects, .. } = m {
            let sized: Vec<(Option<Id>, usize)> = objects
                .iter()
                .map(|o| (Some(object_id(o)), o.len()))
                .collect();
            if let Err(e) = r.on_objects(&sized) {
                st.reset(cardinal_link::reset::MALFORMED);
                return Err(e.into());
            }
            take(d, s, right, label, objects).await?;
            continue;
        }
        let step = match r.on_message(&m) {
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
            Step::Difference { lack, .. } => {
                let ask = match right.limit {
                    Some(_) => lack[..lack.len().min(MOST_ASKED)].to_vec(),
                    None => Vec::new(),
                };
                let asked = !ask.is_empty();
                for m in &r.answer(ask, Vec::new()) {
                    st.send_message(&to_value(m)).await?;
                }
                st.shutdown().await?;
                if !asked {
                    break;
                }
            }
            // It pushes nothing: what the other lacks it can ask for.
            Step::PushAsked(_) => st.shutdown().await?,
            Step::Lacks(ids) => {
                lacks = ids;
                st.shutdown().await?;
            }
        }
    }
    lacks.extend(r.unanswered());
    let _ = st.shutdown().await;
    fetch(d, s, right, label, lacks).await
}

/// Asks a person's device for entries this one lacks of a set of theirs.
/// Never for pieces: which of those are sent, and in what order, is the
/// person's devices' to say.
async fn fetch(
    d: &Arc<Daemon>,
    s: &Session,
    right: Right,
    label: Label,
    ids: Vec<Id>,
) -> anyhow::Result<()> {
    if right.limit.is_none() || label == stored_pieces_label(&right.who) {
        return Ok(());
    }
    let wait = crate::net::patience(s);
    for want in cardinal_sync::want_messages(label, &ids) {
        let Message::Want { ids: asked, .. } = &want else {
            continue;
        };
        let mut st = s.open_stream(Service::SYNC, Priority::Background)?;
        st.send_message(&to_value(&want)).await?;
        let _ = st.shutdown().await;
        let mut got = Vec::new();
        loop {
            let v = tokio::time::timeout(wait, st.recv_message_max(crate::net::MAX_MESSAGE)).await;
            let v = v.map_err(|_| anyhow::anyhow!("timed out"))??;
            let Some(v) = v else { break };
            if let Message::Objects { objects, .. } = from_value(v)? {
                got.extend(
                    objects
                        .into_iter()
                        .filter(|o| asked.contains(&object_id(o))),
                );
            }
        }
        // Full, or they no longer hold it: asked again with the next one.
        if got.is_empty() || !take(d, s, right, label, got).await? {
            break;
        }
    }
    Ok(())
}

// ---- The storage service ----

const OP_DROP: u64 = 1;
const OP_LIST: u64 = 2;

/// What a person's device asks of what is stored for it, or `None` where
/// this is nothing it may ask, or no operation this device knows.
pub(crate) fn asked(d: &Daemon, asker: PeerKind, r: &Record) -> Option<Record> {
    use crate::mailbox::{error, MALFORMED, NOT_PERMITTED};
    let op = r.get(0).and_then(Value::as_uint)?;
    if !matches!(op, OP_DROP | OP_LIST | OP_ALLOW) {
        return None;
    }
    let Some(right) = owner_right(d, asker) else {
        return Some(error(NOT_PERMITTED));
    };
    let kept = d.stored.of(&right.who, false);
    if op == OP_LIST {
        let sets = kept.map_or_else(Vec::new, |k| lock(&k).list());
        let list = sets.into_iter().map(|(label, count, bytes)| {
            Value::Record(Record::new().with(1, label).with(2, count).with(3, bytes))
        });
        return Some(Record::new().with(0, OP_LIST).with(1, Value::list(list)));
    }
    if op == OP_ALLOW {
        return Some(match allow(d, &right, r) {
            Ok(()) => Record::new().with(0, OP_ALLOW),
            Err(code) => error(code),
        });
    }
    let label = r.bytes_n::<32>(1).ok();
    let ids = r.list(2).ok().and_then(|ids| {
        let ids = ids.iter().map(|i| i.as_bytes()?.try_into().ok());
        ids.collect::<Option<Vec<Id>>>()
    });
    let (Some(label), Some(ids)) = (label, ids) else {
        return Some(error(MALFORMED));
    };
    if let Some(kept) = kept {
        match lock(&kept).drop_ids(&label, &ids, d.elapsed.now_ms()) {
            Ok(n) => tracing::info!("{} let go of {n} objects here", short(&right.who)),
            Err(e) => {
                tracing::warn!("cannot note what {} let go: {e}", short(&right.who));
                return Some(error(crate::mailbox::UNKNOWN));
            }
        }
    }
    Some(Record::new().with(0, OP_DROP))
}

/// `allow`: a token of the person's opens the sets named too. All of them,
/// or none: a token not active here for them, or a label that is not one of
/// their spaces' stored here, is refused.
fn allow(d: &Daemon, right: &Right, r: &Record) -> Result<(), u64> {
    use crate::mailbox::{MALFORMED, NOT_PERMITTED, UNKNOWN};
    let token: Token = r.bytes_n(1).map_err(|_| MALFORMED)?;
    let labels = r.list(2).map_err(|_| MALFORMED)?;
    let labels = labels.iter().map(|l| l.as_bytes()?.try_into().ok());
    let labels: BTreeSet<Label> = labels.collect::<Option<_>>().ok_or(MALFORMED)?;
    // it ended: nobody new is let in
    right.limit.ok_or(NOT_PERMITTED)?;
    let theirs = crate::hosting::token_owner(d, &token).is_some_and(|o| o.who == right.who);
    let kept = d.stored.of(&right.who, false).ok_or(UNKNOWN)?;
    let mut kept = lock(&kept);
    let no_space = [
        stored_pieces_label(&right.who),
        identity_log_label(&right.who),
    ];
    let stored = |l: &Label| kept.sets.contains_key(l) && !no_space.contains(l);
    if !theirs || !labels.iter().all(stored) {
        return Err(UNKNOWN);
    }
    let mut state = kept.state.clone();
    state.allowed.entry(token).or_default().extend(labels);
    kept.set_state(state).map_err(|e| {
        tracing::warn!("cannot note what a token opens: {e}");
        UNKNOWN
    })
}

/// Forgets what tokens of `who` opened that are active here no longer: a
/// token revoked never comes back.
fn forget_revoked(d: &Daemon, who: &[u8; 32], state: &mut State) {
    let active = crate::hosting::tokens_of(d, who);
    state.allowed.retain(|t, _| active.contains(t));
}

// ---- Letting go ----

/// Keeps this device's part as one that stores: what was dropped is deleted
/// once its days are up, and so is everything of someone the storing ended
/// for, counted from when one of their devices heard of the end from here.
pub(crate) async fn keep(d: &Arc<Daemon>) {
    let here = *d.keys.link.public_key().x25519();
    for who in d.stored.people() {
        let (one, trusted, relationship) = {
            let core = d.core();
            let one = crate::storing::stored_for_in(&core, &here);
            let contacts = core.contacts();
            let trusted = cardinal_space::account::connects(&contacts, &who);
            let space = contacts.iter().find(|c| c.identity == who).map(|c| c.space);
            let end = crate::storing::ended_in(&core, &who);
            (
                one.into_iter().find(|f| f.who == who),
                trusted,
                (space, end),
            )
        };
        let Some(kept) = d.stored.of(&who, false) else {
            continue;
        };
        let mut state = lock(&kept).state.clone();
        if let Some(f) = &one {
            state.days = f.grant.retention_days.unwrap_or(state.days);
        }
        let heard = match (&one, relationship) {
            (Some(f), _) if f.active => None,
            _ if state.heard.is_some() => state.heard,
            // Nobody to hear of it: they are no longer let in here.
            _ if !trusted => Some(d.elapsed.now_ms()),
            (_, (Some(space), Some(by))) => {
                let told = by == who || heard_of(d, &who, &space).await;
                told.then(|| d.elapsed.now_ms())
            }
            // no end: the relationship is moving, or this device was taken
            // off the offer, which only its person's hand does
            _ => None,
        };
        state.heard = heard;
        let d2 = d.clone();
        let now = d.elapsed.now_ms();
        let settled = d.elapsed.settled();
        let done = tokio::task::spawn_blocking(move || {
            let over = heard
                .filter(|_| settled)
                .is_some_and(|at| now.saturating_sub(at) >= state.days.saturating_mul(day_ms()));
            if over {
                tracing::info!("what was stored for {} is deleted: it ended", short(&who));
                return d2.stored.delete(&who).map(|_| ());
            }
            let mut kept = lock(&kept);
            // what it let in since, it keeps
            state.allowed = kept.state.allowed.clone();
            forget_revoked(&d2, &who, &mut state);
            kept.set_state(state)?;
            match settled {
                true => kept.expire(now),
                false => Ok(()),
            }
        });
        match done.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("letting go of what was stored: {e}"),
            Err(e) => tracing::warn!("letting go of what was stored: {e}"),
        }
    }
}

/// Whether one of `who`'s devices in session holds all this one does of the
/// relationship, the end in it too.
async fn heard_of(d: &Arc<Daemon>, who: &[u8; 32], space: &Label) -> bool {
    let heads = d.core().heads(space);
    if heads.is_empty() {
        return false;
    }
    for s in d.sessions_of(who) {
        let held = crate::net::held_by(&s, *space, &heads);
        let within = std::time::Duration::from_secs(10);
        if let Ok(Ok(held)) = tokio::time::timeout(within, held).await {
            if heads.iter().all(|h| held.contains(h)) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosting::tests::Two;
    use crate::storing::tests::stores_for_bo;

    const SPACE: Label = [3; 32];
    const ROOM: u64 = 1 << 20;

    fn object(n: u8, len: usize) -> Vec<u8> {
        vec![n; len]
    }

    fn open(dir: &Path) -> Kept {
        Kept::open(dir.join("bo")).unwrap()
    }

    /// What is dropped is out of the set at once, still given to its
    /// owner's devices, still taking up its room, kept if it is sent again,
    /// and deleted once its days are up: across a restart at every step.
    #[test]
    fn what_is_dropped_stays_until_its_days_are_up() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (object(1, 100), object(2, 50));
        let (ia, ib) = (object_id(&a), object_id(&b));
        let mut k = open(dir.path());
        assert_eq!(k.take(&SPACE, &[a.clone(), b.clone()], ROOM).unwrap(), 2);
        drop(k);
        let mut k = open(dir.path());
        assert_eq!(k.list(), [(SPACE, 2, 150)]);
        assert_eq!(k.drop_ids(&SPACE, &[ia, [9; 32]], now_ms()).unwrap(), 1);
        drop(k);
        let mut k = open(dir.path());
        assert_eq!(k.list(), [(SPACE, 1, 50)]);
        assert!(!k.ids(&SPACE).contains(&ia));
        assert_eq!(k.get(None, &ia, false), None);
        assert_eq!(k.get(None, &ia, true), Some(a.clone()));
        assert_eq!(k.on_disk(), 150, "it still takes up its room");
        let day = day_ms();
        k.expire(now_ms() + 29 * day).unwrap();
        assert_eq!(k.get(None, &ia, true), Some(a.clone()));
        // sent again: kept, for as long as it is not dropped anew
        assert_eq!(k.take(&SPACE, std::slice::from_ref(&a), 0).unwrap(), 1);
        k.expire(now_ms() + 31 * day).unwrap();
        drop(k);
        let mut k = open(dir.path());
        assert_eq!(k.list(), [(SPACE, 2, 150)]);
        k.drop_ids(&SPACE, &[ia, ib], now_ms()).unwrap();
        k.expire(now_ms() + 31 * day).unwrap();
        assert_eq!((k.on_disk(), k.sets.len()), (0, 0));
        assert_eq!(k.get(None, &ia, true), None);
    }

    /// Nothing is taken past the room given, what waits to be deleted
    /// included; and less room deletes nothing.
    #[test]
    fn a_set_is_never_filled_past_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut k = open(dir.path());
        let all: Vec<Vec<u8>> = (0..10).map(|n| object(n, 100)).collect();
        assert_eq!(k.take(&SPACE, &all, 350).unwrap(), 3);
        assert_eq!(k.take(&SPACE, &all, 350).unwrap(), 3, "sent again");
        assert_eq!(k.take(&[4; 32], &all[5..], 350).unwrap(), 0);
        assert_eq!(k.on_disk(), 300);
        k.drop_ids(&SPACE, &[object_id(&all[0])], now_ms()).unwrap();
        assert_eq!(k.take(&SPACE, &all[5..6], 350).unwrap(), 0);
        assert_eq!(k.take(&SPACE, &all, 100).unwrap(), 3);
        assert_eq!(k.list(), [(SPACE, 3, 300)]);
    }

    /// One damaged on the disk is held no longer, and is taken again.
    #[test]
    fn a_damaged_object_is_not_said_to_be_held() {
        let dir = tempfile::tempdir().unwrap();
        let mut k = open(dir.path());
        let a = object(1, 100);
        let id = object_id(&a);
        k.take(&SPACE, std::slice::from_ref(&a), ROOM).unwrap();
        std::fs::write(k.sets[&SPACE].store.path_of(&id), object(7, 100)).unwrap();
        assert_eq!(k.get(None, &id, true), None);
        assert!(!k.ids(&SPACE).contains(&id));
        assert_eq!(k.take(&SPACE, std::slice::from_ref(&a), ROOM).unwrap(), 1);
        assert_eq!(k.get(None, &id, false), Some(a));
    }

    #[test]
    fn what_was_agreed_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let state = State {
            days: 12,
            heard: Some(1_800_000_000_000),
            allowed: [([1; 16], [[2; 32], [3; 32]].into())].into(),
        };
        state.write(&path).unwrap();
        assert_eq!(State::read(&path), Some(state));
        std::fs::write(&path, b"no record").unwrap();
        assert_eq!(State::read(&path), None);
    }

    /// Only a device in the log of the person stored for gets anything, or
    /// may drop anything, and only of theirs.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_persons_things_go_to_no_other() {
        let mut h = Two::new().await;
        let bo = PeerKind::Contact(h.bo_id, h.bo_keys.key());
        assert_eq!(
            right(&h.d, bo, Access::None, &SPACE),
            None,
            "nothing agreed"
        );
        stores_for_bo(&mut h, ROOM);
        let piece_of = object(1, 100);
        let id = object_id(&piece_of);
        let pieces = stored_pieces_label(&h.bo_id);
        let keep = |who: &[u8; 32], o: &Vec<u8>| {
            let kept = h.d.stored.of(who, true).unwrap();
            let mut kept = lock(&kept);
            kept.take(&stored_pieces_label(who), std::slice::from_ref(o), ROOM)
        };
        assert_eq!(keep(&h.bo_id, &piece_of).unwrap(), 1);
        // and something of someone else's, on this same device
        let cys = object(2, 100);
        keep(&[7; 32], &cys).unwrap();

        assert_eq!(
            right(&h.d, bo, Access::None, &SPACE).unwrap().limit,
            Some(ROOM)
        );
        assert_eq!(
            right(&h.d, bo, Access::Full, &SPACE),
            None,
            "held as a member"
        );
        assert_eq!(piece(&h.d, bo, &id), Some(piece_of));
        assert_eq!(told(&h.d, bo, &id), Standing::Keeper);
        assert_eq!(piece(&h.d, bo, &object_id(&cys)), None);
        assert_eq!(told(&h.d, bo, &object_id(&cys)), Standing::NotHeld);

        let drop_it = Record::new()
            .with(0, OP_DROP)
            .with(1, pieces)
            .with(2, Value::list([Value::from(id)]));
        let removed = PeerKind::Contact(h.bo_id, [8; 32]);
        let cy = PeerKind::Contact([7; 32], [8; 32]);
        let me = PeerKind::Own(h.d.keys.key());
        for no in [removed, cy, me, PeerKind::Stranger, PeerKind::Proven] {
            assert_eq!(right(&h.d, no, Access::None, &SPACE), None, "{no:?}");
            assert_eq!(piece(&h.d, no, &id), None);
            assert_eq!(told(&h.d, no, &id), Standing::NotHeld);
            let refused = crate::mailbox::error(crate::mailbox::NOT_PERMITTED);
            assert_eq!(asked(&h.d, no, &drop_it), Some(refused));
        }
        let ok = Record::new().with(0, OP_DROP);
        assert_eq!(asked(&h.d, bo, &drop_it), Some(ok));
        assert_eq!(told(&h.d, bo, &id), Standing::NotHeld);
        assert_eq!(counted(&h.d, bo, &id), None);
        assert!(piece(&h.d, bo, &id).is_some(), "until its days are up");
        let short = Record::new().with(0, OP_DROP).with(1, pieces);
        let malformed = crate::mailbox::error(crate::mailbox::MALFORMED);
        assert_eq!(asked(&h.d, bo, &short), Some(malformed));
    }

    /// Ended, it gives Bo's devices everything and takes nothing; agreed
    /// again before its days are up it keeps what is there; and once they
    /// are up, nothing is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_ended_is_let_go_once_its_owner_heard() {
        let mut h = Two::new().await;
        stores_for_bo(&mut h, ROOM);
        let bo = PeerKind::Contact(h.bo_id, h.bo_keys.key());
        let one = object(1, 100);
        let id = object_id(&one);
        let kept = h.d.stored.of(&h.bo_id, true).unwrap();
        lock(&kept).take(&SPACE, &[one], ROOM).unwrap();
        let heard = |h: &Two| lock(&h.d.stored.of(&h.bo_id, false).unwrap()).state.heard;
        let who = crate::api::Ref::Typed("Bo");
        crate::storing::end(&h.d, who, None, false).unwrap();
        keep(&h.d).await;
        assert_eq!(heard(&h), None, "no device of his has heard of it");
        let r = right(&h.d, bo, Access::None, &SPACE).unwrap();
        assert_eq!(r.limit, None, "it takes nothing new");
        assert!(piece(&h.d, bo, &id).is_some());

        stores_for_bo(&mut h, ROOM);
        h.bo_hears();
        let offer = {
            let core = h.d.core();
            let sp = core.spaces[&h.rel].space.as_ref().unwrap();
            cardinal_space::relationship::storings(sp)
                .last()
                .unwrap()
                .offer
        };
        h.bo_writes(vec![cardinal_space::relationship::create_host_end(offer)]);
        keep(&h.d).await;
        assert!(heard(&h).is_some(), "he ended it himself");
        stores_for_bo(&mut h, ROOM);
        keep(&h.d).await;
        assert_eq!(heard(&h), None, "agreed again");
        assert!(piece(&h.d, bo, &id).is_some());

        crate::storing::end(&h.d, who, None, false).unwrap();
        let kept = h.d.stored.of(&h.bo_id, false).unwrap();
        let long_ago = State {
            days: 30,
            heard: Some(now_ms() - 31 * day_ms()),
            ..State::default()
        };
        lock(&kept).set_state(long_ago).unwrap();
        drop(kept);
        // not while this device's clock may be wrong
        h.d.elapsed.stepped();
        keep(&h.d).await;
        assert!(piece(&h.d, bo, &id).is_some());
        h.d.elapsed.went_on();
        keep(&h.d).await;
        assert!(piece(&h.d, bo, &id).is_none());
        assert!(h.d.stored.people().is_empty());
    }

    /// D332. The holder of a token of his gets any piece of his by its id,
    /// and reads the entries of a space only once his device allowed it:
    /// all of what an `allow` names, or none. It gives nothing here, gets
    /// nothing past what a day holds, and nothing once the token is revoked
    /// or the storing ends.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_opens_what_it_was_allowed_and_no_more() {
        let mut h = Two::new().await;
        h.hosts_bo(None);
        stores_for_bo(&mut h, ROOM);
        let bo = PeerKind::Contact(h.bo_id, h.bo_keys.key());
        let (entry, one, two) = (object(1, 100), object(2, 100), object(3, 100));
        let ids = [&one, &two].map(|o| object_id(o));
        let pieces = stored_pieces_label(&h.bo_id);
        {
            let kept = h.d.stored.of(&h.bo_id, true).unwrap();
            let mut kept = lock(&kept);
            kept.take(&SPACE, &[entry], ROOM).unwrap();
            kept.take(&pieces, &[one, two], ROOM).unwrap();
        }
        let token: Token = [5; 16];
        let holder = PeerKind::Token(token, None);
        let allow = |t: Token, labels: &[Label]| {
            let labels = Value::list(labels.iter().map(|l| Value::from(*l)));
            let r = Record::new().with(0, OP_ALLOW).with(1, t).with(2, labels);
            asked(&h.d, bo, &r).unwrap().uint(0).unwrap() == OP_ALLOW
        };
        assert!(!allow(token, &[SPACE]), "no such token of his");
        assert_eq!(piece(&h.d, holder, &ids[0]), None);
        h.bo_registers(&token);
        assert!(!allow(token, &[SPACE, [4; 32]]), "one not stored");
        assert!(!allow(token, &[pieces]), "no space of his");
        assert_eq!(right(&h.d, holder, Access::None, &SPACE), None);
        assert!(allow(token, &[SPACE]));
        let r = right(&h.d, holder, Access::None, &SPACE).unwrap();
        assert!(!r.owner && r.limit.is_none() && !takes_from(&h.d, holder));
        assert_eq!(right(&h.d, holder, Access::None, &pieces), None);
        assert_eq!(right(&h.d, holder, Access::None, &[4; 32]), None);
        // his log, by which what he writes is judged, and nothing of ours
        let log = identity_log_label(&h.bo_id);
        assert_eq!(h.d.access(holder, &log), Access::Read);
        let ours = h.d.core().identity_label().unwrap();
        assert_eq!(h.d.access(holder, &ours), Access::None);
        // it may not ask what a device of his may
        let list = Record::new().with(0, OP_LIST);
        let no = crate::mailbox::error(crate::mailbox::NOT_PERMITTED);
        assert_eq!(asked(&h.d, holder, &list), Some(no));

        // another token of his opens no space
        h.bo_registers(&[6; 16]);
        let other = PeerKind::Token([6; 16], None);
        assert_eq!(right(&h.d, other, Access::None, &SPACE), None);
        // what he let go of is for his own devices alone
        assert!(piece(&h.d, other, &ids[0]).is_some());
        {
            let kept = h.d.stored.of(&h.bo_id, false).unwrap();
            lock(&kept).drop_ids(&pieces, &[ids[0]], now_ms()).unwrap();
        }
        assert_eq!(piece(&h.d, holder, &ids[0]), None);
        assert!(piece(&h.d, bo, &ids[0]).is_some());
        assert!(piece(&h.d, holder, &ids[1]).is_some());

        h.bo_revokes(&token);
        assert_eq!(right(&h.d, holder, Access::None, &SPACE), None);
        assert_eq!(piece(&h.d, holder, &ids[1]), None);
        assert!(piece(&h.d, other, &ids[1]).is_some());
        crate::storing::end(&h.d, crate::api::Ref::Typed("Bo"), None, false).unwrap();
        assert_eq!(piece(&h.d, other, &ids[1]), None, "it ended");
        assert!(piece(&h.d, bo, &ids[1]).is_some());
    }

    /// What all the tokens of one person's are given in a day is bounded,
    /// and starts anew the next day; another person's is counted apart.
    #[test]
    fn a_days_reading_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let stored = Stored::new(dir.path().to_owned());
        let (bo, cy) = ([1; 32], [2; 32]);
        assert!(stored.may_give(&bo, 60, 100, 7));
        assert!(!stored.may_give(&bo, 60, 100, 7));
        assert!(stored.may_give(&bo, 40, 100, 7));
        assert!(!stored.may_give(&bo, 1, 100, 7));
        assert!(stored.may_give(&cy, 100, 100, 7));
        assert!(stored.may_give(&bo, 100, 100, 8));
        assert!(!stored.may_give(&bo, 1, 0, 9));
    }
}
