//! Deleted spaces, erased after a wait (`spaces.md#deleting-a-space`, D369).
//!
//! A person deletes an application's space by a node in their account, a
//! deletion ([`crate::core::Core::is_deleted`] says when one stands). From
//! then on it is hidden on every device of theirs. Each device then counts
//! its own days, by the time it has itself seen pass (`elapsed.rs`), from
//! when it first found the deletion standing, and erases what it holds of
//! the space when they are up, or at once where the recovery words said so.
//!
//! **Erasing** goes in steps, so that a crash anywhere leaves something that
//! is finished later and nothing half there:
//!
//! 1. what is to go is written down (`erasing`): the space, every piece it
//!    names, and which contacts' devices store for the person;
//! 2. its folder is moved out of `spaces`, in one rename, after which
//!    nothing opens it, and is deleted from there;
//! 3. what names it goes from the account, the journal and the settings;
//! 4. its pieces go, but any that anything else held here names;
//! 5. each of those contacts' devices is told to let go of it, when it is
//!    next in session (`filling.rs`).
//!
//! Erasing too much is far worse than too little. So a piece goes only
//! where every other space held here can be read and none names it, and
//! where that cannot be told the pieces wait. Without the space's entries
//! nothing here can read them any more.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use cardinal_blob::{Id, ObjectInfo as Object, ObjectStore};
use cardinal_encoding::{Record, Value};
use cardinal_space::account::{self, DeletionRecord};
use cardinal_space::{NodeId, Profile, SpaceId, SpaceOp};

use crate::api;
use crate::core::{short, Back, Core};
use crate::daemon::Daemon;
use crate::paths::{flush_dir, write_private};
use crate::stored::day_ms;

/// How many days a device keeps a deleted space, from when it learns of the
/// deletion: this implementation's choice (D369).
pub const DAYS: u64 = 30;
/// How often it looks whether any are up. `CARDINAL2_TEST_DELETED_MS` sets
/// it.
const LOOK_EVERY: Duration = Duration::from_secs(10 * 60);

/// The files in its folder: the days counted, and what is being erased.
const WAITS: &str = "waits";
const ERASING: &str = "erasing";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The days counted for one space.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Wait {
    /// The deletions that stood when it was last looked at.
    nodes: Vec<NodeId>,
    /// Since when, by `elapsed.rs`.
    since: u64,
}

/// What a device remembers of the deletions it knows of.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Waits {
    spaces: BTreeMap<SpaceId, Wait>,
    /// Deletions of a space the person is in with others, and since when
    /// that was seen.
    in_use: BTreeMap<NodeId, u64>,
}

impl Waits {
    fn encode(&self) -> Vec<u8> {
        let spaces = self.spaces.iter().map(|(id, w)| {
            let nodes = Value::list(w.nodes.iter().map(|n| Value::from(*n)));
            Value::Record(Record::new().with(1, *id).with(2, nodes).with(3, w.since))
        });
        let in_use = self.in_use.iter();
        let in_use = in_use.map(|(n, at)| Value::Record(Record::new().with(1, *n).with(2, *at)));
        Record::new()
            .with(1, Value::list(spaces))
            .with(2, Value::list(in_use))
            .encode()
    }

    fn decode(bytes: &[u8]) -> Option<Waits> {
        let r = Record::decode(bytes).ok()?;
        let space = |x: &Record| {
            let w = Wait {
                nodes: ids(x.get(2)?)?,
                since: x.uint(3).ok()?,
            };
            Some((x.bytes_n(1).ok()?, w))
        };
        let node = |x: &Record| Some((x.bytes_n(1).ok()?, x.uint(2).ok()?));
        Some(Waits {
            spaces: r
                .record_list(1)
                .ok()?
                .into_iter()
                .map(space)
                .collect::<Option<_>>()?,
            in_use: r
                .record_list(2)
                .ok()?
                .into_iter()
                .map(node)
                .collect::<Option<_>>()?,
        })
    }
}

fn ids<const N: usize>(v: &Value) -> Option<Vec<[u8; N]>> {
    let all = v.as_list()?.iter();
    all.map(|x| x.as_bytes()?.try_into().ok()).collect()
}

/// A space being erased.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Erasing {
    pub space: SpaceId,
    /// Every piece it named, here or not.
    pub pieces: Vec<Id>,
    /// The contacts' devices yet to be told, by their keys.
    pub hosts: Vec<[u8; 32]>,
    /// Its folder was taken out.
    out: bool,
    /// Nothing of it is left to erase here.
    done: bool,
}

impl Erasing {
    fn record(&self) -> Record {
        let list = |ids: &[[u8; 32]]| Value::list(ids.iter().map(|i| Value::from(*i)));
        Record::new()
            .with(1, self.space)
            .with(2, list(&self.pieces))
            .with(3, list(&self.hosts))
            .with(4, self.out)
            .with(5, self.done)
    }

    fn read(r: &Record) -> Option<Erasing> {
        Some(Erasing {
            space: r.bytes_n(1).ok()?,
            pieces: ids(r.get(2)?)?,
            hosts: ids(r.get(3)?)?,
            out: r.get(4)?.as_bool()?,
            done: r.get(5)?.as_bool()?,
        })
    }
}

/// The deletions as this device deals with them.
pub struct Deleted {
    dir: PathBuf,
    waits: Mutex<Waits>,
    erasing: Mutex<Vec<Erasing>>,
    /// Held while looking and erasing, so that nothing is erased twice at
    /// once.
    running: Mutex<()>,
    /// Goes up whenever a host may have something to be told.
    changes: AtomicU64,
    /// The deleted spaces this device had nothing of and took from nobody,
    /// at the last look.
    refused: Mutex<HashSet<SpaceId>>,
    /// Wakes the look at once.
    poke: tokio::sync::Notify,
}

impl Deleted {
    /// What is remembered in `dir`. A file that cannot be read is said so:
    /// the days begin again, and what was being erased is not known.
    pub fn load(dir: PathBuf) -> Deleted {
        let read = |name: &str| std::fs::read(dir.join(name)).ok();
        let waits = read(WAITS).map(|b| Waits::decode(&b));
        let erasing = read(ERASING).map(|b| {
            let r = Record::decode(&b).ok()?;
            let all = r.record_list(1).ok()?.into_iter();
            all.map(Erasing::read).collect::<Option<Vec<_>>>()
        });
        for (name, bad) in [
            (WAITS, matches!(waits, Some(None))),
            (ERASING, matches!(erasing, Some(None))),
        ] {
            if bad {
                tracing::error!("{} cannot be read", dir.join(name).display());
            }
        }
        Deleted {
            waits: Mutex::new(waits.flatten().unwrap_or_default()),
            erasing: Mutex::new(erasing.flatten().unwrap_or_default()),
            running: Mutex::default(),
            refused: Mutex::default(),
            changes: AtomicU64::new(0),
            poke: tokio::sync::Notify::new(),
            dir,
        }
    }

    /// Looks again soon: the account changed.
    pub(crate) fn poke(&self) {
        self.poke.notify_one();
    }

    /// Looks again soon where what arrived may be a new offer of a space
    /// refused here.
    pub(crate) fn poke_if_refusing(&self) {
        if !lock(&self.refused).is_empty() {
            self.poke();
        }
    }

    /// A number that changes whenever there may be something new to tell a
    /// host.
    pub(crate) fn changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        write_private(&self.dir.join(name), bytes, 0o600)
    }

    fn save_waits(&self, now: Waits) -> std::io::Result<()> {
        let mut waits = lock(&self.waits);
        if *waits != now {
            self.write(WAITS, &now.encode())?;
            *waits = now;
        }
        Ok(())
    }

    /// Changes the list of what is being erased, on the disk first.
    fn change<R>(&self, f: impl FnOnce(&mut Vec<Erasing>) -> R) -> std::io::Result<R> {
        let mut erasing = lock(&self.erasing);
        let mut now = erasing.clone();
        let out = f(&mut now);
        if *erasing != now {
            let list = Value::list(now.iter().map(|e| Value::Record(e.record())));
            self.write(ERASING, &Record::new().with(1, list).encode())?;
            *erasing = now;
            self.changes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(out)
    }

    fn update(&self, space: &SpaceId, f: impl FnOnce(&mut Erasing)) -> std::io::Result<()> {
        self.change(|all| all.iter_mut().find(|e| e.space == *space).map(f))
            .map(|_| ())
    }

    /// Where the folder of `space` goes to be deleted.
    fn folder(&self, space: &SpaceId) -> PathBuf {
        self.dir.join(hex::encode(space))
    }
}

/// Starts looking, a minute after start and then every few minutes, and
/// whenever the account changed.
pub fn start(d: Arc<Daemon>) {
    let every = std::env::var("CARDINAL2_TEST_DELETED_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .map_or(LOOK_EVERY, Duration::from_millis);
    tokio::spawn(async move {
        let mut wait = every.min(Duration::from_secs(60));
        let mut stop = d.stopping.subscribe();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = d.deleted.poke.notified() => {}
                _ = stop.changed() => {}
            }
            if *d.stopping.borrow() {
                break;
            }
            let d2 = d.clone();
            match tokio::task::spawn_blocking(move || tend(&d2)).await {
                Ok(Err(e)) => tracing::warn!("erasing what was deleted: {e:#}"),
                Err(e) => tracing::warn!("erasing what was deleted: {e}"),
                Ok(Ok(())) => {}
            }
            wait = every;
        }
    });
}

// ---- Counting ----

/// What a look found in the account, all under one lock of the core.
#[derive(Default)]
struct Found {
    /// Each space held here for which a deletion stands: those deletions,
    /// and whether one says to erase it now.
    standing: Vec<(SpaceId, Vec<NodeId>, bool)>,
    /// Deletions that name a space held here the person is in with others.
    in_use: Vec<NodeId>,
    /// Deletions that name something other than an application's space.
    wrong: Vec<NodeId>,
    /// The days count for nothing now.
    waits: bool,
}

fn look(core: &Core) -> Found {
    let mut out = Found::default();
    if core.deletions().is_empty() {
        return out;
    }
    out.waits = core.deletions_wait();
    for (id, h) in &core.spaces {
        let named = core.deletions_of(id);
        let Some(sp) = h.space.as_ref().filter(|_| !named.is_empty()) else {
            continue;
        };
        let nodes = |all: &[DeletionRecord]| all.iter().map(|r| r.node).collect::<Vec<_>>();
        if !matches!(sp.profile(), Profile::Named(_)) {
            out.wrong.extend(nodes(&named));
        } else if core.in_with_others(id) {
            out.in_use.extend(nodes(&named));
        } else {
            let standing = core.standing_deletions(id);
            if !standing.is_empty() {
                let now = standing.iter().any(|r| core.erase_now(r));
                out.standing.push((*id, nodes(&standing), now));
            }
        }
    }
    out
}

/// One look (blocking): counts, erases what is due, and goes on with what
/// was begun.
pub(crate) fn tend(d: &Arc<Daemon>) -> anyhow::Result<()> {
    let _one = lock(&d.deleted.running);
    ask_again(d);
    let found = look(&d.core());
    let now = d.elapsed.now_ms();
    let settled = d.elapsed.settled();
    let was = lock(&d.deleted.waits).clone();
    let mut waits = Waits::default();
    let mut due = Vec::new();
    for (space, nodes, at_once) in found.standing {
        let since = was
            .spaces
            .get(&space)
            .filter(|w| !found.waits && w.nodes.iter().any(|n| nodes.contains(n)))
            .map_or(now, |w| w.since);
        let up = settled && now.saturating_sub(since) >= DAYS.saturating_mul(day_ms());
        if at_once || up {
            due.push(space);
        }
        waits.spaces.insert(space, Wait { nodes, since });
    }
    // The person is in it with others after all, as where one device shared
    // it while another deleted it. The leave of theirs that goes with the
    // deletion may be on its way still, so it has a day to come.
    let mut lift = found.wrong;
    for node in found.in_use {
        let since = was.in_use.get(&node).copied().unwrap_or(now);
        if now.saturating_sub(since) >= day_ms() {
            lift.push(node);
        }
        waits.in_use.insert(node, since);
    }
    d.deleted.save_waits(waits)?;
    lift_deletions(d, &lift)?;
    // what a space succeeded goes before it, so that it is never shown as a
    // deleted space of its own
    {
        let core = d.core();
        due.sort_by_key(|space| core.chain(space).len());
    }
    for space in &due {
        begin(d, space)?;
    }
    go_on(d)?;
    // what is erased has no days left to count
    let mut waits = lock(&d.deleted.waits).clone();
    {
        let core = d.core();
        waits.spaces.retain(|s, _| core.spaces.contains_key(s));
    }
    d.deleted.save_waits(waits)?;
    Ok(())
}

/// Asks whoever is in touch for each space this device refused until now,
/// and refuses no more: brought back on a device that had it still, or
/// offered anew. Who comes in touch later is asked then as for any space.
fn ask_again(d: &Arc<Daemon>) {
    let mut ask: Vec<(SpaceId, Vec<[u8; 32]>)> = Vec::new();
    {
        let core = d.core();
        let all = core.deletions();
        let named = all.iter().flat_map(|r| r.spaces.iter());
        let now = named.filter(|s| core.refuses(s)).copied().collect();
        let mut refused = lock(&d.deleted.refused);
        let was = std::mem::replace(&mut *refused, now);
        for space in was.difference(&refused) {
            if !core.spaces.contains_key(space) {
                let from = core.contacts().into_iter().map(|c| c.identity);
                let from = from.filter(|c| core.offered_here(c, space));
                ask.push((*space, from.collect()));
            }
        }
    }
    for (space, contacts) in ask {
        let mut sessions = d.own_sessions();
        sessions.extend(contacts.iter().flat_map(|c| d.sessions_of(c)));
        for s in sessions {
            let d = d.clone();
            tokio::spawn(async move {
                let asked = crate::net::reconcile(&d, &s, space);
                match tokio::time::timeout(Duration::from_secs(60), asked).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::debug!("asking for {}: {e:#}", short(&space)),
                    Err(_) => tracing::debug!("asking for {}: no answer", short(&space)),
                }
            });
        }
    }
}

/// Deletes the deletions at `nodes`.
fn lift_deletions(d: &Arc<Daemon>, nodes: &[NodeId]) -> anyhow::Result<()> {
    let Some(account) = d.core().account_id().filter(|_| !nodes.is_empty()) else {
        return Ok(());
    };
    d.write_and_push_with(&account, |core| {
        let there = core.deletions();
        let there = there.iter().filter(|r| nodes.contains(&r.node));
        let ops: Vec<SpaceOp> = there.map(|r| SpaceOp::delete(r.node)).collect();
        Ok((!ops.is_empty()).then_some(ops))
    })?;
    Ok(())
}

/// Where the person takes `space` again, having been offered it anew: what
/// they deleted before is not deleted now.
pub(crate) fn taken_again(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<()> {
    let nodes: Vec<NodeId> = {
        let core = d.core();
        core.deletions_of(space).iter().map(|r| r.node).collect()
    };
    lift_deletions(d, &nodes)
}

// ---- Erasing ----

/// Notes what is to go of `space`, and takes it out.
fn begin(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<()> {
    name_it(d, space)?;
    let (blobs, hosts) = {
        let core = d.core();
        let hosts = crate::storing::stored_by_in(&core);
        let hosts: Vec<[u8; 32]> = hosts.iter().map(|b| b.key()).collect();
        (core.blobs_of(space), hosts)
    };
    let named = crate::cleanup::named_objects(&*d.store, &blobs)?;
    let mut pieces: Vec<Id> = named.objects.into_iter().collect();
    pieces.sort_unstable();
    d.deleted.change(|all| {
        all.retain(|e| e.space != *space);
        all.push(Erasing {
            space: *space,
            pieces,
            hosts,
            out: false,
            done: false,
        });
    })?;
    Ok(())
}

/// A space that came after one the person deleted, which whoever deleted it
/// did not know of, gets a deletion that names it: once it is gone from
/// here, nothing else would say what it succeeded.
fn name_it(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<()> {
    let Some(account) = d.core().account_id() else {
        return Ok(());
    };
    d.write_and_push_with(&account, |core| {
        let named = core.deletions();
        if named.iter().any(|r| r.spaces.contains(space)) {
            return Ok(None);
        }
        Ok(Some(vec![deletion_of(core, space)]))
    })?;
    Ok(())
}

/// The deletion of `space` and each it succeeds, as things are now.
pub(crate) fn deletion_of(core: &Core, space: &SpaceId) -> SpaceOp {
    let chain = core.chain(space);
    account::create_deletion(&chain, &core.offers_ever(&chain))
}

/// Goes on with everything begun, as far as it can go now.
fn go_on(d: &Arc<Daemon>) -> anyhow::Result<()> {
    remove_strays(d)?;
    let all = lock(&d.deleted.erasing).clone();
    for e in &all {
        if let Err(err) = go_on_with(d, e) {
            tracing::warn!("erasing {}: {err:#}", short(&e.space));
        }
    }
    if all.is_empty() {
        return Ok(());
    }
    let (stored_by, stands): (Vec<[u8; 32]>, HashSet<SpaceId>) = {
        let core = d.core();
        let by = crate::storing::stored_by_in(&core);
        let stands = all.iter().map(|e| e.space);
        (
            by.iter().map(|b| b.key()).collect(),
            stands.filter(|s| core.refuses(s)).collect(),
        )
    };
    d.deleted.change(|all| {
        for e in all.iter_mut() {
            // one brought back is not to be let go by anyone
            let tell = stands.contains(&e.space) || !e.out;
            e.hosts.retain(|h| tell && stored_by.contains(h));
        }
        all.retain(|e| !e.done || !e.hosts.is_empty());
    })?;
    d.storing.poke.notify_one();
    Ok(())
}

fn go_on_with(d: &Arc<Daemon>, e: &Erasing) -> anyhow::Result<()> {
    let folder = d.deleted.folder(&e.space);
    if !e.out {
        // Looked at again here, under the lock it is taken out under: the
        // person may have brought it back since, or while the service was
        // stopped.
        let here = *d.keys.link.public_key().x25519();
        let tokens = d.core().tokens_given(&e.space, &here);
        let taken = {
            let mut core = d.core();
            let held = core.spaces.contains_key(&e.space);
            if held && !core.is_deleted(&e.space) {
                None
            } else {
                // left there by an erasing that a crash cut short
                remove(&folder)?;
                std::fs::create_dir_all(&d.deleted.dir)?;
                core.take_out(&e.space, &folder)?;
                // refused from here on: brought back before the next look,
                // it is asked for at that one
                lock(&d.deleted.refused).insert(e.space);
                Some(held)
            }
        };
        let Some(held) = taken else {
            d.deleted.change(|all| all.retain(|x| x.space != e.space))?;
            return Ok(());
        };
        for t in tokens.iter().filter(|_| held) {
            crate::mailbox::revoke(d, t);
        }
        d.deleted.update(&e.space, |e| e.out = true)?;
        tracing::info!("erasing {}, which was deleted", short(&e.space));
        d.refresh_directory();
        d.bump();
    }
    if d.core().spaces.contains_key(&e.space) {
        // brought back by a device that had it still, and here again: what
        // names it now is right, and its pieces are named
        d.deleted.change(|all| all.retain(|x| x.space != e.space))?;
        return Ok(());
    }
    if e.done {
        return Ok(());
    }
    remove(&folder)?;
    forget_what_names(d, &e.space)?;
    if erase_pieces(d, &e.pieces)? {
        d.deleted.update(&e.space, |e| e.done = true)?;
    }
    Ok(())
}

/// Deletes the folders of spaces that were taken out to be erased and of
/// which nothing is noted any more, as where the note could not be read.
fn remove_strays(d: &Daemon) -> anyhow::Result<()> {
    let dir = match std::fs::read_dir(&d.deleted.dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        dir => dir?,
    };
    let noted: Vec<PathBuf> = {
        let all = lock(&d.deleted.erasing);
        all.iter().map(|e| d.deleted.folder(&e.space)).collect()
    };
    for entry in dir {
        let entry = entry?;
        let name = entry.file_name();
        let of_a_space = name
            .to_str()
            .is_some_and(|n| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit()));
        if of_a_space && entry.file_type()?.is_dir() && !noted.contains(&entry.path()) {
            remove(&entry.path())?;
        }
    }
    Ok(())
}

fn remove(folder: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(()) => folder.parent().map_or(Ok(()), flush_dir),
    }
}

/// Takes what names `space` from the account, the journal and this device's
/// settings, unless it was brought back meanwhile.
fn forget_what_names(d: &Arc<Daemon>, space: &SpaceId) -> anyhow::Result<()> {
    if d.config()
        .keep_old_spaces
        .remove(&hex::encode(space))
        .is_some()
    {
        d.save_config()?;
    }
    let account = {
        let core = d.core();
        core.account_id().filter(|_| core.refuses(space))
    };
    let Some(account) = account else {
        return Ok(());
    };
    d.write_and_push_with(&account, |core| {
        if !core.refuses(space) {
            return Ok(None);
        }
        let ops = core.account_ops_erasing(space);
        Ok((!ops.is_empty()).then_some(ops))
    })?;
    if !crate::journal::names(&d.core(), space) {
        return Ok(());
    }
    crate::journal::write(d, |st| cardinal_space::journal::forget_space_ops(st, space))
}

/// Deletes those of `pieces` held here that nothing else held here names.
/// Says whether that is all of them: not where it cannot tell yet, or one
/// was stored or read just now.
fn erase_pieces(d: &Daemon, pieces: &[Id]) -> anyhow::Result<bool> {
    let store: &dyn ObjectStore = &*d.store;
    let c = &d.cleanup;
    // From finding what is named to deleting, nothing is written or dropped.
    c.with_nothing_dropped(|| {
        crate::fs::commit::without_commits(|| {
            let Some((go, wait)) = sort_out(d, pieces)? else {
                tracing::info!("what a deleted space named waits: something here cannot be read");
                return Ok(false);
            };
            d.keeping.keep_no_more(go.iter().map(|o| o.id));
            for o in &go {
                store.delete(&o.id)?;
            }
            Ok(wait.is_empty())
        })
    })
}

/// Those of `pieces` held here that go, and those that wait, stored or read
/// just now; what anything else held here names is in neither. `None` while
/// that cannot be told.
fn sort_out(d: &Daemon, pieces: &[Id]) -> anyhow::Result<Option<(Vec<Object>, Vec<Object>)>> {
    let ours: HashSet<Id> = pieces.iter().copied().collect();
    let list = d.store.list()?.into_iter();
    let here: Vec<Object> = list.filter(|o| ours.contains(&o.id)).collect();
    if here.is_empty() {
        return Ok(Some(Default::default()));
    }
    let Some(kept) = named_elsewhere(d, &ours)? else {
        return Ok(None);
    };
    let now = SystemTime::now();
    let young = |t: SystemTime| now.duration_since(t).unwrap_or_default() < d.cleanup.min_age();
    let here = here.into_iter().filter(|o| !kept.contains(&o.id));
    let (wait, go) = here.partition(|o| young(o.used));
    Ok(Some((go, wait)))
}

/// Every object that the spaces held here name; `None` while something of
/// `ours` may be named by what cannot be read here.
fn named_elsewhere(d: &Daemon, ours: &HashSet<Id>) -> anyhow::Result<Option<HashSet<Id>>> {
    let store: &dyn ObjectStore = &*d.store;
    let (roots, live) = {
        let core = d.core();
        let Some(roots) = core.blobs_named_anywhere() else {
            return Ok(None);
        };
        let live = crate::cleanup::all_live(&crate::cleanup::space_blobs(&core));
        (roots, live.iter().map(|b| b.id).collect::<HashSet<Id>>())
    };
    let here = |id: &Id| store.has(id).unwrap_or(true);
    let roots = d.cleanup.not_freed(roots, &live, here);
    let named = crate::cleanup::named_objects(store, &roots)?;
    // An index that is not here may name anything of a blob these spaces
    // share. Where none do, it names nothing of ours: a piece's key, and so
    // its id, is its space's own.
    match named.unread.iter().any(|id| ours.contains(id)) {
        true => Ok(None),
        false => Ok(Some(named.objects)),
    }
}

// ---- Telling who stores ----

/// What the device with `key`, which stores for this person, is to let go
/// of: each space, and those of its pieces that nothing else held here
/// names.
pub(crate) fn to_tell(d: &Daemon, key: &[u8; 32]) -> anyhow::Result<Vec<(SpaceId, Vec<Id>)>> {
    let mut out = Vec::new();
    let all = lock(&d.deleted.erasing).clone();
    for e in all.into_iter().filter(|e| e.done && e.hosts.contains(key)) {
        if !d.core().refuses(&e.space) {
            continue;
        }
        let ours: HashSet<Id> = e.pieces.iter().copied().collect();
        if let Some(kept) = named_elsewhere(d, &ours)? {
            let go = e.pieces.into_iter().filter(|id| !kept.contains(id));
            out.push((e.space, go.collect()));
        }
    }
    Ok(out)
}

/// Notes that the device with `key` was told of `space`.
pub(crate) fn told(d: &Daemon, key: &[u8; 32], space: &SpaceId) -> std::io::Result<()> {
    d.deleted.change(|all| {
        if let Some(e) = all.iter_mut().find(|e| e.space == *space) {
            e.hosts.retain(|h| h != key);
        }
        all.retain(|e| !e.done || !e.hosts.is_empty());
    })
}

// ---- What the person does ----

/// How long a day takes and how many are left of a wait begun at `since`.
fn days_left(now: u64, since: u64) -> u64 {
    let left = DAYS.saturating_mul(day_ms());
    let left = left.saturating_sub(now.saturating_sub(since));
    left.div_ceil(day_ms()).max(1)
}

/// The name the person has or had for a space, or the one they were offered
/// it by.
fn name_of(core: &Core, space: &SpaceId) -> String {
    let acc = core.account().and_then(|a| a.space.as_ref());
    let ever = |s: &SpaceId| account::name_ever(acc?, s);
    let name = core.chain(space).iter().find_map(ever);
    name.unwrap_or_else(|| crate::apps::taken_name(core, space, space))
}

/// Who could add the person to `space` again, as they call them.
pub(crate) fn who_could_add(core: &Core, space: &SpaceId) -> Vec<String> {
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref());
    let Some((sp, me)) = sp.zip(core.me()) else {
        return Vec::new();
    };
    let members = cardinal_space::group::members(sp);
    let contacts = core.contacts();
    let others = members.iter().filter(|m| m.identity != me && !m.left);
    others
        .filter(|m| m.role >= cardinal_space::group::ADMIN)
        .map(|m| crate::groups::name_of(&me, &contacts, &members, &m.identity))
        .collect()
}

/// `deleted-spaces`: those not erased here yet, the soonest first; then
/// those the person left before there were deletions.
pub fn list(d: &Daemon) -> Vec<api::DeletedSpace> {
    let now = d.elapsed.now_ms();
    let waits = lock(&d.deleted.waits).clone();
    let core = d.core();
    let paused = core.deletions_wait();
    let me = core.me();
    let mut out: Vec<(u64, api::DeletedSpace)> = Vec::new();
    for (id, h) in &core.spaces {
        let Some(sp) = h.space.as_ref() else { continue };
        let Profile::Named(root) = sp.profile() else {
            continue;
        };
        if core.is_superseded(id) {
            continue;
        }
        let deleted = core.is_deleted(id);
        let left = me.is_some_and(|me| sp.has_left(&me));
        if !deleted && !left {
            continue;
        }
        let since = waits.spaces.get(id).map_or(now, |w| w.since);
        let left_for = days_left(now, since);
        let back = core.back_from_deletion(id);
        let document = cardinal_space::application::documents_in(sp.state()).into_iter();
        let mut document = document.filter(|doc| doc.name == root).map(|doc| doc.title);
        let application = document.next_back();
        let shown = api::DeletedSpace {
            space: *id,
            name: name_of(&core, id),
            application,
            days: (deleted && !paused).then_some(left_for),
            waits: (deleted && paused).then_some(true),
            back: said(back).into(),
            who: match back {
                Back::Ask => Some(who_could_add(&core, id)),
                _ => None,
            },
        };
        out.push((if deleted { left_for } else { u64::MAX }, shown));
    }
    out.sort_by(|a, b| (a.0, &a.1.name, a.1.space).cmp(&(b.0, &b.1.name, b.1.space)));
    out.into_iter().map(|(_, s)| s).collect()
}

fn said(back: Back) -> &'static str {
    match back {
        Back::Whole => "whole",
        Back::Rejoin => "rejoin",
        Back::Read => "read",
        Back::Ask => "ask",
    }
}

/// The deleted space `space` names, by its id or the start of it.
fn deleted_ref(d: &Daemon, space: api::Ref<'_>) -> anyhow::Result<SpaceId> {
    let core = d.core();
    let is = |id: &SpaceId| match space {
        api::Ref::Id(_) => space.is_id(id),
        api::Ref::Typed(t) => t.len() >= 8 && hex::encode(id).starts_with(&t.to_ascii_lowercase()),
    };
    let held = core.spaces.keys();
    let found: Vec<SpaceId> = held
        .filter(|id| is(id) && !core.is_superseded(id) && core.is_deleted(id))
        .copied()
        .collect();
    match found[..] {
        [id] => Ok(id),
        [] => anyhow::bail!("nothing deleted here is {space}"),
        _ => anyhow::bail!("more than one deleted is {space}: give its id"),
    }
}

/// `space-bring-back`: a deleted space is there again, as far as it can be.
pub async fn bring_back(
    d: &Arc<Daemon>,
    space: api::Ref<'_>,
) -> anyhow::Result<api::SpaceBringBackReply> {
    let id = deleted_ref(d, space)?;
    let (back, name, who) = {
        let core = d.core();
        (
            core.back_from_deletion(&id),
            name_of(&core, &id),
            who_could_add(&core, &id),
        )
    };
    match back {
        Back::Ask => {
            let who = match &who[..] {
                [] => "someone in it".to_owned(),
                some => some.join(" or "),
            };
            anyhow::bail!("you left {name}: ask {who} to add you again")
        }
        // before the deletion goes, so that a crash between the two leaves
        // it brought back
        Back::Rejoin => crate::groups::come_back(d, &id, &name).await?,
        Back::Whole | Back::Read => {}
    }
    let account = d.core().account_id();
    let account = account.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    d.write_and_push_with(&account, |core| {
        let mut ops: Vec<SpaceOp> = Vec::new();
        for s in core.chain(&id) {
            let named = core.deletions_of(&s);
            ops.extend(named.iter().map(|r| SpaceOp::delete(r.node)));
        }
        let mut seen = HashSet::new();
        ops.retain(|o| seen.insert(o.record().encode()));
        // leaving took the account's node for it away, and so may a device
        // that erased it
        let acc = core.account().and_then(|a| a.space.as_ref());
        let nodes = acc.map(|a| account::space_nodes(a.state(), &id));
        // Said of the nodes there are too: another device may be erasing it
        // at this moment, and its deletes of them yield to a change beside
        // them (`state.md#deletion-yields-to-concurrent-work`).
        ops.extend(nodes.iter().flatten().map(|n| {
            let name = name.as_str();
            account::set_field(*n, account::SPACE_NAME, name)
        }));
        if let Some(acc) = acc.filter(|_| nodes.is_none_or(|n| n.is_empty())) {
            // one that went on while it was deleted takes the place of what
            // it succeeded, as one followed does; not one they were added
            // to again, where that would say that nobody has asked them
            let held = core.spaces.get(&id).and_then(|h| h.space.as_ref());
            let held = held.filter(|_| !core.asks_anew(&id));
            ops.extend(match held.and_then(|sp| sp.succeeds()) {
                Some(old) => account::successor_ops(acc.state(), &old, &id, &name),
                None => vec![account::create_space(&id, &name)],
            });
        }
        Ok(Some(ops))
    })?;
    if back == Back::Rejoin {
        crate::apps::take_for_programs(d, &id);
    }
    // forgotten at once, so that deleted again its days begin again
    let d2 = d.clone();
    tokio::task::spawn_blocking(move || tend(&d2)).await??;
    d.refresh_directory();
    d.bump();
    Ok(api::SpaceBringBackReply { space: id, name })
}

/// `space-erase`: a deleted space goes now, on this device at once and on
/// the person's others when they learn of it. The recovery words sign it.
pub async fn erase_now(
    d: &Arc<Daemon>,
    space: api::Ref<'_>,
    words: &str,
) -> anyhow::Result<api::SpaceEraseReply> {
    let id = deleted_ref(d, space)?;
    let root = crate::recovery::root_from_words(d, words)?;
    {
        let core = d.core();
        let unsure = core.me().is_some_and(|me| core.untrusted(&me).is_some());
        anyhow::ensure!(
            !unsure,
            "someone else may have your recovery words: settle that first"
        );
    }
    let (account, me, nodes) = {
        let core = d.core();
        let account = core.account_id().zip(core.me());
        let (account, me) =
            account.ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
        let mut nodes: Vec<NodeId> = Vec::new();
        for s in core.chain(&id) {
            nodes.extend(core.standing_deletions(&s).iter().map(|r| r.node));
        }
        nodes.sort_unstable();
        nodes.dedup();
        (account, me, nodes)
    };
    let d2 = d.clone();
    tokio::task::spawn_blocking(move || {
        let sign = |node: NodeId| {
            let msg = account::erase_now_message(&me, &node);
            let signature = root.sign(account::ERASE_CONTEXT, &msg)?;
            anyhow::Ok(account::set_erase_now(node, root.fingerprint(), signature))
        };
        let ops = nodes.into_iter().map(sign).collect::<Result<Vec<_>, _>>()?;
        d2.write_and_push(&account, ops)?;
        tend(&d2)
    })
    .await??;
    anyhow::ensure!(
        !d.core().spaces.contains_key(&id),
        "it could not be erased now, and is tried again in a few minutes"
    );
    let core = d.core();
    let by = crate::storing::stored_by_in(&core);
    Ok(api::SpaceEraseReply {
        host_days: by.iter().filter_map(|b| b.grant.retention_days).max(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosting::tests::Two;
    use cardinal_blob::{BlobRef, BlobWriter};
    use cardinal_space::{files, group, relationship, NodeKind, ROOT};
    use std::collections::BTreeSet;
    use std::path::Path;

    const APP: [u8; 32] = [9; 32];
    /// Written in every space a test deletes, and nowhere else.
    const MARK: &str = "marked: two pounds of flour";

    struct Home {
        dir: tempfile::TempDir,
        d: Arc<Daemon>,
        words: String,
    }

    impl std::ops::Deref for Home {
        type Target = Arc<Daemon>;
        fn deref(&self) -> &Arc<Daemon> {
            &self.d
        }
    }

    async fn home() -> Home {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config, words) = crate::testing::set_up_words(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        Home { dir, d, words }
    }

    fn account(d: &Daemon) -> SpaceId {
        d.core().account_id().unwrap()
    }

    /// A list only the person is in.
    fn list_of(d: &Arc<Daemon>, name: &str) -> SpaceId {
        let list = d.core().create_app_space(APP, Vec::new()).unwrap();
        d.write_and_push(&account(d), vec![account::create_space(&list, name)])
            .unwrap();
        list
    }

    fn note(d: &Arc<Daemon>, space: &SpaceId, text: &str, blobs: &[BlobRef]) {
        let blobs = blobs.iter().map(|b| Value::Record(b.to_record()));
        let fields = Record::new().with(1, text).with(2, Value::list(blobs));
        let op = SpaceOp::create(NodeKind::Uint(1), ROOT, "", fields);
        d.write_and_push(space, vec![op]).unwrap();
    }

    fn bytes(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let next = std::iter::repeat_with(|| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) as u8
        });
        next.take(len).collect()
    }

    /// `len` bytes put in the store under the key of `space`.
    fn put(d: &Daemon, space: &SpaceId, len: usize, seed: u64) -> BlobRef {
        let secret = {
            let core = d.core();
            let sp = core.spaces[space].space.as_ref().unwrap();
            let key = sp.keyring().get(&sp.current_epoch().unwrap()).unwrap();
            cardinal_blob::ConvergenceSecret::from_epoch_key(key.bytes())
        };
        let mut w = BlobWriter::new(&secret, &*d.store).with_index_fanout(4);
        std::io::Write::write_all(&mut w, &bytes(len, seed)).unwrap();
        w.finish().unwrap().0
    }

    fn pieces_of(d: &Daemon, blobs: &[BlobRef]) -> HashSet<Id> {
        let named = crate::cleanup::named_objects(&*d.store, blobs).unwrap();
        assert!(named.unread.is_empty());
        named.objects
    }

    /// As if everything in the store had been there for hours.
    fn all_old(d: &Daemon) {
        let old = SystemTime::now() - Duration::from_secs(5 * 3600);
        for o in d.store.list().unwrap() {
            let mut f = std::fs::File::options();
            // the service's own look may have deleted it meanwhile
            if let Ok(f) = f.write(true).open(d.store.path_of(&o.id)) {
                f.set_modified(old).unwrap();
            }
        }
    }

    fn delete(d: &Arc<Daemon>, space: &SpaceId) {
        let op = deletion_of(&d.core(), space);
        d.write_and_push(&account(d), vec![op]).unwrap();
        tend(d).unwrap();
        assert!(d.core().is_deleted(space));
    }

    fn bring(d: &Arc<Daemon>, space: &SpaceId) {
        let nodes: Vec<NodeId> = {
            let core = d.core();
            core.deletions_of(space).iter().map(|r| r.node).collect()
        };
        lift_deletions(d, &nodes).unwrap();
        tend(d).unwrap();
    }

    fn held(d: &Daemon, space: &SpaceId) -> bool {
        d.core().spaces.contains_key(space)
    }

    fn days(d: &Arc<Daemon>, n: u64) {
        d.elapsed.pass(n * day_ms());
        tend(d).unwrap();
    }

    fn begun(d: &Daemon) -> Vec<Erasing> {
        lock(&d.deleted.erasing).clone()
    }

    /// Every file under `dir`, by its path there, and what is in it.
    fn files_in(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut dirs = vec![dir.to_owned()];
        while let Some(at) = dirs.pop() {
            for e in std::fs::read_dir(&at).unwrap() {
                let e = e.unwrap();
                let kind = e.file_type().unwrap();
                if kind.is_dir() {
                    dirs.push(e.path());
                } else if kind.is_file() {
                    let name = e.path().strip_prefix(dir).unwrap().to_owned();
                    out.insert(name, std::fs::read(e.path()).unwrap_or_default());
                }
            }
        }
        out
    }

    /// The files whose name or content has `what`, as it is or in hex.
    fn found(files: &BTreeMap<PathBuf, Vec<u8>>, what: &[u8]) -> Vec<PathBuf> {
        let hex = hex::encode(what);
        let has = |hay: &[u8], n: &[u8]| hay.windows(n.len()).any(|w| w == n);
        let it = files.iter().filter(|(name, bytes)| {
            // an object's folders are the start of its name
            let name = name.to_string_lossy();
            name.contains(&hex) || has(bytes, what) || has(bytes, hex.as_bytes())
        });
        it.map(|(name, _)| name.clone()).collect()
    }

    /// What must be nowhere once a space is erased: its keys, and what was
    /// written in it.
    fn secrets_of(d: &Daemon, space: &SpaceId) -> Vec<Vec<u8>> {
        let core = d.core();
        let sp = core.spaces[space].space.as_ref().unwrap();
        let mut out: Vec<Vec<u8>> = sp.keyring().iter().map(|k| k.bytes().to_vec()).collect();
        assert!(!out.is_empty());
        out.push(MARK.as_bytes().to_vec());
        out
    }

    /// Hidden at once, there again where the person says so with its days
    /// begun anew, and erased when they are up: nothing of it is left in
    /// the home but its id in the account, where the deletion stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_list_is_erased_after_its_days_and_leaves_nothing() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        let blob = put(&h, &list, 900_000, 1);
        assert!(blob.levels >= 2);
        note(&h, &list, MARK, &[blob]);
        crate::journal::write(&h, |_| {
            use cardinal_space::journal::{create_setting, create_taken, OWN_ORDER, SORT};
            let name = |what: &str| format!("{what}{}", hex::encode(list));
            vec![
                create_taken(&list, &APP),
                create_setting(&name(SORT), 2u64),
                create_setting(&name(OWN_ORDER), Record::new()),
            ]
        })
        .unwrap();
        let pieces = pieces_of(&h, &[blob]);
        let secrets = secrets_of(&h, &list);
        all_old(&h);

        delete(&h, &list);
        assert!(!h.core().is_joined(&list) && held(&h, &list));
        let shown = super::list(&h);
        assert_eq!(shown.len(), 1);
        assert_eq!((shown[0].days, shown[0].waits), (Some(DAYS), None));
        assert_eq!(shown[0].name, "Shopping");
        days(&h, DAYS - 1);
        assert_eq!(super::list(&h)[0].days, Some(1));
        bring_back(&h, api::Ref::Id(api::IdGiven::Bytes(&list)))
            .await
            .unwrap();
        assert!(h.core().is_joined(&list) && super::list(&h).is_empty());

        // the days before count for nothing
        delete(&h, &list);
        days(&h, DAYS - 1);
        assert!(held(&h, &list));
        assert!(pieces.iter().all(|p| h.store.has(p).unwrap()));
        days(&h, 1);
        assert!(!held(&h, &list) && begun(&h).is_empty());
        assert!(super::list(&h).is_empty());

        let there = files_in(h.dir.path());
        for s in &secrets {
            assert_eq!(
                found(&there, s),
                Vec::<PathBuf>::new(),
                "{}",
                hex::encode(s)
            );
        }
        for p in &pieces {
            assert_eq!(
                found(&there, p),
                Vec::<PathBuf>::new(),
                "{}",
                hex::encode(p)
            );
        }
        let acc = Path::new("spaces").join(hex::encode(account(&h)));
        for f in found(&there, &list) {
            assert!(f.starts_with(&acc), "{} names it", f.display());
        }
        // and it is not taken again, unless it is brought back, which may
        // be before the next look
        assert!(lock(&h.deleted.refused).contains(&list));
        assert!(h.core().refuses(&list));
        assert!(!h.core().listed_in_account().contains(&list));
        assert_eq!(crate::testing::journal_settings(&h, ""), []);
    }

    /// Over a made-up home with much in it: what goes is the folder of the
    /// deleted space and the pieces nothing else names, and not one file
    /// besides; what changes is the account, the journal and the notes this
    /// keeps.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_else_in_a_full_home_is_touched() {
        let h = home().await;
        let files_space = h.core().files_id().unwrap();
        let lists: Vec<SpaceId> = (0..12).map(|i| list_of(&h, &format!("List {i}"))).collect();
        let gone = lists[4];
        let mut own = Vec::new();
        for (i, l) in lists.iter().enumerate() {
            for n in 0..6 {
                let blob = put(&h, l, 1000 + 70_000 * n, 100 * i as u64 + n as u64);
                note(&h, l, &format!("{i} {n}"), &[blob]);
                if *l == gone {
                    own.push(blob);
                }
            }
        }
        note(&h, &gone, MARK, &[]);
        // shared with another list; with a file in the one folder; with an
        // older version of one; with a group; and part of one from another
        note(&h, &lists[5], "a copy", &[own[5]]);
        let content =
            |b: &BlobRef| files::Content::from_value(&Value::Record(b.to_record())).unwrap();
        let file = files::create_file(ROOT, "a.jpg", &content(&own[4]), 0o644, None);
        h.write_and_push(&files_space, vec![file]).unwrap();
        let file = files::create_file(ROOT, "b.jpg", &content(&own[3]), 0o644, None);
        let entry = h.write_and_push(&files_space, vec![file]).unwrap()[0];
        let node = cardinal_space::entry::derived_id(&entry, 0);
        for i in 0..40 {
            let b = put(&h, &files_space, 5_000 * i, 9_000 + i as u64);
            let f = files::create_file(ROOT, &format!("{i}.txt"), &content(&b), 0o644, None);
            h.write_and_push(&files_space, vec![f]).unwrap();
        }
        let newer = put(&h, &files_space, 80_000, 8_000);
        h.write_and_push(
            &files_space,
            vec![files::set_content(node, &content(&newer))],
        )
        .unwrap();
        let g = h.core().create_group("Choir", "Me", &[]).unwrap();
        note(&h, &g, "from a list", &[own[2]]);
        // and one brought in from another list
        let brought = put(&h, &lists[7], 120_000, 77);
        note(&h, &lists[7], "x", &[brought]);
        note(&h, &gone, "y", &[brought]);
        // which nothing names, and no business of this
        let stray = put(&h, &lists[1], 50_000, 78);

        let expected = pieces_of(&h, &own[..2]);
        assert!(expected.len() > 1);
        all_old(&h);
        delete(&h, &gone);
        h.elapsed.pass((DAYS - 1) * day_ms());
        let before = files_in(h.dir.path());
        days(&h, 1);
        assert!(!held(&h, &gone));
        let after = files_in(h.dir.path());

        let folder = Path::new("spaces").join(hex::encode(gone));
        let mut went: BTreeSet<Id> = BTreeSet::new();
        for (name, _) in before.iter().filter(|(n, _)| !after.contains_key(*n)) {
            if name.starts_with(&folder) || name.starts_with("deleted") {
                continue;
            }
            assert!(name.starts_with("blobs/objects"), "{} went", name.display());
            let id = name.file_name().unwrap().to_str().unwrap();
            went.insert(hex::decode(id).unwrap().try_into().unwrap());
        }
        assert_eq!(went, expected.into_iter().collect());
        assert!(h.store.has(&stray.id).unwrap());
        let ours = [Some(account(&h)), h.core().journal_id()];
        let ours = ours.map(|s| Path::new("spaces").join(hex::encode(s.unwrap())));
        for (name, was) in before.iter().filter(|(n, _)| after.contains_key(*n)) {
            let may = name.starts_with("deleted")
                || ours.iter().any(|o| name.starts_with(o))
                || name.components().count() == 1;
            assert!(may || after[name] == *was, "{} changed", name.display());
        }
        for l in lists.iter().filter(|l| **l != gone) {
            assert!(h.core().is_joined(l));
        }
        for blob in &own[2..] {
            assert!(pieces_of(&h, &[*blob])
                .iter()
                .all(|p| h.store.has(p).unwrap()));
        }
    }

    /// Wherever it is cut short, it is finished at the next look, by what
    /// was written down.
    #[tokio::test(flavor = "multi_thread")]
    async fn erasing_cut_short_anywhere_is_finished() {
        for cut in 0..5 {
            let h = home().await;
            let list = list_of(&h, "Shopping");
            let kept = list_of(&h, "Kept");
            let blob = put(&h, &list, 400_000, 1);
            let both = put(&h, &list, 30_000, 2);
            note(&h, &list, MARK, &[blob, both]);
            note(&h, &kept, "x", &[both]);
            let pieces = pieces_of(&h, &[blob]);
            all_old(&h);
            delete(&h, &list);
            let folder = h.deleted.folder(&list);
            {
                // nothing else looks meanwhile
                let _one = lock(&h.deleted.running);
                begin(&h, &list).unwrap();
                if cut >= 1 {
                    // the folder is out, and that is not noted
                    std::fs::create_dir_all(&h.deleted.dir).unwrap();
                    h.core().take_out(&list, &folder).unwrap();
                }
                if cut >= 2 {
                    h.deleted.update(&list, |e| e.out = true).unwrap();
                }
                if cut >= 3 {
                    // half deleted
                    let one = std::fs::read_dir(&folder).unwrap().next().unwrap();
                    std::fs::remove_file(one.unwrap().path()).unwrap();
                }
                if cut >= 4 {
                    remove(&folder).unwrap();
                    h.store.delete(pieces.iter().next().unwrap()).unwrap();
                }
                // what a service that starts now knows
                let read = Deleted::load(h.paths.deleted());
                assert_eq!(*lock(&read.erasing), begun(&h));
                assert_eq!(*lock(&read.waits), *lock(&h.deleted.waits));
                assert_eq!(begun(&h).len(), 1);
            }
            tend(&h).unwrap();
            assert!(!held(&h, &list) && begun(&h).is_empty(), "{cut}");
            assert!(!folder.exists());
            assert!(pieces.iter().all(|p| !h.store.has(p).unwrap()), "{cut}");
            assert!(h.store.has(&both.id).unwrap());
            assert!(h.core().is_joined(&kept));
        }
    }

    /// While the clock may be wrong its days are up for nobody; once it has
    /// gone on, they are.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_erased_soon_after_the_clock_jumped() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        delete(&h, &list);
        h.elapsed.stepped();
        days(&h, DAYS + 1);
        assert!(held(&h, &list));
        h.elapsed.went_on();
        tend(&h).unwrap();
        assert!(!held(&h, &list));
    }

    /// Brought back before its folder is out: it is not erased.
    #[tokio::test(flavor = "multi_thread")]
    async fn brought_back_in_time_it_stays() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        let blob = put(&h, &list, 400_000, 1);
        note(&h, &list, MARK, &[blob]);
        all_old(&h);
        delete(&h, &list);
        {
            let _one = lock(&h.deleted.running);
            begin(&h, &list).unwrap();
        }
        // on another device, say, as this one starts
        let node = h.core().deletions()[0].node;
        h.write_and_push(&account(&h), vec![SpaceOp::delete(node)])
            .unwrap();
        tend(&h).unwrap();
        assert!(begun(&h).is_empty() && h.core().is_joined(&list));
        assert!(pieces_of(&h, &[blob])
            .iter()
            .all(|p| h.store.has(p).unwrap()));
    }

    /// Nothing goes while something here cannot be read, or is new; and a
    /// folder of which nothing is noted goes.
    #[tokio::test(flavor = "multi_thread")]
    async fn pieces_wait_while_it_cannot_be_told() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        let other = list_of(&h, "Other");
        let blob = put(&h, &list, 400_000, 1);
        note(&h, &list, MARK, &[blob]);
        note(&h, &other, "a copy", &[blob]);
        let own = put(&h, &list, 10, 3);
        note(&h, &list, "own", &[own]);
        // the index of what both name is not here
        let index = h.store.get(&blob.id).unwrap().unwrap();
        h.store.delete(&blob.id).unwrap();
        delete(&h, &list);
        days(&h, DAYS);
        assert!(!held(&h, &list) && begun(&h).len() == 1, "young");
        all_old(&h);
        tend(&h).unwrap();
        assert!(h.store.has(&own.id).unwrap() && begun(&h).len() == 1);
        h.store.put(&blob.id, &index).unwrap();
        all_old(&h);
        tend(&h).unwrap();
        assert!(!h.store.has(&own.id).unwrap() && begun(&h).is_empty());
        assert!(pieces_of(&h, &[blob])
            .iter()
            .all(|p| h.store.has(p).unwrap()));

        let stray = h.deleted.folder(&[7; 32]);
        std::fs::create_dir_all(&stray).unwrap();
        std::fs::write(stray.join("x"), "x").unwrap();
        tend(&h).unwrap();
        assert!(!stray.exists());
    }

    /// "Erase now" takes the right words.
    #[tokio::test(flavor = "multi_thread")]
    async fn erased_now_with_the_recovery_words_alone() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        let blob = put(&h, &list, 4_000, 1);
        note(&h, &list, MARK, &[blob]);
        let id = || api::Ref::Id(api::IdGiven::Bytes(&list));
        let words = h.words.clone();
        assert!(
            super::erase_now(&h, id(), &words).await.is_err(),
            "not deleted"
        );
        all_old(&h);
        delete(&h, &list);
        let other = {
            let dir = tempfile::tempdir().unwrap();
            crate::testing::set_up_words(dir.path()).2
        };
        for wrong in ["", "abandon", &other] {
            assert!(super::erase_now(&h, id(), wrong).await.is_err());
            tend(&h).unwrap();
            assert!(held(&h, &list));
        }
        let said = super::erase_now(&h, id(), &words).await.unwrap();
        assert_eq!(said.host_days, None);
        assert!(!held(&h, &list) && !h.store.has(&blob.id).unwrap());
        // there is nothing to bring back
        assert!(bring_back(&h, id()).await.is_err());
    }

    /// A deletion of something else is taken back at once, and one of a
    /// space with others in it after a day, in which the leave may come.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_that_cannot_stand_is_taken_back() {
        let mut t = Two::new().await;
        let d = t.d.clone();
        let g = d.core().create_group("Choir", "Me", &[]).unwrap();
        let wrong = [g, t.rel, account(&d), d.core().files_id().unwrap()];
        for id in wrong {
            let op = account::create_deletion(&[id], &[]);
            d.write_and_push(&account(&d), vec![op]).unwrap();
            tend(&d).unwrap();
            assert!(d.core().deletions().is_empty() && held(&d, &id));
        }
        let list = list_of(&d, "Ours");
        let add = d.core().add_to_space(&list, &[t.bo_id], group::WRITER);
        let all: Vec<Vec<u8>> = {
            add.unwrap();
            let core = d.core();
            let sp = core.spaces[&list].space.as_ref().unwrap();
            let all = sp.sealed_entries().map(|(_, s)| s.encode()).collect();
            all
        };
        t.bo.ingest_space(list, &all).unwrap();
        let op = deletion_of(&d.core(), &list);
        d.write_and_push(&account(&d), vec![op.clone()]).unwrap();
        tend(&d).unwrap();
        assert!(d.core().is_joined(&list) && d.core().deletions().len() == 1);
        days(&d, 1);
        assert!(d.core().is_joined(&list) && d.core().deletions().is_empty());
        days(&d, DAYS);
        assert!(held(&d, &list));

        // where the leave comes, it stands, and the days begin then
        d.write_and_push(&account(&d), vec![op]).unwrap();
        tend(&d).unwrap();
        let me = d.core().me().unwrap();
        d.write_and_push(&list, relationship::leave_ops(&me))
            .unwrap();
        days(&d, 1);
        assert!(d.core().is_deleted(&list));
        days(&d, DAYS - 1);
        assert!(held(&d, &list));
        days(&d, 1);
        assert!(!held(&d, &list));
        assert!(d.ingest(list, all, crate::net::Access::Full).is_err());
        assert!(!held(&d, &list));
        // Bo adds the person again: the offer is new, and they are shown it
        let offer = group::create_offer_of(&list, "Ours", Profile::Named(APP));
        t.bo_writes(vec![offer]);
        assert!(!d.core().refuses(&list));
    }

    /// Another deletion than the one that was counted begins its own days,
    /// as where the person's other device brought it back and deleted it
    /// again while this one was off.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_deletion_begins_its_own_days() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        delete(&h, &list);
        days(&h, DAYS - 1);
        let first = h.core().deletions()[0].node;
        let again = deletion_of(&h.core(), &list);
        h.write_and_push(&account(&h), vec![SpaceOp::delete(first), again])
            .unwrap();
        days(&h, 2);
        assert!(held(&h, &list));
        assert_eq!(super::list(&h)[0].days, Some(DAYS));
        days(&h, DAYS);
        assert!(!held(&h, &list));
    }

    /// The name a deleted list is listed by is the one it was given last,
    /// whichever of its nodes says it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_list_goes_by_its_last_name() {
        let h = home().await;
        let list = list_of(&h, "List");
        let named = |h: &Home| super::list(h)[0].name.clone();
        crate::apps::rename(&h, &list, "Shopping").unwrap();
        delete(&h, &list);
        assert_eq!(named(&h), "Shopping");
        assert!(crate::apps::rename_ref(&h, api::Ref::Typed(&hex::encode(list)), "X").is_err());
        // with its nodes gone, as where a device that erased it said so
        let gone = |h: &Home| {
            let core = h.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            let nodes = account::space_nodes(st, &list);
            nodes
                .iter()
                .map(|n| SpaceOp::delete(*n))
                .collect::<Vec<_>>()
        };
        let ops = gone(&h);
        assert!(!ops.is_empty());
        h.write_and_push(&account(&h), ops).unwrap();
        assert_eq!(named(&h), "Shopping");
        // added again by another name since, and gone again
        let again = vec![account::create_space(&list, "Party")];
        h.write_and_push(&account(&h), again).unwrap();
        assert_eq!(named(&h), "Party");
        let ops = gone(&h);
        h.write_and_push(&account(&h), ops).unwrap();
        assert_eq!(named(&h), "Party");
        let hex = hex::encode(list);
        bring_back(&h, api::Ref::Typed(&hex)).await.unwrap();
        assert_eq!(crate::apps::local_name(&h.core(), &list), "Party");
    }

    /// A list that went on in a successor while it was deleted, by another
    /// device say, is one deleted list still; brought back it has its name,
    /// and the account says what it came in place of.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_succeeded_while_deleted_comes_back_in_its_place() {
        let h = home().await;
        let list = list_of(&h, "List");
        crate::apps::rename(&h, &list, "Shopping").unwrap();
        note(&h, &list, "milk", &[]);
        delete(&h, &list);
        let new = h.core().succeed(&*h.store, &list, &[]).unwrap().new;
        tend(&h).unwrap();
        assert!(!h.core().is_joined(&new) && !h.core().is_joined(&list));
        let listed = super::list(&h);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(
            (listed[0].space, listed[0].name.as_str()),
            (new, "Shopping")
        );
        let hex = hex::encode(new);
        bring_back(&h, api::Ref::Typed(&hex)).await.unwrap();
        let chain = |h: &Home| {
            let core = h.core();
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            assert_eq!(crate::apps::local_name(&core, &new), "Shopping");
            assert!(core.is_joined(&new));
            account::succeeded_chain(st, &new)
        };
        assert_eq!(chain(&h), [new, list]);
        // both go together
        delete(&h, &new);
        days(&h, DAYS);
        assert!(!held(&h, &new) && !held(&h, &list));
    }

    /// A question about a list that was deleted while it waited goes, and
    /// was answered no: a yes would have shared it from under its deletion.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_question_about_a_list_goes_with_it() {
        use crate::apps::{ask_for_test, questions, Asks};
        let h = home().await;
        let (list, other) = (list_of(&h, "Shopping"), list_of(&h, "Bread"));
        let share = |space| Asks::Share {
            space,
            role: cardinal_space::group::WRITER,
            copy: None,
        };
        let asked = ask_for_test(&h, "/p", "Lists", share(list), "");
        let _stays = ask_for_test(&h, "/p", "Lists", share(other), "");
        assert_eq!(questions(&h).len(), 2);
        delete(&h, &list);
        let left = questions(&h);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].space_name.as_deref(), Some("Bread"));
        assert!(!asked.await.unwrap().yes);
    }

    /// A second device of `h`'s person, in `dir`.
    fn phone_of(h: &Home, dir: &Path) -> Core {
        use cardinal_identity::{IdentityEntry, IdentityLog, Power};
        let paths = crate::paths::Paths::at(dir);
        let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
        let mut phone = Core::load(&paths, Arc::new(keys)).unwrap();
        let root = cardinal_crypto::RecoveryPhrase::parse(&h.words).unwrap();
        let root = root.root_signing_key();
        let mut core = h.core();
        let me = core.me().unwrap();
        let ident = core.identity.as_ref().unwrap();
        let all = ident.all_entries();
        let mut log = IdentityLog::from_genesis(IdentityEntry::decode(&all[0]).unwrap()).unwrap();
        for e in &all[1..] {
            log.insert_bytes(e).unwrap();
        }
        let ask = phone.keys.device.request(&me, Power::Admin).unwrap();
        let added = log.add_key(&root, &ask, ident.enc.first()).unwrap();
        let listed = log.list_space_key(&phone.keys.device).unwrap();
        core.ingest_identity(&[added.encode(), listed.encode()], None)
            .unwrap();
        let all = core.identity.as_ref().unwrap().all_entries();
        phone.ingest_identity(&all, Some(me)).unwrap();
        phone
    }

    fn all_of(core: &Core, space: &SpaceId) -> Vec<Vec<u8>> {
        let sp = core.spaces[space].space.as_ref().unwrap();
        sp.sealed_entries().map(|(_, s)| s.encode()).collect()
    }

    /// A phone deletes a list and is lost. What it did waits for the
    /// person's review, and meanwhile the days count for nothing: they
    /// begin again once she has kept it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_days_begin_again_after_a_review() {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        let acc = account(&h);
        let dir = tempfile::tempdir().unwrap();
        let mut phone = phone_of(&h, dir.path());
        phone.ingest_space(acc, &all_of(&h.core(), &acc)).unwrap();
        let phone_does = |phone: &mut Core, op: SpaceOp| {
            for (_, e) in phone.write(&acc, vec![op]).unwrap() {
                h.ingest(acc, vec![e], crate::net::Access::Full).unwrap();
            }
        };
        let op = deletion_of(&phone, &list);
        phone_does(&mut phone, op);
        assert!(h.core().is_deleted(&list));
        // this device builds on it, and the phone goes on
        list_of(&h, "Another");
        phone.ingest_space(acc, &all_of(&h.core(), &acc)).unwrap();
        phone_does(&mut phone, account::create_space(&[5; 32], "x"));
        tend(&h).unwrap();
        days(&h, DAYS - 1);
        assert_eq!(super::list(&h)[0].days, Some(1));
        {
            let root = cardinal_crypto::RecoveryPhrase::parse(&h.words).unwrap();
            let mut core = h.core();
            let ident = core.identity.as_mut().unwrap();
            let e = ident
                .log
                .remove_lost_key(&root.root_signing_key(), &phone.keys.key());
            ident.record_own(&e.unwrap()).unwrap();
            core.identity_updated();
        }
        days(&h, 1);
        days(&h, DAYS + 1);
        assert!(held(&h, &list) && h.core().is_deleted(&list));
        let shown = super::list(&h);
        assert_eq!((shown[0].days, shown[0].waits), (None, Some(true)));
        h.core().review_keep(&acc, &[]).unwrap();
        tend(&h).unwrap();
        assert_eq!(super::list(&h)[0].days, Some(DAYS));
        days(&h, DAYS - 1);
        assert!(held(&h, &list));
        days(&h, 1);
        assert!(!held(&h, &list));
    }

    /// Where someone else may have the recovery words, they erase nothing,
    /// and the days count for nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_erased_while_the_identity_is_contested() {
        for how in ["contested", "frozen"] {
            nothing_is_erased_while(how).await;
        }
    }

    async fn nothing_is_erased_while(how: &str) {
        let h = home().await;
        let list = list_of(&h, "Shopping");
        delete(&h, &list);
        days(&h, DAYS - 1);
        let root = cardinal_crypto::RecoveryPhrase::parse(&h.words).unwrap();
        let root = root.root_signing_key();
        crate::recovery::contest(&h, &root, how).unwrap();
        let me = h.core().me().unwrap();
        let node = h.core().deletions()[0].node;
        let msg = account::erase_now_message(&me, &node);
        let signature = root.sign(account::ERASE_CONTEXT, &msg).unwrap();
        let op = account::set_erase_now(node, root.fingerprint(), signature);
        // written before, as far as this device can tell
        let _ = h.write_and_push(&account(&h), vec![op]);
        days(&h, 2);
        assert!(held(&h, &list));
        assert_eq!(super::list(&h)[0].waits, Some(true));
        let id = api::Ref::Id(api::IdGiven::Bytes(&list));
        assert!(super::erase_now(&h, id, &h.words).await.is_err());
    }

    /// A contact who stores is told once it is erased here, of the pieces
    /// nothing else names, and of nothing once it was brought back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_contact_who_stores_is_told() {
        use cardinal_space::grant::{Grant, STORAGE};
        let mut t = Two::new().await;
        let d = t.d.clone();
        let grant = Grant {
            host: t.bo_id,
            served: d.core().me().unwrap(),
            services: vec![STORAGE],
            quota: None,
            storage_bytes: Some(1_000_000_000),
            retention_days: Some(30),
            endpoints: Vec::new(),
            link_key: t.bo_keys.link.public_key().clone(),
        };
        let grant = grant.sign(&*t.bo_keys.signing).unwrap();
        t.bo_writes(relationship::create_storage_offer(&[grant]));
        crate::storing::accept(&d, api::Ref::Typed("Bo")).unwrap();
        let key = *t.bo_keys.link.public_key().x25519();

        let (list, other) = (list_of(&d, "Shopping"), list_of(&d, "Other"));
        let (own, both) = (put(&d, &list, 100_000, 1), put(&d, &list, 1_000, 2));
        note(&d, &list, MARK, &[own, both]);
        note(&d, &other, "x", &[both]);
        let mut pieces: Vec<Id> = pieces_of(&d, &[own]).into_iter().collect();
        pieces.sort_unstable();
        all_old(&d);
        delete(&d, &list);
        days(&d, DAYS - 1);
        assert!(to_tell(&d, &key).unwrap().is_empty(), "not yet");
        days(&d, 1);
        assert_eq!(to_tell(&d, &key).unwrap(), [(list, pieces)]);
        // what is to be told outlasts a restart
        let read = Deleted::load(d.paths.deleted());
        assert_eq!(*lock(&read.erasing), begun(&d));
        tend(&d).unwrap();
        assert_eq!(begun(&d).len(), 1);
        bring(&d, &list);
        assert!(to_tell(&d, &key).unwrap().is_empty() && begun(&d).is_empty());

        delete(&d, &other);
        days(&d, DAYS);
        assert_eq!(to_tell(&d, &key).unwrap().len(), 1);
        told(&d, &key, &other).unwrap();
        assert!(begun(&d).is_empty());
    }

    /// What is remembered is read back as it was; what is not that is not.
    #[test]
    fn the_notes_are_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let notes = Deleted::load(dir.path().join("deleted"));
        let mut waits = Waits::default();
        let nodes = vec![[1; 16], [2; 16]];
        waits.spaces.insert([3; 32], Wait { nodes, since: 7 });
        waits.in_use.insert([4; 16], 8);
        notes.save_waits(waits.clone()).unwrap();
        assert_eq!(*lock(&Deleted::load(notes.dir.clone()).waits), waits);
        for cut in 0..waits.encode().len() {
            assert_eq!(Waits::decode(&waits.encode()[..cut]), None);
        }
        assert_eq!(days_left(100, 100), DAYS);
        assert_eq!(days_left(DAYS * day_ms() - 1, 0), 1);
    }
}
