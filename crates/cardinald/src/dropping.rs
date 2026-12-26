//! Making room on a device that keeps files on demand
//! (`blobs.md#dropping-a-chunk`, `blobs.md#what-a-person-viewed`, D329,
//! D330): which pieces go, in what order, and what has to be so before one
//! does.
//!
//! Every piece goes in three steps. This device **locks** it: it answers
//! for it as not held, so that nobody counts this copy. It has others
//! **prove** that they hold it. It **deletes** its copy only if enough of
//! them did, and otherwise unlocks it and keeps it. So of several devices
//! that drop the same piece at once, the last to lock it was proved to by
//! one that still holds it.
//!
//! What the person only viewed goes before what this device keeps, and
//! what has enough keepers without this one before what has not. Nothing
//! goes without at least one proof, however short of room the device is.
//!
//! The rules ([`make_room`]) speak to the device and to the others through
//! [`Device`], so that the tests can play several devices against each
//! other in every order.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::time::{Duration, SystemTime};

use cardinal_blob::{decrypt, BlobRef, Id, Index, ObjectStore};
use cardinal_link::{Priority, Session};
use cardinal_space::SpaceId;
use cardinal_sync::{BlobItem, Standing, MAX_BLOB_REQUEST};

use crate::copies::Rng;
use crate::daemon::Daemon;
use crate::keeping::Live;

/// How many of a space's members are asked to prove what the person viewed
/// there, at most, and how many must (`blobs.md#what-a-person-viewed`).
const ASK: usize = 20;
const VERIFY: u64 = 2;
/// How long a device has to answer, at least: it reads what it proves from
/// its disk.
const PATIENCE: Duration = Duration::from_secs(10);

/// Stands for the file of a piece that no index here names.
pub(crate) const UNREACHED: Id = [0; 32];

/// A piece held here that may go.
#[derive(Clone, Debug)]
pub(crate) struct Item {
    pub id: Id,
    pub size: u64,
    pub used: SystemTime,
    /// Of the person's own pieces, how many keepers it should have; `None`
    /// of what others wrote.
    pub copies: Option<u64>,
    /// Whether this device means to keep it.
    pub kept: bool,
    /// The spaces that reference the blob it was found in.
    pub spaces: std::sync::Arc<[SpaceId]>,
    /// The top piece of that blob, or [`UNREACHED`].
    pub top: Id,
    /// The places in the list of the indexes that name it, where those may
    /// go.
    pub up: Vec<usize>,
    /// Of an index, how many of the pieces it names are held here: it goes
    /// after them, since without it nothing here knows what they are.
    pub beneath: usize,
}

/// What this device holds of current state besides what is pinned.
#[derive(Debug, Default)]
pub(crate) struct Held {
    /// What may go, the least recently used first.
    pub items: Vec<Item>,
    /// Bytes of all of it, with what was stored or read too lately to go.
    pub bytes: u64,
    /// Of those, the bytes of the person's own pieces this device keeps.
    pub kept: u64,
    /// The pieces that nothing here names, for want of an index.
    pub unreached: HashSet<Id>,
}

/// Looks through the store for what current state references and is not
/// `pinned`. What was stored or read less than `min_age` before `now` is
/// not among what may go.
///
/// **A piece that nothing here reaches counts too, and may go.** Its index
/// went before it, as every index did in earlier builds, or was damaged.
/// `others` gives what else this device's entries name: old versions, which
/// go by their own rule. Whose such a piece is nobody here can tell, so it
/// goes by the strictest rule there is, that for what this device keeps.
pub(crate) fn held(
    store: &dyn ObjectStore,
    live: &[Live],
    pinned: &HashSet<Id>,
    others: impl FnOnce() -> Vec<BlobRef>,
    keeps: impl Fn(&Id) -> bool,
    now: SystemTime,
    min_age: Duration,
) -> io::Result<Held> {
    let mut at: HashMap<Id, (u64, SystemTime)> = store
        .list()?
        .into_iter()
        .map(|o| (o.id, (o.size, o.used)))
        .collect();
    // The person's own first, by how many keepers they should have, so that
    // a piece in several blobs is taken for the most that any makes of it.
    let mut order: Vec<&Live> = live.iter().collect();
    order.sort_by_key(|l| std::cmp::Reverse(l.copies));
    let copies = order.iter().filter_map(|l| l.copies).max();
    let mut out = Held::default();
    // where a piece was put in the list
    let mut place: HashMap<Id, usize> = HashMap::new();
    for l in order {
        let spaces: std::sync::Arc<[SpaceId]> = l.spaces.clone().into();
        let mut stack = vec![(l.blob.id, l.blob.key, l.blob.levels > 0, None)];
        while let Some((id, key, index, up)) = stack.pop() {
            // each piece once, whatever names it
            let Some((size, used)) = at.remove(&id) else {
                if let (Some(i), Some(up)) = (place.get(&id), up) {
                    out.items[*i].up.push(up);
                }
                continue;
            };
            let mut this = None;
            if !pinned.contains(&id) {
                let kept = l.copies.is_some() && keeps(&id);
                out.bytes += size;
                out.kept += if kept { size } else { 0 };
                if now.duration_since(used).unwrap_or_default() >= min_age {
                    this = Some(out.items.len());
                    place.insert(id, out.items.len());
                    out.items.push(Item {
                        id,
                        size,
                        used,
                        copies: l.copies,
                        kept,
                        spaces: spaces.clone(),
                        top: l.blob.id,
                        up: up.into_iter().collect(),
                        beneath: 0,
                    });
                }
            }
            if !index {
                continue;
            }
            let Some(ct) = store.get(&id)? else { continue };
            let Ok(ix) = decrypt(&key, &ct).and_then(|p| Index::decode(&p)) else {
                continue;
            };
            let mut beneath = 0;
            let mut seen = HashSet::new();
            for e in ix.entries {
                // one named twice is one piece
                if seen.insert(e.id) {
                    beneath += usize::from(store.has(&e.id)?);
                    stack.push((e.id, e.key, ix.level > 0, this));
                }
            }
            if let Some(i) = this {
                out.items[i].beneath = beneath;
            }
        }
    }
    if !at.is_empty() {
        let mut named = HashSet::new();
        for b in others() {
            crate::cleanup::held_objects(store, &b, &mut named)?;
        }
        at.retain(|id, _| !named.contains(id) && !pinned.contains(id));
    }
    for (id, (size, used)) in at {
        out.bytes += size;
        out.kept += if keeps(&id) { size } else { 0 };
        // one stored just now may be of a file still being written
        if now.duration_since(used).unwrap_or_default() < min_age {
            continue;
        }
        out.unreached.insert(id);
        out.items.push(Item {
            id,
            size,
            used,
            copies: Some(copies.unwrap_or(crate::keeping::COPIES)),
            kept: true,
            spaces: Vec::new().into(),
            top: UNREACHED,
            up: Vec::new(),
            beneath: 0,
        });
    }
    // the least recently used first, with each one's indexes found again
    let mut order: Vec<usize> = (0..out.items.len()).collect();
    order.sort_by_key(|i| out.items[*i].used);
    let mut place = vec![0; order.len()];
    for (new, old) in order.iter().enumerate() {
        place[*old] = new;
    }
    out.items = order
        .into_iter()
        .map(|i| Item {
            up: out.items[i].up.iter().map(|u| place[*u]).collect(),
            ..out.items[i].clone()
        })
        .collect();
    Ok(out)
}

/// This device, and whoever it can ask.
pub(crate) trait Device {
    /// Answers for these as not held, from now on.
    fn lock(&self, ids: &[Id]);
    /// Answers for them again.
    fn unlock(&self, ids: &[Id]);
    /// This device's own copy, if it is whole.
    fn own(&self, id: &Id) -> Option<Vec<u8>>;
    /// The devices that may keep the person's own pieces: their others, and
    /// those that store for them.
    fn keepers(&self) -> Vec<usize>;
    /// The devices in touch of each other member of these spaces, in random
    /// order.
    fn members(&self, spaces: &[SpaceId]) -> Vec<Vec<usize>>;
    /// Has a device prove it holds these pieces, each checked against this
    /// device's own copy. `None` if it said nothing.
    fn prove(&self, who: usize, own: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>>;
    /// Deletes those of these pieces that nothing used meanwhile, having
    /// first taken its marks off them. Which it deleted.
    fn delete(&self, items: &[&Item]) -> HashSet<Id>;
}

/// How far to go for the room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Far {
    /// Only what was viewed, for copies to come in its place.
    Viewed,
    /// Whatever may go.
    All,
}

/// What goes, and what must be proved of it first, in the order they are
/// tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// What others wrote and the person viewed: this many holders.
    Viewed(u64),
    /// The person's own, only viewed here: one keeper, since there are then
    /// as many as before.
    OwnViewed,
    /// The person's own, kept here: as many other keepers as they want.
    Enough,
    /// The same, going below that number: one keeper.
    Below,
    /// The last resort: the other members of a shared space, who promised
    /// nothing.
    OnlyOthers(u64),
}

const RULES: [Rule; 7] = [
    Rule::Viewed(VERIFY),
    Rule::OwnViewed,
    Rule::Enough,
    Rule::Viewed(1),
    Rule::Below,
    Rule::OnlyOthers(VERIFY),
    Rule::OnlyOthers(1),
];

/// Who proved a piece when it was last asked about.
#[derive(Clone, Copy, Debug, Default)]
struct Proved {
    keepers: u64,
    holders: u64,
}

impl Rule {
    /// Whether it is about this piece, given what was last found of it.
    fn takes(self, i: &Item, found: Option<Proved>) -> bool {
        let could = |n: fn(Proved) -> u64| found.is_none_or(|p| n(p) > 0);
        match self {
            Rule::Viewed(v) => i.copies.is_none() && (v > 1 || could(|p| p.holders)),
            Rule::OwnViewed => i.copies.is_some() && !i.kept,
            Rule::Enough => i.copies.is_some() && i.kept,
            Rule::Below => i.copies.is_some() && i.kept && could(|p| p.keepers),
            // where no other keeper can be had
            Rule::OnlyOthers(v) => {
                i.copies.is_some()
                    && found.is_none_or(|p| p.keepers == 0)
                    && (v > 1 || could(|p| p.holders))
            }
        }
    }

    /// How many must prove it.
    fn enough(self, i: &Item) -> u64 {
        match self {
            Rule::Viewed(v) | Rule::OnlyOthers(v) => v,
            Rule::Enough => i.copies.unwrap_or(1).max(1),
            Rule::OwnViewed | Rule::Below => 1,
        }
    }

    /// Whether viewers count, and a space's other members are asked.
    fn of_anyone(self) -> bool {
        matches!(self, Rule::Viewed(_) | Rule::OnlyOthers(_))
    }
}

/// What making room came to.
#[derive(Debug, Default)]
pub(crate) struct Made {
    /// Pieces deleted, or that would be in a dry run.
    pub objects: u64,
    /// Their bytes.
    pub bytes: u64,
    /// The blobs some of whose pieces went, by their tops.
    pub tops: HashSet<Id>,
    /// Of those, the ones now below the copies wanted.
    pub below: HashSet<Id>,
    /// Of those, the ones only other members of a space hold now.
    pub only_others: HashSet<Id>,
    /// If there is still too little room: the pieces nobody proved.
    pub unproved: HashSet<Id>,
    /// The same, and no other keeper answered at all.
    pub unasked: bool,
}

/// Drops pieces until `excess` bytes are gone, or nothing more may go.
/// `items` are in the order they are to go in. In a dry run nothing is
/// locked or deleted.
pub(crate) fn make_room(
    dev: &dyn Device,
    items: &[Item],
    excess: u64,
    far: Far,
    dry_run: bool,
) -> Made {
    let mut made = Made::default();
    let mut found: Vec<Option<Proved>> = vec![None; items.len()];
    let mut done = vec![false; items.len()];
    let mut beneath: Vec<usize> = items.iter().map(|i| i.beneath).collect();
    let mut silent: HashSet<usize> = HashSet::new();
    for rule in RULES {
        if far == Far::Viewed && !matches!(rule, Rule::Viewed(VERIFY) | Rule::OwnViewed) {
            continue;
        }
        let mut waiting: VecDeque<usize> = (0..items.len())
            .filter(|i| !done[*i] && beneath[*i] == 0 && rule.takes(&items[*i], found[*i]))
            .collect();
        // indexes with nothing left beneath them, which go with it
        let mut emptied: Vec<usize> = Vec::new();
        while made.bytes < excess || !emptied.is_empty() {
            let batch = match emptied.is_empty() {
                true => next_batch(items, &mut waiting, excess - made.bytes, rule),
                false => std::mem::take(&mut emptied),
            };
            if batch.is_empty() {
                break;
            }
            for part in batch.chunks(MAX_BLOB_REQUEST) {
                let whom = whom(dev, &items[part[0]].spaces, rule, &silent);
                if whom.is_empty() {
                    continue;
                }
                let ids: Vec<Id> = part.iter().map(|i| items[*i].id).collect();
                if !dry_run {
                    dev.lock(&ids);
                }
                let mut own: HashMap<Id, Vec<u8>> = HashMap::new();
                for i in part {
                    match dev.own(&items[*i].id) {
                        Some(bytes) => drop(own.insert(items[*i].id, bytes)),
                        // no copy at all, so nothing to drop
                        None => done[*i] = true,
                    }
                }
                let proved = ask(dev, items, part, own, rule, whom, &mut silent);
                let go: Vec<usize> = part
                    .iter()
                    .copied()
                    .filter(|i| !done[*i])
                    .filter(|i| {
                        let Some(proved) = &proved else { return false };
                        let p = proved.get(&items[*i].id).copied().unwrap_or_default();
                        found[*i] = Some(p);
                        let n = if rule.of_anyone() {
                            p.holders
                        } else {
                            p.keepers
                        };
                        n >= rule.enough(&items[*i])
                    })
                    .collect();
                let going: Vec<&Item> = go.iter().map(|i| &items[*i]).collect();
                let gone = match dry_run {
                    true => going.iter().map(|i| i.id).collect(),
                    false => dev.delete(&going),
                };
                if !dry_run {
                    dev.unlock(&ids);
                }
                for i in go.into_iter().filter(|i| gone.contains(&items[*i].id)) {
                    done[i] = true;
                    let item = &items[i];
                    made.objects += 1;
                    made.bytes += item.size;
                    made.tops.insert(item.top);
                    let keepers = found[i].map_or(0, |p| p.keepers);
                    if item.kept && item.copies.is_some_and(|n| keepers < n) {
                        made.below.insert(item.top);
                    }
                    if item.copies.is_some() && keepers == 0 {
                        made.only_others.insert(item.top);
                    }
                    for &up in &item.up {
                        beneath[up] = beneath[up].saturating_sub(1);
                        if beneath[up] == 0 && !done[up] && rule.takes(&items[up], None) {
                            emptied.push(up);
                        }
                    }
                }
            }
        }
    }
    if made.bytes < excess {
        made.unasked = dev.keepers().iter().all(|w| silent.contains(w));
        let nobody = |i: &usize| !done[*i] && found[*i].is_some_and(|p| p.holders == 0);
        let left = (0..items.len()).filter(nobody);
        made.unproved = left.map(|i| items[i].id).collect();
    }
    made
}

/// The next pieces to try, enough for the room wanted. Those asked of a
/// space's members go together, a space at a time.
fn next_batch(
    items: &[Item],
    waiting: &mut VecDeque<usize>,
    wanted: u64,
    rule: Rule,
) -> Vec<usize> {
    let mut out: Vec<usize> = Vec::new();
    let mut bytes = 0;
    let mut n = 0;
    while n < waiting.len().min(8 * MAX_BLOB_REQUEST)
        && out.len() < MAX_BLOB_REQUEST
        && bytes < wanted
    {
        let i = waiting[n];
        let same = out
            .first()
            .is_none_or(|f| items[*f].spaces == items[i].spaces);
        if rule.of_anyone() && !same {
            n += 1;
            continue;
        }
        waiting.remove(n);
        bytes += items[i].size;
        out.push(i);
    }
    out
}

/// Someone to ask: their devices, and whether those may be keepers.
struct Whom {
    devices: Vec<usize>,
    keeper: bool,
}

/// Whom to ask by a rule: the person's own devices and those that store
/// for them, each a holder by itself; and, where anyone's word will do, up
/// to [`ASK`] of the spaces' other members. None where the rule is about
/// the members, and none of them is in touch.
fn whom(dev: &dyn Device, spaces: &[SpaceId], rule: Rule, silent: &HashSet<usize>) -> Vec<Whom> {
    let speaks = |w: &usize| !silent.contains(w);
    let keepers = dev.keepers();
    let mut people: Vec<Whom> = Vec::new();
    if rule.of_anyone() {
        // someone who stores for this person is asked already
        let new = |p: &Vec<usize>| !p.iter().any(|w| keepers.contains(w));
        people = dev
            .members(spaces)
            .into_iter()
            .filter(new)
            .map(|p| Whom {
                devices: p.into_iter().filter(speaks).collect(),
                keeper: false,
            })
            .filter(|p| !p.devices.is_empty())
            .take(ASK)
            .collect();
        if people.is_empty() && matches!(rule, Rule::OnlyOthers(_)) {
            return people;
        }
    }
    let keepers = keepers.into_iter().filter(speaks).map(|w| Whom {
        devices: vec![w],
        keeper: true,
    });
    keepers.chain(people).collect()
}

/// Asks them to prove the pieces of `part`, until enough have or nobody is
/// left to ask. `None` if nobody answered.
fn ask(
    dev: &dyn Device,
    items: &[Item],
    part: &[usize],
    mut own: HashMap<Id, Vec<u8>>,
    rule: Rule,
    whom: Vec<Whom>,
    silent: &mut HashSet<usize>,
) -> Option<HashMap<Id, Proved>> {
    let enough: HashMap<Id, u64> = part
        .iter()
        .map(|i| (items[*i].id, rule.enough(&items[*i])))
        .collect();
    let mut out: HashMap<Id, Proved> = HashMap::new();
    let mut heard = false;
    for w in whom {
        if own.is_empty() {
            break;
        }
        // a person counts once, whichever of their devices has it
        let mut theirs: HashMap<Id, Standing> = HashMap::new();
        for device in w.devices {
            let Some(said) = dev.prove(device, &own) else {
                silent.insert(device);
                continue;
            };
            heard = true;
            for (id, s) in said {
                let best = theirs.entry(id).or_insert(Standing::NotHeld);
                *best = s.max(*best);
            }
        }
        for (id, s) in theirs {
            let p = out.entry(id).or_default();
            p.holders += u64::from(s >= Standing::Viewer);
            p.keepers += u64::from(w.keeper && s.keeps());
        }
        let has = |p: &Proved| match rule.of_anyone() {
            true => p.holders,
            false => p.keepers,
        };
        own.retain(|id, _| out.get(id).map_or(0, has) < enough[id]);
    }
    heard.then_some(out)
}

// ---- This device ----

/// Someone's device to ask.
struct Source {
    session: Session,
    /// Whether the account says it keeps everything: then what it sends of
    /// a piece is a keeper's proof, where it is from before `prove`.
    full: bool,
}

/// The daemon as [`Device`].
struct Here<'a> {
    d: &'a Daemon,
    keepers: Vec<usize>,
    sources: std::cell::RefCell<Vec<Source>>,
    rng: std::cell::RefCell<Rng>,
}

impl<'a> Here<'a> {
    fn new(d: &'a Daemon) -> Here<'a> {
        let full: HashSet<[u8; 32]> = crate::copies::full_holder_sessions(d)
            .iter()
            .map(Session::peer_static)
            .collect();
        let own = d.own_sessions().into_iter();
        let stored = crate::stored::keepers(d).into_iter().map(|k| k.session);
        let mut seen = HashSet::new();
        let sources: Vec<Source> = own
            .chain(stored)
            .filter(|s| seen.insert(s.peer_static()))
            .map(|session| Source {
                full: full.contains(&session.peer_static()),
                session,
            })
            .collect();
        Here {
            d,
            keepers: (0..sources.len()).collect(),
            sources: sources.into(),
            rng: Rng::new().into(),
        }
    }

    /// The place of a session among the sources, added if new.
    fn source(&self, session: Session) -> usize {
        let mut all = self.sources.borrow_mut();
        let peer = session.peer_static();
        let known = all.iter().position(|s| s.session.peer_static() == peer);
        known.unwrap_or_else(|| {
            all.push(Source {
                session,
                full: false,
            });
            all.len() - 1
        })
    }
}

fn leaving(d: &Daemon) -> std::sync::MutexGuard<'_, HashSet<Id>> {
    d.leaving.lock().unwrap_or_else(|e| e.into_inner())
}

/// When a piece was last stored or read.
fn used(d: &Daemon, id: &Id) -> Option<SystemTime> {
    std::fs::symlink_metadata(d.store.path_of(id))
        .and_then(|m| m.modified())
        .ok()
}

impl Device for Here<'_> {
    fn lock(&self, ids: &[Id]) {
        leaving(self.d).extend(ids);
    }

    fn unlock(&self, ids: &[Id]) {
        let mut l = leaving(self.d);
        l.retain(|id| !ids.contains(id));
    }

    fn own(&self, id: &Id) -> Option<Vec<u8>> {
        crate::keeping::own_copy(self.d, id)
    }

    fn keepers(&self) -> Vec<usize> {
        self.keepers.clone()
    }

    fn members(&self, spaces: &[SpaceId]) -> Vec<Vec<usize>> {
        let people: HashSet<[u8; 32]> = {
            let core = self.d.core();
            let me = core.identity.as_ref().map(|i| i.id());
            spaces
                .iter()
                .filter_map(|s| core.spaces.get(s)?.space.as_ref())
                .flat_map(|sp| sp.present())
                .filter(|w| Some(*w) != me)
                .collect()
        };
        let through: Vec<([u8; 32], Session)> = spaces
            .iter()
            .flat_map(|s| self.d.member_sessions(s))
            .collect();
        let mut out: Vec<Vec<usize>> = Vec::new();
        for who in people {
            let theirs = self.d.sessions_of(&who).into_iter();
            let linked = through.iter().filter(|(w, _)| *w == who);
            let mut devices: Vec<usize> = theirs
                .chain(linked.map(|(_, s)| s.clone()))
                .map(|s| self.source(s))
                .collect();
            devices.sort();
            devices.dedup();
            if !devices.is_empty() {
                out.push(devices);
            }
        }
        self.rng.borrow_mut().shuffle(&mut out);
        out
    }

    fn prove(&self, who: usize, own: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>> {
        let (session, full) = {
            let all = self.sources.borrow();
            (all[who].session.clone(), all[who].full)
        };
        let ids: Vec<Id> = own.keys().copied().collect();
        self.d.wait_for(proved(self.d, &session, full, ids, own))
    }

    fn delete(&self, items: &[&Item]) -> HashSet<Id> {
        let d = self.d;
        // no commit runs between looking and deleting: one may store the
        // same piece again
        crate::fs::commit::without_commits(|| {
            let going: Vec<&Item> = items
                .iter()
                .copied()
                .filter(|i| used(d, &i.id).is_some_and(|t| t <= i.used))
                .collect();
            let blobs = going.iter().map(|i| i.top).filter(|t| *t != UNREACHED);
            if let Err(e) = d.keeping.let_go(blobs) {
                tracing::warn!("cannot note what is dropped: {e}");
            }
            // the mark first: a piece held without one is only viewed,
            // which is a safe thing to say if it ends here
            let kept: Vec<Id> = going.iter().filter(|i| i.kept).map(|i| i.id).collect();
            d.keeping.keep_no_more(kept.iter().copied());
            let mut gone = HashSet::new();
            for i in going {
                match d.store.delete(&i.id) {
                    Ok(_) => drop(gone.insert(i.id)),
                    Err(e) => tracing::warn!("cannot delete a piece: {e}"),
                }
            }
            if let Err(e) = d
                .keeping
                .keep(kept.into_iter().filter(|id| !gone.contains(id)))
            {
                tracing::warn!("cannot mark what is kept: {e}");
            }
            d.keeping.lost_some();
            gone
        })
    }
}

/// Has the device at the other end of `s` prove it holds these pieces.
///
/// A device from before `prove` drops the stream. What it then sends of a
/// piece, whole, is as good a proof: where the account says it keeps
/// everything (`full`), a keeper's, and else a viewer's, since it cannot
/// say what it is.
pub(crate) async fn proved(
    d: &Daemon,
    s: &Session,
    full: bool,
    ids: Vec<Id>,
    own: &HashMap<Id, Vec<u8>>,
) -> Option<HashMap<Id, Standing>> {
    let within = patience(d, s, ids.len());
    match tokio::time::timeout(within, crate::net::prove_request(s, ids.clone())).await {
        Err(_) => return None,
        Ok(Ok((nonce, reply))) => {
            let of = |id: &Id| (*id, reply.checked(&nonce, id, &own[id]));
            return Some(ids.iter().map(of).collect());
        }
        Ok(Err(e)) => {
            tracing::debug!("a device proves nothing: {e:#}");
            if s.is_closed() {
                return None;
            }
        }
    }
    let as_ = match full {
        true => Standing::Keeper,
        false => Standing::Viewer,
    };
    let mut out: HashMap<Id, Standing> = HashMap::new();
    for part in ids.chunks(16) {
        let asking = crate::net::blob_request(s, part.to_vec(), Priority::Background);
        let Ok(Ok(reply)) = tokio::time::timeout(within, asking).await else {
            break;
        };
        for item in reply.items {
            if let BlobItem::Held { id, ciphertext } = item {
                if own.contains_key(&id) && cardinal_blob::object_id(&ciphertext) == id {
                    out.insert(id, as_);
                }
            }
        }
    }
    Some(out)
}

/// How long to wait for a device to answer about `n` pieces.
pub(crate) fn patience(d: &Daemon, s: &Session, n: usize) -> Duration {
    let stats = d.blob_stats.lock().unwrap_or_else(|e| e.into_inner());
    let stats = stats.get(&s.peer_static()).copied().unwrap_or_default();
    stats.expect(n).max(PATIENCE)
}

/// What this device holds of current state that is not pinned.
pub(crate) fn held_here(d: &Daemon, min_age: Duration) -> io::Result<Held> {
    let live = crate::keeping::current(&d.core());
    let mut pinned = HashSet::new();
    for b in crate::keeping::pinned(d) {
        crate::cleanup::held_objects(&*d.store, &b, &mut pinned)?;
    }
    let others = || {
        let (roots, _) = d.core().named_blobs();
        let live = live.iter().map(|l| l.blob.id).collect();
        let here = |id: &Id| d.store.has(id).unwrap_or(true);
        d.cleanup.not_freed(roots, &live, here)
    };
    held(
        &*d.store,
        &live,
        &pinned,
        others,
        |id| d.keeping.keeps(id),
        SystemTime::now(),
        min_age,
    )
}

/// Drops from `held` until `excess` bytes are gone or nothing more may go.
pub(crate) fn drop_from(d: &Daemon, held: &Held, excess: u64, far: Far, dry_run: bool) -> Made {
    if excess == 0 {
        return Made::default();
    }
    let made = make_room(&Here::new(d), &held.items, excess, far, dry_run);
    if made.objects > 0 && !dry_run {
        tracing::info!(
            "made room: dropped {} pieces ({} bytes) that others proved they hold",
            made.objects,
            made.bytes
        );
    }
    made
}

/// What goes beyond the budget: the bytes of what may go, less it.
pub(crate) fn excess(held: &Held, budget: u64) -> u64 {
    let may_go: u64 = held.items.iter().map(|i| i.size).sum();
    may_go.saturating_sub(budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_blob::{encode_bytes, ConvergenceSecret, MemStore};
    use std::cell::{Cell, RefCell};

    const FILES: SpaceId = [1; 32];
    const FAMILY: SpaceId = [2; 32];
    use crate::keeping::COPIES;

    fn bytes_of(n: u8) -> (Id, Vec<u8>) {
        let bytes = vec![n; 100];
        (cardinal_blob::object_id(&bytes), bytes)
    }

    /// A device of the play: what it holds, and what it means to keep.
    #[derive(Clone, Default)]
    struct Dev {
        person: usize,
        held: HashMap<Id, Vec<u8>>,
        kept: HashSet<Id>,
        locked: HashSet<Id>,
        /// Answers nothing.
        away: bool,
        /// Dropping now.
        busy: bool,
    }

    impl Dev {
        fn standing(&self, id: &Id) -> Standing {
            match self.held.contains_key(id) && !self.locked.contains(id) {
                false => Standing::NotHeld,
                true if self.kept.contains(id) => Standing::Keeper,
                true => Standing::Viewer,
            }
        }
    }

    /// Several devices, that may drop in the middle of each other's.
    struct World {
        devs: RefCell<Vec<Dev>>,
        rng: RefCell<Rng>,
        /// How many drops may still begin while another is asking.
        more: Cell<u32>,
        copies: u64,
        /// Whether devices lock before they ask, and tell a viewer from a
        /// keeper: to show that both matter.
        locks: bool,
        viewers: bool,
    }

    struct Me<'a>(&'a World, usize);

    impl World {
        fn new(devs: Vec<Dev>, copies: u64) -> World {
            World {
                devs: devs.into(),
                rng: Rng::seeded(1).into(),
                more: Cell::new(0),
                copies,
                locks: true,
                viewers: true,
            }
        }

        /// The device drops all it may of what it holds.
        fn drop_all(&self, who: usize, far: Far) -> Made {
            self.drop_some(who, far, u64::MAX)
        }

        /// The device drops until `excess` bytes are gone.
        fn drop_some(&self, who: usize, far: Far, excess: u64) -> Made {
            self.devs.borrow_mut()[who].busy = true;
            let items: Vec<Item> = {
                let devs = self.devs.borrow();
                let mut ids: Vec<&Id> = devs[who].held.keys().collect();
                ids.sort();
                let item = |id: &Id| Item {
                    id: *id,
                    size: 100,
                    used: SystemTime::UNIX_EPOCH,
                    copies: (devs[who].person == 0).then_some(self.copies),
                    kept: devs[who].kept.contains(id),
                    spaces: [FAMILY].into(),
                    top: *id,
                    up: Vec::new(),
                    beneath: 0,
                };
                ids.into_iter().map(item).collect()
            };
            let made = make_room(&Me(self, who), &items, excess, far, false);
            let mut devs = self.devs.borrow_mut();
            devs[who].busy = false;
            assert!(devs[who].locked.is_empty(), "nothing stays locked");
            made
        }

        /// Perhaps another device drops now.
        fn meanwhile(&self) {
            if self.more.get() == 0 || self.rng.borrow_mut().below(2) == 0 {
                return;
            }
            let free: Vec<usize> = {
                let devs = self.devs.borrow();
                (0..devs.len()).filter(|i| !devs[*i].busy).collect()
            };
            if free.is_empty() {
                return;
            }
            self.more.set(self.more.get() - 1);
            let at = self.rng.borrow_mut().below(free.len() as u64) as usize;
            self.drop_all(free[at], Far::All);
        }

        fn standings(&self, id: &Id) -> Vec<Standing> {
            self.devs.borrow().iter().map(|d| d.standing(id)).collect()
        }
    }

    impl Device for Me<'_> {
        fn lock(&self, ids: &[Id]) {
            if self.0.locks {
                self.0.devs.borrow_mut()[self.1].locked.extend(ids);
            }
        }
        fn unlock(&self, ids: &[Id]) {
            let mut devs = self.0.devs.borrow_mut();
            devs[self.1].locked.retain(|i| !ids.contains(i));
        }
        fn own(&self, id: &Id) -> Option<Vec<u8>> {
            let bytes = self.0.devs.borrow()[self.1].held.get(id).cloned();
            bytes.filter(|b| cardinal_blob::object_id(b) == *id)
        }
        fn keepers(&self) -> Vec<usize> {
            let devs = self.0.devs.borrow();
            let mine = devs[self.1].person;
            let others = (0..devs.len()).filter(|i| *i != self.1);
            others.filter(|i| devs[*i].person == mine).collect()
        }
        fn members(&self, _: &[SpaceId]) -> Vec<Vec<usize>> {
            let devs = self.0.devs.borrow();
            let mine = devs[self.1].person;
            let mut out: Vec<Vec<usize>> = Vec::new();
            for person in (0..10).filter(|p| *p != mine) {
                let theirs = (0..devs.len()).filter(|i| devs[*i].person == person);
                out.push(theirs.collect());
            }
            out.retain(|p| !p.is_empty());
            out
        }
        fn prove(&self, who: usize, own: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>> {
            self.0.meanwhile();
            let said = {
                let devs = self.0.devs.borrow();
                let of = |(id, mine): (&Id, &Vec<u8>)| {
                    // a damaged copy proves nothing
                    let same = devs[who].held.get(id) == Some(mine);
                    let s = match devs[who].standing(id) {
                        Standing::Viewer if !self.0.viewers => Standing::Keeper,
                        s => s,
                    };
                    (*id, if same { s } else { Standing::NotHeld })
                };
                (!devs[who].away).then(|| own.iter().map(of).collect())
            };
            // the answer is on its way
            self.0.meanwhile();
            said
        }
        fn delete(&self, items: &[&Item]) -> HashSet<Id> {
            let mut devs = self.0.devs.borrow_mut();
            let me = &mut devs[self.1];
            for i in items {
                me.kept.remove(&i.id);
                me.held.remove(&i.id);
            }
            items.iter().map(|i| i.id).collect()
        }
    }

    fn dev(person: usize, held: &[u8], kept: &[u8]) -> Dev {
        Dev {
            person,
            held: held.iter().map(|n| bytes_of(*n)).collect(),
            kept: kept.iter().map(|n| bytes_of(*n).0).collect(),
            ..Dev::default()
        }
    }

    /// `blobs.md#dropping-a-chunk`, "Why the lock is enough": however the
    /// drops of several devices come between each other, each wanting to
    /// drop everything, a keeper remains of each piece that had one, and
    /// somebody has each piece at all.
    #[test]
    fn the_last_copy_never_goes_in_whatever_order_devices_drop() {
        for seed in 0..4000 {
            let mut rng = Rng::seeded(seed);
            let n = 2 + rng.below(4) as usize;
            let pieces: Vec<u8> = (0..3).collect();
            let mut devs = Vec::new();
            for i in 0..n {
                let person = if i < 2 { 0 } else { rng.below(3) as usize };
                let held: Vec<u8> = pieces
                    .iter()
                    .copied()
                    .filter(|_| i == 0 || rng.below(3) > 0)
                    .collect();
                let kept: Vec<u8> = held
                    .iter()
                    .copied()
                    .filter(|_| i == 0 || rng.below(2) == 0)
                    .collect();
                devs.push(dev(person, &held, &kept));
            }
            let w = World::new(devs, 1 + rng.below(3));
            *w.rng.borrow_mut() = Rng::seeded(seed + 1_000_000);
            w.more.set(6);
            for _ in 0..4 {
                let who = rng.below(n as u64) as usize;
                w.drop_all(who, Far::All);
            }
            for p in &pieces {
                let id = bytes_of(*p).0;
                let left = w.standings(&id);
                assert!(
                    left.iter().any(|s| *s >= Standing::Viewer),
                    "seed {seed}: nobody has piece {p}"
                );
            }
        }
    }

    /// The same among one person's devices alone, where nobody else's word
    /// is taken: a keeper of each piece remains, not only a viewer.
    #[test]
    fn a_keeper_remains_among_a_persons_own_devices() {
        assert_eq!(keepers_lost(true, true), 0);
        // the play would show it: without the lock, or were viewers taken
        // for keepers, the last one can go
        assert!(keepers_lost(false, true) > 0, "without the lock");
        assert!(keepers_lost(true, false) > 0, "with viewers counted");
    }

    /// In how many of many plays some piece was left without a keeper.
    fn keepers_lost(locks: bool, viewers: bool) -> usize {
        let mut lost = 0;
        for seed in 0..4000 {
            let mut rng = Rng::seeded(seed);
            let n = 2 + rng.below(3) as usize;
            let devs = (0..n)
                .map(|i| match i == 0 || rng.below(2) == 0 {
                    true => dev(0, &[1, 2], &[1, 2]),
                    false => dev(0, &[1, 2], &[]),
                })
                .collect();
            let mut w = World::new(devs, 1 + rng.below(3));
            (w.locks, w.viewers) = (locks, viewers);
            *w.rng.borrow_mut() = Rng::seeded(seed + 7);
            w.more.set(6);
            for _ in 0..3 {
                w.drop_all(rng.below(n as u64) as usize, Far::All);
            }
            let kept = |p| w.standings(&bytes_of(p).0).contains(&Standing::Keeper);
            lost += usize::from(!(kept(1) && kept(2)));
        }
        lost
    }

    /// One device looks after copies, as `spread.rs` does: takes up, in a
    /// random order, what fewer than the number wanted keep. With `room`
    /// it goes by [`Room`], and otherwise takes all it finds. Gives how many
    /// pieces it took.
    fn take_up(w: &World, who: usize, budget: u64, room: bool) -> u64 {
        use crate::spread::{Room, Take};
        let mut ids: Vec<Id> = {
            let devs = w.devs.borrow();
            let all: HashSet<Id> = devs.iter().flat_map(|d| d.held.keys().copied()).collect();
            all.into_iter().collect()
        };
        ids.sort_unstable();
        w.rng.borrow_mut().shuffle(&mut ids);
        let mut took = 0;
        for id in ids {
            let said = w.standings(&id);
            let keepers = said.iter().filter(|s| s.keeps()).count() as u64;
            if said[who].keeps() || keepers >= w.copies {
                continue;
            }
            let sizes = |w: &World| {
                let devs = w.devs.borrow();
                let d = &devs[who];
                Room {
                    budget,
                    held: d.held.len() as u64 * 100,
                    kept: d.kept.len() as u64 * 100,
                }
            };
            let new = if said[who] == Standing::NotHeld {
                100
            } else {
                0
            };
            if let (true, Take::InPlaceOf(over)) = (room, sizes(w).take(100, new)) {
                w.drop_some(who, Far::Viewed, over);
            }
            if room && sizes(w).take(100, new) != Take::Yes {
                break;
            }
            let mut devs = w.devs.borrow_mut();
            let from = devs.iter().find_map(|d| d.held.get(&id).cloned());
            let d = &mut devs[who];
            d.held.entry(id).or_insert(from.expect("somebody has it"));
            d.kept.insert(id);
            took += 1;
        }
        took
    }

    /// In how many of many plays small devices were still taking up and
    /// dropping, long after anything new was written.
    fn never_at_rest(room: bool) -> usize {
        let mut restless = 0;
        for seed in 0..300 {
            let mut rng = Rng::seeded(seed);
            let n = 2 + rng.below(4) as usize;
            // from far too little room to plenty
            let budgets: Vec<u64> = (0..n).map(|_| 400 + 100 * rng.below(20)).collect();
            let w = World::new((0..n).map(|_| dev(0, &[], &[])).collect(), 1 + rng.below(3));
            *w.rng.borrow_mut() = Rng::seeded(seed + 99);
            let turn = |who: usize| -> u64 {
                let held = w.devs.borrow()[who].held.len() as u64 * 100;
                let over = held.saturating_sub(budgets[who]);
                let made = match over {
                    0 => 0,
                    over => w.drop_some(who, Far::All, over).objects,
                };
                made + take_up(&w, who, budgets[who], room)
            };
            // pieces are written, and opened elsewhere, while they work
            for p in 0..20 {
                let (id, bytes) = bytes_of(p);
                let (by, viewer) = (rng.below(n as u64), rng.below(n as u64));
                {
                    let mut devs = w.devs.borrow_mut();
                    devs[by as usize].kept.insert(id);
                    for i in [by, viewer] {
                        devs[i as usize].held.insert(id, bytes.clone());
                    }
                }
                turn(rng.below(n as u64) as usize);
            }
            for _ in 0..20 * n {
                turn(rng.below(n as u64) as usize);
            }
            // then nothing moves, whoever looks
            let moved: u64 = (0..3 * n).map(|i| turn(i % n)).sum();
            restless += usize::from(moved > 0);
            for p in 0..20 {
                let left = w.standings(&bytes_of(p).0);
                assert!(
                    left.contains(&Standing::Keeper),
                    "seed {seed}: nobody keeps piece {p}"
                );
            }
        }
        restless
    }

    /// `blobs.md#taking-up-copies`, "must not chase each other": once
    /// nothing new is written, small devices come to rest, whatever there is
    /// room for.
    #[test]
    fn taking_up_and_dropping_do_not_chase_each_other() {
        assert_eq!(never_at_rest(true), 0);
        // the play would show it: a device that took up whatever is short,
        // whatever its room, would drop it again, and so for ever
        assert!(never_at_rest(false) > 0, "without the rule for room");
    }

    /// Two devices of a person's, each with a copy, drop the same file at
    /// once: each has locked it when the other asks, so neither does.
    #[test]
    fn two_that_drop_at_once_both_keep_it() {
        struct Both<'a>(&'a World, usize);
        impl Device for Both<'_> {
            fn lock(&self, ids: &[Id]) {
                // both lock before either asks
                self.0.devs.borrow_mut()[0].locked.extend(ids);
                self.0.devs.borrow_mut()[1].locked.extend(ids);
            }
            fn unlock(&self, ids: &[Id]) {
                Me(self.0, self.1).unlock(ids)
            }
            fn own(&self, id: &Id) -> Option<Vec<u8>> {
                Me(self.0, self.1).own(id)
            }
            fn keepers(&self) -> Vec<usize> {
                Me(self.0, self.1).keepers()
            }
            fn members(&self, _: &[SpaceId]) -> Vec<Vec<usize>> {
                Vec::new()
            }
            fn prove(&self, w: usize, o: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>> {
                Me(self.0, self.1).prove(w, o)
            }
            fn delete(&self, items: &[&Item]) -> HashSet<Id> {
                Me(self.0, self.1).delete(items)
            }
        }
        let w = World::new(vec![dev(0, &[1], &[1]), dev(0, &[1], &[1])], 1);
        let item = Item {
            id: bytes_of(1).0,
            size: 100,
            used: SystemTime::UNIX_EPOCH,
            copies: Some(1),
            kept: true,
            spaces: [FILES].into(),
            top: bytes_of(1).0,
            up: Vec::new(),
            beneath: 0,
        };
        for who in [0, 1] {
            let made = make_room(
                &Both(&w, who),
                std::slice::from_ref(&item),
                100,
                Far::All,
                false,
            );
            assert_eq!(made.objects, 0);
            assert!(made.unproved.contains(&item.id), "and it says so");
            assert!(!made.unasked);
        }
        w.devs
            .borrow_mut()
            .iter_mut()
            .for_each(|d| d.locked.clear());
        assert_eq!(w.standings(&item.id), [Standing::Keeper; 2]);
        // one after the other, one of them goes
        assert_eq!(w.drop_all(0, Far::All).objects, 1);
        assert_eq!(w.drop_all(1, Far::All).objects, 0);
    }

    /// Who counts: not a viewer, not a damaged copy, not one that is
    /// silent.
    #[test]
    fn only_a_whole_copy_of_a_keepers_counts() {
        let id = bytes_of(1).0;
        let two = |other: Dev| World::new(vec![dev(0, &[1], &[1]), other], 1);
        assert_eq!(two(dev(0, &[1], &[])).drop_all(0, Far::All).objects, 0);
        assert_eq!(two(dev(0, &[], &[])).drop_all(0, Far::All).objects, 0);
        let mut damaged = dev(0, &[1], &[1]);
        damaged.held.insert(id, b"something else".to_vec());
        assert_eq!(two(damaged).drop_all(0, Far::All).objects, 0);
        let mut away = dev(0, &[1], &[1]);
        away.away = true;
        let made = two(away).drop_all(0, Far::All);
        assert_eq!((made.objects, made.unasked), (0, true));
        assert!(made.unproved.is_empty(), "not known to be here alone");
        assert_eq!(two(dev(0, &[1], &[1])).drop_all(0, Far::All).objects, 1);
        // a viewer drops on the word of one keeper, whatever is wanted
        let w = World::new(vec![dev(0, &[1], &[]), dev(0, &[1], &[1])], 3);
        let made = w.drop_all(0, Far::Viewed);
        assert_eq!((made.objects, made.below.len()), (1, 0));
    }

    /// Below the number wanted a device goes only when it must, and says of
    /// what.
    #[test]
    fn it_goes_below_the_number_wanted_only_when_short() {
        // piece 1 is on two others, piece 2 on one
        let w = World::new(
            vec![
                dev(0, &[1, 2], &[1, 2]),
                dev(0, &[1, 2], &[1, 2]),
                dev(0, &[1], &[1]),
            ],
            2,
        );
        assert_eq!(w.drop_all(0, Far::Viewed).objects, 0, "both are kept");
        let made = w.drop_all(0, Far::All);
        assert_eq!(made.objects, 2);
        let two = bytes_of(2).0;
        assert_eq!(made.below, HashSet::from([two]));
        assert!(made.only_others.is_empty());
    }

    /// `blobs.md#what-a-person-viewed`: of what others wrote, two holders
    /// are wanted, keepers or viewers, then one; and without any it stays.
    #[test]
    fn what_was_viewed_goes_once_others_have_it() {
        // person 1 views; 2 and 3 view the same
        let w = World::new(
            vec![
                dev(1, &[1, 2, 3], &[]),
                dev(2, &[1, 2], &[]),
                dev(3, &[1], &[]),
            ],
            2,
        );
        let made = w.drop_all(0, Far::Viewed);
        assert_eq!(made.tops, HashSet::from([bytes_of(1).0]));
        let made = w.drop_all(0, Far::All);
        assert_eq!(made.tops, HashSet::from([bytes_of(2).0]), "then one");
        assert_eq!(made.unproved, HashSet::from([bytes_of(3).0]));
    }

    /// The last resort: someone with one device drops what only the other
    /// members of a shared space hold, and is told so.
    #[test]
    fn a_member_too_small_leans_on_the_others() {
        let w = World::new(
            vec![
                dev(0, &[1, 2], &[1, 2]),
                dev(1, &[1], &[]),
                dev(2, &[1], &[]),
            ],
            2,
        );
        let made = w.drop_all(0, Far::All);
        assert_eq!(made.only_others, HashSet::from([bytes_of(1).0]));
        assert_eq!(made.unproved, HashSet::from([bytes_of(2).0]), "it stays");
        assert_eq!(w.standings(&bytes_of(2).0)[0], Standing::Keeper);
    }

    fn data(len: usize, seed: u64) -> Vec<u8> {
        let mut r = Rng::seeded(seed);
        (0..len).map(|_| r.below(256) as u8).collect()
    }

    fn live(blob: BlobRef, copies: Option<u64>, space: SpaceId) -> Live {
        Live {
            blob,
            copies,
            here: false,
            spaces: vec![space],
        }
    }

    /// What may go is current, unpinned, and not lately used; and an index
    /// goes after what it names, so that nothing is left here that nobody
    /// knows the name of.
    /// A device with a store of its own, that two others have all of.
    struct Watching(MemStore);

    impl Device for Watching {
        fn lock(&self, _: &[Id]) {}
        fn unlock(&self, _: &[Id]) {}
        fn own(&self, id: &Id) -> Option<Vec<u8>> {
            self.0.get(id).unwrap()
        }
        fn keepers(&self) -> Vec<usize> {
            vec![0, 1]
        }
        fn members(&self, _: &[SpaceId]) -> Vec<Vec<usize>> {
            Vec::new()
        }
        fn prove(&self, _: usize, o: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>> {
            Some(o.keys().map(|i| (*i, Standing::Keeper)).collect())
        }
        fn delete(&self, items: &[&Item]) -> HashSet<Id> {
            items.iter().for_each(|i| {
                self.0.delete(&i.id).unwrap();
            });
            items.iter().map(|i| i.id).collect()
        }
    }

    /// Watches one film after another through `dev`, front to back, so that
    /// its index is what was read least lately, and makes room after each.
    /// Gives what the store holds each time.
    fn watch_films(dev: &Watching, budget: u64, kept: bool) -> Vec<u64> {
        let secret = ConvergenceSecret::from_epoch_key(&[7u8; 32]);
        let later = SystemTime::now() + Duration::from_secs(7200);
        let mut films = Vec::new();
        let mut out = Vec::new();
        for n in 0..4 {
            let film = encode_bytes(&data(6 << 20, 100 + n), &secret, &dev.0).unwrap();
            films.push(live(film, kept.then_some(2), FILES));
            let none = cardinal_blob::NoFetch;
            let mut rd = cardinal_blob::BlobReader::new(&dev.0, &none, film);
            for at in (0..6 << 20).step_by(128 << 10) {
                rd.read_range(at, 128 << 10).unwrap();
            }
            let hour = Duration::from_secs(3600);
            let pinned = HashSet::new();
            let look = || held(&dev.0, &films, &pinned, Vec::new, |_| kept, later, hour).unwrap();
            let h = look();
            assert_eq!(h.bytes, dev.0.usage().bytes, "all of it is counted");
            make_room(dev, &h.items, excess(&h, budget), Far::All, false);
            assert!(look().unreached.is_empty(), "an index went too early");
            out.push(dev.0.usage().bytes);
        }
        out
    }

    /// A device that keeps files on demand stays within its budget however
    /// many films are watched on it. It used to drop a film's index first,
    /// being read first, and then neither counted nor dropped the film
    /// (review of 2026-12-21, finding 10).
    #[test]
    fn a_device_stays_within_its_budget_film_after_film() {
        for kept in [false, true] {
            let budget = 4 << 20;
            let held = watch_films(&Watching(MemStore::new()), budget, kept);
            assert!(
                held.iter().all(|b| *b <= budget && *b > budget / 2),
                "{held:?}"
            );
        }
    }

    /// What such a device already holds of films whose index is gone counts
    /// against its budget, and goes once others prove it.
    #[test]
    fn pieces_nothing_reaches_are_counted_and_may_go() {
        let dev = Watching(MemStore::new());
        let secret = ConvergenceSecret::from_epoch_key(&[7u8; 32]);
        let film = encode_bytes(&data(6 << 20, 1), &secret, &dev.0).unwrap();
        let old = encode_bytes(&data(1 << 20, 2), &secret, &dev.0).unwrap();
        dev.0.delete(&film.id).unwrap();
        let all = [live(film, None, FAMILY)];
        let hour = Duration::from_secs(3600);
        let look = |now| {
            let (pinned, others) = (HashSet::new(), || vec![old]);
            held(&dev.0, &all, &pinned, others, |_| false, now, hour).unwrap()
        };
        let young = look(SystemTime::now());
        assert!(young.bytes >= 6 << 20 && young.items.is_empty());
        let later = SystemTime::now() + 2 * hour;
        let h = look(later);
        // an old version's pieces go by their own rule
        let mut of_old = HashSet::new();
        crate::cleanup::held_objects(&dev.0, &old, &mut of_old).unwrap();
        assert!(h.items.iter().all(|i| !of_old.contains(&i.id)));
        assert_eq!(h.unreached.len(), h.items.len());
        assert!(h.items.iter().all(|i| i.kept && i.copies == Some(COPIES)));
        make_room(&dev, &h.items, excess(&h, 2 << 20), Far::All, false);
        assert!(look(later).bytes <= 2 << 20);
        assert!(of_old.iter().all(|id| dev.0.has(id).unwrap()));
    }

    #[test]
    fn what_may_go_is_unpinned_and_an_index_goes_last() {
        let store = MemStore::new();
        let secret = ConvergenceSecret::from_epoch_key(&[7u8; 32]);
        let pin = encode_bytes(&data(1 << 20, 5), &secret, &store).unwrap();
        let other = encode_bytes(&data(2 << 20, 6), &secret, &store).unwrap();
        let mut pinned = HashSet::new();
        crate::cleanup::held_objects(&store, &pin, &mut pinned).unwrap();
        let all = [live(pin, Some(2), FILES), live(other, None, FAMILY)];
        let hour = Duration::from_secs(3600);
        let now = SystemTime::now();
        let look = |now| held(&store, &all, &pinned, Vec::new, |_| false, now, hour).unwrap();
        let young = look(now);
        assert!(young.items.is_empty(), "stored just now");
        assert!(young.bytes > 2 << 20, "but it takes room");
        let h = look(now + 2 * hour);
        assert_eq!((h.bytes, h.kept), (young.bytes, 0));
        assert_eq!(excess(&h, 1 << 20), h.bytes - (1 << 20));
        assert!(h.items.iter().all(|i| !pinned.contains(&i.id)));
        assert!(h.items.iter().all(|i| i.copies.is_none()));

        struct One<'a>(&'a MemStore, RefCell<Vec<Id>>);
        impl Device for One<'_> {
            fn lock(&self, _: &[Id]) {}
            fn unlock(&self, _: &[Id]) {}
            fn own(&self, id: &Id) -> Option<Vec<u8>> {
                self.0.get(id).unwrap()
            }
            fn keepers(&self) -> Vec<usize> {
                vec![0, 1]
            }
            fn members(&self, _: &[SpaceId]) -> Vec<Vec<usize>> {
                Vec::new()
            }
            fn prove(&self, _: usize, o: &HashMap<Id, Vec<u8>>) -> Option<HashMap<Id, Standing>> {
                Some(o.keys().map(|i| (*i, Standing::Keeper)).collect())
            }
            fn delete(&self, items: &[&Item]) -> HashSet<Id> {
                items.iter().for_each(|i| {
                    self.0.delete(&i.id).unwrap();
                    self.1.borrow_mut().push(i.id);
                });
                items.iter().map(|i| i.id).collect()
            }
        }
        let dev = One(&store, RefCell::default());
        // some of it: no more than the room wanted, and not the index
        let made = make_room(&dev, &h.items, 512 << 10, Far::All, false);
        assert!(made.bytes >= 512 << 10 && made.bytes < 1 << 20, "{made:?}");
        assert!(store.has(&other.id).unwrap());
        // all of it: the index with the last of what is beneath
        let h = look(now + 2 * hour);
        let made = make_room(&dev, &h.items, h.bytes, Far::All, false);
        assert_eq!(made.bytes, h.bytes);
        assert_eq!(dev.1.borrow().last(), Some(&other.id));
        assert_eq!(store.list().unwrap().len(), pinned.len());
    }

    /// Of a piece in two blobs, the person's own counts, and the larger
    /// number of copies.
    #[test]
    fn a_shared_piece_is_taken_for_the_most_it_is() {
        let store = MemStore::new();
        let secret = ConvergenceSecret::from_epoch_key(&[7u8; 32]);
        let b = encode_bytes(&data(300, 1), &secret, &store).unwrap();
        let all = [
            live(b, None, FAMILY),
            live(b, Some(2), FILES),
            live(b, Some(3), FILES),
        ];
        let later = SystemTime::now() + Duration::from_secs(10);
        let h = held(
            &store,
            &all,
            &HashSet::new(),
            Vec::new,
            |_| true,
            later,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(h.items.len(), 1);
        assert_eq!((h.items[0].copies, h.items[0].kept), (Some(3), true));
        assert_eq!(h.kept, h.bytes);
    }
}
