//! The person's card, and their contacts' (`basics/card.md`, D371): the
//! name and the picture a person gives everyone who is their contact.
//!
//! **What it is** is one node of the account, so every device of the
//! person's has it. [`set_picture`] and `me` (`names.rs`) write it, never
//! where it already says so.
//!
//! **Giving it** ([`give_next`]) is looking for a contact whose copy is
//! older than it and writing it there, in the space the two share alone,
//! one contact at a time, in no order, with a while between: so a contact
//! made later gets it, one whose relationship moved, and one written to by
//! a device that was off, all the same way; and nothing on the wire shows
//! a person writing to all of their contacts at one moment. The device it
//! was chosen on does it; the person's others only what it left undone.
//!
//! **Who gets none** is everyone [`gets`] does not say: someone refused, a
//! recovery's helper or guardian, and whoever was invited by another name
//! than the person goes by, since a card would tell them that name. Of the
//! services this device runs for its person's personas, none gives a card
//! or takes one.
//!
//! **Taking a contact's** ([`take`]): the name goes to the contact's record
//! as the one they suggest (field 12), never over the person's own; the
//! picture is fetched, looked at ([`picture::read`]), and kept as a file for
//! windows to open, shown where the person has set none of their own.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use cardinal_blob::{encode_bytes, BlobReader, Fetch, NoFetch};
use cardinal_link::Priority;
use cardinal_space::account::{self, ContactRecord};
use cardinal_space::card::{name_ok, Card};
use cardinal_space::entry::{NodeKind, SpaceOpBody};
use cardinal_space::files::BlobRef;
use cardinal_space::{picture, SpaceId, State};

use crate::api;
use crate::copies::Rng;
use crate::core::{now_ms, Core, Heard};
use crate::daemon::Daemon;
use crate::fetch::{blob_ref, Fetcher};

/// How long the person's other devices leave a choice to the device it was
/// made on, before they give what it did not.
const LEFT_TO_ANOTHER_MS: u64 = 10 * 60 * 1000;

/// How soon a contact's next name or picture is taken after one was.
const TAKEN_EVERY: Duration = Duration::from_secs(60);

/// Between one contact and the next: at least this long, and up to
/// [`BETWEEN_MOST`].
const BETWEEN_LEAST: Duration = Duration::from_secs(5);
const BETWEEN_MOST: Duration = Duration::from_secs(25);

/// What this device has of the cards, as files.
#[derive(Default)]
pub struct Cards {
    /// The picture each contact who gives one gives, by their identity:
    /// its file, once it is here.
    theirs: Mutex<HashMap<[u8; 32], Option<PathBuf>>>,
}

impl Cards {
    fn theirs(&self) -> MutexGuard<'_, HashMap<[u8; 32], Option<PathBuf>>> {
        self.theirs.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The picture a contact gives of themselves, where it is here. Takes no
/// lock of the core's: lists of contacts ask while they hold it.
pub fn given(d: &Daemon, c: &ContactRecord) -> Option<PathBuf> {
    if c.refused || c.recovery_of.is_some() {
        return None;
    }
    d.cards.theirs().get(&c.identity).cloned().flatten()
}

/// Whether a contact gives a picture of themselves, here or not yet, and
/// whatever this person shows for them. Takes no lock of the core's, as
/// [`given`].
pub fn gives(d: &Daemon, c: &ContactRecord) -> bool {
    !c.refused && c.recovery_of.is_none() && d.cards.theirs().contains_key(&c.identity)
}

fn dir(d: &Daemon) -> PathBuf {
    d.paths.pictures().join("cards")
}

/// The file a picture is in, if it is here.
fn file(d: &Daemon, b: &BlobRef) -> Option<PathBuf> {
    let base = dir(d).join(hex::encode(b.id));
    let mut all = ["jpg", "png"].iter().map(|e| base.with_extension(e));
    all.find(|p| p.is_file())
}

/// Writes the picture in `sent` to its file; `None` where it is not one a
/// card holds. Two may want the same one at once, a window that asks and
/// the pass that takes in cards: each writes a file of its own beside it,
/// and the last to be done stays, whole.
fn keep_file(d: &Daemon, b: &BlobRef, sent: &[u8]) -> anyhow::Result<Option<PathBuf>> {
    let Some((kind, bytes)) = picture::read(sent) else {
        return Ok(None);
    };
    let dir = dir(d);
    std::fs::create_dir_all(&dir)?;
    let base = dir.join(hex::encode(b.id));
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let n = WRITES.fetch_add(1, Ordering::Relaxed);
    let part = base.with_extension(format!("{n}.part"));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&part)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let to = base.with_extension(match kind {
        picture::Kind::Jpeg => "jpg",
        picture::Kind::Png => "png",
    });
    std::fs::rename(&part, &to)?;
    Ok(Some(to))
}

/// The bytes of a card's picture, those not here from whom `fetch` asks.
fn bytes_of<F: Fetch>(d: &Daemon, b: &BlobRef, fetch: &F) -> anyhow::Result<Vec<u8>> {
    let mut r = BlobReader::new(&*d.store, fetch, blob_ref(b));
    Ok(r.read_range(0, picture::SENT_BYTES)?)
}

// ---- What the person's card says ----

/// The person's card as their account says it now: the name they go by,
/// and the picture they chose. `None` where they chose neither since the
/// account began.
pub fn mine(core: &Core) -> Option<Card> {
    let sp = core.account()?.space.as_ref()?;
    let kept = Card::own(sp.state());
    let node = account::self_node(sp.state()).and_then(|(n, _)| sp.state().node(&n));
    let named = node.and_then(|n| n.values(1).last());
    let name = core.self_name().filter(|n| name_ok(n));
    let named_at = named.and_then(|v| sp.entry(&v.entry)?.time());
    match kept {
        Some(k) if k.name == name => Some(k),
        // a device from before cards changed the name alone
        Some(k) => Some(Card {
            name,
            picture: k.picture,
            chosen: named_at.unwrap_or(0).max(k.chosen + 1),
        }),
        None => Some(Card {
            name: Some(name?),
            picture: None,
            chosen: named_at?,
        }),
    }
}

/// The ops that make the person's card in their account say `name` and
/// `picture`, chosen now, and after what was chosen before.
pub(crate) fn choose(
    core: &Core,
    name: Option<String>,
    picture: Option<BlobRef>,
) -> Vec<cardinal_space::SpaceOp> {
    let Some(sp) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    let before = mine(core).map_or(0, |c| c.chosen + 1);
    let card = Card {
        name: name.filter(|n| name_ok(n)),
        picture,
        chosen: now_ms().max(before),
    };
    card.keep(sp.state())
}

/// `my-picture`: the picture the person gives their contacts, as a file on
/// this device; and with `from`, a file, sets it, or where that is empty
/// takes it away.
pub async fn my_picture(
    d: &Arc<Daemon>,
    from: Option<&str>,
) -> anyhow::Result<api::MyPictureReply> {
    let Some(from) = from else {
        let d = d.clone();
        return tokio::task::spawn_blocking(move || shown(&d)).await?;
    };
    let acc = (d.core().account_id())
        .ok_or_else(|| anyhow::anyhow!("the account space is not here yet"))?;
    let bytes = match from.trim() {
        "" => None,
        from => Some(read_file(d, from).await?),
    };
    let d = d.clone();
    tokio::task::spawn_blocking(move || {
        let new = match bytes {
            None => None,
            Some(b) => {
                let sent = picture::to_send(&b).map_err(|e| anyhow::anyhow!(e))?;
                let was = mine(&d.core()).and_then(|c| c.picture);
                let same = |w: &BlobRef| bytes_of(&d, w, &NoFetch).is_ok_and(|x| x == sent);
                if was.as_ref().is_some_and(same) {
                    return shown(&d);
                }
                let r = encode_bytes(&sent, &crate::apps::secret(&d, &acc)?, &*d.store)?;
                let r = BlobRef::from_record(&r.to_record());
                Some(r.ok_or_else(|| anyhow::anyhow!("it could not be stored"))?)
            }
        };
        d.write_and_push_with(&acc, |core| {
            if mine(core).and_then(|c| c.picture) == new {
                return Ok(None);
            }
            Ok(Some(choose(core, core.self_name(), new)))
        })?;
        shown(&d)
    })
    .await?
}

/// The person's own picture, as a window is given it.
fn shown(d: &Arc<Daemon>) -> anyhow::Result<api::MyPictureReply> {
    let Some(b) = mine(&d.core()).and_then(|c| c.picture) else {
        return Ok(api::MyPictureReply { picture: None });
    };
    let path = match file(d, &b) {
        Some(p) => Some(p),
        // one chosen on another device, which the store may not hold yet
        None => match bytes_of(d, &b, &NoFetch) {
            Ok(sent) => keep_file(d, &b, &sent)?,
            Err(_) => None,
        },
    };
    Ok(api::MyPictureReply {
        picture: path.map(|p| p.display().to_string()),
    })
}

/// The bytes of a picture the person gave: a file of the one folder, or one
/// on this device's disk.
async fn read_file(d: &Arc<Daemon>, from: &str) -> anyhow::Result<Vec<u8>> {
    let (path, saved) = crate::names::file_to_read(d, from).await?;
    let read = std::fs::metadata(&path)
        .map_err(anyhow::Error::from)
        .and_then(|m| {
            anyhow::ensure!(
                m.len() <= crate::names::PICTURE_AT_MOST,
                "that file is too big for a picture"
            );
            Ok(std::fs::read(&path)?)
        });
    if saved {
        let _ = std::fs::remove_file(&path);
    }
    read
}

// ---- Giving it to the person's contacts ----

/// The names the person has gone by, as far as the account tells, and those
/// of their devices, which an account from before the self node gave in
/// place of one.
fn names_gone_by(d: &Daemon, sp: &cardinal_space::Space) -> HashSet<String> {
    let st = sp.state();
    let node = account::self_node(st).map(|(n, _)| n);
    let mut out: HashSet<String> = account::devices(st).into_iter().map(|x| x.name).collect();
    out.insert(d.config().name.clone());
    let before = sp.initial_state().and_then(account::self_node);
    out.extend(before.map(|(_, n)| n));
    out.extend(account::self_node(st).map(|(_, n)| n));
    for e in st.applied().iter().filter_map(|id| sp.entry(id)) {
        for op in e.ops() {
            let name = match op.body() {
                SpaceOpBody::Create { kind, fields, .. }
                    if *kind == NodeKind::Uint(account::SELF) =>
                {
                    fields.get(1)
                }
                SpaceOpBody::Set {
                    node: n,
                    key: 1,
                    value,
                    ..
                } if Some(*n) == node => value.as_ref(),
                _ => None,
            };
            out.extend(name.and_then(|v| v.as_text()).map(str::to_owned));
        }
    }
    out
}

/// The contacts invited by a name the person never went by: they chose to
/// be someone else to them. An invitation carried over from an earlier
/// account does not say what the person was called then, and counts for
/// nothing here.
fn invited_as_another(d: &Daemon, sp: &cardinal_space::Space) -> HashSet<[u8; 32]> {
    let st = sp.state();
    let mut gone_by = None;
    let mut out = HashSet::new();
    for i in account::invitations(st) {
        if i.used == 0 || sp.entry(&i.entry).is_none() {
            continue;
        }
        let Ok(name) = i.invitation.text(7) else {
            continue;
        };
        if gone_by
            .get_or_insert_with(|| names_gone_by(d, sp))
            .contains(name)
        {
            continue;
        }
        let uses = st.children(&i.node).into_iter();
        let uses = uses.filter(|u| u.kind == NodeKind::Uint(account::INVITATION_USE));
        out.extend(uses.filter_map(|u| <[u8; 32]>::try_from(u.field(1)?.as_bytes()?).ok()));
    }
    out
}

fn state<'a>(core: &'a Core, space: &SpaceId) -> Option<&'a State> {
    let sp = core.spaces.get(space).and_then(|h| h.space.as_ref())?;
    Some(sp.state())
}

/// The card `who` gave in a relationship: in the space it is in now, or
/// else in the last one it moved from that has one. And whether it is the
/// one it is in now.
fn card_in(core: &Core, space: &SpaceId, who: &[u8; 32]) -> Option<(Card, bool)> {
    if let Some(c) = state(core, space).and_then(|s| Card::by(s, who)) {
        return Some((c, true));
    }
    let before = core.moved_from(space).into_iter().rev();
    let mut before = before.filter_map(|(old, _)| Card::by(state(core, &old)?, who));
    before.next().map(|c| (c, false))
}

/// Whether the person's card, `card`, goes to `c`, apart from whether they
/// have it: they are a contact, not refused, whose space with the person is
/// open to be written in.
fn gets(core: &Core, all: &[ContactRecord], c: &ContactRecord) -> bool {
    let open = || {
        let me = core.me()?;
        let sp = core.spaces.get(&c.space).and_then(|h| h.space.as_ref())?;
        let sound = sp.profile() == cardinal_space::Profile::RELATIONSHIP
            && !sp.ended()
            && !sp.has_left(&me)
            && !sp.has_left(&c.identity)
            && sp.role_of(&me)? >= cardinal_space::group::WRITER;
        Some(sound)
    };
    c.recovery_of.is_none() && !account::refused(all, &c.identity) && open().unwrap_or(false)
}

/// Whether `c` has yet to be given `card`. A name alone goes only to those
/// who met the person by another: the rest have it.
fn lacks(core: &Core, me: &[u8; 32], c: &ContactRecord, card: &Card) -> bool {
    match card_in(core, &c.space, me) {
        Some((has, true)) => has.chosen < card.chosen,
        Some((had, false)) => card.picture.is_some() || had.chosen < card.chosen,
        None => {
            card.picture.is_some() || core.contact_since(c).is_some_and(|met| met < card.chosen)
        }
    }
}

/// Whether this device is the one to give `c` the card now: what makes it
/// due (the choice, or the contact, or the move of the relationship)
/// was written here, or was left undone by the device it was written on.
fn is_ours(d: &Daemon, core: &Core, c: &ContactRecord, now: u64) -> bool {
    let Some(sp) = core.account().and_then(|a| a.space.as_ref()) else {
        return false;
    };
    let st = sp.state();
    let named = NodeKind::Named(cardinal_space::card::kind());
    let top = st.children(&cardinal_space::state::ROOT).into_iter();
    let mut why: Vec<_> = top
        .filter(|n| n.kind == named && !n.gone())
        .map(|n| n.created_in)
        .collect();
    let node = account::self_node(st).and_then(|(n, _)| st.node(&n));
    why.extend(node.iter().flat_map(|n| n.values(1)).map(|v| v.entry));
    let contact = st.node(&c.node);
    let moved = contact
        .iter()
        .flat_map(|n| n.values(account::CONTACT_SPACE));
    why.extend(moved.map(|v| v.entry));
    let last = why
        .into_iter()
        .filter_map(|e| Some((sp.entry(&e)?.time()?, e)))
        .max();
    let Some((at, e)) = last else { return true };
    sp.device_of_id(&e) == Some(d.keys.key()) || now >= at.saturating_add(left_to_another())
}

/// [`LEFT_TO_ANOTHER_MS`], or `CARDINAL2_TEST_CARD_LEFT_MS` for tests.
fn left_to_another() -> u64 {
    test_ms("CARDINAL2_TEST_CARD_LEFT_MS").unwrap_or(LEFT_TO_ANOTHER_MS)
}

/// The relationships that have yet to be given the person's card, by this
/// device and now, with the card.
fn waiting(d: &Daemon, now: u64) -> Option<(Card, Vec<ContactRecord>)> {
    let core = d.core();
    if core.writes_wait().is_some() {
        return None;
    }
    let card = mine(&core)?;
    let me = core.me()?;
    let all = core.contacts();
    let mut out: Vec<ContactRecord> = Vec::new();
    for c in &all {
        if gets(&core, &all, c)
            && lacks(&core, &me, c, &card)
            && !out.iter().any(|o| o.space == c.space)
            && is_ours(d, &core, c, now)
        {
            out.push(c.clone());
        }
    }
    if !out.is_empty() {
        let acc = core.account()?.space.as_ref()?;
        let another = invited_as_another(d, acc);
        out.retain(|c| !another.contains(&c.identity));
    }
    Some((card, out))
}

/// Gives the person's card to one contact who has yet to get it, whichever
/// comes to hand. Says whether there was one.
pub async fn give_next(d: &Arc<Daemon>, now: u64) -> anyhow::Result<bool> {
    let Some((card, mut left)) = waiting(d, now) else {
        return Ok(false);
    };
    if left.is_empty() {
        return Ok(false);
    }
    let c = left.swap_remove(Rng::new().below(left.len() as u64) as usize);
    let dd = d.clone();
    tokio::task::spawn_blocking(move || {
        let d = &dd;
        let picture = match &card.picture {
            None => None,
            Some(b) => {
                let sent = bytes_of(d, b, &Fetcher::new(d, Priority::Background))?;
                let key = crate::apps::secret(d, &c.space)?;
                let r = encode_bytes(&sent, &key, &*d.store)?;
                BlobRef::from_record(&r.to_record())
            }
        };
        let to_them = Card {
            picture,
            ..card.clone()
        };
        d.write_and_push_with(&c.space, |core| {
            // what was so when it was picked may be no longer
            let all = core.contacts();
            let me = core.me();
            let still = me.filter(|me| {
                mine(core).as_ref() == Some(&card)
                    && gets(core, &all, &c)
                    && lacks(core, me, &c, &card)
            });
            let st = state(core, &c.space);
            Ok(still.zip(st).map(|(me, st)| to_them.give(st, &me)))
        })?;
        anyhow::Ok(true)
    })
    .await?
}

/// How long until the next contact is given the card.
fn a_while(rng: &mut Rng) -> Duration {
    let most = match test_pace() {
        Some(ms) => return Duration::from_millis(ms),
        None => (BETWEEN_MOST - BETWEEN_LEAST).as_millis() as u64,
    };
    BETWEEN_LEAST + Duration::from_millis(rng.below(most + 1))
}

/// `CARDINAL2_TEST_CARD_MS`: how long tests wait between two contacts.
fn test_pace() -> Option<u64> {
    test_ms("CARDINAL2_TEST_CARD_MS")
}

fn test_ms(name: &str) -> Option<u64> {
    let set = cfg!(debug_assertions).then(|| std::env::var(name).ok())?;
    set?.parse().ok()
}

// ---- Taking theirs ----

/// What this device remembers while it runs of taking contacts' cards.
#[derive(Default)]
pub struct Taking {
    backoff: crate::names::Backoff,
    /// Pictures that are none a card holds, which are not asked for again.
    bad: HashSet<[u8; 32]>,
    /// When a contact's name, and their picture, were last taken.
    named: HashMap<[u8; 32], Instant>,
    pictured: HashMap<[u8; 32], Instant>,
    /// Who was in touch the last time: someone who comes back is asked at
    /// once for what could not be had without them.
    near: HashSet<[u8; 32]>,
}

fn may(last: &HashMap<[u8; 32], Instant>, who: &[u8; 32], now: Instant) -> bool {
    let every = match test_pace() {
        Some(ms) => Duration::from_millis(ms),
        None => TAKEN_EVERY,
    };
    last.get(who).is_none_or(|at| now >= *at + every)
}

/// Brings what this device shows of the person's contacts level with the
/// cards they give. Says whether anything shown changed.
pub async fn take(d: &Arc<Daemon>, t: &mut Taking) -> bool {
    let now = Instant::now();
    let (cards, mine) = {
        let core = d.core();
        let all = core.contacts();
        let mut seen = HashSet::new();
        let cards: Vec<([u8; 32], Card)> = all
            .iter()
            .filter(|c| c.recovery_of.is_none() && !account::refused(&all, &c.identity))
            .filter(|c| seen.insert(c.identity))
            .filter_map(|c| Some((c.identity, card_in(&core, &c.space, &c.identity)?.0)))
            .collect();
        (cards, mine(&core).and_then(|c| c.picture))
    };
    for (who, card) in &cards {
        let Some(name) = &card.name else { continue };
        if may(&t.named, who, now) && take_name(d, who, name) {
            t.named.insert(*who, now);
        }
    }
    let near = d.people_in_touch();
    let mut changed = false;
    let mut keep: HashSet<PathBuf> = HashSet::new();
    let mut have: HashSet<[u8; 32]> = HashSet::new();
    for (who, card) in cards {
        let Some(b) = card.picture.filter(|b| !t.bad.contains(&b.id)) else {
            continue;
        };
        let mut here = file(d, &b);
        if here.is_none() {
            if near.contains(&who) && !t.near.contains(&who) {
                t.backoff.got(&b.id);
            }
            if may(&t.pictured, &who, now) && t.backoff.due(&b.id, now) {
                let (dd, one) = (d.clone(), b.clone());
                let got = tokio::task::spawn_blocking(move || {
                    let fetch = Fetcher::from_contact(&dd, Priority::Interactive, who);
                    let sent = bytes_of(&dd, &one, &fetch)?;
                    keep_file(&dd, &one, &sent)
                })
                .await;
                match got.map_err(anyhow::Error::from).and_then(|r| r) {
                    Ok(Some(p)) => {
                        t.backoff.got(&b.id);
                        t.pictured.insert(who, now);
                        here = Some(p);
                    }
                    Ok(None) => {
                        tracing::info!(
                            "the picture {} gives is none that can be shown",
                            crate::core::short(&who)
                        );
                        t.bad.insert(b.id);
                        continue;
                    }
                    Err(e) => {
                        tracing::debug!("fetching a contact's picture: {e:#}");
                        t.backoff.failed(b.id, now);
                    }
                }
            }
        }
        have.insert(who);
        let mut theirs = d.cards.theirs();
        match here {
            Some(p) => {
                keep.insert(p.clone());
                changed |= theirs.insert(who, Some(p.clone())) != Some(Some(p));
            }
            // until the new one is here, the one before it
            None => {
                changed |= !theirs.contains_key(&who);
                keep.extend(theirs.entry(who).or_default().clone());
            }
        }
    }
    t.near = near;
    {
        let mut theirs = d.cards.theirs();
        let before = theirs.len();
        theirs.retain(|who, _| have.contains(who));
        changed |= theirs.len() != before;
    }
    // and the person's own, chosen on another of their devices
    if let Some(b) = mine {
        let here = file(d, &b);
        if here.is_none() && t.backoff.due(&b.id, now) {
            let (dd, one) = (d.clone(), b.clone());
            let own = tokio::task::spawn_blocking(move || {
                let sent = bytes_of(&dd, &one, &Fetcher::new(&dd, Priority::Background))?;
                keep_file(&dd, &one, &sent)
            });
            match own.await.map_err(anyhow::Error::from).and_then(|r| r) {
                Ok(p) => changed |= p.is_some(),
                Err(_) => t.backoff.failed(b.id, now),
            }
        }
        keep.extend(file(d, &b));
    }
    drop_files(&dir(d), &keep);
    changed
}

/// Removes the files of pictures nobody gives any more, a minute after they
/// were made at the soonest: one may be just being made, or be on its way to
/// a window that asked.
fn drop_files(dir: &Path, keep: &HashSet<PathBuf>) {
    let Ok(all) = std::fs::read_dir(dir) else {
        return;
    };
    for f in all.flatten() {
        let made = f.metadata().and_then(|m| m.modified()).ok();
        let old = made.and_then(|m| m.elapsed().ok()) > Some(Duration::from_secs(60));
        if old && !keep.contains(&f.path()) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// Keeps the name a contact's card gives as the one they suggest, where
/// that is another than the last heard. Says whether it was.
fn take_name(d: &Arc<Daemon>, who: &[u8; 32], name: &str) -> bool {
    let (acc, ops) = {
        let core = d.core();
        let all = core.contacts();
        let of_them = all.iter().filter(|c| c.identity == *who);
        let mut of_them = of_them.filter(|c| c.recovery_of.is_none());
        if core.writes_wait().is_some() || of_them.all(|c| c.suggested.as_deref() == Some(name)) {
            return false;
        }
        let Some(acc) = core.account_id() else {
            return false;
        };
        let to = Some(cardinal_encoding::Value::from(name));
        (acc, core.contact_ops(who, &[(account::SUGGESTED, to)]))
    };
    d.core().saw_self_name(who, name, Heard::Card);
    if let Err(e) = d.write_and_push(&acc, ops) {
        tracing::warn!("a contact's new name not kept: {e:#}");
        return false;
    }
    true
}

/// Gives the person's card and takes their contacts', for as long as the
/// service runs. Not of a service run for a persona, which has no card and
/// shows nobody's.
pub fn start(d: Arc<Daemon>) {
    if d.config().this_run.inside() {
        return;
    }
    {
        let d = d.clone();
        tokio::spawn(async move {
            let mut changed = d.changed.subscribe();
            let mut t = Taking::default();
            while !*d.stopping.borrow() {
                if take(&d, &mut t).await {
                    d.bump();
                    // the change this makes is this task's own
                    changed.borrow_and_update();
                }
                tokio::select! {
                    r = changed.changed() => if r.is_err() { return },
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
    }
    tokio::spawn(async move {
        let mut changed = d.changed.subscribe();
        let mut rng = Rng::new();
        loop {
            // before the first as well: what is written when a contact is
            // made is not followed at once by something of one size
            tokio::time::sleep(a_while(&mut rng)).await;
            if *d.stopping.borrow() {
                return;
            }
            changed.borrow_and_update();
            match give_next(&d, now_ms()).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::debug!("the person's card not given: {e:#}"),
            }
            tokio::select! {
                r = changed.changed() => if r.is_err() { return },
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hosting::tests::Two;
    use cardinal_space::account::Regard;
    use cardinal_space::entry::SpaceOp;

    const PLAIN: &[u8] = include_bytes!("../../space/tests/pictures/plain.jpg");
    const DRAWN: &[u8] = include_bytes!("../../space/tests/pictures/plain.png");

    fn on_disk(name: &str, bytes: &[u8]) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        let p = p.display().to_string();
        (dir, p)
    }

    /// Every entry this device holds in a space.
    fn entries(d: &Daemon, space: &SpaceId) -> usize {
        d.core().spaces[space].space.as_ref().unwrap().dag().len()
    }

    /// What Bo sees of this person's card, and how many there are.
    fn bo_sees(h: &mut Two) -> (Option<Card>, usize) {
        h.bo_hears();
        let me = h.d.core().me().unwrap();
        let st = h.bo.spaces[&h.rel].space.as_ref().unwrap().state();
        (Card::by(st, &me), {
            let named = NodeKind::Named(cardinal_space::card::kind());
            let top = st.children(&cardinal_space::ROOT).into_iter();
            top.filter(|n| n.kind == named && !n.gone()).count()
        })
    }

    async fn give_all(d: &Arc<Daemon>) -> usize {
        let mut n = 0;
        while give_next(d, now_ms()).await.unwrap() {
            n += 1;
        }
        n
    }

    /// Someone else this person knows, who can be written to.
    fn meets(d: &Arc<Daemon>, name: &str) -> (tempfile::TempDir, [u8; 32], SpaceId) {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _) = crate::testing::set_up(dir.path());
        let keys = Arc::new(crate::keys::Keys::load_or_create(&paths.device_key()).unwrap());
        let them = crate::core::Core::load(&paths, keys).unwrap();
        let who = them.me().unwrap();
        let log = them.identity.as_ref().unwrap().all_entries();
        let mut core = d.core();
        core.ingest_other(who, &log).unwrap();
        let (rel, _) = core.create_relationship(&who).unwrap();
        let acc = core.account_id().unwrap();
        drop(core);
        let c = account::create_contact(&who, name, &rel, Regard::default());
        d.write_and_push(&acc, vec![c]).unwrap();
        (dir, who, rel)
    }

    /// A name and a picture reach a contact, each choice once; the same one
    /// again writes nothing; another takes its place; and taken away, it is
    /// gone there too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_contact_is_given_what_was_chosen_and_nothing_twice() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let acc = d.core().account_id().unwrap();
        // who met this person by the name they have now is told nothing
        assert_eq!(give_all(&d).await, 0);
        // the new name is chosen after they met, by the clock too, which a
        // fast machine may find at the same millisecond still
        let met = now_ms();
        while now_ms() == met {
            std::thread::yield_now();
        }
        crate::names::me(&d, Some("Dan")).unwrap();
        assert_eq!(give_all(&d).await, 1);
        let (card, n) = bo_sees(&mut h);
        let card = card.unwrap();
        assert_eq!(
            (card.name.as_deref(), card.picture, n),
            (Some("Dan"), None, 1)
        );

        let (_dir, photo) = on_disk("me.jpg", PLAIN);
        let r = my_picture(&d, Some(&photo)).await.unwrap();
        let shown = std::fs::read(r.picture.as_deref().unwrap()).unwrap();
        assert_eq!(shown, picture::clean(PLAIN).unwrap().bytes);
        assert_eq!(give_all(&d).await, 1);
        let (card, n) = bo_sees(&mut h);
        let (card, b) = (card.clone().unwrap(), card.unwrap().picture.unwrap());
        assert_eq!((card.name.as_deref(), n), (Some("Dan"), 1));
        let sent = bytes_of(&d, &b, &NoFetch).unwrap();
        assert_eq!(
            picture::read(&sent),
            Some((picture::Kind::Jpeg, &shown[..]))
        );
        // sealed for that space alone: no piece is named as in another
        let own = mine(&d.core()).unwrap().picture.unwrap();
        assert_ne!((own.id, own.key), (b.id, b.key));

        // the same again
        let before = (entries(&d, &acc), entries(&d, &h.rel));
        crate::names::me(&d, Some("Dan")).unwrap();
        my_picture(&d, Some(&photo)).await.unwrap();
        assert_eq!(my_picture(&d, None).await.unwrap(), r);
        assert_eq!(give_all(&d).await, 0);
        assert_eq!((entries(&d, &acc), entries(&d, &h.rel)), before);

        // a new name, and the picture stays
        crate::names::me(&d, Some("Daniel")).unwrap();
        assert_eq!(give_all(&d).await, 1);
        let (card, n) = bo_sees(&mut h);
        let card = card.unwrap();
        let same = Some(b.clone());
        assert_eq!(
            (card.name.as_deref(), card.picture, n),
            (Some("Daniel"), same, 1)
        );

        let (_dir, drawn) = on_disk("me.png", DRAWN);
        my_picture(&d, Some(&drawn)).await.unwrap();
        assert_eq!(give_all(&d).await, 1);
        assert_ne!(bo_sees(&mut h).0.unwrap().picture, Some(b));

        // one that cannot be sent changes nothing
        let (_dir, bad) = on_disk("me.gif", b"GIF89a");
        let e = my_picture(&d, Some(&bad)).await.unwrap_err();
        assert!(e.to_string().contains("not a JPEG or PNG"), "{e}");
        assert_eq!(give_all(&d).await, 0);

        assert_eq!(my_picture(&d, Some("")).await.unwrap().picture, None);
        assert_eq!(give_all(&d).await, 1);
        let (card, n) = bo_sees(&mut h);
        let card = card.unwrap();
        assert_eq!(
            (card.name.as_deref(), card.picture, n),
            (Some("Daniel"), None, 1)
        );
        let before = entries(&d, &acc);
        my_picture(&d, Some("")).await.unwrap();
        assert_eq!((entries(&d, &acc), give_all(&d).await), (before, 0));
    }

    /// Who gets none: someone refused, until that is taken back; the
    /// helper or guardian of a recovery; and whoever was invited by a name
    /// the person never went by.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn who_is_to_stay_apart_is_given_nothing() {
        let h = Two::new().await;
        let d = &h.d;
        let acc = d.core().account_id().unwrap();
        let (_dir, photo) = on_disk("me.jpg", PLAIN);
        let set = |who: &[u8; 32], key: u64, v: cardinal_encoding::Value| {
            let ops = d.core().contact_ops(who, &[(key, Some(v))]);
            d.write_and_push(&acc, ops).unwrap();
        };
        let has = |rel: &SpaceId| {
            let core = d.core();
            let me = core.me().unwrap();
            Card::by(state(&core, rel).unwrap(), &me).is_some()
        };
        set(&h.bo_id, account::REFUSED, true.into());

        // a recovery's, which no contact is
        let (_a, helper, with_helper) = meets(d, "");
        let node = d.core().contacts();
        let node = node.iter().find(|c| c.identity == helper).unwrap().node;
        let of = SpaceOp::set(node, account::RECOVERY_OF, Some([7u8; 32].into()));
        d.write_and_push(&acc, vec![of]).unwrap();

        // one invited as "Seller 42", and one by this person's own name
        let (_b, buyer, with_buyer) = meets(d, "Buyer");
        let (_c, cy, with_cy) = meets(d, "Cy");
        for (who, name) in [(buyer, "Seller 42"), (cy, "Me")] {
            let i = crate::contacts::invite(
                d,
                Some("127.0.0.1:7000"),
                Some(name),
                Regard::default(),
                None,
            );
            i.unwrap();
            let made = {
                let core = d.core();
                let acc = core.account().unwrap().space.as_ref().unwrap();
                let all = account::invitations(acc.state()).into_iter();
                let mut all = all.filter(|i| i.invitation.text(7).ok() == Some(name));
                all.next().unwrap().node
            };
            d.write_and_push(&acc, vec![account::create_invitation_use(made, &who)])
                .unwrap();
        }
        // the name changes after both came
        crate::names::me(d, Some("Dan")).unwrap();
        my_picture(d, Some(&photo)).await.unwrap();
        assert_eq!(give_all(d).await, 1);
        assert!(has(&with_cy));
        assert!(!has(&h.rel) && !has(&with_helper) && !has(&with_buyer));

        set(&h.bo_id, account::REFUSED, false.into());
        assert_eq!(give_all(d).await, 1);
        assert!(has(&h.rel));
        // refused after it was given, they are told nothing more
        set(&h.bo_id, account::REFUSED, true.into());
        my_picture(d, Some("")).await.unwrap();
        let before = entries(d, &h.rel);
        assert_eq!(give_all(d).await, 1, "Cy alone");
        assert_eq!(entries(d, &h.rel), before);
    }

    /// Someone met later is given what the others have; and so is one whose
    /// relationship moved to another space, where what they were given
    /// before is read until then.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_later_contact_and_a_moved_one_have_it_too() {
        let h = Two::new().await;
        let d = &h.d;
        let acc = d.core().account_id().unwrap();
        let (_dir, photo) = on_disk("me.jpg", PLAIN);
        my_picture(d, Some(&photo)).await.unwrap();
        assert_eq!(give_all(d).await, 1);
        let (_a, _, with_cy) = meets(d, "Cy");
        assert_eq!(give_all(d).await, 1);
        let me = d.core().me().unwrap();
        let given = |rel: &SpaceId| card_in(&d.core(), rel, &me);
        assert!(given(&with_cy).is_some_and(|(c, here)| here && c.picture.is_some()));

        let (new, _) = d.core().create_relationship(&h.bo_id).unwrap();
        d.core().note_moved(&h.rel, &new);
        let to = Some(cardinal_encoding::Value::from(new));
        let ops = d
            .core()
            .contact_ops(&h.bo_id, &[(account::CONTACT_SPACE, to)]);
        d.write_and_push(&acc, ops).unwrap();
        assert!(given(&new).is_some_and(|(c, here)| !here && c.picture.is_some()));
        assert_eq!(give_all(d).await, 1);
        assert!(given(&new).is_some_and(|(c, here)| here && c.picture.is_some()));
        assert_eq!(give_all(d).await, 0);
    }

    /// A picture asked for by several at once is there for each of them,
    /// whole.
    #[tokio::test]
    async fn a_picture_asked_for_by_several_at_once_is_there_for_each() {
        let h = Two::new().await;
        let sent = picture::to_send(PLAIN).unwrap();
        let whole = picture::read(&sent).unwrap().1.to_vec();
        let b = {
            let key = crate::apps::secret(&h.d, &h.rel).unwrap();
            let r = encode_bytes(&sent, &key, cardinal_blob::MemStore::new()).unwrap();
            BlobRef::from_record(&r.to_record()).unwrap()
        };
        std::thread::scope(|t| {
            for _ in 0..8 {
                t.spawn(|| {
                    for _ in 0..20 {
                        let p = keep_file(&h.d, &b, &sent).unwrap().unwrap();
                        assert!(std::fs::read(p).unwrap() == whole, "not whole");
                    }
                });
            }
        });
        assert_eq!(std::fs::read_dir(dir(&h.d)).unwrap().count(), 1);
    }

    /// A picture they give that cannot be had yet is one they give all the
    /// same: there is something to go back to.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_picture_still_to_come_counts_as_given() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let bo = h.bo_id;
        let b = {
            let key = crate::apps::secret(&d, &h.rel).unwrap();
            let sent = picture::to_send(PLAIN).unwrap();
            let r = encode_bytes(&sent, &key, cardinal_blob::MemStore::new()).unwrap();
            BlobRef::from_record(&r.to_record()).unwrap()
        };
        let c = Card {
            name: None,
            picture: Some(b),
            chosen: 1,
        };
        let ops = {
            let core = d.core();
            c.give(state(&core, &h.rel).unwrap(), &bo)
        };
        h.bo_writes(ops);
        assert!(take(&d, &mut Taking::default()).await, "a window hears");
        let c = crate::contacts::list(&d, false, false).contacts;
        let shown = (&c[0].picture, c[0].own_picture, c[0].their_picture);
        assert_eq!(shown, (&None, None, Some(true)));
    }

    /// D369 deletes applications' spaces alone: a deletion that names a
    /// relationship stands for nothing, and the contact is given the card.
    /// One who left the relationship is given nothing more, and what they
    /// gave stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_deletion_is_none_of_a_relationships_and_one_left_gets_no_more() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let acc = d.core().account_id().unwrap();
        let op = crate::deleted::deletion_of(&d.core(), &h.rel);
        d.write_and_push(&acc, vec![op]).unwrap();
        assert!(!d.core().is_deleted(&h.rel));
        crate::names::me(&d, Some("Dan")).unwrap();
        assert_eq!(give_all(&d).await, 1);

        let theirs = Card {
            name: Some("Bobby".into()),
            picture: None,
            chosen: 1,
        };
        let ops = {
            let core = d.core();
            theirs.give(state(&core, &h.rel).unwrap(), &h.bo_id)
        };
        h.bo_writes(ops);
        h.bo_writes(vec![SpaceOp::leave()]);
        crate::names::me(&d, Some("Daniel")).unwrap();
        let before = entries(&d, &h.rel);
        assert_eq!(give_all(&d).await, 0, "they left");
        assert_eq!(entries(&d, &h.rel), before);
        let core = d.core();
        let (card, _) = card_in(&core, &h.rel, &h.bo_id).unwrap();
        assert_eq!(card, theirs);
    }

    /// Two devices of the person's that gave a card at once: the later
    /// choice counts, whichever entry is read first, and the next leaves
    /// one. And what anyone else writes is no card of theirs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn of_two_cards_the_later_choice_counts() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let card = |name: &str, chosen: u64| Card {
            name: Some(name.into()),
            picture: None,
            chosen,
        };
        let me = d.core().me().unwrap();
        let empty = State::new(cardinal_space::Profile::RELATIONSHIP);
        for c in [card("Later", 9), card("Before", 8)] {
            // as if neither had seen the other
            d.write_and_push(&h.rel, c.give(&empty, &me)).unwrap();
        }
        let (seen, n) = bo_sees(&mut h);
        assert_eq!((seen, n), (Some(card("Later", 9)), 2));
        // Bo cannot give one for this person
        let bo = h.bo_id;
        h.bo_writes(card("Fool", 99).give(&empty, &bo));
        {
            let core = d.core();
            let st = state(&core, &h.rel).unwrap();
            assert_eq!(Card::by(st, &me).unwrap().name.as_deref(), Some("Later"));
            assert_eq!(Card::by(st, &bo).unwrap().name.as_deref(), Some("Fool"));
        }
        crate::names::me(&d, Some("Dan")).unwrap();
        assert_eq!(give_all(&d).await, 1);
        let (seen, n) = bo_sees(&mut h);
        assert_eq!(
            (seen.unwrap().name.as_deref(), n),
            (Some("Dan"), 2),
            "his and Bo's"
        );
    }

    /// A contact's name and picture are shown as theirs, never over the
    /// person's own; a name like another's is warned of; what they take
    /// away goes; and a picture that is none is shown to nobody.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn what_a_contact_gives_is_shown_as_theirs() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let bo = h.bo_id;
        let _mum = meets(&d, "Mum");
        let key = crate::apps::secret(&d, &h.rel).unwrap();
        let blob = |bytes: &[u8]| {
            let r = encode_bytes(bytes, &key, &*d.store).unwrap();
            BlobRef::from_record(&r.to_record()).unwrap()
        };
        let give = |h: &mut Two, name: &str, picture: Option<BlobRef>, chosen: u64| {
            let c = Card {
                name: Some(name.into()),
                picture,
                chosen,
            };
            let ops = {
                let core = d.core();
                c.give(state(&core, &h.rel).unwrap(), &bo)
            };
            h.bo_writes(ops);
        };
        let who = |name: &str| {
            let all = crate::contacts::list(&d, false, false).contacts;
            all.into_iter().find(|c| c.name == name).unwrap()
        };
        let mut t = Taking::default();
        let photo = picture::to_send(PLAIN).unwrap();
        give(&mut h, "Bobby", Some(blob(&photo)), 1);
        assert!(take(&d, &mut t).await);
        let c = who("Bo");
        assert_eq!((c.own, c.suggested.as_deref()), (true, Some("Bobby")));
        assert_eq!((c.own_picture, c.their_picture), (Some(false), Some(true)));
        assert_eq!(who("Mum").their_picture, Some(false));
        let shown = c.picture.unwrap();
        assert_eq!(
            std::fs::read(&shown).unwrap(),
            picture::clean(PLAIN).unwrap().bytes
        );
        assert!(!take(&d, &mut t).await, "nothing new");

        // "Use this picture": theirs, made this person's own for them
        let bo_now = crate::api::Ref::Typed("Bo");
        let r = crate::names::set_picture(&d, bo_now, &shown).await.unwrap();
        assert_eq!((r.own_picture, r.their_picture), (Some(true), Some(true)));
        let own = r.picture.unwrap();
        assert_ne!(own, shown);
        let drawn = picture::to_send(DRAWN).unwrap();
        give(&mut h, "Bobby", Some(blob(&drawn)), 2);
        t.pictured.clear();
        assert!(take(&d, &mut t).await);
        assert_eq!(who("Bo").picture.as_ref(), Some(&own), "it stays");
        let r = crate::names::set_picture(&d, bo_now, "").await.unwrap();
        let c = who("Bo");
        assert_eq!((c.own_picture, c.their_picture), (Some(false), Some(true)));
        assert!(c.picture.as_ref().unwrap().ends_with(".png"));
        assert_eq!((r.picture, r.own_picture), (c.picture, Some(false)));

        // one of this person's own where the contact gives none
        let mum = crate::api::Ref::Typed("Mum");
        let r = crate::names::set_picture(&d, mum, &shown).await;
        let r = r.unwrap();
        assert_eq!((r.own_picture, r.their_picture), (Some(true), Some(false)));
        assert_eq!(who("Mum").their_picture, Some(false));
        let r = crate::names::set_picture(&d, mum, "").await.unwrap();
        assert_eq!((r.picture, r.own_picture), (None, None));

        // with no name of this person's for him, his is shown, as his; one
        // that is another's is warned of, and a past one is remembered
        crate::contacts::rename(&d, bo_now, "").unwrap();
        assert!(!who("Bobby").own);
        give(&mut h, "mum", Some(blob(&drawn)), 3);
        t.named.clear();
        take(&d, &mut t).await;
        let c = who("mum");
        assert!(!c.own);
        assert_eq!(c.same_name.unwrap()[0].name, "Mum");
        let past = d.core().past_names(&bo);
        let past: Vec<_> = past.iter().map(|p| (p.name.as_str(), p.heard)).collect();
        assert!(past.contains(&("Bobby", Heard::Card)), "{past:?}");
        // the next name waits a while, however often they change it
        give(&mut h, "Bob", Some(blob(&drawn)), 4);
        take(&d, &mut t).await;
        assert_eq!(who("mum").suggested.as_deref(), Some("mum"));
        t.named.clear();
        take(&d, &mut t).await;
        who("Bob");

        // a picture with more in it than a picture is shown to nobody, and
        // one of another length makes the card none
        let mut told = PLAIN.to_vec();
        told.resize(picture::SENT_BYTES, 0);
        give(&mut h, "Bob", Some(blob(&told)), 5);
        t.pictured.clear();
        take(&d, &mut t).await;
        assert_eq!((who("Bob").picture, who("Bob").own_picture), (None, None));
        assert_eq!(who("Bob").their_picture, Some(false), "none to go back to");
        assert_eq!(t.bad.len(), 1);
        give(&mut h, "Bob", Some(blob(PLAIN)), 6);
        take(&d, &mut t).await;
        assert_eq!(who("Bob").picture, None);

        // good again; then refused, he is shown to nobody by it; then taken
        // away
        give(&mut h, "Bob", Some(blob(&drawn)), 7);
        t.pictured.clear();
        assert!(take(&d, &mut t).await);
        assert!(who("Bob").picture.is_some());
        crate::contacts::set(&d, crate::api::Ref::Typed("Bob"), "refuse").unwrap();
        let all = crate::contacts::list(&d, true, false).contacts;
        let bob = all.iter().find(|c| c.refused).unwrap();
        assert_eq!((&bob.picture, bob.their_picture), (&None, Some(false)));
        crate::contacts::set(&d, crate::api::Ref::Typed("Bob"), "unrefuse").unwrap();
        give(&mut h, "Bob", None, 8);
        assert!(take(&d, &mut t).await);
        assert_eq!(who("Bob").picture, None);
    }

    /// A field added to a card later is passed over; one it knows of
    /// another type makes it none.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_card_with_more_on_it_is_read_and_a_wrong_one_is_not() {
        let mut h = Two::new().await;
        let d = h.d.clone();
        let bo = h.bo_id;
        let base = Card {
            name: Some("Bobby".into()),
            picture: None,
            chosen: 1,
        };
        let base = base.to_record().with(15, 1u32);
        let mut made = |fields: cardinal_encoding::Record| {
            let kind = NodeKind::Named(cardinal_space::card::kind());
            h.bo_writes(vec![SpaceOp::create(
                kind,
                cardinal_space::ROOT,
                "",
                fields,
            )]);
            let core = d.core();
            Card::by(state(&core, &h.rel).unwrap(), &bo).map(|c| c.chosen)
        };
        assert_eq!(made(base.clone().with(1, 7u32)), None);
        assert_eq!(made(base.clone().with(1, "two\nlines")), None);
        assert_eq!(made(base.clone().with(1, "é".repeat(129).as_str())), None);
        assert_eq!(made(base.clone().with(2, "a picture")), None);
        assert_eq!(made(base.without(&[3])), None);
        assert_eq!(made(base.without(&[15])), None, "anyone could change it");
        assert_eq!(made(base.with(4, "more, some day")), Some(1));
    }
}
