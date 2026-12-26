//! A new device recovering an identity through its guardians
//! (`identity.md#how-guardians-act`, `hosts.md#restore`, D77), for a person
//! who lost every admin device and the recovery words. No sheet is needed.
//!
//! 1. `cardinal2 recover start [CODE]`: the device makes new words, and so a
//!    new root and recovery key, and a recovery helper (`helper.rs`). With
//!    CODE, a guardian's recovery invitation, the helper meets that
//!    guardian in a relationship of its own; the person brings each
//!    guardian's the same way. `cardinal2 recover invite` makes one for a
//!    guardian to take up instead, where the two are together. Through each
//!    relationship the guardian's device proposes parents and the policy,
//!    and carries the person's log. On the first proposal whose parents the
//!    carried log holds, this device signs the `recover`, naming its own
//!    link key to receive shares and keeping **no** old key: every device
//!    and host of the person's is removed (Daniel, 2026-11-20). It then
//!    carries the same `recover` to every guardian, and each guardian's
//!    acts to the others, for as long as the recovery is under way.
//! 2. The person reads the fingerprint to each guardian, who endorse, wait,
//!    and confirm (`guardians.rs`).
//! 3. `cardinal2 recover finish`: once the recovery is in effect, from the
//!    log the guardians carried, this device adds itself with the root,
//!    rebuilds the guardian key from the shares sealed to it and opens the
//!    encryption key, sets a fresh one, and makes new account and files
//!    spaces. It shows the new words, and the devices the person had, to
//!    pair again. The helper is dropped once every guardian who confirmed
//!    holds this device's first entries, by which they know it: until
//!    then it is kept, holding nothing of the person's and meeting nobody
//!    new, and hands them over as each guardian comes into reach, across
//!    restarts. `cardinal2 recover` names the guardians who have not heard
//!    of this device yet.
//!
//! What it holds meanwhile, the new words above all, is kept in
//! `recovering.json`, readable by this user only, until it is done.
//! Afterwards `recovered.json` keeps the devices to pair again.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use cardinal_crypto::{HybridPublicKey, RecoveryPhrase};
use cardinal_identity::guardians::fingerprint;
use cardinal_identity::{EntryBuilder, EntryId, IdentityEntry, IdentityLog, IdentityOp, KeyId};
use cardinal_space::account::{self, Regard};
use cardinal_space::relationship::{self, Proposal};
use cardinal_space::SpaceId;
use serde::{Deserialize, Serialize};
#[cfg(any(test, debug_assertions, feature = "by-name"))]
use serde_json::{json, Value as Json};

use crate::daemon::Daemon;
use crate::helper::Helper;
use crate::net;

/// Field 9 of an invitation a new device makes before it knows whom it
/// recovers: the guardian who takes it up names the person, from their own
/// contacts (DEVIATIONS.md).
pub const ANYONE: [u8; 32] = [0; 32];

/// Whether a helper's contact is a recovery relationship for `who`: made
/// for them, or for whomever the guardian named.
fn for_recovery(c: &account::ContactRecord, who: &EntryId) -> bool {
    c.recovery_of == Some(*who) || c.recovery_of == Some(ANYONE)
}

/// A recovery under way on this device.
#[derive(Serialize, Deserialize)]
struct Under {
    /// The new recovery words.
    words: String,
    /// The identity recovered (hex), once a guardian's invitation or the
    /// person named it.
    identity: Option<String>,
    /// The signed `recover` (hex), once there is one.
    entry: Option<String>,
    /// The device and admin keys the person had as of the `recover`'s
    /// parents (hex), all of which it removes: the devices to pair again.
    #[serde(default)]
    forgotten: Vec<String>,
    /// `cardinal2 recover finish` began making this device the person's:
    /// once it is, the words are shown once more and this goes.
    #[serde(default)]
    finishing: bool,
    /// The person said they wrote the new words down
    /// (`recover-words-written`, D199): once the recovery is in effect
    /// here, they are forgotten.
    #[serde(default)]
    words_written: bool,
    /// When this device first saw enough guardians endorse the `recover`,
    /// by its clock (ms): the guardians' delay runs from about then, and
    /// `recover` says when it ends (clients.md, step 3).
    #[serde(default)]
    enough_since: Option<u64>,
}

/// The new words after a finished recovery, kept as a secret until the
/// person says they wrote them down (D199): `recover-finish` gives them
/// back meanwhile.
#[derive(Serialize, Deserialize)]
struct KeptWords {
    words: String,
    /// Whether the account came back from the guardians.
    account: bool,
}

/// Whether the account came back, as far as a finish got.
fn account_came_back(d: &Daemon) -> bool {
    load_recovered(d)
        .and_then(|r| r.account_back)
        .unwrap_or(false)
}

/// The new words kept here, none where there are none. Words that are
/// there and cannot be read are an error, in words for the person: no
/// other device has them.
fn load_words(paths: &crate::paths::Paths) -> anyhow::Result<Option<KeptWords>> {
    let read = match paths.read_secret(&paths.recovery_words()) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        r => r.map_err(anyhow::Error::from),
    };
    match read.and_then(|b| Ok(serde_json::from_slice(&b)?)) {
        Ok(k) => Ok(Some(k)),
        Err(e) => {
            tracing::warn!("the new recovery words kept here cannot be read: {e:#}");
            anyhow::bail!(WORDS_UNREADABLE)
        }
    }
}

/// What the person is told of new recovery words this device kept and
/// cannot read.
const WORDS_UNREADABLE: &str = "your new recovery words are kept on this device, but it can no \
     longer read them, and nothing else has them. If you wrote them down, say so and this goes \
     away. If you did not, no recovery words open your account now: keep a second device and \
     your guardians, since only they can bring you back";

/// Keeps the words of a recovery now in effect here, unless the person
/// said already that they wrote them down.
fn keep_words(d: &Daemon, u: &Under, account: bool) {
    if u.words_written {
        return;
    }
    let kept = KeptWords {
        words: u.words.clone(),
        account,
    };
    let bytes = cardinal_crypto::Zeroizing::new(serde_json::to_vec(&kept).unwrap_or_default());
    if let Err(e) = d.paths.write_secret(&d.paths.recovery_words(), &bytes) {
        tracing::warn!("cannot keep the new recovery words until they are written down: {e}");
    }
}

/// `recover-words-written` (D199): the person wrote the new words down.
/// Once the recovery is in effect here they are forgotten; before, they
/// are when it is.
pub fn words_written(d: &Daemon) -> anyhow::Result<()> {
    if let Some(mut u) = load(d) {
        u.words_written = true;
        save(d, &u)?;
        if d.core().identity.is_none() {
            return Ok(());
        }
    }
    match std::fs::remove_file(d.paths.recovery_words()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// What `recover-finish` gives back after the recovery finished here,
/// while the words are kept.
fn finished_again(d: &Daemon) -> anyhow::Result<Option<(KeptWords, Recovered)>> {
    if d.core().identity.is_none() || load(d).is_some() {
        return Ok(None);
    }
    let kept = load_words(&d.paths)?;
    Ok(kept.map(|k| (k, load_recovered(d).unwrap_or_default())))
}

/// The new words of a recovery finished here, until the person says they
/// wrote them down (D199); or that they are here and cannot be read.
fn words_kept(d: &Daemon) -> (Option<String>, Option<String>) {
    if d.core().identity.is_none() {
        return (None, None);
    }
    match load_words(&d.paths) {
        Ok(k) => (k.map(|k| k.words), None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// After a recovery: the devices to pair again.
#[derive(Default, Serialize, Deserialize)]
struct Recovered {
    pair_again: Vec<String>,
    /// Whether the account came back from the guardians, once known.
    #[serde(default)]
    account_back: Option<bool>,
    /// The device and admin keys the recovery removed (hex): what they
    /// wrote is looked at as each space arrives, after the finish too.
    #[serde(default)]
    forgotten: Vec<String>,
    /// The devices this one removed as lost (hex), a recovery or none: the
    /// group changes they made that stand are listed to undo (D334).
    #[serde(default)]
    lost: Vec<String>,
    /// When the recovery finished, by this device's clock (ms): contacts
    /// are asked for what they hold of the person's for [`ASKING_FOR`] from
    /// then. None in a file from before.
    #[serde(default)]
    finished_ms: Option<u64>,
    /// The contacts (hex) who answered what this device asked them for
    /// after the recovery ([`asks_of`]): they are asked nothing more.
    #[serde(default)]
    answered: Vec<String>,
    /// The spaces (hex) asked for that came: never asked for again, so one
    /// the person lets go of since stays gone.
    #[serde(default)]
    got: Vec<String>,
    /// The kept group changes (D84, D334) the person dismissed, each by the
    /// group it moved to (hex): no longer listed.
    #[serde(default)]
    kept_seen: Vec<String>,
    /// The members lost devices added who stay (D338) whom the person
    /// dismissed, each as `space:who` (hex), the space they were added to:
    /// no longer listed.
    #[serde(default)]
    members_seen: Vec<String>,
    /// The kept group changes the person undid, each by the group it moved
    /// to (hex), with the group the undo made.
    #[serde(default)]
    undone: BTreeMap<String, String>,
    /// The offers an undo still owes (hex): each group an undo made, with
    /// those it added back whose relationship this device did not hold
    /// yet, so that the offer could not be written. Each is offered the
    /// group (or what it has moved on to) once their relationship is here
    /// ([`offer_owed`]): nothing else they hold leads to it.
    #[serde(default)]
    owed: BTreeMap<String, Vec<String>>,
    /// The guardians who confirmed and may not hold this device's first
    /// entries yet: the helper is kept for them while there is one.
    #[serde(default)]
    handing: Option<Handing>,
    /// The journals the account named before the recovery (hex): a new one
    /// was started in their place, and each is taken into it if a host
    /// gives it back (D246), then left off this list.
    #[serde(default)]
    old_journals: Vec<String>,
    /// The contacts (hex) a session with one of whose devices opened here
    /// since the recovery: reached again (D242).
    #[serde(default)]
    reached: Vec<String>,
    /// This device came back by the recovery sheet (`restore-from-host`),
    /// when, by its clock (ms), until the account's `recovery steps`
    /// setting says so ([`write_steps`]).
    #[serde(default)]
    restored_ms: Option<u64>,
    /// The account's `recovery steps` setting was written for this
    /// recovery ([`write_steps`]).
    #[serde(default)]
    steps_written: bool,
}

/// What the helper, kept after the finish, hands over: the new root's
/// entries, to each guardian who confirmed and is not known to hold them.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Handing {
    /// The identity recovered (hex).
    identity: String,
    /// The new root's key (hex): its entries but the `recover` are this
    /// device's first.
    root: String,
    /// The port the helper listens on: a guardian's device coming back
    /// finds it there, after a restart too.
    #[serde(default)]
    port: Option<u16>,
    guardians: Vec<NotHeard>,
}

/// A guardian who confirmed, not known yet to hold the new root's entries.
#[derive(Clone, Serialize, Deserialize)]
struct NotHeard {
    /// The guardian's persona (hex), the helper's contact.
    persona: String,
    /// Their relationship with the helper (hex).
    space: String,
    /// The guardian themselves (hex), if their log came: their name, and
    /// their device answering this one, which then knows it.
    #[serde(default)]
    person: Option<String>,
}

impl NotHeard {
    fn persona(&self) -> Option<[u8; 32]> {
        hex::decode(&self.persona).ok()?.try_into().ok()
    }
    fn space(&self) -> Option<SpaceId> {
        hex::decode(&self.space).ok()?.try_into().ok()
    }
    fn person(&self) -> Option<[u8; 32]> {
        hex::decode(self.person.as_ref()?).ok()?.try_into().ok()
    }
}

/// Whether the helper is kept after a finish, for guardians who confirmed
/// and may not hold this device's first entries yet.
pub fn kept(d: &Daemon) -> bool {
    load_recovered(d)
        .and_then(|r| r.handing)
        .is_some_and(|h| !h.guardians.is_empty())
}

/// How long after a recovery finished the device asks its contacts for
/// what it does not hold of theirs and the person's ([`asks_of`]): each
/// contact until they answer, and nobody after this.
pub const ASKING_FOR: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);

impl Recovered {
    /// Whether the recovery finished less than `long` ago. Never, in a
    /// file from before the time was kept.
    fn within(&self, long: std::time::Duration) -> bool {
        self.finished_ms
            .is_some_and(|f| crate::core::now_ms() < f.saturating_add(long.as_millis() as u64))
    }

    /// The journals named before the recovery, not taken in yet (D246).
    fn old_journals(&self) -> Vec<SpaceId> {
        self.old_journals
            .iter()
            .filter_map(|k| hex::decode(k).ok()?.try_into().ok())
            .collect()
    }

    /// The keys the recovery removed.
    fn keys(&self) -> Vec<KeyId> {
        self.forgotten
            .iter()
            .filter_map(|k| hex::decode(k).ok()?.try_into().ok())
            .collect()
    }
}

/// The keys whose group changes that stand are listed to undo: those the
/// recovery removed, and those this device removed as lost (D334).
fn lost_keys(r: &Recovered) -> Vec<KeyId> {
    let mut keys = r.keys();
    let lost = r.lost.iter();
    keys.extend(lost.filter_map(|k| hex::decode(k).ok()?.try_into().ok() as Option<KeyId>));
    keys
}

/// That the person removed the device `key` as lost, on this device: what
/// it did to their groups that stands is listed for them to undo, until
/// they dismiss it (`spaces.md#a-succession-by-a-device-that-is-later-removed`,
/// D334).
pub fn note_lost(d: &Daemon, key: &KeyId) {
    let _one = RECOVERED.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load_recovered(d).unwrap_or_default();
    let k = hex::encode(key);
    if !r.lost.contains(&k) {
        r.lost.push(k);
        save_recovered(d, &r);
    }
}

/// Whether a recovery by guardians removed the person's other devices here,
/// and finished less than [`ASKING_FOR`] ago: the spaces the account lists
/// that are not here yet are listed for review (`review::list`).
pub fn recovered_by_guardians(d: &Daemon) -> bool {
    load_recovered(d).is_some_and(|r| !r.forgotten.is_empty() && r.within(ASKING_FOR))
}

/// The journals the account named before a recovery by guardians here, a
/// new one started in their place, that a host has not given back yet
/// (D246): each is taken in as it comes ([`crate::journal::tend`]), and
/// is never asked of a contact nor listed for review as a group.
pub fn old_journals(d: &Daemon) -> Vec<SpaceId> {
    load_recovered(d)
        .map(|r| r.old_journals())
        .unwrap_or_default()
}

/// That the old journal `old` was taken in (D246): it leaves the list.
pub fn old_journal_taken(d: &Daemon, old: &SpaceId) {
    update_recovered(d, |r| r.old_journals.retain(|o| *o != hex::encode(old)));
}

/// Whether `who` is a contact still to reach after a recovery by guardians
/// here (`hosts.md#restore`, D242): every contact of the returned account
/// is, until a session with one of their devices opens on this device
/// ([`reached`]) or the person refuses them. No time limits it.
pub fn unreached(d: &Daemon, c: &account::ContactRecord) -> bool {
    !c.refused
        && load_recovered(d).is_some_and(|r| {
            !r.forgotten.is_empty() && !r.reached.contains(&hex::encode(c.identity))
        })
}

/// Whether `who` is still to reach after a recovery by guardians here, as
/// [`unreached`] says, refused or not.
pub fn unreached_identity(d: &Daemon, who: &[u8; 32]) -> bool {
    load_recovered(d)
        .is_some_and(|r| !r.forgotten.is_empty() && !r.reached.contains(&hex::encode(who)))
}

/// A session with a device of `who`, a contact, opened here: after a
/// recovery by guardians, they are reached (D242), and leave the list of
/// those to reach again for good.
pub fn reached(d: &Daemon, who: &[u8; 32]) {
    let _one = RECOVERED.lock().unwrap_or_else(|e| e.into_inner());
    let Some(mut r) = load_recovered(d) else {
        return;
    };
    let w = hex::encode(who);
    if r.forgotten.is_empty() || r.reached.contains(&w) {
        return;
    }
    r.reached.push(w);
    save_recovered(d, &r);
    tracing::info!(
        "reached {} again since the recovery",
        crate::core::short(who)
    );
}

/// After the person's review kept work in a space (D212): what it kept may
/// name spaces not asked for yet, such as a group they offered a contact
/// in their relationship, so every contact is asked again ([`asks_of`]).
pub fn reviewed(d: &Daemon) {
    update_recovered(d, |r| r.answered.clear());
}

/// What this device asks `who` for after the person's recovery, not open
/// here: their relationship and the spaces the person offered them in it
/// (`hosts.md#restore`, D81), but none asked for before that came, nor one
/// the person said no to. `None` once nothing is to be asked of them: no
/// recovery that removed the person's other devices took place here, it
/// finished more than [`ASKING_FOR`] ago, or `who` answered already.
pub fn asks_of(d: &Daemon, who: &[u8; 32]) -> Option<Vec<SpaceId>> {
    let r = load_recovered(d)?;
    if r.forgotten.is_empty() || !r.within(ASKING_FOR) || r.answered.contains(&hex::encode(who)) {
        return None;
    }
    Some(unheld(d, &r, who))
}

/// What there is to ask `who` for, answered or not: and every space the
/// returned account lists that is not here, but other contacts'
/// relationships (D232) and the journal. The offers the person made in a relationship were
/// written by the removed devices, and count only once the person has
/// reviewed it (D212); the account, kept whole, lists the groups, whose
/// geneses are kept as they come
/// (`spaces.md#after-a-loss-the-person-reviews-each-space`). A contact
/// not in one gives nothing of it.
fn unheld(d: &Daemon, r: &Recovered, who: &[u8; 32]) -> Vec<SpaceId> {
    let core = d.core();
    let declined = core.declined();
    let mut asks = core.own_unheld_with(who);
    let theirs: Vec<SpaceId> = core
        .contacts()
        .iter()
        .filter(|c| c.identity != *who)
        .map(|c| c.space)
        .collect();
    // nor the journal, which no contact holds (`hosts.md#restore`): it
    // comes from the person's hosts once paired again, or not at all
    let mut journals = core.journals_named();
    journals.extend(r.old_journals());
    for s in core.listed_in_account() {
        let open = core.spaces.get(&s).is_some_and(|h| h.space.is_some());
        let skip = theirs.contains(&s) || journals.contains(&s);
        if !open && !skip && !asks.contains(&s) {
            asks.push(s);
        }
    }
    asks.retain(|s| !declined.contains(s) && !r.got.contains(&hex::encode(s)));
    asks
}

/// The same for a device that came back by the words from a device of
/// `who`'s that stores (`returning.rs`): what they share is no set stored
/// for the person, since `who` holds it as a member.
pub(crate) fn shared_with_unheld(d: &Daemon, who: &[u8; 32]) -> Vec<SpaceId> {
    unheld(d, &Recovered::default(), who)
}

/// After asking `who` for `asked`: what came is never asked for again, and
/// when every ask went through and there is nothing else to ask, `who` has
/// answered, and is asked nothing more. A relationship that came may name
/// offers not asked for yet: those are asked next time. A contact who gives
/// nothing of a space has said no: their device knows this one as the
/// person's, or would not have answered it, and so knows of the recovery.
pub fn asked(d: &Daemon, who: &[u8; 32], asked: &[SpaceId], through: bool) {
    let came: Vec<String> = {
        let core = d.core();
        asked
            .iter()
            .filter(|s| core.spaces.get(*s).is_some_and(|h| h.space.is_some()))
            .map(hex::encode)
            .collect()
    };
    update_recovered(d, |r| {
        for s in came {
            if !r.got.contains(&s) {
                r.got.push(s);
            }
        }
        let left = unheld(d, r, who);
        let who = hex::encode(who);
        if through && left.iter().all(|s| asked.contains(s)) && !r.answered.contains(&who) {
            r.answered.push(who);
        }
    });
}

/// One change to `recovered.json` at a time: the sessions of every contact
/// record their answers in it at once.
static RECOVERED: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn update_recovered(d: &Daemon, change: impl FnOnce(&mut Recovered)) -> Option<()> {
    let _one = RECOVERED.lock().unwrap_or_else(|e| e.into_inner());
    let mut r = load_recovered(d)?;
    change(&mut r);
    save_recovered(d, &r);
    Some(())
}

fn load(d: &Daemon) -> Option<Under> {
    // the new recovery words: a secret file (D147)
    let b = match d.paths.read_secret(&d.paths.recovering()) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("the recovery under way: {e}");
            return None;
        }
    };
    serde_json::from_slice(&b).ok()
}

fn save(d: &Daemon, u: &Under) -> anyhow::Result<()> {
    let bytes = cardinal_crypto::Zeroizing::new(serde_json::to_vec(u)?);
    d.paths.write_secret(&d.paths.recovering(), &bytes)?;
    Ok(())
}

fn load_recovered(d: &Daemon) -> Option<Recovered> {
    let b = std::fs::read(d.paths.recovered()).ok()?;
    serde_json::from_slice(&b).ok()
}

fn save_recovered(d: &Daemon, r: &Recovered) {
    let bytes = serde_json::to_vec(r).unwrap_or_default();
    if let Err(e) = crate::paths::write_private(&d.paths.recovered(), &bytes, 0o600) {
        tracing::warn!("cannot keep the devices to pair again: {e}");
    }
}

fn phrase_of(u: &Under) -> anyhow::Result<RecoveryPhrase> {
    RecoveryPhrase::parse(&u.words).map_err(|e| anyhow::anyhow!("the recovery under way: {e}"))
}

fn identity_of(u: &Under) -> Option<EntryId> {
    hex::decode(u.identity.as_ref()?).ok()?.try_into().ok()
}

fn entry_of(u: &Under) -> Option<IdentityEntry> {
    IdentityEntry::decode(&hex::decode(u.entry.as_ref()?).ok()?).ok()
}

fn the_fingerprint(d: &Daemon, phrase: &RecoveryPhrase) -> String {
    fingerprint(
        phrase.root_signing_key().public_key(),
        Some(d.keys.link.public_key()),
    )
}

fn not_set_up(d: &Daemon) -> anyhow::Result<()> {
    anyhow::ensure!(
        d.core().identity.is_none() || load(d).is_none(),
        "this device was recovered: look at the recovery to see your new recovery words"
    );
    anyhow::ensure!(
        d.core().identity.is_none(),
        "this device already belongs to someone. Nothing was changed."
    );
    Ok(())
}

// ---- The helper, and what it carries --------------------------------------

/// One recovery helper starts at a time.
static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The helper, started if it is not running, and carrying from then on.
async fn helper(d: &Arc<Daemon>) -> anyhow::Result<Arc<Helper>> {
    let _one = STARTING.lock().await;
    if let Some(h) = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(h);
    }
    let h = crate::helper::start(d, None).await?;
    let (d2, h2) = (d.clone(), h.clone());
    tokio::spawn(async move { carrying(d2, h2).await });
    Ok(h)
}

/// Goes on with a recovery under way, after a restart.
pub fn resume(d: &Arc<Daemon>) {
    // a helper whose recovery ended, but whose directory could not go
    crate::helper::remove_left(d);
    if d.core().identity.is_some() {
        // a finished recovery's, kept for guardians not reached yet
        if kept(d) {
            keep(d);
        }
        return;
    }
    if load(d).is_none() {
        return;
    }
    let d = d.clone();
    tokio::spawn(async move {
        if let Err(e) = helper(&d).await {
            tracing::warn!("cannot go on with the recovery under way: {e:#}");
        }
    });
}

/// Carries, every second, for as long as `h` is this device's helper.
async fn carrying(d: Arc<Daemon>, h: Arc<Helper>) {
    loop {
        let still = d
            .helper
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|x| Arc::ptr_eq(x, &h));
        if !still || load(&d).is_none() {
            return;
        }
        if let Err(e) = carry_round(&d, &h).await {
            tracing::debug!("carrying the recovery: {e:#}");
            // tried again next time, changed or not
            h.seen.store(u64::MAX, std::sync::atomic::Ordering::SeqCst);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The helper's recovery relationships for `who`: each guardian it met,
/// and the space.
fn relationships(h: &Daemon, who: &EntryId) -> Vec<([u8; 32], SpaceId)> {
    h.core()
        .contacts()
        .into_iter()
        .filter(|c| for_recovery(c, who))
        .map(|c| (c.identity, c.space))
        .collect()
}

/// What the guardians wrote for a recovery of `who`, in all the helper's
/// relationships: the identity entries they carried, and their proposals,
/// in the order the helper met them.
fn gathered(h: &Daemon, who: &EntryId) -> (Vec<Vec<u8>>, Vec<Proposal>) {
    let rels = relationships(h, who);
    let core = h.core();
    let mut entries = Vec::new();
    let mut proposals = Vec::new();
    for (guardian, space) in rels {
        let Some(sp) = core.spaces.get(&space).and_then(|h| h.space.as_ref()) else {
            continue;
        };
        entries.extend(
            relationship::carried(sp)
                .into_iter()
                .filter(|c| c.author == guardian && c.identity == *who)
                .map(|c| c.entry),
        );
        proposals.extend(
            relationship::proposals(sp)
                .into_iter()
                .filter(|p| p.author == guardian && p.identity == *who),
        );
    }
    (entries, proposals)
}

/// The person's log as the guardians carried it, with their own logs
/// under its label, and `recover` if given.
fn working_log(entries: &[Vec<u8>], who: &EntryId, recover: Option<&[u8]>) -> Option<IdentityLog> {
    let decoded: Vec<IdentityEntry> = entries
        .iter()
        .map(Vec::as_slice)
        .chain(recover)
        .filter_map(|b| IdentityEntry::decode(b).ok())
        .collect();
    let genesis = decoded.iter().find(|e| e.is_genesis() && e.id() == *who)?;
    let mut log = IdentityLog::from_genesis(genesis.clone()).ok()?;
    // in any order: each is put in once its parents are
    for e in &decoded {
        if e.id() != *who {
            let _ = log.insert_any(e.clone());
        }
    }
    Some(log)
}

/// The log as of `parents`: its genesis and their causal past.
fn log_at(log: &IdentityLog, parents: &[EntryId]) -> Option<IdentityLog> {
    let genesis = log.get(&log.id())?.clone();
    let mut past = log.dag().ancestors_of(parents);
    past.extend(parents.iter().copied());
    let mut at = IdentityLog::from_genesis(genesis).ok()?;
    for e in log.entries() {
        if e.id() != log.id() && past.contains(&e.id()) {
            let _ = at.insert(e.clone());
        }
    }
    Some(at)
}

/// Whether a proposal can be signed as it is, on the log the guardians
/// carried: it acts under the policy in effect now, and its parents are
/// all held, valid (or decisions in effect), and descend from that policy.
fn usable(log: &IdentityLog, p: &Proposal) -> bool {
    let st = log.state();
    let current = log.current_policy().map(|c| c.entry);
    let held = |x: &EntryId| {
        log.get(x).is_some() && (*x == log.id() || st.valid.contains(x) || st.in_effect.contains(x))
    };
    !p.parents.is_empty()
        && current == Some(p.policy)
        && p.parents.iter().all(held)
        && p.parents
            .iter()
            .any(|x| *x == p.policy || log.dag().is_ancestor(&p.policy, x))
}

/// The proposal to sign, the device and admin keys the person had as of
/// its parents, which the `recover` removes, and the parents the `recover`
/// names: the first usable one, in the order the helper met the guardians.
/// One not usable yet (its parents still arriving) or ever (another
/// policy) is passed over.
fn choose<'a>(
    log: &IdentityLog,
    proposals: &'a [Proposal],
) -> Option<(&'a Proposal, Vec<KeyId>, Vec<EntryId>)> {
    proposals.iter().find_map(|p| {
        if !usable(log, p) {
            return None;
        }
        let at = log_at(log, &p.parents)?;
        let parents = at.parents_to_write();
        let from_policy = parents
            .iter()
            .any(|x| *x == p.policy || log.dag().is_ancestor(&p.policy, x));
        if !from_policy {
            return None;
        }
        let had = at.state().keys.keys().copied().collect();
        Some((p, had, parents))
    })
}

/// D263 (`profiles.md#account`, contact field 13): the helper's contact
/// with a guardian met through an invitation for whomever they named
/// (32 zero bytes) records the identity recovered once that guardian's
/// proposal names it, as the guardian's persona recorded it from the
/// start, so that both sides agree.
fn name_whom_recovered(h: &Helper, who: &EntryId) {
    let ops = h.d.core().recovery_named(who, &ANYONE);
    if ops.is_empty() {
        return;
    }
    let Some(acc) = h.d.core().account_id() else {
        return;
    };
    match h.d.write_and_push(&acc, ops) {
        Ok(_) => tracing::info!(
            "the helper's guardians' contacts name whom this recovers: {}",
            crate::core::short(who)
        ),
        Err(e) => tracing::debug!("naming whom this recovers in the helper's contacts: {e:#}"),
    }
}

/// Signs the `recover`, on the first proposal that can be signed, and
/// carries it and every guardian's acts on the person's log to every
/// guardian.
async fn carry_round(d: &Arc<Daemon>, h: &Arc<Helper>) -> anyhow::Result<()> {
    let Some(mut u) = load(d) else {
        return Ok(());
    };
    // Whom it recovers, if this device does not know yet: as the first
    // guardian to propose, through an invitation for whomever they named,
    // says.
    if identity_of(&u).is_none() {
        let named = {
            let hc = h.d.core();
            hc.contacts()
                .into_iter()
                .filter(|c| c.recovery_of == Some(ANYONE))
                .find_map(|c| {
                    let sp = hc.spaces.get(&c.space)?.space.as_ref()?;
                    relationship::proposals(sp)
                        .into_iter()
                        .find(|p| p.author == c.identity)
                        .map(|p| p.identity)
                })
        };
        if let Some(who) = named {
            u.identity = Some(hex::encode(who));
            save(d, &u)?;
            tracing::info!(
                "the guardian said whom this recovers: {}",
                crate::core::short(&who)
            );
        }
    }
    let Some(who) = identity_of(&u) else {
        return Ok(());
    };
    name_whom_recovered(h, &who);
    // Nothing changed at the helper since the last round: nothing to do.
    let seq = *h.d.changed.borrow();
    if u.entry.is_some() && h.seen.swap(seq, std::sync::atomic::Ordering::SeqCst) == seq {
        return Ok(());
    }
    let (entries, proposals) = gathered(&h.d, &who);
    if u.entry.is_none() {
        let log = working_log(&entries, &who, None);
        if let Some((p, had, parents)) = log.as_ref().and_then(|l| choose(l, &proposals)) {
            let phrase = phrase_of(&u)?;
            let root = phrase.root_signing_key();
            // never an entry whose signature this device cannot check, nor
            // one descending from it (D211): those of the proposal's past
            // it can check, at their heads
            let e = recover_entry(
                &who,
                &parents,
                &root,
                &[],
                d.keys.link.public_key(),
                p.policy,
                phrase.recovery_key_pair().public_key(),
            )?;
            u.entry = Some(hex::encode(e.encode()));
            u.forgotten = had.iter().map(hex::encode).collect();
            save(d, &u)?;
            tracing::info!(
                "recovery asked for, removing all {} of the person's devices; fingerprint {}",
                had.len(),
                the_fingerprint(d, &phrase)
            );
        }
    }
    // What goes to every guardian: the `recover`, and what the log keeps
    // of anyone else's: the causal pasts of acts on the person's log.
    let Some(mine) = entry_of(&u) else {
        return Ok(());
    };
    let mine = mine.encode();
    let mut out: Vec<Vec<u8>> = vec![mine.clone()];
    if let Some(log) = working_log(&entries, &who, Some(&mine)) {
        for a in log.attached() {
            out.extend(a.entries().map(IdentityEntry::encode));
        }
    }
    let out: Vec<(EntryId, Vec<u8>)> = out
        .into_iter()
        .filter_map(|b| Some((IdentityEntry::decode(&b).ok()?.id(), b)))
        .collect();
    for (guardian, space) in relationships(&h.d, &who) {
        // what was carried there already, by this run
        let new: Vec<(EntryId, Vec<u8>)> = {
            let known = h.carried.lock().unwrap_or_else(|e| e.into_inner());
            let there = known.get(&space);
            out.iter()
                .filter(|(id, _)| !there.is_some_and(|t| t.contains(id)))
                .cloned()
                .collect()
        };
        if new.is_empty() {
            continue;
        }
        let bytes: Vec<Vec<u8>> = new.iter().map(|(_, b)| b.clone()).collect();
        let n = h
            .on(move |hd| async move {
                let n = crate::guardians::carry(&hd, &space, &who, &bytes)?;
                // and to the guardian now, over any session there is
                let hd2 = hd.clone();
                tokio::spawn(async move { sync_with(&hd2, &guardian, &space).await });
                Ok(n)
            })
            .await?;
        tracing::debug!(
            "carried {n} of {} entries to a guardian, in {}",
            new.len(),
            crate::core::short(&space)
        );
        h.carried
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(space)
            .or_default()
            .extend(new.into_iter().map(|(id, _)| id));
    }
    Ok(())
}

pub(crate) fn recover_entry(
    identity: &EntryId,
    parents: &[EntryId],
    root: &cardinal_crypto::RootKey,
    keep: &[KeyId],
    link: &HybridPublicKey,
    policy: EntryId,
    recovery_key: &HybridPublicKey,
) -> anyhow::Result<IdentityEntry> {
    Ok(EntryBuilder::new(*identity, parents)
        .op(IdentityOp::recover(
            root.public_key(),
            keep,
            link,
            policy,
            recovery_key,
        ))
        .sign(root)?)
}

// ---- The person ----------------------------------------------------------

/// How a recovery under way stands, by what the guardians carried.
struct Standing {
    guardians: usize,
    proposed: usize,
    endorsed: usize,
    confirmed: usize,
    threshold: u64,
    in_effect: bool,
    /// The policy's delay, in seconds, doubled after an objection
    /// (`identity.md#how-guardians-act`).
    delay: u64,
}

fn standing(h: Option<&Arc<Helper>>, u: &Under) -> Option<(Standing, Option<IdentityLog>)> {
    let h = h?;
    let who = identity_of(u)?;
    let (entries, proposals) = gathered(&h.d, &who);
    let mine = entry_of(u);
    let log = working_log(&entries, &who, mine.as_ref().map(|e| e.encode()).as_deref());
    let mut s = Standing {
        guardians: relationships(&h.d, &who).len(),
        proposed: proposals.len(),
        endorsed: 0,
        confirmed: 0,
        threshold: 0,
        in_effect: false,
        delay: 0,
    };
    if let (Some(log), Some(e)) = (log.as_ref(), mine.as_ref()) {
        if let Some(r) = log.recovery(&e.id()) {
            if let Some(p) = log.policy(&r.policy) {
                s.endorsed = log.endorsed_by(&r.entry, &p, &[]).len();
                s.confirmed = log.confirmed_by(&r.entry, &p, &[]).len();
                s.threshold = p.threshold;
                let objected = crate::guardians::objected(log, &r.entry);
                s.delay = p.delay.saturating_mul(if objected { 2 } else { 1 });
            }
            s.in_effect = log.state().in_effect.contains(&r.entry);
        }
    }
    Some((s, log))
}

/// The devices to pair again, by the name the account gives each, if it
/// remembers one. One paired again already (D270) has its node carried to
/// its new key, and the old one deleted: it is listed `back`, by the name
/// the deleted node had, which it has again.
fn pair_again_of(d: &Daemon, keys: &[String]) -> Vec<crate::api::PairAgain> {
    let (names, carried) = device_names_back(d);
    keys.iter()
        .filter_map(|k| {
            let key: Option<KeyId> = hex::decode(k).ok().and_then(|b| b.try_into().ok());
            let back = key.and_then(|key| carried.get(&key).cloned());
            Some(crate::api::PairAgain {
                key: short_key(k)?,
                name: key
                    .and_then(|key| names.get(&key).cloned())
                    .or_else(|| back.clone()),
                back: back.map(|_| true),
            })
        })
        .collect()
}

/// The names the account gives the person's devices, by key: of the device
/// nodes in place, and of those deleted with no node of the key in place,
/// which a device paired again carried to its new key (D270).
fn device_names_back(d: &Daemon) -> (BTreeMap<KeyId, String>, BTreeMap<KeyId, String>) {
    let core = d.core();
    let mut live = BTreeMap::new();
    let mut gone = BTreeMap::new();
    if let Some(acc) = core.account().and_then(|h| h.space.as_ref()) {
        let st = acc.state();
        for n in st.children(&cardinal_space::ROOT) {
            if n.kind != cardinal_space::entry::NodeKind::Uint(account::DEVICE) {
                continue;
            }
            let key: Option<KeyId> = n
                .field(1)
                .and_then(|v| v.as_bytes())
                .and_then(|b| b.try_into().ok());
            let name = n
                .field(2)
                .and_then(|v| v.as_text())
                .unwrap_or("")
                .to_owned();
            if let Some(key) = key {
                if n.deleted {
                    gone.insert(key, name);
                } else {
                    live.insert(key, name);
                }
            }
        }
    }
    gone.retain(|k, _| !live.contains_key(k));
    (live, gone)
}

/// The start of a key kept in hex, as a reply gives it: its first eight
/// bytes. One that is not hex this software never writes, and is left
/// out.
fn short_key(k: &str) -> Option<[u8; 8]> {
    let b = hex::decode(k.get(..16).unwrap_or(k)).ok()?;
    match <[u8; 8]>::try_from(b.as_slice()) {
        Ok(key) => Some(key),
        Err(_) => {
            tracing::error!("a device's key, {k:?}, is not one");
            None
        }
    }
}

/// The setting in the person's journal that holds where their last
/// recovery has got to (clients.md, "The service holds where the recovery
/// has got to"; `profiles.md#journal-settings`, D301): journal kind 5,
/// its value a record `{1: begun, ms by the writer's clock, 2: by the
/// sheet, 3: the device that came back, 4: steps set aside [uint], 5:
/// devices no longer had [key], 6: devices still had [key]}`. One per
/// recovery: a device that recovers deletes any before it writes its own;
/// where there are more, the latest `begun` counts.
pub const STEPS: &str = cardinal_space::journal::RECOVERY_STEPS;

/// What [`STEPS`] holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Steps {
    /// 1: when the recovery began, ms by the writer's clock.
    pub begun: u64,
    /// 2: whether it was by the sheet.
    pub sheet: bool,
    /// 3: the device that came back.
    pub device: Option<[u8; 32]>,
    /// 4: the steps set aside, of 5 to 7.
    pub set_aside: Vec<u64>,
    /// 5: the devices the person no longer has.
    pub no_longer_had: Vec<[u8; 32]>,
    /// 6: the devices the person still has after the sheet.
    pub still_had: Vec<[u8; 32]>,
}

impl Steps {
    /// The setting's value, as [`STEPS`] holds it.
    pub fn to_value(&self) -> cardinal_encoding::Value {
        let keys = |v: &[[u8; 32]]| cardinal_encoding::Value::list(v.iter().map(|k| k.to_vec()));
        cardinal_encoding::Value::Record(
            cardinal_encoding::Record::new()
                .with(1, self.begun)
                .with(2, self.sheet)
                .with_opt(3, self.device.map(|k| k.to_vec()))
                .with(
                    4,
                    cardinal_encoding::Value::list(self.set_aside.iter().copied()),
                )
                .with(5, keys(&self.no_longer_had))
                .with(6, keys(&self.still_had)),
        )
    }

    /// Read as written; anything else, such as no `begun` or a step set
    /// aside outside 5 to 7, is malformed, and no steps at all: the
    /// setting counts as not written (D311).
    pub fn read(v: &cardinal_encoding::Value) -> Option<Steps> {
        let r = v.as_record()?;
        let keys = |n: u64| -> Option<Vec<[u8; 32]>> {
            r.opt_list(n)
                .ok()?
                .unwrap_or_default()
                .iter()
                .map(|k| k.as_bytes()?.try_into().ok())
                .collect()
        };
        Some(Steps {
            begun: r.uint(1).ok()?,
            sheet: r.opt_bool(2).ok()?.unwrap_or(false),
            device: r.opt_bytes_n::<32>(3).ok()?,
            set_aside: r
                .opt_list(4)
                .ok()?
                .unwrap_or_default()
                .iter()
                .map(|s| s.as_uint().filter(|s| (5..=7).contains(s)))
                .collect::<Option<_>>()?,
            no_longer_had: keys(5)?,
            still_had: keys(6)?,
        })
    }
}

/// The [`STEPS`] settings of a journal's state: each node, with what it
/// holds, the latest begun first.
fn steps_in(st: &cardinal_space::State) -> Vec<(cardinal_space::NodeId, Steps)> {
    let mut v: Vec<_> = cardinal_space::journal::settings_starting(st, STEPS)
        .into_iter()
        .filter(|(_, name, _)| name == STEPS)
        .filter_map(|(n, _, v)| Some((n, Steps::read(&v)?)))
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1.begun));
    v
}

/// Where the person's last recovery has got to, as the journal holds it:
/// of every journal read, the latest begun.
fn steps(d: &Daemon) -> Option<Steps> {
    let core = d.core();
    core.journal_states()
        .into_iter()
        .flat_map(steps_in)
        .map(|(_, s)| s)
        .max_by_key(|s| s.begun)
}

/// After a recovery here, by guardians or by the sheet: writes the
/// journal's [`STEPS`] for it, once the journal is here, in place of any
/// before (D301). After a recovery by guardians that is the new journal,
/// started at once; after `restore-from-host`, the journal once it
/// arrives. Each device of the person's then reads where the recovery has
/// got to there.
fn write_steps(d: &Arc<Daemon>) {
    let Some(r) = load_recovered(d) else {
        return;
    };
    let begun = match (r.restored_ms, r.forgotten.is_empty()) {
        (Some(t), true) => t,
        (_, false) => r.finished_ms.unwrap_or_else(crate::core::now_ms),
        _ => return,
    };
    if r.steps_written || d.core().identity.is_none() || d.core().journal_id().is_none() {
        return;
    }
    let s = Steps {
        begun,
        sheet: r.forgotten.is_empty(),
        device: Some(d.keys.key()),
        ..Steps::default()
    };
    let written = crate::journal::write(d, |st| {
        let mut ops: Vec<_> = steps_in(st)
            .into_iter()
            .map(|(n, _)| cardinal_space::SpaceOp::delete(n))
            .collect();
        ops.push(cardinal_space::journal::create_setting(STEPS, s.to_value()));
        ops
    });
    match written {
        Ok(_) => {
            update_recovered(d, |r| r.steps_written = true);
        }
        Err(e) => tracing::debug!("keeping where the recovery has got to: {e:#}"),
    }
}

/// After `restore-from-host` (`hosts.md#restore`): this device came back by
/// the recovery sheet. The journal's [`STEPS`] says so once it arrives.
pub fn restored(d: &Arc<Daemon>) {
    save_recovered(
        d,
        &Recovered {
            restored_ms: Some(crate::core::now_ms()),
            ..Recovered::default()
        },
    );
    write_steps(d);
}

/// Whether [`restored`] was noted here.
pub fn is_restored(d: &Daemon) -> bool {
    load_recovered(d).is_some_and(|r| r.restored_ms.is_some())
}

/// The start of each key, as replies give a device's.
fn starts(keys: &[[u8; 32]]) -> Vec<[u8; 8]> {
    keys.iter()
        .map(|k| k[..8].try_into().expect("8 of 32"))
        .collect()
}

/// `recover-steps`: the person sets a step of 5 to 7 aside or takes it up
/// again, or says of a device that they no longer have it or still have
/// it; held in the journal's [`STEPS`], for every device of theirs. Where
/// a recovery here has not written them yet, this writes them first, so
/// that the person's word is not refused for a slow journal (D300).
pub fn set_steps(
    d: &Arc<Daemon>,
    step: Option<u64>,
    set_aside: bool,
    device: Option<&[u8]>,
    had: bool,
) -> anyhow::Result<crate::api::RecoverStepsReply> {
    if steps(d).is_none() {
        write_steps(d);
    }
    let mut s = steps(d)
        .ok_or_else(|| anyhow::anyhow!("there is no recovery to carry on; nothing was changed"))?;
    anyhow::ensure!(
        step.is_some() || device.is_some(),
        "say which step or which device"
    );
    if let Some(n) = step {
        anyhow::ensure!(
            (5..=7).contains(&n),
            "only steps 5 to 7 can be set aside; nothing was changed"
        );
        s.set_aside.retain(|x| *x != n);
        if set_aside {
            s.set_aside.push(n);
            s.set_aside.sort_unstable();
        }
    }
    if let Some(given) = device {
        anyhow::ensure!(
            (8..=32).contains(&given.len()),
            "give a device by its key, or the first 8 bytes of it or more"
        );
        // any key the person's log ever named for a device or admin device
        let keys: Vec<KeyId> = {
            let core = d.core();
            let ident = core
                .identity
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("this device has no identity yet"))?;
            let mut v: Vec<KeyId> = ident
                .log
                .entries()
                .flat_map(|e| e.ops().to_vec())
                .filter_map(|o| match o.body() {
                    cardinal_identity::OpBody::AddKey { key, power, .. } if *power < 3 => {
                        Some(*key)
                    }
                    _ => None,
                })
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let found: Vec<KeyId> = keys.into_iter().filter(|k| k.starts_with(given)).collect();
        let key = match found.as_slice() {
            [k] => *k,
            [] => anyhow::bail!("that is none of your devices; nothing was changed"),
            _ => anyhow::bail!("that names more than one of your devices; give more of its key"),
        };
        s.no_longer_had.retain(|k| *k != key);
        s.still_had.retain(|k| *k != key);
        if had {
            s.still_had.push(key);
        } else {
            s.no_longer_had.push(key);
        }
    }
    // on the node of the latest begun in the journal written to, which
    // holds it once two named at once are one
    crate::journal::write(d, |st| {
        let value = s.to_value();
        match steps_in(st).into_iter().find(|(_, x)| x.begun == s.begun) {
            Some((node, _)) => vec![cardinal_space::SpaceOp::set(node, 2, Some(value))],
            None => vec![cardinal_space::journal::create_setting(STEPS, value)],
        }
    })?;
    Ok(crate::api::RecoverStepsReply {
        set_aside: s.set_aside.clone(),
        no_longer_had: starts(&s.no_longer_had),
        still_had: starts(&s.still_had),
    })
}

/// When the guardians may confirm, by this device's clock (ms), once
/// enough endorsed: the delay after this device first saw that, noted in
/// `u` now if it was not yet (clients.md, step 3).
fn confirm_from(d: &Daemon, u: &mut Under, s: Option<&Standing>) -> Option<u64> {
    let s = s?;
    if s.threshold == 0 || (s.endorsed as u64) < s.threshold {
        return None;
    }
    let since = match u.enough_since {
        Some(t) => t,
        None => {
            let t = crate::core::now_ms();
            u.enough_since = Some(t);
            if let Err(e) = save(d, u) {
                tracing::debug!("noting when enough endorsed: {e:#}");
            }
            t
        }
    };
    Some(since.saturating_add(s.delay.saturating_mul(1000)))
}

/// `cardinal2 recover`: what is under way on this device, or the devices
/// the last recovery left to pair again.
pub fn status(d: &Arc<Daemon>) -> anyhow::Result<crate::api::RecoverReply> {
    let Some(u) = load(d) else {
        // the kept helper's work wakes for one no longer a guardian
        if let_go_removed(d) {
            d.bump();
        }
        let r = load_recovered(d).unwrap_or_default();
        write_steps(d);
        let steps = steps(d);
        // the new words, after a recovery here, until they are written
        // down (D199)
        let (words, words_unreadable) = words_kept(d);
        return Ok(crate::api::RecoverReply {
            pair_again: Some(pair_again_of(d, &r.pair_again)),
            // as the spaces arrive, after the finish
            lost_devices: Some(lost_of(d)),
            kept_changes: Some(kept_of(d, &r)),
            kept_members: kept_members_of(d, &r, &lost_keys(&r)),
            not_heard: Some(not_heard_of(d, &r)),
            words,
            words_unreadable,
            set_aside: steps.as_ref().map(|s| s.set_aside.clone()),
            no_longer_had: steps.as_ref().map(|s| starts(&s.no_longer_had)),
            still_had: steps.as_ref().map(|s| starts(&s.still_had)),
            restored: steps.as_ref().and_then(|s| s.sheet.then_some(true)),
            ..cardinal_interface::new!(crate::api::RecoverReply { under_way: false })
        });
    };
    // `finish` made this device the person's but did not get to the end, as
    // when the service stopped: the words are shown this once, and what was
    // kept for the recovery goes.
    if d.core().identity.is_some() {
        // what the guardians gave back is taken up first: the helper's store
        // goes only after
        // the words are shown whatever happens here
        if let Err(e) = complete_install(d, &u) {
            tracing::warn!("taking up what the guardians gave back: {e:#}");
        }
        let _ = std::fs::remove_file(d.paths.recovering());
        // kept for the guardians who confirmed, until each holds this
        // device's first entries
        if kept(d) {
            keep(d);
        } else {
            let d2 = d.clone();
            tokio::spawn(async move {
                let _ = crate::helper::stop(&d2).await;
                crate::helper::remove_left(&d2);
            });
        }
        keep_words(d, &u, account_came_back(d));
        let r = load_recovered(d).unwrap_or_default();
        return Ok(crate::api::RecoverReply {
            finished: Some(true),
            pair_again: Some(pair_again_of(d, &u.forgotten)),
            words: Some(u.words),
            not_heard: Some(not_heard_of(d, &r)),
            ..cardinal_interface::new!(crate::api::RecoverReply { under_way: false })
        });
    }
    let phrase = phrase_of(&u)?;
    let h = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let s = standing(h.as_ref(), &u).map(|(s, _)| s);
    let held = match (h.as_ref(), identity_of(&u)) {
        (Some(h), Some(who)) => usize::from(account_back(&h.d.core(), &who)),
        _ => 0,
    };
    let mut u = u;
    let confirm_from_ms = confirm_from(d, &mut u, s.as_ref());
    Ok(crate::api::RecoverReply {
        confirm_from_ms,
        now_ms: confirm_from_ms.map(|_| crate::core::now_ms()),
        identity: u.identity.as_deref().and_then(identity_bytes),
        fingerprint: Some(the_fingerprint(d, &phrase)),
        helper: Some(h.is_some()),
        guardians: Some(s.as_ref().map_or(0, |s| s.guardians) as u64),
        proposed: Some(s.as_ref().map_or(0, |s| s.proposed) as u64),
        asked: Some(u.entry.is_some()),
        endorsed: Some(s.as_ref().map_or(0, |s| s.endorsed) as u64),
        confirmed: Some(s.as_ref().map_or(0, |s| s.confirmed) as u64),
        threshold: Some(s.as_ref().map_or(0, |s| s.threshold)),
        in_effect: Some(s.as_ref().is_some_and(|s| s.in_effect)),
        held: Some(held as u64),
        // the devices the recovery removes: before finishing, by key alone
        lost_devices: Some(
            u.forgotten
                .iter()
                .filter_map(|k| {
                    Some(crate::api::LostDevice {
                        key: short_key(k)?,
                        name: None,
                        set_aside: None,
                    })
                })
                .collect(),
        ),
        ..cardinal_interface::new!(crate::api::RecoverReply { under_way: true })
    })
}

/// The identity being recovered, kept in hex, as a reply gives it. One
/// that is not hex this software never writes, and is left out.
fn identity_bytes(h: &str) -> Option<[u8; 32]> {
    let id = hex::decode(h)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok());
    if id.is_none() {
        tracing::error!("the identity being recovered, {h:?}, is not one");
    }
    id
}

/// `cardinal2 recover start [CODE] [--identity ID]`: starts a recovery if
/// none is under way, and with CODE, a guardian's recovery invitation,
/// meets that guardian through the helper. `identity` is whom to recover,
/// where no code says.
pub async fn start(
    d: &Arc<Daemon>,
    code: Option<&str>,
    identity: Option<&crate::api::typed::Reference>,
) -> anyhow::Result<crate::api::RecoverStartReply> {
    not_set_up(d)?;
    let invitation = match code {
        Some(c) => {
            let inv = cardinal_contact::Invitation::from_text(c.trim())
                .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
            anyhow::ensure!(
                inv.recovery_of.is_some(),
                "that is not a recovery invitation. Ask a guardian for one: their device \
                 makes it."
            );
            Some(inv)
        }
        None => None,
    };
    let named = match identity {
        Some(i) => {
            let b = match i {
                // An old oddity, kept to the byte (DEVIATIONS.md, Old
                // oddities kept): text that is NUL and an id's hex once
                // trimmed is taken as that id, as the way by name trimmed
                // before it told text from an id given as bytes.
                crate::api::typed::Reference::Typed(t) => {
                    hex::decode(crate::api::id_hex(t.trim())).ok()
                }
                crate::api::typed::Reference::Id(b) => Some(b.clone()),
            };
            // named as the way by name held it: an id given as bytes, NUL
            // first (DEVIATIONS.md, Old oddities kept)
            Some(
                b.and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| {
                        anyhow::anyhow!("{} is not an identity id (64 hex digits)", i.held())
                    })?,
            )
        }
        None => None,
    };
    let mut u = load(d).unwrap_or_else(|| Under {
        words: RecoveryPhrase::generate().to_words().to_string(),
        identity: None,
        entry: None,
        forgotten: Vec::new(),
        finishing: false,
        words_written: false,
        enough_since: None,
    });
    let who = invitation.as_ref().and_then(|i| i.recovery_of).or(named);
    if let Some(who) = who {
        if let Some(was) = identity_of(&u) {
            anyhow::ensure!(
                was == who,
                "this device is recovering someone else; that is for another person"
            );
        }
        if let (Some(i), Some(n)) = (invitation.as_ref().and_then(|i| i.recovery_of), named) {
            anyhow::ensure!(i == n, "that invitation is for someone else");
        }
        u.identity = Some(hex::encode(who));
    }
    save(d, &u)?;
    let h = helper(d).await?;
    if let Some(inv) = invitation {
        let code = inv.to_text();
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        h.on(move |hd| async move {
            crate::contacts::accept(&hd, &code, None, Regard::default(), met, true).await
        })
        .await
        .map_err(|e| anyhow::anyhow!("could not reach that guardian: {e:#}"))?;
    }
    let phrase = phrase_of(&u)?;
    Ok(crate::api::RecoverStartReply {
        fingerprint: the_fingerprint(d, &phrase),
        identity: u.identity.as_deref().and_then(identity_bytes),
    })
}

/// `cardinal2 recover invite [--address ADDR]`: an invitation for a
/// guardian to take up on their device, where the two are together. It
/// names whom this device recovers, so only a guardian of theirs answers
/// it.
pub async fn invite(
    d: &Arc<Daemon>,
    at: Option<&str>,
) -> anyhow::Result<crate::api::RecoverInviteReply> {
    not_set_up(d)?;
    let u =
        load(d).ok_or_else(|| anyhow::anyhow!("no recovery is under way here: start one first"))?;
    // With no identity known yet, the invitation is for whomever the
    // guardian who takes it up says (DEVIATIONS.md).
    let who = identity_of(&u).unwrap_or(ANYONE);
    let h = helper(d).await?;
    let at = at.map(str::to_owned);
    let code = h
        .on(move |hd| async move {
            crate::contacts::invite_recovery(&hd, at.as_deref(), who).map(|i| i.to_text())
        })
        .await?;
    let phrase = phrase_of(&u)?;
    Ok(crate::api::RecoverInviteReply {
        code,
        fingerprint: the_fingerprint(d, &phrase),
    })
}

/// `cardinal2 recover cancel`: gives up the recovery under way on this
/// device: the words, the `recover`, and the helper with everything it
/// had go. The person tells each guardian not to confirm it.
pub async fn cancel(d: &Arc<Daemon>) -> anyhow::Result<crate::api::RecoverCancelReply> {
    let u = load(d);
    // nothing under way: a helper kept after the finish stays
    if u.is_none() {
        return Ok(crate::api::RecoverCancelReply { fingerprint: None });
    }
    let fp = u
        .as_ref()
        .and_then(|u| phrase_of(u).ok())
        .map(|p| the_fingerprint(d, &p));
    crate::helper::stop(d).await?;
    let _ = std::fs::remove_file(d.paths.recovering());
    crate::helper::remove_left(d);
    Ok(crate::api::RecoverCancelReply { fingerprint: fp })
}

/// `cardinal2 recover finish`: becomes the person's device once the
/// recovery is in effect, from the log the guardians carried, with new
/// account and files spaces. The recovery kept none of the old devices:
/// they are listed, to pair again.
pub async fn finish(
    d: &Arc<Daemon>,
    without_account: bool,
) -> anyhow::Result<crate::api::RecoverFinishReply> {
    // finished here already: the words again, until they are written down
    // (D199)
    if let Some((k, r)) = finished_again(d)? {
        return Ok(crate::api::RecoverFinishReply {
            words: k.words,
            account: k.account,
            pair_again: pair_again_of(d, &r.pair_again),
            lost_devices: lost_of(d),
            not_heard: Some(not_heard_of(d, &r)),
        });
    }
    not_set_up(d)?;
    let mut u = load(d).ok_or_else(|| {
        anyhow::anyhow!("no recovery is under way here; start one with a guardian's invitation")
    })?;
    phrase_of(&u)?;
    anyhow::ensure!(
        identity_of(&u).is_some(),
        "no guardian has been reached yet"
    );
    anyhow::ensure!(
        u.entry.is_some(),
        "no guardian has proposed your recovery yet; wait for one, or bring another's \
         invitation"
    );
    let h = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some((s, log)) = standing(h.as_ref(), &u) else {
        anyhow::bail!("the recovery helper is not running; try again in a moment");
    };
    if !s.in_effect {
        anyhow::bail!(
            "your guardians have not all confirmed yet: {} endorsed, {} confirmed, of {} \
             needed. Try again later.",
            s.endorsed,
            s.confirmed,
            s.threshold
        );
    }
    let log = log.expect("in effect");
    let given = copies(
        h.as_ref().expect("running"),
        &identity_of(&u).expect("checked"),
    );
    tracing::info!(
        "the guardians gave back {} sets, {} entries",
        given.len(),
        given.iter().map(|(_, e)| e.len()).sum::<usize>()
    );
    // Without the account the person starts with an empty one, for good:
    // only on their word.
    let back = account_back(
        &h.as_ref().expect("running").d.core(),
        &identity_of(&u).expect("checked"),
    );
    anyhow::ensure!(
        without_account || back,
        "your guardians have not given back your account yet: it comes once one of them and \
         this device are in touch. Try again in a moment. If none of them holds it, you can \
         go on without it, and start with an empty account."
    );
    // From here this device may become the person's at any moment: if it
    // stops before the end, `cardinal2 recover` shows the words.
    u.finishing = true;
    save(d, &u)?;
    save_recovered(
        d,
        &Recovered {
            pair_again: u.forgotten.clone(),
            forgotten: u.forgotten.clone(),
            finished_ms: Some(crate::core::now_ms()),
            ..Recovered::default()
        },
    );
    // the link keys the removed devices had, by their keys
    let log_links: Vec<(KeyId, [u8; 32])> = log
        .entries()
        .flat_map(|e| e.ops().to_vec())
        .filter_map(|o| match o.body() {
            cardinal_identity::OpBody::AddKey {
                key,
                link_key: Some(l),
                ..
            } => Some((*key, *l.x25519())),
            _ => None,
        })
        .collect();
    let logs = guardians_logs(
        h.as_ref().expect("running"),
        &identity_of(&u).expect("checked"),
    );
    // The guardians who confirmed: the helper is kept until each holds
    // this device's first entries, written next.
    let handing = handing_for(
        h.as_ref().expect("running"),
        &log,
        &entry_of(&u).expect("checked"),
    );
    update_recovered(d, |r| r.handing = Some(handing));
    let back = from_guardians(d, log, &u.words, given, logs).await?;
    update_recovered(d, |r| r.account_back = Some(back));
    // What the account remembers, if it came back; else the keys removed.
    let pair_again = match back {
        true => remembered(d),
        false => u.forgotten.clone(),
    };
    update_recovered(d, |r| {
        r.pair_again = pair_again.clone();
        r.finished_ms = Some(crate::core::now_ms());
    });
    // The removed devices' hosts leave the lists that name them, and the
    // secrets they held are made anew (`hosts.md#local-discovery`).
    after_removal(d, &forgotten_links(&log_links, &u.forgotten));
    // What the removed devices wrote is set aside, as after any recovery
    // that kept none of them, for the person to review, space by space
    // (D212); the genesis of each space the account lists is kept at once,
    // as each space arrives ([`tend_recovered`]).
    tend_recovered(d);
    let set_aside = lost_of(d);
    // The guardians see each other's confirmations before the helper goes.
    last_carry(d).await;
    keep_words(d, &u, back);
    let _ = std::fs::remove_file(d.paths.recovering());
    // and each who confirmed holds this device's first entries, or the
    // helper is kept until they do
    if kept(d) {
        keep(d);
    } else {
        update_recovered(d, |r| r.handing = None);
        crate::helper::stop(d).await?;
        crate::helper::remove_left(d);
    }
    let r = load_recovered(d).unwrap_or_default();
    Ok(crate::api::RecoverFinishReply {
        words: u.words,
        account: back,
        pair_again: pair_again_of(d, &pair_again),
        lost_devices: set_aside,
        not_heard: Some(not_heard_of(d, &r)),
    })
}

/// After a `finish` cut short once the device became the person's: takes
/// up what the guardians gave back, from the helper's store, as `finish`
/// would have, before the helper goes. Each step is idempotent.
fn complete_install(d: &Arc<Daemon>, u: &Under) -> anyhow::Result<()> {
    let Some(who) = identity_of(u) else {
        return Ok(());
    };
    let running = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let given = match running {
        Some(h) => copies(&h, &who),
        None => {
            let hp = crate::helper::paths(&d.paths);
            if !crate::core::has_identity(&hp) {
                return Ok(());
            }
            let keys = Arc::new(crate::keys::Keys::open(&hp)?);
            let mut hc = crate::core::Core::load(&hp, keys)?;
            hc.takes_recovery_copies = true;
            copies_in(&hc, &who)
        }
    };
    {
        let mut core = d.core();
        for (label, sealed) in &given {
            if let Err(e) = core.ingest_space(*label, sealed) {
                tracing::warn!("a set a guardian gave back: {e:#}");
            }
        }
        // the account whole; the rest waits for the person's review
        core.keep_account_back()?;
        if core.account_id().is_none() {
            let config = crate::config::Config::load(&d.paths.config())?;
            let keys = d.keys.clone();
            crate::setup::create_spaces(
                &mut core,
                &keys,
                &config,
                &crate::config::default_person(),
            )?;
        }
    }
    d.identity_changed();
    d.housekeeping();
    Ok(())
}

/// Whether an entry is not a `recover` (which the new root signs too).
fn recovery_entry_not(e: &IdentityEntry) -> bool {
    !e.ops()
        .iter()
        .any(|o| matches!(o.body(), cardinal_identity::OpBody::Recover { .. }))
}

/// Syncs a recovery relationship with the guardian's devices in touch, ten
/// seconds at most each.
async fn sync_with(hd: &Arc<Daemon>, guardian: &[u8; 32], space: &SpaceId) {
    for s in hd.sessions_of(guardian) {
        let r = tokio::time::timeout(Duration::from_secs(10), net::reconcile(hd, &s, *space)).await;
        if !matches!(r, Ok(Ok(()))) {
            tracing::debug!("a guardian's device did not sync the recovery");
        }
    }
}

/// The link keys of the removed devices `forgotten` (hex), from what
/// the log said of them.
fn forgotten_links(links: &[(KeyId, [u8; 32])], forgotten: &[String]) -> Vec<[u8; 32]> {
    links
        .iter()
        .filter(|(k, _)| forgotten.contains(&hex::encode(k)))
        .map(|(_, l)| *l)
        .collect()
}

/// After devices were removed, one by the person or every old one by a
/// recovery: each that was a host leaves the reach lists that name it,
/// with its tokens; and the discovery and presence secrets, which those
/// devices held, are made anew, the presence secret given again to each
/// trusted contact, and the advertisements follow (`hosts.md#local-discovery`).
/// Kept, they would let whoever holds a removed device recognize the
/// person's other devices nearby for as long as the secrets stood.
pub(crate) fn after_removal(d: &Arc<Daemon>, links: &[[u8; 32]]) {
    for l in links {
        crate::mailbox::take_out_removed(d, l);
    }
    let ops: Vec<cardinal_space::SpaceOp> = {
        let core = d.core();
        let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
            return;
        };
        acc.state()
            .children(&cardinal_space::ROOT)
            .into_iter()
            .filter(|n| {
                n.kind == cardinal_space::entry::NodeKind::Uint(account::SECRET) && !n.deleted
            })
            .filter(|n| {
                let p = n.field(1).and_then(|v| v.as_text());
                p == Some(crate::core::DISCOVERY_PURPOSE) || p == Some(crate::presence::PURPOSE)
            })
            .map(|n| cardinal_space::SpaceOp::delete(n.id))
            .collect()
    };
    let Some(acc) = d.core().account_id() else {
        return;
    };
    let mut ops = ops;
    let fresh: [u8; 32] = cardinal_crypto::random_bytes();
    ops.push(crate::core::create_secret(
        crate::core::DISCOVERY_PURPOSE,
        &fresh,
    ));
    if let Err(e) = d.write_and_push(&acc, ops) {
        tracing::warn!("cannot renew the discovery secrets after the removal: {e:#}");
        return;
    }
    // a new presence secret, given where it is due
    crate::presence::keep(d);
    tracing::info!("new discovery and presence secrets, after the removal");
}

/// What a recovery by guardians keeps at once of what the removed devices
/// wrote, as spaces arrive after the finish, however late: the genesis of
/// each space the returned account lists (`spaces.md#after-a-loss-the-person-reviews-each-space`,
/// "The genesis first", D212), so a relationship or a group the person
/// started carries on in the same space; and each `keep` another of their
/// devices wrote before the loss, written again: a succession kept so
/// stands (`spaces.md#a-succession-by-a-device-that-is-later-removed`).
/// Everything else waits for the person's review; a succession nothing
/// kept falls, the old space stands again, and whoever followed returns.
pub fn tend_recovered(d: &Arc<Daemon>) {
    // where the recovery has got to, in the account once it is here
    write_steps(d);
    // A keep written here can make a succession count that did not when
    // its space arrived, and the space was judged then, before the keep
    // (`Daemon::ingest` follows first): it is judged again now, or the
    // device would wait for something else to arrive to move
    // (`spaces.md#a-succession-by-a-device-that-is-later-removed`). The
    // geneses first: a keep written again may rest on one.
    let kept = keep_what_others_need(d);
    if keep_recovered(d) || kept {
        crate::following::follow(d);
    }
}

/// One pass of [`keep_for_others`] at a time: each reads what was gone
/// through, and writes it.
static GOING_THROUGH: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Keeps at once, unasked, what others rest on of what this person's
/// removed devices wrote, in the spaces held here
/// (`spaces.md#after-a-loss-the-person-reviews-each-space`, "The genesis and
/// the members first", D338; `core/for_others.rs`): with a removal this
/// device writes, when it learns of one, as spaces first held since arrive,
/// and on a start.
pub fn keep_for_others(d: &Arc<Daemon>) {
    if keep_what_others_need(d) {
        // a group whose genesis counts again may have moved on
        crate::following::follow(d);
    }
}

/// [`keep_for_others`], but for judging the spaces again; whether anything
/// was written.
fn keep_what_others_need(d: &Arc<Daemon>) -> bool {
    let removed = {
        let core = d.core();
        let st = core.identity.as_ref().map(|i| i.state());
        st.is_some_and(|s| s.removed().next().is_some())
    };
    if !removed {
        return false;
    }
    let written = {
        let _one = GOING_THROUGH.lock().unwrap_or_else(|e| e.into_inner());
        let mut gone = load_gone(d);
        let before = gone.clone();
        let written = d.core().keep_for_others(&mut gone);
        if gone != before {
            save_gone(d, &gone);
        }
        written
    };
    let any = !written.is_empty();
    for (space, bytes) in written {
        d.push(&space, vec![bytes]);
    }
    any
}

/// The removed keys gone through here, by space (`kept-for-others.json`:
/// key to spaces, in hex).
fn load_gone(d: &Daemon) -> crate::core::Gone {
    let read = std::fs::read(d.paths.kept_for_others()).ok();
    let by_hex: BTreeMap<String, Vec<String>> = read
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let id = |h: &String| -> Option<[u8; 32]> { hex::decode(h).ok()?.try_into().ok() };
    let spaces = |v: &Vec<String>| v.iter().filter_map(id).collect();
    let pairs = by_hex.iter();
    crate::core::Gone(
        pairs
            .filter_map(|(k, v)| Some((id(k)?, spaces(v))))
            .collect(),
    )
}

fn save_gone(d: &Daemon, gone: &crate::core::Gone) {
    let by_hex: BTreeMap<String, Vec<String>> = gone
        .0
        .iter()
        .map(|(k, v)| (hex::encode(k), v.iter().map(hex::encode).collect()))
        .collect();
    let bytes = serde_json::to_vec(&by_hex).unwrap_or_default();
    if let Err(e) = crate::paths::write_private(&d.paths.kept_for_others(), &bytes, 0o600) {
        tracing::warn!("cannot keep which removed devices were gone through: {e}");
    }
}

/// What [`tend_recovered`] keeps, pushed; whether anything was written.
fn keep_recovered(d: &Arc<Daemon>) -> bool {
    let Some(r) = load_recovered(d) else {
        return false;
    };
    if r.forgotten.is_empty() || d.core().identity.is_none() {
        return false;
    }
    let mut any = false;
    let mut push = |written: crate::core::Written| {
        for (space, bytes) in written {
            any = true;
            d.push(&space, vec![bytes]);
        }
    };
    // What the person kept before the loss stands, successions among it:
    // kept whenever written
    let kept = d.core().keep_earlier_keeps(&r.keys());
    match kept {
        Ok(written) => push(written),
        Err(e) => tracing::debug!("keeping what the person kept before: {e:#}"),
    }
    any
}

/// The group changes that stand though the device that made them was lost
/// (D84, D334), that the person has not dismissed, latest first: "Your lost
/// phone removed Cy from Garden club. Undo, if this wasn't you."
fn kept_of(d: &Daemon, r: &Recovered) -> Vec<crate::api::KeptChange> {
    kept_by_keys(d, r, &lost_keys(r))
}

/// Those of the devices `keys` alone, as a removal of one gives them.
pub fn kept_changes_of(d: &Daemon, keys: &[KeyId]) -> Vec<crate::api::KeptChange> {
    kept_by_keys(d, &load_recovered(d).unwrap_or_default(), keys)
}

fn kept_by_keys(d: &Daemon, r: &Recovered, keys: &[KeyId]) -> Vec<crate::api::KeptChange> {
    let core = d.core();
    core.standing_changes_of(keys)
        .into_iter()
        .filter(|(_, new)| !r.kept_seen.contains(&hex::encode(new)))
        .filter_map(|(old, new)| {
            let undone = r.undone.get(&hex::encode(new)).map(String::as_str);
            crate::groups::kept_change_of(&core, &old, &new, undone)
        })
        .collect()
}

/// The members the lost devices `keys` added who stay though nothing but
/// this person's `keep` of it vouches for that (D338), not dismissed: "Your
/// lost phone added Mal to Garden club, as an admin. Take them out, if this
/// wasn't you." None where there are none.
fn kept_members_of(
    d: &Daemon,
    r: &Recovered,
    keys: &[KeyId],
) -> Option<Vec<crate::api::KeptMember>> {
    if keys.is_empty() {
        return None;
    }
    let core = d.core();
    let me = core.me()?;
    let mut out: Vec<crate::api::KeptMember> = core
        .kept_members(keys)
        .into_iter()
        .filter(|m| !r.members_seen.contains(&seen_member(m)))
        .map(|m| {
            let sp = core.spaces.get(&m.space).and_then(|h| h.space.as_ref());
            let owner = sp.and_then(|sp| sp.owner());
            crate::api::KeptMember {
                space: m.space,
                name: core.space_called(&m.space),
                who: m.who,
                member: core.member_called(&m.space, &m.who),
                role: crate::groups::role_name(m.role).into(),
                mine: owner == Some(me),
                owner: owner
                    .filter(|o| *o != me)
                    .map(|o| core.member_called(&m.space, &o)),
                device: crate::groups::device_called(&core, &m.device).filter(|n| !n.is_empty()),
            }
        })
        .collect();
    out.sort_by(|a, b| (&a.name, a.space, &a.member).cmp(&(&b.name, b.space, &b.member)));
    // the same person, added before the space moved on and again after
    out.dedup_by(|a, b| a.space == b.space && a.who == b.who);
    (!out.is_empty()).then_some(out)
}

/// Those of the device `key` alone, as a removal of it gives them.
pub fn kept_members_by(d: &Daemon, key: &KeyId) -> Option<Vec<crate::api::KeptMember>> {
    kept_members_of(d, &load_recovered(d).unwrap_or_default(), &[*key])
}

/// A kept member as `Recovered::members_seen` holds one.
fn seen_member(m: &crate::core::KeptMember) -> String {
    format!("{}:{}", hex::encode(m.from), hex::encode(m.who))
}

/// What this device keeps of a loss, for a request about the changes that
/// stand after one: refused where there was none.
fn after_a_loss(d: &Daemon) -> anyhow::Result<Recovered> {
    load_recovered(d)
        .filter(|r| !lost_keys(r).is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("no recovery took place here, and no lost device was removed here")
        })
}

/// The group change that moved a group to `to` (hex), as [`kept_of`] lists
/// it, whether dismissed or not.
fn kept_change(d: &Daemon, r: &Recovered, to: &[u8]) -> anyhow::Result<SpaceId> {
    let to: SpaceId = to.try_into().ok().ok_or_else(|| {
        anyhow::anyhow!("a kept change is named by the group it moved to, in hex")
    })?;
    let kept = d.core().standing_changes_of(&lost_keys(r));
    anyhow::ensure!(
        kept.iter().any(|(_, new)| *new == to),
        "that is not a change a lost device of yours made that stands"
    );
    Ok(to)
}

/// `recover-undo`: the person undoes a group change that stands after a
/// loss (D84, D334), as its owner: a removal by moving the group on again
/// with whoever it dropped added back, a role change by giving the role
/// before back. A group handed on cannot be taken back: its new owner holds
/// it. Nothing is asked of anyone, and the change stays listed, undone,
/// until the person dismisses it.
///
/// The undo is kept as soon as the group has moved on, and answered again
/// as it was when asked again. Whoever it adds back whose relationship
/// this device does not hold yet (a contact not reached since the
/// recovery, who gives it back when they are, `hosts.md#restore`) is owed
/// the offer, which is written once the relationship is here
/// ([`offer_owed`]).
pub async fn undo_kept(d: &Arc<Daemon>, to: &[u8]) -> anyhow::Result<crate::api::RecoverUndoReply> {
    let r = after_a_loss(d)?;
    let to = kept_change(d, &r, to)?;
    if let Some(made) = r.undone.get(&hex::encode(to)) {
        // undone already: the group it made, as the undo answered
        let group = hex::decode(made).ok().and_then(|b| b.try_into().ok());
        let group = group.ok_or_else(|| anyhow::anyhow!("the undo kept here is not an id"))?;
        return Ok(crate::api::RecoverUndoReply {
            group,
            kept_changes: kept_of(d, &r),
        });
    }
    let undo = d.core().undo_of(&to)?;
    let done = crate::following::succeed(d, &to, |sp| crate::core::undo_named(sp, &undo)).await?;
    // Whoever it left out holds nothing that leads to the new group: it is
    // offered to them, as an addition is, now where their relationship is
    // here and otherwise once it is.
    let back: Vec<[u8; 32]> = undo.out.iter().map(|(w, _)| *w).collect();
    let owed = offer_where_held(d, &done.new, &back);
    update_recovered(d, |r| {
        r.undone.insert(hex::encode(to), hex::encode(done.new));
        if !owed.is_empty() {
            r.owed
                .entry(hex::encode(done.new))
                .or_default()
                .extend(owed.iter().map(hex::encode));
        }
    });
    d.bump();
    let r = load_recovered(d).unwrap_or_default();
    Ok(crate::api::RecoverUndoReply {
        group: done.new,
        kept_changes: kept_of(d, &r),
    })
}

/// Offers the group `id` to each of `who` whose relationship this device
/// holds: those it could not offer it to, for want of it, or for an error
/// writing it, to be offered later.
fn offer_where_held(d: &Arc<Daemon>, id: &SpaceId, who: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut owed = Vec::new();
    for w in who {
        if let Err(e) = crate::groups::offer_to(d, id, std::slice::from_ref(w)) {
            tracing::debug!(
                "the offer of {} to {} waits: {e:#}",
                hex::encode(&id[..4]),
                hex::encode(&w[..4])
            );
            owed.push(*w);
        }
    }
    owed
}

/// After a session with `who` has asked what it asks of them: each group
/// an undo owes them the offer of ([`undo_kept`]) is offered, as the group
/// it has moved on to since, where their relationship is here now; the
/// rest stays owed, but what no longer names them.
pub fn offer_owed(d: &Arc<Daemon>, who: &[u8; 32]) {
    let Some(r) = load_recovered(d) else {
        return;
    };
    let them = hex::encode(who);
    let groups: Vec<SpaceId> = r
        .owed
        .iter()
        .filter(|(_, to)| to.contains(&them))
        .filter_map(|(g, _)| hex::decode(g).ok()?.try_into().ok())
        .collect();
    let mut given = Vec::new();
    for g in groups {
        let now = d.core().current(&g);
        // Taken out again since, they are owed nothing: an offer of a group
        // that does not name them offers nothing.
        let named = {
            let core = d.core();
            let sp = core.spaces.get(&now).and_then(|h| h.space.as_ref());
            sp.is_none_or(|sp| sp.role_of(who).is_some())
        };
        if !named || offer_where_held(d, &now, &[*who]).is_empty() {
            given.push(hex::encode(g));
        }
    }
    if given.is_empty() {
        return;
    }
    update_recovered(d, |r| {
        for g in &given {
            if let Some(to) = r.owed.get_mut(g) {
                to.retain(|w| *w != them);
                if to.is_empty() {
                    r.owed.remove(g);
                }
            }
        }
    });
}

/// `recover-kept-seen`: the person dismissed the kept group changes `to`
/// names (each by the group it moved to), and the kept members `members`
/// does (D338): they are no longer listed. One they were not shown, which
/// came after, stays.
pub fn kept_seen(
    d: &Daemon,
    to: &[bytes::Bytes],
    members: &[crate::api::KeptMemberSeen],
) -> anyhow::Result<crate::api::KeptChangesReply> {
    let r = after_a_loss(d)?;
    let mut seen = Vec::new();
    for t in to {
        seen.push(hex::encode(kept_change(d, &r, t)?));
    }
    let kept = d.core().kept_members(&lost_keys(&r));
    let mut members_seen = Vec::new();
    for m in members {
        let these = kept.iter().filter(|k| k.space == m.space && k.who == m.who);
        let before = members_seen.len();
        members_seen.extend(these.map(seen_member));
        anyhow::ensure!(
            members_seen.len() > before,
            "that is not someone a lost device of yours added who stays"
        );
    }
    update_recovered(d, |r| {
        for s in members_seen {
            if !r.members_seen.contains(&s) {
                r.members_seen.push(s);
            }
        }
        for s in seen {
            if !r.kept_seen.contains(&s) {
                r.kept_seen.push(s);
            }
        }
    });
    d.bump();
    let r = load_recovered(d).unwrap_or_default();
    Ok(crate::api::KeptChangesReply {
        kept_changes: kept_of(d, &r),
        kept_members: kept_members_of(d, &r, &lost_keys(&r)),
    })
}

/// The person has just said that these hand-ons were theirs
/// (`group-confirm-move`): where a lost device made one, it is not listed
/// to them as something to look at, and it could not be undone anyway.
/// `moves` are the groups left, and `to`, where given, those moved to.
pub(crate) fn said_theirs(d: &Daemon, moves: &[bytes::Bytes], to: &[bytes::Bytes]) {
    let Some(r) = load_recovered(d) else {
        return;
    };
    let theirs: Vec<String> = d
        .core()
        .standing_changes_of(&lost_keys(&r))
        .into_iter()
        .filter(|(old, new)| {
            moves
                .iter()
                .enumerate()
                .any(|(i, m)| m[..] == old[..] && to.get(i).is_none_or(|t| t[..] == new[..]))
        })
        .map(|(_, new)| hex::encode(new))
        .filter(|new| !r.kept_seen.contains(new))
        .collect();
    if !theirs.is_empty() {
        update_recovered(d, |r| r.kept_seen.extend(theirs));
    }
}

/// The devices the recovery removed, with how much of what each wrote is
/// set aside in the spaces held now.
fn lost_of(d: &Daemon) -> Vec<crate::api::LostDevice> {
    let Some(r) = load_recovered(d) else {
        return Vec::new();
    };
    r.forgotten
        .iter()
        .filter_map(|k| hex::decode(k).ok()?.try_into().ok())
        .map(|k: KeyId| {
            let left = d.core().unwitnessed_work(&k).map(|w| w.len()).unwrap_or(0);
            crate::api::LostDevice {
                key: crate::api::short_id(&k),
                name: d.core().device_names().get(&k).cloned(),
                set_aside: Some(left as u64),
            }
        })
        .collect()
}

/// Carries what is left to carry, the new root's entries among it, and
/// hands each guardian's devices in touch the relationship as the helper
/// holds it, ten seconds at most each, so that every guardian sees the
/// recovery in effect and knows this device. Who confirmed and took it is
/// no longer waited for (`Recovered::handing`); who did not, is handed it
/// as they come into reach ([`keep_handing`]).
async fn last_carry(d: &Arc<Daemon>) {
    let h = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (Some(h), Some(who)) = (h, load(d).as_ref().and_then(identity_of)) else {
        return;
    };
    if let Err(e) = carry_round(d, &h).await {
        tracing::debug!("carrying the recovery: {e:#}");
    }
    // What the new root wrote, taking the identity up: the guardians know
    // this device by it, and that their personas' purpose is over.
    let root = load(d).as_ref().and_then(entry_of).map(|e| e.signer());
    let mine = root.map(|r| new_root_entries(d, &r)).unwrap_or_default();
    let held = h
        .on(move |hd| async move {
            let mut held = Vec::new();
            for (guardian, space) in relationships(&hd, &who) {
                if let Err(e) = crate::guardians::carry(&hd, &space, &who, &mine) {
                    tracing::debug!("carrying the new device's entries: {e:#}");
                }
                if hand_over(&hd, &guardian, &space).await {
                    held.push(guardian);
                }
            }
            Ok(held)
        })
        .await
        .unwrap_or_default();
    update_recovered(d, |r| {
        if let Some(handing) = r.handing.as_mut() {
            for guardian in held {
                handed(handing, &guardian);
            }
        }
    });
}

/// `guardian` holds this device's first entries: no longer waited for.
fn handed(handing: &mut Handing, guardian: &[u8; 32]) {
    let g = hex::encode(guardian);
    handing.guardians.retain(|x| x.persona != g);
}

/// The new root's entries in this device's log but the `recover`: this
/// device's first, by which the guardians know it.
fn new_root_entries(d: &Daemon, root: &KeyId) -> Vec<Vec<u8>> {
    let core = d.core();
    core.identity
        .as_ref()
        .map(|i| {
            i.log
                .entries()
                .filter(|e| e.signer() == *root && recovery_entry_not(e))
                .map(IdentityEntry::encode)
                .collect()
        })
        .unwrap_or_default()
}

/// Hands each of a guardian's devices in touch their relationship with the
/// helper as the helper holds it, until that device holds every entry of
/// it, ten seconds at most each: what the helper wrote last, and what it
/// stands on, without which the guardian's device holds it but cannot take
/// it up. Returns whether one of them holds it all. A notice still on its
/// way, or what the guardian asks for after a reconcile, is lost when the
/// helper goes, and the helper goes only once every guardian who confirmed
/// holds it here. A guardian without the new root's entries never learns
/// this device's link key, and so never answers it
/// (`link.md#silence-and-cookies`): the person's new device could not reach
/// that guardian, nor anyone who learns of it only from them.
async fn hand_over(hd: &Arc<Daemon>, guardian: &[u8; 32], space: &SpaceId) -> bool {
    let ids: Vec<[u8; 32]> = hd.core().set(space).iter().copied().collect();
    if ids.is_empty() {
        return false;
    }
    let mut held = false;
    for s in hd.sessions_of(guardian) {
        let given = async {
            for _ in 0..100 {
                let theirs = net::held_by(&s, *space, &ids).await?;
                let missing: Vec<Vec<u8>> = {
                    let core = hd.core();
                    ids.iter()
                        .filter(|id| !theirs.contains(*id))
                        .filter_map(|id| core.get(space, id))
                        .collect()
                };
                if missing.is_empty() {
                    return anyhow::Ok(());
                }
                for entry in missing {
                    net::send_objects(&s, *space, vec![entry]).await?;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::bail!("that device did not take them")
        };
        match tokio::time::timeout(Duration::from_secs(10), given).await {
            Ok(Ok(())) => held = true,
            Ok(Err(e)) => {
                tracing::warn!("a guardian's device did not take the recovery's end: {e:#}")
            }
            Err(_) => tracing::warn!("a guardian's device did not take the recovery's end in time"),
        }
    }
    held
}

/// What the helper is kept for after the finish: each guardian of the
/// recovery `mine` that confirmed it, and that the helper met.
fn handing_for(h: &Helper, log: &IdentityLog, mine: &IdentityEntry) -> Handing {
    let who = log.id();
    let confirmed = log
        .recovery(&mine.id())
        .and_then(|r| Some(log.confirmed_by(&r.entry, &log.policy(&r.policy)?, &[])))
        .unwrap_or_default();
    let core = h.d.core();
    let guardians = core
        .contacts()
        .into_iter()
        .filter(|c| for_recovery(c, &who) && confirmed.contains(&c.identity))
        .map(|c| NotHeard {
            persona: hex::encode(c.identity),
            space: hex::encode(c.space),
            person: guardian_of(&core, &c, &who).map(hex::encode),
        })
        .collect();
    Handing {
        identity: hex::encode(who),
        root: hex::encode(mine.signer()),
        port: h.port(),
        guardians,
    }
}

/// The guardian a persona acts for, by the log it carried under the
/// guardian's own id once it confirmed ([`guardians_logs`]).
fn guardian_of(
    core: &crate::core::Core,
    c: &account::ContactRecord,
    who: &EntryId,
) -> Option<[u8; 32]> {
    let sp = core.spaces.get(&c.space)?.space.as_ref()?;
    relationship::carried(sp)
        .into_iter()
        .find(|x| x.author == c.identity && x.identity != *who)
        .map(|x| x.identity)
}

/// The guardians who confirmed and have not heard of this device yet, by
/// the names this person gives them.
fn not_heard_of(d: &Daemon, r: &Recovered) -> Vec<String> {
    let Some(handing) = r.handing.as_ref() else {
        return Vec::new();
    };
    let core = d.core();
    handing
        .guardians
        .iter()
        .map(|g| guardian_name(&core, g))
        .collect()
}

/// What this person calls a guardian who has not heard of this device.
fn guardian_name(core: &crate::core::Core, g: &NotHeard) -> String {
    guardian_person(core, g)
        .and_then(|p| {
            core.contacts()
                .into_iter()
                .find(|c| c.identity == p && c.recovery_of.is_none())
                .map(|c| c.petname)
        })
        .unwrap_or_else(|| "a guardian".to_owned())
}

/// The guardian a persona not heard from acts for: by the log it carried,
/// or else by whom the account says this person named with that persona.
fn guardian_person(core: &crate::core::Core, g: &NotHeard) -> Option<[u8; 32]> {
    g.person().or_else(|| {
        let persona = g.persona()?;
        crate::guardians::named_policies(core)
            .into_iter()
            .flat_map(|(_, named)| named)
            .find(|(_, p)| *p == persona)
            .map(|(c, _)| c)
    })
}

/// The guardians not heard from that this person's guardians no longer
/// include, by persona (hex): a change of guardians in effect since the
/// recovery, as this person named it, names neither them nor their
/// persona. While the policy the recovery acted under is still the
/// current one, or the account does not say whom the current one names,
/// nobody is let go.
fn no_longer_guardians(d: &Daemon, handing: &Handing) -> Vec<String> {
    let core = d.core();
    let Some(ident) = core.identity.as_ref() else {
        return Vec::new();
    };
    let Some(current) = ident.log.current_policy() else {
        return Vec::new();
    };
    let root: Option<KeyId> = hex::decode(&handing.root)
        .ok()
        .and_then(|b| b.try_into().ok());
    let under = ident
        .log
        .recoveries()
        .into_iter()
        .find(|r| Some(r.root) == root)
        .map(|r| r.policy);
    if under.is_none_or(|p| p == current.entry) {
        return Vec::new();
    }
    let Some(named) = crate::guardians::named_policies(&core)
        .into_iter()
        .find(|(p, _)| *p == current.entry)
        .map(|(_, named)| named)
    else {
        return Vec::new();
    };
    handing
        .guardians
        .iter()
        .filter(|g| {
            let person = guardian_person(&core, g);
            !named
                .iter()
                .any(|(c, p)| Some(*c) == person || g.persona() == Some(*p))
        })
        .map(|g| g.persona.clone())
        .collect()
}

/// Stops waiting for each guardian not heard from whom this person's
/// guardians no longer include ([`no_longer_guardians`]). Returns whether
/// any was let go.
fn let_go_removed(d: &Daemon) -> bool {
    let Some(handing) = load_recovered(d).and_then(|r| r.handing) else {
        return false;
    };
    let gone = no_longer_guardians(d, &handing);
    if gone.is_empty() {
        return false;
    }
    tracing::info!(
        "{} guardian(s) not heard from are no longer guardians: not waited for",
        gone.len()
    );
    update_recovered(d, |r| {
        if let Some(x) = r.handing.as_mut() {
            x.guardians.retain(|g| !gone.contains(&g.persona));
        }
    });
    true
}

/// `cardinal2 recover stop-waiting NAME|--all`: on the person's word, the
/// helper kept after the finish stops waiting for one guardian who has not
/// heard of this device, or for all of them. Their devices then do not
/// answer this one until they learn of it some other way; nothing else is
/// given up. Once nobody is waited for, the helper goes.
pub async fn stop_waiting(
    d: &Arc<Daemon>,
    who: Option<crate::api::Ref<'_>>,
    all: bool,
) -> anyhow::Result<crate::api::RecoverStopWaitingReply> {
    anyhow::ensure!(
        who.is_some() != all,
        "name one guardian who has not heard of this device, or say all of them"
    );
    let handing = load_recovered(d)
        .and_then(|r| r.handing)
        .filter(|h| !h.guardians.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("no guardian is waited for: every one who confirmed has heard")
        })?;
    let stopped: Vec<NotHeard> = match who {
        None => handing.guardians.clone(),
        Some(w) => {
            let c = crate::contacts::find_ref(d, w)?;
            let core = d.core();
            let found: Vec<NotHeard> = handing
                .guardians
                .iter()
                .filter(|g| guardian_person(&core, g) == Some(c.identity))
                .cloned()
                .collect();
            anyhow::ensure!(
                !found.is_empty(),
                "{} is not among the guardians who have not heard of this device",
                c.petname
            );
            found
        }
    };
    let names: Vec<String> = {
        let core = d.core();
        stopped.iter().map(|g| guardian_name(&core, g)).collect()
    };
    update_recovered(d, |r| {
        if let Some(x) = r.handing.as_mut() {
            x.guardians
                .retain(|g| !stopped.iter().any(|s| s.persona == g.persona));
        }
    });
    tracing::info!(
        "on the person's word, {} guardian(s) no longer waited for",
        names.len()
    );
    if !kept(d) {
        drop_kept(d).await;
    }
    let r = load_recovered(d).unwrap_or_default();
    Ok(crate::api::RecoverStopWaitingReply {
        not_heard: not_heard_of(d, &r),
        stopped: names,
    })
}

/// Drops the helper kept after the finish, once nobody is waited for.
async fn drop_kept(d: &Arc<Daemon>) {
    update_recovered(d, |r| r.handing = None);
    // a finish cut short goes on in `status`, which drops it then
    if load(d).is_none() {
        let _ = crate::helper::stop(d).await;
        crate::helper::remove_left(d);
    }
}

/// Keeps the helper after the finish, started again if it is not
/// running, at the port it had, and hands this device's first entries to
/// each guardian who confirmed as they come into reach ([`keep_handing`]).
fn keep(d: &Arc<Daemon>) {
    let d = d.clone();
    tokio::spawn(async move {
        let h = {
            let _one = STARTING.lock().await;
            let running = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
            match running {
                Some(h) => h,
                None => {
                    let port = load_recovered(&d)
                        .and_then(|r| r.handing)
                        .and_then(|h| h.port);
                    match crate::helper::start(&d, port).await {
                        Ok(h) => h,
                        Err(e) => {
                            tracing::warn!("cannot start the recovery helper again: {e:#}");
                            return;
                        }
                    }
                }
            }
        };
        let port = h.port();
        update_recovered(&d, |r| {
            if let Some(x) = r.handing.as_mut() {
                x.port = port.or(x.port);
            }
        });
        if !h.handing.swap(true, std::sync::atomic::Ordering::SeqCst) {
            keep_handing(d, h).await;
        }
    });
}

/// What the helper may do once the finish is past: no more than hand this
/// device's first entries over. It meets nobody new, its invitations
/// cancelled, and holds none of what the guardians gave back, which this
/// device took up.
async fn restrict(h: &Arc<Helper>) {
    let r = h
        .on(|hd| async move {
            crate::contacts::cancel_outstanding(&hd)?;
            let mut core = hd.core();
            let personas: Vec<[u8; 32]> = core
                .contacts()
                .into_iter()
                .filter(|c| c.recovery_of.is_some())
                .map(|c| c.identity)
                .collect();
            let held: Vec<[u8; 32]> = personas.iter().flat_map(|p| core.held_taken(p)).collect();
            core.takes_recovery_copies = false;
            for l in held {
                core.drop_held(&l);
            }
            Ok(())
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("cannot hold the kept recovery helper back: {e:#}");
    }
}

/// How long a guardian's device that did not take the entries waits before
/// it is handed them again, while in touch.
const HAND_AGAIN: Duration = Duration::from_secs(30);

/// The kept helper's work: hands this device's first entries to each
/// guardian who confirmed, as a device of theirs comes into touch (the
/// helper's or this device's sessions changing wake it, and a minute at
/// most), and drops the helper once the last of them holds them.
async fn keep_handing(d: Arc<Daemon>, h: Arc<Helper>) {
    let mut helper_changed = h.d.changed.subscribe();
    let mut changed = d.changed.subscribe();
    let mut stopping = d.stopping.subscribe();
    let mut tried: std::collections::HashMap<[u8; 32], std::time::Instant> = Default::default();
    let mut restricted = false;
    tracing::info!(
        "the recovery helper is kept for the guardians who have not heard of this device"
    );
    loop {
        let still = d
            .helper
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|x| Arc::ptr_eq(x, &h));
        if !still || *d.stopping.borrow() {
            return;
        }
        // who is no longer a guardian is not waited for
        let_go_removed(&d);
        if !kept(&d) {
            break;
        }
        // the finish is past: taken up, and nothing more for the helper
        let past = load(&d).is_none() && d.core().identity.is_some();
        if past && !restricted {
            restrict(&h).await;
            restricted = true;
        }
        if d.core().identity.is_some() {
            hand_round(&d, &h, &mut tried).await;
        }
        tokio::select! {
            _ = helper_changed.changed() => {}
            _ = changed.changed() => {}
            _ = stopping.wait_for(|v| *v) => return,
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
        }
    }
    tracing::info!("nobody who confirmed is waited for: the recovery helper goes");
    drop_kept(&d).await;
}

/// One round of [`keep_handing`]: each guardian not known to hold this
/// device's first entries, whose device is in touch, is handed them.
async fn hand_round(
    d: &Arc<Daemon>,
    h: &Arc<Helper>,
    tried: &mut std::collections::HashMap<[u8; 32], std::time::Instant>,
) {
    let Some(handing) = load_recovered(d).and_then(|r| r.handing) else {
        return;
    };
    let who: Option<EntryId> = hex::decode(&handing.identity)
        .ok()
        .and_then(|b| b.try_into().ok());
    let root: Option<KeyId> = hex::decode(&handing.root)
        .ok()
        .and_then(|b| b.try_into().ok());
    let (Some(who), Some(root)) = (who, root) else {
        tracing::warn!("what the recovery helper is kept for cannot be read: it goes");
        update_recovered(d, |r| r.handing = None);
        return;
    };
    let mine = new_root_entries(d, &root);
    for g in handing.guardians {
        let (Some(persona), Some(space)) = (g.persona(), g.space()) else {
            update_recovered(d, |r| {
                if let Some(x) = r.handing.as_mut() {
                    x.guardians.retain(|x| x.persona != g.persona);
                }
            });
            continue;
        };
        // Their own device answers this one: it knows it.
        if g.person().is_some_and(|p| !d.sessions_of(&p).is_empty()) {
            update_recovered(d, |r| {
                if let Some(x) = r.handing.as_mut() {
                    handed(x, &persona);
                }
            });
            continue;
        }
        if h.d.sessions_of(&persona).is_empty()
            || tried
                .get(&persona)
                .is_some_and(|t| t.elapsed() < HAND_AGAIN)
        {
            continue;
        }
        let mine = mine.clone();
        let r = h
            .on(move |hd| async move {
                // carried there once, whatever stopped before
                crate::guardians::carry(&hd, &space, &who, &mine)?;
                Ok(hand_over(&hd, &persona, &space).await)
            })
            .await;
        match r {
            Ok(true) => {
                tracing::info!("a guardian who confirmed now knows this device");
                tried.remove(&persona);
                update_recovered(d, |r| {
                    if let Some(x) = r.handing.as_mut() {
                        handed(x, &persona);
                    }
                });
            }
            Ok(false) => {
                tried.insert(persona, std::time::Instant::now());
            }
            Err(e) => {
                tracing::debug!("handing the recovery's end to a guardian: {e:#}");
                tried.insert(persona, std::time::Instant::now());
            }
        }
    }
}

/// The sets the guardians' personas gave the helper to hold (D80): the
/// sealed account and each one's relationship space with the person, by
/// label, with every sealed entry of each; the account first.
fn copies(h: &Helper, who: &EntryId) -> Vec<([u8; 32], Vec<Vec<u8>>)> {
    copies_in(&h.d.core(), who)
}

/// The sets the guardians' personas name as the account: the one a new
/// device must have back.
fn account_labels(core: &crate::core::Core, who: &EntryId) -> Vec<[u8; 32]> {
    core.contacts()
        .into_iter()
        .filter(|c| for_recovery(c, who))
        .filter_map(|c| {
            let sp = core.spaces.get(&c.space)?.space.as_ref()?;
            relationship::held_account(sp, &c.identity)
        })
        .collect()
}

/// Whether the account is among what the guardians gave back.
fn account_back(core: &crate::core::Core, who: &EntryId) -> bool {
    account_labels(core, who)
        .iter()
        .any(|l| core.set(l).iter().next().is_some())
}

/// The guardians' own logs, which each guardian's persona carried under
/// the guardian's own id: the person's contacts, whose devices the new
/// device knows by them.
fn guardians_logs(h: &Helper, who: &EntryId) -> Vec<([u8; 32], Vec<Vec<u8>>)> {
    let core = h.d.core();
    let mut by: BTreeMap<[u8; 32], Vec<Vec<u8>>> = BTreeMap::new();
    for c in core.contacts().into_iter().filter(|c| for_recovery(c, who)) {
        let Some(sp) = core.spaces.get(&c.space).and_then(|x| x.space.as_ref()) else {
            continue;
        };
        // one log a persona: its guardian's own
        let mut theirs: Option<[u8; 32]> = None;
        for x in relationship::carried(sp) {
            if x.author == c.identity && x.identity != *who {
                if theirs.is_some_and(|t| t != x.identity) {
                    continue;
                }
                theirs = Some(x.identity);
                by.entry(x.identity).or_default().push(x.entry);
            }
        }
    }
    by.into_iter().collect()
}

/// [`copies`], from a helper's core, running or not.
fn copies_in(core: &crate::core::Core, who: &EntryId) -> Vec<([u8; 32], Vec<Vec<u8>>)> {
    let rels: Vec<([u8; 32], SpaceId)> = core
        .contacts()
        .into_iter()
        .filter(|c| for_recovery(c, who))
        .map(|c| (c.identity, c.space))
        .collect();
    let mut labels: Vec<[u8; 32]> = Vec::new();
    for (persona, _) in rels {
        for l in core.held_taken(&persona) {
            if !labels.contains(&l) {
                labels.push(l);
            }
        }
    }
    // the account first: it names the contacts whose logs come before the
    // other sets (`setup::install_recovered`, D207)
    let account = account_labels(core, who);
    labels.sort_by_key(|l| !account.contains(l));
    labels
        .into_iter()
        .map(|l| {
            let ids: Vec<[u8; 32]> = core.set(&l).iter().copied().collect();
            let all = ids.iter().filter_map(|id| core.get(&l, id)).collect();
            (l, all)
        })
        .collect()
}

/// Becomes the person's device from what the guardians carried: adds this
/// device with the root, sets a fresh encryption key, and takes up the
/// account and the guardians' relationships they held, sealed, opened now
/// with the encryption key the guardian key opened (D80). With no account
/// among them, new account and files spaces are made. Returns whether the
/// account came back.
async fn from_guardians(
    d: &Arc<Daemon>,
    log: IdentityLog,
    words: &str,
    copies: Vec<([u8; 32], Vec<Vec<u8>>)>,
    logs: Vec<([u8; 32], Vec<Vec<u8>>)>,
) -> anyhow::Result<bool> {
    let keys = d.keys.clone();
    let root = RecoveryPhrase::parse(words)?.root_signing_key();
    let mut all = crate::core::log_bytes(&log);
    let entries =
        tokio::task::spawn_blocking(move || crate::core::recovered_entries(log, &keys, &root))
            .await??;
    all.extend(entries.into_iter().map(|(e, _)| e));
    let config = crate::config::Config::load(&d.paths.config())?;
    let person = crate::config::default_person();
    let paths = d.paths.clone();
    let (back, old_journals) = tokio::task::spawn_blocking(move || {
        crate::setup::install_recovered(&paths, &all, &copies, &logs, &config, &person)
    })
    .await??;
    // the journals named before the new one, taken in if a host gives one
    // back (D246)
    update_recovered(d, |r| {
        r.old_journals = old_journals.iter().map(hex::encode).collect();
    });
    // the lost devices held the person's guardian keys: they are told whom
    // for (D247)
    crate::guardians::note_loss(d);
    crate::control::reload(d)?;
    d.identity_changed();
    // this device in the account, and its placement, as for any device
    d.housekeeping();
    Ok(back)
}

/// The devices the account remembers, but this one: the person's other
/// devices and hosts, which the recovery removed, to pair again.
fn remembered(d: &Daemon) -> Vec<String> {
    let core = d.core();
    let me = d.keys.key();
    let Some(acc) = core.account().and_then(|a| a.space.as_ref()) else {
        return Vec::new();
    };
    account::devices(acc.state())
        .into_iter()
        .filter(|x| x.key != me)
        .map(|x| hex::encode(x.key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cardinal_crypto::HybridKeyPair;
    use cardinal_identity::{Created, DeviceKeys, Power};

    /// The new recovery words kept here and unreadable are said to be, in
    /// words for the person, and never taken for words there are none of.
    #[test]
    fn unreadable_recovery_words_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::at(dir.path());
        assert!(load_words(&paths).unwrap().is_none());
        let kept = KeptWords {
            words: "one two three".into(),
            account: true,
        };
        let bytes = serde_json::to_vec(&kept).unwrap();
        paths.write_secret(&paths.recovery_words(), &bytes).unwrap();
        assert_eq!(load_words(&paths).unwrap().unwrap().words, kept.words);
        let under_a_key = [&crate::secrets::MAGIC[..], &[7; 80]].concat();
        for bad in [&under_a_key[..], b"{", b""] {
            std::fs::write(paths.recovery_words(), bad).unwrap();
            let said = load_words(&paths).err().expect("reported").to_string();
            assert!(said.contains("recovery words are kept on this device"));
        }
    }

    /// D311 (`profiles.md#journal-settings`): `recovery steps` not of its
    /// shape, with no `begun` or a step set aside outside 5 to 7, is
    /// malformed, and counts as not written.
    #[test]
    fn recovery_steps_not_of_their_shape_are_none() {
        use cardinal_encoding::{Record, Value};
        let good = Steps {
            begun: 7,
            set_aside: vec![5, 7],
            ..Steps::default()
        };
        assert_eq!(Steps::read(&good.to_value()), Some(good.clone()));
        for set_aside in [vec![4], vec![8], vec![6, 0]] {
            let bad = Steps {
                set_aside,
                ..good.clone()
            };
            assert_eq!(Steps::read(&bad.to_value()), None, "{bad:?}");
        }
        let Value::Record(r) = good.to_value() else {
            unreachable!()
        };
        let mut no_begun = Record::new();
        for (k, v) in r.iter() {
            if *k != 1 {
                no_begun.insert(*k, v.clone());
            }
        }
        assert_eq!(Steps::read(&Value::Record(no_begun)), None);
        assert_eq!(Steps::read(&Value::from(true)), None);
    }

    /// Someone an undo added back, and who was taken out again before their
    /// relationship came, is owed nothing: the group as it is now does not
    /// name them, and is not offered to them.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_taken_out_again_is_not_offered_the_group() {
        use cardinal_space::account::{self, Regard};
        let dirs = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (paths, _) = crate::testing::set_up(dirs[1].path());
        let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
        let bo = crate::core::Core::load(&paths, Arc::new(keys)).unwrap();
        let them = bo.me().unwrap();
        let theirs = bo.identity.as_ref().unwrap().all_entries();
        d.core().ingest_other(them, &theirs).unwrap();
        let (rel, _) = d.core().create_relationship(&them).unwrap();
        let account = d.core().account_id().unwrap();
        let contact = account::create_contact(&them, "Bo", &rel, Regard::default());
        d.write_and_push(&account, vec![contact]).unwrap();
        let offered = || {
            let core = d.core();
            let sp = core.spaces[&rel].space.as_ref().unwrap();
            let all = cardinal_space::group::offers(sp.state()).into_iter();
            all.map(|o| o.space).collect::<Vec<_>>()
        };
        let bo_named = || crate::api::typed::Reference::Typed("Bo".into());
        let made = crate::groups::create(&d, "Garden", &[bo_named()], false).unwrap();
        let group = made.group;
        let garden = crate::api::typed::Reference::Id(group.to_vec());
        assert_eq!(offered(), [group]);
        let owing = |d: &Arc<Daemon>| {
            let owed = BTreeMap::from([(hex::encode(group), vec![hex::encode(them)])]);
            let r = Recovered {
                owed,
                ..Recovered::default()
            };
            save_recovered(d, &r);
        };
        crate::groups::remove(&d, garden.as_ref(), &bo_named())
            .await
            .unwrap();
        let now = d.core().current(&group);
        assert_ne!(now, group, "the group moved on without him");
        owing(&d);
        offer_owed(&d, &them);
        assert_eq!(offered(), [group], "the group without him is not offered");
        assert!(load_recovered(&d).unwrap().owed.is_empty());
    }

    /// D232 and `hosts.md#restore`: after a recovery by guardians, a
    /// contact is asked for their own relationship and the groups the
    /// account lists that are not here; never for the person's
    /// relationship with another contact, of which they are no member, nor
    /// for the journal, which no contact holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_contact_is_asked_for_neither_anothers_relationship_nor_the_journal() {
        use cardinal_space::account::{self, Regard};
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let other = |dir: &std::path::Path| {
            let (paths, _) = crate::testing::set_up(dir);
            let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
            let them = crate::core::Core::load(&paths, Arc::new(keys)).unwrap();
            (
                them.me().unwrap(),
                them.identity.as_ref().unwrap().all_entries(),
            )
        };
        let (bo, bo_log) = other(dirs[1].path());
        let (cy, cy_log) = other(dirs[2].path());
        let account = d.core().account_id().unwrap();
        let journal = d.core().journal_id().expect("a journal with the account");
        let mut rels = Vec::new();
        for (who, log, name) in [(bo, &bo_log, "Bo"), (cy, &cy_log, "Cy")] {
            d.core().ingest_other(who, log).unwrap();
            let (rel, _) = d.core().create_relationship(&who).unwrap();
            let contact = account::create_contact(&who, name, &rel, Regard::default());
            d.write_and_push(&account, vec![contact]).unwrap();
            rels.push(rel);
        }
        let group = [0x6a; 32];
        d.write_and_push(&account, vec![account::create_space(&group, "Choir")])
            .unwrap();
        // as after the recovery: none of them here yet
        for s in rels.iter().chain([&journal]) {
            d.core().forget_space(s);
        }
        let r = Recovered {
            forgotten: vec![hex::encode([1u8; 32])],
            finished_ms: Some(crate::core::now_ms()),
            ..Recovered::default()
        };
        save_recovered(&d, &r);
        let mut asked = asks_of(&d, &bo).unwrap();
        asked.sort();
        let mut want = vec![rels[0], group];
        want.sort();
        assert_eq!(asked, want, "his own relationship and the group alone");
        assert!(!asked.contains(&rels[1]), "never Cy's relationship");
        assert!(!asked.contains(&journal), "never the journal");
        let _ = d.stopping.send(true);
    }

    /// Someone else, on their own device: their identity and its log.
    fn someone(dir: &std::path::Path) -> ([u8; 32], Vec<Vec<u8>>) {
        let (paths, _) = crate::testing::set_up(dir);
        let keys = crate::keys::Keys::load_or_create(&paths.device_key()).unwrap();
        let them = crate::core::Core::load(&paths, Arc::new(keys)).unwrap();
        (
            them.me().unwrap(),
            them.identity.as_ref().unwrap().all_entries(),
        )
    }

    /// `d`'s contact `who`, called `name`, with a relationship.
    fn a_contact(d: &Arc<Daemon>, who: [u8; 32], log: &[Vec<u8>], name: &str) {
        use cardinal_space::account::{self, Regard};
        d.core().ingest_other(who, log).unwrap();
        let (rel, _) = d.core().create_relationship(&who).unwrap();
        let account = d.core().account_id().unwrap();
        let contact = account::create_contact(&who, name, &rel, Regard::default());
        d.write_and_push(&account, vec![contact]).unwrap();
    }

    /// D242 (`hosts.md#restore`): after a recovery by guardians every
    /// contact is `unreached`, with the device that recorded them, until a
    /// session with one of their devices opens here; refusing one takes
    /// them off the list too. With no recovery here, nobody is.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_recovery_every_contact_is_to_reach_again() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (bo, bo_log) = someone(dirs[1].path());
        let (cy, cy_log) = someone(dirs[2].path());
        a_contact(&d, bo, &bo_log, "Bo");
        a_contact(&d, cy, &cy_log, "Cy");
        let shown = |d: &Arc<Daemon>| -> Vec<(String, Option<bool>, Option<String>)> {
            let mut v: Vec<_> = crate::contacts::list(d, true, false)
                .contacts
                .into_iter()
                .map(|c| (c.name, c.unreached, c.added_by))
                .collect();
            v.sort();
            v
        };
        assert_eq!(
            shown(&d),
            [("Bo".into(), None, None), ("Cy".into(), None, None)],
            "no recovery here"
        );
        let device = d.config().name.clone();
        save_recovered(
            &d,
            &Recovered {
                forgotten: vec![hex::encode([1u8; 32])],
                finished_ms: Some(crate::core::now_ms()),
                ..Recovered::default()
            },
        );
        assert_eq!(
            shown(&d),
            [
                ("Bo".into(), Some(true), Some(device.clone())),
                ("Cy".into(), Some(true), Some(device.clone()))
            ]
        );
        // a session with one of Bo's devices opens here
        reached(&d, &bo);
        // and the person refuses Cy
        crate::contacts::set(&d, crate::api::Ref::Typed("Cy"), "refuse").unwrap();
        assert_eq!(
            shown(&d),
            [("Bo".into(), None, None), ("Cy".into(), None, None)]
        );
        let _ = d.stopping.send(true);
    }

    /// D301 (`profiles.md#journal-settings`): after `restore-from-host`,
    /// where the recovery has got to, `recovery steps`, is written in the
    /// journal once it is here, by the sheet and naming this device, and
    /// `recover-steps` changes it there; the account holds none of it.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_recovery_steps_are_kept_in_the_journal_not_the_account() {
        use cardinal_encoding::Value;
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        restored(&d);
        let held = |d: &Daemon| {
            let all = crate::testing::journal_settings(d, "recovery steps");
            assert!(all.iter().all(|(n, _)| n == "recovery steps"), "{all:?}");
            all.into_iter().map(|(_, v)| v).collect::<Vec<_>>()
        };
        let steps = held(&d);
        assert_eq!(steps.len(), 1, "{steps:?}");
        let r = steps[0].as_record().unwrap();
        assert_eq!(r.get(2), Some(&Value::from(true)), "by the sheet");
        assert_eq!(r.get(3), Some(&Value::from(d.keys.key().to_vec())));
        assert!(crate::testing::account_settings(&d, "recovery steps").is_empty());
        let reply = set_steps(&d, Some(6), true, None, false).unwrap();
        assert_eq!(reply.set_aside, [6]);
        let steps = held(&d);
        assert_eq!(steps.len(), 1, "{steps:?}");
        assert_eq!(
            steps[0].as_record().unwrap().get(4),
            Some(&Value::list([6u64]))
        );
        assert!(crate::testing::account_settings(&d, "recovery steps").is_empty());
        assert_eq!(status(&d).unwrap().set_aside, Some(vec![6]));
        let _ = d.stopping.send(true);
    }

    /// D246 (`profiles.md#journal`, "Who holds it"): after a recovery by
    /// guardians a new journal is started at once and named in place of
    /// the old, whose space node stays; when a host gives the old one back,
    /// what the new one lacks of it is copied in, its space node deleted,
    /// and it is dropped. Before it comes, `review` names it, unheld, as
    /// the journal, and no contact is asked for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_recovery_a_new_journal_takes_in_the_old_one_when_it_comes() {
        use cardinal_space::{account, journal};
        let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (bo, bo_log) = someone(dirs[1].path());
        a_contact(&d, bo, &bo_log, "Bo");
        let old = d.core().journal_id().unwrap();
        let (dee, group) = ([0xdd; 32], [0x6a; 32]);
        d.core()
            .saw_self_name(&dee, "Dee", crate::core::Heard::Hello);
        d.core()
            .write_journal(|st| journal::position_ops(st, &group, Some([7; 16])))
            .unwrap();
        // and settings (D301): a request dismissed, an earlier recovery's
        // steps
        let setting = |name: &str, value: cardinal_encoding::Value| {
            cardinal_space::SpaceOp::create(
                cardinal_space::NodeKind::Uint(5),
                cardinal_space::ROOT,
                "",
                cardinal_encoding::Record::new()
                    .with(1, name)
                    .with(2, value),
            )
        };
        let dismissed = format!("introductions: dismissed {}", hex::encode([3u8; 16]));
        let earlier = cardinal_encoding::Value::Record(
            cardinal_encoding::Record::new().with(1, 1u64).with(2, true),
        );
        d.core()
            .write_journal(|_| {
                vec![
                    setting(&dismissed, true.into()),
                    setting("recovery steps", earlier),
                ]
            })
            .unwrap();
        // what a host holds of it
        let held: Vec<Vec<u8>> = {
            let core = d.core();
            let sp = core.spaces[&old].space.as_ref().unwrap();
            sp.sealed_entries().map(|(_, s)| s.encode()).collect()
        };
        // the recovery: the old journal is not here, and a new one starts
        d.core().forget_space(&old);
        let (named_before, _) = d.core().journal_after_recovery().unwrap();
        assert_eq!(named_before, [old]);
        let new = d.core().journal_id().expect("a new journal at once");
        assert_ne!(new, old);
        {
            let core = d.core();
            assert_eq!(core.journals_named(), [new]);
            let st = core.account().unwrap().space.as_ref().unwrap().state();
            assert_eq!(account::space_nodes(st, &old).len(), 1, "still listed");
            assert!(core.read_positions(&group).is_empty());
            assert!(core.past_names(&dee).is_empty());
        }
        save_recovered(
            &d,
            &Recovered {
                forgotten: vec![hex::encode([1u8; 32])],
                finished_ms: Some(crate::core::now_ms()),
                old_journals: vec![hex::encode(old)],
                ..Recovered::default()
            },
        );
        // where this recovery has got to: in the new journal at once
        write_steps(&d);
        let steps = |d: &Daemon| -> Vec<Option<bool>> {
            crate::testing::journal_settings(d, "recovery steps")
                .into_iter()
                .map(|(_, v)| v.as_record().and_then(|r| r.get(2)?.as_bool()))
                .collect()
        };
        assert_eq!(steps(&d), [Some(false)], "by guardians");
        assert!(crate::testing::account_settings(&d, "recovery steps").is_empty());
        assert!(
            !asks_of(&d, &bo).unwrap().contains(&old),
            "never asked of a contact"
        );
        let r = crate::review::list(&d).unwrap();
        let listed = r.spaces.iter().find(|s| s.space == old).expect("listed");
        assert_eq!(
            (listed.name.as_str(), listed.group, listed.held),
            ("Your journal", false, false)
        );
        assert_eq!(listed.who, None, "no contact's");
        // nothing to take in while it is not here
        crate::journal::tend(&d);
        assert_eq!(old_journals(&d), [old]);
        // a host gives it back
        d.core().ingest_space(old, &held).unwrap();
        crate::journal::tend(&d);
        let core = d.core();
        assert_eq!(core.journal_id(), Some(new));
        assert_eq!(core.read_positions(&group), [Some([7; 16])], "copied");
        assert_eq!(core.past_names(&dee).len(), 1, "Dee copied");
        assert!(!core.spaces.contains_key(&old), "dropped");
        let st = core.account().unwrap().space.as_ref().unwrap().state();
        assert!(account::space_nodes(st, &old).is_empty());
        drop(core);
        // the request still dismissed; this recovery's steps, not the
        // earlier one's
        assert_eq!(
            crate::testing::journal_settings(&d, "introductions: "),
            [(dismissed, cardinal_encoding::Value::from(true))]
        );
        assert_eq!(steps(&d), [Some(false)], "this recovery's");
        assert!(old_journals(&d).is_empty());
        let _ = d.stopping.send(true);
    }

    /// D247 (`identity.md#what-recovery-cannot-do`): after a loss the
    /// person is told whom they guard, from their guardian personas not
    /// burned, until each persona is burned; nothing is sent.
    #[tokio::test(flavor = "multi_thread")]
    async fn after_a_loss_the_person_is_told_whom_they_guard() {
        use cardinal_space::account;
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let (paths, config) = crate::testing::set_up(dirs[0].path());
        let d = Daemon::start(paths, config).await.unwrap();
        let (ana, ana_log) = someone(dirs[1].path());
        let (ben, ben_log) = someone(dirs[2].path());
        a_contact(&d, ana, &ana_log, "Ana");
        a_contact(&d, ben, &ben_log, "Ben");
        let acc = d.core().account_id().unwrap();
        let personas = [([0xa1; 32], ana), ([0xb1; 32], ben)];
        let ops = personas
            .iter()
            .map(|(p, who)| {
                account::create_persona(account::GUARDIAN_PURPOSE, &[9; 32], p, Some(who))
            })
            .collect();
        d.write_and_push(&acc, ops).unwrap();
        let told = |d: &Arc<Daemon>| {
            let r = crate::guardians::list(d);
            (r.lost_held, r.lost_held_words)
        };
        assert_eq!(told(&d), (None, None), "nothing was lost");
        crate::guardians::note_loss(&d);
        let (names, words) = told(&d);
        assert_eq!(names, Some(vec!["Ana".to_owned(), "Ben".to_owned()]));
        assert_eq!(
            words.as_deref(),
            Some(
                "Your lost device held what you need to guard Ana and Ben. Tell them, so \
                 they can make you their guardian again."
            )
        );
        // Ana renews them: a change of guardians burns her persona
        let node = {
            let core = d.core();
            let st = core.spaces[&acc].space.as_ref().unwrap().state();
            let all = account::personas(st);
            all.into_iter()
                .find(|p| p.identity == [0xa1; 32])
                .unwrap()
                .node
        };
        d.write_and_push(&acc, vec![account::set_field(node, account::BURNED, true)])
            .unwrap();
        let (names, words) = told(&d);
        assert_eq!(names, Some(vec!["Ben".to_owned()]));
        assert!(words.unwrap().contains("guard Ben. Tell them"));
        let _ = d.stopping.send(true);
    }

    /// A person with a host, another device, and an admin.
    fn person() -> (IdentityLog, Vec<KeyId>) {
        let first = DeviceKeys::generate();
        let Created {
            mut log, phrase, ..
        } = IdentityLog::create_with(
            RecoveryPhrase::from_entropy(&[3; 32]),
            &first,
            HybridKeyPair::generate(),
        )
        .unwrap();
        let root = phrase.root_signing_key();
        let enc = log.open_with_phrase(&phrase).unwrap();
        let mut keys = vec![first.key()];
        for power in [Power::Device, Power::Device, Power::Admin] {
            let k = DeviceKeys::generate();
            let req = k.request(&log.id(), power).unwrap();
            log.add_key(&root, &req, Some(&enc)).unwrap();
            keys.push(k.key());
        }
        (log, keys)
    }

    fn proposal(log: &IdentityLog, author: u8) -> Proposal {
        Proposal {
            node: [0; 16],
            author: [author; 32],
            identity: log.id(),
            parents: log.recovery_parents(),
            policy: log.current_policy().unwrap().entry,
        }
    }

    /// The proposal arrives before the log it names: nothing is signed
    /// until its parents are all here, and then every device the person
    /// had by then is listed, to be removed and paired again. A proposal
    /// under another policy is passed over for the next.
    #[test]
    fn a_recover_waits_for_the_log_its_proposal_names() {
        let (log, keys) = person();
        let all: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        let good = proposal(&log, 1);
        let mut bad = proposal(&log, 2);
        bad.policy = [9; 32];
        let proposals = vec![bad, good];
        let early = working_log(&all[..1], &log.id(), None).unwrap();
        assert!(choose(&early, &proposals).is_none());
        let half = working_log(&all[..2], &log.id(), None).unwrap();
        assert!(choose(&half, &proposals).is_none());
        let mut shuffled = all.clone();
        shuffled.reverse();
        let whole = working_log(&shuffled, &log.id(), None).unwrap();
        let (chosen, mut had, parents) = choose(&whole, &proposals).unwrap();
        assert_eq!(chosen.author, [1; 32]);
        assert_eq!(parents, chosen.parents);
        had.sort();
        let mut keys = keys;
        keys.sort();
        assert_eq!(had, keys);
    }

    /// D211: the `recover` names no parent whose signature this device
    /// cannot check, nor one descending from one, even where a guardian's
    /// proposal does (as one whose software lacks D211 might): it names
    /// the heads of what it can check in the proposal's past.
    #[test]
    fn a_recover_names_no_parent_this_device_cannot_check() {
        use cardinal_encoding::Record;
        use cardinal_identity::{EntryBuilder, IdentityOp, OpBody};
        let first = DeviceKeys::generate();
        let Created {
            mut log, phrase, ..
        } = IdentityLog::create_with(
            RecoveryPhrase::from_entropy(&[4; 32]),
            &first,
            HybridKeyPair::generate(),
        )
        .unwrap();
        let root = phrase.root_signing_key();
        let enc = log.open_with_phrase(&phrase).unwrap();
        let phone = DeviceKeys::generate();
        let req = phone.request(&log.id(), Power::Device).unwrap();
        log.add_key(&root, &req, Some(&enc)).unwrap();
        // the phone names a key of an algorithm nobody has (too little
        // power to add one: it holds nothing), and that key "signs"
        let link = HybridKeyPair::generate();
        let made_up = IdentityOp::from_record(
            Record::new()
                .with(0, 1u32)
                .with(1, vec![7u8; 900])
                .with(2, 1u32)
                .with(3, link.public_key().to_record())
                .with(5, vec![1u8; 700])
                .with(7, [9u8; 32]),
        );
        let named = log.append(&phone.signing, vec![made_up]).unwrap();
        let k9 = named
            .ops()
            .iter()
            .find_map(|o| match o.body() {
                OpBody::AddKey { key, .. } => Some(*key),
                _ => None,
            })
            .unwrap();
        let template = EntryBuilder::new(log.id(), &[named.id()])
            .op(first.space_key_op())
            .sign(&first.signing)
            .unwrap();
        let mut obj = template.signed().clone();
        obj.sign_with(&[k9], |_, _| vec![3u8; 2420]);
        let by_k9 = IdentityEntry::from_signed(obj).unwrap();
        log.insert(by_k9.clone()).unwrap();
        let after = EntryBuilder::new(log.id(), &[by_k9.id()])
            .op(first.space_key_op())
            .sign(&first.signing)
            .unwrap();
        log.insert(after.clone()).unwrap();
        let mut p = proposal(&log, 1);
        p.parents = vec![after.id()];
        let all: Vec<Vec<u8>> = log.entries().map(IdentityEntry::encode).collect();
        let whole = working_log(&all, &log.id(), None).unwrap();
        let (_, _, parents) = choose(&whole, std::slice::from_ref(&p)).unwrap();
        assert_eq!(parents, vec![named.id()]);
    }

    /// After a recovery each contact is asked until they answer, and only
    /// for a while after the finish; what came is recorded, never to be
    /// asked for again.
    #[tokio::test]
    async fn contacts_are_asked_until_they_answer_and_for_a_while_only() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let who = [7u8; 32];
        assert!(asks_of(&d, &who).is_none(), "no recovery took place here");
        let now = crate::core::now_ms();
        let r = Recovered {
            forgotten: vec![hex::encode([5u8; 32])],
            finished_ms: Some(now),
            ..Recovered::default()
        };
        save_recovered(&d, &r);
        assert_eq!(asks_of(&d, &who), Some(Vec::new()));
        // an ask that did not go through is made again
        asked(&d, &who, &[], false);
        assert_eq!(asks_of(&d, &who), Some(Vec::new()));
        asked(&d, &who, &[], true);
        assert!(asks_of(&d, &who).is_none(), "they answered");
        // what came is recorded
        let account = d.core().account_id().unwrap();
        let other = [8u8; 32];
        asked(&d, &other, &[account], false);
        let r = load_recovered(&d).unwrap();
        assert!(r.got.contains(&hex::encode(account)));
        assert_eq!(asks_of(&d, &other), Some(Vec::new()));
        // and after the time, nobody is asked
        let long_ago = now - ASKING_FOR.as_millis() as u64 - 1000;
        save_recovered(
            &d,
            &Recovered {
                finished_ms: Some(long_ago),
                ..r
            },
        );
        assert!(asks_of(&d, &other).is_none());
    }

    /// `finish` made the device the person's and stopped before the end:
    /// `cardinal2 recover` shows the words, and then nothing is under way;
    /// it goes on giving them, as after any finish here, until the person
    /// says they wrote them down (D199, node round 1217e).
    #[tokio::test]
    async fn words_left_by_a_finish_cut_short_are_shown_once() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let words = RecoveryPhrase::generate().to_words().to_string();
        let u = Under {
            words: words.clone(),
            identity: d.core().me().map(hex::encode),
            entry: None,
            forgotten: vec![hex::encode([5u8; 32])],
            finishing: true,
            words_written: false,
            enough_since: None,
        };
        save(&d, &u).unwrap();
        std::fs::create_dir_all(d.paths.recovery_helper()).unwrap();
        let v = status(&d).unwrap();
        assert_eq!(v.finished, Some(true));
        assert_eq!(v.words.as_deref(), Some(words.as_str()));
        assert_eq!(v.pair_again.as_ref().map(Vec::len), Some(1));
        let v = status(&d).unwrap();
        assert_eq!(v.words.as_deref(), Some(words.as_str()), "{v:?}");
        assert!(!v.under_way);
        assert!(!d.paths.recovering().exists());
        words_written(&d).unwrap();
        let v = status(&d).unwrap();
        assert!(v.words.is_none(), "{v:?}");
        for _ in 0..50 {
            if !d.paths.recovery_helper().exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!d.paths.recovery_helper().exists());
        // and nothing more is started on top of it
        let e = start(&d, None, None).await.unwrap_err();
        assert!(e.to_string().contains("already belongs"), "{e}");
    }
    /// `recover-steps` before the journal's steps were written, as after
    /// `restore-from-host` with the journal not here yet: the first call
    /// writes them, and the person's word is kept (gtk2-9, node 4).
    #[tokio::test]
    async fn the_first_word_on_the_steps_writes_them() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let e = set_steps(&d, Some(6), true, None, false).unwrap_err();
        assert!(
            e.to_string().contains("no recovery"),
            "no recovery here: {e}"
        );
        // restored by the sheet, the steps not yet written
        save_recovered(
            &d,
            &Recovered {
                restored_ms: Some(crate::core::now_ms()),
                ..Recovered::default()
            },
        );
        assert!(steps(&d).is_none());
        let r = set_steps(&d, Some(6), true, None, false).unwrap();
        assert_eq!(r.set_aside, vec![6]);
        let s = steps(&d).unwrap();
        assert!(s.sheet);
        assert_eq!(s.set_aside, vec![6]);
        let held = d
            .core()
            .journal_states()
            .into_iter()
            .map(steps_in)
            .map(|v| v.len())
            .sum::<usize>();
        assert_eq!(held, 1);
    }

    /// D199 #2: after a recovery the new words are given back by
    /// `recover-finish` until the person says they wrote them down
    /// (`recover-words-written`); then this device forgets them.
    #[tokio::test]
    async fn the_new_words_are_kept_until_written_down() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, config) = crate::testing::set_up(dir.path());
        let d = Daemon::start(paths, config).await.unwrap();
        let words = RecoveryPhrase::generate().to_words().to_string();
        let u = Under {
            words: words.clone(),
            identity: d.core().me().map(hex::encode),
            entry: None,
            forgotten: vec![],
            finishing: true,
            words_written: false,
            enough_since: None,
        };
        save(&d, &u).unwrap();
        let v = status(&d).unwrap();
        assert_eq!(v.words.as_deref(), Some(words.as_str()));
        for _ in 0..2 {
            let v = finish(&d, false).await.unwrap();
            assert_eq!(v.words, words);
        }
        words_written(&d).unwrap();
        assert!(!d.paths.recovery_words().exists());
        assert!(finish(&d, false).await.is_err());
    }
}

// ---- The handlers as they were by name ----
//
// What main had, whole, kept only to show that the typed handlers send the
// same bytes (`control::typed::answering`, `api/same_bytes.rs`). They go
// with the way by name.

/// `pair_again_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn pair_again_json_by_name(d: &Daemon, keys: &[String]) -> Vec<Json> {
    let (names, carried) = device_names_back(d);
    keys.iter()
        .map(|k| {
            let key: Option<KeyId> = hex::decode(k).ok().and_then(|b| b.try_into().ok());
            let back = key.and_then(|key| carried.get(&key).cloned());
            json!({
                "key": k.get(..16).unwrap_or(k),
                "name": key.and_then(|key| names.get(&key).cloned()).or_else(|| back.clone()),
                "back": back.map(|_| true),
            })
        })
        .collect()
}

/// [`Steps`] by name, as `recover` and `recover-steps` give them.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
fn steps_json_by_name(s: &Steps) -> (Json, Json, Json) {
    let hexes = |v: &[[u8; 32]]| -> Json {
        v.iter()
            .map(|k| Json::from(hex::encode(&k[..8])))
            .collect::<Vec<_>>()
            .into()
    };
    (
        json!(s.set_aside),
        hexes(&s.no_longer_had),
        hexes(&s.still_had),
    )
}

/// `status` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn status_by_name(d: &Arc<Daemon>) -> anyhow::Result<Json> {
    let Some(u) = load(d) else {
        // the kept helper's work wakes for one no longer a guardian
        if let_go_removed(d) {
            d.bump();
        }
        let r = load_recovered(d).unwrap_or_default();
        write_steps(d);
        let steps = steps(d);
        let (set_aside, no_longer_had, still_had) = match &steps {
            Some(s) => steps_json_by_name(s),
            None => (Json::Null, Json::Null, Json::Null),
        };
        return Ok(json!({
            "under_way": false,
            "pair_again": pair_again_json_by_name(d, &r.pair_again),
            // as the spaces arrive, after the finish
            "lost_devices": lost_json_by_name(d),
            "kept_changes": kept_json_by_name(d, &r),
            "not_heard": not_heard_json_by_name(d, &r),
            "words": words_kept(d).0,
            "words_unreadable": words_kept(d).1,
            "set_aside": set_aside,
            "no_longer_had": no_longer_had,
            "still_had": still_had,
            "restored": steps.as_ref().and_then(|s| s.sheet.then_some(true)),
        }));
    };
    // `finish` made this device the person's but did not get to the end, as
    // when the service stopped: the words are shown this once, and what was
    // kept for the recovery goes.
    if d.core().identity.is_some() {
        // what the guardians gave back is taken up first: the helper's store
        // goes only after
        // the words are shown whatever happens here
        if let Err(e) = complete_install(d, &u) {
            tracing::warn!("taking up what the guardians gave back: {e:#}");
        }
        let _ = std::fs::remove_file(d.paths.recovering());
        // kept for the guardians who confirmed, until each holds this
        // device's first entries
        if kept(d) {
            keep(d);
        } else {
            let d2 = d.clone();
            tokio::spawn(async move {
                let _ = crate::helper::stop(&d2).await;
                crate::helper::remove_left(&d2);
            });
        }
        keep_words(d, &u, account_came_back(d));
        let r = load_recovered(d).unwrap_or_default();
        return Ok(json!({
            "under_way": false,
            "finished": true,
            "words": u.words,
            "pair_again": pair_again_json_by_name(d, &u.forgotten),
            "not_heard": not_heard_json_by_name(d, &r),
        }));
    }
    let phrase = phrase_of(&u)?;
    let h = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let s = standing(h.as_ref(), &u).map(|(s, _)| s);
    let held = match (h.as_ref(), identity_of(&u)) {
        (Some(h), Some(who)) => usize::from(account_back(&h.d.core(), &who)),
        _ => 0,
    };
    let mut u = u;
    let confirm_from_ms = confirm_from(d, &mut u, s.as_ref());
    Ok(json!({
        "under_way": true,
        "confirm_from_ms": confirm_from_ms,
        "now_ms": confirm_from_ms.map(|_| crate::core::now_ms()),
        "identity": u.identity,
        "fingerprint": the_fingerprint(d, &phrase),
        "helper": h.is_some(),
        "guardians": s.as_ref().map_or(0, |s| s.guardians),
        "proposed": s.as_ref().map_or(0, |s| s.proposed),
        "asked": u.entry.is_some(),
        "endorsed": s.as_ref().map_or(0, |s| s.endorsed),
        "confirmed": s.as_ref().map_or(0, |s| s.confirmed),
        "threshold": s.as_ref().map_or(0, |s| s.threshold),
        "in_effect": s.as_ref().is_some_and(|s| s.in_effect),
        "held": held,
        // the devices the recovery removes: before finishing, by key alone
        "lost_devices": u
            .forgotten
            .iter()
            .map(|k| json!({"key": k.get(..16).unwrap_or(k), "name": null}))
            .collect::<Vec<_>>(),
    }))
}

/// `start` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn start_by_name(
    d: &Arc<Daemon>,
    code: Option<&str>,
    identity: Option<&str>,
) -> anyhow::Result<Json> {
    not_set_up(d)?;
    let invitation = match code {
        Some(c) => {
            let inv = cardinal_contact::Invitation::from_text(c.trim())
                .map_err(|_| anyhow::anyhow!("that is not an invitation"))?;
            anyhow::ensure!(
                inv.recovery_of.is_some(),
                "that is not a recovery invitation. Ask a guardian for one: their device \
                 makes it."
            );
            Some(inv)
        }
        None => None,
    };
    let named = match identity {
        Some(i) => Some(
            hex::decode(crate::api::id_hex(i.trim()))
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| anyhow::anyhow!("{i} is not an identity id (64 hex digits)"))?,
        ),
        None => None,
    };
    let mut u = load(d).unwrap_or_else(|| Under {
        words: RecoveryPhrase::generate().to_words().to_string(),
        identity: None,
        entry: None,
        forgotten: Vec::new(),
        finishing: false,
        words_written: false,
        enough_since: None,
    });
    let who = invitation.as_ref().and_then(|i| i.recovery_of).or(named);
    if let Some(who) = who {
        if let Some(was) = identity_of(&u) {
            anyhow::ensure!(
                was == who,
                "this device is recovering someone else; that is for another person"
            );
        }
        if let (Some(i), Some(n)) = (invitation.as_ref().and_then(|i| i.recovery_of), named) {
            anyhow::ensure!(i == n, "that invitation is for someone else");
        }
        u.identity = Some(hex::encode(who));
    }
    save(d, &u)?;
    let h = helper(d).await?;
    if let Some(inv) = invitation {
        let code = inv.to_text();
        let met = account::Met {
            how: account::MET_THEIR_INVITATION,
            ..Default::default()
        };
        h.on(move |hd| async move {
            crate::contacts::accept(&hd, &code, None, Regard::default(), met, true).await
        })
        .await
        .map_err(|e| anyhow::anyhow!("could not reach that guardian: {e:#}"))?;
    }
    let phrase = phrase_of(&u)?;
    Ok(json!({
        "fingerprint": the_fingerprint(d, &phrase),
        "identity": u.identity,
    }))
}

/// `invite` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn invite_by_name(d: &Arc<Daemon>, at: Option<&str>) -> anyhow::Result<Json> {
    not_set_up(d)?;
    let u =
        load(d).ok_or_else(|| anyhow::anyhow!("no recovery is under way here: start one first"))?;
    // With no identity known yet, the invitation is for whomever the
    // guardian who takes it up says (DEVIATIONS.md).
    let who = identity_of(&u).unwrap_or(ANYONE);
    let h = helper(d).await?;
    let at = at.map(str::to_owned);
    let code = h
        .on(move |hd| async move {
            crate::contacts::invite_recovery(&hd, at.as_deref(), who).map(|i| i.to_text())
        })
        .await?;
    let phrase = phrase_of(&u)?;
    Ok(json!({"code": code, "fingerprint": the_fingerprint(d, &phrase)}))
}

/// `cancel` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn cancel_by_name(d: &Arc<Daemon>) -> anyhow::Result<Json> {
    let u = load(d);
    // nothing under way: a helper kept after the finish stays
    if u.is_none() {
        return Ok(json!({"fingerprint": null}));
    }
    let fp = u
        .as_ref()
        .and_then(|u| phrase_of(u).ok())
        .map(|p| the_fingerprint(d, &p));
    crate::helper::stop(d).await?;
    let _ = std::fs::remove_file(d.paths.recovering());
    crate::helper::remove_left(d);
    Ok(json!({"fingerprint": fp}))
}

/// `finish` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn finish_by_name(d: &Arc<Daemon>, without_account: bool) -> anyhow::Result<Json> {
    if let Some((k, r)) = finished_again(d)? {
        return Ok(json!({
            "words": k.words,
            "account": k.account,
            "pair_again": pair_again_json_by_name(d, &r.pair_again),
            "lost_devices": lost_json_by_name(d),
            "not_heard": not_heard_json_by_name(d, &r),
        }));
    }
    not_set_up(d)?;
    let mut u = load(d).ok_or_else(|| {
        anyhow::anyhow!("no recovery is under way here; start one with a guardian's invitation")
    })?;
    phrase_of(&u)?;
    anyhow::ensure!(
        identity_of(&u).is_some(),
        "no guardian has been reached yet"
    );
    anyhow::ensure!(
        u.entry.is_some(),
        "no guardian has proposed your recovery yet; wait for one, or bring another's \
         invitation"
    );
    let h = d.helper.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some((s, log)) = standing(h.as_ref(), &u) else {
        anyhow::bail!("the recovery helper is not running; try again in a moment");
    };
    if !s.in_effect {
        anyhow::bail!(
            "your guardians have not all confirmed yet: {} endorsed, {} confirmed, of {} \
             needed. Try again later.",
            s.endorsed,
            s.confirmed,
            s.threshold
        );
    }
    let log = log.expect("in effect");
    let given = copies(
        h.as_ref().expect("running"),
        &identity_of(&u).expect("checked"),
    );
    tracing::info!(
        "the guardians gave back {} sets, {} entries",
        given.len(),
        given.iter().map(|(_, e)| e.len()).sum::<usize>()
    );
    // Without the account the person starts with an empty one, for good:
    // only on their word.
    let back = account_back(
        &h.as_ref().expect("running").d.core(),
        &identity_of(&u).expect("checked"),
    );
    anyhow::ensure!(
        without_account || back,
        "your guardians have not given back your account yet: it comes once one of them and \
         this device are in touch. Try again in a moment. If none of them holds it, you can \
         go on without it, and start with an empty account."
    );
    // From here this device may become the person's at any moment: if it
    // stops before the end, `cardinal2 recover` shows the words.
    u.finishing = true;
    save(d, &u)?;
    save_recovered(
        d,
        &Recovered {
            pair_again: u.forgotten.clone(),
            forgotten: u.forgotten.clone(),
            finished_ms: Some(crate::core::now_ms()),
            ..Recovered::default()
        },
    );
    // the link keys the removed devices had, by their keys
    let log_links: Vec<(KeyId, [u8; 32])> = log
        .entries()
        .flat_map(|e| e.ops().to_vec())
        .filter_map(|o| match o.body() {
            cardinal_identity::OpBody::AddKey {
                key,
                link_key: Some(l),
                ..
            } => Some((*key, *l.x25519())),
            _ => None,
        })
        .collect();
    let logs = guardians_logs(
        h.as_ref().expect("running"),
        &identity_of(&u).expect("checked"),
    );
    // The guardians who confirmed: the helper is kept until each holds
    // this device's first entries, written next.
    let handing = handing_for(
        h.as_ref().expect("running"),
        &log,
        &entry_of(&u).expect("checked"),
    );
    update_recovered(d, |r| r.handing = Some(handing));
    let back = from_guardians(d, log, &u.words, given, logs).await?;
    update_recovered(d, |r| r.account_back = Some(back));
    // What the account remembers, if it came back; else the keys removed.
    let pair_again = match back {
        true => remembered(d),
        false => u.forgotten.clone(),
    };
    update_recovered(d, |r| {
        r.pair_again = pair_again.clone();
        r.finished_ms = Some(crate::core::now_ms());
    });
    // The removed devices' hosts leave the lists that name them, and the
    // secrets they held are made anew (`hosts.md#local-discovery`).
    after_removal(d, &forgotten_links(&log_links, &u.forgotten));
    // What the removed devices wrote is set aside, as after any recovery
    // that kept none of them, for the person to review, space by space
    // (D212); the genesis of each space the account lists is kept at once,
    // as each space arrives ([`tend_recovered`]).
    tend_recovered(d);
    let set_aside = lost_json_by_name(d);
    // The guardians see each other's confirmations before the helper goes.
    last_carry(d).await;
    keep_words(d, &u, back);
    let _ = std::fs::remove_file(d.paths.recovering());
    // and each who confirmed holds this device's first entries, or the
    // helper is kept until they do
    if kept(d) {
        keep(d);
    } else {
        update_recovered(d, |r| r.handing = None);
        crate::helper::stop(d).await?;
        crate::helper::remove_left(d);
    }
    let r = load_recovered(d).unwrap_or_default();
    Ok(json!({
        "words": u.words,
        "account": back,
        "pair_again": pair_again_json_by_name(d, &pair_again),
        "lost_devices": set_aside,
        "not_heard": not_heard_json_by_name(d, &r),
    }))
}

/// `kept_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn kept_json_by_name(d: &Daemon, r: &Recovered) -> Vec<Json> {
    let core = d.core();
    core.standing_changes_of(&lost_keys(r))
        .into_iter()
        .filter(|(_, new)| !r.kept_seen.contains(&hex::encode(new)))
        .filter_map(|(old, new)| {
            let undone = r.undone.get(&hex::encode(new)).map(String::as_str);
            crate::groups::kept_change_json(&core, &old, &new, undone)
        })
        .collect()
}

/// `kept_change` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn kept_change_by_name(d: &Daemon, r: &Recovered, to: &str) -> anyhow::Result<SpaceId> {
    let to: SpaceId = hex::decode(to.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            anyhow::anyhow!("a kept change is named by the group it moved to, in hex")
        })?;
    let kept = d.core().standing_changes_of(&lost_keys(r));
    anyhow::ensure!(
        kept.iter().any(|(_, new)| *new == to),
        "that is not a change a lost device of yours made that stands"
    );
    Ok(to)
}

/// `undo_kept` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn undo_kept_by_name(d: &Arc<Daemon>, to: &str) -> anyhow::Result<Json> {
    let r = after_a_loss(d)?;
    let to = kept_change_by_name(d, &r, to)?;
    let undo = d.core().undo_of(&to)?;
    let done = crate::following::succeed(d, &to, |sp| crate::core::undo_named(sp, &undo)).await?;
    // Whoever it left out holds nothing that leads to the new group: it is
    // offered to them, as an addition is.
    let back: Vec<[u8; 32]> = undo.out.iter().map(|(w, _)| *w).collect();
    crate::groups::offer_to(d, &done.new, &back)?;
    update_recovered(d, |r| {
        r.undone.insert(hex::encode(to), hex::encode(done.new));
    });
    d.bump();
    let r = load_recovered(d).unwrap_or_default();
    Ok(json!({"group": hex::encode(done.new), "kept_changes": kept_json_by_name(d, &r)}))
}

/// `kept_seen` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub fn kept_seen_by_name(d: &Daemon, to: &[String]) -> anyhow::Result<Json> {
    let r = after_a_loss(d)?;
    let mut seen = Vec::new();
    for t in to {
        seen.push(hex::encode(kept_change_by_name(d, &r, t)?));
    }
    update_recovered(d, |r| {
        for s in seen {
            if !r.kept_seen.contains(&s) {
                r.kept_seen.push(s);
            }
        }
    });
    d.bump();
    let r = load_recovered(d).unwrap_or_default();
    Ok(json!({"kept_changes": kept_json_by_name(d, &r)}))
}

/// `lost_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn lost_json_by_name(d: &Daemon) -> Vec<Json> {
    let Some(r) = load_recovered(d) else {
        return Vec::new();
    };
    r.forgotten
        .iter()
        .filter_map(|k| hex::decode(k).ok()?.try_into().ok())
        .map(|k: KeyId| {
            let left = d.core().unwitnessed_work(&k).map(|w| w.len()).unwrap_or(0);
            json!({
                "key": hex::encode(&k[..8]),
                "name": d.core().device_names().get(&k).cloned(),
                "set_aside": left,
            })
        })
        .collect()
}

/// `not_heard_json` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
fn not_heard_json_by_name(d: &Daemon, r: &Recovered) -> Vec<Json> {
    let Some(handing) = r.handing.as_ref() else {
        return Vec::new();
    };
    let core = d.core();
    handing
        .guardians
        .iter()
        .map(|g| Json::from(guardian_name(&core, g)))
        .collect()
}

/// `stop_waiting` as main had it, by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
#[allow(dead_code, clippy::all)]
pub async fn stop_waiting_by_name(
    d: &Arc<Daemon>,
    who: Option<&str>,
    all: bool,
) -> anyhow::Result<Json> {
    anyhow::ensure!(
        who.is_some() != all,
        "name one guardian who has not heard of this device, or say all of them"
    );
    let handing = load_recovered(d)
        .and_then(|r| r.handing)
        .filter(|h| !h.guardians.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("no guardian is waited for: every one who confirmed has heard")
        })?;
    let stopped: Vec<NotHeard> = match who {
        None => handing.guardians.clone(),
        Some(w) => {
            let c = crate::contacts::find(d, w)?;
            let core = d.core();
            let found: Vec<NotHeard> = handing
                .guardians
                .iter()
                .filter(|g| guardian_person(&core, g) == Some(c.identity))
                .cloned()
                .collect();
            anyhow::ensure!(
                !found.is_empty(),
                "{} is not among the guardians who have not heard of this device",
                c.petname
            );
            found
        }
    };
    let names: Vec<String> = {
        let core = d.core();
        stopped.iter().map(|g| guardian_name(&core, g)).collect()
    };
    update_recovered(d, |r| {
        if let Some(x) = r.handing.as_mut() {
            x.guardians
                .retain(|g| !stopped.iter().any(|s| s.persona == g.persona));
        }
    });
    tracing::info!(
        "on the person's word, {} guardian(s) no longer waited for",
        names.len()
    );
    if !kept(d) {
        drop_kept(d).await;
    }
    let r = load_recovered(d).unwrap_or_default();
    Ok(json!({"not_heard": not_heard_json_by_name(d, &r), "stopped": names}))
}

/// `set_steps` by name.
#[cfg(any(test, debug_assertions, feature = "by-name"))]
pub fn set_steps_by_name(
    d: &Arc<Daemon>,
    step: Option<u64>,
    set_aside: bool,
    device: Option<&str>,
    had: bool,
) -> anyhow::Result<Json> {
    let bytes = match device {
        Some(h) => Some(hex::decode(h.trim()).map_err(|_| {
            anyhow::anyhow!("give a device by its key, or the first 8 bytes of it or more")
        })?),
        None => None,
    };
    set_steps(d, step, set_aside, bytes.as_deref(), had)?;
    let s = steps(d).unwrap_or_default();
    let (set_aside, no_longer_had, still_had) = steps_json_by_name(&s);
    Ok(json!({
        "set_aside": set_aside,
        "no_longer_had": no_longer_had,
        "still_had": still_had,
    }))
}
